package quic

import (
	"crypto/fips140"
	"net"
	"strconv"
	"sync/atomic"
	"time"

	"github.com/sagernet/quic-go/internal/ackhandler"
	"github.com/sagernet/quic-go/internal/monotime"
	"github.com/sagernet/quic-go/internal/protocol"
	"github.com/sagernet/quic-go/internal/udp"
	"github.com/sagernet/quic-go/internal/utils"
	"github.com/sagernet/quic-go/internal/wire"
	"github.com/sagernet/quic-go/qlog"
)

// The methods of Conn for the multipath extension (RFC 10069). The state is in multipath.go.

// maxPathResponses limits the PATH_RESPONSE frames queued on one path.
const maxPathResponsesPerPath = 4

// announceMultipath adds initial_max_path_id to the transport parameters if the extension is enabled.
// It is not announced with zero-length connection IDs (RFC 10069, Section 2.1), nor in FIPS 140 mode,
// whose AES-GCM implementation cannot put the path ID into the nonce.
func (c *Conn) announceMultipath(params *wire.TransportParameters) {
	if !c.config.EnableMultipath || c.srcConnIDLen == 0 || fips140.Enabled() {
		return
	}
	params.EnableMultipath = true
	params.InitialMaxPathID = protocol.PathID(c.config.MaxPathID)
}

// maybeEnableMultipath turns the extension on when both endpoints announced it.
func (c *Conn) maybeEnableMultipath(params *wire.TransportParameters) {
	if c.mp != nil || !params.EnableMultipath || !c.config.EnableMultipath || c.srcConnIDLen == 0 || fips140.Enabled() {
		return
	}
	if c.connIDManager.Get().Len() == 0 {
		return
	}
	c.mp = newMultipath(c, protocol.PathID(c.config.MaxPathID), params.InitialMaxPathID)
	c.multipathNegotiated.Store(true)
	c.frameParser.SetMultipath(true)
	// The client applies the transport parameters when the handshake completes, the server earlier,
	// so the server issues its connection IDs in handleHandshakeComplete.
	if c.perspective == protocol.PerspectiveClient {
		if err := c.mp.issueConnIDs(); err != nil {
			c.closeLocal(err)
		}
	}
}

// pathMTUDiscoveryEnabled says if DPLPMTUD runs. It does not on a multipath connection:
// every path then uses the initial packet size, the simple option of RFC 10069, Section 5.8,
// so that a frame packed for one path always fits on another.
func (c *Conn) pathMTUDiscoveryEnabled() bool {
	return !c.config.DisablePathMTUDiscovery && c.conn.capabilities().DF && c.mp == nil
}

func (c *Conn) sendQueueWouldBlock() bool {
	if c.mp != nil && c.mp.inUse {
		// Every path has its own send queue, see sendPacketsMultipath.
		return false
	}
	return c.sendQueue.WouldBlock()
}

func (c *Conn) updateAppLimited(now monotime.Time) {
	if c.mp == nil || !c.mp.inUse {
		// The same short-circuit as without multipath: the locks of the framer and
		// the datagram queue are only taken when the send queue does not block.
		c.sentPacketHandler.UpdateAppLimited(now,
			c.sendQueue.WouldBlock() || c.framer.HasUnblockedStreamData() || c.datagramQueue.Peek() != nil)
		return
	}
	hasPendingData := c.framer.HasUnblockedStreamData() || c.datagramQueue.Peek() != nil
	for _, p := range c.mp.paths {
		if p.sph != nil && (p.state == mpPathActive || p.state == mpPathValidating) {
			p.sph.UpdateAppLimited(now, c.mp.queueOf(p).WouldBlock() || hasPendingData)
		}
	}
}

// handleMultipathPacket handles a 1-RTT packet sent to a connection ID of a path other than path 0.
func (c *Conn) handleMultipathPacket(
	rp receivedPacket,
	id protocol.PathID,
	destConnID protocol.ConnectionID,
	isCoalesced bool,
	datagramPayloadChecksum qlog.DatagramPayloadChecksum,
) (wasProcessed, wasQueued bool, _ error) {
	m := c.mp
	p, ok := m.paths[id]
	if !ok {
		return false, false, nil // a late packet of a path that was deleted
	}
	pn, pnLen, keyPhase, data, err := c.unpacker.UnpackShortHeaderPath(rp.rcvTime, rp.data, id, p.largestRcvd)
	if err != nil {
		wasQueued, err = c.handleUnpackError(err, rp, qlog.PacketType1RTT, datagramPayloadChecksum)
		return false, wasQueued, err
	}
	switch {
	case p.state == mpPathIdle && c.perspective == protocol.PerspectiveServer:
		// RFC 10069, Section 3.1: the client opened a new path.
		if err := m.openOnServer(p, rp); err != nil {
			return false, false, err
		}
		if c.qlogger != nil {
			c.qlogger.RecordEvent(tupleAssignedEvent(strconv.FormatUint(uint64(id), 10), p.conn.LocalAddr(), rp.remoteAddr))
		}
	case p.rph == nil:
		return false, false, nil // only the client opens paths
	}
	if p.rph.IsPotentiallyDuplicate(pn, protocol.PacketNumberSpaceAppData) {
		return false, false, nil
	}
	if c.perspective == protocol.PerspectiveServer && pn > p.largestRcvd && !addrsEqual(rp.remoteAddr, p.conn.RemoteAddr()) {
		// RFC 10069, Section 3.1.2: a new address on a path is a migration of that path (a NAT rebinding).
		// The source address is not authenticated, so the path is validated again
		// before data goes there: until then only PATH_CHALLENGEs are sent on it,
		// and its data goes on the other paths.
		c.logger.Debugf("Path %d moved from %s to %s", id, p.conn.RemoteAddr(), rp.remoteAddr)
		p.conn.ChangeRemoteAddr(rp.remoteAddr, rp.info)
		if p.state == mpPathActive {
			p.state = mpPathValidating
			p.migrated = true
			m.newPathChallenge(p)
		}
	}
	p.largestRcvd = max(p.largestRcvd, pn)
	p.sph.ReceivedBytes(rp.Size(), rp.rcvTime)

	var log func([]qlog.Frame)
	if c.qlogger != nil {
		log = func(frames []qlog.Frame) {
			c.qlogger.RecordEvent(qlog.PacketReceived{
				Header: qlog.PacketHeader{
					PacketType:       qlog.PacketType1RTT,
					DestConnectionID: destConnID,
					PacketNumber:     pn,
					KeyPhaseBit:      keyPhase,
				},
				Raw: qlog.RawInfo{
					Length:        int(rp.Size()),
					PayloadLength: int(rp.Size() - wire.ShortHeaderLen(destConnID, pnLen)),
				},
				DatagramPayloadChecksum: datagramPayloadChecksum,
				Frames:                  frames,
				ECN:                     toQlogECN(rp.ecn),
				Tuple:                   strconv.FormatUint(uint64(id), 10),
			})
		}
	}
	c.lastPacketReceivedTime = rp.rcvTime
	c.firstAckElicitingPacketAfterIdleSentTime = 0
	c.keepAlivePingSent = false
	isAckEliciting, _, pathChallenge, err := c.handleFrames(data, destConnID, protocol.Encryption1RTT, log, rp.rcvTime)
	if err != nil {
		return false, false, err
	}
	// RFC 10069, Section 3.1: the PATH_RESPONSE goes back on the path of the PATH_CHALLENGE.
	if pathChallenge != nil && p.state != mpPathAbandoned && len(p.responses) < maxPathResponsesPerPath {
		p.responses = append(p.responses, wire.PathResponseFrame{Data: pathChallenge.Data})
	}
	c.sentPacketHandler.ReceivedPacket(protocol.Encryption1RTT, rp.rcvTime)
	if err := p.rph.ReceivedPacket(pn, rp.ecn, protocol.Encryption1RTT, rp.rcvTime, isAckEliciting); err != nil {
		return false, false, err
	}
	return true, false, nil
}

// sendPacketsMultipath is the send loop once the client used a second path.
// It sends the frames that belong to a path (path validation, probes) and the probe
// timeouts first, then data on the paths the scheduler picks, then the PATH_ACKs that are due.
func (c *Conn) sendPacketsMultipath(now monotime.Time) error {
	m := c.mp
	if offset := c.connFlowController.GetWindowUpdate(now); offset > 0 {
		c.framer.QueueControlFrame(&wire.MaxDataFrame{MaximumData: offset})
	}
	maxSize := c.maxPacketSize()
	paths := m.sorted()
	for _, p := range paths {
		if !m.canSend(p) {
			continue
		}
		if err := c.sendPathProbes(p, maxSize, now); err != nil {
			return err
		}
	}

	for {
		p, pacingDeadline := m.pickPath(now)
		if p == nil {
			if !pacingDeadline.IsZero() {
				c.pacingDeadline = pacingDeadline
			}
			break
		}
		pp, ok := m.packPath(p)
		if !ok {
			break
		}
		buf := udp.GetPacketBuffer()
		packet, err := c.packer.AppendPathPacket(buf, pp, false, maxSize, now, c.version)
		if err != nil {
			buf.Release()
			if err == errNothingToPack {
				break
			}
			return err
		}
		c.sendPathPacket(p, packet, buf, now)
		// Prioritize receiving of packets over sending out more packets.
		if !c.receivedPackets.Empty() {
			c.pacingDeadline = deadlineSendImmediately
			return nil
		}
	}

	for _, p := range paths {
		if !m.canSend(p) {
			continue
		}
		pp, ok := m.packPath(p)
		if !ok {
			continue
		}
		buf := udp.GetPacketBuffer()
		packet, err := c.packer.AppendPathPacket(buf, pp, true, maxSize, now, c.version)
		if err != nil {
			buf.Release()
			if err == errNothingToPack {
				continue
			}
			return err
		}
		c.sendPathPacket(p, packet, buf, now)
	}
	return nil
}

// sendPathProbes sends what has to go on this very path: probe timeouts, PATH_CHALLENGE,
// PATH_RESPONSE and the PINGs that probe a failed path or keep an idle one alive.
func (c *Conn) sendPathProbes(p *mpPath, maxSize protocol.ByteCount, now monotime.Time) error {
	m := c.mp
	pp, ok := m.packPath(p)
	if !ok {
		return nil
	}
	switch {
	case p.state == mpPathValidating:
		// No data goes on a path before it is validated (RFC 10069, Section 3.1).
		// A probe timeout sends no probe: the PATH_CHALLENGE is sent again on its
		// own schedule below, and the path fails after mpMaxChallenges.
	case p.sph.SendMode(now) == ackhandler.SendPTOAppData:
		if m.hasOtherUsablePath(p) {
			// RFC 10069, Section 5.7: the path stopped acknowledging, so its packets in flight
			// are sent on the other paths right away instead of waiting for it, and the path
			// is only probed with PINGs until it acknowledges again.
			if !p.failed && p.state == mpPathActive {
				c.logger.Debugf("Path %d stopped acknowledging, sending its packets on the other paths", p.id)
				p.failed = true
			}
			p.sph.RequeueOutstanding(now)
			p.needsProbe = true
		}
		for p.sph.SendMode(now) == ackhandler.SendPTOAppData && !m.queueIsFull(p) {
			p.sph.QueueProbePacket(protocol.PacketNumberSpaceAppData)
			packet, buf, err := c.packer.PackPathPTOProbePacket(pp, maxSize, now, c.version)
			if err != nil {
				return err
			}
			c.sendPathPacket(p, packet, buf, now)
		}
	}
	if m.queueIsFull(p) {
		return nil
	}
	var frames []ackhandler.Frame
	for _, r := range p.responses {
		frames = append(frames, ackhandler.Frame{Frame: &wire.PathResponseFrame{Data: r.Data}, Handler: emptyHandler{}})
	}
	p.responses = p.responses[:0]
	if p.state == mpPathValidating && p.challenges < mpMaxChallenges &&
		(p.challenges == 0 || !now.Before(p.challengeSent.Add(mpChallengeInterval))) {
		frames = append(frames, ackhandler.Frame{Frame: &wire.PathChallengeFrame{Data: p.challenge}, Handler: emptyHandler{}})
		p.challenges++
		p.challengeSent = now
	}
	// Packets with PATH_CHALLENGE and PATH_RESPONSE are padded: they validate that the path
	// carries packets of the size every path uses.
	pad := len(frames) > 0
	if p.needsProbe {
		frames = append(frames, ackhandler.Frame{Frame: &wire.PingFrame{}, Handler: emptyHandler{}})
		p.needsProbe = false
		p.lastProbe = now
	}
	if len(frames) == 0 {
		return nil
	}
	packet, buf, err := c.packer.PackPathControlPacket(pp, frames, pad, maxSize, now, c.version)
	if err != nil {
		return err
	}
	c.sendPathPacket(p, packet, buf, now)
	return nil
}

func (c *Conn) sendPathPacket(p *mpPath, packet shortHeaderPacket, buf *udp.PacketBuffer, now monotime.Time) {
	ecn := protocol.ECNUnsupported // ECN is only used on path 0
	if p.id == 0 {
		ecn = c.sentPacketHandler.ECNMode(true)
	}
	c.logShortHeaderPacket(packet, ecn, buf.Len())
	largestAcked := protocol.InvalidPacketNumber
	if packet.Ack != nil {
		largestAcked = packet.Ack.LargestAcked()
	}
	if c.firstAckElicitingPacketAfterIdleSentTime.IsZero() && (len(packet.StreamFrames) > 0 || ackhandler.HasAckElicitingFrames(packet.Frames)) {
		c.firstAckElicitingPacketAfterIdleSentTime = now
	}
	p.sph.SentPacket(now, packet.PacketNumber, largestAcked, packet.StreamFrames, packet.Frames, protocol.Encryption1RTT, ecn, packet.Length, false, false)
	if p.id == 0 {
		c.connIDManager.SentPacket()
	}
	p.lastSendTime = now
	c.mp.queueOf(p).Send(buf, 0, ecn)
}

// resetTimerMultipath sets the timer of the run loop on a multipath connection.
func (c *Conn) resetTimerMultipath() {
	deadline := c.nextIdleTimeoutTime()
	if t := c.nextKeepAliveTime(); !t.IsZero() && t.Before(deadline) {
		deadline = t
	}
	if t := c.mp.deadline(); !t.IsZero() && t.Before(deadline) {
		deadline = t
	}
	if !c.pacingDeadline.IsZero() && c.pacingDeadline.Before(deadline) {
		deadline = c.pacingDeadline
	}
	c.timer.Reset(monotime.Until(deadline))
}

// PathStats are the statistics of one path of a multipath connection.
type PathStats struct {
	// ID is the path ID; path 0 is the path of the handshake.
	ID         uint32
	LocalAddr  net.Addr
	RemoteAddr net.Addr
	// Validated says if the path completed path validation and is not abandoned.
	Validated bool
	// Failed says if the path stopped acknowledging packets, which are then sent on the other paths.
	Failed bool
	// Backup says if this endpoint or the peer marked the path as a backup path.
	Backup bool

	SmoothedRTT      time.Duration
	CongestionWindow uint64
	BytesSent        uint64
	PacketsSent      uint64
	PacketsLost      uint64
}

// PathStats returns the statistics of every path of a multipath connection that is used,
// or nil if the multipath extension is not used.
// It can be called concurrently with other connection operations.
func (c *Conn) PathStats() []PathStats {
	if !c.multipathNegotiated.Load() {
		return nil
	}
	m := c.mp
	m.mx.Lock()
	defer m.mx.Unlock()
	stats := make([]PathStats, 0, len(m.pubs))
	for _, pub := range m.pubs {
		stats = append(stats, PathStats{
			ID:               uint32(pub.id),
			LocalAddr:        pub.conn.LocalAddr(),
			RemoteAddr:       pub.conn.RemoteAddr(),
			Validated:        pub.validated.Load(),
			Failed:           pub.failed.Load(),
			Backup:           pub.backup.Load(),
			SmoothedRTT:      pub.rttStats.SmoothedRTT(),
			CongestionWindow: pub.stats.CongestionWindow.Load(),
			BytesSent:        pub.stats.BytesSent.Load(),
			PacketsSent:      pub.stats.PacketsSent.Load(),
			PacketsLost:      uint64(pub.stats.PacketsLost.Load()),
		})
	}
	return stats
}

// addOtherPathStats adds what was sent and lost on the paths other than path 0 to the statistics of path 0.
// Packets received on any path are counted on path 0 already.
func (m *multipath) addOtherPathStats(stats *ConnectionStats) {
	m.mx.Lock()
	defer m.mx.Unlock()
	for _, pub := range m.pubs {
		if pub.id == 0 {
			continue
		}
		stats.BytesSent += pub.stats.BytesSent.Load()
		stats.PacketsSent += pub.stats.PacketsSent.Load()
		stats.BytesLost += uint64(pub.stats.BytesLost.Load())
		stats.PacketsLost += uint64(pub.stats.PacketsLost.Load())
	}
}

// A pathPub holds what other goroutines read of a path: atomic counters and flags.
type pathPub struct {
	id        protocol.PathID
	conn      sendConn
	stats     *utils.ConnectionStats
	rttStats  *utils.RTTStats
	validated atomic.Bool
	failed    atomic.Bool
	backup    atomic.Bool
}

func (m *multipath) addPub(p *mpPath, conn sendConn, stats *utils.ConnectionStats) {
	p.pub = &pathPub{id: p.id, conn: conn, stats: stats, rttStats: p.rttStats}
	m.mx.Lock()
	m.pubs = append(m.pubs, p.pub)
	m.mx.Unlock()
}

// publishFlags updates the flags PathStats reports. It runs on every iteration of the run loop.
func (m *multipath) publishFlags() {
	for _, p := range m.paths {
		if p.pub == nil {
			continue
		}
		p.pub.validated.Store(p.state == mpPathActive)
		p.pub.failed.Store(p.failed)
		p.pub.backup.Store(p.backup())
	}
}
