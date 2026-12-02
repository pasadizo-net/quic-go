package quic

import (
	"cmp"
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"net"
	"slices"
	"sync"
	"sync/atomic"
	"time"

	"github.com/sagernet/quic-go/congestion"
	"github.com/sagernet/quic-go/internal/ackhandler"
	"github.com/sagernet/quic-go/internal/monotime"
	"github.com/sagernet/quic-go/internal/protocol"
	"github.com/sagernet/quic-go/internal/qerr"
	"github.com/sagernet/quic-go/internal/udp"
	"github.com/sagernet/quic-go/internal/utils"
	"github.com/sagernet/quic-go/internal/wire"
)

// This file implements the multipath extension of QUIC, RFC 10069.
// Every path has its own path ID, connection IDs in both directions, packet number space,
// acknowledgments (PATH_ACK), loss recovery, RTT estimate and congestion controller.
// Path 0 is the path of the handshake and keeps using the connection's own state for these.

// Error codes of PATH_ABANDON, RFC 10069, Section 4.2.1.
const (
	pathAbandonNoError     = 0x0
	pathAbandonApplication = 0x3e // APPLICATION_ABANDON_PATH
)

const (
	// A PATH_CHALLENGE is repeated this often, and the path is given up after this many.
	mpChallengeInterval = 500 * time.Millisecond
	mpMaxChallenges     = 6
	// A path that is potentially failed is probed with a PING at most this often.
	mpFailedProbeInterval = time.Second
	// The number of connection IDs a peer may issue for each path.
	mpMaxPeerConnIDs = 4
)

var (
	// ErrMultipathNotNegotiated is returned by OpenPath when the peer did not announce the multipath extension.
	ErrMultipathNotNegotiated = errors.New("the peer does not support multipath")
	// ErrPathAbandoned is the error of a path that was closed, by either endpoint.
	ErrPathAbandoned        = errors.New("path abandoned")
	errPathValidationFailed = errors.New("path validation failed")
)

type mpPathState uint8

const (
	// Connection IDs were issued for the path ID, but the path is not used yet.
	mpPathIdle mpPathState = iota
	// The path is used, but the peer's address on it is not validated yet.
	mpPathValidating
	mpPathActive
	// A PATH_ABANDON was sent. The path's state is kept for 3 PTOs to process late packets.
	mpPathAbandoned
)

type mpPeerConnID struct {
	seq    uint64
	connID protocol.ConnectionID
}

// mpPath is one path of a connection that uses the multipath extension.
type mpPath struct {
	id    protocol.PathID
	state mpPathState
	// failed is set when the path stopped acknowledging packets while another path works.
	// Its packets are then sent on the other paths, and it is probed until it acknowledges again.
	failed bool

	// The connection IDs this endpoint issued for the path (sequence number to ID),
	// and the ones the peer issued, ordered by sequence number. Path 0 uses the
	// connection's connIDGenerator and connIDManager instead.
	localConnIDs   map[uint64]protocol.ConnectionID
	nextLocalSeq   uint64
	peerConnIDs    []mpPeerConnID
	peerRetirePrio uint64

	// Network and recovery state, set when the path is first used. Path 0 uses the connection's.
	conn      sendConn
	sendQueue sender
	transport *Transport // the client's Transport of the path
	ownsTr    bool
	// migrated is set while a path that moved to a new address of the peer is validated again.
	migrated bool
	// addedRunner is set when opening the path registered the connection's
	// connection IDs on transport, which deleting the path then removes.
	addedRunner bool
	stopForward chan struct{}
	// queueFull is set when the scheduler found the path's send queue full;
	// the run loop is woken when it has room again.
	queueFull   atomic.Bool
	stats       *utils.ConnectionStats
	rttStats    *utils.RTTStats
	sph         ackhandler.SentPacketHandler
	rph         *ackhandler.ReceivedPacketHandler
	acks        *pathAckSource
	largestRcvd protocol.PacketNumber

	// Path validation: the PATH_CHALLENGE this endpoint sent and the PATH_RESPONSEs it owes on this path.
	challenge     [8]byte
	challengeSent monotime.Time
	challenges    int
	responses     []wire.PathResponseFrame
	needsProbe    bool // a PING has to be sent on the path

	localBackup     bool
	localStatusSeq  uint64
	peerBackup      bool
	peerStatusSeq   uint64
	peerStatusKnown bool

	lastSendTime monotime.Time
	lastProbe    monotime.Time
	deleteTime   monotime.Time // when an abandoned path is removed

	handle *MultipathPath // the client's handle of the path, nil for the server and for path 0
	pub    *pathPub
}

// usable says if the scheduler may send data on the path.
func (p *mpPath) usable() bool { return p.state == mpPathActive && !p.failed }

func (p *mpPath) backup() bool { return p.localBackup || (p.peerStatusKnown && p.peerBackup) }

// mpOpenRequest is a request of the application to open a path, served on the run loop.
type mpOpenRequest struct {
	tr     *Transport
	ownsTr bool
	opts   PathOptions
	handle *MultipathPath
	result chan error // receives nil once the path is used, or the reason it was not opened
}

// multipath is the state of the multipath extension of a connection.
// Everything except the requests is only accessed on the connection's run loop.
type multipath struct {
	c     *Conn
	paths map[protocol.PathID]*mpPath
	order []*mpPath // the paths of the map, ordered by path ID

	localMaxPathID protocol.PathID // the limit this endpoint announced
	peerMaxPathID  protocol.PathID // the limit the peer announced
	sentBlocked    protocol.PathID // the limit of the last PATHS_BLOCKED, to send it only once per limit
	inUse          bool            // a path other than path 0 was used: the multipath send loop runs
	// abandoned holds the IDs of the deleted paths: path IDs are part of the nonce and never reused.
	abandoned map[protocol.PathID]struct{}

	mx         sync.Mutex
	opens      []*mpOpenRequest
	statusReqs map[*MultipathPath]bool // requested backup status per path
	closeReqs  []*MultipathPath
	newCC      func() congestion.CongestionControl
	closed     bool
	// pubs is what PathStats and ConnectionStats read of the paths that are used.
	pubs []*pathPub
}

func newMultipath(c *Conn, localMax, peerMax protocol.PathID) *multipath {
	m := &multipath{
		c:              c,
		paths:          make(map[protocol.PathID]*mpPath),
		localMaxPathID: localMax,
		peerMaxPathID:  peerMax,
		statusReqs:     make(map[*MultipathPath]bool),
		abandoned:      make(map[protocol.PathID]struct{}),
	}
	m.addPath(&mpPath{
		id:          0,
		state:       mpPathActive,
		rttStats:    c.rttStats,
		sph:         c.sentPacketHandler,
		rph:         &c.receivedPacketHandler,
		acks:        &pathAckSource{rph: &c.receivedPacketHandler, id: 0},
		largestRcvd: protocol.InvalidPacketNumber,
	})
	m.addPub(m.paths[0], c.conn, &c.connStats)
	return m
}

// addPath adds a path to the map and to the ordered list.
func (m *multipath) addPath(p *mpPath) {
	m.paths[p.id] = p
	i, _ := slices.BinarySearchFunc(m.order, p.id, func(o *mpPath, id protocol.PathID) int { return cmp.Compare(o.id, id) })
	m.order = slices.Insert(m.order, i, p)
}

// sorted returns the paths in the order of their IDs.
// The slice must not be kept, it changes when a path is added or deleted.
func (m *multipath) sorted() []*mpPath { return m.order }

func (m *multipath) maxUsablePathID() protocol.PathID { return min(m.localMaxPathID, m.peerMaxPathID) }

// issueConnIDs issues a connection ID for every path ID that both endpoints allow
// and that has none yet, RFC 10069, Section 3.2.1.
func (m *multipath) issueConnIDs() error {
	for id := protocol.PathID(1); id <= m.maxUsablePathID(); id++ {
		if _, ok := m.paths[id]; ok {
			continue
		}
		if m.retired(id) {
			continue
		}
		p := &mpPath{id: id, localConnIDs: make(map[uint64]protocol.ConnectionID), largestRcvd: protocol.InvalidPacketNumber}
		m.addPath(p)
		if err := m.issueConnID(p); err != nil {
			return err
		}
	}
	return nil
}

// retired says if the path ID was used and abandoned already: path IDs are never reused.
func (m *multipath) retired(id protocol.PathID) bool {
	_, ok := m.abandoned[id]
	return ok
}

func (m *multipath) issueConnID(p *mpPath) error {
	connID, token, err := m.c.connIDGenerator.NewPathConnID(p.id)
	if err != nil {
		return err
	}
	seq := p.nextLocalSeq
	p.nextLocalSeq++
	p.localConnIDs[seq] = connID
	m.c.queueControlFrame(&wire.PathNewConnectionIDFrame{
		PathID:              p.id,
		SequenceNumber:      seq,
		ConnectionID:        connID,
		StatelessResetToken: token,
	})
	return nil
}

func (m *multipath) peerConnID(p *mpPath) (protocol.ConnectionID, bool) {
	if p.id == 0 {
		return m.c.connIDManager.Get(), true
	}
	if len(p.peerConnIDs) == 0 {
		return protocol.ConnectionID{}, false
	}
	return p.peerConnIDs[0].connID, true
}

func (m *multipath) checkPathID(id protocol.PathID) error {
	if id > m.localMaxPathID {
		return &qerr.TransportError{
			ErrorCode:    qerr.ProtocolViolation,
			ErrorMessage: fmt.Sprintf("path ID %d above the maximum %d", id, m.localMaxPathID),
		}
	}
	return nil
}

// handleFrame handles the frames of the multipath extension except PATH_ACK.
func (m *multipath) handleFrame(f wire.Frame, destConnID protocol.ConnectionID, rcvTime monotime.Time) error {
	c := m.c
	switch frame := f.(type) {
	case *wire.PathNewConnectionIDFrame:
		if err := m.checkPathID(frame.PathID); err != nil {
			return err
		}
		if frame.PathID == 0 {
			return c.connIDManager.Add(&wire.NewConnectionIDFrame{
				SequenceNumber:      frame.SequenceNumber,
				RetirePriorTo:       frame.RetirePriorTo,
				ConnectionID:        frame.ConnectionID,
				StatelessResetToken: frame.StatelessResetToken,
			})
		}
		return m.addPeerConnID(frame)
	case *wire.PathRetireConnectionIDFrame:
		if err := m.checkPathID(frame.PathID); err != nil {
			return err
		}
		if frame.PathID == 0 {
			return c.connIDGenerator.Retire(frame.SequenceNumber, destConnID, rcvTime.Add(3*c.rttStats.PTO(false)))
		}
		return m.retireLocalConnID(frame, destConnID, rcvTime)
	case *wire.PathAbandonFrame:
		if err := m.checkPathID(frame.PathID); err != nil {
			return err
		}
		p, ok := m.paths[frame.PathID]
		if !ok {
			return nil
		}
		c.logger.Debugf("Peer abandoned path %d (error code %#x)", p.id, frame.ErrorCode)
		m.abandon(p, pathAbandonNoError, rcvTime)
		return m.checkOpenPaths()
	case *wire.PathStatusFrame:
		if err := m.checkPathID(frame.PathID); err != nil {
			return err
		}
		p, ok := m.paths[frame.PathID]
		if !ok || (p.peerStatusKnown && frame.SequenceNumber <= p.peerStatusSeq) {
			return nil
		}
		p.peerStatusKnown = true
		p.peerStatusSeq = frame.SequenceNumber
		p.peerBackup = frame.Backup
		return nil
	case *wire.MaxPathIDFrame:
		if frame.MaximumPathID <= m.peerMaxPathID {
			return nil
		}
		m.peerMaxPathID = frame.MaximumPathID
		return m.issueConnIDs()
	case *wire.PathsBlockedFrame:
		if frame.MaximumPathID > m.localMaxPathID {
			return &qerr.TransportError{ErrorCode: qerr.ProtocolViolation, ErrorMessage: "PATHS_BLOCKED above the maximum path ID"}
		}
		return nil
	case *wire.PathCIDsBlockedFrame:
		if err := m.checkPathID(frame.PathID); err != nil {
			return err
		}
		if p, ok := m.paths[frame.PathID]; ok && frame.PathID != 0 && frame.NextSequenceNumber > p.nextLocalSeq {
			return &qerr.TransportError{ErrorCode: qerr.ProtocolViolation, ErrorMessage: "PATH_CIDS_BLOCKED with a sequence number never issued"}
		}
		return nil
	default:
		return fmt.Errorf("unexpected multipath frame: %T", f)
	}
}

func (m *multipath) addPeerConnID(f *wire.PathNewConnectionIDFrame) error {
	p, ok := m.paths[f.PathID]
	if !ok {
		if m.retired(f.PathID) {
			return nil // RFC 10069, Section 4: frames of abandoned paths are ignored
		}
		// The peer issued a connection ID for a path ID this endpoint has no connection ID for yet.
		p = &mpPath{id: f.PathID, localConnIDs: make(map[uint64]protocol.ConnectionID), largestRcvd: protocol.InvalidPacketNumber}
		m.addPath(p)
		if err := m.issueConnID(p); err != nil {
			return err
		}
	}
	if p.state == mpPathAbandoned {
		return nil
	}
	if f.SequenceNumber < p.peerRetirePrio {
		m.c.queueControlFrame(&wire.PathRetireConnectionIDFrame{PathID: f.PathID, SequenceNumber: f.SequenceNumber})
		return nil
	}
	for _, c := range p.peerConnIDs {
		if c.seq == f.SequenceNumber {
			if c.connID != f.ConnectionID {
				return &qerr.TransportError{ErrorCode: qerr.ProtocolViolation, ErrorMessage: "received conflicting connection IDs for the same sequence number"}
			}
			return nil
		}
	}
	p.peerConnIDs = append(p.peerConnIDs, mpPeerConnID{seq: f.SequenceNumber, connID: f.ConnectionID})
	slices.SortFunc(p.peerConnIDs, func(a, b mpPeerConnID) int { return cmp.Compare(a.seq, b.seq) })
	if f.RetirePriorTo > p.peerRetirePrio {
		p.peerRetirePrio = f.RetirePriorTo
		kept := p.peerConnIDs[:0]
		for _, c := range p.peerConnIDs {
			if c.seq < f.RetirePriorTo {
				m.c.queueControlFrame(&wire.PathRetireConnectionIDFrame{PathID: f.PathID, SequenceNumber: c.seq})
				continue
			}
			kept = append(kept, c)
		}
		p.peerConnIDs = kept
	}
	if len(p.peerConnIDs) > mpMaxPeerConnIDs {
		return &qerr.TransportError{ErrorCode: qerr.ConnectionIDLimitError, ErrorMessage: fmt.Sprintf("too many connection IDs for path %d", f.PathID)}
	}
	m.c.scheduleSending() // an open request might be waiting for this connection ID
	return nil
}

func (m *multipath) retireLocalConnID(f *wire.PathRetireConnectionIDFrame, destConnID protocol.ConnectionID, rcvTime monotime.Time) error {
	p, ok := m.paths[f.PathID]
	if !ok {
		return nil
	}
	if f.SequenceNumber >= p.nextLocalSeq {
		return &qerr.TransportError{ErrorCode: qerr.ProtocolViolation, ErrorMessage: fmt.Sprintf("retired connection ID %d of path %d, which was never issued", f.SequenceNumber, f.PathID)}
	}
	connID, ok := p.localConnIDs[f.SequenceNumber]
	if !ok {
		return nil
	}
	if connID == destConnID {
		return &qerr.TransportError{ErrorCode: qerr.ProtocolViolation, ErrorMessage: "retired the connection ID the packet was sent to"}
	}
	delete(p.localConnIDs, f.SequenceNumber)
	m.c.connIDGenerator.RetirePathConnID(connID, rcvTime.Add(3*m.ptoOf(p)))
	if p.state == mpPathAbandoned {
		return nil
	}
	return m.issueConnID(p)
}

func (m *multipath) ptoOf(p *mpPath) time.Duration {
	if p.rttStats == nil {
		return m.c.rttStats.PTO(true)
	}
	return p.rttStats.PTO(true)
}

// largestPTO is the largest PTO among the paths, RFC 10069, Sections 2.5 and 2.6.
func (m *multipath) largestPTO() time.Duration {
	var pto time.Duration
	for _, p := range m.paths {
		if p.rttStats != nil {
			pto = max(pto, p.rttStats.PTO(true))
		}
	}
	return pto
}

// openLocked opens a path for sending: on the client for an OpenPath request,
// on the server when the first packet arrives on it.
func (m *multipath) open(p *mpPath, conn sendConn, cc congestion.CongestionControl, now monotime.Time) {
	c := m.c
	p.conn = conn
	p.sendQueue = newSendQueue(conn)
	setLossOnWriteError(p.sendQueue)
	p.stats = &utils.ConnectionStats{}
	p.rttStats = utils.NewRTTStats()
	p.rttStats.SetInitialRTT(c.rttStats.SmoothedRTT())
	if params := c.peerParams.Load(); params != nil {
		p.rttStats.SetMaxAckDelay(params.MaxAckDelay)
	}
	p.rph = ackhandler.NewReceivedPacketHandler(c.logger)
	p.acks = &pathAckSource{rph: p.rph, id: p.id}
	p.sph = ackhandler.NewSentPacketHandler(
		0,
		c.config.initialPacketSize(),
		p.rttStats,
		p.stats,
		// RFC 10069, Section 3.1: a server sends at most three times the bytes it
		// received on a path until the path is validated. The client opened the
		// path, so its own limit does not apply.
		c.perspective == protocol.PerspectiveClient,
		false, // ECN is only used on path 0
		p.rph.IgnorePacketsBelow,
		c.perspective,
		false,
		nil,
		c.logger,
	)
	p.sph.DropPackets(protocol.EncryptionInitial, now)
	p.sph.DropPackets(protocol.EncryptionHandshake, now)
	if cc == nil {
		m.mx.Lock()
		if m.newCC != nil {
			cc = m.newCC()
		}
		m.mx.Unlock()
	}
	if cc != nil {
		p.sph.SetCongestionControl(cc)
	}
	m.addPub(p, conn, p.stats)
	p.state = mpPathValidating
	m.newPathChallenge(p)
	p.stopForward = make(chan struct{})
	go func() {
		if err := p.sendQueue.Run(); err != nil {
			c.logger.Debugf("Send queue of path %d failed: %s", p.id, err)
		}
	}()
	m.forwardAvailable(p, p.stopForward)
	m.startUsing()
}

// startUsing switches the connection to the multipath send loop.
func (m *multipath) startUsing() {
	if m.inUse {
		return
	}
	m.inUse = true
	setLossOnWriteError(m.queueOf(m.paths[0]))
	m.forwardAvailable(m.paths[0], nil)
}

// setLossOnWriteError makes a write error on a path's socket a packet loss, so that
// one failing path does not close a connection that has other paths.
func setLossOnWriteError(q sender) {
	if sq, ok := q.(*sendQueue); ok {
		sq.lossOnWriteError.Store(true)
	}
}

// forwardAvailable wakes the run loop when a send queue that was full has room again.
// The single-path send loop waits on the queue of path 0 itself; the multipath one
// keeps sending on the other paths while a queue is full.
func (m *multipath) forwardAvailable(p *mpPath, stop chan struct{}) {
	c := m.c
	q := m.queueOf(p)
	go func() {
		for {
			select {
			case <-q.Available():
				if p.queueFull.Swap(false) {
					c.scheduleSending()
				}
			case <-stop:
				return
			case <-c.ctx.Done():
				return
			}
		}
	}()
}

func (m *multipath) newPathChallenge(p *mpPath) {
	_, _ = rand.Read(p.challenge[:])
	p.challenges = 0
	p.challengeSent = 0
}

func (m *multipath) handlePathResponse(f *wire.PathResponseFrame, now monotime.Time) bool {
	for _, p := range m.paths {
		if p.state != mpPathValidating || p.challenges == 0 || p.challenge != f.Data {
			continue
		}
		p.state = mpPathActive
		p.sph.SetPeerAddressValidated()
		if p.migrated {
			// RFC 10069, Section 3.1.2: the new address has a new RTT and capacity.
			p.migrated = false
			p.sph.MigratedPath(now, m.c.config.initialPacketSize())
			m.mx.Lock()
			newCC := m.newCC
			m.mx.Unlock()
			if newCC != nil {
				p.sph.SetCongestionControl(newCC())
			}
		}
		m.c.logger.Debugf("Path %d validated", p.id)
		if p.handle != nil {
			p.handle.setValidated()
		}
		return true
	}
	return false
}

// handlePathAck processes a PATH_ACK for a path other than path 0.
func (m *multipath) handlePathAck(f *wire.AckFrame, rcvTime monotime.Time) error {
	if err := m.checkPathID(f.PathID); err != nil {
		return err
	}
	p, ok := m.paths[f.PathID]
	if !ok || p.sph == nil {
		return nil // RFC 10069, Section 3.4.3: PATH_ACKs of abandoned paths are ignored
	}
	newlyAcked, err := p.sph.ReceivedAck(f, protocol.Encryption1RTT, rcvTime)
	if err != nil {
		return err
	}
	if newlyAcked {
		m.acked(p)
	}
	return nil
}

// acked records that a path acknowledged a new packet: a potentially failed path works again.
// Repeated acknowledgments of old packets do not count, they only show that the reverse direction works.
func (m *multipath) acked(p *mpPath) {
	if p == nil {
		return // path 0 was abandoned
	}
	if p.failed {
		p.failed = false
		m.c.logger.Debugf("Path %d acknowledges packets again", p.id)
	}
}

// abandon closes a path, RFC 10069, Section 3.4.
func (m *multipath) abandon(p *mpPath, errorCode uint64, now monotime.Time) {
	if p.state == mpPathAbandoned {
		return
	}
	wasUsed := p.sph != nil
	p.state = mpPathAbandoned
	m.c.queueControlFrame(&wire.PathAbandonFrame{PathID: p.id, ErrorCode: errorCode})
	p.peerConnIDs = nil
	p.responses = nil
	if wasUsed {
		p.sph.RequeueOutstanding(now)
	}
	p.deleteTime = now.Add(3 * m.largestPTO())
	if p.handle != nil {
		p.handle.setClosed(ErrPathAbandoned)
	}
	m.c.scheduleSending()
}

// checkOpenPaths closes the connection when no path is left to send on.
func (m *multipath) checkOpenPaths() error {
	for _, p := range m.paths {
		if p.state == mpPathActive || p.state == mpPathValidating {
			return nil
		}
	}
	return &qerr.TransportError{ErrorCode: qerr.NoError, ErrorMessage: "all paths were abandoned"}
}

// deletePath removes the state of an abandoned path and lets the peer use another path ID instead.
func (m *multipath) deletePath(p *mpPath, now monotime.Time) error {
	c := m.c
	delete(m.paths, p.id)
	m.order = slices.DeleteFunc(m.order, func(o *mpPath) bool { return o == p })
	m.abandoned[p.id] = struct{}{}
	m.mx.Lock()
	m.pubs = slices.DeleteFunc(m.pubs, func(pub *pathPub) bool { return pub == p.pub })
	m.mx.Unlock()
	if p.id == 0 {
		return nil
	}
	for _, connID := range p.localConnIDs {
		c.connIDGenerator.RetirePathConnID(connID, now)
	}
	m.stopPath(p, true)
	m.localMaxPathID++
	c.queueControlFrame(&wire.MaxPathIDFrame{MaximumPathID: m.localMaxPathID})
	return m.issueConnIDs()
}

// stopPath stops a path's send queue and closes its Transport if the path owns it.
// When the path is deleted while the connection lives, unregister removes the
// connection's connection IDs from the Transport first; when the connection
// closed, they were already replaced with the closed connection's handlers.
func (m *multipath) stopPath(p *mpPath, unregister bool) {
	m.stopQueue(p)
	if p.transport == nil {
		return
	}
	// The connection's connection IDs leave the Transport first: closing an owned
	// Transport destroys every connection still registered on it, and this
	// connection's destroy waits for the run loop, which is the caller.
	if unregister && p.addedRunner {
		m.c.connIDGenerator.RemoveConnRunner((*packetHandlerMap)(p.transport))
		p.addedRunner = false
	}
	if p.ownsTr {
		p.transport.Close()
	}
	p.transport = nil
}

// closeQueues stops the send queues of the paths when the connection closes,
// before the CONNECTION_CLOSE is written on the paths directly.
func (m *multipath) closeQueues() {
	for _, p := range m.paths {
		if p.id != 0 {
			m.stopQueue(p)
		}
	}
}

func (m *multipath) stopQueue(p *mpPath) {
	if p.stopForward != nil {
		close(p.stopForward)
		p.stopForward = nil
	}
	if p.sendQueue != nil {
		p.sendQueue.Close()
		p.sendQueue = nil
	}
}

// close stops the Transports of the paths after the connection closed.
func (m *multipath) close() {
	for _, p := range m.paths {
		if p.id != 0 {
			m.stopPath(p, false)
		}
		if p.handle != nil {
			p.handle.setClosed(ErrPathAbandoned)
		}
	}
	m.mx.Lock()
	m.closed = true
	opens := m.opens
	m.opens = nil
	m.mx.Unlock()
	for _, r := range opens {
		m.failOpen(r, net.ErrClosed)
	}
}

// writeConnectionClose sends the CONNECTION_CLOSE on every other path as well (RFC 10069, Section 2.6),
// in case path 0 is the path that broke.
func (m *multipath) writeConnectionClose(b []byte) {
	for _, p := range m.paths {
		if p.id != 0 && p.conn != nil && p.state != mpPathAbandoned {
			_ = p.conn.Write(b, 0, protocol.ECNUnsupported)
		}
	}
}

// processRequests serves the requests of the application: opening paths, their status and closing them.
func (m *multipath) processRequests(now monotime.Time) {
	m.mx.Lock()
	if len(m.opens) == 0 && len(m.statusReqs) == 0 && len(m.closeReqs) == 0 {
		m.mx.Unlock()
		return
	}
	opens := m.opens
	m.opens = nil
	statusReqs := m.statusReqs
	m.statusReqs = make(map[*MultipathPath]bool)
	closeReqs := m.closeReqs
	m.closeReqs = nil
	m.mx.Unlock()

	var pending []*mpOpenRequest
	for _, r := range opens {
		if r.handle.isClosed() {
			m.failOpen(r, ErrPathAbandoned)
			continue
		}
		if !m.c.handshakeConfirmed {
			pending = append(pending, r)
			continue
		}
		if err := m.openRequested(r, now); err != nil {
			if errors.Is(err, errNoPathID) {
				pending = append(pending, r)
				continue
			}
			m.failOpen(r, err)
		}
	}
	if len(pending) > 0 {
		m.mx.Lock()
		m.opens = append(pending, m.opens...)
		m.mx.Unlock()
	}
	for h, backup := range statusReqs {
		p := m.pathOf(h)
		if p == nil || p.state == mpPathAbandoned || p.localBackup == backup {
			continue
		}
		p.localBackup = backup
		p.localStatusSeq++
		m.c.queueControlFrame(&wire.PathStatusFrame{PathID: p.id, SequenceNumber: p.localStatusSeq, Backup: backup})
	}
	for _, h := range closeReqs {
		if p := m.pathOf(h); p != nil {
			m.abandon(p, pathAbandonApplication, now)
		}
	}
}

func (m *multipath) pathOf(h *MultipathPath) *mpPath {
	for _, p := range m.paths {
		if p.handle == h {
			return p
		}
	}
	return nil
}

// failOpen reports that a path could not be opened. A Transport created for it is closed.
func (m *multipath) failOpen(r *mpOpenRequest, err error) {
	if r.ownsTr {
		r.tr.Close()
	}
	r.handle.setClosed(err)
	r.result <- err
}

var errNoPathID = errors.New("no path ID with connection IDs available")

// allPathIDsUsed says if every path ID the peer allows is used or was abandoned.
func (m *multipath) allPathIDsUsed() bool {
	for id := protocol.PathID(1); id <= m.peerMaxPathID; id++ {
		if m.retired(id) {
			continue
		}
		if p, ok := m.paths[id]; !ok || p.state == mpPathIdle {
			return false
		}
	}
	return true
}

func (m *multipath) openRequested(r *mpOpenRequest, now monotime.Time) error {
	c := m.c
	var p *mpPath
	for _, cand := range m.sorted() {
		if cand.id != 0 && cand.state == mpPathIdle && len(cand.peerConnIDs) > 0 && len(cand.localConnIDs) > 0 {
			p = cand
			break
		}
	}
	if p == nil {
		if limit := m.peerMaxPathID; m.allPathIDsUsed() && m.sentBlocked != limit {
			m.sentBlocked = limit
			c.queueControlFrame(&wire.PathsBlockedFrame{MaximumPathID: limit})
		}
		return errNoPathID
	}
	if err := r.tr.init(false); err != nil {
		return err
	}
	if r.tr.connIDLen != c.srcConnIDLen {
		return fmt.Errorf("the Transport uses %d byte connection IDs, the connection %d", r.tr.connIDLen, c.srcConnIDLen)
	}
	p.addedRunner = c.connIDGenerator.AddConnRunner((*packetHandlerMap)(r.tr), &pathReceiver{Conn: c, id: pathID(p.id)})
	p.transport = r.tr
	p.ownsTr = r.ownsTr
	p.handle = r.handle
	p.localBackup = r.opts.Backup
	r.handle.id = p.id
	m.open(p, newSendConn(r.tr.conn, c.conn.RemoteAddr(), udp.PacketInfo{}, c.logger), r.opts.CongestionControl, now)
	if r.opts.Backup {
		p.localStatusSeq++
		c.queueControlFrame(&wire.PathStatusFrame{PathID: p.id, SequenceNumber: p.localStatusSeq, Backup: true})
	}
	r.result <- nil
	return nil
}

// openOnServer starts to use a path the client sent the first packet on.
func (m *multipath) openOnServer(p *mpPath, rp receivedPacket) error {
	sc, ok := m.c.conn.(*sconn)
	if !ok {
		return errors.New("multipath: the connection's sendConn is not a socket")
	}
	m.open(p, newSendConn(sc.Conn, rp.remoteAddr, rp.info, m.c.logger), nil, rp.rcvTime)
	return nil
}

// onTimers runs the timers of the paths: validation, probes of failed paths,
// keep-alives of idle paths and the removal of abandoned paths.
func (m *multipath) onTimers(now monotime.Time) error {
	c := m.c
	defer m.publishFlags()
	for _, p := range slices.Clone(m.sorted()) {
		if p.id != 0 && p.sph != nil && p.state != mpPathAbandoned {
			if t := p.sph.GetLossDetectionTimeout(); !t.IsZero() && !t.After(now) {
				if err := p.sph.OnLossDetectionTimeout(now); err != nil {
					return err
				}
			}
		}
		switch p.state {
		case mpPathValidating:
			if p.challenges > 0 && !now.Before(p.challengeSent.Add(mpChallengeInterval)) {
				if p.challenges >= mpMaxChallenges {
					c.logger.Debugf("Path %d failed validation", p.id)
					if p.handle != nil {
						p.handle.setClosed(errPathValidationFailed)
					}
					m.abandon(p, pathAbandonNoError, now)
					continue
				}
			}
		case mpPathActive:
			if p.failed && now.Sub(p.lastProbe) >= mpFailedProbeInterval {
				p.needsProbe = true
			}
			if ka := c.config.KeepAlivePeriod; ka > 0 && !p.failed && now.Sub(p.lastSendTime) >= ka {
				p.needsProbe = true
			}
		case mpPathAbandoned:
			if !now.Before(p.deleteTime) {
				if err := m.deletePath(p, now); err != nil {
					return err
				}
			}
		}
	}
	return nil
}

// deadline is the earliest time a timer of a path expires.
func (m *multipath) deadline() monotime.Time {
	var deadline monotime.Time
	earlier := func(t monotime.Time) {
		if !t.IsZero() && (deadline.IsZero() || t.Before(deadline)) {
			deadline = t
		}
	}
	for _, p := range m.paths {
		if p.rph != nil {
			earlier(p.rph.GetAlarmTimeout())
		}
		if p.sph != nil && p.state != mpPathAbandoned {
			earlier(p.sph.GetLossDetectionTimeout())
		}
		switch p.state {
		case mpPathValidating:
			if p.challenges > 0 {
				earlier(p.challengeSent.Add(mpChallengeInterval))
			}
		case mpPathActive:
			if p.failed {
				earlier(p.lastProbe.Add(mpFailedProbeInterval))
			} else if ka := m.c.config.KeepAlivePeriod; ka > 0 {
				earlier(p.lastSendTime.Add(ka))
			}
		case mpPathAbandoned:
			earlier(p.deleteTime)
		}
	}
	return deadline
}

func (m *multipath) packPath(p *mpPath) (*packPath, bool) {
	connID, ok := m.peerConnID(p)
	if !ok {
		return nil, false
	}
	return &packPath{id: p.id, connID: connID, pn: p.sph, acks: p.acks}, true
}

func (m *multipath) queueOf(p *mpPath) sender {
	if p.id == 0 {
		return m.c.sendQueue
	}
	return p.sendQueue
}

// canSend says if a packet can be sent on the path at all.
func (m *multipath) canSend(p *mpPath) bool {
	if p.state != mpPathValidating && p.state != mpPathActive {
		return false
	}
	if p.id != 0 && p.sph == nil {
		return false
	}
	return !m.queueIsFull(p)
}

// queueIsFull says if the path's send queue is full, and asks to be woken when it has room.
func (m *multipath) queueIsFull(p *mpPath) bool {
	if m.queueOf(p).WouldBlock() {
		p.queueFull.Store(true)
		return true
	}
	return false
}

// pickPath is the packet scheduler: it returns the path to send the next data packet on,
// RFC 10069, Section 5.5. Paths are used in tiers: the paths marked available by both
// endpoints first, the backup paths only when no available path works, and paths that
// stopped acknowledging only when no other path works. Within a tier, the path with the
// lowest smoothed RTT that congestion control and pacing allow to send on is used, so the
// tier's paths are aggregated when the fastest one is limited.
// pacingDeadline is the earliest time a path of the tier may send again, if none may send now.
func (m *multipath) pickPath(now monotime.Time) (_ *mpPath, pacingDeadline monotime.Time) {
	var (
		exists [3]bool
		best   [3]*mpPath
		pacing [3]monotime.Time
	)
	for _, p := range m.order {
		if p.state != mpPathActive {
			continue
		}
		tier := 0
		switch {
		case p.failed:
			tier = 2
		case p.backup():
			tier = 1
		}
		exists[tier] = true
		if m.queueIsFull(p) {
			continue
		}
		switch p.sph.SendMode(now) {
		case ackhandler.SendAny:
			if b := best[tier]; b == nil || p.rttStats.SmoothedRTT() < b.rttStats.SmoothedRTT() {
				best[tier] = p
			}
		case ackhandler.SendPacingLimited:
			if t := p.sph.TimeUntilSend(); pacing[tier].IsZero() || t.Before(pacing[tier]) {
				pacing[tier] = t
			}
		}
	}
	for tier := range exists {
		if exists[tier] {
			return best[tier], pacing[tier]
		}
	}
	return nil, 0
}

// hasOtherUsablePath says if a path other than p can take its packets.
func (m *multipath) hasOtherUsablePath(p *mpPath) bool {
	for _, o := range m.paths {
		if o != p && o.usable() {
			return true
		}
	}
	return false
}

// A MultipathPath is a path of a connection that uses the multipath extension (RFC 10069),
// opened by the client with [Conn.OpenPath].
type MultipathPath struct {
	conn *Conn
	id   protocol.PathID

	mx        sync.Mutex
	validated chan struct{}
	done      chan struct{}
	err       error
}

func newPathHandle(c *Conn) *MultipathPath {
	return &MultipathPath{conn: c, validated: make(chan struct{}), done: make(chan struct{})}
}

func (p *MultipathPath) setValidated() {
	p.mx.Lock()
	defer p.mx.Unlock()
	select {
	case <-p.validated:
	default:
		close(p.validated)
	}
}

func (p *MultipathPath) setClosed(err error) {
	p.mx.Lock()
	defer p.mx.Unlock()
	select {
	case <-p.done:
	default:
		p.err = err
		close(p.done)
	}
}

func (p *MultipathPath) isClosed() bool {
	select {
	case <-p.done:
		return true
	default:
		return false
	}
}

// ID returns the path ID. It is valid once OpenPath returned.
func (p *MultipathPath) ID() uint32 { return uint32(p.id) }

// Done is closed when the path is closed, by either endpoint, or when the connection closes.
func (p *MultipathPath) Done() <-chan struct{} { return p.done }

// Err returns why the path was closed, once Done is closed.
func (p *MultipathPath) Err() error {
	p.mx.Lock()
	defer p.mx.Unlock()
	return p.err
}

// SetBackup marks the path as a backup path (PATH_STATUS_BACKUP) or as available
// (PATH_STATUS_AVAILABLE). Neither endpoint sends on a backup path while an available path works.
func (p *MultipathPath) SetBackup(backup bool) {
	m := p.conn.mp
	m.mx.Lock()
	m.statusReqs[p] = backup
	m.mx.Unlock()
	p.conn.scheduleSending()
}

// Close abandons the path (PATH_ABANDON). The path's packets in flight are sent on the other paths.
func (p *MultipathPath) Close() error {
	if p.isClosed() {
		return nil
	}
	m := p.conn.mp
	m.mx.Lock()
	m.closeReqs = append(m.closeReqs, p)
	m.mx.Unlock()
	p.setClosed(ErrPathAbandoned)
	p.conn.scheduleSending()
	return nil
}

// PathOptions are the options of a path the client opens.
type PathOptions struct {
	// Backup marks the path as a backup path (PATH_STATUS_BACKUP): neither endpoint
	// sends on it while another path works.
	Backup bool
	// CongestionControl is the congestion controller of the path. If nil, the one
	// SetPathCongestionControl creates is used, else quic-go's own.
	CongestionControl congestion.CongestionControl
	// PacketCodec is the [Transport.PacketCodec] of the Transport that
	// OpenPathConn makes for the socket. Give it the codec of the connection's
	// first path when the server decodes every datagram with it. OpenPath
	// ignores it: its Transport has its own.
	PacketCodec PacketCodec
}

// OpenPath opens a path of the multipath extension (RFC 10069) on the Transport, which
// sends to the connection's remote address. It returns once the server validated the
// path, or with an error. opts may be nil.
// Only the client opens paths, and only after the handshake completed.
func (c *Conn) OpenPath(ctx context.Context, t *Transport, opts *PathOptions) (*MultipathPath, error) {
	return c.openPath(ctx, t, false, opts)
}

// OpenPathConn opens a path of the multipath extension on a connected UDP socket, such as one
// bound to another network interface. The socket belongs to the connection from then on:
// it is closed with the path, or right away if the path cannot be opened.
func (c *Conn) OpenPathConn(ctx context.Context, conn net.Conn, opts *PathOptions) (*MultipathPath, error) {
	if err := c.waitForMultipath(ctx); err != nil {
		if conn != nil {
			conn.Close()
		}
		return nil, err
	}
	t := &Transport{
		Conn:               udp.WrapConnected(conn),
		ConnectionIDLength: c.srcConnIDLen,
		isSingleUse:        true,
		createdConn:        true,
	}
	if opts != nil {
		t.PacketCodec = opts.PacketCodec
	}
	return c.openPath(ctx, t, true, opts)
}

// waitForMultipath waits for the handshake to complete and checks that both endpoints announced multipath.
func (c *Conn) waitForMultipath(ctx context.Context) error {
	if c.perspective == protocol.PerspectiveServer {
		return errors.New("only the client opens paths")
	}
	select {
	case <-c.handshakeCompleteChan:
	case <-c.ctx.Done():
		return context.Cause(c.ctx)
	case <-ctx.Done():
		return context.Cause(ctx)
	}
	if c.mp == nil {
		return ErrMultipathNotNegotiated
	}
	return nil
}

func (c *Conn) openPath(ctx context.Context, t *Transport, ownsTr bool, opts *PathOptions) (*MultipathPath, error) {
	if err := c.waitForMultipath(ctx); err != nil {
		if ownsTr {
			t.Close()
		}
		return nil, err
	}
	handle := newPathHandle(c)
	r := &mpOpenRequest{tr: t, ownsTr: ownsTr, handle: handle, result: make(chan error, 1)}
	if opts != nil {
		r.opts = *opts
	}
	m := c.mp
	m.mx.Lock()
	if m.closed {
		m.mx.Unlock()
		return nil, net.ErrClosed
	}
	m.opens = append(m.opens, r)
	m.mx.Unlock()
	c.scheduleSending()

	// On failure, the run loop closes a Transport created for the path.
	select {
	case err := <-r.result:
		if err != nil {
			return nil, err
		}
	case <-ctx.Done():
		handle.Close()
		return nil, context.Cause(ctx)
	case <-c.ctx.Done():
		return nil, context.Cause(c.ctx)
	}
	select {
	case <-handle.validated:
		return handle, nil
	case <-handle.done:
		return nil, handle.Err()
	case <-ctx.Done():
		handle.Close()
		return nil, context.Cause(ctx)
	case <-c.ctx.Done():
		return nil, context.Cause(c.ctx)
	}
}

// SetPathCongestionControl sets a function that creates the congestion controller of each
// path the connection opens later, as SetCongestionControl sets the one of path 0.
// On the client, PathOptions.CongestionControl takes precedence.
func (c *Conn) SetPathCongestionControl(newCC func() congestion.CongestionControl) {
	if c.mp == nil {
		return
	}
	c.mp.mx.Lock()
	c.mp.newCC = newCC
	c.mp.mx.Unlock()
}
