package quic

import (
	"fmt"

	"github.com/sagernet/quic-go/internal/ackhandler"
	"github.com/sagernet/quic-go/internal/handshake"
	"github.com/sagernet/quic-go/internal/monotime"
	"github.com/sagernet/quic-go/internal/protocol"
	"github.com/sagernet/quic-go/internal/udp"
	"github.com/sagernet/quic-go/internal/wire"
)

// A packPath is the path of the multipath extension (RFC 10069) that a 1-RTT packet is packed for:
// every path has its own connection IDs, packet number space and acknowledgments.
type packPath struct {
	id     protocol.PathID
	connID protocol.ConnectionID
	pn     packetNumberManager
	acks   ackFrameSource
}

// A pathAckSource makes the acknowledgments of a path PATH_ACK frames.
type pathAckSource struct {
	rph *ackhandler.ReceivedPacketHandler
	id  protocol.PathID
}

func (s *pathAckSource) GetAckFrame(encLevel protocol.EncryptionLevel, now monotime.Time, onlyIfQueued bool) *wire.AckFrame {
	f := s.rph.GetAckFrame(encLevel, now, onlyIfQueued)
	if f != nil {
		f.IsPathAck = true
		f.PathID = s.id
	}
	return f
}

func (p *packetPacker) getPathSealer() (handshake.PathShortHeaderSealer, error) {
	s, err := p.cryptoSetup.Get1RTTSealer()
	if err != nil {
		return nil, err
	}
	ps, ok := s.(handshake.PathShortHeaderSealer)
	if !ok || !ps.SupportsMultipath() {
		return nil, handshake.ErrMultipathUnsupportedAEAD
	}
	return ps, nil
}

// AppendPathPacket packs a 1-RTT packet on a path, as AppendPacket does on the only path.
// With onlyAck, the packet only carries the path's PATH_ACK, if one is due.
func (p *packetPacker) AppendPathPacket(buf *udp.PacketBuffer, pp *packPath, onlyAck bool, maxSize protocol.ByteCount, now monotime.Time, v protocol.Version) (shortHeaderPacket, error) {
	sealer, err := p.getPathSealer()
	if err != nil {
		return shortHeaderPacket{}, err
	}
	pn, pnLen := pp.pn.PeekPacketNumber(protocol.PacketNumberSpaceAppData)
	hdrLen := wire.ShortHeaderLen(pp.connID, pnLen)
	acks := p.acks
	p.acks = pp.acks
	pl := p.maybeGetAppDataPacket(maxSize-hdrLen-protocol.ByteCount(sealer.Overhead()), onlyAck, true, now, v)
	p.acks = acks
	if pl.length == 0 {
		return shortHeaderPacket{}, errNothingToPack
	}
	return p.appendPathShortHeaderPacket(buf, pp, pn, pnLen, sealer.KeyPhase(), pl, 0, maxSize, sealer, v)
}

// PackPathControlPacket packs frames that have to be sent on this path (PATH_CHALLENGE,
// PATH_RESPONSE, PING) together with the path's PATH_ACK. With pad, the packet is padded
// to maxSize, which validates that the path carries packets of that size (RFC 10069, Section 3.1).
func (p *packetPacker) PackPathControlPacket(pp *packPath, frames []ackhandler.Frame, pad bool, maxSize protocol.ByteCount, now monotime.Time, v protocol.Version) (shortHeaderPacket, *udp.PacketBuffer, error) {
	sealer, err := p.getPathSealer()
	if err != nil {
		return shortHeaderPacket{}, nil, err
	}
	pn, pnLen := pp.pn.PeekPacketNumber(protocol.PacketNumberSpaceAppData)
	pl := payload{frames: frames}
	for _, f := range frames {
		pl.length += f.Frame.Length(v)
	}
	maxPayload := maxSize - wire.ShortHeaderLen(pp.connID, pnLen) - protocol.ByteCount(sealer.Overhead())
	if ack := pp.acks.GetAckFrame(protocol.Encryption1RTT, now, false); ack != nil {
		ack.Truncate(maxPayload-pl.length, v)
		pl.ack = ack
		pl.length += ack.Length(v)
	}
	var padding protocol.ByteCount
	if l := p.shortHeaderPacketLength(pp.connID, pnLen, pl) + protocol.ByteCount(sealer.Overhead()); pad && l < maxSize {
		padding = maxSize - l
	}
	buf := udp.GetPacketBuffer()
	packet, err := p.appendPathShortHeaderPacket(buf, pp, pn, pnLen, sealer.KeyPhase(), pl, padding, maxSize, sealer, v)
	if err != nil {
		buf.Release()
		return shortHeaderPacket{}, nil, err
	}
	return packet, buf, nil
}

// PackPathPTOProbePacket packs a probe packet on a path after its probe timeout fired,
// with data if there is any, else with a PING frame.
func (p *packetPacker) PackPathPTOProbePacket(pp *packPath, maxSize protocol.ByteCount, now monotime.Time, v protocol.Version) (shortHeaderPacket, *udp.PacketBuffer, error) {
	buf := udp.GetPacketBuffer()
	packet, err := p.AppendPathPacket(buf, pp, false, maxSize, now, v)
	if err == nil {
		return packet, buf, nil
	}
	buf.Release()
	if err != errNothingToPack {
		return shortHeaderPacket{}, nil, err
	}
	return p.PackPathControlPacket(pp, []ackhandler.Frame{{Frame: &wire.PingFrame{}, Handler: emptyHandler{}}}, false, maxSize, now, v)
}

func (p *packetPacker) appendPathShortHeaderPacket(
	buffer *udp.PacketBuffer,
	pp *packPath,
	pn protocol.PacketNumber,
	pnLen protocol.PacketNumberLen,
	kp protocol.KeyPhaseBit,
	pl payload,
	padding, maxPacketSize protocol.ByteCount,
	sealer handshake.PathShortHeaderSealer,
	v protocol.Version,
) (shortHeaderPacket, error) {
	var paddingLen protocol.ByteCount
	if pl.length < 4-protocol.ByteCount(pnLen) {
		paddingLen = 4 - protocol.ByteCount(pnLen) - pl.length
	}
	paddingLen += padding

	startLen := len(buffer.Data)
	raw := buffer.Data[startLen:]
	raw, err := wire.AppendShortHeader(raw, pp.connID, pn, pnLen, kp)
	if err != nil {
		return shortHeaderPacket{}, err
	}
	payloadOffset := protocol.ByteCount(len(raw))
	raw, err = p.appendPacketPayload(raw, pl, paddingLen, v)
	if err != nil {
		return shortHeaderPacket{}, err
	}
	if size := protocol.ByteCount(len(raw) + sealer.Overhead()); size > maxPacketSize {
		return shortHeaderPacket{}, fmt.Errorf("PacketPacker BUG: packet too large (%d bytes, allowed %d bytes)", size, maxPacketSize)
	}
	_ = sealer.SealPath(raw[payloadOffset:payloadOffset], raw[payloadOffset:], pp.id, pn, raw[:payloadOffset])
	raw = raw[:len(raw)+sealer.Overhead()]
	pnOffset := payloadOffset - protocol.ByteCount(pnLen)
	sealer.EncryptHeader(raw[pnOffset+4:pnOffset+4+16], &raw[0], raw[pnOffset:payloadOffset])
	buffer.Data = buffer.Data[:len(buffer.Data)+len(raw)]

	if newPN := pp.pn.PopPacketNumber(protocol.PacketNumberSpaceAppData); newPN != pn {
		return shortHeaderPacket{}, fmt.Errorf("packetPacker BUG: Peeked and Popped packet numbers do not match: expected %d, got %d", pn, newPN)
	}
	return shortHeaderPacket{
		PacketNumber:    pn,
		PacketNumberLen: pnLen,
		KeyPhase:        kp,
		StreamFrames:    pl.streamFrames,
		Frames:          pl.frames,
		Ack:             pl.ack,
		Length:          protocol.ByteCount(len(raw)),
		DestConnID:      pp.connID,
	}, nil
}
