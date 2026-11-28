package ackhandler

import "github.com/sagernet/quic-go/internal/monotime"

// RequeueOutstanding takes every outstanding 1-RTT packet out of flight and queues its
// frames for retransmission, so that they can be sent on another path.
// The multipath extension (RFC 10069, Section 5.7) uses it when the path these packets
// were sent on stopped acknowledging them. Unlike a loss, it does not reduce the
// congestion window: the packets are neutered, as on a path migration.
func (h *sentPacketHandler) RequeueOutstanding(now monotime.Time) {
	cc := h.getInjectedCongestionControl()
	for pn, p := range h.hist.Packets() {
		if p.isPathProbePacket || !p.Outstanding() {
			continue
		}
		h.hist.DeclareLost(pn)
		h.removeFromBytesInFlight(p)
		h.neuterPacket(cc, pn, p)
		h.queueFramesForRetransmission(p)
	}
	h.numProbesToSend = 0
	h.ptoMode = SendNone
	h.setLossDetectionTimer(now)
}

// PTOCount is the number of probe timeouts since the last acknowledgment.
func (h *sentPacketHandler) PTOCount() uint32 { return h.ptoCount }

// BytesInFlight is the number of bytes in flight.
func (h *sentPacketHandler) BytesInFlight() uint64 { return uint64(h.bytesInFlight) }
