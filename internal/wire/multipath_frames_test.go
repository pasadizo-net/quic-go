package wire

import (
	"testing"

	"github.com/sagernet/quic-go/internal/protocol"
)

func TestMultipathFramesRoundTrip(t *testing.T) {
	frames := []Frame{
		&PathAbandonFrame{PathID: 3, ErrorCode: 0x3e},
		&PathStatusFrame{PathID: 1, SequenceNumber: 7, Backup: true},
		&PathStatusFrame{PathID: 1, SequenceNumber: 8},
		&PathNewConnectionIDFrame{
			PathID:              2,
			SequenceNumber:      5,
			RetirePriorTo:       4,
			ConnectionID:        protocol.ParseConnectionID([]byte{1, 2, 3, 4, 5, 6, 7, 8}),
			StatelessResetToken: protocol.StatelessResetToken{0xa, 0xb},
		},
		&PathRetireConnectionIDFrame{PathID: 2, SequenceNumber: 1},
		&MaxPathIDFrame{MaximumPathID: 1<<32 - 1},
		&PathsBlockedFrame{MaximumPathID: 9},
		&PathCIDsBlockedFrame{PathID: 4, NextSequenceNumber: 2},
	}
	p := NewFrameParser(false, false, false)
	p.SetMultipath(true)
	for _, f := range frames {
		b, err := f.Append(nil, protocol.Version1)
		if err != nil {
			t.Fatalf("%T: %v", f, err)
		}
		if l := f.Length(protocol.Version1); int(l) != len(b) {
			t.Fatalf("%T: Length %d, wrote %d bytes", f, l, len(b))
		}
		typ, l, err := p.ParseType(b, protocol.Encryption1RTT)
		if err != nil {
			t.Fatalf("%T: parsing the type: %v", f, err)
		}
		parsed, n, err := p.ParseLessCommonFrame(typ, b[l:], protocol.Version1)
		if err != nil {
			t.Fatalf("%T: %v", f, err)
		}
		if l+n != len(b) {
			t.Fatalf("%T: parsed %d of %d bytes", f, l+n, len(b))
		}
		pb, _ := parsed.Append(nil, protocol.Version1)
		if string(pb) != string(b) {
			t.Fatalf("%T: round trip changed the frame: %#v", f, parsed)
		}
	}
}

func TestMultipathFramesOnlyWhenNegotiated(t *testing.T) {
	b, _ := (&PathAbandonFrame{PathID: 1}).Append(nil, protocol.Version1)
	p := NewFrameParser(false, false, false)
	if _, _, err := p.ParseType(b, protocol.Encryption1RTT); err == nil {
		t.Fatal("parsed PATH_ABANDON without the multipath extension")
	}
	p.SetMultipath(true)
	if _, _, err := p.ParseType(b, protocol.Encryption0RTT); err == nil {
		t.Fatal("parsed PATH_ABANDON in a 0-RTT packet")
	}
}

func TestPathAckFrame(t *testing.T) {
	f := &AckFrame{
		AckRanges: []AckRange{{Smallest: 10, Largest: 20}, {Smallest: 1, Largest: 5}},
		IsPathAck: true,
		PathID:    300,
		ECT0:      3,
	}
	b, err := f.Append(nil, protocol.Version1)
	if err != nil {
		t.Fatal(err)
	}
	if b[0] != byte(FrameTypePathAckECN) {
		t.Fatalf("frame type %#x, expected PATH_ACK with ECN", b[0])
	}
	if int(f.Length(protocol.Version1)) != len(b) {
		t.Fatalf("Length %d, wrote %d bytes", f.Length(protocol.Version1), len(b))
	}
	p := NewFrameParser(false, false, false)
	p.SetMultipath(true)
	typ, l, err := p.ParseType(b, protocol.Encryption1RTT)
	if err != nil {
		t.Fatal(err)
	}
	if !typ.IsAckFrameType() {
		t.Fatal("PATH_ACK is not handled as an ACK frame type")
	}
	parsed, n, err := p.ParseAckFrame(typ, b[l:], protocol.Encryption1RTT, protocol.Version1)
	if err != nil {
		t.Fatal(err)
	}
	if l+n != len(b) || !parsed.IsPathAck || parsed.PathID != 300 || parsed.LargestAcked() != 20 || parsed.LowestAcked() != 1 || parsed.ECT0 != 3 {
		t.Fatalf("parsed %#v", parsed)
	}
}

func TestInitialMaxPathIDTransportParameter(t *testing.T) {
	params := &TransportParameters{
		InitialSourceConnectionID:       protocol.ParseConnectionID([]byte{1, 2, 3, 4}),
		OriginalDestinationConnectionID: protocol.ParseConnectionID([]byte{5, 6, 7, 8}),
		EnableMultipath:                 true,
		InitialMaxPathID:                5,
		MaxDatagramFrameSize:            protocol.InvalidByteCount,
		ActiveConnectionIDLimit:         4,
	}
	var parsed TransportParameters
	if err := parsed.Unmarshal(params.Marshal(protocol.PerspectiveServer), protocol.PerspectiveServer); err != nil {
		t.Fatal(err)
	}
	if !parsed.EnableMultipath || parsed.InitialMaxPathID != 5 {
		t.Fatalf("initial_max_path_id not parsed: %v %d", parsed.EnableMultipath, parsed.InitialMaxPathID)
	}
	params.EnableMultipath = false
	parsed = TransportParameters{}
	if err := parsed.Unmarshal(params.Marshal(protocol.PerspectiveServer), protocol.PerspectiveServer); err != nil {
		t.Fatal(err)
	}
	if parsed.EnableMultipath {
		t.Fatal("initial_max_path_id parsed although it was not sent")
	}
}
