package wire

import (
	"errors"
	"io"

	"github.com/sagernet/quic-go/internal/protocol"
	"github.com/sagernet/quic-go/quicvarint"
)

// Frame types of the multipath extension, RFC 10069, Section 4.
const (
	FrameTypePathAck                FrameType = 0x3e
	FrameTypePathAckECN             FrameType = 0x3f
	FrameTypePathAbandon            FrameType = 0x3e75
	FrameTypePathStatusBackup       FrameType = 0x3e76
	FrameTypePathStatusAvailable    FrameType = 0x3e77
	FrameTypePathNewConnectionID    FrameType = 0x3e78
	FrameTypePathRetireConnectionID FrameType = 0x3e79
	FrameTypeMaxPathID              FrameType = 0x3e7a
	FrameTypePathsBlocked           FrameType = 0x3e7b
	FrameTypePathCIDsBlocked        FrameType = 0x3e7c
)

// IsPathAckFrameType says if the frame type is PATH_ACK.
func (t FrameType) IsPathAckFrameType() bool {
	return t == FrameTypePathAck || t == FrameTypePathAckECN
}

// IsMultipathFrameType says if the frame type belongs to the multipath extension.
func (t FrameType) IsMultipathFrameType() bool {
	return t.IsPathAckFrameType() || (t >= FrameTypePathAbandon && t <= FrameTypePathCIDsBlocked)
}

var errPathIDTooLarge = errors.New("path ID larger than 2^32-1")

func parsePathID(b []byte) (protocol.PathID, int, error) {
	v, l, err := quicvarint.Parse(b)
	if err != nil {
		return 0, 0, replaceUnexpectedEOF(err)
	}
	if v > protocol.MaxPathIDValue {
		return 0, 0, errPathIDTooLarge
	}
	return protocol.PathID(v), l, nil
}

// parseVarints parses n varints that follow each other.
func parseVarints(b []byte, n int) ([]uint64, int, error) {
	vals := make([]uint64, n)
	var parsed int
	for i := range vals {
		v, l, err := quicvarint.Parse(b[parsed:])
		if err != nil {
			return nil, 0, replaceUnexpectedEOF(err)
		}
		vals[i] = v
		parsed += l
	}
	return vals, parsed, nil
}

// A PathAbandonFrame is a PATH_ABANDON frame.
type PathAbandonFrame struct {
	PathID    protocol.PathID
	ErrorCode uint64
}

func parsePathAbandonFrame(b []byte, _ protocol.Version) (*PathAbandonFrame, int, error) {
	id, l, err := parsePathID(b)
	if err != nil {
		return nil, 0, err
	}
	code, l2, err := quicvarint.Parse(b[l:])
	if err != nil {
		return nil, 0, replaceUnexpectedEOF(err)
	}
	return &PathAbandonFrame{PathID: id, ErrorCode: code}, l + l2, nil
}

func (f *PathAbandonFrame) Append(b []byte, _ protocol.Version) ([]byte, error) {
	b = quicvarint.Append(b, uint64(FrameTypePathAbandon))
	b = quicvarint.Append(b, uint64(f.PathID))
	return quicvarint.Append(b, f.ErrorCode), nil
}

// Length of a written frame
func (f *PathAbandonFrame) Length(protocol.Version) protocol.ByteCount {
	return protocol.ByteCount(quicvarint.Len(uint64(FrameTypePathAbandon)) + quicvarint.Len(uint64(f.PathID)) + quicvarint.Len(f.ErrorCode))
}

// A PathStatusFrame is a PATH_STATUS_BACKUP or a PATH_STATUS_AVAILABLE frame.
type PathStatusFrame struct {
	PathID         protocol.PathID
	SequenceNumber uint64
	Backup         bool
}

func parsePathStatusFrame(b []byte, typ FrameType, _ protocol.Version) (*PathStatusFrame, int, error) {
	id, l, err := parsePathID(b)
	if err != nil {
		return nil, 0, err
	}
	seq, l2, err := quicvarint.Parse(b[l:])
	if err != nil {
		return nil, 0, replaceUnexpectedEOF(err)
	}
	return &PathStatusFrame{PathID: id, SequenceNumber: seq, Backup: typ == FrameTypePathStatusBackup}, l + l2, nil
}

func (f *PathStatusFrame) typ() FrameType {
	if f.Backup {
		return FrameTypePathStatusBackup
	}
	return FrameTypePathStatusAvailable
}

func (f *PathStatusFrame) Append(b []byte, _ protocol.Version) ([]byte, error) {
	b = quicvarint.Append(b, uint64(f.typ()))
	b = quicvarint.Append(b, uint64(f.PathID))
	return quicvarint.Append(b, f.SequenceNumber), nil
}

// Length of a written frame
func (f *PathStatusFrame) Length(protocol.Version) protocol.ByteCount {
	return protocol.ByteCount(quicvarint.Len(uint64(f.typ())) + quicvarint.Len(uint64(f.PathID)) + quicvarint.Len(f.SequenceNumber))
}

// A PathNewConnectionIDFrame is a PATH_NEW_CONNECTION_ID frame.
type PathNewConnectionIDFrame struct {
	PathID              protocol.PathID
	SequenceNumber      uint64
	RetirePriorTo       uint64
	ConnectionID        protocol.ConnectionID
	StatelessResetToken protocol.StatelessResetToken
}

func parsePathNewConnectionIDFrame(b []byte, _ protocol.Version) (*PathNewConnectionIDFrame, int, error) {
	id, l, err := parsePathID(b)
	if err != nil {
		return nil, 0, err
	}
	vals, l2, err := parseVarints(b[l:], 2)
	if err != nil {
		return nil, 0, err
	}
	parsed := l + l2
	if vals[1] > vals[0] {
		return nil, 0, errors.New("Retire Prior To value larger than Sequence Number")
	}
	if len(b) <= parsed {
		return nil, 0, io.EOF
	}
	connIDLen := int(b[parsed])
	parsed++
	if connIDLen == 0 || connIDLen > protocol.MaxConnIDLen {
		return nil, 0, protocol.ErrInvalidConnectionIDLen
	}
	if len(b) < parsed+connIDLen+16 {
		return nil, 0, io.EOF
	}
	f := &PathNewConnectionIDFrame{
		PathID:         id,
		SequenceNumber: vals[0],
		RetirePriorTo:  vals[1],
		ConnectionID:   protocol.ParseConnectionID(b[parsed : parsed+connIDLen]),
	}
	parsed += connIDLen
	copy(f.StatelessResetToken[:], b[parsed:parsed+16])
	return f, parsed + 16, nil
}

func (f *PathNewConnectionIDFrame) Append(b []byte, _ protocol.Version) ([]byte, error) {
	b = quicvarint.Append(b, uint64(FrameTypePathNewConnectionID))
	b = quicvarint.Append(b, uint64(f.PathID))
	b = quicvarint.Append(b, f.SequenceNumber)
	b = quicvarint.Append(b, f.RetirePriorTo)
	connIDLen := f.ConnectionID.Len()
	if connIDLen == 0 || connIDLen > protocol.MaxConnIDLen {
		return nil, protocol.ErrInvalidConnectionIDLen
	}
	b = append(b, uint8(connIDLen))
	b = append(b, f.ConnectionID.Bytes()...)
	return append(b, f.StatelessResetToken[:]...), nil
}

// Length of a written frame
func (f *PathNewConnectionIDFrame) Length(protocol.Version) protocol.ByteCount {
	return protocol.ByteCount(quicvarint.Len(uint64(FrameTypePathNewConnectionID))+quicvarint.Len(uint64(f.PathID))+quicvarint.Len(f.SequenceNumber)+quicvarint.Len(f.RetirePriorTo)+1+f.ConnectionID.Len()) + 16
}

// A PathRetireConnectionIDFrame is a PATH_RETIRE_CONNECTION_ID frame.
type PathRetireConnectionIDFrame struct {
	PathID         protocol.PathID
	SequenceNumber uint64
}

func parsePathRetireConnectionIDFrame(b []byte, _ protocol.Version) (*PathRetireConnectionIDFrame, int, error) {
	id, l, err := parsePathID(b)
	if err != nil {
		return nil, 0, err
	}
	seq, l2, err := quicvarint.Parse(b[l:])
	if err != nil {
		return nil, 0, replaceUnexpectedEOF(err)
	}
	return &PathRetireConnectionIDFrame{PathID: id, SequenceNumber: seq}, l + l2, nil
}

func (f *PathRetireConnectionIDFrame) Append(b []byte, _ protocol.Version) ([]byte, error) {
	b = quicvarint.Append(b, uint64(FrameTypePathRetireConnectionID))
	b = quicvarint.Append(b, uint64(f.PathID))
	return quicvarint.Append(b, f.SequenceNumber), nil
}

// Length of a written frame
func (f *PathRetireConnectionIDFrame) Length(protocol.Version) protocol.ByteCount {
	return protocol.ByteCount(quicvarint.Len(uint64(FrameTypePathRetireConnectionID)) + quicvarint.Len(uint64(f.PathID)) + quicvarint.Len(f.SequenceNumber))
}

// A MaxPathIDFrame is a MAX_PATH_ID frame.
type MaxPathIDFrame struct {
	MaximumPathID protocol.PathID
}

// A PathsBlockedFrame is a PATHS_BLOCKED frame.
type PathsBlockedFrame struct {
	MaximumPathID protocol.PathID
}

func (f *MaxPathIDFrame) Append(b []byte, _ protocol.Version) ([]byte, error) {
	b = quicvarint.Append(b, uint64(FrameTypeMaxPathID))
	return quicvarint.Append(b, uint64(f.MaximumPathID)), nil
}

// Length of a written frame
func (f *MaxPathIDFrame) Length(protocol.Version) protocol.ByteCount {
	return protocol.ByteCount(quicvarint.Len(uint64(FrameTypeMaxPathID)) + quicvarint.Len(uint64(f.MaximumPathID)))
}

func (f *PathsBlockedFrame) Append(b []byte, _ protocol.Version) ([]byte, error) {
	b = quicvarint.Append(b, uint64(FrameTypePathsBlocked))
	return quicvarint.Append(b, uint64(f.MaximumPathID)), nil
}

// Length of a written frame
func (f *PathsBlockedFrame) Length(protocol.Version) protocol.ByteCount {
	return protocol.ByteCount(quicvarint.Len(uint64(FrameTypePathsBlocked)) + quicvarint.Len(uint64(f.MaximumPathID)))
}

// A PathCIDsBlockedFrame is a PATH_CIDS_BLOCKED frame.
type PathCIDsBlockedFrame struct {
	PathID             protocol.PathID
	NextSequenceNumber uint64
}

func parsePathCIDsBlockedFrame(b []byte, _ protocol.Version) (*PathCIDsBlockedFrame, int, error) {
	id, l, err := parsePathID(b)
	if err != nil {
		return nil, 0, err
	}
	seq, l2, err := quicvarint.Parse(b[l:])
	if err != nil {
		return nil, 0, replaceUnexpectedEOF(err)
	}
	return &PathCIDsBlockedFrame{PathID: id, NextSequenceNumber: seq}, l + l2, nil
}

func (f *PathCIDsBlockedFrame) Append(b []byte, _ protocol.Version) ([]byte, error) {
	b = quicvarint.Append(b, uint64(FrameTypePathCIDsBlocked))
	b = quicvarint.Append(b, uint64(f.PathID))
	return quicvarint.Append(b, f.NextSequenceNumber), nil
}

// Length of a written frame
func (f *PathCIDsBlockedFrame) Length(protocol.Version) protocol.ByteCount {
	return protocol.ByteCount(quicvarint.Len(uint64(FrameTypePathCIDsBlocked)) + quicvarint.Len(uint64(f.PathID)) + quicvarint.Len(f.NextSequenceNumber))
}

func parseMultipathFrame(b []byte, typ FrameType, v protocol.Version) (Frame, int, error) {
	//nolint:exhaustive // Only the frames of the multipath extension are parsed here.
	switch typ {
	case FrameTypePathAbandon:
		return parsePathAbandonFrame(b, v)
	case FrameTypePathStatusBackup, FrameTypePathStatusAvailable:
		return parsePathStatusFrame(b, typ, v)
	case FrameTypePathNewConnectionID:
		return parsePathNewConnectionIDFrame(b, v)
	case FrameTypePathRetireConnectionID:
		return parsePathRetireConnectionIDFrame(b, v)
	case FrameTypeMaxPathID:
		id, l, err := parsePathID(b)
		if err != nil {
			return nil, 0, err
		}
		return &MaxPathIDFrame{MaximumPathID: id}, l, nil
	case FrameTypePathsBlocked:
		id, l, err := parsePathID(b)
		if err != nil {
			return nil, 0, err
		}
		return &PathsBlockedFrame{MaximumPathID: id}, l, nil
	case FrameTypePathCIDsBlocked:
		return parsePathCIDsBlockedFrame(b, v)
	default:
		return nil, 0, errUnknownFrameType
	}
}
