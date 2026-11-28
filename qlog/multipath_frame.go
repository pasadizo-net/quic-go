package qlog

import (
	"github.com/sagernet/quic-go/internal/wire"
	"github.com/sagernet/quic-go/qlogwriter/jsontext"
)

// encodeMultipathFrame encodes the frames of the multipath extension (RFC 10069)
// with the field names of draft-ietf-quic-multipath's qlog section.
func encodeMultipathFrame(enc *jsontext.Encoder, frame any) error {
	h := encoderHelper{enc: enc}
	h.WriteToken(jsontext.BeginObject)
	field := func(name string, v uint64) {
		h.WriteToken(jsontext.String(name))
		h.WriteToken(jsontext.Uint(v))
	}
	h.WriteToken(jsontext.String("frame_type"))
	switch f := frame.(type) {
	case *wire.PathAbandonFrame:
		h.WriteToken(jsontext.String("path_abandon"))
		field("path_id", uint64(f.PathID))
		field("error_code", f.ErrorCode)
	case *wire.PathStatusFrame:
		if f.Backup {
			h.WriteToken(jsontext.String("path_status_backup"))
		} else {
			h.WriteToken(jsontext.String("path_status_available"))
		}
		field("path_id", uint64(f.PathID))
		field("path_status_sequence_number", f.SequenceNumber)
	case *wire.PathNewConnectionIDFrame:
		h.WriteToken(jsontext.String("path_new_connection_id"))
		field("path_id", uint64(f.PathID))
		field("sequence_number", f.SequenceNumber)
		field("retire_prior_to", f.RetirePriorTo)
		h.WriteToken(jsontext.String("connection_id"))
		h.WriteToken(jsontext.String(f.ConnectionID.String()))
	case *wire.PathRetireConnectionIDFrame:
		h.WriteToken(jsontext.String("path_retire_connection_id"))
		field("path_id", uint64(f.PathID))
		field("sequence_number", f.SequenceNumber)
	case *wire.MaxPathIDFrame:
		h.WriteToken(jsontext.String("max_path_id"))
		field("maximum_path_id", uint64(f.MaximumPathID))
	case *wire.PathsBlockedFrame:
		h.WriteToken(jsontext.String("paths_blocked"))
		field("maximum_path_id", uint64(f.MaximumPathID))
	case *wire.PathCIDsBlockedFrame:
		h.WriteToken(jsontext.String("path_cids_blocked"))
		field("path_id", uint64(f.PathID))
		field("next_sequence_number", f.NextSequenceNumber)
	}
	h.WriteToken(jsontext.EndObject)
	return h.err
}
