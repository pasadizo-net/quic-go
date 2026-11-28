package protocol

// A PathID identifies a path of a connection that uses the multipath
// extension of RFC 10069. Path 0 is the path of the handshake.
type PathID uint32

// MaxPathIDValue is the largest path ID that RFC 10069 allows,
// since the path ID is 32 bits of the AEAD nonce.
const MaxPathIDValue = 1<<32 - 1
