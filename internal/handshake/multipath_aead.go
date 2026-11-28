package handshake

import (
	"crypto/cipher"
	"encoding/binary"
	"errors"

	"github.com/sagernet/quic-go/internal/monotime"
	"github.com/sagernet/quic-go/internal/protocol"
	"github.com/sagernet/quic-go/internal/qerr"
)

// ErrMultipathUnsupportedAEAD is returned when the AEAD cannot put a path ID into its nonce,
// which is the case for the FIPS 140 AES-GCM of the standard library.
var ErrMultipathUnsupportedAEAD = errors.New("the AEAD cannot be used with the multipath extension")

// A pathAEAD protects packets of a path other than path 0, RFC 10069, Section 2.4:
// the nonce is the IV XORed with the path ID (32 bits), two zero bits and the packet number (62 bits).
type pathAEAD interface {
	sealPath(out []byte, pathID protocol.PathID, pn, plaintext, additionalData []byte) []byte
	openPath(out []byte, pathID protocol.PathID, pn, ciphertext, additionalData []byte) ([]byte, error)
}

var _ pathAEAD = &xorNonceAEAD{}

func (f *xorNonceAEAD) xorPath(pathID protocol.PathID, pn []byte) {
	var id [4]byte
	binary.BigEndian.PutUint32(id[:], uint32(pathID))
	for i, b := range id {
		f.nonceMask[i] ^= b
	}
	for i, b := range pn {
		f.nonceMask[4+i] ^= b
	}
}

func (f *xorNonceAEAD) sealPath(out []byte, pathID protocol.PathID, pn, plaintext, additionalData []byte) []byte {
	f.xorPath(pathID, pn)
	result := f.aead.Seal(out, f.nonceMask[:], plaintext, additionalData)
	f.xorPath(pathID, pn)
	return result
}

func (f *xorNonceAEAD) openPath(out []byte, pathID protocol.PathID, pn, ciphertext, additionalData []byte) ([]byte, error) {
	f.xorPath(pathID, pn)
	result, err := f.aead.Open(out, f.nonceMask[:], ciphertext, additionalData)
	f.xorPath(pathID, pn)
	return result, err
}

// SupportsMultipath says if the negotiated AEAD can protect packets on paths other than path 0.
func (a *updatableAEAD) SupportsMultipath() bool {
	_, ok := a.sendAEAD.(pathAEAD)
	return ok
}

// SealPath seals a 1-RTT packet sent on a path of the multipath extension.
// Packets of path 0 use Seal.
// The packet numbers of other paths do not take part in the key update bookkeeping,
// which uses the packet number space of path 0.
func (a *updatableAEAD) SealPath(dst, src []byte, pathID protocol.PathID, pn protocol.PacketNumber, ad []byte) []byte {
	if pathID == 0 {
		return a.Seal(dst, src, pn, ad)
	}
	a.sentWithCurrentKey = true
	a.numSentWithCurrentKey++
	binary.BigEndian.PutUint64(a.nonceBuf[:], uint64(pn))
	return a.sendAEAD.(pathAEAD).sealPath(dst, pathID, a.nonceBuf[:], src, ad)
}

// OpenPath opens a 1-RTT packet received on a path of the multipath extension.
// Packets of path 0 use Open.
func (a *updatableAEAD) OpenPath(dst, src []byte, rcvTime monotime.Time, pathID protocol.PathID, pn protocol.PacketNumber, kp protocol.KeyPhaseBit, ad []byte) ([]byte, error) {
	if pathID == 0 {
		return a.Open(dst, src, rcvTime, pn, kp, ad)
	}
	dec, err := a.openPath(dst, src, rcvTime, pathID, pn, kp, ad)
	if err == ErrDecryptionFailed {
		a.invalidPacketCount++
		if a.invalidPacketCount >= a.suite.IntegrityLimit()-4*protocol.InvalidPacketLimitLongHeader {
			return nil, &qerr.TransportError{ErrorCode: qerr.AEADLimitReached}
		}
	}
	return dec, err
}

func (a *updatableAEAD) openPath(dst, src []byte, rcvTime monotime.Time, pathID protocol.PathID, pn protocol.PacketNumber, kp protocol.KeyPhaseBit, ad []byte) ([]byte, error) {
	a.maybeDropPrevKeys(rcvTime)
	binary.BigEndian.PutUint64(a.nonceBuf[:], uint64(pn))
	open := func(aead cipher.AEAD) ([]byte, error) {
		dec, err := aead.(pathAEAD).openPath(dst, pathID, a.nonceBuf[:], src, ad)
		if err != nil {
			return nil, ErrDecryptionFailed
		}
		return dec, nil
	}
	if kp == a.keyPhase.Bit() {
		dec, err := open(a.rcvAEAD)
		if err == nil {
			a.numRcvdWithCurrentKey++
		}
		return dec, err
	}
	// The key phase differs. Packet numbers of this path cannot be compared with those of path 0,
	// which the key update bookkeeping uses, so try the previous keys first: a packet that was
	// delayed on a slower path is more likely than a key update the peer started on this path.
	if a.prevRcvAEAD != nil {
		if dec, err := open(a.prevRcvAEAD); err == nil {
			return dec, nil
		}
	}
	dec, err := open(a.nextRcvAEAD)
	if err != nil {
		if a.prevRcvAEAD == nil && a.keyPhase > 0 {
			return nil, ErrKeysDropped
		}
		return nil, err
	}
	if a.keyPhase > 0 && !a.sentWithCurrentKey {
		return nil, &qerr.TransportError{
			ErrorCode:    qerr.KeyUpdateError,
			ErrorMessage: "keys updated too quickly",
		}
	}
	a.rollKeys()
	a.logger.Debugf("Peer updated keys to %d on path %d", a.keyPhase, pathID)
	a.startKeyDropTimer(rcvTime)
	return dec, nil
}

// A PathShortHeaderSealer seals 1-RTT packets of every path of the multipath extension.
type PathShortHeaderSealer interface {
	ShortHeaderSealer
	SealPath(dst, src []byte, pathID protocol.PathID, pn protocol.PacketNumber, ad []byte) []byte
	SupportsMultipath() bool
}

// A PathShortHeaderOpener opens 1-RTT packets of every path of the multipath extension.
type PathShortHeaderOpener interface {
	ShortHeaderOpener
	OpenPath(dst, src []byte, rcvTime monotime.Time, pathID protocol.PathID, pn protocol.PacketNumber, kp protocol.KeyPhaseBit, ad []byte) ([]byte, error)
}

var (
	_ PathShortHeaderSealer = &updatableAEAD{}
	_ PathShortHeaderOpener = &updatableAEAD{}
)
