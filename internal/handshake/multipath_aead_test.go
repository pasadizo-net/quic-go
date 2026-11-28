package handshake

import (
	"bytes"
	"crypto/tls"
	"encoding/hex"
	"testing"

	"github.com/sagernet/quic-go/internal/protocol"
	"github.com/sagernet/quic-go/internal/utils"
)

// The example of RFC 10069, Section 2.4: IV 6b26114b9cba2b63a9e8dd4f, path ID 3 and
// packet number 54321 give the nonce 6b2611489cba2b63a9e8097e.
func TestPathNonceRFCExample(t *testing.T) {
	iv, _ := hex.DecodeString("6b26114b9cba2b63a9e8dd4f")
	f := &xorNonceAEAD{}
	copy(f.nonceMask[:], iv)
	var pn [8]byte
	pn[6], pn[7] = 0xd4, 0x31
	f.xorPath(3, pn[:])
	if got := hex.EncodeToString(f.nonceMask[:]); got != "6b2611489cba2b63a9e8097e" {
		t.Fatalf("nonce %s", got)
	}
	f.xorPath(3, pn[:])
	if !bytes.Equal(f.nonceMask[:], iv) {
		t.Fatal("the IV was not restored")
	}
}

func TestPathSealOpen(t *testing.T) {
	for _, suiteID := range []uint16{tls.TLS_AES_128_GCM_SHA256, tls.TLS_CHACHA20_POLY1305_SHA256} {
		suite := getCipherSuite(suiteID)
		secret := bytes.Repeat([]byte{0x42}, suite.Hash.Size())
		client := newUpdatableAEAD(utils.NewRTTStats(), nil, utils.DefaultLogger, protocol.Version1)
		server := newUpdatableAEAD(utils.NewRTTStats(), nil, utils.DefaultLogger, protocol.Version1)
		client.SetWriteKey(suite, secret)
		server.SetReadKey(suite, secret)
		if !client.SupportsMultipath() {
			t.Fatalf("%#x does not support multipath", suiteID)
		}
		ad := []byte("header")
		sealed := client.SealPath(nil, []byte("payload"), 2, 7, ad)
		if _, err := server.OpenPath(nil, sealed, 0, 1, 7, protocol.KeyPhaseZero, ad); err == nil {
			t.Fatal("opened a packet of path 2 as a packet of path 1")
		}
		opened, err := server.OpenPath(nil, sealed, 0, 2, 7, protocol.KeyPhaseZero, ad)
		if err != nil {
			t.Fatal(err)
		}
		if string(opened) != "payload" {
			t.Fatalf("opened %q", opened)
		}
		// Path 0 uses the nonce of RFC 9001.
		sealed0 := client.SealPath(nil, []byte("zero"), 0, 9, ad)
		if opened, err := server.Open(nil, sealed0, 0, 9, protocol.KeyPhaseZero, ad); err != nil || string(opened) != "zero" {
			t.Fatalf("path 0: %q, %v", opened, err)
		}
	}
}
