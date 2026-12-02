package quic

import (
	"context"
	"encoding/binary"
	"io"
	"net"
	"testing"
	"time"
)

// An xorCodec changes every byte of a datagram, so an endpoint without it reads no QUIC packet.
type xorCodec struct{}

func (xorCodec) Encode(b []byte, write func(datagram []byte) error) error {
	datagram := make([]byte, len(b))
	for i, v := range b {
		datagram[i] = v ^ 0x5a
	}
	return write(datagram)
}

func (xorCodec) Decode(b []byte, _ net.Addr) ([]byte, bool) {
	for i := range b {
		b[i] ^= 0x5a
	}
	return b, true
}

func (xorCodec) Overhead() int        { return 0 }
func (xorCodec) MaxDatagramSize() int { return 0 }
func (xorCodec) OneToOne() bool       { return true }

// A path that OpenPathConn opens uses PathOptions.PacketCodec, as the first path uses the
// codec of its Transport: the server decodes every datagram of its socket with one codec.
func TestMultipathOpenPathConnPacketCodec(t *testing.T) {
	serverTLS, clientTLS := multipathTLSConfigs(t)
	serverTr := &Transport{Conn: mpListenUDP(t, "127.0.0.1"), PacketCodec: xorCodec{}}
	t.Cleanup(func() { serverTr.Close() })
	ln, err := serverTr.Listen(serverTLS, multipathConfig())
	if err != nil {
		t.Fatal(err)
	}
	go func() {
		conn, err := ln.Accept(context.Background())
		if err != nil {
			return
		}
		for {
			str, err := conn.AcceptStream(context.Background())
			if err != nil {
				return
			}
			go func() {
				defer str.Close()
				var size [8]byte
				if _, err := io.ReadFull(str, size[:]); err != nil {
					return
				}
				buf := make([]byte, 32<<10)
				for left := binary.BigEndian.Uint64(size[:]); left > 0; {
					n := min(left, uint64(len(buf)))
					if _, err := str.Write(buf[:n]); err != nil {
						return
					}
					left -= n
				}
			}()
		}
	}()

	path0 := &blockableConn{PacketConn: mpListenUDP(t, "127.0.0.1")}
	clientTr := &Transport{Conn: path0, PacketCodec: xorCodec{}}
	t.Cleanup(func() { clientTr.Close() })
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	client, err := clientTr.Dial(ctx, serverTr.Conn.LocalAddr(), clientTLS, multipathConfig())
	if err != nil {
		t.Fatal(err)
	}
	defer client.CloseWithError(0, "")

	opts := &PathOptions{PacketCodec: xorCodec{}}
	if _, err := client.OpenPathConn(ctx, mpDialUDP(t, "127.0.0.2", serverTr.Conn.LocalAddr()), opts); err != nil {
		t.Fatalf("open a path with the codec: %v", err)
	}
	// Only the new path is left, so the download proves that its datagrams are encoded.
	path0.blocked.Store(true)
	download(t, client, 1<<20, nil)
}
