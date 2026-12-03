package quic

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/binary"
	"io"
	"net"
	"sync"
	"testing"
	"time"

	"github.com/sagernet/quic-go/internal/protocol"
)

// A fixedConnIDGenerator only gives the Transport its connection ID length.
type fixedConnIDGenerator struct{ length int }

func (g fixedConnIDGenerator) GenerateConnectionID() (ConnectionID, error) {
	return protocol.GenerateConnectionID(g.length)
}
func (g fixedConnIDGenerator) ConnectionIDLen() int { return g.length }

// A recordingConnIDGenerator remembers every connection ID it made.
type recordingConnIDGenerator struct {
	fixedConnIDGenerator
	mutex  sync.Mutex
	issued map[ConnectionID]struct{}
}

func (g *recordingConnIDGenerator) GenerateConnectionID() (ConnectionID, error) {
	connID, err := g.fixedConnIDGenerator.GenerateConnectionID()
	if err == nil {
		g.mutex.Lock()
		g.issued[connID] = struct{}{}
		g.mutex.Unlock()
	}
	return connID, err
}

// A destConnIDRecorder remembers the destination connection ID of every short header
// packet that its socket receives.
type destConnIDRecorder struct {
	net.PacketConn
	connIDLen int
	mutex     sync.Mutex
	received  map[ConnectionID]struct{}
}

func (c *destConnIDRecorder) ReadFrom(b []byte) (int, net.Addr, error) {
	n, addr, err := c.PacketConn.ReadFrom(b)
	if err == nil && n > c.connIDLen && b[0]&0xc0 == 0x40 {
		c.mutex.Lock()
		c.received[protocol.ParseConnectionID(b[1:1+c.connIDLen])] = struct{}{}
		c.mutex.Unlock()
	}
	return n, addr, err
}

// Every connection ID a server gives to its client comes from the Transport's
// ConnectionIDGenerator: the one of the handshake, those of NEW_CONNECTION_ID frames, and
// those of the paths of the multipath extension. So a generator that makes connection IDs
// which VerifyStatelessResetConnectionID recognizes covers every short header packet that
// a client of this server sends.
func TestServerConnectionIDsComeFromGenerator(t *testing.T) {
	const connIDLen = 16
	serverTLS, clientTLS := multipathTLSConfigs(t)
	generator := &recordingConnIDGenerator{
		fixedConnIDGenerator: fixedConnIDGenerator{length: connIDLen},
		issued:               make(map[ConnectionID]struct{}),
	}
	serverConn := &destConnIDRecorder{
		PacketConn: mpListenUDP(t, "127.0.0.1"),
		connIDLen:  connIDLen,
		received:   make(map[ConnectionID]struct{}),
	}
	serverTr := &Transport{Conn: serverConn, ConnectionIDGenerator: generator}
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
				str.Write(make([]byte, binary.BigEndian.Uint64(size[:])))
			}()
		}
	}()

	path0 := mpListenUDP(t, "127.0.0.1")
	clientTr := &Transport{Conn: path0}
	t.Cleanup(func() { clientTr.Close() })
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	client, err := clientTr.Dial(ctx, serverTr.Conn.LocalAddr(), clientTLS, multipathConfig())
	if err != nil {
		t.Fatal(err)
	}
	defer client.CloseWithError(0, "")
	download(t, client, 1<<20, nil)
	if _, err := client.OpenPathConn(ctx, mpDialUDP(t, "127.0.0.2", serverTr.Conn.LocalAddr()), nil); err != nil {
		t.Fatalf("open a path: %v", err)
	}
	// Only the new path is left, so the download goes over a connection ID of that path.
	path0.blocked.Store(true)
	download(t, client, 1<<20, nil)

	serverConn.mutex.Lock()
	defer serverConn.mutex.Unlock()
	generator.mutex.Lock()
	defer generator.mutex.Unlock()
	if len(serverConn.received) < 2 {
		t.Fatalf("the client used %d connection IDs, want one of each path", len(serverConn.received))
	}
	for connID := range serverConn.received {
		if _, ok := generator.issued[connID]; !ok {
			t.Fatalf("the client sent to the connection ID %s, which the generator did not make", connID)
		}
	}
}

// sendForStatelessReset sends a datagram to the Transport and returns the datagram that
// comes back before the timeout, or nil.
func sendForStatelessReset(t *testing.T, tr *Transport, datagram []byte, timeout time.Duration) []byte {
	t.Helper()
	conn, err := net.Dial("udp", tr.Conn.LocalAddr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	if _, err := conn.Write(datagram); err != nil {
		t.Fatal(err)
	}
	conn.SetReadDeadline(time.Now().Add(timeout))
	reply := make([]byte, 1500)
	n, err := conn.Read(reply)
	if err != nil {
		return nil
	}
	return reply[:n]
}

// Transport.VerifyStatelessResetConnectionID decides whether a short header packet of an
// unknown connection gets a stateless reset. It sees the packet's destination connection ID,
// in the length of the Transport's ConnectionIDGenerator, and the reset leaves through the
// PacketCodec as every other packet does.
func TestStatelessResetVerifyConnectionID(t *testing.T) {
	const connIDLen = 16
	for _, tc := range []struct {
		name  string
		codec PacketCodec
	}{
		{name: "plain"},
		{name: "packet codec", codec: xorCodec{}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			key := &StatelessResetKey{1, 2, 3}
			var (
				mutex sync.Mutex
				seen  []ConnectionID
			)
			accepted := protocol.ParseConnectionID(bytes.Repeat([]byte{0xa5}, connIDLen))
			tr := &Transport{
				Conn:                  mpListenUDP(t, "127.0.0.1"),
				ConnectionIDGenerator: fixedConnIDGenerator{length: connIDLen},
				StatelessResetKey:     key,
				PacketCodec:           tc.codec,
				VerifyStatelessResetConnectionID: func(connID ConnectionID) bool {
					mutex.Lock()
					defer mutex.Unlock()
					seen = append(seen, connID)
					return connID == accepted
				},
			}
			t.Cleanup(func() { tr.Close() })
			if err := tr.init(false); err != nil {
				t.Fatal(err)
			}
			encode := func(packet []byte) []byte {
				datagram := bytes.Clone(packet)
				if tc.codec != nil {
					datagram, _ = tc.codec.Decode(datagram, nil) // the xorCodec is its own inverse
				}
				return datagram
			}
			shortHeaderPacket := func(connID ConnectionID, size int) []byte {
				packet := make([]byte, size)
				rand.Read(packet)
				packet[0] = packet[0]&0x3f | 0x40
				copy(packet[1:], connID.Bytes())
				return packet
			}

			rejected := protocol.ParseConnectionID(bytes.Repeat([]byte{0x5a}, connIDLen))
			if reply := sendForStatelessReset(t, tr, encode(shortHeaderPacket(rejected, 100)), 300*time.Millisecond); reply != nil {
				t.Fatalf("a %d byte answer to a connection ID that the callback refused", len(reply))
			}
			// too small for a reset, so the callback is not asked
			if reply := sendForStatelessReset(t, tr, encode(shortHeaderPacket(accepted, protocol.MinStatelessResetSize)), 300*time.Millisecond); reply != nil {
				t.Fatalf("a %d byte answer to a packet too small for a reset", len(reply))
			}
			mutex.Lock()
			if len(seen) != 1 || seen[0] != rejected {
				t.Fatalf("the callback saw %v, want only %s", seen, rejected)
			}
			mutex.Unlock()

			reply := sendForStatelessReset(t, tr, encode(shortHeaderPacket(accepted, 100)), 5*time.Second)
			if reply == nil {
				t.Fatal("no stateless reset for a connection ID that the callback accepted")
			}
			token := newStatelessResetter(key).GetStatelessResetToken(accepted)
			if tc.codec != nil && bytes.HasSuffix(reply, token[:]) {
				t.Fatal("the stateless reset did not go through the packet codec")
			}
			reset := encode(reply)
			if len(reset) != protocol.MinStatelessResetSize || !bytes.HasSuffix(reset, token[:]) {
				t.Fatalf("the answer is not the stateless reset of the connection ID: %x", reset)
			}
			mutex.Lock()
			if len(seen) != 2 || seen[1] != accepted {
				t.Fatalf("the callback saw %v, want %s last", seen, accepted)
			}
			mutex.Unlock()
		})
	}
}

// Without the callback every short header packet of an unknown connection gets a reset, as before.
func TestStatelessResetWithoutVerifyConnectionID(t *testing.T) {
	tr := &Transport{
		Conn:                  mpListenUDP(t, "127.0.0.1"),
		ConnectionIDGenerator: fixedConnIDGenerator{length: 16},
		StatelessResetKey:     &StatelessResetKey{1, 2, 3},
	}
	t.Cleanup(func() { tr.Close() })
	if err := tr.init(false); err != nil {
		t.Fatal(err)
	}
	packet := make([]byte, 100)
	rand.Read(packet)
	packet[0] = packet[0]&0x3f | 0x40
	if reply := sendForStatelessReset(t, tr, packet, 5*time.Second); len(reply) != protocol.MinStatelessResetSize {
		t.Fatalf("a %d byte answer, want a stateless reset", len(reply))
	}
}
