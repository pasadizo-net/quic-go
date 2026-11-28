package quic

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/binary"
	"io"
	"math/big"
	"net"
	"sync/atomic"
	"testing"
	"time"
)

// A blockableConn drops every packet in both directions while blocked, as a path that broke.
type blockableConn struct {
	net.PacketConn
	blocked atomic.Bool
}

func (c *blockableConn) ReadFrom(b []byte) (int, net.Addr, error) {
	for {
		n, addr, err := c.PacketConn.ReadFrom(b)
		if err != nil || !c.blocked.Load() {
			return n, addr, err
		}
	}
}

func (c *blockableConn) WriteTo(b []byte, addr net.Addr) (int, error) {
	if c.blocked.Load() {
		return len(b), nil
	}
	return c.PacketConn.WriteTo(b, addr)
}

func multipathTLSConfigs(t *testing.T) (server, client *tls.Config) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		DNSNames:     []string{"localhost"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	pool := x509.NewCertPool()
	pool.AddCert(cert)
	server = &tls.Config{
		Certificates: []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: key}},
		NextProtos:   []string{"multipath-test"},
	}
	client = &tls.Config{RootCAs: pool, ServerName: "localhost", NextProtos: []string{"multipath-test"}}
	return server, client
}

func mpListenUDP(t *testing.T, ip string) *blockableConn {
	t.Helper()
	conn, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.ParseIP(ip)})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { conn.Close() })
	return &blockableConn{PacketConn: conn}
}

type multipathSetup struct {
	client, server *Conn
	path0          *blockableConn // the client's socket of path 0
	wrapped        net.PacketConn // path0 as wrapped by newMultipathConnsWith
}

// newMultipathConns dials a multipath connection between two Transports on the loopback
// interface. Each stream the client opens receives the number of bytes it asks for.
func newMultipathConns(t *testing.T, clientConf, serverConf *Config) *multipathSetup {
	t.Helper()
	return newMultipathConnsWith(t, clientConf, serverConf, nil)
}

// newMultipathConnsWith is newMultipathConns with the client's socket of path 0 wrapped by wrap.
func newMultipathConnsWith(t *testing.T, clientConf, serverConf *Config, wrap func(net.PacketConn) net.PacketConn) *multipathSetup {
	t.Helper()
	serverTLS, clientTLS := multipathTLSConfigs(t)
	serverTr := &Transport{Conn: mpListenUDP(t, "127.0.0.1")}
	t.Cleanup(func() { serverTr.Close() })
	ln, err := serverTr.Listen(serverTLS, serverConf)
	if err != nil {
		t.Fatal(err)
	}
	serverConns := make(chan *Conn, 1)
	go func() {
		conn, err := ln.Accept(context.Background())
		if err != nil {
			return
		}
		serverConns <- conn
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

	path0 := mpListenUDP(t, "127.0.0.1")
	var clientConn net.PacketConn = path0
	if wrap != nil {
		clientConn = wrap(path0)
	}
	clientTr := &Transport{Conn: clientConn}
	t.Cleanup(func() { clientTr.Close() })
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	client, err := clientTr.Dial(ctx, serverTr.Conn.LocalAddr(), clientTLS, clientConf)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { client.CloseWithError(0, "") })
	server := <-serverConns
	return &multipathSetup{client: client, server: server, path0: path0, wrapped: clientConn}
}

// download asks the server for size bytes and returns the longest time no data arrived.
func download(t *testing.T, conn *Conn, size uint64, onProgress func(received uint64)) time.Duration {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	str, err := conn.OpenStreamSync(ctx)
	if err != nil {
		t.Fatal(err)
	}
	str.SetReadDeadline(time.Now().Add(30 * time.Second))
	var req [8]byte
	binary.BigEndian.PutUint64(req[:], size)
	if _, err := str.Write(req[:]); err != nil {
		t.Fatal(err)
	}
	buf := make([]byte, 64<<10)
	var received uint64
	var longestGap time.Duration
	last := time.Now()
	for received < size {
		n, err := str.Read(buf)
		if now := time.Now(); now.Sub(last) > longestGap {
			longestGap = now.Sub(last)
		}
		last = time.Now()
		received += uint64(n)
		if onProgress != nil {
			onProgress(received)
		}
		if err == io.EOF {
			break
		}
		if err != nil {
			t.Fatalf("after %d bytes: %v", received, err)
		}
	}
	if received != size {
		t.Fatalf("received %d bytes, expected %d", received, size)
	}
	return longestGap
}

func pathStats(conn *Conn, id uint32) PathStats {
	for _, s := range conn.PathStats() {
		if s.ID == id {
			return s
		}
	}
	return PathStats{}
}

func multipathConfig() *Config {
	return &Config{EnableMultipath: true, MaxIdleTimeout: 10 * time.Second}
}

func TestMultipathNotNegotiated(t *testing.T) {
	s := newMultipathConns(t, multipathConfig(), &Config{})
	if s.client.ConnectionState().Multipath {
		t.Fatal("multipath negotiated with a server that did not announce it")
	}
	if _, err := s.client.OpenPathConn(context.Background(), nil, nil); err != ErrMultipathNotNegotiated {
		t.Fatalf("OpenPathConn: %v", err)
	}
	download(t, s.client, 1<<20, nil)
}

func TestMultipathFailover(t *testing.T) {
	s := newMultipathConns(t, multipathConfig(), multipathConfig())
	if !s.client.ConnectionState().Multipath || !s.server.ConnectionState().Multipath {
		t.Fatal("multipath not negotiated")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	path1 := mpListenUDP(t, "127.0.0.2")
	p, err := s.client.OpenPath(ctx, &Transport{Conn: path1}, nil)
	if err != nil {
		t.Fatal(err)
	}
	if p.ID() != 1 {
		t.Fatalf("path ID %d", p.ID())
	}

	// Both paths are available. The scheduler fills the path with the lower RTT first and uses
	// the other one when that one is limited by congestion control or pacing, which on the
	// loopback interface depends on the speed of the machine, so the split is only logged.
	download(t, s.client, 8<<20, nil)
	t.Logf("the server sent %d bytes on path 0 and %d on path 1", pathStats(s.server, 0).BytesSent, pathStats(s.server, 1).BytesSent)

	// Path 0 breaks in the middle of a download: the transfer goes on on path 1.
	var broken atomic.Bool
	gap := download(t, s.client, 16<<20, func(received uint64) {
		if received > 4<<20 && !broken.Load() {
			broken.Store(true)
			s.path0.blocked.Store(true)
		}
	})
	t.Logf("longest stall after path 0 broke: %s", gap)
	if gap > 2*time.Second {
		t.Fatalf("the download stalled for %s", gap)
	}
	// The server sent the data, so it saw path 0 stop acknowledging.
	if st := pathStats(s.server, 0); !st.Failed {
		t.Fatalf("path 0 is not marked failed: %+v", st)
	}

	// Path 0 works again: its probes are acknowledged and it is used again.
	s.path0.blocked.Store(false)
	deadline := time.Now().Add(5 * time.Second)
	for pathStats(s.client, 0).Failed || pathStats(s.server, 0).Failed {
		if time.Now().After(deadline) {
			t.Fatalf("path 0 did not recover: client %+v, server %+v", pathStats(s.client, 0), pathStats(s.server, 0))
		}
		download(t, s.client, 64<<10, nil)
		time.Sleep(50 * time.Millisecond)
	}
}

func TestMultipathBackupPath(t *testing.T) {
	s := newMultipathConns(t, multipathConfig(), multipathConfig())
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	p, err := s.client.OpenPath(ctx, &Transport{Conn: mpListenUDP(t, "127.0.0.2")}, &PathOptions{Backup: true})
	if err != nil {
		t.Fatal(err)
	}
	time.Sleep(100 * time.Millisecond) // for the PATH_STATUS_BACKUP to arrive
	download(t, s.client, 4<<20, nil)
	if st := pathStats(s.server, p.ID()); st.BytesSent > 64<<10 || !st.Backup {
		t.Fatalf("the server sent %d bytes on the backup path: %+v", st.BytesSent, st)
	}

	// The backup path takes over when path 0 breaks.
	s.path0.blocked.Store(true)
	gap := download(t, s.client, 4<<20, nil)
	t.Logf("longest stall on the backup path: %s", gap)
	if st := pathStats(s.server, p.ID()); st.BytesSent < 4<<20 {
		t.Fatalf("the server sent only %d bytes on the backup path", st.BytesSent)
	}
}

func TestMultipathValidationFails(t *testing.T) {
	s := newMultipathConns(t, multipathConfig(), multipathConfig())
	dead := mpListenUDP(t, "127.0.0.2")
	dead.blocked.Store(true)
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	if _, err := s.client.OpenPath(ctx, &Transport{Conn: dead}, nil); err != errPathValidationFailed {
		t.Fatalf("OpenPath on a dead path: %v", err)
	}
	download(t, s.client, 1<<20, nil)
}

func TestMultipathCloseAndReopen(t *testing.T) {
	conf := multipathConfig()
	conf.MaxPathID = 1
	s := newMultipathConns(t, conf, conf)
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	p1, err := s.client.OpenPath(ctx, &Transport{Conn: mpListenUDP(t, "127.0.0.2")}, nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := p1.Close(); err != nil {
		t.Fatal(err)
	}
	// Path ID 1 is never reused. Once both endpoints deleted path 1, MAX_PATH_ID allows path ID 2.
	p2, err := s.client.OpenPathConn(ctx, mpDialUDP(t, "127.0.0.3", s.server.LocalAddr()), nil)
	if err != nil {
		t.Fatal(err)
	}
	if p2.ID() != 2 {
		t.Fatalf("path ID %d, expected 2", p2.ID())
	}
	s.path0.blocked.Store(true)
	download(t, s.client, 1<<20, nil)
}

func mpDialUDP(t *testing.T, local string, remote net.Addr) net.Conn {
	t.Helper()
	conn, err := net.DialUDP("udp", &net.UDPAddr{IP: net.ParseIP(local)}, remote.(*net.UDPAddr))
	if err != nil {
		t.Fatal(err)
	}
	return conn
}

// DialConn uses zero-length connection IDs unless the connection announces multipath.
func TestMultipathDialConn(t *testing.T) {
	serverTLS, clientTLS := multipathTLSConfigs(t)
	ln, err := ListenAddr("127.0.0.1:0", serverTLS, multipathConfig())
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	conn, err := DialConn(ctx, mpDialUDP(t, "127.0.0.1", ln.Addr()), clientTLS, multipathConfig())
	if err != nil {
		t.Fatal(err)
	}
	defer conn.CloseWithError(0, "")
	if !conn.ConnectionState().Multipath {
		t.Fatal("multipath not negotiated on a connection dialed with DialConn")
	}
}
