package quic

import (
	"context"
	"net"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"
)

// Deleting an abandoned path closes the Transport the path owns. That must not
// destroy the connection from its own run loop, which would hang it for good.
func TestMultipathDeleteOwnedPath(t *testing.T) {
	s := newMultipathConns(t, multipathConfig(), multipathConfig())
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	p1, err := s.client.OpenPathConn(ctx, mpDialUDP(t, "127.0.0.2", s.server.LocalAddr()), nil)
	if err != nil {
		t.Fatal(err)
	}
	p1.Close()
	time.Sleep(time.Second) // more than 3 PTOs on loopback, so the path is deleted
	done := make(chan struct{})
	go func() { download(t, s.client, 1<<16, nil); close(done) }()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatalf("the connection hangs after an owned path was deleted: %v", context.Cause(s.client.Context()))
	}
	// A new path can be opened after the deleted one.
	if _, err := s.client.OpenPathConn(ctx, mpDialUDP(t, "127.0.0.2", s.server.LocalAddr()), nil); err != nil {
		t.Fatal(err)
	}
	download(t, s.client, 1<<16, nil)
}

// Path IDs above 3 work: no per-path state is held in a fixed-size array.
func TestMultipathPathIDsAbove3(t *testing.T) {
	s := newMultipathConns(t, multipathConfig(), multipathConfig())
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	for range 4 {
		p, err := s.client.OpenPath(ctx, &Transport{Conn: mpListenUDP(t, "127.0.0.2")}, nil)
		if err != nil {
			t.Fatal(err)
		}
		t.Logf("opened path %d", p.ID())
	}
	download(t, s.client, 1<<16, nil)
}

// A rebindingConn sends from a second socket once rebound, as a NAT that gave the
// path a new port, and receives on both sockets.
type rebindingConn struct {
	net.PacketConn
	second  net.PacketConn
	rebound atomic.Bool
	packets chan rebindingPacket
	closed  chan struct{}
	once    sync.Once
}

type rebindingPacket struct {
	data []byte
	addr net.Addr
}

func newRebindingConn(t *testing.T) *rebindingConn {
	c := &rebindingConn{PacketConn: mpListenUDP(t, "127.0.0.2"), second: mpListenUDP(t, "127.0.0.2"), packets: make(chan rebindingPacket, 1024), closed: make(chan struct{})}
	for _, conn := range []net.PacketConn{c.PacketConn, c.second} {
		go func() {
			for {
				b := make([]byte, 2048)
				n, addr, err := conn.ReadFrom(b)
				if err != nil {
					c.once.Do(func() { close(c.closed) })
					return
				}
				select {
				case c.packets <- rebindingPacket{b[:n], addr}:
				case <-c.closed:
					return
				}
			}
		}()
	}
	return c
}

func (c *rebindingConn) ReadFrom(b []byte) (int, net.Addr, error) {
	select {
	case p := <-c.packets:
		return copy(b, p.data), p.addr, nil
	case <-c.closed:
		return 0, nil, net.ErrClosed
	}
}

func (c *rebindingConn) WriteTo(b []byte, addr net.Addr) (int, error) {
	if c.rebound.Load() {
		return c.second.WriteTo(b, addr)
	}
	return c.PacketConn.WriteTo(b, addr)
}

// A path whose source address changes is validated again by the server, and the
// download goes on over it to the new address.
func TestMultipathPathRebinding(t *testing.T) {
	s := newMultipathConns(t, multipathConfig(), multipathConfig())
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	conn := newRebindingConn(t)
	if _, err := s.client.OpenPath(ctx, &Transport{Conn: conn}, nil); err != nil {
		t.Fatal(err)
	}
	download(t, s.client, 1<<20, nil)
	// Path 0 breaks, so path 1 carries everything, and then path 1 rebinds.
	s.path0.blocked.Store(true)
	var rebound atomic.Bool
	gap := download(t, s.client, 8<<20, func(received uint64) {
		if received > 2<<20 && !rebound.Load() {
			rebound.Store(true)
			conn.rebound.Store(true)
		}
	})
	t.Logf("longest stall: %s", gap)
	if gap > 3*time.Second {
		t.Fatalf("the download stalled for %s", gap)
	}
	st := pathStats(s.server, 1)
	if st.RemoteAddr.String() != conn.second.LocalAddr().String() || !st.Validated {
		t.Fatalf("the server's path 1 is %+v, want validated at %s", st, conn.second.LocalAddr())
	}
}

// A failingConn returns an error for every write while failing, as a socket whose
// interface went down or whose packets a local firewall rejects.
type failingConn struct {
	net.PacketConn
	failing atomic.Bool
}

func (c *failingConn) WriteTo(b []byte, addr net.Addr) (int, error) {
	if c.failing.Load() {
		return 0, &net.OpError{Op: "write", Net: "udp", Err: syscall.EPERM}
	}
	return c.PacketConn.WriteTo(b, addr)
}

// Write errors on path 0 count as packet loss once a second path exists: the
// download goes on over path 1 instead of the connection closing.
func TestMultipathWriteErrorOnPath0(t *testing.T) {
	s := newMultipathConnsWith(t, multipathConfig(), multipathConfig(), func(c net.PacketConn) net.PacketConn { return &failingConn{PacketConn: c} })
	path0 := s.wrapped.(*failingConn)
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	if _, err := s.client.OpenPath(ctx, &Transport{Conn: mpListenUDP(t, "127.0.0.2")}, nil); err != nil {
		t.Fatal(err)
	}
	download(t, s.client, 1<<20, nil)
	var failed atomic.Bool
	gap := download(t, s.client, 8<<20, func(received uint64) {
		if received > 2<<20 && !failed.Load() {
			failed.Store(true)
			path0.failing.Store(true)
		}
	})
	t.Logf("longest stall after path 0 failed: %s", gap)
	if err := context.Cause(s.client.Context()); err != nil {
		t.Fatalf("the connection closed: %v", err)
	}
}
