package daemon

import (
	"context"
	"net"
	"net/netip"
	"testing"
	"time"

	"vpnswitchboard/internal/appproxy"
	"vpnswitchboard/internal/config"
	"vpnswitchboard/internal/system"
	"vpnswitchboard/internal/tunnel"
)

// ESET takes a pinned app's connection over and re-opens it the Mac's normal way: the
// helper routes the server through the path and connects again; later connections to
// that port get the route first.
func TestFilterThatReopensConnections(t *testing.T) {
	d := New(Options{StateDir: t.TempDir(), Simulate: true, Version: "test"})
	d.cfg = config.Default()
	d.engine.SetPhysical(system.Physical{Gateway: netip.MustParseAddr("192.168.1.1"), Interface: "en0"}, "direct")
	d.engine.SetTunnel(config.ViaCisco, &tunnel.Info{Ifname: "utun9", Addresses: []netip.Prefix{netip.MustParsePrefix("10.70.5.20/32")}})
	server := netip.MustParseAddr("140.82.121.4")

	var calls []bool // whether each attempt routed the server first
	prev := dialPath
	defer func() { dialPath = prev }()
	dialPath = func(ctx context.Context, p appproxy.Path, host string, port int) (net.Conn, error) {
		calls = append(calls, p.Route != nil)
		if p.Route == nil { // what ESET does without the route: out the default way
			return nil, &appproxy.ReroutedError{Want: "utun9", Got: "utun8", Remote: netip.AddrPortFrom(server, uint16(port))}
		}
		release, err := p.Route(server)
		if err != nil {
			return nil, err
		}
		a, b := net.Pipe()
		go b.Close()
		return &closer{Conn: a, release: release}, nil
	}

	dial := d.dialer(config.ViaCisco)
	c, err := dial(context.Background(), "github.com", 443)
	if err != nil {
		t.Fatalf("the retry with the server routed should succeed: %v", err)
	}
	if len(calls) != 2 || calls[0] || !calls[1] {
		t.Fatalf("attempts = %v, want a plain one then a routed one", calls)
	}
	if got := routesOf(d)["140.82.121.4/32"]; got != "utun9" {
		t.Fatalf("server route = %q", got)
	}
	if !d.filterRouting() || d.engine.ServerCount(config.ViaCisco) != 1 {
		t.Fatal("the state should say servers are routed for the filter")
	}
	// The next connection to port 443 gets the route first (no failed attempt).
	calls = nil
	c2, err := dial(context.Background(), "github.com", 443)
	if err != nil || len(calls) != 1 || !calls[0] {
		t.Fatalf("second connection: %v, attempts %v", err, calls)
	}
	// Closing both releases the route; it goes once idle.
	c.Close()
	c2.Close()
	d.engine.ExpireServers(0)
	if _, ok := routesOf(d)["140.82.121.4/32"]; ok {
		t.Fatal("the server's route should go once no pinned app uses it")
	}
}

type closer struct {
	net.Conn
	release func()
}

func (c *closer) Close() error { c.release(); return c.Conn.Close() }

func routesOf(d *Daemon) map[string]string {
	out := map[string]string{}
	for _, r := range d.engine.Installed() {
		out[r.Prefix.String()] = r.Target()
	}
	return out
}

var _ = time.Second
