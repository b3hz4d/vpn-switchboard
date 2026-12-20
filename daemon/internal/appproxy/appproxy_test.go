package appproxy

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// target is a tiny HTTP server the proxy connects to.
func target(t *testing.T) (port int) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	srv := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprintf(w, "hello from %s", r.Host)
	})}
	go func() { _ = srv.Serve(ln) }()
	t.Cleanup(func() { _ = srv.Close() })
	return ln.Addr().(*net.TCPAddr).Port
}

// proxy starts a Server whose dialer records the hosts it was asked for and connects
// them to 127.0.0.1, or fails with ErrPathDown when down is set.
func proxy(t *testing.T, down *bool) (*Server, *[]string) {
	var mu sync.Mutex
	var asked []string
	srv := &Server{Addr: "127.0.0.1:0", Name: "Test", Dial: func(ctx context.Context, host string, port int) (net.Conn, error) {
		mu.Lock()
		asked = append(asked, host)
		mu.Unlock()
		if down != nil && *down {
			return nil, fmt.Errorf("%w: Test isn't connected", ErrPathDown)
		}
		var d net.Dialer
		return d.DialContext(ctx, "tcp", net.JoinHostPort("127.0.0.1", strconv.Itoa(port)))
	}}
	ln, err := net.Listen("tcp", srv.Addr)
	if err != nil {
		t.Fatal(err)
	}
	srv.Addr = ln.Addr().String()
	ln.Close()
	if err := srv.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(srv.Stop)
	return srv, &asked
}

func TestHTTPProxyConnectAndPlain(t *testing.T) {
	port := target(t)
	srv, asked := proxy(t, nil)
	proxyURL, _ := url.Parse("http://" + srv.Addr)

	// Plain HTTP through the proxy (absolute-form request).
	cli := &http.Client{Transport: &http.Transport{Proxy: http.ProxyURL(proxyURL)}, Timeout: 5 * time.Second}
	resp, err := cli.Get(fmt.Sprintf("http://intranet.example.test:%d/x", port))
	if err != nil {
		t.Fatal(err)
	}
	body, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if !strings.Contains(string(body), "hello from intranet.example.test") {
		t.Errorf("plain HTTP body = %q", body)
	}

	// CONNECT tunnel (what HTTPS clients use).
	c, err := net.Dial("tcp", srv.Addr)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	fmt.Fprintf(c, "CONNECT git.example.test:%d HTTP/1.1\r\nHost: git.example.test:%d\r\n\r\n", port, port)
	br := bufio.NewReader(c)
	status, _ := br.ReadString('\n')
	if !strings.Contains(status, "200") {
		t.Fatalf("CONNECT status = %q", status)
	}
	for line, _ := br.ReadString('\n'); line != "\r\n"; line, _ = br.ReadString('\n') {
	}
	fmt.Fprintf(c, "GET / HTTP/1.1\r\nHost: git.example.test\r\nConnection: close\r\n\r\n")
	rest, _ := io.ReadAll(br)
	if !strings.Contains(string(rest), "hello from git.example.test") {
		t.Errorf("through CONNECT got %q", rest)
	}
	if strings.Join(*asked, ",") != "intranet.example.test,git.example.test" {
		t.Errorf("hosts passed to the path dialer = %v (names must reach the dialer, not be resolved locally)", *asked)
	}
}

func TestSOCKS5(t *testing.T) {
	port := target(t)
	srv, asked := proxy(t, nil)
	c, err := net.Dial("tcp", srv.Addr)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	_, _ = c.Write([]byte{5, 1, 0})
	greet := make([]byte, 2)
	if _, err := io.ReadFull(c, greet); err != nil || greet[1] != 0 {
		t.Fatalf("greeting = %v %v", greet, err)
	}
	name := "api.example.test"
	req := append([]byte{5, 1, 0, 3, byte(len(name))}, name...)
	req = append(req, byte(port>>8), byte(port))
	_, _ = c.Write(req)
	reply := make([]byte, 10)
	if _, err := io.ReadFull(c, reply); err != nil || reply[1] != 0 {
		t.Fatalf("connect reply = %v %v", reply, err)
	}
	fmt.Fprintf(c, "GET / HTTP/1.1\r\nHost: api.example.test\r\nConnection: close\r\n\r\n")
	rest, _ := io.ReadAll(c)
	if !strings.Contains(string(rest), "hello from api.example.test") || (*asked)[0] != name {
		t.Errorf("SOCKS5 got %q, dialer asked for %v", rest, *asked)
	}
}

func TestPathDownNeverFallsBack(t *testing.T) {
	down := true
	srv, _ := proxy(t, &down)
	proxyURL, _ := url.Parse("http://" + srv.Addr)
	cli := &http.Client{Transport: &http.Transport{Proxy: http.ProxyURL(proxyURL)}, Timeout: 5 * time.Second}
	resp, err := cli.Get("http://example.test/")
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusServiceUnavailable {
		t.Errorf("plain HTTP with the path down: status %d, want 503", resp.StatusCode)
	}

	c, _ := net.Dial("tcp", srv.Addr)
	defer c.Close()
	_, _ = c.Write([]byte{5, 1, 0})
	greet := make([]byte, 2)
	_, _ = io.ReadFull(c, greet)
	_, _ = c.Write([]byte{5, 1, 0, 1, 1, 2, 3, 4, 0, 80})
	reply := make([]byte, 10)
	if _, err := io.ReadFull(c, reply); err != nil || reply[1] != 3 {
		t.Errorf("SOCKS5 with the path down: reply %v %v, want code 3 (network unreachable)", reply, err)
	}
}

func TestReroutedConnectionsAreBlockedAndCounted(t *testing.T) {
	var fixed atomic.Bool
	target, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer target.Close()
	go func() {
		for {
			c, err := target.Accept()
			if err != nil {
				return
			}
			c.Close()
		}
	}()
	recovered := make(chan struct{}, 2)
	srv := &Server{Addr: "127.0.0.1:0", Name: "Cisco", Dial: func(ctx context.Context, host string, port int) (net.Conn, error) {
		if fixed.Load() {
			return net.Dial("tcp", target.Addr().String())
		}
		return nil, &ReroutedError{Want: "utun9", Got: "utun8", Local: netip.MustParseAddr("198.18.0.1")}
	}, OnRecovered: func() { recovered <- struct{}{} }}
	if err := srv.Start(); err != nil {
		t.Fatal(err)
	}
	defer srv.Stop()
	addr := srv.ln.Addr().String()

	// HTTP CONNECT: 503 with the reason, never a tunnel.
	c, err := net.Dial("tcp", addr)
	if err != nil {
		t.Fatal(err)
	}
	fmt.Fprintf(c, "CONNECT example.com:443 HTTP/1.1\r\nHost: example.com:443\r\n\r\n")
	resp, err := http.ReadResponse(bufio.NewReader(c), nil)
	if err != nil {
		t.Fatal(err)
	}
	body, _ := io.ReadAll(resp.Body)
	c.Close()
	if resp.StatusCode != http.StatusServiceUnavailable || !strings.Contains(string(body), "utun8 instead of utun9") {
		t.Fatalf("CONNECT: %d %q", resp.StatusCode, body)
	}

	// SOCKS5: "not allowed by ruleset".
	c, err = net.Dial("tcp", addr)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	c.Write([]byte{5, 1, 0})
	greet := make([]byte, 2)
	io.ReadFull(c, greet)
	c.Write(append([]byte{5, 1, 0, 3, byte(len("example.com"))}, append([]byte("example.com"), 1, 187)...))
	reply := make([]byte, 10)
	if _, err := io.ReadFull(c, reply); err != nil {
		t.Fatal(err)
	}
	if reply[1] != 2 {
		t.Fatalf("SOCKS reply code %d, want 2", reply[1])
	}

	if n, at, ok := srv.Rerouted(); n != 2 || at.IsZero() || !ok.IsZero() {
		t.Fatalf("Rerouted() = %d, %v, %v; want 2, a time, and not recovered", n, at, ok)
	}

	// Once the filter lets connections through, the next one to the same port says so.
	fixed.Store(true)
	for i := 0; i < 2; i++ {
		c, err := net.Dial("tcp", addr)
		if err != nil {
			t.Fatal(err)
		}
		fmt.Fprintf(c, "CONNECT example.com:443 HTTP/1.1\r\nHost: example.com:443\r\n\r\n")
		resp, err := http.ReadResponse(bufio.NewReader(c), nil)
		if err != nil || resp.StatusCode != http.StatusOK {
			t.Fatalf("CONNECT after the fix: %v %v", resp, err)
		}
		c.Close()
	}
	select {
	case <-recovered:
	case <-time.After(2 * time.Second):
		t.Fatal("OnRecovered wasn't called")
	}
	select {
	case <-recovered:
		t.Fatal("OnRecovered must be called once per recovery")
	case <-time.After(100 * time.Millisecond):
	}
	if _, at, ok := srv.Rerouted(); ok.Before(at) {
		t.Fatalf("recovered %v should be at or after the last reroute %v", ok, at)
	}
}

func TestLeftThroughCheck(t *testing.T) {
	addrs := []net.Addr{
		&net.IPNet{IP: net.ParseIP("10.70.5.20").To4(), Mask: net.CIDRMask(8, 32)},
		&net.IPNet{IP: net.ParseIP("fe80::1"), Mask: net.CIDRMask(64, 128)},
	}
	if !hasAddr(addrs, netip.MustParseAddr("10.70.5.20")) {
		t.Fatal("the interface's own address must count as leaving through it")
	}
	if hasAddr(addrs, netip.MustParseAddr("198.18.0.1")) {
		t.Fatal("another interface's address must not")
	}
	err := error(&ReroutedError{Want: "utun9", Got: "utun8", Local: netip.MustParseAddr("198.18.0.1")})
	if !errors.Is(err, ErrRerouted) || errors.Is(err, ErrPathDown) {
		t.Fatal("ReroutedError must unwrap to ErrRerouted only")
	}
}
