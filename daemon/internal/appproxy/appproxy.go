// Package appproxy runs the per-path proxies that pinned apps use.
//
// Each proxy listens on 127.0.0.1 and speaks both HTTP (CONNECT, and plain requests with
// an absolute URL) and SOCKS5 on the same port. Every connection goes out through one
// path (Cisco, Shadowrocket or Direct): the daemon's Dialer binds it to that path's
// interface and resolves names with that path's DNS. If the path isn't connected the
// connection fails; it never falls back to another path.
package appproxy

import (
	"bufio"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"vpnswitchboard/internal/tunnel"
)

// ErrPathDown means the proxy's path isn't connected.
var ErrPathDown = errors.New("path not connected")

// Dialer opens a TCP connection to host:port through the proxy's path.
type Dialer func(ctx context.Context, host string, port int) (net.Conn, error)

type Server struct {
	Addr string
	Name string
	Dial Dialer
	Log  func(tunnel.Level, string)
	// OnRecovered is called when connections that were being re-routed leave through the
	// path again (for example once the filter excludes the helper).
	OnRecovered func()

	mu     sync.Mutex
	ln     net.Listener
	active atomic.Int64
	total  atomic.Int64

	rerouted     atomic.Int64
	lastRerouted atomic.Int64 // unix seconds
	reroutePort  atomic.Int64 // the port of the last re-routed connection
	recovered    atomic.Int64 // unix seconds: a connection to that port worked again
}

// dial connects through the path and counts connections another filter took over.
func (s *Server) dial(ctx context.Context, host string, port int) (net.Conn, error) {
	c, err := s.Dial(ctx, host, port)
	now := time.Now().Unix()
	switch {
	case errors.Is(err, ErrRerouted):
		s.rerouted.Add(1)
		s.lastRerouted.Store(now)
		s.reroutePort.Store(int64(port))
	case err == nil:
		// The same kind of connection works again: the filter no longer takes them over.
		last := s.lastRerouted.Load()
		if last != 0 && int64(port) == s.reroutePort.Load() && s.recovered.Load() < last {
			s.recovered.Store(now)
			if s.OnRecovered != nil {
				go s.OnRecovered()
			}
		}
	}
	return c, err
}

// Rerouted returns how many connections were blocked because another network filter
// took them over, when that last happened, and when connections worked again after it
// (zero times mean never).
func (s *Server) Rerouted() (n int64, last, recovered time.Time) {
	unix := func(v int64) time.Time {
		if v == 0 {
			return time.Time{}
		}
		return time.Unix(v, 0)
	}
	return s.rerouted.Load(), unix(s.lastRerouted.Load()), unix(s.recovered.Load())
}

func (s *Server) logf(level tunnel.Level, format string, args ...any) {
	if s.Log != nil {
		s.Log(level, fmt.Sprintf(format, args...))
	}
}

func (s *Server) Start() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.ln != nil {
		return nil
	}
	ln, err := net.Listen("tcp", s.Addr)
	if err != nil {
		return fmt.Errorf("%s app proxy: listen on %s: %w", s.Name, s.Addr, err)
	}
	s.ln = ln
	go s.serve(ln)
	return nil
}

func (s *Server) Stop() {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.ln != nil {
		s.ln.Close()
		s.ln = nil
	}
}

func (s *Server) Running() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.ln != nil
}

// Active is the number of open connections.
func (s *Server) Active() int64 { return s.active.Load() }

// Total is the number of connections handled since start.
func (s *Server) Total() int64 { return s.total.Load() }

// MaxConnections is how many connections one proxy handles at once; more are refused, so a
// misbehaving program can't exhaust the helper.
const MaxConnections = 1024

func (s *Server) serve(ln net.Listener) {
	slots := make(chan struct{}, MaxConnections)
	for {
		c, err := ln.Accept()
		if err != nil {
			return
		}
		select {
		case slots <- struct{}{}:
			go func() {
				defer func() { <-slots }()
				s.handle(c)
			}()
		default:
			c.Close()
		}
	}
}

func (s *Server) handle(c net.Conn) {
	defer c.Close()
	s.active.Add(1)
	s.total.Add(1)
	defer s.active.Add(-1)

	_ = c.SetReadDeadline(time.Now().Add(30 * time.Second))
	br := bufio.NewReader(c)
	first, err := br.Peek(1)
	if err != nil {
		return
	}
	if first[0] == 0x05 {
		s.socks(c, br)
	} else {
		s.http(c, br)
	}
}

// ---- SOCKS5 (RFC 1928, no authentication, CONNECT only) -------------------------------

func socksReply(c net.Conn, code byte) {
	_, _ = c.Write([]byte{5, code, 0, 1, 0, 0, 0, 0, 0, 0})
}

func socksCode(err error) byte {
	var opErr *net.OpError
	switch {
	case errors.Is(err, ErrPathDown):
		return 3 // network unreachable
	case errors.Is(err, ErrRerouted):
		return 2 // not allowed by ruleset
	case errors.As(err, &opErr) && strings.Contains(opErr.Error(), "refused"):
		return 5
	}
	return 4 // host unreachable
}

func (s *Server) socks(c net.Conn, br *bufio.Reader) {
	head := make([]byte, 2)
	if _, err := io.ReadFull(br, head); err != nil || head[0] != 5 {
		return
	}
	methods := make([]byte, int(head[1]))
	if _, err := io.ReadFull(br, methods); err != nil {
		return
	}
	noAuth := false
	for _, m := range methods {
		noAuth = noAuth || m == 0
	}
	if !noAuth {
		_, _ = c.Write([]byte{5, 0xFF})
		return
	}
	_, _ = c.Write([]byte{5, 0})

	req := make([]byte, 4)
	if _, err := io.ReadFull(br, req); err != nil {
		return
	}
	var host string
	switch req[3] {
	case 1:
		b := make([]byte, 4)
		if _, err := io.ReadFull(br, b); err != nil {
			return
		}
		host = netip.AddrFrom4([4]byte(b)).String()
	case 3:
		n, err := br.ReadByte()
		if err != nil {
			return
		}
		b := make([]byte, int(n))
		if _, err := io.ReadFull(br, b); err != nil {
			return
		}
		host = string(b)
	case 4:
		b := make([]byte, 16)
		if _, err := io.ReadFull(br, b); err != nil {
			return
		}
		host = netip.AddrFrom16([16]byte(b)).String()
	default:
		socksReply(c, 8) // address type not supported
		return
	}
	pb := make([]byte, 2)
	if _, err := io.ReadFull(br, pb); err != nil {
		return
	}
	port := int(binary.BigEndian.Uint16(pb))
	if req[1] != 1 {
		socksReply(c, 7) // only CONNECT
		return
	}
	_ = c.SetReadDeadline(time.Time{})

	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	up, err := s.dial(ctx, host, port)
	cancel()
	if err != nil {
		s.logf(tunnel.LevelDebug, "%s proxy: %s:%d: %v", s.Name, host, port, err)
		socksReply(c, socksCode(err))
		return
	}
	socksReply(c, 0)
	pipe(c, br, up)
}

// ---- HTTP proxy ---------------------------------------------------------------------------

var hopHeaders = []string{
	"Connection", "Proxy-Connection", "Keep-Alive", "Proxy-Authenticate", "Proxy-Authorization",
	"Te", "Trailer", "Upgrade",
}

func httpError(c net.Conn, code int, msg string) {
	fmt.Fprintf(c, "HTTP/1.1 %d %s\r\nContent-Type: text/plain; charset=utf-8\r\nConnection: close\r\nContent-Length: %d\r\n\r\n%s",
		code, http.StatusText(code), len(msg)+1, msg+"\n")
}

func (s *Server) failed(c net.Conn, host string, port int, err error) {
	s.logf(tunnel.LevelDebug, "%s proxy: %s:%d: %v", s.Name, host, port, err)
	if errors.Is(err, ErrPathDown) || errors.Is(err, ErrRerouted) {
		httpError(c, http.StatusServiceUnavailable, "VPN Switchboard: "+err.Error())
		return
	}
	httpError(c, http.StatusBadGateway, "VPN Switchboard: "+err.Error())
}

func splitHostPort(hostport string, defaultPort int) (string, int) {
	host, p, err := net.SplitHostPort(hostport)
	if err != nil {
		return strings.Trim(hostport, "[]"), defaultPort
	}
	port, err := strconv.Atoi(p)
	if err != nil {
		port = defaultPort
	}
	return host, port
}

func (s *Server) http(c net.Conn, br *bufio.Reader) {
	req, err := http.ReadRequest(br)
	if err != nil {
		return
	}
	_ = c.SetReadDeadline(time.Time{})
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()

	if req.Method == http.MethodConnect {
		host, port := splitHostPort(req.Host, 443)
		up, err := s.dial(ctx, host, port)
		if err != nil {
			s.failed(c, host, port, err)
			return
		}
		if _, err := io.WriteString(c, "HTTP/1.1 200 Connection established\r\n\r\n"); err != nil {
			up.Close()
			return
		}
		pipe(c, br, up)
		return
	}

	// A plain-HTTP request in absolute form ("GET http://host/path").
	if req.URL == nil || req.URL.Host == "" {
		httpError(c, http.StatusBadRequest, "VPN Switchboard app proxy: this is a proxy; send absolute URLs or CONNECT")
		return
	}
	host, port := splitHostPort(req.URL.Host, 80)
	up, err := s.dial(ctx, host, port)
	if err != nil {
		s.failed(c, host, port, err)
		return
	}
	defer up.Close()
	for _, h := range hopHeaders {
		req.Header.Del(h)
	}
	req.RequestURI = ""
	req.Close = true
	if err := req.Write(up); err != nil {
		httpError(c, http.StatusBadGateway, "VPN Switchboard: "+err.Error())
		return
	}
	resp, err := http.ReadResponse(bufio.NewReader(up), req)
	if err != nil {
		httpError(c, http.StatusBadGateway, "VPN Switchboard: "+err.Error())
		return
	}
	defer resp.Body.Close()
	resp.Close = true
	_ = resp.Write(c)
}

// ---- plumbing -----------------------------------------------------------------------------

type closeWriter interface{ CloseWrite() error }

// pipe copies both ways until both sides are done. client's already-buffered bytes are
// read through br.
func pipe(client net.Conn, br *bufio.Reader, upstream net.Conn) {
	defer upstream.Close()
	done := make(chan struct{}, 2)
	go func() {
		_, _ = io.Copy(upstream, br)
		if cw, ok := upstream.(closeWriter); ok {
			_ = cw.CloseWrite()
		}
		done <- struct{}{}
	}()
	go func() {
		_, _ = io.Copy(client, upstream)
		if cw, ok := client.(closeWriter); ok {
			_ = cw.CloseWrite()
		}
		done <- struct{}{}
	}()
	<-done
	<-done
}
