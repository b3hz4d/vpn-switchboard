package appproxy

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/miekg/dns"
	"golang.org/x/sys/unix"
)

// BindTo returns a dialer Control function that ties a socket to one interface
// (IP_BOUND_IF), so the connection leaves through it whatever the routing table says.
func BindTo(ifindex int) func(network, address string, c syscall.RawConn) error {
	return func(network, address string, c syscall.RawConn) error {
		var serr error
		err := c.Control(func(fd uintptr) {
			if strings.HasSuffix(network, "6") {
				serr = unix.SetsockoptInt(int(fd), unix.IPPROTO_IPV6, unix.IPV6_BOUND_IF, ifindex)
			} else {
				serr = unix.SetsockoptInt(int(fd), unix.IPPROTO_IP, unix.IP_BOUND_IF, ifindex)
			}
		})
		if err != nil {
			return err
		}
		return serr
	}
}

// ErrRerouted means a connection didn't leave through the path's interface: another
// network filter on the Mac took it over and opened it again its own way. Antivirus web
// protection does this (ESET re-opens every HTTP and HTTPS connection itself, following
// the Mac's normal routes), and it ignores the interface the socket was bound to.
var ErrRerouted = errors.New("taken over by another network filter")

// ReroutedError says where a connection went instead of its path, or why it couldn't be
// kept on it.
type ReroutedError struct {
	Want   string         // the path's interface
	Got    string         // where it actually left, if known
	Local  netip.Addr     // its local address
	Remote netip.AddrPort // the server
	// Reason is set when the server couldn't be routed through the path for a filter
	// (another pinned app uses it on another path, or a locked rule keeps it elsewhere).
	Reason string
}

func (e *ReroutedError) Error() string {
	if e.Reason != "" {
		return fmt.Sprintf("%v, and it can't be kept on %s: %s", ErrRerouted, e.Want, e.Reason)
	}
	got := e.Got
	if got == "" {
		got = e.Local.String()
	}
	return fmt.Sprintf("%v: it left through %s instead of %s", ErrRerouted, got, e.Want)
}

func (e *ReroutedError) Unwrap() error { return ErrRerouted }

// hasAddr reports whether a is one of the interface addresses in addrs.
func hasAddr(addrs []net.Addr, a netip.Addr) bool {
	for _, x := range addrs {
		if n, ok := x.(*net.IPNet); ok {
			if b, ok := netip.AddrFromSlice(n.IP); ok && b.Unmap() == a {
				return true
			}
		}
	}
	return false
}

// interfaceWith names the interface that owns address a.
func interfaceWith(a netip.Addr) string {
	ifs, _ := net.Interfaces()
	for _, ifc := range ifs {
		if addrs, err := ifc.Addrs(); err == nil && hasAddr(addrs, a) {
			return ifc.Name
		}
	}
	return ""
}

// checkLeftThrough returns a ReroutedError if conn's local address isn't on ifc. The
// source address follows the interface a connection actually leaves through, so this
// catches filters that re-open connections behind the socket's back.
func checkLeftThrough(conn net.Conn, ifc *net.Interface) error {
	tcp, ok := conn.LocalAddr().(*net.TCPAddr)
	if !ok {
		return nil
	}
	local, ok := netip.AddrFromSlice(tcp.IP)
	if !ok {
		return nil
	}
	local = local.Unmap()
	addrs, err := ifc.Addrs()
	if err != nil || hasAddr(addrs, local) {
		return nil
	}
	rerr := &ReroutedError{Want: ifc.Name, Got: interfaceWith(local), Local: local}
	if r, ok := conn.RemoteAddr().(*net.TCPAddr); ok {
		rerr.Remote = r.AddrPort()
	}
	return rerr
}

// routedConn releases the route its server got when the connection closes.
type routedConn struct {
	net.Conn
	once    sync.Once
	release func()
}

func (c *routedConn) Close() error {
	err := c.Conn.Close()
	c.once.Do(c.release)
	return err
}

func (c *routedConn) CloseWrite() error {
	if cw, ok := c.Conn.(interface{ CloseWrite() error }); ok {
		return cw.CloseWrite()
	}
	return nil
}

// Path describes how to reach one path directly.
type Path struct {
	Interface string
	DNS       []netip.Addr
	// IPv6 allows AAAA answers to be used.
	IPv6 bool
	// Route, when set, sends a server's address into the path before connecting to it and
	// returns a function that ends that. It's for filters that take connections over and
	// open them again the Mac's normal way (antivirus web protection): with the route in
	// place, the re-opened connection goes through the path too.
	Route func(netip.Addr) (release func(), err error)
}

// DialPath connects to host:port through p: names are resolved with p's DNS servers and
// every socket (DNS included) is bound to p's interface.
func DialPath(ctx context.Context, p Path, host string, port int) (net.Conn, error) {
	ifc, err := net.InterfaceByName(p.Interface)
	if err != nil {
		return nil, fmt.Errorf("%w: interface %s is gone", ErrPathDown, p.Interface)
	}
	control := BindTo(ifc.Index)

	var addrs []netip.Addr
	if a, err := netip.ParseAddr(strings.Trim(host, "[]")); err == nil {
		addrs = []netip.Addr{a.Unmap()}
	} else {
		addrs, err = resolve(ctx, host, p, control)
		if err != nil {
			return nil, err
		}
	}

	var lastErr error
	for i, a := range addrs {
		if i == 4 {
			break
		}
		release := func() {}
		if p.Route != nil {
			r, err := p.Route(a)
			if err != nil {
				return nil, &ReroutedError{Want: ifc.Name, Remote: netip.AddrPortFrom(a, uint16(port)), Reason: err.Error()}
			}
			release = r
		}
		d := net.Dialer{Timeout: 10 * time.Second, Control: control}
		conn, err := d.DialContext(ctx, "tcp", net.JoinHostPort(a.String(), strconv.Itoa(port)))
		if err == nil {
			if rerr := checkLeftThrough(conn, ifc); rerr != nil {
				// Never let it out another way; other addresses would go the same way.
				conn.Close()
				release()
				return nil, rerr
			}
			if p.Route != nil {
				return &routedConn{Conn: conn, release: release}, nil
			}
			return conn, nil
		}
		release()
		lastErr = err
	}
	if lastErr == nil {
		lastErr = fmt.Errorf("no addresses for %s", host)
	}
	return nil, lastErr
}

func resolve(ctx context.Context, host string, p Path, control func(string, string, syscall.RawConn) error) ([]netip.Addr, error) {
	if len(p.DNS) == 0 {
		return nil, errors.New("no DNS servers for this path")
	}
	cli := &dns.Client{Net: "udp", Timeout: 3 * time.Second, Dialer: &net.Dialer{Timeout: 3 * time.Second, Control: control}}
	types := []uint16{dns.TypeA}
	if p.IPv6 {
		types = append(types, dns.TypeAAAA)
	}
	var lastErr error
	for _, qtype := range types {
		for _, server := range p.DNS {
			m := new(dns.Msg)
			m.SetQuestion(dns.Fqdn(host), qtype)
			resp, _, err := cli.ExchangeContext(ctx, m, netip.AddrPortFrom(server, 53).String())
			if err != nil {
				lastErr = err
				continue
			}
			if resp.Rcode == dns.RcodeNameError {
				return nil, fmt.Errorf("%s: no such host", host)
			}
			var out []netip.Addr
			for _, rr := range resp.Answer {
				switch r := rr.(type) {
				case *dns.A:
					if a, ok := netip.AddrFromSlice(r.A.To4()); ok {
						out = append(out, a)
					}
				case *dns.AAAA:
					if a, ok := netip.AddrFromSlice(r.AAAA.To16()); ok {
						out = append(out, a)
					}
				}
			}
			if len(out) > 0 {
				return out, nil
			}
			break // answered, but no records of this type: try the next type
		}
	}
	if lastErr == nil {
		lastErr = fmt.Errorf("%s: no addresses", host)
	}
	return nil, lastErr
}
