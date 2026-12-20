// Package dnsproxy is the local resolver that makes domain rules work.
//
// Every query is matched against the rules: the name is resolved by the DNS servers of
// the tunnel it belongs to (so internal names resolve, and nothing leaks to the wrong
// resolver), and the answers are handed to the routing engine, which adds host routes
// before the answer is returned.
package dnsproxy

import (
	"errors"
	"fmt"
	"net"
	"net/netip"
	"strings"
	"sync"
	"time"

	"github.com/miekg/dns"

	"vpnswitchboard/internal/engine"
	"vpnswitchboard/internal/tunnel"
)

type Decider interface {
	DecideDNS(name string) engine.Decision
	Learn(d engine.Decision, addrs []netip.Addr)
}

type Proxy struct {
	Addr    string // e.g. 127.0.0.1:53
	Decider Decider
	Log     func(tunnel.Level, string)
	// Port is the upstream port (53; tests override it).
	Port uint16

	mu      sync.Mutex
	udp     *dns.Server
	tcp     *dns.Server
	udpCli  *dns.Client
	tcpCli  *dns.Client
	running bool
}

func (p *Proxy) logf(level tunnel.Level, format string, args ...any) {
	if p.Log != nil {
		p.Log(level, fmt.Sprintf(format, args...))
	}
}

func (p *Proxy) Start() error {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.running {
		return nil
	}
	if p.Port == 0 {
		p.Port = 53
	}
	pc, err := net.ListenPacket("udp", p.Addr)
	if err != nil {
		return fmt.Errorf("DNS proxy: listen on %s: %w", p.Addr, err)
	}
	ln, err := net.Listen("tcp", p.Addr)
	if err != nil {
		pc.Close()
		return fmt.Errorf("DNS proxy: listen on %s/tcp: %w", p.Addr, err)
	}
	p.udpCli = &dns.Client{Net: "udp", Timeout: 2500 * time.Millisecond, UDPSize: 4096}
	p.tcpCli = &dns.Client{Net: "tcp", Timeout: 4 * time.Second}
	p.udp = &dns.Server{PacketConn: pc, Handler: p}
	p.tcp = &dns.Server{Listener: ln, Handler: p}
	go func() { _ = p.udp.ActivateAndServe() }()
	go func() { _ = p.tcp.ActivateAndServe() }()
	p.running = true
	return nil
}

func (p *Proxy) Stop() {
	p.mu.Lock()
	defer p.mu.Unlock()
	if !p.running {
		return
	}
	_ = p.udp.Shutdown()
	_ = p.tcp.Shutdown()
	p.running = false
}

func (p *Proxy) Running() bool {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.running
}

func (p *Proxy) ServeDNS(w dns.ResponseWriter, req *dns.Msg) {
	if len(req.Question) != 1 {
		reply := new(dns.Msg)
		reply.SetRcode(req, dns.RcodeFormatError)
		_ = w.WriteMsg(reply)
		return
	}
	q := req.Question[0]
	name := strings.TrimSuffix(strings.ToLower(q.Name), ".")
	d := p.Decider.DecideDNS(name)

	if d.Block {
		// A locked rule whose path isn't connected: the name doesn't resolve, so nothing
		// can reach it some other way.
		reply := new(dns.Msg)
		reply.SetRcode(req, dns.RcodeNameError)
		_ = w.WriteMsg(reply)
		return
	}
	if d.FilterAAAA && q.Qtype == dns.TypeAAAA {
		// No IPv6 in that tunnel: answer "no AAAA records" so apps use IPv4 (through the tunnel).
		reply := new(dns.Msg)
		reply.SetReply(req)
		reply.RecursionAvailable = true
		_ = w.WriteMsg(reply)
		return
	}

	resp, err := p.forward(req, d.Servers)
	if err != nil {
		p.logf(tunnel.LevelDebug, "DNS %s (%s via %s): %v", name, dns.TypeToString[q.Qtype], d.Via, err)
		reply := new(dns.Msg)
		reply.SetRcode(req, dns.RcodeServerFailure)
		_ = w.WriteMsg(reply)
		return
	}

	if d.FilterAAAA {
		resp.Answer = withoutAAAA(resp.Answer)
	}
	if d.Learn {
		var addrs []netip.Addr
		for _, rr := range resp.Answer {
			switch r := rr.(type) {
			case *dns.A:
				if a, ok := netip.AddrFromSlice(r.A.To4()); ok {
					addrs = append(addrs, a)
				}
			case *dns.AAAA:
				if a, ok := netip.AddrFromSlice(r.AAAA.To16()); ok {
					addrs = append(addrs, a)
				}
			}
		}
		p.Decider.Learn(d, addrs)
	}
	resp.Id = req.Id
	if w.LocalAddr().Network() != "tcp" {
		size := dns.MinMsgSize
		if opt := req.IsEdns0(); opt != nil && int(opt.UDPSize()) > size {
			size = int(opt.UDPSize())
		}
		resp.Truncate(size) // the client retries over TCP if this sets TC
	}
	_ = w.WriteMsg(resp)
}

func withoutAAAA(rrs []dns.RR) []dns.RR {
	out := rrs[:0]
	for _, rr := range rrs {
		if rr.Header().Rrtype != dns.TypeAAAA {
			out = append(out, rr)
		}
	}
	return out
}

// forward asks each server in turn: UDP first, TCP when the answer was truncated.
func (p *Proxy) forward(req *dns.Msg, servers []netip.Addr) (*dns.Msg, error) {
	if len(servers) == 0 {
		return nil, errors.New("no DNS servers for this route")
	}
	var lastErr error
	for _, s := range servers {
		addr := netip.AddrPortFrom(s, p.Port).String()
		if addr == p.Addr {
			continue // never forward to ourselves
		}
		resp, _, err := p.udpCli.Exchange(req, addr)
		if err == nil && resp.Truncated {
			resp, _, err = p.tcpCli.Exchange(req, addr)
		}
		if err == nil {
			return resp, nil
		}
		lastErr = err
	}
	if lastErr == nil {
		lastErr = errors.New("no usable DNS servers")
	}
	return nil, lastErr
}
