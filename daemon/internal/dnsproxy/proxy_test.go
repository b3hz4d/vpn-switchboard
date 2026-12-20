package dnsproxy

import (
	"net"
	"net/netip"
	"sync"
	"sync/atomic"
	"testing"

	"github.com/miekg/dns"

	"vpnswitchboard/internal/config"
	"vpnswitchboard/internal/engine"
)

type fakeDecider struct {
	decision engine.Decision
	mu       sync.Mutex
	learned  []netip.Addr
}

func (f *fakeDecider) DecideDNS(string) engine.Decision { return f.decision }
func (f *fakeDecider) Learn(_ engine.Decision, a []netip.Addr) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.learned = append(f.learned, a...)
}

func (f *fakeDecider) learnedNow() []netip.Addr {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]netip.Addr(nil), f.learned...)
}

func freePort(t *testing.T) int {
	l, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	return l.LocalAddr().(*net.UDPAddr).Port
}

// upstream answers A and AAAA for anything and counts the queries it gets.
func upstream(t *testing.T) (port int, queries *atomic.Int32) {
	queries = &atomic.Int32{}
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	srv := &dns.Server{PacketConn: pc, Handler: dns.HandlerFunc(func(w dns.ResponseWriter, r *dns.Msg) {
		queries.Add(1)
		m := new(dns.Msg)
		m.SetReply(r)
		q := r.Question[0]
		switch q.Qtype {
		case dns.TypeA:
			rr, _ := dns.NewRR(q.Name + " 60 IN A 10.9.9.9")
			m.Answer = append(m.Answer, rr)
		case dns.TypeAAAA:
			rr, _ := dns.NewRR(q.Name + " 60 IN AAAA fd00::9")
			m.Answer = append(m.Answer, rr)
		}
		_ = w.WriteMsg(m)
	})}
	go func() { _ = srv.ActivateAndServe() }()
	t.Cleanup(func() { _ = srv.Shutdown() })
	return pc.LocalAddr().(*net.UDPAddr).Port, queries
}

func TestProxyForwardsLearnsAndFilters(t *testing.T) {
	upPort, queries := upstream(t)
	dec := &fakeDecider{decision: engine.Decision{
		Via:        config.ViaCisco,
		Servers:    []netip.Addr{netip.MustParseAddr("127.0.0.1")},
		Rule:       "corp.example.com",
		Learn:      true,
		FilterAAAA: true,
	}}
	listen := netip.AddrPortFrom(netip.MustParseAddr("127.0.0.1"), uint16(freePort(t))).String()
	p := &Proxy{Addr: listen, Decider: dec, Port: uint16(upPort)}
	if err := p.Start(); err != nil {
		t.Fatal(err)
	}
	defer p.Stop()

	cli := &dns.Client{Net: "udp"}
	m := new(dns.Msg)
	m.SetQuestion("wiki.corp.example.com.", dns.TypeA)
	resp, _, err := cli.Exchange(m, listen)
	if err != nil {
		t.Fatal(err)
	}
	if len(resp.Answer) != 1 || resp.Answer[0].(*dns.A).A.String() != "10.9.9.9" {
		t.Fatalf("A answer = %v", resp.Answer)
	}
	if learned := dec.learnedNow(); len(learned) != 1 || learned[0].String() != "10.9.9.9" {
		t.Fatalf("learned = %v, want the answer address", learned)
	}

	// AAAA is answered locally with no records (the tunnel has no IPv6).
	before := queries.Load()
	m.SetQuestion("wiki.corp.example.com.", dns.TypeAAAA)
	resp, _, err = cli.Exchange(m, listen)
	if err != nil || resp.Rcode != dns.RcodeSuccess || len(resp.Answer) != 0 {
		t.Fatalf("AAAA = %v %v, want an empty NOERROR", resp, err)
	}
	if queries.Load() != before {
		t.Error("filtered AAAA query should not reach the upstream")
	}

	// Over TCP too.
	tcp := &dns.Client{Net: "tcp"}
	m.SetQuestion("db.corp.example.com.", dns.TypeA)
	if resp, _, err = tcp.Exchange(m, listen); err != nil || len(resp.Answer) != 1 {
		t.Fatalf("TCP query = %v %v", resp, err)
	}
}

func TestProxyServfailWithoutUpstream(t *testing.T) {
	dec := &fakeDecider{decision: engine.Decision{Via: config.ViaDirect}}
	listen := netip.AddrPortFrom(netip.MustParseAddr("127.0.0.1"), uint16(freePort(t))).String()
	p := &Proxy{Addr: listen, Decider: dec}
	if err := p.Start(); err != nil {
		t.Fatal(err)
	}
	defer p.Stop()
	m := new(dns.Msg)
	m.SetQuestion("example.com.", dns.TypeA)
	resp, _, err := (&dns.Client{}).Exchange(m, listen)
	if err != nil || resp.Rcode != dns.RcodeServerFailure {
		t.Fatalf("got %v %v, want SERVFAIL", resp, err)
	}
}
