package engine

import (
	"net/netip"
	"strings"
	"sync"
	"testing"
	"time"

	"vpnswitchboard/internal/config"
	"vpnswitchboard/internal/system"
	"vpnswitchboard/internal/tunnel"
)

type fakeRunner struct {
	mu   sync.Mutex
	cmds []string
}

func (f *fakeRunner) Run(name string, args ...string) (string, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.cmds = append(f.cmds, strings.Join(append([]string{name}, args...), " "))
	return "", nil
}

func (f *fakeRunner) RunInput(_ string, name string, args ...string) (string, error) {
	return f.Run(name, args...)
}

func (f *fakeRunner) take() []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	out := f.cmds
	f.cmds = nil
	return out
}

func routes(e *Engine) map[string]string {
	out := map[string]string{}
	for _, r := range e.Installed() {
		out[r.Prefix.String()] = r.Target()
	}
	return out
}

func addrs(s ...string) []netip.Addr {
	var out []netip.Addr
	for _, a := range s {
		out = append(out, netip.MustParseAddr(a))
	}
	return out
}

const gw = "via 192.168.77.254"

var (
	ciscoInfo = &tunnel.Info{
		Ifname:    "utun4",
		Addresses: []netip.Prefix{netip.MustParsePrefix("10.70.5.17/24")},
		DNS:       addrs("10.0.0.53"),
		Domains:   []string{"corp.example.com"},
		Endpoints: addrs("93.184.216.34"),
	}
	shadowInfo = &tunnel.Info{
		// What the helper finds for the Shadowrocket app: another app's tunnel that answers
		// DNS for every name, with fake IPs.
		Name: "Shadowrocket", External: true, OwnsDNS: true,
		FakeRanges: []netip.Prefix{netip.MustParsePrefix("198.18.0.0/15")},
		Ifname:     "utun8",
		Addresses:  []netip.Prefix{netip.MustParsePrefix("198.18.0.1/32")},
		DNS:        addrs("198.18.0.2"),
	}
	physical = system.Physical{Gateway: netip.MustParseAddr("192.168.77.254"), Interface: "en0"}
)

func routing(defaultVia config.Via, mode config.Mode) config.Routing {
	return config.Routing{
		DefaultVia:      defaultVia,
		Mode:            mode,
		UseCiscoDomains: true,
		BlockIPv6Leaks:  true,
		Rules: []config.Rule{
			{Match: "intranet.example.org", Via: config.ViaCisco},
			{Match: "*.svc.example.net", Via: config.ViaCisco},
			{Match: "10.0.0.0/8", Via: config.ViaCisco},
			{Match: "bank.ir", Via: config.ViaDirect},
			{Match: "192.0.2.0/24", Via: config.ViaDirect},
			{Match: "203.0.113.0/24", Via: config.ViaShadowrocket},
		},
	}
}

// newEngine sets up the usual picture: Shadowrocket running and owning the system default
// route and DNS, Cisco connected.
func newEngine(t *testing.T, defaultVia config.Via, mode config.Mode) (*Engine, *fakeRunner) {
	t.Helper()
	run := &fakeRunner{}
	e := New(run, nil)
	if errs := e.SetRouting(routing(defaultVia, mode)); len(errs) > 0 {
		t.Fatal(errs)
	}
	e.SetCiscoServer("secure.example.ir", true)
	e.SetPhysical(physical, BaseShadowrocket)
	e.SetDirectDNS(addrs("1.1.1.1", "8.8.8.8"))
	e.SetTunnel(config.ViaShadowrocket, shadowInfo)
	e.SetTunnel(config.ViaCisco, ciscoInfo)
	if err := e.Reconcile(); err != nil {
		t.Fatal(err)
	}
	return e, run
}

func expectRoutes(t *testing.T, e *Engine, want map[string]string) {
	t.Helper()
	got := routes(e)
	for k, v := range want {
		if v == "" {
			if _, ok := got[k]; ok {
				t.Errorf("route %s should not exist (it's %q)", k, got[k])
			}
			continue
		}
		if got[k] != v {
			t.Errorf("route %s = %q, want %q", k, got[k], v)
		}
	}
}

func TestRulesWithShadowrocketAsDefault(t *testing.T) {
	e, run := newEngine(t, config.ViaShadowrocket, config.ModeRules)
	expectRoutes(t, e, map[string]string{
		"0.0.0.0/1":        "", // Shadowrocket already owns the default route
		"10.70.5.0/24":     "utun4",
		"10.0.0.0/8":       "utun4",
		"192.0.2.0/24":     gw,
		"203.0.113.0/24":   "utun8",
		"10.0.0.53/32":     "utun4",
		"1.1.1.1/32":       gw, // so Shadowrocket can't intercept direct lookups
		"8.8.8.8/32":       gw,
		"93.184.216.34/32": gw, // the Cisco gateway stays on the physical network
		"198.18.0.2/32":    "",
	})
	if cmds := strings.Join(run.take(), "\n"); !strings.Contains(cmds, "/sbin/route -n add -inet -net 10.0.0.0/8 -interface utun4") {
		t.Errorf("expected a route command, got:\n%s", cmds)
	}

	d := e.DecideDNS("wiki.intranet.example.org")
	if d.Via != config.ViaCisco || !d.Learn || d.Servers[0].String() != "10.0.0.53" {
		t.Fatalf("Cisco domain decision = %+v", d)
	}
	e.Learn(d, addrs("172.20.1.1"))
	if d := e.DecideDNS("git.corp.example.com"); d.Via != config.ViaCisco {
		t.Errorf("domain announced by the Cisco gateway = %+v", d)
	}
	if d := e.DecideDNS("api.svc.example.net"); d.Via != config.ViaCisco {
		t.Errorf("wildcard rule = %+v", d)
	}

	d = e.DecideDNS("www.bank.ir")
	if d.Via != config.ViaDirect || !d.Learn || !d.FilterAAAA || d.Servers[0].String() != "1.1.1.1" {
		t.Fatalf("direct domain decision = %+v", d)
	}
	e.Learn(d, addrs("185.1.2.3"))

	d = e.DecideDNS("example.com")
	if d.Via != config.ViaShadowrocket || d.Learn || d.FilterAAAA || d.Servers[0].String() != "198.18.0.2" {
		t.Errorf("unmatched name should go to Shadowrocket's DNS: %+v", d)
	}
	e.Learn(Decision{Via: config.ViaShadowrocket, Rule: "x", Learn: true}, addrs("198.18.0.77"))

	d = e.DecideDNS("secure.example.ir")
	if d.Via != config.ViaDirect || !d.Learn {
		t.Errorf("Cisco gateway name = %+v", d)
	}
	e.Learn(d, addrs("93.184.216.35"))

	expectRoutes(t, e, map[string]string{
		"172.20.1.1/32":    "utun4",
		"185.1.2.3/32":     gw,
		"198.18.0.77/32":   "", // fake IP: already Shadowrocket's
		"93.184.216.35/32": gw,
	})

	domains, all := e.ResolverDomains()
	list := " " + strings.Join(domains, " ") + " "
	for _, want := range []string{"intranet.example.org", "svc.example.net", "bank.ir", "corp.example.com", "secure.example.ir"} {
		if !strings.Contains(list, " "+want+" ") {
			t.Errorf("resolver domains %v missing %s", domains, want)
		}
	}
	if all || strings.Contains(list, " com ") {
		t.Errorf("Shadowrocket answers unmatched names itself; no TLD resolvers expected (all=%v)", all)
	}

	ex, _ := e.Explain("example.com")
	if ex.Via != config.ViaShadowrocket || !strings.Contains(ex.Reason, "Shadowrocket") {
		t.Errorf("Explain(example.com) = %+v", ex)
	}
	ex, _ = e.Explain("10.9.9.9")
	if ex.Via != config.ViaCisco {
		t.Errorf("Explain(10.9.9.9) = %+v", ex)
	}
}

func TestForceDirectIgnoresRulesWithoutDisconnecting(t *testing.T) {
	e, _ := newEngine(t, config.ViaShadowrocket, config.ModeRules)
	e.Learn(e.DecideDNS("wiki.intranet.example.org"), addrs("172.20.1.1"))

	e.SetRouting(routing(config.ViaShadowrocket, config.Mode(config.ViaDirect)))
	_ = e.Reconcile()
	expectRoutes(t, e, map[string]string{
		"0.0.0.0/1":        gw,
		"128.0.0.0/1":      gw,
		"10.0.0.0/8":       "", // rules are off
		"172.20.1.1/32":    "",
		"10.0.0.53/32":     "utun4", // Cisco stays connected
		"93.184.216.34/32": gw,
	})
	if d := e.DecideDNS("wiki.intranet.example.org"); d.Via != config.ViaDirect {
		t.Errorf("forced direct should ignore domain rules: %+v", d)
	}
	domains, all := e.ResolverDomains()
	list := " " + strings.Join(domains, " ") + " "
	if !all || !strings.Contains(list, " com ") || !strings.Contains(list, " ir ") {
		t.Error("forcing direct past Shadowrocket needs the local resolver for every name")
	}
	if st := e.Status(); st.EffectiveMode != config.Mode(config.ViaDirect) || st.Target != config.ViaDirect {
		t.Errorf("status = %+v", st)
	}
}

func TestForceCiscoAndForceShadowrocket(t *testing.T) {
	e, _ := newEngine(t, config.ViaShadowrocket, config.Mode(config.ViaCisco))
	expectRoutes(t, e, map[string]string{"0.0.0.0/1": "utun4", "128.0.0.0/1": "utun4", "192.0.2.0/24": ""})
	if d := e.DecideDNS("example.com"); d.Via != config.ViaCisco || d.Servers[0].String() != "10.0.0.53" {
		t.Errorf("forced Cisco decision = %+v", d)
	}

	e.SetRouting(routing(config.ViaDirect, config.Mode(config.ViaShadowrocket)))
	_ = e.Reconcile()
	expectRoutes(t, e, map[string]string{"0.0.0.0/1": "", "10.0.0.0/8": "", "93.184.216.34/32": gw})
	domains, all := e.ResolverDomains()
	if all || len(domains) != 1 || domains[0] != "secure.example.ir" {
		t.Errorf("forced Shadowrocket: only the Cisco gateway needs the local resolver, got %v (all=%v)", domains, all)
	}
}

func TestDefaultCiscoPastShadowrocket(t *testing.T) {
	e, _ := newEngine(t, config.ViaCisco, config.ModeRules)
	expectRoutes(t, e, map[string]string{"0.0.0.0/1": "utun4", "192.0.2.0/24": gw, "203.0.113.0/24": "utun8"})
	if _, all := e.ResolverDomains(); !all {
		t.Error("a Cisco default needs every name resolved locally while Shadowrocket runs")
	}
}

func TestWithoutShadowrocket(t *testing.T) {
	run := &fakeRunner{}
	e := New(run, nil)
	e.SetRouting(routing(config.ViaShadowrocket, config.Mode(config.ViaShadowrocket)))
	e.SetPhysical(physical, BaseDirect)
	e.SetDirectDNS(addrs("1.1.1.1"))
	e.SetTunnel(config.ViaCisco, ciscoInfo)
	_ = e.Reconcile()
	st := e.Status()
	if st.EffectiveMode != config.ModeRules || st.Target != config.ViaDirect || st.Note == "" {
		t.Errorf("forced Shadowrocket without Shadowrocket should fall back to rules: %+v", st)
	}
	expectRoutes(t, e, map[string]string{
		"0.0.0.0/1":      "",
		"1.1.1.1/32":     "", // everything is direct anyway
		"10.0.0.0/8":     "utun4",
		"192.0.2.0/24":   gw,
		"203.0.113.0/24": "", // Shadowrocket isn't there
	})
	if _, all := e.ResolverDomains(); all {
		t.Error("without Shadowrocket the network's own DNS answers unmatched names")
	}
}

func TestServerPinnedBeforeTunnelStarts(t *testing.T) {
	e, _ := newEngine(t, config.ViaShadowrocket, config.ModeRules)
	e.SetTunnel(config.ViaCisco, nil)
	e.SetPendingEndpoints(config.ViaCisco, addrs("93.184.216.36", "198.18.0.49"))
	_ = e.Reconcile()
	expectRoutes(t, e, map[string]string{"93.184.216.36/32": gw, "198.18.0.49/32": ""})
	e.SetPendingEndpoints(config.ViaCisco, nil)
	_ = e.Reconcile()
	expectRoutes(t, e, map[string]string{"93.184.216.36/32": ""})
}

func TestRuleChangeDropsLearnedRoutes(t *testing.T) {
	e, _ := newEngine(t, config.ViaShadowrocket, config.ModeRules)
	e.Learn(e.DecideDNS("a.intranet.example.org"), addrs("172.20.9.9"))
	expectRoutes(t, e, map[string]string{"172.20.9.9/32": "utun4"})
	e.SetRouting(config.Routing{DefaultVia: config.ViaShadowrocket, Mode: config.ModeRules})
	_ = e.Reconcile()
	expectRoutes(t, e, map[string]string{"172.20.9.9/32": ""})
}

func TestTeardown(t *testing.T) {
	e, run := newEngine(t, config.ViaCisco, config.ModeRules)
	run.take()
	e.Teardown()
	if n := len(e.Installed()); n != 0 {
		t.Errorf("%d routes left after teardown", n)
	}
	deletes := 0
	for _, c := range run.take() {
		if strings.Contains(c, " delete ") {
			deletes++
		}
	}
	if deletes == 0 {
		t.Error("teardown issued no route deletions")
	}
}

func TestResolverDomainFor(t *testing.T) {
	cases := map[string]string{
		"corp.example.com":   "corp.example.com",
		"*.svc.example.net":  "svc.example.net",
		"app-??.example.com": "example.com",
		"*.com":              "",
		"10.0.0.0/8":         "",
	}
	for in, want := range cases {
		if got := resolverDomainFor(in); got != want {
			t.Errorf("resolverDomainFor(%q) = %q, want %q", in, got, want)
		}
	}
}

func lockedRouting(mode config.Mode) config.Routing {
	r := routing(config.ViaShadowrocket, mode)
	r.Rules = append(r.Rules,
		config.Rule{Match: "payroll.example.org", Via: config.ViaCisco, Lock: true},
		config.Rule{Match: "172.31.0.0/16", Via: config.ViaCisco, Lock: true},
	)
	return r
}

func TestLockedRulesBlockInsteadOfFallingBack(t *testing.T) {
	e, _ := newEngine(t, config.ViaShadowrocket, config.ModeRules)
	e.SetRouting(lockedRouting(config.ModeRules))
	_ = e.Reconcile()
	d := e.DecideDNS("pay.payroll.example.org")
	if d.Via != config.ViaCisco || !d.Lock || d.Block {
		t.Fatalf("locked rule with Cisco up = %+v", d)
	}
	e.Learn(d, addrs("172.20.7.7"))
	expectRoutes(t, e, map[string]string{"172.31.0.0/16": "utun4", "172.20.7.7/32": "utun4"})

	// Cisco drops: the locked range and the learned address are blocked, the unlocked
	// Cisco range just stops being routed (so it falls back to the default).
	e.SetTunnel(config.ViaCisco, nil)
	_ = e.Reconcile()
	expectRoutes(t, e, map[string]string{"172.31.0.0/16": "blocked", "172.20.7.7/32": "blocked", "10.0.0.0/8": ""})
	if d := e.DecideDNS("pay.payroll.example.org"); !d.Block {
		t.Errorf("locked name with Cisco down should be blocked: %+v", d)
	}
	if d := e.DecideDNS("wiki.intranet.example.org"); d.Block || d.Via != config.ViaShadowrocket {
		t.Errorf("unlocked name with Cisco down falls back to the default: %+v", d)
	}
	ex, _ := e.Explain("172.31.4.4")
	if !ex.Blocked || !strings.Contains(ex.Reason, "locked") {
		t.Errorf("Explain(locked range, Cisco down) = %+v", ex)
	}
	ex, _ = e.Explain("payroll.example.org")
	if !ex.Blocked {
		t.Errorf("Explain(locked domain, Cisco down) = %+v", ex)
	}

	// Cisco comes back: normal routes again.
	e.SetTunnel(config.ViaCisco, ciscoInfo)
	_ = e.Reconcile()
	expectRoutes(t, e, map[string]string{"172.31.0.0/16": "utun4", "172.20.7.7/32": "utun4"})
}

func TestLockedRulesSurviveForcedModes(t *testing.T) {
	e, _ := newEngine(t, config.ViaShadowrocket, config.ModeRules)
	e.SetRouting(lockedRouting(config.Mode(config.ViaShadowrocket)))
	_ = e.Reconcile()
	expectRoutes(t, e, map[string]string{"172.31.0.0/16": "utun4", "10.0.0.0/8": ""})
	if d := e.DecideDNS("payroll.example.org"); d.Via != config.ViaCisco {
		t.Errorf("forced Shadowrocket must not move a locked rule: %+v", d)
	}
	if d := e.DecideDNS("wiki.intranet.example.org"); d.Via != config.ViaShadowrocket {
		t.Errorf("unlocked rules are paused in forced mode: %+v", d)
	}
	domains, _ := e.ResolverDomains()
	if !strings.Contains(" "+strings.Join(domains, " ")+" ", " payroll.example.org ") {
		t.Errorf("a locked domain needs the local resolver even when forced: %v", domains)
	}
}

func TestMasterSwitchOff(t *testing.T) {
	e, _ := newEngine(t, config.ViaCisco, config.ModeRules)
	e.SetRouting(lockedRouting(config.ModeRules))
	e.SetEnabled(false)
	_ = e.Reconcile()
	got := routes(e)
	if len(got) != 1 || got["93.184.216.34/32"] != gw {
		t.Errorf("switched off, only the Cisco gateway pin may stay; got %v", got)
	}
	if domains, _ := e.ResolverDomains(); len(domains) != 0 {
		t.Errorf("switched off, no resolver files: %v", domains)
	}
	if st := e.Status(); st.Enabled || st.Note == "" {
		t.Errorf("status = %+v", st)
	}
	e.SetEnabled(true)
	_ = e.Reconcile()
	expectRoutes(t, e, map[string]string{"0.0.0.0/1": "", "10.0.0.0/8": "utun4", "172.31.0.0/16": "utun4", "1.1.1.1/32": gw})
}

func TestScopedDefaultsForAppProxies(t *testing.T) {
	e, run := newEngine(t, config.ViaShadowrocket, config.ModeRules)
	keys := map[string]bool{}
	for _, r := range e.Installed() {
		keys[r.Key()] = true
	}
	if !keys["utun4|0.0.0.0/0"] || !keys["utun8|0.0.0.0/0"] {
		t.Errorf("each tunnel needs an interface-scoped default for the app proxies: %v", keys)
	}
	if cmds := strings.Join(run.take(), "\n"); !strings.Contains(cmds, "-net 0.0.0.0/0 -interface utun4 -ifscope utun4") {
		t.Errorf("scoped route command missing:\n%s", cmds)
	}
	ifname, dns, ok := e.PathInfo(config.ViaCisco)
	if !ok || ifname != "utun4" || dns[0].String() != "10.0.0.53" {
		t.Errorf("PathInfo(cisco) = %s %v %v", ifname, dns, ok)
	}
	if ifname, _, _ := e.PathInfo(config.ViaDirect); ifname != "en0" {
		t.Errorf("PathInfo(direct) = %s", ifname)
	}
}

// Several VPNs at once: a WireGuard tunnel this helper runs and another app's WireGuard
// VPN, beside Cisco and Shadowrocket, each the target of its own rules.
func TestManyTunnels(t *testing.T) {
	e, _ := newEngine(t, config.ViaShadowrocket, config.ModeRules)
	r := routing(config.ViaShadowrocket, config.ModeRules)
	r.Rules = append(r.Rules,
		config.Rule{Match: "172.20.0.0/16", Via: "wg-home"},
		config.Rule{Match: "nas.home.example", Via: "wg-home"},
		config.Rule{Match: "100.100.0.0/16", Via: "app-office"},
		config.Rule{Match: "198.51.100.0/24", Via: "wg-home", Lock: true},
	)
	e.SetRouting(r)
	e.SetTitles(map[config.Via]string{"wg-home": "Home", "app-office": "Office"})
	e.SetPendingEndpoints("wg-home", addrs("203.0.113.200"))
	e.SetTunnel("wg-home", &tunnel.Info{
		Ifname:    "utun12",
		Addresses: []netip.Prefix{netip.MustParsePrefix("10.66.0.2/32")},
		DNS:       addrs("10.66.0.1"),
		Domains:   []string{"home.example"},
		Networks:  []netip.Prefix{netip.MustParsePrefix("10.66.0.0/24"), netip.MustParsePrefix("0.0.0.0/0")},
		Endpoints: addrs("203.0.113.200"),
	})
	e.SetTunnel("app-office", &tunnel.Info{Ifname: "utun13", External: true, Addresses: []netip.Prefix{netip.MustParsePrefix("10.77.0.5/24")}})
	if err := e.Reconcile(); err != nil {
		t.Fatal(err)
	}
	expectRoutes(t, e, map[string]string{
		"172.20.0.0/16":    "utun12", // rule → helper-run WireGuard
		"100.100.0.0/16":   "utun13", // rule → another app's VPN
		"198.51.100.0/24":  "utun12", // locked rule, path up
		"10.66.0.0/24":     "utun12", // the WireGuard config's own network
		"10.66.0.1/32":     "utun12", // its DNS server
		"203.0.113.200/32": gw,       // its server stays on the physical network
		"10.77.0.0/24":     "",       // another app routes its own network
		"0.0.0.0/1":        "",       // a default in AllowedIPs isn't a route
	})
	// Its announced domain goes through it, resolved with its DNS.
	if d := e.DecideDNS("files.home.example"); d.Via != "wg-home" || !d.Learn || d.Servers[0].String() != "10.66.0.1" {
		t.Fatalf("decision for a WireGuard domain = %+v", d)
	}
	if d := e.DecideDNS("nas.home.example"); d.Via != "wg-home" {
		t.Fatalf("domain rule to WireGuard = %+v", d)
	}
	// Messages use the connection's name.
	ex, _ := e.Explain("100.100.1.1")
	if ex.Via != "app-office" {
		t.Fatalf("explain = %+v", ex)
	}
	e.SetTunnel("wg-home", nil)
	_ = e.Reconcile()
	ex, _ = e.Explain("198.51.100.7")
	if !ex.Blocked || !strings.Contains(ex.Reason, "Home isn't connected") {
		t.Fatalf("locked rule with its WireGuard down = %+v", ex)
	}
}

func TestDefaultThroughAWireGuardTunnel(t *testing.T) {
	e, _ := newEngine(t, "wg-home", config.ModeRules)
	e.SetTunnel("wg-home", &tunnel.Info{Ifname: "utun12", Addresses: []netip.Prefix{netip.MustParsePrefix("10.66.0.2/32")}, Endpoints: addrs("203.0.113.200")})
	if err := e.Reconcile(); err != nil {
		t.Fatal(err)
	}
	expectRoutes(t, e, map[string]string{
		"0.0.0.0/1":        "utun12",
		"128.0.0.0/1":      "utun12",
		"203.0.113.200/32": gw,
		"10.0.0.0/8":       "utun4", // rules still win
	})
	if st := e.Status(); st.Target != "wg-home" {
		t.Fatalf("target = %v", st.Target)
	}
	// The DNS owner is still Shadowrocket, so every name has to come to the local resolver.
	if _, all := e.ResolverDomains(); !all {
		t.Fatal("with the default away from the DNS owner, the local resolver must answer all names")
	}
}

// A filter (ESET) re-opens pinned apps' connections the Mac's normal way: their servers are
// routed through the app's path while in use.
func TestServersOfPinnedApps(t *testing.T) {
	e, _ := newEngine(t, config.ViaShadowrocket, config.ModeRules)
	server := netip.MustParseAddr("140.82.121.4")
	release, err := e.PinServer(config.ViaCisco, server)
	if err != nil {
		t.Fatal(err)
	}
	expectRoutes(t, e, map[string]string{"140.82.121.4/32": "utun4"})
	if n := e.ServerCount(config.ViaCisco); n != 1 {
		t.Fatalf("ServerCount = %d", n)
	}
	// A second connection to it shares the route.
	release2, err := e.PinServer(config.ViaCisco, server)
	if err != nil {
		t.Fatal(err)
	}
	// An app pinned to another path can't take it while it's in use.
	if _, err := e.PinServer(config.ViaShadowrocket, server); err == nil || !strings.Contains(err.Error(), "in use by an app pinned to Cisco") {
		t.Fatalf("conflict = %v", err)
	}
	// Locked rules and VPN servers stay where they are.
	r := routing(config.ViaShadowrocket, config.ModeRules)
	r.Rules = append(r.Rules, config.Rule{Match: "198.51.100.0/24", Via: config.ViaCisco, Lock: true})
	e.SetRouting(r)
	if _, err := e.PinServer(config.ViaShadowrocket, netip.MustParseAddr("198.51.100.9")); err == nil || !strings.Contains(err.Error(), "locked rule") {
		t.Fatalf("locked rule = %v", err)
	}
	if _, err := e.PinServer(config.ViaShadowrocket, netip.MustParseAddr("93.184.216.34")); err == nil || !strings.Contains(err.Error(), "VPN server") {
		t.Fatalf("a VPN server = %v", err)
	}
	// Fake addresses need no route.
	if rel, err := e.PinServer(config.ViaShadowrocket, netip.MustParseAddr("198.18.0.77")); err != nil || rel == nil {
		t.Fatalf("fake address = %v", err)
	}
	// Released by both, then expired: the route goes.
	release()
	release() // twice is harmless
	e.ExpireServers(time.Hour)
	expectRoutes(t, e, map[string]string{"140.82.121.4/32": "utun4"})
	release2()
	e.ExpireServers(0)
	expectRoutes(t, e, map[string]string{"140.82.121.4/32": ""})
	// Free again: another path may use it now.
	if _, err := e.PinServer(config.ViaShadowrocket, server); err != nil {
		t.Fatal(err)
	}
	expectRoutes(t, e, map[string]string{"140.82.121.4/32": "utun8"})
	ex, _ := e.Explain("140.82.121.4")
	if ex.Via != config.ViaShadowrocket || !strings.Contains(ex.Reason, "pinned") {
		t.Fatalf("explain = %+v", ex)
	}
}
