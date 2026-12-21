package engine

import (
	"net/netip"
	"strings"
	"sync"
	"testing"

	"vpnswitchboard/internal/config"
	"vpnswitchboard/internal/system"
)

// kernelSim plays the kernel's routing table: route add/change/delete change it, a route
// that's already there makes "add" fail, and other programs can change it. Failures are
// reported like macOS's route(8) does: exit status 0, the reason printed.
type kernelSim struct {
	mu    sync.Mutex
	table map[string]system.KernelRoute
	cmds  []string
}

func (k *kernelSim) Run(name string, args ...string) (string, error) {
	k.mu.Lock()
	defer k.mu.Unlock()
	k.cmds = append(k.cmds, strings.Join(append([]string{name}, args...), " "))
	if !strings.HasSuffix(name, "route") || len(args) < 5 {
		return "", nil
	}
	op := args[1]
	var p netip.Prefix
	if args[3] == "-host" {
		a := netip.MustParseAddr(args[4])
		p = netip.PrefixFrom(a, a.BitLen())
	} else {
		p = netip.MustParsePrefix(args[4])
	}
	kr := system.KernelRoute{Prefix: p}
	rest := args[5:]
	for i := 0; i < len(rest); i++ {
		switch rest[i] {
		case "-interface":
			kr.Interface = rest[i+1]
			i++
		case "-reject":
			kr.Reject = true
		case "-ifscope":
			kr.Scoped = true
			kr.Interface = rest[i+1]
			i++
		default:
			if a, err := netip.ParseAddr(rest[i]); err == nil {
				kr.Gateway = a
			}
		}
	}
	if kr.Reject {
		kr.Gateway = netip.Addr{}
	} else if kr.Gateway.IsValid() && kr.Interface == "" {
		kr.Interface = "en0"
	}
	key := kr.Key()
	what := op + " net " + p.Addr().String()
	switch op {
	case "add":
		if _, ok := k.table[key]; ok {
			return "route: writing to routing socket: File exists\n" + what + ": File exists\n", nil
		}
		k.table[key] = kr
	case "change":
		if _, ok := k.table[key]; !ok {
			return "route: writing to routing socket: not in table\n" + what + ": not in table\n", nil
		}
		k.table[key] = kr
	case "delete":
		if _, ok := k.table[key]; !ok {
			return "route: writing to routing socket: not in table\n" + what + ": not in table\n", nil
		}
		delete(k.table, key)
	}
	return what + "\n", nil
}

func (k *kernelSim) RunInput(_ string, name string, args ...string) (string, error) {
	return k.Run(name, args...)
}

func (k *kernelSim) snapshot() (map[string]system.KernelRoute, error) {
	k.mu.Lock()
	defer k.mu.Unlock()
	out := make(map[string]system.KernelRoute, len(k.table))
	for key, r := range k.table {
		out[key] = r
	}
	return out, nil
}

func (k *kernelSim) set(prefix string, r system.KernelRoute) {
	k.mu.Lock()
	defer k.mu.Unlock()
	r.Prefix = netip.MustParsePrefix(prefix)
	k.table[r.Key()] = r
}

func (k *kernelSim) remove(prefix string) {
	k.mu.Lock()
	defer k.mu.Unlock()
	delete(k.table, prefix)
}

func (k *kernelSim) get(prefix string) (system.KernelRoute, bool) {
	k.mu.Lock()
	defer k.mu.Unlock()
	r, ok := k.table[prefix]
	return r, ok
}

func (k *kernelSim) take() []string {
	k.mu.Lock()
	defer k.mu.Unlock()
	out := k.cmds
	k.cmds = nil
	return out
}

// newKernelEngine: the usual picture (Shadowrocket the default, Cisco connected), with a
// kernel that already has the local network's own route, and extra rules.
func newKernelEngine(t *testing.T, extra ...config.Rule) (*Engine, *kernelSim) {
	t.Helper()
	k := &kernelSim{table: map[string]system.KernelRoute{}}
	k.set("192.168.76.0/23", system.KernelRoute{Interface: "en0"}) // the Wi-Fi subnet
	e := New(k, nil)
	e.Kernel = k.snapshot
	r := routing(config.ViaShadowrocket, config.ModeRules)
	r.Rules = append(r.Rules, extra...)
	if errs := e.SetRouting(r); len(errs) > 0 {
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
	return e, k
}

var gateway = system.KernelRoute{Interface: "en0", Gateway: netip.MustParseAddr("192.168.77.254")}

// A VPN app reconnecting adds an excluded route for the same network through the
// physical gateway, replacing the rule's: the network is routed in halves around it,
// leaving that app's route alone, and whole again once it's gone.
func TestRuleRouteReplacedByAnotherProgram(t *testing.T) {
	e, k := newKernelEngine(t, config.Rule{Match: "10.50.0.0/16", Via: config.ViaCisco, Lock: true})
	expectRoutes(t, e, map[string]string{"10.50.0.0/16": "utun4"})
	if r, _ := k.get("10.50.0.0/16"); r.Interface != "utun4" {
		t.Fatalf("kernel has %v, want the rule's route on utun4", r)
	}

	k.set("10.50.0.0/16", gateway) // the other program
	if err := e.Verify(); err != nil {
		t.Fatal(err)
	}
	expectRoutes(t, e, map[string]string{
		"10.50.0.0/16":   "",
		"10.50.0.0/17":   "utun4",
		"10.50.128.0/17": "utun4",
	})
	if r, _ := k.get("10.50.0.0/16"); r.Gateway != gateway.Gateway {
		t.Errorf("the other program's route was touched: %v", r)
	}
	for _, half := range []string{"10.50.0.0/17", "10.50.128.0/17"} {
		if r, ok := k.get(half); !ok || r.Interface != "utun4" {
			t.Errorf("kernel route %s = %v, want utun4", half, r)
		}
	}
	for _, r := range e.Installed() {
		if strings.HasPrefix(r.Prefix.String(), "10.50.") && !strings.Contains(r.Reason, "in halves") {
			t.Errorf("route %s reason %q doesn't say it's split", r.Prefix, r.Reason)
		}
	}

	// Steady: checking again changes nothing.
	k.take()
	if err := e.Verify(); err != nil {
		t.Fatal(err)
	}
	if cmds := k.take(); len(cmds) != 0 {
		t.Errorf("a second check ran %v", cmds)
	}

	// The other program's route goes: the network is routed whole again.
	k.remove("10.50.0.0/16")
	if err := e.Verify(); err != nil {
		t.Fatal(err)
	}
	expectRoutes(t, e, map[string]string{
		"10.50.0.0/16":   "utun4",
		"10.50.0.0/17":   "",
		"10.50.128.0/17": "",
	})
	if _, ok := k.get("10.50.0.0/17"); ok {
		t.Error("the halves are still in the kernel")
	}
}

// A route the helper added that another program deleted is put back.
func TestRuleRouteRemovedByAnotherProgram(t *testing.T) {
	e, k := newKernelEngine(t, config.Rule{Match: "172.20.0.0/16", Via: config.ViaCisco})
	k.remove("172.20.0.0/16")
	if err := e.Verify(); err != nil {
		t.Fatal(err)
	}
	if r, ok := k.get("172.20.0.0/16"); !ok || r.Interface != "utun4" {
		t.Errorf("kernel route = %v, %v; want it back on utun4", r, ok)
	}
	expectRoutes(t, e, map[string]string{"172.20.0.0/16": "utun4"})
}

// Another program's route that's there before the rule: routed around from the start.
func TestRuleRouteAroundAnExistingRoute(t *testing.T) {
	k := &kernelSim{table: map[string]system.KernelRoute{}}
	k.set("10.50.0.0/16", gateway)
	e := New(k, nil)
	e.Kernel = k.snapshot
	r := routing(config.ViaShadowrocket, config.ModeRules)
	r.Rules = append(r.Rules, config.Rule{Match: "10.50.0.0/16", Via: config.ViaCisco})
	e.SetRouting(r)
	e.SetPhysical(physical, BaseShadowrocket)
	e.SetTunnel(config.ViaShadowrocket, shadowInfo)
	e.SetTunnel(config.ViaCisco, ciscoInfo)
	if err := e.Reconcile(); err != nil {
		t.Fatal(err)
	}
	expectRoutes(t, e, map[string]string{"10.50.0.0/17": "utun4", "10.50.128.0/17": "utun4"})
}

// The route the helper wants is already there (left from before): it's taken as is.
func TestRuleRouteAlreadyThere(t *testing.T) {
	k := &kernelSim{table: map[string]system.KernelRoute{}}
	k.set("172.20.0.0/16", system.KernelRoute{Interface: "utun4"})
	e := New(k, nil)
	e.Kernel = k.snapshot
	r := routing(config.ViaShadowrocket, config.ModeRules)
	r.Rules = append(r.Rules, config.Rule{Match: "172.20.0.0/16", Via: config.ViaCisco})
	e.SetRouting(r)
	e.SetPhysical(physical, BaseShadowrocket)
	e.SetTunnel(config.ViaShadowrocket, shadowInfo)
	e.SetTunnel(config.ViaCisco, ciscoInfo)
	if err := e.Reconcile(); err != nil {
		t.Fatal(err)
	}
	expectRoutes(t, e, map[string]string{"172.20.0.0/16": "utun4", "172.20.0.0/17": ""})
}

// A rule for the local network can't move it (that would cut the Mac off its router):
// the network stays, and the rule says why.
func TestRuleForTheLocalNetwork(t *testing.T) {
	e, k := newKernelEngine(t, config.Rule{Match: "192.168.76.0/23", Via: config.ViaCisco})
	if r, _ := k.get("192.168.76.0/23"); r.Interface != "en0" || r.Gateway.IsValid() {
		t.Fatalf("the local network's route changed: %v", r)
	}
	expectRoutes(t, e, map[string]string{"192.168.76.0/24": "", "192.168.77.0/24": ""})
	conflicts := e.Conflicts()
	if len(conflicts) != 1 || !strings.Contains(conflicts[0], "192.168.76.0/23 is the local network on en0") {
		t.Errorf("conflicts = %q", conflicts)
	}
}

func TestHalves(t *testing.T) {
	for _, c := range []struct{ in, a, b string }{
		{"10.50.0.0/16", "10.50.0.0/17", "10.50.128.0/17"},
		{"10.50.5.0/16", "10.50.0.0/17", "10.50.128.0/17"},
		{"0.0.0.0/0", "0.0.0.0/1", "128.0.0.0/1"},
		{"192.168.1.0/31", "192.168.1.0/32", "192.168.1.1/32"},
		{"2001:db8::/32", "2001:db8::/33", "2001:db8:8000::/33"},
	} {
		a, b, ok := system.Halves(netip.MustParsePrefix(c.in))
		if !ok || a.String() != c.a || b.String() != c.b {
			t.Errorf("Halves(%s) = %s, %s, %v; want %s, %s", c.in, a, b, ok, c.a, c.b)
		}
	}
	if _, _, ok := system.Halves(netip.MustParsePrefix("10.50.28.102/32")); ok {
		t.Error("a single address can't be halved")
	}
}

// Changing a domain rule moves the addresses it resolved to at once: apps keep their cached
// answers, so waiting for the next lookup would leave them on the default meanwhile.
func TestRuleChangeMovesLearnedAddresses(t *testing.T) {
	e, _ := newKernelEngine(t)
	learn := func(name, addr string) {
		d := e.DecideDNS(name)
		if !d.Learn {
			t.Fatalf("%s isn't learned: %+v", name, d)
		}
		e.Learn(d, addrs(addr))
	}
	learn("wiki.intranet.example.org", "151.101.1.1") // intranet.example.org → Cisco
	learn("files.intranet.example.org", "151.101.1.2")
	expectRoutes(t, e, map[string]string{"151.101.1.1/32": "utun4", "151.101.1.2/32": "utun4"})

	setRules := func(change func([]config.Rule) []config.Rule) {
		t.Helper()
		r := routing(config.ViaShadowrocket, config.ModeRules)
		r.Rules = change(r.Rules)
		if errs := e.SetRouting(r); len(errs) > 0 {
			t.Fatal(errs)
		}
		if err := e.Reconcile(); err != nil {
			t.Fatal(err)
		}
	}
	retarget := func(rules []config.Rule, match string, via config.Via) []config.Rule {
		for i := range rules {
			if rules[i].Match == match {
				rules[i].Via = via
			}
		}
		return rules
	}

	// The rule's path changes: its addresses follow right away.
	setRules(func(r []config.Rule) []config.Rule { return retarget(r, "intranet.example.org", config.ViaDirect) })
	expectRoutes(t, e, map[string]string{"151.101.1.1/32": gw, "151.101.1.2/32": gw})

	// A more specific rule takes over the names it covers, not the others.
	setRules(func(r []config.Rule) []config.Rule {
		r = retarget(r, "intranet.example.org", config.ViaDirect)
		return append(r, config.Rule{Match: "wiki.intranet.example.org", Via: config.ViaCisco})
	})
	expectRoutes(t, e, map[string]string{"151.101.1.1/32": "utun4", "151.101.1.2/32": gw})

	// Locked to a path that isn't up: blocked, not sent elsewhere.
	setRules(func(r []config.Rule) []config.Rule {
		r = retarget(r, "intranet.example.org", "wg-home")
		r[0].Lock = true
		return r
	})
	expectRoutes(t, e, map[string]string{"151.101.1.1/32": "blocked", "151.101.1.2/32": "blocked"})

	// No rule covers them any more: they go back to the default.
	setRules(func(r []config.Rule) []config.Rule { return r[1:] })
	expectRoutes(t, e, map[string]string{"151.101.1.1/32": "", "151.101.1.2/32": ""})
}
