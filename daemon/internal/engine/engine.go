// Package engine decides where every destination goes and keeps the routing table in
// step with that decision.
//
// Paths: direct (the physical network), Cisco and the WireGuard and OpenVPN connections
// (tunnels this helper runs; their servers' full-tunnel settings are ignored), and VPNs
// other apps run (Shadowrocket and the like: such an app often owns the system default
// route and DNS, and applies its own config to what it's sent).
//
// In rules mode:
//   - IP/range rules become routes into their path
//   - domain rules: the DNS proxy asks DecideDNS which resolver to use, and Learn turns the
//     answers into host routes, before the answer reaches the app
//   - everything else goes to the default path (set in Settings)
//
// A forced mode sends everything through one path, ignoring the rules, without
// disconnecting anything. Tunnel servers are always pinned to the physical network.
package engine

import (
	"errors"
	"fmt"
	"net/netip"
	"sort"
	"strings"
	"sync"
	"time"

	"vpnswitchboard/internal/config"
	"vpnswitchboard/internal/rules"
	"vpnswitchboard/internal/system"
	"vpnswitchboard/internal/tunnel"
)

const (
	maxLearned     = 8192
	learnedTTL     = 12 * time.Hour
	reasonDefault  = "default route"
	reasonForced   = "forced mode"
	reasonEndpoint = "tunnel server (kept on the physical network)"
)

// Base names where traffic goes without any of the engine's routes: whoever owns the
// system's unscoped default route. It's "direct", "other" (a VPN VPN Switchboard doesn't know),
// or the path of the tunnel that owns it.
type Base string

const (
	BaseDirect       Base = "direct"
	BaseShadowrocket Base = "shadowrocket"
	BaseOther        Base = "other" // some other VPN app
)

var (
	// Proxy apps in TUN mode (Shadowrocket) answer DNS with "fake IPs" from this benchmark
	// range. They only mean something inside that app's tunnel.
	fakeIPRange = netip.MustParsePrefix("198.18.0.0/15")
	cgnatRange  = netip.MustParsePrefix("100.64.0.0/10")
)

// serverPin routes one server's address into a path while apps pinned to that path use it.
type serverPin struct {
	via  config.Via
	refs int
	idle time.Time // when the last user let go
}

// maxServerPins bounds the host routes added for pinned apps' servers.
const maxServerPins = 4096

type learned struct {
	via  config.Via
	rule string
	lock bool
	seen time.Time
	// name is what was looked up, so a rule change can decide again where it goes.
	name string
}

type Engine struct {
	mu          sync.Mutex
	enabled     bool
	run         system.Runner
	log         func(tunnel.Level, string)
	routing     config.Routing
	rules       *rules.Set
	ciscoHost   string
	ciscoDirect bool
	tunnels     map[config.Via]*tunnel.Info
	titles      map[config.Via]string
	base        Base
	phys        system.Physical
	directDNS   []netip.Addr
	learned     map[netip.Addr]learned
	servers     map[netip.Addr]*serverPin
	pending     map[config.Via][]netip.Addr
	installed   map[string]system.Route
	// failed remembers routes that couldn't be added, so they aren't retried every time.
	failed map[string]string
	// splits: networks another program already has a route for (a VPN app's excluded
	// route, say). They're routed as two halves instead, which are more specific and win,
	// and that program's route is left alone.
	splits map[string]bool
	// conflicts explains rules that can't be routed: the local network's own route.
	conflicts map[string]string
	// Kernel reads the kernel's routing table, to check the routes added are still there
	// and to see what's in the way of one. Nil (tests, simulation) skips both.
	Kernel func() (map[string]system.KernelRoute, error)
	// OnInstalledChange persists the installed routes (for cleanup after a crash).
	OnInstalledChange func([]system.Route)
}

func New(run system.Runner, log func(tunnel.Level, string)) *Engine {
	set, _ := rules.Compile(nil)
	return &Engine{
		run:       run,
		log:       log,
		rules:     set,
		enabled:   true,
		base:      BaseDirect,
		tunnels:   map[config.Via]*tunnel.Info{},
		titles:    map[config.Via]string{},
		learned:   map[netip.Addr]learned{},
		servers:   map[netip.Addr]*serverPin{},
		pending:   map[config.Via][]netip.Addr{},
		installed: map[string]system.Route{},
		failed:    map[string]string{},
		splits:    map[string]bool{},
		conflicts: map[string]string{},
	}
}

func (e *Engine) logf(level tunnel.Level, format string, args ...any) {
	if e.log != nil {
		e.log(level, fmt.Sprintf(format, args...))
	}
}

// ---- inputs ------------------------------------------------------------------------------

// SetRouting replaces the policy. Learned domain routes are dropped when their rule changes.
func (e *Engine) SetRouting(r config.Routing) []error {
	e.mu.Lock()
	defer e.mu.Unlock()
	e.routing = r
	set0, errs := rules.Compile(r.Rules)
	e.rules = set0
	set := e.effectiveRulesLocked()
	// Addresses learned for a domain go where its rule now says, at once: to the rule's new
	// path, or a more specific rule's. Waiting for the next lookup would leave them on the
	// default meanwhile, since apps keep their cached answers. Without a rule they're let go.
	moved := map[string]int{}
	for addr, l := range e.learned {
		if l.rule == "" || l.rule == "Cisco gateway" {
			continue
		}
		name := l.name
		if name == "" {
			name = l.rule
		}
		r, ok := set.LookupDomain(name)
		switch {
		case !ok:
			delete(e.learned, addr)
		case r.Via != l.via || r.Pattern != l.rule || r.Lock != l.lock:
			if r.Via != l.via {
				moved[r.Pattern+" → "+e.title(r.Via)]++
			}
			l.via, l.rule, l.lock = r.Via, r.Pattern, r.Lock
			e.learned[addr] = l
		}
	}
	for what, n := range moved {
		plural := "es"
		if n == 1 {
			plural = ""
		}
		e.logf(tunnel.LevelInfo, "rule %s: moved %d address%s it had resolved to", what, n, plural)
	}
	e.failed, e.conflicts = map[string]string{}, map[string]string{}
	return errs
}

// SetEnabled is the master switch: off, the engine only keeps the Cisco gateway pinned
// (so the Cisco session survives) and steers nothing else.
func (e *Engine) SetEnabled(on bool) {
	e.mu.Lock()
	defer e.mu.Unlock()
	e.enabled = on
	e.failed, e.conflicts = map[string]string{}, map[string]string{}
}

func (e *Engine) Enabled() bool {
	e.mu.Lock()
	defer e.mu.Unlock()
	return e.enabled
}

// PathInfo says how to reach a path directly: its interface and DNS servers. The app
// proxies bind their connections to that interface.
func (e *Engine) PathInfo(via config.Via) (ifname string, dns []netip.Addr, ok bool) {
	e.mu.Lock()
	defer e.mu.Unlock()
	if via == config.ViaDirect {
		return e.phys.Interface, append([]netip.Addr(nil), e.directDNS...), e.phys.Interface != ""
	}
	t := e.tunnels[via]
	if t == nil || t.Ifname == "" {
		return "", nil, false
	}
	return t.Ifname, append([]netip.Addr(nil), t.DNS...), true
}

// SetCiscoServer tells the engine the Cisco gateway's host name and whether its connection
// must stay on the physical network.
func (e *Engine) SetCiscoServer(host string, direct bool) {
	e.mu.Lock()
	defer e.mu.Unlock()
	e.ciscoHost, e.ciscoDirect = strings.ToLower(host), direct
}

// SetTitles gives the paths their display names, for messages.
func (e *Engine) SetTitles(t map[config.Via]string) {
	e.mu.Lock()
	defer e.mu.Unlock()
	e.titles = t
}

func (e *Engine) SetTunnel(via config.Via, info *tunnel.Info) {
	e.mu.Lock()
	defer e.mu.Unlock()
	if info == nil {
		delete(e.tunnels, via)
	} else {
		copied := *info
		e.tunnels[via] = &copied
	}
	e.failed, e.conflicts = map[string]string{}, map[string]string{}
}

func (e *Engine) Tunnel(via config.Via) *tunnel.Info {
	e.mu.Lock()
	defer e.mu.Unlock()
	if t := e.tunnels[via]; t != nil {
		copied := *t
		return &copied
	}
	return nil
}

// SetPendingEndpoints pins a tunnel's server addresses before the tunnel is up (nil clears).
func (e *Engine) SetPendingEndpoints(via config.Via, addrs []netip.Addr) {
	e.mu.Lock()
	defer e.mu.Unlock()
	if len(addrs) == 0 {
		delete(e.pending, via)
	} else {
		e.pending[via] = append([]netip.Addr(nil), addrs...)
	}
	e.failed, e.conflicts = map[string]string{}, map[string]string{}
}

// SetPhysical records the physical gateway and the owner of the system default route;
// returns true if either changed.
func (e *Engine) SetPhysical(p system.Physical, base Base) bool {
	e.mu.Lock()
	defer e.mu.Unlock()
	if p == e.phys && base == e.base {
		return false
	}
	e.phys, e.base = p, base
	e.failed, e.conflicts = map[string]string{}, map[string]string{}
	return true
}

func (e *Engine) SetDirectDNS(addrs []netip.Addr) {
	e.mu.Lock()
	defer e.mu.Unlock()
	e.directDNS = addrs
}

func (e *Engine) DirectDNS() []netip.Addr {
	e.mu.Lock()
	defer e.mu.Unlock()
	return append([]netip.Addr(nil), e.directDNS...)
}

// ---- servers of pinned apps --------------------------------------------------------------

// PinServer routes a server's address into via while an app pinned to via uses it, so a
// filter that takes the app's connection over and opens it again the Mac's normal way
// (ESET's web protection does) still sends it through the path, and the filter keeps
// checking it. Other apps reaching the same address go that way too while it's in use.
// The returned function ends this use; the route goes a minute after the last one.
func (e *Engine) PinServer(via config.Via, a netip.Addr) (func(), error) {
	a = a.Unmap()
	e.mu.Lock()
	defer e.mu.Unlock()
	if !e.up(via) {
		return nil, fmt.Errorf("%s isn't connected", e.title(via))
	}
	if !a.IsValid() || a.IsLoopback() || a.IsUnspecified() || e.fakeLocked(a) {
		return func() {}, nil // nothing a route could change
	}
	if a.Is6() && !e.routesIPv6(via) {
		return nil, fmt.Errorf("%s can't carry IPv6", e.title(via))
	}
	if r, ok := e.rules.LookupAddr(a); ok && r.Lock && r.Via != via {
		return nil, fmt.Errorf("the locked rule %s keeps %s on %s", r.Pattern, a, e.title(r.Via))
	}
	for _, list := range e.pending {
		for _, ep := range list {
			if ep == a {
				return nil, fmt.Errorf("%s is a VPN server, which stays on the physical network", a)
			}
		}
	}
	for _, t := range e.tunnels {
		for _, ep := range t.Endpoints {
			if ep == a {
				return nil, fmt.Errorf("%s is a VPN server, which stays on the physical network", a)
			}
		}
	}
	p := e.servers[a]
	if p != nil && p.via != via && p.refs > 0 {
		return nil, fmt.Errorf("%s is in use by an app pinned to %s", a, e.title(p.via))
	}
	changed := false
	if p == nil || p.via != via {
		if p == nil && len(e.servers) >= maxServerPins {
			e.expireServersLocked(0)
			if len(e.servers) >= maxServerPins {
				return nil, errors.New("too many servers in use by pinned apps")
			}
		}
		p = &serverPin{via: via}
		e.servers[a] = p
		changed = true
	}
	p.refs++
	if changed {
		if err := e.reconcileLocked(); err != nil {
			e.logf(tunnel.LevelError, "%v", err)
		}
	}
	var once sync.Once
	return func() {
		once.Do(func() {
			e.mu.Lock()
			defer e.mu.Unlock()
			if p.refs > 0 {
				p.refs--
			}
			if p.refs == 0 {
				p.idle = time.Now()
			}
		})
	}, nil
}

// ExpireServers removes the routes of pinned apps' servers unused for longer than idle.
func (e *Engine) ExpireServers(idle time.Duration) {
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.expireServersLocked(idle) {
		_ = e.reconcileLocked()
	}
}

func (e *Engine) expireServersLocked(idle time.Duration) bool {
	changed := false
	for a, p := range e.servers {
		if p.refs == 0 && time.Since(p.idle) >= idle {
			delete(e.servers, a)
			changed = true
		}
	}
	return changed
}

// ServerCount says how many servers are routed into via for pinned apps right now.
func (e *Engine) ServerCount(via config.Via) int {
	e.mu.Lock()
	defer e.mu.Unlock()
	n := 0
	for _, p := range e.servers {
		if p.via == via {
			n++
		}
	}
	return n
}

// ---- state ---------------------------------------------------------------------------

func (e *Engine) up(via config.Via) bool {
	if via == config.ViaDirect {
		return true
	}
	t := e.tunnels[via]
	return t != nil && t.Ifname != ""
}

func (e *Engine) effectiveDefaultLocked() config.Via {
	if e.up(e.routing.DefaultVia) {
		return e.routing.DefaultVia
	}
	return config.ViaDirect
}

// forcedLocked returns the path everything is forced through, if a forced mode is set and
// that path is available.
func (e *Engine) forcedLocked() (config.Via, bool) {
	via, ok := e.routing.Mode.Forced()
	if !ok || !e.up(via) {
		return "", false
	}
	return via, true
}

// targetLocked is where unmatched traffic goes right now.
func (e *Engine) targetLocked() config.Via {
	if via, ok := e.forcedLocked(); ok {
		return via
	}
	return e.effectiveDefaultLocked()
}

// baseVia maps the default-route owner to a path ("" for an unknown VPN).
func (e *Engine) baseVia() config.Via {
	switch e.base {
	case BaseDirect:
		return config.ViaDirect
	case BaseOther, "":
		return ""
	}
	if e.up(config.Via(e.base)) {
		return config.Via(e.base)
	}
	return ""
}

// dnsOwnerLocked is the path whose resolver macOS uses for names by default: a VPN app
// that registers a resolver for every name (Shadowrocket does) while it runs, else the
// network's own.
func (e *Engine) dnsOwnerLocked() config.Via {
	if b := e.baseVia(); b != "" && b != config.ViaDirect && e.tunnels[b].OwnsDNS {
		return b
	}
	for _, via := range e.sortedTunnelsLocked() {
		if e.tunnels[via].OwnsDNS {
			return via
		}
	}
	if e.base == BaseOther {
		return ""
	}
	return config.ViaDirect
}

func (e *Engine) sortedTunnelsLocked() []config.Via {
	out := make([]config.Via, 0, len(e.tunnels))
	for via := range e.tunnels {
		out = append(out, via)
	}
	sort.Slice(out, func(i, j int) bool { return out[i] < out[j] })
	return out
}

// fakeLocked reports whether a is a fake (proxy-app) address of any tunnel.
func (e *Engine) fakeLocked(a netip.Addr) bool {
	if fakeIPRange.Contains(a) {
		return true
	}
	for _, t := range e.tunnels {
		if t.Fake(a) {
			return true
		}
	}
	return false
}

type Status struct {
	Enabled          bool        `json:"enabled"`
	Mode             config.Mode `json:"mode"`
	EffectiveMode    config.Mode `json:"effectiveMode"`
	EffectiveDefault config.Via  `json:"effectiveDefault"`
	Target           config.Via  `json:"target"`
	Base             Base        `json:"systemDefault"`
	Note             string      `json:"note"`
}

func (e *Engine) Status() Status {
	e.mu.Lock()
	defer e.mu.Unlock()
	st := Status{Enabled: e.enabled, Mode: e.routing.Mode, EffectiveMode: config.ModeRules, EffectiveDefault: e.effectiveDefaultLocked(), Target: e.targetLocked(), Base: e.base}
	if !e.enabled {
		st.Note = "VPN Switchboard is off: nothing is steered or blocked. Cisco stays signed in."
		return st
	}
	if via, ok := e.forcedLocked(); ok {
		st.EffectiveMode = config.Mode(via)
	} else if via, ok := e.routing.Mode.Forced(); ok {
		st.Note = fmt.Sprintf("%s isn't connected, so your rules are being used instead.", e.title(via))
	} else if st.EffectiveDefault != e.routing.DefaultVia {
		st.Note = fmt.Sprintf("%s isn't connected, so unmatched traffic goes direct for now.", e.title(e.routing.DefaultVia))
	}
	return st
}

// Title is a path's display name.
func (e *Engine) Title(v config.Via) string {
	e.mu.Lock()
	defer e.mu.Unlock()
	return e.title(v)
}

// title is a path's display name.
func (e *Engine) title(v config.Via) string {
	if t, ok := e.titles[v]; ok && t != "" {
		return t
	}
	if t := e.tunnels[v]; t != nil && t.Name != "" {
		return t.Name
	}
	switch v {
	case config.ViaCisco:
		return "Cisco"
	case config.ViaDirect:
		return "Direct"
	case config.ViaShadowrocket:
		return "Shadowrocket"
	}
	return string(v)
}

// effectiveRulesLocked adds the domains the tunnels this helper runs announce (Cisco's
// split DNS, a WireGuard config's search domains, an OpenVPN server's pushed domains) when
// that option is on.
func (e *Engine) effectiveRulesLocked() *rules.Set {
	set := e.rules
	if !e.routing.UseCiscoDomains {
		return set
	}
	for _, via := range e.sortedTunnelsLocked() {
		if t := e.tunnels[via]; !t.External && len(t.Domains) > 0 {
			set = set.WithDomains(t.Domains, via)
		}
	}
	return set
}

// routesIPv6 reports whether IPv6 can be steered into via.
func (e *Engine) routesIPv6(via config.Via) bool {
	switch via {
	case config.ViaDirect:
		return e.base == BaseDirect // no IPv6 gateway is tracked
	default:
		t := e.tunnels[via]
		return t != nil && t.HasIPv6()
	}
}

// ---- desired routes ---------------------------------------------------------------------

func host(a netip.Addr) netip.Prefix { return netip.PrefixFrom(a, a.BitLen()) }

// pinnable reports whether a server address can get a host route via the physical
// gateway. Private and fake (proxy) addresses are left alone.
func pinnable(a netip.Addr) bool {
	return a.IsValid() && !a.IsLoopback() && !a.IsPrivate() && !a.IsLinkLocalUnicast() && !a.IsUnspecified() &&
		!fakeIPRange.Contains(a) && !cgnatRange.Contains(a)
}

func (e *Engine) desiredLocked() map[string]system.Route {
	want := map[string]system.Route{}
	target := e.targetLocked()
	_, forced := e.forcedLocked()
	base := e.baseVia()

	add := func(p netip.Prefix, via config.Via, reason string) {
		if !e.up(via) {
			return
		}
		if !e.enabled {
			return
		}
		p = p.Masked()
		r := system.Route{Prefix: p, Reason: reason}
		switch via {
		case config.ViaDirect:
			if !e.phys.Gateway.IsValid() || p.Addr().Is6() {
				return
			}
			r.Gateway = e.phys.Gateway
		default:
			if p.Addr().Is6() && !e.routesIPv6(via) {
				return
			}
			t := e.tunnels[via]
			for _, f := range t.FakeRanges {
				if f.Overlaps(p) {
					return // a proxy app's own network: it already routes it
				}
			}
			r.Interface = t.Ifname
		}
		want[r.Key()] = r
	}

	// 1. The networks of the tunnels this helper runs: their own subnet (other hosts on the
	//    VPN network) and the networks their servers say they carry.
	for _, via := range e.sortedTunnelsLocked() {
		t := e.tunnels[via]
		if t.External {
			continue
		}
		for _, a := range t.Addresses {
			if !a.IsSingleIP() {
				add(a.Masked(), via, e.title(via)+" network")
			}
		}
		for _, n := range t.Networks {
			if n.Bits() > 1 { // a default route in a server's config is ignored
				add(n.Masked(), via, e.title(via)+" network")
			}
		}
	}
	// 2. Unmatched traffic. Two halves, more specific than the system default (which stays
	//    in place, so nothing breaks if the helper stops).
	if target != base {
		reason := reasonDefault
		if forced {
			reason = reasonForced
		}
		for _, p := range []string{"0.0.0.0/1", "128.0.0.0/1", "::/1", "8000::/1"} {
			add(netip.MustParsePrefix(p), target, reason)
		}
	}
	// block sends a destination nowhere: a locked rule whose path isn't connected.
	block := func(p netip.Prefix, reason string) {
		if !e.enabled {
			return
		}
		r := system.Route{Prefix: p.Masked(), Reject: true, Reason: reason}
		want[r.Key()] = r
	}

	// 3. Rules. Locked rules always apply (blocked while their path is down); the others
	//    are paused in a forced mode.
	for addr, l := range e.learned {
		switch {
		case forced && !l.lock:
		case e.up(l.via):
			add(host(addr), l.via, "domain rule "+l.rule)
		case l.lock:
			block(host(addr), "locked domain rule "+l.rule+" ("+e.title(l.via)+" isn't connected)")
		}
	}
	for _, n := range e.rules.Networks() {
		switch {
		case forced && !n.Lock:
		case e.up(n.Via):
			reason := "rule " + n.Pattern
			if n.Lock {
				reason = "locked rule " + n.Pattern
			}
			add(n.Prefix, n.Via, reason)
		case n.Lock:
			block(n.Prefix, "locked rule "+n.Pattern+" ("+e.title(n.Via)+" isn't connected)")
		}
	}
	// 3b. Interface-scoped defaults: only sockets bound to a tunnel (the app proxies) use them.
	if e.enabled {
		for _, via := range e.sortedTunnelsLocked() {
			if t := e.tunnels[via]; t != nil && t.Ifname != "" {
				for _, p := range []string{"0.0.0.0/0", "::/0"} {
					pp := netip.MustParsePrefix(p)
					if pp.Addr().Is6() && !t.HasIPv6() {
						continue
					}
					r := system.Route{Prefix: pp, Interface: t.Ifname, Scope: t.Ifname, Reason: "app proxy for " + e.title(via)}
					want[r.Key()] = r
				}
			}
		}
	}
	// 3c. Servers apps pinned to a path are using, when a filter re-opens their connections.
	for a, p := range e.servers {
		if r, ok := e.rules.LookupAddr(a); ok && r.Lock && r.Via != p.via {
			continue
		}
		add(host(a), p.via, "server of an app pinned to "+e.title(p.via))
	}
	// 4. Resolvers: each tunnel's go through it; the network's own go direct whenever the
	//    default isn't direct (otherwise a VPN app would intercept those queries).
	for _, via := range e.sortedTunnelsLocked() {
		if t := e.tunnels[via]; !t.External {
			for _, a := range t.DNS {
				add(host(a), via, e.title(via)+" DNS server")
			}
		}
	}
	if base != config.ViaDirect || target != config.ViaDirect {
		for _, a := range e.directDNS {
			if pinnable(a) {
				add(host(a), config.ViaDirect, "network DNS server")
			}
		}
	}
	// 5. Tunnel servers always use the physical network (wins over everything above).
	if e.phys.Gateway.IsValid() {
		var servers []netip.Addr
		for _, list := range e.pending {
			servers = append(servers, list...)
		}
		for _, t := range e.tunnels {
			servers = append(servers, t.Endpoints...)
		}
		for _, l := range e.learnedGatewayLocked() {
			servers = append(servers, l)
		}
		for _, a := range servers {
			if pinnable(a) && a.Is4() {
				r := system.Route{Prefix: host(a), Gateway: e.phys.Gateway, Reason: reasonEndpoint}
				want[r.Key()] = r
			}
		}
	}
	return e.applySplitsLocked(want)
}

// maxSplit bounds how far a network is split around other programs' routes (16 pieces).
const maxSplit = 4

// applySplitsLocked routes the networks in splits as their halves (and halves of those
// that are split too). A route that's wanted for itself wins over a half.
func (e *Engine) applySplitsLocked(want map[string]system.Route) map[string]system.Route {
	if len(e.splits) == 0 {
		return want
	}
	out := make(map[string]system.Route, len(want))
	var halves []system.Route
	var split func(r system.Route, depth int)
	split = func(r system.Route, depth int) {
		if e.splits[r.Key()] && depth < maxSplit {
			if a, b, ok := system.Halves(r.Prefix); ok {
				for _, p := range []netip.Prefix{a, b} {
					h := r
					h.Prefix = p
					split(h, depth+1)
				}
				return
			}
		}
		if depth > 0 {
			if !strings.HasSuffix(r.Reason, splitNote) {
				r.Reason += splitNote
			}
			halves = append(halves, r)
		} else {
			out[r.Key()] = r
		}
	}
	for _, r := range want {
		split(r, 0)
	}
	for _, h := range halves {
		if _, ok := out[h.Key()]; !ok {
			out[h.Key()] = h
		}
	}
	return out
}

const splitNote = " (in halves: another program has a route for the whole network)"

// Conflicts lists rules that can't be routed, for the app to show.
func (e *Engine) Conflicts() []string {
	e.mu.Lock()
	defer e.mu.Unlock()
	out := make([]string, 0, len(e.conflicts))
	for _, c := range e.conflicts {
		out = append(out, c)
	}
	sort.Strings(out)
	return out
}

// Verify checks that the kernel still has the routes added: another program (a VPN app
// reconnecting, say) can replace or remove one. Those are put back, or routed around in
// halves when the other program's route stays. A network that's free again is routed
// whole, and a route that failed because of another one is tried again once it's gone.
func (e *Engine) Verify() error {
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.Kernel == nil || !e.enabled {
		return nil
	}
	table, err := e.Kernel()
	if err != nil {
		return err
	}
	changed := false
	for key, have := range e.installed {
		k, ok := table[key]
		if ok && k.Matches(have) {
			continue
		}
		now := "removed"
		if ok {
			now = "now " + k.String()
		}
		e.logf(tunnel.LevelInfo, "route %s → %s (%s) was changed by another program (%s): putting it back", key, have.Target(), have.Reason, now)
		delete(e.installed, key)
		changed = true
	}
	for key := range e.splits {
		if k, ok := table[key]; !ok || k.Cloned {
			delete(e.splits, key)
			changed = true
		}
	}
	for key := range e.failed {
		if _, ok := table[key]; !ok {
			delete(e.failed, key)
			delete(e.conflicts, key)
			changed = true
		}
	}
	if !changed {
		return nil
	}
	return e.reconcileLocked()
}

func (e *Engine) learnedGatewayLocked() []netip.Addr {
	var out []netip.Addr
	for a, l := range e.learned {
		if l.rule == "Cisco gateway" {
			out = append(out, a)
		}
	}
	return out
}

// Reconcile makes the routing table match the policy.
func (e *Engine) Reconcile() error {
	e.mu.Lock()
	defer e.mu.Unlock()
	return e.reconcileLocked()
}

func (e *Engine) reconcileLocked() error {
	var err error
	// A new split changes what's wanted: go again (at most once per level of splitting).
	for pass := 0; pass <= maxSplit; pass++ {
		var again bool
		if again, err = e.reconcilePassLocked(); !again {
			break
		}
	}
	return err
}

func (e *Engine) reconcilePassLocked() (again bool, _ error) {
	want := e.desiredLocked()
	var errs []error
	changed := false

	for key, have := range e.installed {
		if w, ok := want[key]; ok && w.SameTarget(have) {
			continue
		}
		if err := system.DeleteRoute(e.run, have); err != nil {
			e.logf(tunnel.LevelDebug, "remove route %s: %v", key, err)
		}
		delete(e.installed, key)
		changed = true
	}
	keys := make([]string, 0, len(want))
	for k := range want {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, key := range keys {
		w := want[key]
		if have, ok := e.installed[key]; ok {
			have.Reason = w.Reason
			e.installed[key] = have
			continue
		}
		if prev, ok := e.failed[key]; ok && prev == w.Target() {
			continue
		}
		if err := system.AddRoute(e.run, w); err != nil {
			if errors.Is(err, system.ErrRouteExists) {
				switch e.routeInTheWayLocked(w) {
				case inTheWayOurs:
					e.installed[key] = w
					changed = true
					continue
				case inTheWaySplit:
					e.splits[key] = true
					again = true
					continue
				}
				e.failed[key] = w.Target()
				e.logf(tunnel.LevelInfo, "kept existing system route for %s (wanted %s, %s)", key, w.Target(), w.Reason)
				continue
			}
			e.failed[key] = w.Target()
			errs = append(errs, fmt.Errorf("route %s → %s: %w", key, w.Target(), err))
			continue
		}
		e.installed[key] = w
		changed = true
	}
	if changed && e.OnInstalledChange != nil {
		e.OnInstalledChange(e.installedListLocked())
	}
	return again, errors.Join(errs...)
}

type inTheWay int

const (
	inTheWayKeep  inTheWay = iota // leave it (the local network, or unknown)
	inTheWayOurs                  // it's already the route wanted
	inTheWaySplit                 // another program's route: go around it in halves
)

// routeInTheWayLocked looks at the route that's already there for w's network.
func (e *Engine) routeInTheWayLocked(w system.Route) inTheWay {
	if e.Kernel == nil {
		return inTheWayKeep
	}
	table, err := e.Kernel()
	if err != nil {
		return inTheWayKeep
	}
	k, ok := table[w.Key()]
	switch {
	case !ok:
		return inTheWayKeep // gone meanwhile: tried again on the next check
	case k.Matches(w):
		return inTheWayOurs
	case k.LocalNetwork():
		if w.Reason != reasonEndpoint {
			e.conflicts[w.Key()] = fmt.Sprintf("%s is the local network on %s, so it stays there: the rule (%s) can't send it through %s.", w.Prefix, k.Interface, w.Reason, w.Target())
		}
		return inTheWayKeep
	}
	if _, _, ok := system.Halves(w.Prefix); !ok {
		return inTheWayKeep
	}
	e.logf(tunnel.LevelInfo, "another program has a route for %s (%s): routing it in halves through %s instead (%s)", w.Prefix, k.String(), w.Target(), w.Reason)
	return inTheWaySplit
}

func (e *Engine) installedListLocked() []system.Route {
	list := make([]system.Route, 0, len(e.installed))
	for _, r := range e.installed {
		list = append(list, r)
	}
	sort.Slice(list, func(i, j int) bool {
		a, b := list[i].Prefix, list[j].Prefix
		if a.Addr().Is4() != b.Addr().Is4() {
			return a.Addr().Is4()
		}
		if a.Addr() != b.Addr() {
			return a.Addr().Less(b.Addr())
		}
		return a.Bits() < b.Bits()
	})
	return list
}

func (e *Engine) Installed() []system.Route {
	e.mu.Lock()
	defer e.mu.Unlock()
	return e.installedListLocked()
}

// Teardown removes every route the engine added and forgets learned addresses.
func (e *Engine) Teardown() {
	e.mu.Lock()
	defer e.mu.Unlock()
	for key, r := range e.installed {
		_ = system.DeleteRoute(e.run, r)
		delete(e.installed, key)
	}
	e.learned = map[netip.Addr]learned{}
	e.servers = map[netip.Addr]*serverPin{}
	if e.OnInstalledChange != nil {
		e.OnInstalledChange(nil)
	}
}

// ---- DNS ---------------------------------------------------------------------------------

func (e *Engine) dnsServersLocked(via config.Via) []netip.Addr {
	switch via {
	case config.ViaDirect:
		return e.directDNS
	default:
		if t := e.tunnels[via]; t != nil {
			return t.DNS
		}
	}
	return nil
}

// Decision tells the DNS proxy how to answer one query.
type Decision struct {
	// Name is what was looked up.
	Name    string
	Via     config.Via
	Servers []netip.Addr
	// Rule is the matching domain rule ("" for the default route).
	Rule string
	// Learn means the answers become host routes into Via.
	Learn bool
	// Lock means the routes stay on Via (blocked when it's down).
	Lock bool
	// Block means answer "no such name": a locked rule whose path isn't connected.
	Block bool
	// FilterAAAA hides IPv6 answers because Via can't carry IPv6.
	FilterAAAA bool
}

func (e *Engine) DecideDNS(name string) Decision {
	e.mu.Lock()
	defer e.mu.Unlock()
	name = strings.TrimSuffix(strings.ToLower(name), ".")
	target := e.targetLocked()
	_, forced := e.forcedLocked()
	d := Decision{Name: name, Via: target}

	r, matched := e.effectiveRulesLocked().LookupDomain(name)
	switch {
	case e.ciscoDirect && e.ciscoHost != "" && name == e.ciscoHost:
		// The Cisco tunnel's own connection: real address, physical network.
		d.Via, d.Rule, d.Learn = config.ViaDirect, "Cisco gateway", true
	case matched && r.Lock && !e.up(r.Via):
		return Decision{Name: name, Via: r.Via, Rule: r.Pattern, Lock: true, Block: true}
	case matched && (r.Lock || !forced) && e.up(r.Via):
		d.Via, d.Rule, d.Learn, d.Lock = r.Via, r.Pattern, true, r.Lock
	}
	d.Servers = e.dnsServersLocked(d.Via)
	if len(d.Servers) == 0 && d.Via != config.ViaDirect {
		d.Servers = e.directDNS
	}
	// Proxy apps answer for themselves (fake IPs); only filter where IPv6 can't be steered.
	proxyApp := false
	if t := e.tunnels[d.Via]; t != nil && len(t.FakeRanges) > 0 {
		proxyApp = true
	}
	d.FilterAAAA = e.routing.BlockIPv6Leaks && !proxyApp && !e.routesIPv6(d.Via)
	return d
}

// Learn installs host routes for addresses a domain rule resolved to. It runs before the
// DNS answer reaches the app, so the first connection already takes the right path.
func (e *Engine) Learn(d Decision, addrs []netip.Addr) {
	if !d.Learn || len(addrs) == 0 {
		return
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	now := time.Now()
	changed := false
	target := e.targetLocked()
	base := e.baseVia()
	for _, a := range addrs {
		a = a.Unmap()
		if a.IsLoopback() || a.IsUnspecified() || e.fakeLocked(a) {
			continue // fake IPs already route into their proxy app
		}
		if !d.Lock && d.Rule != "Cisco gateway" && d.Via == target && d.Via == base {
			if _, _, inRange := e.rules.MatchAddr(a); !inRange {
				continue // goes there anyway
			}
		}
		prev, ok := e.learned[a]
		if !ok || prev.via != d.Via || prev.lock != d.Lock {
			changed = true
		}
		e.learned[a] = learned{via: d.Via, rule: d.Rule, lock: d.Lock, seen: now, name: d.Name}
	}
	if len(e.learned) > maxLearned {
		e.pruneLocked(now)
	}
	if changed {
		if err := e.reconcileLocked(); err != nil {
			e.logf(tunnel.LevelError, "%v", err)
		}
	}
}

func (e *Engine) pruneLocked(now time.Time) {
	for a, l := range e.learned {
		if now.Sub(l.seen) > learnedTTL {
			delete(e.learned, a)
		}
	}
	for len(e.learned) > maxLearned {
		var oldest netip.Addr
		var oldestSeen time.Time
		for a, l := range e.learned {
			if !oldest.IsValid() || l.seen.Before(oldestSeen) {
				oldest, oldestSeen = a, l.seen
			}
		}
		delete(e.learned, oldest)
	}
}

// Prune drops learned addresses that haven't been looked up for a long time.
func (e *Engine) Prune() {
	e.mu.Lock()
	defer e.mu.Unlock()
	before := len(e.learned)
	e.pruneLocked(time.Now())
	if len(e.learned) != before {
		_ = e.reconcileLocked()
	}
}

// ResolverDomains lists the domains whose DNS queries must come to the local resolver
// (as /etc/resolver files). Everything else stays with the system's own resolver, which is
// Shadowrocket's while it runs. When unmatched names must be answered by another path than
// that resolver, every top-level domain is listed so the local resolver gets all names.
func (e *Engine) ResolverDomains() (domains []string, allNames bool) {
	e.mu.Lock()
	defer e.mu.Unlock()
	if !e.enabled {
		return nil, false
	}
	target := e.targetLocked()
	_, forced := e.forcedLocked()
	set := map[string]bool{}

	if e.ciscoDirect && e.ciscoHost != "" {
		set[e.ciscoHost] = true
	}
	for _, r := range e.routing.Rules {
		if r.Disabled || (forced && !r.Lock) {
			continue
		}
		if d := resolverDomainFor(r.Match); d != "" {
			set[d] = true
		}
	}
	if !forced {
		if t := e.tunnels[config.ViaCisco]; t != nil && e.routing.UseCiscoDomains {
			for _, d := range t.Domains {
				if d = resolverDomainFor(d); d != "" {
					set[d] = true
				}
			}
		}
	}
	allNames = target != e.dnsOwnerLocked()
	if allNames {
		for _, tld := range system.TLDs() {
			set[tld] = true
		}
	}
	for d := range set {
		domains = append(domains, d)
	}
	sort.Strings(domains)
	return domains, allNames
}

// resolverDomainFor returns the domain a resolver file is needed for: the rule's domain,
// or for a wildcard the part after its last wildcard label ("*.svc.example.com" →
// "svc.example.com"). Network rules need none.
func resolverDomainFor(match string) string {
	kind, pattern, _, err := rules.Normalize(match)
	if err != nil {
		return ""
	}
	switch kind {
	case rules.KindDomain:
		return pattern
	case rules.KindWildcard:
		labels := strings.Split(pattern, ".")
		for i := len(labels) - 1; i >= 0; i-- {
			if strings.ContainsAny(labels[i], "*?") {
				rest := strings.Join(labels[i+1:], ".")
				if strings.Contains(rest, ".") {
					return rest // at least two labels, never a bare TLD
				}
				return ""
			}
		}
	}
	return ""
}

// ---- explain -------------------------------------------------------------------------

type Explanation struct {
	Target string     `json:"target"`
	Via    config.Via `json:"via"`
	Reason string     `json:"reason"`
	// Wanted is set when a rule points at a path that isn't connected.
	Wanted config.Via `json:"wanted"`
	// Blocked: a locked rule whose path isn't connected; the traffic goes nowhere.
	Blocked bool `json:"blocked"`
}

// Explain says where a domain or address would go right now.
func (e *Engine) Explain(target string) (Explanation, error) {
	kind, pattern, prefix, err := rules.Normalize(target)
	if err != nil {
		return Explanation{}, err
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	dest := e.targetLocked()
	ex := Explanation{Target: pattern, Via: dest, Reason: "no rule matches: default route"}
	if !e.enabled {
		ex.Via = e.baseVia()
		if ex.Via == "" {
			ex.Via = config.ViaDirect
		}
		ex.Reason = "VPN Switchboard is off: the Mac's normal routing decides"
		return ex, nil
	}
	// Locked rules come first: forced modes don't move them.
	var locked rules.Rule
	var isLocked bool
	switch kind {
	case rules.KindNetwork:
		if r, ok := e.rules.LookupAddr(prefix.Addr()); ok && r.Lock {
			locked, isLocked = r, true
		}
	case rules.KindDomain:
		if r, ok := e.effectiveRulesLocked().LookupDomain(pattern); ok && r.Lock {
			locked, isLocked = r, true
		}
	}
	if isLocked {
		if e.up(locked.Via) {
			ex.Via, ex.Reason = locked.Via, "locked rule "+locked.Pattern
		} else {
			ex.Via, ex.Wanted, ex.Blocked = locked.Via, locked.Via, true
			ex.Reason = fmt.Sprintf("locked rule %s: blocked while %s isn't connected", locked.Pattern, e.title(locked.Via))
		}
		return ex, nil
	}
	if via, ok := e.forcedLocked(); ok {
		ex.Reason = "everything is forced through " + e.title(via)
		return ex, nil
	}
	if def := e.effectiveDefaultLocked(); def != e.routing.DefaultVia {
		ex.Wanted = e.routing.DefaultVia
		ex.Reason = fmt.Sprintf("no rule matches; the default (%s) isn't connected, so it goes direct", e.title(e.routing.DefaultVia))
	} else if t := e.tunnels[dest]; t != nil && t.External {
		ex.Reason = "no rule matches: " + e.title(dest) + " handles it with its own config"
	}

	switch kind {
	case rules.KindNetwork:
		addr := prefix.Addr()
		want := e.desiredLocked()
		for bits := addr.BitLen(); bits >= 0; bits-- {
			p, _ := addr.Prefix(bits)
			if r, ok := want[p.String()]; ok && r.Reason != reasonDefault {
				if r.Reject {
					ex.Blocked, ex.Reason = true, r.Reason
					return ex, nil
				}
				ex.Via, ex.Reason, ex.Wanted = e.viaForRoute(r), r.Reason, ""
				return ex, nil
			}
		}
		if via, rule, ok := e.rules.MatchAddr(addr); ok {
			if e.up(via) {
				ex.Via, ex.Wanted, ex.Reason = via, "", "rule "+rule
			} else {
				ex.Wanted = via
				ex.Reason = fmt.Sprintf("rule %s wants %s, which isn't connected", rule, e.title(via))
			}
		}
	case rules.KindDomain:
		if e.ciscoDirect && pattern == e.ciscoHost {
			ex.Via, ex.Reason, ex.Wanted = config.ViaDirect, "the Cisco gateway itself (kept on the physical network)", ""
			return ex, nil
		}
		if via, rule, ok := e.effectiveRulesLocked().MatchDomain(pattern); ok {
			if e.up(via) {
				ex.Via, ex.Wanted, ex.Reason = via, "", "domain rule "+rule
			} else {
				ex.Wanted = via
				ex.Reason = fmt.Sprintf("domain rule %s wants %s, which isn't connected", rule, e.title(via))
			}
		}
	default:
		return Explanation{}, fmt.Errorf("enter a domain or IP address, not a pattern")
	}
	return ex, nil
}

func (e *Engine) viaForRoute(r system.Route) config.Via {
	if r.Interface == "" {
		return config.ViaDirect
	}
	for via, t := range e.tunnels {
		if t.Ifname == r.Interface {
			return via
		}
	}
	return config.ViaDirect
}
