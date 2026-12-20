// Package daemon ties the pieces together: it owns the Cisco session and the WireGuard and
// OpenVPN tunnels, watches other apps' VPNs (Shadowrocket and the like), runs the routing
// engine and the DNS proxy, and serves the app over the IPC socket.
package daemon

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"

	"vpnswitchboard/internal/appproxy"
	"vpnswitchboard/internal/cisco"
	"vpnswitchboard/internal/config"
	"vpnswitchboard/internal/dnsproxy"
	"vpnswitchboard/internal/engine"
	"vpnswitchboard/internal/ipc"
	"vpnswitchboard/internal/ovpn"
	"vpnswitchboard/internal/rules"
	"vpnswitchboard/internal/sim"
	"vpnswitchboard/internal/system"
	"vpnswitchboard/internal/tunnel"
)

type Options struct {
	StateDir    string
	SocketPath  string
	ScriptPath  string
	ResolverDir string
	DNSListen   string
	Simulate    bool
	Verbose     bool
	AllowUIDs   map[uint32]bool
	Version     string
	// Probe reads the network; nil uses the real system (tests pass a fake).
	Probe Probe
}

const (
	StateDisconnected   = "disconnected"
	StateConnecting     = "connecting"
	StateAuthenticating = "authenticating"
	StateConnected      = "connected"
	StateDisconnecting  = "disconnecting"
	StateError          = "error"
)

type TunnelStatus struct {
	State     string   `json:"state"`
	Message   string   `json:"message"`
	Ifname    string   `json:"ifname"`
	Addresses []string `json:"addresses"`
	DNS       []string `json:"dns"`
	Domains   []string `json:"domains"`
	Server    string   `json:"server"`
	Since     int64    `json:"since"`
	RxBytes   uint64   `json:"rxBytes"`
	TxBytes   uint64   `json:"txBytes"`
}

func emptyStatus(state, message string) TunnelStatus {
	return TunnelStatus{State: state, Message: message, Addresses: []string{}, DNS: []string{}, Domains: []string{}}
}

type DNSStatus struct {
	Active          bool     `json:"active"`
	Listen          string   `json:"listen"`
	DirectServers   []string `json:"directServers"`
	ResolverDomains int      `json:"resolverDomains"`
	AllNames        bool     `json:"allNames"`
	Error           string   `json:"error"`
}

type ProxyStatus struct {
	Via     config.Via `json:"via"`
	Listen  string     `json:"listen"`
	Running bool       `json:"running"`
	Active  int64      `json:"active"`
	Total   int64      `json:"total"`
	Error   string     `json:"error"`
	// Rerouted counts connections blocked because another network filter (antivirus web
	// protection) took them over and sent them out another way. ReroutedAt is the last
	// time, in unix seconds (0 = never); Filter names the filter if it's a known one.
	Rerouted   int64   `json:"rerouted"`
	ReroutedAt float64 `json:"reroutedAt"`
	Filter     string  `json:"filter"`
	// RecoveredAt is when connections left through the path again after being re-routed
	// (unix seconds, 0 = not since): the problem is fixed if it's after ReroutedAt.
	RecoveredAt float64 `json:"recoveredAt"`
	// Helper is the helper's own executable, which is what needs excluding in the filter.
	Helper string `json:"helper"`
	// FilterRouting: a filter (ESET) takes this path's web connections over and checks
	// them; to keep them on the path, the servers in use are routed through it
	// (RoutedServers right now).
	FilterRouting bool `json:"filterRouting"`
	RoutedServers int  `json:"routedServers"`
}

type State struct {
	Version          string                  `json:"version"`
	Simulate         bool                    `json:"simulate"`
	Config           config.Config           `json:"config"`
	Tunnels          map[string]TunnelStatus `json:"tunnels"`
	DNS              DNSStatus               `json:"dns"`
	Physical         system.Physical         `json:"physical"`
	Routing          engine.Status           `json:"routing"`
	EffectiveDefault config.Via              `json:"effectiveDefault"`
	RouteCount       int                     `json:"routeCount"`
	RuleErrors       []string                `json:"ruleErrors"`
	AppProxies       []ProxyStatus           `json:"appProxies"`
	// OpenVPN says whether the helper can run OpenVPN connections (it has the program).
	OpenVPN bool `json:"openvpn"`
}

type LogEntry struct {
	Time    float64 `json:"time"`
	Level   string  `json:"level"`
	Source  string  `json:"source"`
	Message string  `json:"message"`
}

type slot struct {
	status         TunnelStatus
	session        tunnel.Session
	connID         int
	closeRequested bool
	startReq       time.Time // another app's VPN: when the app asked macOS to start it
}

type pendingPrompt struct {
	event string
	data  any
	reply chan json.RawMessage
}

type Daemon struct {
	opts   Options
	run    system.Runner
	probe  Probe
	engine *engine.Engine
	dns    *dnsproxy.Proxy
	ipc    *ipc.Server
	// stopping is set when the helper starts shutting down: from then on nothing may put
	// routes, DNS or resolver files back (a late Cisco "down" event would otherwise do so).
	stopping bool

	mu        sync.Mutex
	cfg       config.Config
	cisco     *slot
	conns     map[config.Via]*slot // one per connection
	dnsState  DNSStatus
	pending   map[string]*pendingPrompt
	nextReq   int
	phys      system.Physical
	skipped   string
	proxies   map[config.Via]*appproxy.Server
	proxyErrs map[config.Via]string
	// reroutes: when each path last warned about a filter taking over its connections.
	rerouteMu     sync.Mutex
	rerouteWarned map[config.Via]time.Time
	// filterPorts are destination ports a filter was seen taking over (usually 80 and 443):
	// connections to them get their server routed through the path first.
	filterPorts map[int]bool
	filterOnce  sync.Once
	filterName  string

	// logMu guards logs separately: logging happens while mu is held.
	logMu sync.Mutex
	logs  []LogEntry
}

func (d *Daemon) path(name string) string { return filepath.Join(d.opts.StateDir, name) }

func New(opts Options) *Daemon {
	d := &Daemon{
		opts:          opts,
		cisco:         &slot{status: emptyStatus(StateDisconnected, "")},
		conns:         map[config.Via]*slot{},
		pending:       map[string]*pendingPrompt{},
		proxies:       map[config.Via]*appproxy.Server{},
		proxyErrs:     map[config.Via]string{},
		rerouteWarned: map[config.Via]time.Time{},
		filterPorts:   map[int]bool{},
	}
	if opts.Simulate {
		d.run = system.SimRunner{Log: func(s string) { d.log(tunnel.LevelInfo, "system", s) }}
	} else {
		d.run = system.ExecRunner{}
	}
	d.probe = opts.Probe
	if d.probe == nil {
		d.probe = systemProbe{run: d.run}
	}
	d.engine = engine.New(d.run, d.logger("routing"))
	d.engine.OnInstalledChange = d.saveInstalledRoutes
	if !opts.Simulate && opts.Probe == nil {
		// The real routing table: checked every few seconds, and read when a route is in the way.
		d.engine.Kernel = system.KernelRoutes
	}
	return d
}

// ---- logging -----------------------------------------------------------------------------

func levelName(l tunnel.Level) string {
	switch l {
	case tunnel.LevelError:
		return "error"
	case tunnel.LevelInfo:
		return "info"
	}
	return "debug"
}

func (d *Daemon) log(level tunnel.Level, source, msg string) {
	if level == tunnel.LevelDebug && !d.opts.Verbose {
		return
	}
	e := LogEntry{Time: float64(time.Now().UnixMilli()) / 1000, Level: levelName(level), Source: source, Message: msg}
	fmt.Fprintf(os.Stderr, "%s [%s] %s: %s\n", time.Now().Format(time.RFC3339), e.Level, source, msg)
	d.logMu.Lock()
	d.logs = append(d.logs, e)
	if len(d.logs) > 1000 {
		d.logs = d.logs[len(d.logs)-1000:]
	}
	d.logMu.Unlock()
	if d.ipc != nil {
		d.ipc.Broadcast("log", e)
	}
}

func (d *Daemon) logger(source string) func(tunnel.Level, string) {
	return func(l tunnel.Level, msg string) { d.log(l, source, msg) }
}

// ---- lifecycle ---------------------------------------------------------------------------

func (d *Daemon) Run(ctx context.Context) error {
	if err := os.MkdirAll(d.opts.StateDir, 0o700); err != nil {
		return err
	}
	cfg, err := config.Load(d.path("config.json"))
	if err != nil {
		d.log(tunnel.LevelError, "daemon", fmt.Sprintf("%v (using defaults)", err))
	}
	d.cfg = cfg

	if !d.opts.Simulate {
		if err := os.WriteFile(d.opts.ScriptPath, cisco.Script, 0o755); err != nil {
			return fmt.Errorf("install vpnc-script: %w", err)
		}
		d.writeTrustedRoots()
	}
	d.recoverFromCrash()

	d.dns = &dnsproxy.Proxy{Addr: d.opts.DNSListen, Decider: d.engine, Log: d.logger("dns")}
	d.dnsState = DNSStatus{Listen: d.opts.DNSListen, DirectServers: []string{}}

	d.mu.Lock()
	d.applyConfigLocked()
	d.mu.Unlock()
	d.refreshNetwork(true)

	d.ipc = &ipc.Server{
		Path:      d.opts.SocketPath,
		AllowUIDs: d.opts.AllowUIDs,
		Handler:   d.handle,
		OnConnect: d.onAppConnected,
		Log:       func(s string) { d.log(tunnel.LevelInfo, "ipc", s) },
	}
	if err := d.ipc.Start(); err != nil {
		return fmt.Errorf("listen on %s: %w", d.opts.SocketPath, err)
	}
	mode := ""
	if d.opts.Simulate {
		mode = " (simulation: no system changes)"
	}
	d.log(tunnel.LevelInfo, "daemon", fmt.Sprintf("VPN Switchboard helper %s ready on %s%s", d.opts.Version, d.opts.SocketPath, mode))

	ticker := time.NewTicker(3 * time.Second)
	defer ticker.Stop()
	lastPrune := time.Now()
	for {
		select {
		case <-ctx.Done():
			d.shutdown()
			return nil
		case <-ticker.C:
			changed := d.refreshNetwork(false)
			if d.refreshStats() || changed {
				d.broadcastState()
			}
			d.engine.ExpireServers(time.Minute)
			// Another program (a VPN app reconnecting) may have replaced a route.
			if err := d.engine.Verify(); err != nil {
				d.log(tunnel.LevelDebug, "routing", "checking routes: "+err.Error())
			}
			if time.Since(lastPrune) > 10*time.Minute {
				d.engine.Prune()
				lastPrune = time.Now()
			}
		}
	}
}

// shutdown puts the Mac's network back the way it was. launchd kills a helper that takes
// too long to stop (an update stops the old one), so the part that matters, routes and
// DNS, mustn't wait on anything slow.
func (d *Daemon) shutdown() {
	d.log(tunnel.LevelInfo, "daemon", "Shutting down: disconnecting the tunnels and restoring routes and DNS")
	d.mu.Lock()
	d.stopping = true
	var sessions []tunnel.Session
	for _, s := range append([]*slot{d.cisco}, d.connSlotsLocked()...) {
		if s.session != nil {
			s.closeRequested = true
			sessions = append(sessions, s.session)
		}
	}
	for via, srv := range d.proxies {
		srv.Stop()
		delete(d.proxies, via)
	}
	d.mu.Unlock()
	// Say goodbye to the servers while their routes are still in place, so they end the
	// sessions now rather than holding them open, but don't wait long for that.
	for _, sess := range sessions {
		go sess.Close()
	}
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) && d.tunnelsBusy() {
		time.Sleep(50 * time.Millisecond)
	}
	d.engine.Teardown()
	d.dns.Stop()
	d.clearResolvers()
	if d.ipc != nil {
		d.ipc.Close()
	}
	d.log(tunnel.LevelInfo, "daemon", "Stopped; routes and DNS are back to normal")
}

func (d *Daemon) connSlotsLocked() []*slot {
	out := make([]*slot, 0, len(d.conns))
	for _, s := range d.conns {
		out = append(out, s)
	}
	return out
}

func (d *Daemon) tunnelsBusy() bool {
	d.mu.Lock()
	defer d.mu.Unlock()
	for _, s := range append([]*slot{d.cisco}, d.connSlotsLocked()...) {
		if s.session != nil {
			return true
		}
	}
	return false
}

// Cleanup undoes leftovers from a previous run without starting the helper.
func (d *Daemon) Cleanup() { d.recoverFromCrash() }

// recoverFromCrash undoes DNS and route changes left behind by a previous run.
func (d *Daemon) recoverFromCrash() {
	ovpn.StopLeftovers(d.path("openvpn"), func(s string) { d.log(tunnel.LevelInfo, "daemon", s) })
	if changed, err := system.ClearResolvers(d.opts.ResolverDir); err != nil {
		d.log(tunnel.LevelError, "dns", "remove old resolver files: "+err.Error())
	} else if changed {
		d.log(tunnel.LevelInfo, "dns", "Removed resolver files left from a previous run")
		system.FlushDNSCache(d.run)
	}
	if _, err := os.Stat(d.path("dns-backup.json")); err == nil {
		d.log(tunnel.LevelInfo, "dns", "Restoring DNS settings left by helper 1.0")
		if err := system.RestoreDNS(d.run, d.path("dns-backup.json")); err != nil {
			d.log(tunnel.LevelError, "dns", err.Error())
		}
	}
	data, err := os.ReadFile(d.path("routes.json"))
	if err != nil {
		return
	}
	var routes []system.Route
	if json.Unmarshal(data, &routes) == nil && len(routes) > 0 {
		d.log(tunnel.LevelInfo, "routing", fmt.Sprintf("Removing %d routes left from a previous run", len(routes)))
		for _, r := range routes {
			_ = system.DeleteRoute(d.run, r)
		}
	}
	_ = os.Remove(d.path("routes.json"))
}

func (d *Daemon) saveInstalledRoutes(routes []system.Route) {
	if len(routes) == 0 {
		_ = os.Remove(d.path("routes.json"))
		return
	}
	data, _ := json.Marshal(routes)
	_ = os.WriteFile(d.path("routes.json"), data, 0o600)
}

// applyConfigLocked pushes the config into the engine and the app proxies.
func (d *Daemon) applyConfigLocked() {
	d.engine.SetEnabled(d.cfg.Enabled)
	d.engine.SetRouting(d.cfg.Routing)
	d.engine.SetCiscoServer(d.cfg.Cisco.ServerHost(), d.cfg.Cisco.ConnectDirect)
	d.syncConnectionsLocked()
	d.applyProxiesLocked()
}

// ---- app proxies ---------------------------------------------------------------------

// applyProxiesLocked runs one proxy per path on the configured ports.
func (d *Daemon) applyProxiesLocked() {
	if d.stopping {
		return
	}
	present := map[config.Via]bool{}
	for _, via := range d.cfg.Paths() {
		present[via] = true
	}
	for via, srv := range d.proxies { // a connection was removed
		if !present[via] {
			srv.Stop()
			delete(d.proxies, via)
			delete(d.proxyErrs, via)
		}
	}
	for _, via := range d.cfg.Paths() {
		addr := fmt.Sprintf("127.0.0.1:%d", d.cfg.ProxyPort(via))
		srv := d.proxies[via]
		if srv != nil && (!d.cfg.AppProxy.Enabled || srv.Addr != addr) {
			srv.Stop()
			delete(d.proxies, via)
			srv = nil
		}
		if !d.cfg.AppProxy.Enabled || srv != nil {
			continue
		}
		srv = &appproxy.Server{Addr: addr, Name: d.title(via), Dial: d.dialer(via), Log: d.logger("apps")}
		srv.OnRecovered = func() {
			d.rerouteMu.Lock()
			delete(d.rerouteWarned, via) // warn straight away if it starts again
			d.rerouteMu.Unlock()
			d.log(tunnel.LevelInfo, "apps", fmt.Sprintf("%s proxy: connections leave through %s again", d.title(via), d.title(via)))
			d.broadcastState()
		}
		if err := srv.Start(); err != nil {
			d.proxyErrs[via] = err.Error()
			d.log(tunnel.LevelError, "apps", err.Error())
			continue
		}
		delete(d.proxyErrs, via)
		d.proxies[via] = srv
	}
}

// dialer connects through one path, or normally while VPN Switchboard is switched off.
func (d *Daemon) dialer(via config.Via) appproxy.Dialer {
	return func(ctx context.Context, host string, port int) (net.Conn, error) {
		if !d.engine.Enabled() {
			var dl net.Dialer
			return dl.DialContext(ctx, "tcp", net.JoinHostPort(host, fmt.Sprint(port)))
		}
		ifname, dns, ok := d.engine.PathInfo(via)
		if !ok {
			return nil, fmt.Errorf("%w: %s isn't connected, and apps pinned to it never use another path", appproxy.ErrPathDown, d.title(via))
		}
		p := appproxy.Path{Interface: ifname, DNS: dns}
		route := func(a netip.Addr) (func(), error) { return d.engine.PinServer(via, a) }
		if d.filterTakesPort(port) {
			p.Route = route
		}
		conn, err := dialPath(ctx, p, host, port)
		var rerr *appproxy.ReroutedError
		if errors.As(err, &rerr) && p.Route == nil && rerr.Reason == "" {
			// A filter (ESET) took it over and opened it again the Mac's normal way. Route
			// the server through the path and try again: the filter's connection then goes
			// there too, and it keeps checking the traffic.
			d.noteFilterPort(port)
			p.Route = route
			conn, err = dialPath(ctx, p, host, port)
		}
		if errors.As(err, &rerr) {
			d.noteReroute(via, host, port, rerr)
		}
		return conn, err
	}
}

// dialPath connects through a path (a variable so tests can stand in for the network).
var dialPath = appproxy.DialPath

func (d *Daemon) filterTakesPort(port int) bool {
	d.rerouteMu.Lock()
	defer d.rerouteMu.Unlock()
	return d.filterPorts[port]
}

func (d *Daemon) filterRouting() bool {
	d.rerouteMu.Lock()
	defer d.rerouteMu.Unlock()
	return len(d.filterPorts) > 0
}

// noteFilterPort remembers that a filter takes connections to port over.
func (d *Daemon) noteFilterPort(port int) {
	d.rerouteMu.Lock()
	first := !d.filterPorts[port]
	d.filterPorts[port] = true
	d.rerouteMu.Unlock()
	if !first {
		return
	}
	who := d.webFilter()
	if who == "" {
		who = "A network filter on this Mac"
	}
	d.log(tunnel.LevelInfo, "apps", fmt.Sprintf(
		"%s takes pinned apps' connections to port %d over and opens them again itself. It keeps checking them: "+
			"VPN Switchboard routes each server they use through the app's path while it's in use, so they still go that way.", who, port))
	go d.broadcastState()
}

// webFilter names the network filter taking over connections (looked up once).
func (d *Daemon) webFilter() string {
	d.filterOnce.Do(func() { d.filterName = system.WebFilter(d.run) })
	return d.filterName
}

// pathOfInterface names the path an interface belongs to, for messages.
func (d *Daemon) pathOfInterface(ifname string) string {
	if ifname == "" {
		return "another way"
	}
	for _, via := range d.paths() {
		if name, _, ok := d.engine.PathInfo(via); ok && name == ifname {
			return fmt.Sprintf("%s (%s)", d.title(via), ifname)
		}
	}
	return ifname
}

// noteReroute warns, at most once a minute per path, that a filter is defeating the
// pinned apps' path, and refreshes the app's view.
func (d *Daemon) noteReroute(via config.Via, host string, port int, rerr *appproxy.ReroutedError) {
	d.rerouteMu.Lock()
	last := d.rerouteWarned[via]
	warn := time.Since(last) > time.Minute
	if warn {
		d.rerouteWarned[via] = time.Now()
	}
	d.rerouteMu.Unlock()
	if !warn {
		return
	}
	who := d.webFilter()
	if rerr.Reason != "" {
		name := who
		if name == "" {
			name = "A network filter on this Mac"
		}
		d.log(tunnel.LevelError, "apps", fmt.Sprintf("%s proxy: blocked the connection to %s. %s checks it and opens it again the Mac's normal way, and it can't be routed through %s: %s.",
			d.title(via), net.JoinHostPort(host, fmt.Sprint(port)), name, d.title(via), rerr.Reason))
		go d.broadcastState()
		return
	}
	where := "that filter's settings"
	switch who {
	case "":
		who = "Another network filter on this Mac (often antivirus web protection)"
	case "ESET":
		where = "ESET (Settings → Protocol Exclusions → Excluded Applications)"
	default:
		where = who + "'s settings"
	}
	d.log(tunnel.LevelError, "apps", fmt.Sprintf(
		"%s proxy: %s took over the connection to %s and sent it out through %s instead of %s, so it was blocked. "+
			"Apps pinned to %s can't reach the web until %s is excluded in %s.",
		d.title(via), who, net.JoinHostPort(host, fmt.Sprint(port)), d.pathOfInterface(rerr.Got), rerr.Want,
		d.title(via), helperPath(), where))
	go d.broadcastState()
}

// helperPath is this program's own path.
func helperPath() string {
	if p, err := os.Executable(); err == nil {
		return p
	}
	return "/Library/PrivilegedHelperTools/io.github.b3hz4d.vpnswitchboard.helper"
}

// ---- network watching ----------------------------------------------------------------

// Probe reads the parts of the network the helper reacts to.
type Probe interface {
	DefaultRoutes() (system.Physical, string, error)
	// VPNApp finds the tunnel of another app's VPN (nil while it isn't running).
	VPNApp(c config.Connection, dns map[string][]netip.Addr) *tunnel.Info
	InterfaceDNS() map[string][]netip.Addr
	GlobalDNS() []netip.Addr
}

type systemProbe struct{ run system.Runner }

func (p systemProbe) DefaultRoutes() (system.Physical, string, error) {
	return system.DefaultRoutes(p.run)
}
func (p systemProbe) InterfaceDNS() map[string][]netip.Addr { return system.ScopedDNS(p.run) }
func (p systemProbe) GlobalDNS() []netip.Addr               { return system.GlobalDNS(p.run) }

func sameInfo(a, b *tunnel.Info) bool {
	if (a == nil) != (b == nil) {
		return false
	}
	if a == nil {
		return true
	}
	return a.Ifname == b.Ifname && fmt.Sprint(a.Addresses) == fmt.Sprint(b.Addresses) && fmt.Sprint(a.DNS) == fmt.Sprint(b.DNS) &&
		a.OwnsDNS == b.OwnsDNS && a.Name == b.Name && fmt.Sprint(a.FakeRanges) == fmt.Sprint(b.FakeRanges)
}

// refreshNetwork re-reads the physical network, the default-route owner and the other
// apps' VPNs, and re-applies routes and DNS when something changed. It returns whether it did.
func (d *Daemon) refreshNetwork(force bool) bool {
	phys, owner, err := d.probe.DefaultRoutes()
	if err != nil {
		phys = system.Physical{}
	}
	dnsMap := d.probe.InterfaceDNS()
	d.mu.Lock()
	var apps []config.Connection
	for _, c := range d.cfg.Connections {
		if c.Kind == config.KindApp {
			apps = append(apps, c)
		}
	}
	d.mu.Unlock()
	found := map[config.Via]*tunnel.Info{}
	for _, c := range apps { // scutil runs outside the lock
		found[c.ID] = d.probe.VPNApp(c, dnsMap)
	}

	d.mu.Lock()
	defer d.mu.Unlock()
	changed := force
	ownsDNS := false
	for _, c := range apps {
		if d.conns[c.ID] == nil {
			continue // removed meanwhile
		}
		info := found[c.ID]
		if !sameInfo(info, d.engine.Tunnel(c.ID)) {
			d.engine.SetTunnel(c.ID, info)
			if info != nil {
				d.log(tunnel.LevelInfo, c.Name, fmt.Sprintf("%s detected on %s (DNS %s)", c.Name, info.Ifname, strings.Join(addrStrings(info.DNS), ", ")))
			} else if d.conns[c.ID].status.State == StateConnected {
				d.log(tunnel.LevelInfo, c.Name, c.Name+" isn't running")
			}
			changed = true
		}
		if info != nil && info.OwnsDNS {
			ownsDNS = true
		}
		d.updateAppStatusLocked(c, info)
	}
	base := engine.BaseDirect
	if owner != "" && owner != phys.Interface && system.IsTunnelInterface(owner) {
		base = engine.BaseOther
		for _, via := range d.cfg.Paths() {
			if t := d.engine.Tunnel(via); t != nil && t.Ifname == owner {
				base = engine.Base(via)
			}
		}
	}
	if d.engine.SetPhysical(phys, base) {
		changed = true
	}
	d.phys = phys

	direct := d.directDNSLocked(phys, dnsMap, ownsDNS)
	if fmt.Sprint(direct) != fmt.Sprint(d.engine.DirectDNS()) {
		d.engine.SetDirectDNS(direct)
		d.dnsState.DirectServers = addrStrings(direct)
		changed = true
	}
	if changed {
		d.ensureDNSLocked()
		d.reconcileLocked()
		d.applyResolversLocked()
	}
	return changed
}

// directDNSLocked picks the resolvers for direct traffic: the configured ones, else the
// network's own. The system-wide ones only count while no VPN app has taken them over.
func (d *Daemon) directDNSLocked(phys system.Physical, dnsMap map[string][]netip.Addr, vpnOwnsDNS bool) []netip.Addr {
	var addrs []netip.Addr
	for _, s := range d.cfg.Routing.DirectDNS {
		if a, err := netip.ParseAddr(s); err == nil {
			addrs = append(addrs, a)
		}
	}
	if len(addrs) == 0 && phys.Interface != "" {
		addrs = dnsMap[phys.Interface]
	}
	if len(addrs) == 0 && !vpnOwnsDNS {
		addrs = d.probe.GlobalDNS()
	}
	var out []netip.Addr
	for _, a := range addrs {
		if !a.IsLoopback() && !engineFake(a) {
			out = append(out, a)
		}
	}
	if len(out) == 0 {
		out = []netip.Addr{netip.MustParseAddr("1.1.1.1"), netip.MustParseAddr("8.8.8.8")}
	}
	return out
}

func engineFake(a netip.Addr) bool { return netip.MustParsePrefix("198.18.0.0/15").Contains(a) }

func addrStrings[T fmt.Stringer](list []T) []string {
	out := make([]string, 0, len(list))
	for _, a := range list {
		out = append(out, a.String())
	}
	return out
}

// ---- DNS -------------------------------------------------------------------------------

// ensureDNSLocked runs the local resolver while a tunnel is up.
func (d *Daemon) ensureDNSLocked() {
	if d.stopping {
		return
	}
	anyUp := d.cisco.status.State == StateConnected
	for _, s := range d.conns {
		anyUp = anyUp || s.status.State == StateConnected
	}
	want := d.cfg.Enabled && d.cfg.Routing.ManageDNS && anyUp
	switch {
	case want && !d.dns.Running():
		if err := d.dns.Start(); err != nil {
			d.dnsState.Error = err.Error()
			d.log(tunnel.LevelError, "dns", err.Error()+". Domain rules and forced modes won't work")
			return
		}
		d.dnsState.Error = ""
		d.log(tunnel.LevelInfo, "dns", "Local resolver active on "+d.opts.DNSListen)
	case !want && d.dns.Running():
		d.dns.Stop()
		d.clearResolversLocked()
		d.log(tunnel.LevelInfo, "dns", "Local resolver stopped")
	}
}

// applyResolversLocked points the domains that need it at the local resolver.
func (d *Daemon) applyResolversLocked() {
	if d.stopping {
		return
	}
	if !d.dns.Running() {
		d.clearResolversLocked()
		return
	}
	domains, all := d.engine.ResolverDomains()
	host, _, _ := net.SplitHostPort(d.opts.DNSListen)
	ns, err := netip.ParseAddr(host)
	if err != nil {
		ns = netip.MustParseAddr("127.0.0.1")
	}
	changed, skipped, err := system.SyncResolvers(d.opts.ResolverDir, domains, ns, system.PortOf(d.opts.DNSListen))
	if err != nil {
		d.log(tunnel.LevelError, "dns", "update resolver files: "+err.Error())
	}
	if s := strings.Join(skipped, ", "); s != "" && s != d.skipped {
		d.log(tunnel.LevelInfo, "dns", "Left your own resolver files alone for: "+s)
		d.skipped = s
	}
	d.dnsState.ResolverDomains = len(domains)
	d.dnsState.AllNames = all
	if changed {
		system.FlushDNSCache(d.run)
	}
}

func (d *Daemon) clearResolversLocked() {
	if changed, err := system.ClearResolvers(d.opts.ResolverDir); err != nil {
		d.log(tunnel.LevelError, "dns", "remove resolver files: "+err.Error())
	} else if changed {
		system.FlushDNSCache(d.run)
	}
	d.dnsState.ResolverDomains = 0
	d.dnsState.AllNames = false
}

func (d *Daemon) clearResolvers() {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.clearResolversLocked()
}

func (d *Daemon) reconcileLocked() {
	if d.stopping {
		return
	}
	if err := d.engine.Reconcile(); err != nil {
		for _, line := range strings.Split(err.Error(), "\n") {
			d.log(tunnel.LevelError, "routing", line)
		}
	}
}

// ---- state -------------------------------------------------------------------------------

func (d *Daemon) stateLocked() State {
	routing := d.engine.Status()
	st := State{
		Version:          d.opts.Version,
		Simulate:         d.opts.Simulate,
		Config:           d.cfg.Normalized().Redacted(), // private keys stay in the helper
		Tunnels:          map[string]TunnelStatus{"cisco": d.cisco.status},
		OpenVPN:          d.openvpnBinary() != "",
		DNS:              d.dnsState,
		Physical:         d.phys,
		Routing:          routing,
		EffectiveDefault: routing.EffectiveDefault,
		RouteCount:       len(d.engine.Installed()),
		RuleErrors:       []string{},
	}
	st.DNS.Active = d.dns.Running()
	if st.DNS.DirectServers == nil {
		st.DNS.DirectServers = []string{}
	}
	for via, s := range d.conns {
		st.Tunnels[string(via)] = s.status
	}
	st.AppProxies = []ProxyStatus{}
	for _, via := range d.cfg.Paths() {
		ps := ProxyStatus{Via: via, Listen: fmt.Sprintf("127.0.0.1:%d", d.cfg.ProxyPort(via)), Error: d.proxyErrs[via]}
		if srv := d.proxies[via]; srv != nil {
			ps.Running, ps.Active, ps.Total = srv.Running(), srv.Active(), srv.Total()
			ps.FilterRouting = d.filterRouting()
			ps.RoutedServers = d.engine.ServerCount(via)
			n, at, ok := srv.Rerouted()
			if n > 0 {
				ps.Rerouted, ps.ReroutedAt = n, float64(at.Unix())
				ps.Filter = d.webFilter() // already looked up when the first reroute was logged
				if !ok.IsZero() {
					ps.RecoveredAt = float64(ok.Unix())
				}
			}
		}
		ps.Helper = helperPath()
		st.AppProxies = append(st.AppProxies, ps)
	}
	_, errs := rules.Compile(d.cfg.Routing.Rules)
	for _, e := range errs {
		st.RuleErrors = append(st.RuleErrors, e.Error())
	}
	st.RuleErrors = append(st.RuleErrors, d.engine.Conflicts()...)
	return st
}

func (d *Daemon) State() State {
	d.mu.Lock()
	defer d.mu.Unlock()
	return d.stateLocked()
}

func (d *Daemon) broadcastState() {
	if d.ipc != nil {
		d.ipc.Broadcast("state", d.State())
	}
}

func (d *Daemon) refreshStats() bool {
	d.mu.Lock()
	defer d.mu.Unlock()
	changed := false
	for via, s := range d.conns {
		if s.session == nil || s.status.State != StateConnected {
			continue
		}
		st := s.session.Stats()
		s.status.RxBytes, s.status.TxBytes = st.RxBytes, st.TxBytes
		if c, ok := d.cfg.Connection(via); ok && c.Kind == config.KindWireGuard && !d.opts.Simulate {
			s.status.Message = statsNote(st, s.status.Since)
		}
		changed = true
	}
	if d.cisco.session != nil && d.cisco.status.State == StateConnected {
		st := d.cisco.session.Stats()
		d.cisco.status.RxBytes, d.cisco.status.TxBytes = st.RxBytes, st.TxBytes
		changed = true
	}
	return changed
}

func (d *Daemon) onAppConnected() {
	d.mu.Lock()
	var replay []pendingPrompt
	for _, p := range d.pending {
		replay = append(replay, *p)
	}
	d.mu.Unlock()
	d.broadcastState()
	for _, p := range replay {
		d.ipc.Broadcast(p.event, p.data)
	}
}

// ---- Cisco -------------------------------------------------------------------------------

// resolveDirect looks a name up with the network's own DNS servers, bypassing the system
// resolver (which Shadowrocket answers with fake addresses).
func (d *Daemon) resolveDirect(host string) ([]netip.Addr, error) {
	servers := d.engine.DirectDNS()
	if len(servers) == 0 {
		return nil, errors.New("no network DNS servers")
	}
	r := &net.Resolver{PreferGo: true, Dial: func(ctx context.Context, network, _ string) (net.Conn, error) {
		var dialer net.Dialer
		return dialer.DialContext(ctx, network, netip.AddrPortFrom(servers[0], 53).String())
	}}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	return r.LookupNetIP(ctx, "ip4", host)
}

// prePin resolves the Cisco gateway and pins it to the physical network before the tunnel
// starts, so its connection never runs through Shadowrocket or a forced path.
func (d *Daemon) prePin() {
	d.mu.Lock()
	host := d.cfg.Cisco.ServerHost()
	direct := d.cfg.Cisco.ConnectDirect
	d.mu.Unlock()
	if host == "" || !direct {
		return
	}
	var addrs []netip.Addr
	if a, err := netip.ParseAddr(host); err == nil {
		addrs = []netip.Addr{a.Unmap()}
	} else if !d.opts.Simulate {
		found, err := d.resolveDirect(host)
		if err != nil {
			d.log(tunnel.LevelInfo, "cisco", fmt.Sprintf("couldn't look up %s with the network's DNS: %v", host, err))
		}
		addrs = found
	}
	if len(addrs) == 0 {
		return
	}
	d.engine.SetPendingEndpoints(config.ViaCisco, addrs)
	d.mu.Lock()
	d.reconcileLocked()
	d.mu.Unlock()
}

func (d *Daemon) connectCisco(totpSecret string) (err error) {
	d.prePin()
	defer func() {
		if err == nil {
			return
		}
		d.mu.Lock()
		if d.cisco.session == nil {
			d.engine.SetPendingEndpoints(config.ViaCisco, nil)
			d.reconcileLocked()
		}
		d.mu.Unlock()
	}()

	d.mu.Lock()
	defer d.mu.Unlock()
	s := d.cisco
	if s.session != nil {
		return fmt.Errorf("Cisco is already %s", s.status.State)
	}
	c := d.cfg.Cisco
	if c.Server == "" {
		return errors.New("set the Cisco server in Settings first")
	}
	server, err := config.ServerURL(c.Server)
	if err != nil {
		return err
	}

	s.connID++
	id := s.connID
	s.closeRequested = false
	s.status = emptyStatus(StateConnecting, "")
	events := tunnel.Events{
		Log:            d.logger("cisco"),
		Authenticating: func() { d.setCiscoState(id, StateAuthenticating) },
		Up:             func(info tunnel.Info) { d.onCiscoUp(id, info) },
		Down:           func(err error) { d.onCiscoDown(id, err) },
		CertAccepted:   d.rememberCert,
	}
	p := &prompter{d: d, via: config.ViaCisco}
	if d.opts.Simulate {
		s.session = sim.Cisco(server, c.AuthGroup, p, events)
	} else {
		s.session = cisco.Connect(cisco.Options{
			Server:        server,
			AuthGroup:     c.AuthGroup,
			UserAgent:     c.UserAgent,
			ReportedOS:    c.ReportedOS,
			ClientVersion: c.ClientVersion,
			DisableDTLS:   c.DisableDTLS,
			CertPins:      append([]string(nil), c.ServerCertPins...),
			TOTPSecret:    totpSecret,
			ScriptPath:    d.opts.ScriptPath,
			CAFile:        d.trustedRoots(),
		}, p, events)
	}
	return nil
}

func (d *Daemon) disconnectCisco() {
	d.mu.Lock()
	s := d.cisco
	if s.session == nil {
		s.status = emptyStatus(StateDisconnected, "")
		d.mu.Unlock()
		d.broadcastState()
		return
	}
	s.closeRequested = true
	s.status.State = StateDisconnecting
	sess := s.session
	d.mu.Unlock()
	d.broadcastState()
	sess.Close() // Down follows, possibly synchronously
}

func (d *Daemon) setCiscoState(id int, state string) {
	d.mu.Lock()
	if d.cisco.connID == id && d.cisco.status.State != StateConnected {
		d.cisco.status.State = state
	}
	d.mu.Unlock()
	d.broadcastState()
}

func (d *Daemon) onCiscoUp(id int, info tunnel.Info) {
	d.mu.Lock()
	s := d.cisco
	if s.connID != id {
		d.mu.Unlock()
		return
	}
	since := s.status.Since
	if s.status.State != StateConnected || since == 0 {
		since = time.Now().Unix()
	}
	s.status = TunnelStatus{
		State:     StateConnected,
		Ifname:    info.Ifname,
		Addresses: addrStrings(info.Addresses),
		DNS:       addrStrings(info.DNS),
		Domains:   append([]string{}, info.Domains...),
		Server:    strings.Join(addrStrings(info.Endpoints), ", "),
		Since:     since,
	}
	d.engine.SetTunnel(config.ViaCisco, &info)
	d.ensureDNSLocked()
	d.reconcileLocked()
	d.applyResolversLocked()
	d.mu.Unlock()
	d.log(tunnel.LevelInfo, "cisco", fmt.Sprintf("Connected on %s (%s)", info.Ifname, strings.Join(addrStrings(info.Addresses), ", ")))
	d.broadcastState()
}

func (d *Daemon) onCiscoDown(id int, err error) {
	d.mu.Lock()
	s := d.cisco
	if s.connID != id {
		d.mu.Unlock()
		return
	}
	s.session = nil
	if err != nil {
		s.status = emptyStatus(StateError, err.Error())
	} else {
		s.status = emptyStatus(StateDisconnected, "")
	}
	d.engine.SetTunnel(config.ViaCisco, nil)
	d.engine.SetPendingEndpoints(config.ViaCisco, nil)
	d.ensureDNSLocked()
	d.reconcileLocked()
	d.applyResolversLocked()
	closed := d.closePromptsLocked(config.ViaCisco)
	d.mu.Unlock()
	if err != nil {
		d.log(tunnel.LevelError, "cisco", err.Error())
	} else {
		d.log(tunnel.LevelInfo, "cisco", "Disconnected")
	}
	for _, rid := range closed {
		d.ipc.Broadcast("promptClosed", map[string]string{"requestId": rid})
	}
	d.broadcastState()
}

func (d *Daemon) rememberCert(pin string) {
	d.mu.Lock()
	for _, p := range d.cfg.Cisco.ServerCertPins {
		if p == pin {
			d.mu.Unlock()
			return
		}
	}
	d.cfg.Cisco.ServerCertPins = append(d.cfg.Cisco.ServerCertPins, pin)
	err := config.Save(d.path("config.json"), d.cfg)
	d.mu.Unlock()
	if err != nil {
		d.log(tunnel.LevelError, "daemon", "save config: "+err.Error())
	}
	d.broadcastState()
}

// ---- prompts -----------------------------------------------------------------------------

type prompter struct {
	d   *Daemon
	via config.Via
}

func (p *prompter) AuthForm(ctx context.Context, form tunnel.AuthForm) (tunnel.AuthReply, error) {
	raw, err := p.d.ask(ctx, p.via, "authForm", func(id string) any {
		form.RequestID = id
		form.Tunnel = string(p.via)
		if form.Fields == nil {
			form.Fields = []tunnel.Field{}
		}
		return form
	})
	if err != nil {
		return tunnel.AuthReply{}, err
	}
	var reply tunnel.AuthReply
	if err := json.Unmarshal(raw, &reply); err != nil {
		return tunnel.AuthReply{}, err
	}
	return reply, nil
}

func (p *prompter) ConfirmCert(ctx context.Context, prompt tunnel.CertPrompt) (tunnel.CertReply, error) {
	raw, err := p.d.ask(ctx, p.via, "certPrompt", func(id string) any {
		prompt.RequestID = id
		prompt.Tunnel = string(p.via)
		return prompt
	})
	if err != nil {
		return tunnel.CertReply{}, err
	}
	var reply tunnel.CertReply
	if err := json.Unmarshal(raw, &reply); err != nil {
		return tunnel.CertReply{}, err
	}
	return reply, nil
}

// OpenURL asks the app to open a gateway's sign-in page. Only https pages are passed on: a
// gateway could otherwise make the Mac open files, shares or other apps' links.
func (p *prompter) OpenURL(raw string) {
	u, err := url.Parse(raw)
	if err != nil || u.Scheme != "https" || u.Host == "" {
		p.d.log(tunnel.LevelError, string(p.via), fmt.Sprintf("ignored a sign-in link that isn't an https page: %.80q", raw))
		return
	}
	p.d.ipc.Broadcast("openURL", map[string]string{"tunnel": string(p.via), "url": u.String()})
}

// ask shows a prompt in the app and waits for the answer.
func (d *Daemon) ask(ctx context.Context, via config.Via, event string, build func(id string) any) (json.RawMessage, error) {
	if d.ipc.ClientCount() == 0 {
		return nil, errors.New("open the VPN Switchboard app to sign in")
	}
	d.mu.Lock()
	d.nextReq++
	id := fmt.Sprintf("%s-%d", via, d.nextReq)
	p := &pendingPrompt{event: event, data: build(id), reply: make(chan json.RawMessage, 1)}
	d.pending[id] = p
	d.mu.Unlock()
	d.ipc.Broadcast(event, p.data)

	finish := func() {
		d.mu.Lock()
		delete(d.pending, id)
		d.mu.Unlock()
		d.ipc.Broadcast("promptClosed", map[string]string{"requestId": id})
	}
	select {
	case raw, ok := <-p.reply:
		if !ok {
			return nil, errors.New("cancelled")
		}
		return raw, nil
	case <-ctx.Done():
		finish()
		return nil, ctx.Err()
	case <-time.After(10 * time.Minute):
		finish()
		return nil, errors.New("timed out waiting for the login details")
	}
}

func (d *Daemon) answer(params json.RawMessage) error {
	var head struct {
		RequestID string `json:"requestId"`
	}
	if err := json.Unmarshal(params, &head); err != nil {
		return err
	}
	d.mu.Lock()
	p, ok := d.pending[head.RequestID]
	if ok {
		delete(d.pending, head.RequestID)
	}
	d.mu.Unlock()
	if !ok {
		return errors.New("that prompt has already been answered or has expired")
	}
	p.reply <- params
	d.ipc.Broadcast("promptClosed", map[string]string{"requestId": head.RequestID})
	return nil
}

// ---- requests from the app -------------------------------------------------------------

// commitLocked saves the config and re-applies everything that depends on it.
func (d *Daemon) commitLocked(cfg config.Config) error {
	if err := config.Save(d.path("config.json"), cfg); err != nil {
		return err
	}
	d.cfg = cfg
	d.applyConfigLocked()
	d.ensureDNSLocked()
	d.reconcileLocked()
	d.applyResolversLocked()
	return nil
}

func (d *Daemon) setConfig(params json.RawMessage) (State, error) {
	d.mu.Lock()
	cfg := d.cfg // fields the app doesn't send keep their current values (arrays it sends replace)
	cfg.Routing.Rules = append([]config.Rule(nil), d.cfg.Routing.Rules...)
	cfg.Apps = append([]config.AppRoute(nil), d.cfg.Apps...)
	cfg.Connections = append([]config.Connection(nil), d.cfg.Connections...)
	old := d.cfg
	d.mu.Unlock()
	if err := json.Unmarshal(params, &cfg); err != nil {
		return State{}, err
	}
	// The app only ever sees placeholders for private keys; keep the real ones.
	cfg = cfg.WithSecretsFrom(old).Normalized()
	if err := cfg.Validate(); err != nil {
		return State{}, err
	}
	if _, errs := rules.Compile(cfg.Routing.Rules); len(errs) > 0 {
		return State{}, errors.Join(errs...)
	}
	d.mu.Lock()
	if err := d.commitLocked(cfg); err != nil {
		d.mu.Unlock()
		return State{}, err
	}
	st := d.stateLocked()
	d.mu.Unlock()
	d.refreshNetwork(true) // a VPN app's settings may have changed
	d.broadcastState()
	return st, nil
}

// setEnabled is the master switch.
func (d *Daemon) setEnabled(on bool) (State, error) {
	d.mu.Lock()
	cfg := d.cfg
	cfg.Enabled = on
	if err := d.commitLocked(cfg); err != nil {
		d.mu.Unlock()
		return State{}, err
	}
	system.FlushDNSCache(d.run)
	st := d.stateLocked()
	d.mu.Unlock()
	if on {
		d.log(tunnel.LevelInfo, "daemon", "VPN Switchboard switched on")
	} else {
		d.log(tunnel.LevelInfo, "daemon", "VPN Switchboard switched off: routes, DNS and blocking removed")
	}
	d.broadcastState()
	return st, nil
}

func (d *Daemon) setMode(mode config.Mode) (State, error) {
	d.mu.Lock()
	if mode != config.ModeRules && !d.cfg.HasPath(config.Via(mode)) {
		d.mu.Unlock()
		return State{}, fmt.Errorf("unknown traffic mode %q", mode)
	}
	cfg := d.cfg
	cfg.Routing.Mode = mode
	if err := d.commitLocked(cfg); err != nil {
		d.mu.Unlock()
		return State{}, err
	}
	system.FlushDNSCache(d.run) // apps should look names up again on the new path
	st := d.stateLocked()
	d.mu.Unlock()
	if via, ok := mode.Forced(); ok {
		d.log(tunnel.LevelInfo, "routing", "Forcing everything through "+d.title(via))
	} else {
		d.log(tunnel.LevelInfo, "routing", "Following the rules")
	}
	d.broadcastState()
	return st, nil
}

func (d *Daemon) handle(method string, params json.RawMessage) (any, error) {
	type tunnelParams struct {
		Tunnel     config.Via `json:"tunnel"`
		TOTPSecret string     `json:"totpSecret"`
	}
	switch method {
	case "hello":
		return map[string]any{"version": d.opts.Version, "simulate": d.opts.Simulate}, nil
	case "getState":
		return d.State(), nil
	case "setConfig":
		return d.setConfig(params)
	case "setEnabled":
		var p struct {
			Enabled bool `json:"enabled"`
		}
		if err := json.Unmarshal(params, &p); err != nil {
			return nil, err
		}
		return d.setEnabled(p.Enabled)
	case "setMode":
		var p struct {
			Mode config.Mode `json:"mode"`
		}
		if err := json.Unmarshal(params, &p); err != nil {
			return nil, err
		}
		return d.setMode(p.Mode)
	case "connect", "disconnect":
		var p tunnelParams
		if err := json.Unmarshal(params, &p); err != nil {
			return nil, err
		}
		var err error
		if method == "connect" {
			err = d.connectPath(p.Tunnel, p.TOTPSecret)
		} else {
			err = d.disconnectPath(p.Tunnel)
		}
		if err != nil {
			return nil, err
		}
		d.broadcastState()
		return d.State(), nil
	case "authReply", "certReply":
		return nil, d.answer(params)
	case "explain":
		var p struct {
			Target string `json:"target"`
		}
		if err := json.Unmarshal(params, &p); err != nil {
			return nil, err
		}
		return d.engine.Explain(p.Target)
	case "getRoutes":
		routes := d.engine.Installed()
		sort.SliceStable(routes, func(i, j int) bool { return routes[i].Reason < routes[j].Reason })
		return routes, nil
	case "listVPNServices":
		// The VPNs other apps set up in macOS, to add as connections.
		list := system.ListVPNServices(d.run)
		if list == nil {
			list = []system.VPNService{}
		}
		return list, nil
	case "getLogs":
		d.logMu.Lock()
		defer d.logMu.Unlock()
		return append([]LogEntry{}, d.logs...), nil
	}
	return nil, fmt.Errorf("unknown method %q", method)
}
