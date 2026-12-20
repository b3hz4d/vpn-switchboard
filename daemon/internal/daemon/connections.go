package daemon

import (
	"bytes"
	"fmt"
	"hash/fnv"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"vpnswitchboard/internal/config"
	"vpnswitchboard/internal/ovpn"
	"vpnswitchboard/internal/sim"
	"vpnswitchboard/internal/system"
	"vpnswitchboard/internal/tunnel"
	"vpnswitchboard/internal/wg"
)

// Connections are the VPNs besides Cisco: other apps' VPNs (watched, started and stopped
// through macOS) and WireGuard and OpenVPN tunnels this helper runs. Each has a slot like
// Cisco's.

func (d *Daemon) title(v config.Via) string { return d.engine.Title(v) }

// paths lists every path, for code that doesn't hold the lock.
func (d *Daemon) paths() []config.Via {
	d.mu.Lock()
	defer d.mu.Unlock()
	return d.cfg.Paths()
}

// slotLocked returns the slot of Cisco or a connection (nil for direct or an unknown path).
func (d *Daemon) slotLocked(via config.Via) *slot {
	if via == config.ViaCisco {
		return d.cisco
	}
	return d.conns[via]
}

// syncConnectionsLocked keeps one slot per connection. A removed connection is
// disconnected (and an app's VPN left as it is: it belongs to that app).
func (d *Daemon) syncConnectionsLocked() {
	titles := map[config.Via]string{}
	want := map[config.Via]config.Connection{}
	for _, c := range d.cfg.Connections {
		want[c.ID] = c
	}
	for _, v := range d.cfg.Paths() {
		titles[v] = d.cfg.Title(v)
	}
	d.engine.SetTitles(titles)
	for via, s := range d.conns {
		if _, ok := want[via]; ok {
			continue
		}
		if s.session != nil {
			s.closeRequested = true
			go s.session.Close() // its Down finds no slot and does nothing
		}
		delete(d.conns, via)
		d.engine.SetTunnel(via, nil)
		d.engine.SetPendingEndpoints(via, nil)
	}
	for via, c := range want {
		if d.conns[via] == nil {
			msg := ""
			if c.Kind == config.KindApp {
				msg = "Not running"
			}
			d.conns[via] = &slot{status: emptyStatus(StateDisconnected, msg)}
		}
	}
}

// ---- other apps' VPNs ----------------------------------------------------------------------

func (p systemProbe) VPNApp(c config.Connection, dns map[string][]netip.Addr) *tunnel.Info {
	var fake netip.Prefix
	if c.FakeRange != "" {
		fake, _ = netip.ParsePrefix(c.FakeRange)
	}
	info := &tunnel.Info{Name: c.Name, External: true}
	if fake.IsValid() {
		info.FakeRanges = []netip.Prefix{fake}
	}
	service := c.ServiceID
	if service == "" {
		service = c.Service
	}
	if st, ok := system.GetVPNStatus(p.run, service); ok && service != "" && st.Connected() {
		info.Ifname, info.Addresses, info.DNS, info.OwnsDNS = st.Interface, st.Addresses, st.DNS, st.OwnsDNS
	} else if c.Interface != "" || fake.IsValid() {
		// Not a macOS VPN configuration (or not reporting itself): find the interface by
		// its pinned name or its fake-IP network.
		within := fake
		if !within.IsValid() {
			within = netip.MustParsePrefix("0.0.0.0/0")
		}
		name, addrs, ok := system.InterfaceIn(within, c.Interface)
		if !ok || (c.Interface == "" && !strings.HasPrefix(name, "utun")) {
			return nil
		}
		info.Ifname, info.Addresses, info.OwnsDNS = name, addrs, fake.IsValid()
	} else {
		return nil
	}
	if c.Interface != "" && info.Ifname != c.Interface {
		return nil // something else is up; the pinned interface isn't
	}
	switch {
	case c.DNS != "":
		if a, err := netip.ParseAddr(c.DNS); err == nil {
			info.DNS = []netip.Addr{a}
		}
	case len(info.DNS) > 0:
	case len(dns[info.Ifname]) > 0:
		info.DNS = dns[info.Ifname]
	case fake.IsValid():
		for _, a := range info.Addresses {
			if a.Addr().Is4() && fake.Contains(a.Addr()) {
				info.DNS = []netip.Addr{a.Addr().Next()} // Shadowrocket answers on .2
				break
			}
		}
	}
	return info
}

func (d *Daemon) updateAppStatusLocked(c config.Connection, info *tunnel.Info) {
	s := d.conns[c.ID]
	if s == nil {
		return
	}
	switch {
	case info != nil:
		since := s.status.Since
		if s.status.State != StateConnected || since == 0 {
			since = time.Now().Unix()
		}
		msg := "Connected on " + info.Ifname
		if len(info.FakeRanges) > 0 {
			msg = "Running. Its own config handles what VPN Switchboard sends it."
		}
		s.status = TunnelStatus{
			State: StateConnected, Message: msg, Ifname: info.Ifname,
			Addresses: addrStrings(info.Addresses), DNS: addrStrings(info.DNS), Domains: []string{}, Since: since,
		}
		s.startReq = time.Time{}
	case !s.startReq.IsZero() && time.Since(s.startReq) < 25*time.Second:
		s.status = emptyStatus(StateConnecting, "Starting "+c.Name+"…")
	case !s.startReq.IsZero():
		s.startReq = time.Time{}
		s.status = emptyStatus(StateError, c.Name+" didn't start. Open its app and turn it on there.")
	default:
		if s.status.State != StateError {
			s.status = emptyStatus(StateDisconnected, "Not running")
		}
	}
}

// service finds the macOS VPN configuration of an app connection.
func (d *Daemon) service(c config.Connection) (system.VPNService, error) {
	for _, s := range system.ListVPNServices(d.run) {
		if (c.ServiceID != "" && s.ID == c.ServiceID) || (c.ServiceID == "" && c.Service != "" && s.Name == c.Service) ||
			(c.ServiceID == "" && c.Service == "" && c.BundleID != "" && s.BundleID == c.BundleID) {
			return s, nil
		}
	}
	return system.VPNService{}, fmt.Errorf("macOS has no VPN called %q. Open its app and connect once there", c.Service)
}

func (d *Daemon) startApp(c config.Connection) error {
	svc, err := d.service(c)
	if err != nil {
		return err
	}
	if err := system.StartVPN(d.run, svc.ID); err != nil {
		return fmt.Errorf("start %s: %w", c.Name, err)
	}
	d.mu.Lock()
	if s := d.conns[c.ID]; s != nil {
		s.startReq = time.Now()
		s.status = emptyStatus(StateConnecting, "Starting "+c.Name+"…")
	}
	d.mu.Unlock()
	d.log(tunnel.LevelInfo, c.Name, "Asked macOS to start "+svc.Name)
	return nil
}

func (d *Daemon) stopApp(c config.Connection) error {
	svc, err := d.service(c)
	if err != nil {
		return err
	}
	if err := system.StopVPN(d.run, svc.ID); err != nil {
		return fmt.Errorf("stop %s: %w", c.Name, err)
	}
	d.log(tunnel.LevelInfo, c.Name, "Asked macOS to stop "+svc.Name)
	return nil
}

// ---- WireGuard and OpenVPN -------------------------------------------------------------

// openvpnBinary finds the openvpn program. The helper runs as root, so it only uses the
// copy installed beside it, owned by root (a Homebrew copy can be replaced by any program
// running as the user). In simulation the helper isn't root, and Homebrew's copy is fine.
func (d *Daemon) openvpnBinary() string {
	exe, err := os.Executable()
	if err == nil {
		if p := filepath.Join(filepath.Dir(exe), "io.github.b3hz4d.vpnswitchboard.helper.lib", "openvpn"); rootOwned(p) {
			return p
		}
	}
	if os.Geteuid() != 0 {
		for _, p := range []string{"/opt/homebrew/opt/openvpn/sbin/openvpn", "/usr/local/opt/openvpn/sbin/openvpn"} {
			if _, err := os.Stat(p); err == nil {
				return p
			}
		}
	}
	return ""
}

// rootOwned reports whether p and its folder belong to root and only root can change them.
func rootOwned(p string) bool {
	for _, f := range []string{p, filepath.Dir(p)} {
		fi, err := os.Stat(f)
		if err != nil {
			return false
		}
		st, ok := fi.Sys().(*syscall.Stat_t)
		if !ok || st.Uid != 0 || fi.Mode().Perm()&0o022 != 0 {
			return false
		}
	}
	return true
}

func (d *Daemon) connectBuilt(c config.Connection) error {
	via := c.ID
	resolve := func(host string) ([]netip.Addr, error) { return d.resolveDirect(host) }
	pin := func(addrs []netip.Addr) {
		d.engine.SetPendingEndpoints(via, addrs)
		d.mu.Lock()
		d.reconcileLocked()
		d.mu.Unlock()
	}
	if !c.ConnectDirect {
		resolve, pin = nil, nil
	}

	d.mu.Lock()
	defer d.mu.Unlock()
	s := d.conns[via]
	if s == nil {
		return fmt.Errorf("no connection %q", via)
	}
	if s.session != nil {
		return fmt.Errorf("%s is already %s", c.Name, s.status.State)
	}
	if c.HasPlaceholder() {
		return fmt.Errorf("%s: a private key is missing; paste the whole config again", c.Name)
	}
	s.connID++
	id := s.connID
	s.closeRequested = false
	s.status = emptyStatus(StateConnecting, "")
	events := tunnel.Events{
		Log:            d.logger(c.Name),
		Authenticating: func() { d.setSlotState(via, id, StateAuthenticating) },
		Up:             func(info tunnel.Info) { d.onTunnelUp(via, id, info) },
		Down:           func(err error) { d.onTunnelDown(via, id, err) },
	}
	p := &prompter{d: d, via: via}
	switch {
	case d.opts.Simulate:
		s.session = sim.Tunnel(simInfo(c), c.Kind == config.KindOpenVPN && strings.Contains(c.OpenVPN, "auth-user-pass"), c.Username, p, events)
	case c.Kind == config.KindWireGuard:
		s.session = wg.Connect(wg.Options{Name: c.Name, Config: c.WireGuard, Resolve: resolve, Pin: pin}, events)
	case c.Kind == config.KindOpenVPN:
		s.session = ovpn.Connect(ovpn.Options{
			ID: string(via), Name: c.Name, Binary: d.openvpnBinary(), Config: c.OpenVPN, Username: c.Username,
			Dir: d.path("openvpn"), Resolve: resolve, Pin: pin,
		}, p, events)
	default:
		return fmt.Errorf("%s isn't a tunnel VPN Switchboard runs", c.Name)
	}
	return nil
}

// simInfo is a made-up tunnel for simulation, with the config's own settings where it has them.
func simInfo(c config.Connection) tunnel.Info {
	h := fnv.New32a()
	h.Write([]byte(c.ID))
	info := tunnel.Info{Name: c.Name, Ifname: fmt.Sprintf("utun%d", 120+h.Sum32()%100), Addresses: []netip.Prefix{netip.MustParsePrefix("10.8.0.6/24")}}
	if c.Kind == config.KindWireGuard {
		if cfg, err := wg.Parse(c.WireGuard); err == nil {
			info.Addresses, info.DNS, info.Domains, info.Networks = cfg.Addresses, cfg.DNS, cfg.Domains, cfg.Networks()
		}
	}
	return info
}

func (d *Daemon) disconnectBuilt(via config.Via) {
	d.mu.Lock()
	s := d.conns[via]
	if s == nil || s.session == nil {
		if s != nil {
			s.status = emptyStatus(StateDisconnected, "")
		}
		d.mu.Unlock()
		d.broadcastState()
		return
	}
	s.closeRequested = true
	s.status.State = StateDisconnecting
	sess := s.session
	d.mu.Unlock()
	d.broadcastState()
	sess.Close()
}

func (d *Daemon) setSlotState(via config.Via, id int, state string) {
	d.mu.Lock()
	if s := d.slotLocked(via); s != nil && s.connID == id && s.status.State != StateConnected {
		s.status.State = state
	}
	d.mu.Unlock()
	d.broadcastState()
}

func (d *Daemon) onTunnelUp(via config.Via, id int, info tunnel.Info) {
	d.mu.Lock()
	s := d.conns[via]
	if s == nil || s.connID != id {
		d.mu.Unlock()
		return
	}
	since := s.status.Since
	if s.status.State != StateConnected || since == 0 {
		since = time.Now().Unix()
	}
	s.status = TunnelStatus{
		State: StateConnected, Ifname: info.Ifname,
		Addresses: addrStrings(info.Addresses), DNS: addrStrings(info.DNS), Domains: append([]string{}, info.Domains...),
		Server: strings.Join(addrStrings(info.Endpoints), ", "), Since: since,
	}
	d.engine.SetTunnel(via, &info)
	d.ensureDNSLocked()
	d.reconcileLocked()
	d.applyResolversLocked()
	d.mu.Unlock()
	d.broadcastState()
}

func (d *Daemon) onTunnelDown(via config.Via, id int, err error) {
	d.mu.Lock()
	s := d.conns[via]
	if s == nil || s.connID != id {
		d.mu.Unlock()
		return
	}
	s.session = nil
	if err != nil {
		s.status = emptyStatus(StateError, err.Error())
	} else {
		s.status = emptyStatus(StateDisconnected, "")
	}
	name := d.cfg.Title(via)
	d.engine.SetTunnel(via, nil)
	d.engine.SetPendingEndpoints(via, nil)
	d.ensureDNSLocked()
	d.reconcileLocked()
	d.applyResolversLocked()
	closed := d.closePromptsLocked(via)
	d.mu.Unlock()
	if err != nil {
		d.log(tunnel.LevelError, name, err.Error())
	} else {
		d.log(tunnel.LevelInfo, name, "Disconnected")
	}
	for _, rid := range closed {
		d.ipc.Broadcast("promptClosed", map[string]string{"requestId": rid})
	}
	d.broadcastState()
}

// closePromptsLocked cancels the sign-in prompts of a path that went down.
func (d *Daemon) closePromptsLocked(via config.Via) []string {
	var closed []string
	for rid, p := range d.pending {
		if strings.HasPrefix(rid, string(via)+"-") {
			close(p.reply)
			delete(d.pending, rid)
			closed = append(closed, rid)
		}
	}
	return closed
}

// connectPath and disconnectPath handle the app's connect and disconnect buttons.
func (d *Daemon) connectPath(via config.Via, totpSecret string) error {
	if via == config.ViaCisco {
		return d.connectCisco(totpSecret)
	}
	d.mu.Lock()
	c, ok := d.cfg.Connection(via)
	d.mu.Unlock()
	switch {
	case !ok:
		return fmt.Errorf("unknown connection %q", via)
	case c.Kind == config.KindApp:
		return d.startApp(c)
	}
	return d.connectBuilt(c)
}

func (d *Daemon) disconnectPath(via config.Via) error {
	if via == config.ViaCisco {
		d.disconnectCisco()
		return nil
	}
	d.mu.Lock()
	c, ok := d.cfg.Connection(via)
	d.mu.Unlock()
	switch {
	case !ok:
		return fmt.Errorf("unknown connection %q", via)
	case c.Kind == config.KindApp:
		return d.stopApp(c)
	}
	d.disconnectBuilt(via)
	return nil
}

// statsNoteLocked explains a WireGuard tunnel that gets no answer (WireGuard has no
// connection to lose: a dead server just stops replying).
func statsNote(st tunnel.Stats, since int64) string {
	switch {
	case st.LastHandshake.IsZero() && since > 0 && time.Since(time.Unix(since, 0)) > 15*time.Second:
		return "No reply from the server yet. Check the config and that the server is reachable."
	case !st.LastHandshake.IsZero() && time.Since(st.LastHandshake) > 3*time.Minute:
		return "No reply from the server since " + st.LastHandshake.Format("15:04")
	}
	return ""
}

// writeTrustedRoots exports the certificates macOS trusts (its built-in roots, and those an
// administrator added to the System keychain) for the Cisco connection, into the helper's
// root-only folder. GnuTLS would otherwise trust Homebrew's certificate bundle, which any
// program running as the user can change.
func (d *Daemon) writeTrustedRoots() {
	var pem []byte
	for _, kc := range []string{"/System/Library/Keychains/SystemRootCertificates.keychain", "/Library/Keychains/System.keychain"} {
		out, err := exec.Command("/usr/bin/security", "find-certificate", "-a", "-p", kc).Output()
		if err == nil {
			pem = append(pem, out...)
		}
	}
	if bytes.Count(pem, []byte("BEGIN CERTIFICATE")) < 20 {
		d.log(tunnel.LevelError, "cisco", "couldn't read macOS's trusted certificates; a gateway's certificate will have to be confirmed by hand")
		pem = nil
	}
	if err := os.WriteFile(d.path("trusted-roots.pem"), pem, 0o600); err != nil {
		d.log(tunnel.LevelError, "cisco", "save trusted certificates: "+err.Error())
	}
}

// trustedRoots is the file writeTrustedRoots made ("" in simulation).
func (d *Daemon) trustedRoots() string {
	if d.opts.Simulate {
		return ""
	}
	return d.path("trusted-roots.pem")
}
