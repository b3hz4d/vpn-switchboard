// Package system wraps the macOS tools the daemon uses to change routes, interfaces, DNS
// and VPN services.
package system

import (
	"bytes"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os/exec"
	"strings"
)

const (
	routeCmd        = "/sbin/route"
	ifconfigCmd     = "/sbin/ifconfig"
	netstatCmd      = "/usr/sbin/netstat"
	networksetupCmd = "/usr/sbin/networksetup"
	scutilCmd       = "/usr/sbin/scutil"
	dscacheutilCmd  = "/usr/bin/dscacheutil"
	killallCmd      = "/usr/bin/killall"

	systemextensionsctlCmd = "/usr/bin/systemextensionsctl"
)

// Runner runs a command and returns its combined output.
type Runner interface {
	Run(name string, args ...string) (string, error)
	RunInput(stdin string, name string, args ...string) (string, error)
}

// ExecRunner runs commands for real.
type ExecRunner struct{}

func (ExecRunner) Run(name string, args ...string) (string, error) {
	return ExecRunner{}.RunInput("", name, args...)
}

func (ExecRunner) RunInput(stdin string, name string, args ...string) (string, error) {
	cmd := exec.Command(name, args...)
	if stdin != "" {
		cmd.Stdin = strings.NewReader(stdin)
	}
	var out bytes.Buffer
	cmd.Stdout = &out
	cmd.Stderr = &out
	err := cmd.Run()
	text := out.String()
	if err != nil {
		return text, fmt.Errorf("%s %s: %w: %s", name, strings.Join(args, " "), err, strings.TrimSpace(text))
	}
	return text, nil
}

// SimRunner runs read-only commands for real and only logs commands that would change
// the system. It lets the daemon run without root for testing.
type SimRunner struct {
	Log func(string)
}

func readOnly(name string, args []string) bool {
	switch name {
	case netstatCmd, systemextensionsctlCmd:
		return true
	case scutilCmd:
		if len(args) == 0 { // "show ..." on stdin
			return true
		}
		switch args[0] {
		case "--dns", "--nwi", "--proxy":
			return true
		case "--nc":
			return len(args) > 1 && (args[1] == "list" || args[1] == "status")
		}
	case networksetupCmd:
		return len(args) > 0 && (strings.HasPrefix(args[0], "-list") || strings.HasPrefix(args[0], "-get"))
	}
	return false
}

func (r SimRunner) Run(name string, args ...string) (string, error) {
	return r.RunInput("", name, args...)
}

func (r SimRunner) RunInput(stdin string, name string, args ...string) (string, error) {
	if readOnly(name, args) {
		return ExecRunner{}.RunInput(stdin, name, args...)
	}
	if r.Log != nil {
		r.Log("[simulate] " + name + " " + strings.Join(args, " "))
	}
	return "", nil
}

// ---- routes ---------------------------------------------------------------------------

// Route sends Prefix either into a tunnel interface or to the physical gateway.
type Route struct {
	Prefix    netip.Prefix `json:"prefix"`
	Interface string       `json:"interface,omitempty"`
	Gateway   netip.Addr   `json:"gateway,omitempty"`
	// Scope makes it an interface-scoped route: only sockets bound to that interface (the
	// app proxies) use it, normal traffic never does.
	Scope string `json:"scope,omitempty"`
	// Reject blocks the destination ("no route to host") instead of sending it anywhere.
	Reject bool `json:"reject,omitempty"`
	// Reason is shown in the app's route list; not part of the route's identity.
	Reason string `json:"reason"`
}

func (r Route) Key() string {
	if r.Scope != "" {
		return r.Scope + "|" + r.Prefix.String()
	}
	return r.Prefix.String()
}

func (r Route) SameTarget(o Route) bool {
	return r.Prefix == o.Prefix && r.Interface == o.Interface && r.Gateway == o.Gateway && r.Scope == o.Scope && r.Reject == o.Reject
}

func (r Route) Target() string {
	switch {
	case r.Reject:
		return "blocked"
	case r.Interface != "":
		return r.Interface
	}
	return "via " + r.Gateway.String()
}

func routeArgs(op string, r Route) []string {
	args := []string{"-n", op}
	if r.Prefix.Addr().Is6() {
		args = append(args, "-inet6")
	} else {
		args = append(args, "-inet")
	}
	if r.Prefix.IsSingleIP() {
		args = append(args, "-host", r.Prefix.Addr().String())
	} else {
		args = append(args, "-net", r.Prefix.String())
	}
	switch {
	case r.Reject && r.Prefix.Addr().Is6():
		args = append(args, "::1", "-reject")
	case r.Reject:
		args = append(args, "127.0.0.1", "-reject")
	case r.Interface != "":
		args = append(args, "-interface", r.Interface)
	default:
		args = append(args, r.Gateway.String())
	}
	if r.Scope != "" {
		args = append(args, "-ifscope", r.Scope)
	}
	return args
}

// ErrRouteExists means a network route already exists (for example the LAN's own route)
// and was left alone.
var ErrRouteExists = errors.New("a system route for this network already exists")

func AddRoute(run Runner, r Route) error {
	err := runRoute(run, "add", r)
	if err != nil && strings.Contains(err.Error(), "File exists") {
		if r.Prefix.IsSingleIP() {
			// Usually a cached (cloned) host route from earlier traffic: take it over.
			return runRoute(run, "change", r)
		}
		return ErrRouteExists
	}
	return err
}

func DeleteRoute(run Runner, r Route) error {
	err := runRoute(run, "delete", r)
	if err != nil && strings.Contains(err.Error(), "not in table") {
		return nil
	}
	return err
}

// runRoute runs route(8). On macOS it exits 0 even when the kernel refused the change: the
// reason is only in what it prints ("route: writing to routing socket: File exists").
func runRoute(run Runner, op string, r Route) error {
	args := routeArgs(op, r)
	out, err := run.Run(routeCmd, args...)
	if err != nil {
		return err
	}
	if reason := RouteFailure(out); reason != "" {
		return fmt.Errorf("route %s: %s", strings.Join(args, " "), reason)
	}
	return nil
}

// RouteFailure is why route(8) didn't make a change, from what it printed ("" if it did).
func RouteFailure(out string) string {
	const marker = "writing to routing socket: "
	for _, line := range strings.Split(out, "\n") {
		if i := strings.Index(line, marker); i >= 0 {
			return strings.TrimSpace(line[i+len(marker):])
		}
	}
	return ""
}

// Physical is the network the Mac would use without any VPN.
type Physical struct {
	Gateway   netip.Addr `json:"gateway"`
	Interface string     `json:"interface"`
}

func IsTunnelInterface(name string) bool {
	for _, p := range []string{"utun", "ipsec", "ppp", "tun", "tap", "gif", "stf"} {
		if strings.HasPrefix(name, p) {
			return true
		}
	}
	return false
}

// DefaultRoutes reads netstat once: the physical default gateway, and the interface the
// unscoped default route currently uses (a VPN such as Shadowrocket may own it).
func DefaultRoutes(run Runner) (Physical, string, error) {
	out, err := run.Run(netstatCmd, "-nr", "-f", "inet")
	if err != nil {
		return Physical{}, "", err
	}
	return parseDefaultRoutes(out)
}

func parseDefaultRoutes(out string) (Physical, string, error) {
	var scoped *Physical
	var phys *Physical
	owner := ""
	for _, line := range strings.Split(out, "\n") {
		f := strings.Fields(line)
		if len(f) < 4 || f[0] != "default" {
			continue
		}
		unscoped := !strings.Contains(f[2], "I")
		if unscoped && owner == "" {
			owner = f[3]
		}
		gw, err := netip.ParseAddr(f[1])
		if err != nil || IsTunnelInterface(f[3]) {
			continue
		}
		p := Physical{Gateway: gw, Interface: f[3]}
		if unscoped && phys == nil {
			phys = &p
		} else if scoped == nil {
			scoped = &p
		}
	}
	switch {
	case phys != nil:
		return *phys, owner, nil
	case scoped != nil:
		return *scoped, owner, nil
	}
	return Physical{}, owner, errors.New("no physical default route (offline?)")
}

// ---- interfaces -----------------------------------------------------------------------

// InterfaceIn finds an up interface with an IPv4 address inside prefix (or the named one,
// if name is set) and returns its name and addresses.
func InterfaceIn(prefix netip.Prefix, name string) (string, []netip.Prefix, bool) {
	ifaces, err := net.Interfaces()
	if err != nil {
		return "", nil, false
	}
	for _, ifc := range ifaces {
		if ifc.Flags&net.FlagUp == 0 || (name != "" && ifc.Name != name) {
			continue
		}
		addrs, err := ifc.Addrs()
		if err != nil {
			continue
		}
		var prefixes []netip.Prefix
		match := false
		for _, a := range addrs {
			ipnet, ok := a.(*net.IPNet)
			if !ok {
				continue
			}
			ip, ok := netip.AddrFromSlice(ipnet.IP)
			if !ok {
				continue
			}
			ip = ip.Unmap()
			if ip.IsLinkLocalUnicast() {
				continue
			}
			bits, _ := ipnet.Mask.Size()
			if ip.Is4() && bits > 32 {
				bits = 32
			}
			prefixes = append(prefixes, netip.PrefixFrom(ip, bits))
			if name != "" || (ip.Is4() && prefix.Contains(ip)) {
				match = true
			}
		}
		if match {
			return ifc.Name, prefixes, true
		}
	}
	return "", nil, false
}

func AddInterfaceAddress(run Runner, ifname string, p netip.Prefix) error {
	if p.Addr().Is4() {
		_, err := run.Run(ifconfigCmd, ifname, "inet", p.String(), p.Addr().String(), "alias")
		return err
	}
	_, err := run.Run(ifconfigCmd, ifname, "inet6", p.String(), "alias")
	return err
}

// ---- VPN services (Shadowrocket) ------------------------------------------------------

// FindVPNService looks up a VPN configuration by its app's bundle id in `scutil --nc list`.
func FindVPNService(run Runner, bundleID string) (VPNService, bool) {
	out, err := run.Run(scutilCmd, "--nc", "list")
	if err != nil {
		return VPNService{}, false
	}
	return parseVPNList(out, bundleID)
}

func parseVPNList(out, bundleID string) (VPNService, bool) {
	for _, line := range strings.Split(out, "\n") {
		if !strings.Contains(line, "("+bundleID+")") {
			continue
		}
		f := strings.Fields(line)
		var s VPNService
		for _, field := range f {
			if len(field) == 36 && strings.Count(field, "-") == 4 {
				s.ID = field
				break
			}
		}
		if s.ID == "" {
			continue
		}
		s.Connected = strings.Contains(line, "(Connected)")
		if i := strings.Index(line, "\""); i >= 0 {
			if j := strings.Index(line[i+1:], "\""); j >= 0 {
				s.Name = line[i+1 : i+1+j]
			}
		}
		return s, true
	}
	return VPNService{}, false
}

func StartVPN(run Runner, id string) error {
	_, err := run.Run(scutilCmd, "--nc", "start", id)
	return err
}

func StopVPN(run Runner, id string) error {
	_, err := run.Run(scutilCmd, "--nc", "stop", id)
	return err
}

func FlushDNSCache(run Runner) {
	_, _ = run.Run(dscacheutilCmd, "-flushcache")
	_, _ = run.Run(killallCmd, "-HUP", "mDNSResponder")
}
