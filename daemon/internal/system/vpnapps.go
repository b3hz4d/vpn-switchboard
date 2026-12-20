package system

import (
	"net/netip"
	"strconv"
	"strings"
)

// VPNService is a VPN configuration as macOS lists it (System Settings → VPN): one per
// tunnel of an app such as Shadowrocket, the WireGuard app, TorGuard or V2Box.
type VPNService struct {
	ID        string `json:"id"`
	Name      string `json:"name"`
	BundleID  string `json:"bundleId"` // the app providing it ("" for built-in IPSec/L2TP)
	Type      string `json:"type"`     // "VPN", "IPSec", "PPP"…
	Connected bool   `json:"connected"`
	Status    string `json:"status"` // Connected, Disconnected, Connecting…
}

// ListVPNServices reads `scutil --nc list`.
func ListVPNServices(run Runner) []VPNService {
	out, err := run.Run(scutilCmd, "--nc", "list")
	if err != nil && out == "" {
		return nil
	}
	return parseVPNServices(out)
}

func parseVPNServices(out string) []VPNService {
	var list []VPNService
	for _, line := range strings.Split(out, "\n") {
		open, closeIdx := strings.Index(line, "("), strings.Index(line, ")")
		if !strings.HasPrefix(strings.TrimSpace(line), "*") || open < 0 || closeIdx < open {
			continue
		}
		s := VPNService{Status: line[open+1 : closeIdx]}
		s.Connected = s.Status == "Connected"
		rest := strings.Fields(line[closeIdx+1:])
		if len(rest) < 2 || len(rest[0]) != 36 || strings.Count(rest[0], "-") != 4 {
			continue
		}
		s.ID, s.Type = rest[0], rest[1]
		if len(rest) > 2 && strings.HasPrefix(rest[2], "(") {
			s.BundleID = strings.Trim(rest[2], "()")
		}
		if q := strings.Index(line, "\""); q >= 0 {
			if e := strings.Index(line[q+1:], "\""); e >= 0 {
				s.Name = line[q+1 : q+1+e]
			} else { // scutil cuts long names off, leaving the type tag after them
				name := line[q+1:]
				if i := strings.LastIndex(name, " ["); i >= 0 {
					name = name[:i]
				}
				s.Name = strings.TrimSpace(name)
			}
		}
		list = append(list, s)
	}
	return list
}

// VPNStatus is what macOS reports about a VPN another app runs.
type VPNStatus struct {
	Status    string // Connected, Disconnected, Connecting, Disconnecting…
	Interface string
	Addresses []netip.Prefix
	DNS       []netip.Addr
	// OwnsDNS: its resolver answers every name (macOS asks it by default).
	OwnsDNS bool
}

func (s VPNStatus) Connected() bool { return s.Status == "Connected" && s.Interface != "" }

// GetVPNStatus reads `scutil --nc status` for a service (its name or ID).
func GetVPNStatus(run Runner, service string) (VPNStatus, bool) {
	out, err := run.Run(scutilCmd, "--nc", "status", service)
	if err != nil && out == "" {
		return VPNStatus{}, false
	}
	return parseVPNStatus(out)
}

func parseVPNStatus(out string) (VPNStatus, bool) {
	lines := strings.Split(strings.TrimSpace(out), "\n")
	if len(lines) == 0 || lines[0] == "" || strings.Contains(lines[0], "No service") {
		return VPNStatus{}, false
	}
	st := VPNStatus{Status: strings.TrimSpace(lines[0])}
	tree := parsePlist(lines[1:])
	ext, _ := tree["Extended Status"].(map[string]any)
	if ext == nil {
		return st, true
	}
	for _, family := range []string{"IPv4", "IPv6"} {
		d, _ := ext[family].(map[string]any)
		if d == nil {
			continue
		}
		if name, _ := d["InterfaceName"].(string); name != "" && st.Interface == "" {
			st.Interface = name
		}
		for _, a := range listOf(d["Addresses"]) {
			addr, err := netip.ParseAddr(a)
			if err != nil {
				continue
			}
			st.Addresses = append(st.Addresses, netip.PrefixFrom(addr, addr.BitLen()))
		}
	}
	for _, a := range listOf(ext["DNSServers"]) {
		if addr, err := netip.ParseAddr(a); err == nil {
			st.DNS = append(st.DNS, addr)
		}
	}
	if len(st.DNS) > 0 {
		match, present := ext["DNSSupplementalMatchDomains"]
		st.OwnsDNS = !present
		for _, d := range listOf(match) {
			if d == "" {
				st.OwnsDNS = true
			}
		}
	}
	return st, true
}

// listOf turns a parsed <array> into its string items, in order.
func listOf(v any) []string {
	m, _ := v.(map[string]any)
	out := make([]string, 0, len(m))
	for i := 0; ; i++ {
		item, ok := m[strconv.Itoa(i)]
		if !ok {
			return out
		}
		s, _ := item.(string)
		out = append(out, s)
	}
}

// parsePlist reads scutil's indented "key : value" / "key : <dictionary> {" / "}" output.
// Arrays become maps keyed "0", "1"…
func parsePlist(lines []string) map[string]any {
	root := map[string]any{}
	stack := []map[string]any{root}
	for _, raw := range lines {
		line := strings.TrimSpace(raw)
		if line == "" {
			continue
		}
		if line == "}" {
			if len(stack) > 1 {
				stack = stack[:len(stack)-1]
			}
			continue
		}
		key, value, ok := strings.Cut(line, " : ")
		if !ok && strings.HasSuffix(line, "{") {
			// A container without a colon: "Extended Status <dictionary> {"
			for _, kind := range []string{" <dictionary> {", " <array> {"} {
				if strings.HasSuffix(line, kind) {
					key, value, ok = strings.TrimSuffix(line, kind), strings.TrimPrefix(kind, " "), true
				}
			}
		}
		if !ok {
			if strings.HasSuffix(line, " :") { // an empty value, e.g. "0 : "
				key, value, ok = strings.TrimSuffix(line, " :"), "", true
			} else {
				continue
			}
		}
		top := stack[len(stack)-1]
		if strings.HasPrefix(value, "<dictionary> {") || strings.HasPrefix(value, "<array> {") {
			child := map[string]any{}
			top[key] = child
			stack = append(stack, child)
			continue
		}
		top[key] = value
	}
	return root
}
