package system

import (
	_ "embed"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
)

// ---- per-domain resolvers (/etc/resolver) -----------------------------------------------
//
// macOS sends each DNS query to the resolver whose domain matches the name most
// specifically. A file /etc/resolver/corp.example.com therefore wins over a VPN's
// catch-all resolver (Shadowrocket registers one for every name) for corp.example.com and
// its subdomains, while everything else keeps going to the VPN. Files for every top-level
// domain hand the local resolver all names.

const resolverMarker = "# Managed by VPN Switchboard. Removed automatically when the helper stops."

//go:embed tlds.txt
var tldList string

// TLDs returns every top-level domain in the root zone.
func TLDs() []string {
	var out []string
	for _, line := range strings.Split(tldList, "\n") {
		if line = strings.TrimSpace(line); line != "" && !strings.HasPrefix(line, "#") {
			out = append(out, line)
		}
	}
	return out
}

func resolverFile(nameserver netip.Addr, port int) string {
	return fmt.Sprintf("%s\nnameserver %s\nport %d\n", resolverMarker, nameserver, port)
}

func managed(path string) bool {
	data, err := os.ReadFile(path)
	return err == nil && strings.HasPrefix(string(data), resolverMarker)
}

// SyncResolvers makes dir contain exactly one managed file per domain, all pointing at the
// local resolver. Files the user created are never touched (and their domains skipped).
// It returns whether anything changed.
func SyncResolvers(dir string, domains []string, nameserver netip.Addr, port int) (bool, []string, error) {
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return false, nil, err
	}
	want := map[string]bool{}
	for _, d := range domains {
		d = strings.Trim(strings.ToLower(d), ".")
		if d != "" && !strings.ContainsAny(d, "/\\ ") {
			want[d] = true
		}
	}
	content := resolverFile(nameserver, port)
	changed := false
	var errs []error

	entries, err := os.ReadDir(dir)
	if err != nil {
		return false, nil, err
	}
	have := map[string]bool{}
	for _, e := range entries {
		path := filepath.Join(dir, e.Name())
		if e.IsDir() || !managed(path) {
			continue
		}
		if want[e.Name()] {
			have[e.Name()] = true
			continue
		}
		if err := os.Remove(path); err != nil {
			errs = append(errs, err)
		} else {
			changed = true
		}
	}

	var skipped []string
	for d := range want {
		if have[d] {
			continue
		}
		path := filepath.Join(dir, d)
		if _, err := os.Stat(path); err == nil {
			skipped = append(skipped, d) // the user's own resolver file
			continue
		}
		if err := os.WriteFile(path, []byte(content), 0o644); err != nil {
			errs = append(errs, err)
		} else {
			changed = true
		}
	}
	sort.Strings(skipped)
	return changed, skipped, errors.Join(errs...)
}

// ClearResolvers removes every managed resolver file in dir.
func ClearResolvers(dir string) (bool, error) {
	entries, err := os.ReadDir(dir)
	if errors.Is(err, os.ErrNotExist) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	changed := false
	var errs []error
	for _, e := range entries {
		path := filepath.Join(dir, e.Name())
		if !e.IsDir() && managed(path) {
			if err := os.Remove(path); err != nil {
				errs = append(errs, err)
			} else {
				changed = true
			}
		}
	}
	return changed, errors.Join(errs...)
}

// ---- reading the system's DNS configuration --------------------------------------------

// ScopedDNS returns the DNS servers macOS has for each interface (from `scutil --dns`),
// e.g. en0 → the Wi-Fi's servers, utun8 → Shadowrocket's.
func ScopedDNS(run Runner) map[string][]netip.Addr {
	out, err := run.Run(scutilCmd, "--dns")
	if err != nil {
		return nil
	}
	return parseScopedDNS(out)
}

func parseScopedDNS(out string) map[string][]netip.Addr {
	result := map[string][]netip.Addr{}
	var servers []netip.Addr
	iface := ""
	flush := func() {
		if iface != "" && len(servers) > 0 && len(result[iface]) == 0 {
			result[iface] = servers
		}
		servers, iface = nil, ""
	}
	for _, line := range strings.Split(out, "\n") {
		t := strings.TrimSpace(line)
		switch {
		case strings.HasPrefix(t, "resolver #"):
			flush()
		case strings.HasPrefix(t, "nameserver["):
			if _, v, ok := strings.Cut(t, ":"); ok {
				if a, err := netip.ParseAddr(strings.TrimSpace(v)); err == nil {
					servers = append(servers, a)
				}
			}
		case strings.HasPrefix(t, "if_index"):
			// "if_index : 14 (en0)"
			if i, j := strings.Index(t, "("), strings.LastIndex(t, ")"); i >= 0 && j > i {
				iface = t[i+1 : j]
			}
		}
	}
	flush()
	return result
}

// GlobalDNS returns the resolvers macOS uses for names by default.
func GlobalDNS(run Runner) []netip.Addr {
	out, err := run.RunInput("show State:/Network/Global/DNS\n", scutilCmd)
	if err != nil {
		return nil
	}
	var addrs []netip.Addr
	for _, s := range scutilArray(out, "ServerAddresses") {
		if a, err := netip.ParseAddr(s); err == nil && !a.IsLoopback() {
			addrs = append(addrs, a)
		}
	}
	return addrs
}

func scutilArray(out, key string) []string {
	var values []string
	in := false
	for _, line := range strings.Split(out, "\n") {
		t := strings.TrimSpace(line)
		if !in {
			in = strings.HasPrefix(t, key+" : <array>")
			continue
		}
		if t == "}" {
			break
		}
		if _, v, ok := strings.Cut(t, " : "); ok {
			values = append(values, strings.TrimSpace(v))
		}
	}
	return values
}

// ---- cleanup of version 1.0's DNS override ---------------------------------------------

// RestoreDNS puts back network-service DNS settings saved by helper 1.0, which pointed
// Wi-Fi and Ethernet at the local resolver. It's a no-op without that backup.
func RestoreDNS(run Runner, backupPath string) error {
	data, err := os.ReadFile(backupPath)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	var backup struct {
		Services map[string][]string `json:"services"`
	}
	if err := json.Unmarshal(data, &backup); err != nil {
		return fmt.Errorf("read DNS backup: %w", err)
	}
	var errs []error
	for service, servers := range backup.Services {
		args := []string{"-setdnsservers", service}
		if len(servers) == 0 {
			args = append(args, "Empty")
		} else {
			args = append(args, servers...)
		}
		if _, err := run.Run(networksetupCmd, args...); err != nil {
			errs = append(errs, err)
		}
	}
	FlushDNSCache(run)
	if len(errs) == 0 {
		_ = os.Remove(backupPath)
	}
	return errors.Join(errs...)
}

// PortOf returns the port of a host:port listen address (53 if absent).
func PortOf(listen string) int {
	if i := strings.LastIndexByte(listen, ':'); i >= 0 {
		if n, err := strconv.Atoi(listen[i+1:]); err == nil {
			return n
		}
	}
	return 53
}
