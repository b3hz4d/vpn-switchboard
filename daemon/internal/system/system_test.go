package system

import (
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// netstat with Shadowrocket owning the default route (as on a Mac running it).
const netstat = `Routing tables

Internet:
Destination        Gateway            Flags               Netif Expire
default            link#27            UCSg                utun8
default            192.168.77.254      UGScIg                en0
default            link#29            UCSIg           bridge100      !
198.18.0/15        link#27            UCS                 utun8
`

func TestParseDefaultRoutes(t *testing.T) {
	p, owner, err := parseDefaultRoutes(netstat)
	if err != nil || p.Gateway.String() != "192.168.77.254" || p.Interface != "en0" || owner != "utun8" {
		t.Fatalf("got %+v owner=%q %v; want en0 via 192.168.77.254, owner utun8", p, owner, err)
	}
	plain := "default 192.168.1.1 UGScg en0\n"
	p, owner, err = parseDefaultRoutes(plain)
	if err != nil || p.Interface != "en0" || owner != "en0" {
		t.Fatalf("without a VPN: %+v owner=%q %v", p, owner, err)
	}
	if _, _, err := parseDefaultRoutes("Internet:\n127 127.0.0.1 UCS lo0\n"); err == nil {
		t.Fatal("expected an error when offline")
	}
}

func TestParseScopedDNS(t *testing.T) {
	out := `DNS configuration

resolver #1
  nameserver[0] : 198.18.0.2
  if_index : 27 (utun8)
  flags    : Supplemental, Request A records, Request AAAA records
  order    : 104200

resolver #2
  domain   : local
  order    : 300000

DNS configuration (for scoped queries)

resolver #1
  nameserver[0] : 1.1.1.1
  nameserver[1] : 8.8.8.8
  if_index : 14 (en0)
  flags    : Scoped, Request A records
`
	got := parseScopedDNS(out)
	if s := got["en0"]; len(s) != 2 || s[0].String() != "1.1.1.1" || s[1].String() != "8.8.8.8" {
		t.Errorf("en0 = %v", s)
	}
	if s := got["utun8"]; len(s) != 1 || s[0].String() != "198.18.0.2" {
		t.Errorf("utun8 = %v", s)
	}
}

func TestParseVPNList(t *testing.T) {
	out := `Available network connection services in the current set (*=enabled):
* (Disconnected)   0649E519-5A00-4671-AA54-301DA316A337 VPN (hossin.asaadi.V2Box) "V2BOX"   [VPN:hossin.asaadi.V2Box]
* (Connected)      B43B0C2D-4EEE-4422-AF7D-A5C7C4EA0550 VPN (com.liguangming.Shadowrocket) "Shadowrocket"   [VPN:com.liguangming.Shadowrocket]
`
	s, ok := parseVPNList(out, "com.liguangming.Shadowrocket")
	if !ok || s.ID != "B43B0C2D-4EEE-4422-AF7D-A5C7C4EA0550" || !s.Connected || s.Name != "Shadowrocket" {
		t.Fatalf("got %+v %v", s, ok)
	}
	if _, ok := parseVPNList(out, "com.example.missing"); ok {
		t.Error("unexpected match")
	}
}

func TestSyncResolvers(t *testing.T) {
	dir := t.TempDir()
	ns := netip.MustParseAddr("127.0.0.1")
	// The user's own file must survive.
	own := filepath.Join(dir, "home.lan")
	if err := os.WriteFile(own, []byte("nameserver 192.168.1.1\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	changed, skipped, err := SyncResolvers(dir, []string{"corp.example.com", "Wiki.Example.ORG.", "home.lan"}, ns, 53)
	if err != nil || !changed || len(skipped) != 1 || skipped[0] != "home.lan" {
		t.Fatalf("first sync: changed=%v skipped=%v err=%v", changed, skipped, err)
	}
	data, _ := os.ReadFile(filepath.Join(dir, "wiki.example.org"))
	if !strings.Contains(string(data), "nameserver 127.0.0.1") || !strings.HasPrefix(string(data), resolverMarker) {
		t.Errorf("resolver file = %q", data)
	}
	if changed, _, _ := SyncResolvers(dir, []string{"corp.example.com", "wiki.example.org"}, ns, 53); changed {
		t.Error("an identical sync should change nothing")
	}
	if changed, _, _ := SyncResolvers(dir, []string{"corp.example.com"}, ns, 53); !changed {
		t.Error("removing a domain should change something")
	}
	if _, err := os.Stat(filepath.Join(dir, "wiki.example.org")); !os.IsNotExist(err) {
		t.Error("stale managed file should be removed")
	}
	if _, err := ClearResolvers(dir); err != nil {
		t.Fatal(err)
	}
	entries, _ := os.ReadDir(dir)
	if len(entries) != 1 || entries[0].Name() != "home.lan" {
		t.Errorf("after clearing, want only the user's file, got %v", entries)
	}
}

func TestTLDs(t *testing.T) {
	tlds := TLDs()
	if len(tlds) < 1000 {
		t.Fatalf("only %d TLDs", len(tlds))
	}
	for _, want := range []string{"com", "ir", "net", "org", "io"} {
		found := false
		for _, t := range tlds {
			found = found || t == want
		}
		if !found {
			t.Errorf("missing %s", want)
		}
	}
}

func TestSimRunnerNeverChangesVPNs(t *testing.T) {
	if readOnly(scutilCmd, []string{"--nc", "start", "X"}) || readOnly(scutilCmd, []string{"--nc", "stop", "X"}) {
		t.Error("starting/stopping a VPN must not run in simulation")
	}
	if !readOnly(scutilCmd, []string{"--nc", "list"}) || !readOnly(scutilCmd, []string{"--dns"}) {
		t.Error("listing should run in simulation")
	}
}

func TestRouteArgs(t *testing.T) {
	cases := map[string]Route{
		"-n add -inet -net 0.0.0.0/1 -interface utun5":     {Prefix: mustPrefix("0.0.0.0/1"), Interface: "utun5"},
		"-n add -inet -host 203.0.113.5 192.168.1.1":       {Prefix: mustPrefix("203.0.113.5/32"), Gateway: mustAddr("192.168.1.1")},
		"-n add -inet6 -net fd00:8::/64 -interface utun5":  {Prefix: mustPrefix("fd00:8::/64"), Interface: "utun5"},
		"-n add -inet6 -host 2001:db8::1 -interface utun5": {Prefix: mustPrefix("2001:db8::1/128"), Interface: "utun5"},
	}
	for want, r := range cases {
		if got := strings.Join(routeArgs("add", r), " "); got != want {
			t.Errorf("routeArgs = %q, want %q", got, want)
		}
	}
}

func TestScopedAndRejectRouteArgs(t *testing.T) {
	cases := map[string]Route{
		"-n add -inet -net 0.0.0.0/0 -interface utun4 -ifscope utun4": {Prefix: mustPrefix("0.0.0.0/0"), Interface: "utun4", Scope: "utun4"},
		"-n add -inet -net 172.31.0.0/16 127.0.0.1 -reject":           {Prefix: mustPrefix("172.31.0.0/16"), Reject: true},
	}
	for want, r := range cases {
		if got := strings.Join(routeArgs("add", r), " "); got != want {
			t.Errorf("routeArgs = %q, want %q", got, want)
		}
	}
	if (Route{Prefix: mustPrefix("0.0.0.0/0"), Scope: "utun4"}).Key() == (Route{Prefix: mustPrefix("0.0.0.0/0")}).Key() {
		t.Error("scoped and unscoped routes need different keys")
	}
}

func TestParseWebFilter(t *testing.T) {
	list := "3 extension(s)\n--- com.apple.system_extension.network_extension\nenabled\tactive\tteamID\tbundleID (version)\tname\t[state]\n*\t*\tP8DQRXPVLP\tcom.eset.network (10.0.2700.0/10.0.2700.0)\tESET Web and Email Protection\t[activated enabled]\n*\t*\tDE8Y96K9QP\tcom.cisco.anyconnect.macos.acsockext (5.1.9.95/5.1.9.95)\tCisco Secure Client - Socket Filter Extension\t[activated enabled]\n"
	if got := parseWebFilter(list); got != "ESET" {
		t.Fatalf("got %q, want ESET", got)
	}
	if got := parseWebFilter("*\t*\tP8DQRXPVLP\tcom.eset.network (10)\tESET\t[terminated waiting to uninstall on reboot]\n"); got != "" {
		t.Fatalf("an inactive filter must not count, got %q", got)
	}
}
