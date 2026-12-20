package config

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestLoadOlderConfig(t *testing.T) {
	path := filepath.Join(t.TempDir(), "config.json")
	// A 1.0 config: WireGuard default, no master switch, no app proxy settings.
	if err := os.WriteFile(path, []byte(`{"cisco":{"server":"vpn.example.com"},"routing":{"defaultVia":"wireguard","rules":[{"match":"a.example","via":"wireguard"}]}}`), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg, err := Load(path)
	if err != nil {
		t.Fatal(err)
	}
	if !cfg.Enabled {
		t.Error("older configs must load switched on")
	}
	if cfg.AppProxy != DefaultAppProxy() {
		t.Errorf("app proxy defaults = %+v", cfg.AppProxy)
	}
	if cfg.Routing.DefaultVia != ViaShadowrocket || cfg.Routing.Rules[0].Via != ViaShadowrocket {
		t.Errorf("wireguard should become shadowrocket: %+v", cfg.Routing)
	}
	if err := cfg.Validate(); err != nil {
		t.Errorf("migrated config should validate: %v", err)
	}
	cfg.AppProxy.DirectPort = cfg.AppProxy.CiscoPort
	if cfg.Validate() == nil {
		t.Error("duplicate proxy ports must be rejected")
	}
}

func TestShadowrocketBecomesAConnection(t *testing.T) {
	path := filepath.Join(t.TempDir(), "config.json")
	// A 1.2 config: Shadowrocket built in, with its own port and a pinned interface.
	if err := os.WriteFile(path, []byte(`{"enabled":true,"appProxy":{"enabled":true,"ciscoPort":7801,"shadowrocketPort":7812,"directPort":7803},
		"shadowrocket":{"interface":"utun8","dns":"","tunnelRange":"198.18.0.0/15"},
		"routing":{"defaultVia":"shadowrocket","mode":"shadowrocket","rules":[{"match":"x.example","via":"shadowrocket","lock":true}]},
		"apps":[{"bundleId":"com.anthropic.claudefordesktop","name":"Claude","path":"/Applications/Claude.app","via":"shadowrocket"}]}`), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg, err := Load(path)
	if err != nil {
		t.Fatal(err)
	}
	sr, ok := cfg.Connection(ViaShadowrocket)
	if !ok || sr.Kind != KindApp || sr.Interface != "utun8" || sr.ProxyPort != 7812 || sr.FakeRange != "198.18.0.0/15" || sr.BundleID != ShadowrocketBundleID {
		t.Fatalf("Shadowrocket connection = %+v (found %v)", sr, ok)
	}
	if cfg.Routing.Mode != Mode(ViaShadowrocket) || cfg.Title(ViaShadowrocket) != "Shadowrocket" || cfg.ProxyPort(ViaShadowrocket) != 7812 {
		t.Errorf("routing %+v, title %q, port %d", cfg.Routing, cfg.Title(ViaShadowrocket), cfg.ProxyPort(ViaShadowrocket))
	}
	if err := cfg.Validate(); err != nil {
		t.Errorf("migrated config should validate: %v", err)
	}
	if paths := cfg.Paths(); len(paths) != 3 || paths[0] != ViaCisco || paths[2] != ViaDirect {
		t.Errorf("paths = %v", paths)
	}
}

func TestConnectionsValidateAndGetPorts(t *testing.T) {
	cfg := Default()
	cfg.Connections = append(cfg.Connections,
		Connection{ID: "wg-home", Name: "Home", Kind: KindWireGuard, WireGuard: "[Interface]\nPrivateKey = x\n"},
		Connection{ID: "ovpn-work", Name: "Work", Kind: KindOpenVPN, OpenVPN: "client\nremote vpn.example.com 1194\n"},
	)
	cfg.Routing.Rules = []Rule{{Match: "10.9.0.0/16", Via: "wg-home"}, {Match: "corp.example", Via: "ovpn-work"}}
	cfg = cfg.Normalized()
	if err := cfg.Validate(); err != nil {
		t.Fatal(err)
	}
	ports := map[int]bool{}
	for _, v := range cfg.Paths() {
		p := cfg.ProxyPort(v)
		if p == 0 || ports[p] {
			t.Fatalf("path %s got port %d (ports so far %v)", v, p, ports)
		}
		ports[p] = true
	}
	bad := cfg
	bad.Routing.Rules = []Rule{{Match: "a.example", Via: "nope"}}
	if bad.Validate() == nil {
		t.Error("a rule for a connection that doesn't exist must be rejected")
	}
	bad = cfg
	bad.Connections = append(append([]Connection(nil), cfg.Connections...), Connection{ID: "wg-home", Kind: KindWireGuard, WireGuard: "x", ProxyPort: 7999})
	if bad.Validate() == nil {
		t.Error("duplicate connection ids must be rejected")
	}
	bad = cfg
	bad.Connections = append(append([]Connection(nil), cfg.Connections...), Connection{ID: "cisco", Kind: KindApp, Service: "x", ProxyPort: 7998})
	if bad.Validate() == nil {
		t.Error("a connection can't take a built-in path's id")
	}
}

func TestSecretsStayInTheHelper(t *testing.T) {
	wg := "[Interface]\nPrivateKey = cGFzc3dvcmRwYXNzd29yZHBhc3N3b3JkcGFzc3dvcmQ=\nAddress = 10.0.0.2/32\n\n[Peer]\nPublicKey = AAAA\nPresharedKey = c2Vjb25kc2Vjb25kc2Vjb25kc2Vjb25kc2Vjb25kMA==\nEndpoint = vpn.example.com:51820\n"
	ovpn := "client\nremote vpn.example.com 1194\n<ca>\nPUBLIC CA\n</ca>\n<key>\n-----BEGIN PRIVATE KEY-----\nSECRET\n-----END PRIVATE KEY-----\n</key>\n<tls-crypt>\nTLSSECRET\n</tls-crypt>\n"
	cfg := Default()
	cfg.Connections = []Connection{
		{ID: "wg", Name: "WG", Kind: KindWireGuard, WireGuard: wg},
		{ID: "ov", Name: "OV", Kind: KindOpenVPN, OpenVPN: ovpn},
	}
	shown := cfg.Redacted()
	for _, x := range shown.Connections {
		for _, secret := range []string{"cGFzc3dvcmRwYXNz", "c2Vjb25kc2Vjb25k", "SECRET", "TLSSECRET"} {
			if strings.Contains(x.WireGuard+x.OpenVPN, secret) {
				t.Fatalf("%s leaks %q:\n%s%s", x.ID, secret, x.WireGuard, x.OpenVPN)
			}
		}
	}
	if !strings.Contains(shown.Connections[1].OpenVPN, "PUBLIC CA") || !strings.Contains(shown.Connections[0].WireGuard, "PublicKey = AAAA") {
		t.Fatal("public parts must stay visible")
	}
	// The app sends the redacted text back (perhaps edited): the helper keeps the secrets.
	back := shown
	back.Connections = append([]Connection(nil), shown.Connections...)
	back.Connections[0].WireGuard = strings.Replace(back.Connections[0].WireGuard, "10.0.0.2/32", "10.0.0.3/32", 1)
	restored := back.WithSecretsFrom(cfg)
	if want := strings.Replace(wg, "10.0.0.2/32", "10.0.0.3/32", 1); restored.Connections[0].WireGuard != want {
		t.Fatalf("WireGuard not restored:\n%s\nwant:\n%s", restored.Connections[0].WireGuard, want)
	}
	if restored.Connections[1].OpenVPN != ovpn {
		t.Fatalf("OpenVPN not restored:\n%s", restored.Connections[1].OpenVPN)
	}
	if restored.Connections[0].HasPlaceholder() || restored.Connections[1].HasPlaceholder() {
		t.Fatal("no placeholders may remain")
	}
	// A new key typed by the user replaces the old one.
	back.Connections[0].WireGuard = strings.Replace(wg, "cGFzc3dvcmRwYXNzd29yZHBhc3N3b3JkcGFzc3dvcmQ=", "bmV3bmV3bmV3bmV3bmV3bmV3bmV3bmV3bmV3bmV3bmU=", 1)
	if got := back.WithSecretsFrom(cfg).Connections[0].WireGuard; !strings.Contains(got, "bmV3bmV3") {
		t.Fatal("a newly entered key must win")
	}
}

func TestCiscoServerMustUseHTTPS(t *testing.T) {
	if _, err := ServerURL("http://vpn.example.com"); err == nil {
		t.Error("a plain http gateway must be refused: the sign-in would travel unencrypted")
	}
	if u, err := ServerURL("vpn.example.com/Employees"); err != nil || u != "https://vpn.example.com/Employees" {
		t.Errorf("ServerURL = %q, %v", u, err)
	}
}
