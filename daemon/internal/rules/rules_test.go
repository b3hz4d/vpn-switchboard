package rules

import (
	"net/netip"
	"testing"

	"vpnswitchboard/internal/config"
)

func TestNormalize(t *testing.T) {
	cases := []struct {
		in, want string
		kind     Kind
	}{
		{"Corp.Example.com", "corp.example.com", KindDomain},
		{"https://intranet.corp.example.com:8443/path?x=1", "intranet.corp.example.com", KindDomain},
		{".example.com.", "example.com", KindDomain},
		{"*.svc.internal", "*.svc.internal", KindWildcard},
		{"app-??.example.com", "app-??.example.com", KindWildcard},
		{"10.1.2.3/8", "10.0.0.0/8", KindNetwork},
		{"203.0.113.7", "203.0.113.7", KindNetwork},
		{"203.0.113.7:443", "203.0.113.7", KindNetwork},
		{"2001:db8::/32", "2001:db8::/32", KindNetwork},
		{"[2001:db8::1]", "2001:db8::1", KindNetwork},
	}
	for _, c := range cases {
		kind, got, _, err := Normalize(c.in)
		if err != nil || got != c.want || kind != c.kind {
			t.Errorf("Normalize(%q) = %s %q %v, want %s %q", c.in, kind, got, err, c.kind, c.want)
		}
	}
	for _, bad := range []string{"", "exa mple.com", "-bad-.com", "*", "300.1.1.1/8"} {
		if _, _, _, err := Normalize(bad); err == nil {
			t.Errorf("Normalize(%q) should fail", bad)
		}
	}
}

func TestMatching(t *testing.T) {
	set, errs := Compile([]config.Rule{
		{Match: "corp.example.com", Via: config.ViaCisco},
		{Match: "public.corp.example.com", Via: config.ViaDirect},
		{Match: "*.svc.internal", Via: config.ViaShadowrocket},
		{Match: "10.0.0.0/8", Via: config.ViaCisco},
		{Match: "10.8.0.0/24", Via: config.ViaShadowrocket},
		{Match: "ignored.com", Via: config.ViaDirect, Disabled: true},
		{Match: "not valid", Via: config.ViaDirect},
	})
	if len(errs) != 1 {
		t.Fatalf("want 1 error for the invalid rule, got %v", errs)
	}
	domain := map[string]config.Via{
		"corp.example.com":          config.ViaCisco,
		"mail.corp.example.com.":    config.ViaCisco,
		"public.corp.example.com":   config.ViaDirect, // longest suffix wins
		"x.public.corp.example.com": config.ViaDirect,
		"db.svc.internal":           config.ViaShadowrocket,
		"notcorp.example.com":       "",
		"ignored.com":               "",
	}
	for name, want := range domain {
		via, _, ok := set.MatchDomain(name)
		if (want == "") == ok || via != want {
			t.Errorf("MatchDomain(%q) = %q %v, want %q", name, via, ok, want)
		}
	}
	addr := map[string]config.Via{"10.1.1.1": config.ViaCisco, "10.8.0.9": config.ViaShadowrocket, "11.0.0.1": ""}
	for a, want := range addr {
		via, _, ok := set.MatchAddr(netip.MustParseAddr(a))
		if (want == "") == ok || via != want {
			t.Errorf("MatchAddr(%s) = %q %v, want %q", a, via, ok, want)
		}
	}
	extra := set.WithDomains([]string{"corp.example.com", "eng.example.net"}, config.ViaShadowrocket)
	if via, _, _ := extra.MatchDomain("a.eng.example.net"); via != config.ViaShadowrocket {
		t.Errorf("WithDomains didn't add eng.example.net")
	}
	if via, _, _ := extra.MatchDomain("corp.example.com"); via != config.ViaCisco {
		t.Errorf("WithDomains must not override an existing rule")
	}
}
