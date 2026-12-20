// Package config holds the daemon's persistent settings.
package config

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"strings"
)

// Via names where traffic goes: "direct", "cisco", or the ID of one of the connections
// (WireGuard, OpenVPN or another app's VPN).
type Via string

const (
	ViaDirect Via = "direct"
	ViaCisco  Via = "cisco"
	// ViaShadowrocket is the ID the Shadowrocket connection of version 1.x keeps.
	ViaShadowrocket Via = "shadowrocket"
)

// Kind is what runs a connection.
type Kind string

const (
	// KindApp is a VPN another app runs (Shadowrocket, the WireGuard app, TorGuard, V2Box…):
	// VPN Switchboard finds its tunnel, starts and stops it through macOS, and routes to it.
	KindApp Kind = "app"
	// KindWireGuard is a WireGuard tunnel the helper runs itself.
	KindWireGuard Kind = "wireguard"
	// KindOpenVPN is an OpenVPN tunnel the helper runs with the openvpn program.
	KindOpenVPN Kind = "openvpn"
)

// Connection is one VPN VPN Switchboard can route to, besides Cisco.
type Connection struct {
	ID   Via    `json:"id"`
	Name string `json:"name"`
	Kind Kind   `json:"kind"`
	// ProxyPort is this path's app proxy (HTTP and SOCKS5 on 127.0.0.1).
	ProxyPort int `json:"proxyPort"`

	// app: the VPN configuration as macOS lists it (System Settings → VPN), its app, and
	// optional overrides.
	Service   string `json:"service"`
	ServiceID string `json:"serviceId"`
	BundleID  string `json:"bundleId"`
	Interface string `json:"interface"`
	DNS       string `json:"dns"`
	// FakeRange is the "fake IP" network of a proxy app in TUN mode (Shadowrocket answers
	// DNS with addresses in 198.18.0.0/15 that only mean something inside its tunnel).
	FakeRange string `json:"fakeRange"`

	// wireguard: a WireGuard config ([Interface] and [Peer] sections, as exported by the
	// WireGuard app or wg-quick).
	WireGuard string `json:"wireguard"`

	// openvpn: an .ovpn config, and the user name to suggest at sign-in.
	OpenVPN  string `json:"openvpn"`
	Username string `json:"username"`

	// ConnectDirect keeps the tunnel's own connection to its server on the physical network
	// (WireGuard and OpenVPN), so it never runs through another VPN.
	ConnectDirect bool `json:"connectDirect"`
}

// Built reports whether the helper runs the tunnel itself.
func (c Connection) Built() bool { return c.Kind == KindWireGuard || c.Kind == KindOpenVPN }

// HasPath reports whether v names a path: direct, Cisco or one of the connections.
func (c Config) HasPath(v Via) bool {
	if v == ViaDirect || v == ViaCisco {
		return true
	}
	_, ok := c.Connection(v)
	return ok
}

// Connection finds a connection by ID.
func (c Config) Connection(id Via) (Connection, bool) {
	for _, x := range c.Connections {
		if x.ID == id {
			return x, true
		}
	}
	return Connection{}, false
}

// Paths lists every path: Cisco, the connections, then direct.
func (c Config) Paths() []Via {
	out := []Via{ViaCisco}
	for _, x := range c.Connections {
		out = append(out, x.ID)
	}
	return append(out, ViaDirect)
}

// Title is a path's display name.
func (c Config) Title(v Via) string {
	switch v {
	case ViaDirect:
		return "Direct"
	case ViaCisco:
		return "Cisco"
	}
	if x, ok := c.Connection(v); ok && x.Name != "" {
		return x.Name
	}
	return string(v)
}

// Mode is the traffic switch in the menu bar: follow the rules, or force everything
// through one path without disconnecting anything.
type Mode string

const ModeRules Mode = "rules"

// Forced returns the path everything is forced through, if any.
func (m Mode) Forced() (Via, bool) {
	if m == ModeRules || m == "" {
		return "", false
	}
	return Via(m), true
}

type Config struct {
	// Enabled is the app's master switch. Off: VPN Switchboard steers nothing (no routes, DNS or
	// blocking; app proxies pass traffic through normally). The Cisco session is kept.
	Enabled     bool         `json:"enabled"`
	Cisco       CiscoProfile `json:"cisco"`
	Connections []Connection `json:"connections"`
	Routing     Routing      `json:"routing"`
	AppProxy    AppProxy     `json:"appProxy"`
	Apps        []AppRoute   `json:"apps"`
}

// AppProxy is one local proxy (HTTP and SOCKS5 on the same port) per path. Apps pinned to
// a path are started with it as their proxy, so everything they do goes that way.
type AppProxy struct {
	Enabled    bool `json:"enabled"`
	CiscoPort  int  `json:"ciscoPort"`
	DirectPort int  `json:"directPort"`
	// Each connection has its own port (Connection.ProxyPort).
}

// ProxyPort returns the app proxy port for a path (0 if there's no such path).
func (c Config) ProxyPort(v Via) int {
	switch v {
	case ViaCisco:
		return c.AppProxy.CiscoPort
	case ViaDirect:
		return c.AppProxy.DirectPort
	}
	if x, ok := c.Connection(v); ok {
		return x.ProxyPort
	}
	return 0
}

// AppRoute pins an application to one path (the app starts it through that path's proxy).
type AppRoute struct {
	BundleID string `json:"bundleId"`
	Name     string `json:"name"`
	Path     string `json:"path"`
	Via      Via    `json:"via"`
	// AutoRelaunch restarts the app through its path when it's opened some other way.
	AutoRelaunch bool `json:"autoRelaunch"`
}

type CiscoProfile struct {
	// Server is the gateway: "vpn.example.com", "vpn.example.com:8443" or a full URL with a group path.
	Server   string `json:"server"`
	Username string `json:"username"`
	// AuthGroup is pre-selected in the group list when the server shows one.
	AuthGroup string `json:"authGroup"`
	// Optional client identity overrides, for gateways that check them.
	UserAgent     string `json:"userAgent"`
	ReportedOS    string `json:"reportedOS"`
	ClientVersion string `json:"clientVersion"`
	DisableDTLS   bool   `json:"disableDTLS"`
	// ConnectDirect keeps the Cisco tunnel's own connection to its gateway on the physical
	// network (resolved with the network's DNS), so it never runs through Shadowrocket.
	ConnectDirect bool `json:"connectDirect"`
	// ServerCertPins are certificate fingerprints the user accepted for a gateway whose
	// certificate isn't trusted by the system (self-signed and similar).
	ServerCertPins []string `json:"serverCertPins"`
}

// legacyShadowrocket is how version 1.x stored Shadowrocket (now a connection).
type legacyShadowrocket struct {
	Interface   string `json:"interface"`
	DNS         string `json:"dns"`
	TunnelRange string `json:"tunnelRange"`
}

// ShadowrocketConnection is the connection for the Shadowrocket app.
func ShadowrocketConnection() Connection {
	return Connection{
		ID: ViaShadowrocket, Name: "Shadowrocket", Kind: KindApp,
		Service: "Shadowrocket", BundleID: ShadowrocketBundleID, FakeRange: DefaultShadowrocketRange,
		ProxyPort: 7802,
	}
}

const ShadowrocketBundleID = "com.liguangming.Shadowrocket"

type Rule struct {
	Match    string `json:"match"`
	Via      Via    `json:"via"`
	Note     string `json:"note"`
	Disabled bool   `json:"disabled"`
	// Lock keeps matching traffic on Via no matter what: if Via isn't connected the traffic
	// is blocked instead of going to the default, and forced modes don't move it.
	Lock bool `json:"lock"`
}

type Routing struct {
	// DefaultVia carries everything no rule matches (set in Settings).
	DefaultVia Via `json:"defaultVia"`
	// Mode is the menu bar switch: "rules", or a Via to force everything through it.
	Mode  Mode   `json:"mode"`
	Rules []Rule `json:"rules"`
	// UseCiscoDomains sends the DNS domains the Cisco gateway announces through Cisco.
	UseCiscoDomains bool `json:"useCiscoDomains"`
	// BlockIPv6Leaks hides IPv6 DNS answers for names routed into a tunnel that has no IPv6.
	BlockIPv6Leaks bool `json:"blockIPv6Leaks"`
	// ManageDNS runs the local DNS resolver; domain rules and forced modes need it.
	ManageDNS bool `json:"manageDNS"`
	// DirectDNS overrides the resolvers used for direct traffic (default: the network's own).
	DirectDNS []string `json:"directDNS"`
}

const DefaultShadowrocketRange = "198.18.0.0/15"

func DefaultAppProxy() AppProxy {
	return AppProxy{Enabled: true, CiscoPort: 7801, DirectPort: 7803}
}

func Default() Config {
	return Config{
		Enabled:     true,
		AppProxy:    DefaultAppProxy(),
		Apps:        []AppRoute{},
		Cisco:       CiscoProfile{ReportedOS: "mac-intel", ConnectDirect: true, ServerCertPins: []string{}},
		Connections: []Connection{ShadowrocketConnection()},
		Routing: Routing{
			DefaultVia:      ViaShadowrocket,
			Mode:            ModeRules,
			Rules:           []Rule{},
			UseCiscoDomains: true,
			BlockIPv6Leaks:  true,
			ManageDNS:       true,
			DirectDNS:       []string{},
		},
	}
}

// migrateVia maps the WireGuard path of version 1.0 to Shadowrocket, which replaced it.
func migrateVia(v Via) Via {
	if v == "wireguard" {
		return ViaShadowrocket
	}
	return v
}

// Normalized replaces nil slices with empty ones (the app decodes them as arrays), trims
// input and fills in defaults.
func (c Config) Normalized() Config {
	c.Cisco.Server = strings.TrimSpace(c.Cisco.Server)
	c.Cisco.Username = strings.TrimSpace(c.Cisco.Username)
	c.Cisco.AuthGroup = strings.TrimSpace(c.Cisco.AuthGroup)
	if c.Cisco.ServerCertPins == nil {
		c.Cisco.ServerCertPins = []string{}
	}
	if c.Connections == nil {
		c.Connections = []Connection{}
	}
	conns := make([]Connection, 0, len(c.Connections))
	for _, x := range c.Connections {
		x.ID = Via(strings.ToLower(strings.TrimSpace(string(x.ID))))
		x.Name = strings.TrimSpace(x.Name)
		x.Service = strings.TrimSpace(x.Service)
		x.Interface = strings.TrimSpace(x.Interface)
		x.DNS = strings.TrimSpace(x.DNS)
		x.FakeRange = strings.TrimSpace(x.FakeRange)
		x.Username = strings.TrimSpace(x.Username)
		if x.Name == "" {
			x.Name = string(x.ID)
		}
		conns = append(conns, x)
	}
	c.Connections = conns
	// Give connections without one a free proxy port.
	used := map[int]bool{c.AppProxy.CiscoPort: true, c.AppProxy.DirectPort: true}
	for _, x := range c.Connections {
		used[x.ProxyPort] = true
	}
	next := 7804
	for i := range c.Connections {
		if c.Connections[i].ProxyPort != 0 {
			continue
		}
		for used[next] || next == 7801 || next == 7802 || next == 7803 {
			next++
		}
		c.Connections[i].ProxyPort = next
		used[next] = true
	}
	// A copy: c shares the slice with the caller's config, which may be read (encoded for
	// the app) at the same time.
	rules := make([]Rule, len(c.Routing.Rules))
	copy(rules, c.Routing.Rules)
	for i := range rules {
		rules[i].Match = strings.TrimSpace(rules[i].Match)
		rules[i].Via = migrateVia(rules[i].Via)
	}
	c.Routing.Rules = rules
	if c.Routing.DirectDNS == nil {
		c.Routing.DirectDNS = []string{}
	}
	if c.Apps == nil {
		c.Apps = []AppRoute{}
	}
	d := DefaultAppProxy()
	if c.AppProxy.CiscoPort == 0 {
		c.AppProxy.CiscoPort = d.CiscoPort
	}
	if c.AppProxy.DirectPort == 0 {
		c.AppProxy.DirectPort = d.DirectPort
	}
	c.Routing.DefaultVia = migrateVia(c.Routing.DefaultVia)
	if c.Routing.DefaultVia == "" {
		c.Routing.DefaultVia = ViaDirect
		if _, ok := c.Connection(ViaShadowrocket); ok {
			c.Routing.DefaultVia = ViaShadowrocket
		}
	}
	c.Routing.Mode = Mode(migrateVia(Via(c.Routing.Mode)))
	if c.Routing.Mode == "" {
		c.Routing.Mode = ModeRules
	}
	return c
}

func (c Config) Validate() error {
	var errs []error
	if !c.HasPath(c.Routing.DefaultVia) {
		errs = append(errs, fmt.Errorf("the default route %q isn't Direct, Cisco or one of your connections", c.Routing.DefaultVia))
	}
	if c.Routing.Mode != ModeRules && !c.HasPath(Via(c.Routing.Mode)) {
		errs = append(errs, fmt.Errorf("traffic mode %q isn't rules or one of your paths", c.Routing.Mode))
	}
	for i, r := range c.Routing.Rules {
		if !c.HasPath(r.Via) {
			errs = append(errs, fmt.Errorf("rule %d (%s) uses %q, which isn't Direct, Cisco or one of your connections", i+1, r.Match, r.Via))
		}
	}
	errs = append(errs, c.validateConnections()...)
	if s := c.Cisco.Server; s != "" {
		if _, err := ServerURL(s); err != nil {
			errs = append(errs, err)
		}
	}
	for _, s := range c.Routing.DirectDNS {
		if _, err := netip.ParseAddr(s); err != nil {
			errs = append(errs, fmt.Errorf("DNS server %q is not an IP address", s))
		}
	}
	ports := map[int]bool{}
	all := []int{c.AppProxy.CiscoPort, c.AppProxy.DirectPort}
	for _, x := range c.Connections {
		all = append(all, x.ProxyPort)
	}
	for _, port := range all {
		if port < 1024 || port > 65535 {
			errs = append(errs, fmt.Errorf("app proxy port %d must be between 1024 and 65535", port))
		} else if ports[port] {
			errs = append(errs, fmt.Errorf("app proxy port %d is used twice", port))
		}
		ports[port] = true
	}
	for _, a := range c.Apps {
		if a.BundleID == "" || !c.HasPath(a.Via) {
			errs = append(errs, fmt.Errorf("app %q needs a bundle id and a path that exists", a.Name))
		}
	}
	return errors.Join(errs...)
}

func validID(id Via) bool {
	if id == "" || len(id) > 40 || id == ViaDirect || id == ViaCisco || Mode(id) == ModeRules {
		return false
	}
	for _, r := range id {
		if !(r >= 'a' && r <= 'z' || r >= '0' && r <= '9' || r == '-' || r == '_') {
			return false
		}
	}
	return true
}

func (c Config) validateConnections() []error {
	var errs []error
	seen := map[Via]bool{}
	for _, x := range c.Connections {
		label := x.Name
		if !validID(x.ID) {
			errs = append(errs, fmt.Errorf("connection %q has an invalid id %q", label, x.ID))
		} else if seen[x.ID] {
			errs = append(errs, fmt.Errorf("two connections use the id %q", x.ID))
		}
		seen[x.ID] = true
		switch x.Kind {
		case KindApp:
			if x.Service == "" && x.ServiceID == "" && x.Interface == "" {
				errs = append(errs, fmt.Errorf("%s: choose the VPN it uses", label))
			}
			if x.DNS != "" {
				if _, err := netip.ParseAddr(x.DNS); err != nil {
					errs = append(errs, fmt.Errorf("%s: DNS %q is not an IP address", label, x.DNS))
				}
			}
			if x.FakeRange != "" {
				if _, err := netip.ParsePrefix(x.FakeRange); err != nil {
					errs = append(errs, fmt.Errorf("%s: fake IP range %q is not a network like 198.18.0.0/15", label, x.FakeRange))
				}
			}
		case KindWireGuard:
			if strings.TrimSpace(x.WireGuard) == "" {
				errs = append(errs, fmt.Errorf("%s: paste or import a WireGuard config", label))
			}
		case KindOpenVPN:
			if strings.TrimSpace(x.OpenVPN) == "" {
				errs = append(errs, fmt.Errorf("%s: import an .ovpn config", label))
			}
		default:
			errs = append(errs, fmt.Errorf("%s: unknown kind %q", label, x.Kind))
		}
	}
	return errs
}

// ServerURL turns "vpn.example.com/group" into "https://vpn.example.com/group".
func ServerURL(s string) (string, error) {
	s = strings.TrimSpace(s)
	if !strings.Contains(s, "://") {
		s = "https://" + s
	}
	u, err := url.Parse(s)
	if err != nil || u.Host == "" {
		return "", fmt.Errorf("Cisco server %q is not a valid host or URL", s)
	}
	if u.Scheme != "https" {
		return "", fmt.Errorf("Cisco server %q must use https (the sign-in would otherwise travel unencrypted)", s)
	}
	return u.String(), nil
}

// ServerHost returns just the gateway's host name ("" if not set or invalid).
func (c CiscoProfile) ServerHost() string {
	if c.Server == "" {
		return ""
	}
	s, err := ServerURL(c.Server)
	if err != nil {
		return ""
	}
	u, _ := url.Parse(s)
	return strings.ToLower(u.Hostname())
}

func Load(path string) (Config, error) {
	data, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		return Default(), nil
	}
	if err != nil {
		return Default(), err
	}
	cfg := Default()
	if err := json.Unmarshal(data, &cfg); err != nil {
		return Default(), fmt.Errorf("parse %s: %w", path, err)
	}
	var probe map[string]json.RawMessage
	if json.Unmarshal(data, &probe) == nil {
		// Configs from before the master switch existed were "on".
		if _, ok := probe["enabled"]; !ok {
			cfg.Enabled = true
		}
		if _, ok := probe["appProxy"]; !ok {
			cfg.AppProxy = DefaultAppProxy()
		}
		// Version 1.x had Shadowrocket built in; it becomes a connection, keeping its settings
		// and proxy port.
		if _, ok := probe["connections"]; !ok {
			sr := ShadowrocketConnection()
			var legacy legacyShadowrocket
			if raw, ok := probe["shadowrocket"]; ok && json.Unmarshal(raw, &legacy) == nil {
				sr.Interface, sr.DNS = legacy.Interface, legacy.DNS
				if legacy.TunnelRange != "" {
					sr.FakeRange = legacy.TunnelRange
				}
			}
			var ap struct {
				ShadowrocketPort int `json:"shadowrocketPort"`
			}
			if raw, ok := probe["appProxy"]; ok && json.Unmarshal(raw, &ap) == nil && ap.ShadowrocketPort != 0 {
				sr.ProxyPort = ap.ShadowrocketPort
			}
			cfg.Connections = []Connection{sr}
		}
	}
	return cfg.Normalized(), nil
}

// Save writes the config atomically, readable by root only.
func Save(path string, cfg Config) error {
	data, err := json.MarshalIndent(cfg.Normalized(), "", "  ")
	if err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return err
	}
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, data, 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, path)
}
