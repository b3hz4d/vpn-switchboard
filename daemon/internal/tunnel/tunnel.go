// Package tunnel defines what the daemon needs from a VPN backend (Cisco via
// libopenconnect, or the simulator).
package tunnel

import (
	"context"
	"net/netip"
	"time"
)

type Level int

const (
	LevelError Level = iota
	LevelInfo
	LevelDebug
)

// Info describes a tunnel that is up.
type Info struct {
	Ifname    string
	Addresses []netip.Prefix
	DNS       []netip.Addr
	// Domains are DNS domains the server says belong to it (Cisco split-DNS / default domain).
	Domains []string
	// Endpoints are the servers' public addresses; they're pinned to the physical network.
	Endpoints []netip.Addr
	MTU       int

	// Name is the path's display name, for messages.
	Name string
	// External: another app runs this tunnel (Shadowrocket, the WireGuard app…). It routes
	// its own networks and server; VPN Switchboard only sends it traffic.
	External bool
	// Networks are networks the tunnel itself carries (a WireGuard peer's AllowedIPs, an
	// OpenVPN server's pushed routes). They're routed into it, like Cisco's own network.
	Networks []netip.Prefix
	// FakeRanges are the "fake IP" networks a proxy app answers DNS with (Shadowrocket:
	// 198.18.0.0/15); they only mean something inside its tunnel.
	FakeRanges []netip.Prefix
	// OwnsDNS: the tunnel registers a resolver for every name (macOS asks it by default).
	OwnsDNS bool
}

// Fake reports whether a is one of the tunnel's fake addresses.
func (i Info) Fake(a netip.Addr) bool {
	for _, p := range i.FakeRanges {
		if p.Contains(a) {
			return true
		}
	}
	return false
}

func (i Info) HasIPv6() bool {
	for _, a := range i.Addresses {
		if a.Addr().Is6() {
			return true
		}
	}
	return false
}

type Stats struct {
	RxBytes       uint64
	TxBytes       uint64
	LastHandshake time.Time
}

// Events are called by a backend from its own goroutine.
type Events struct {
	Log func(level Level, msg string)
	// Authenticating is called when the backend starts waiting for login input.
	Authenticating func()
	Up             func(Info)
	// Down is called exactly once when the session ends; err is nil after a clean disconnect.
	Down func(err error)
	// CertAccepted is called with a fingerprint the user chose to trust permanently.
	CertAccepted func(pin string)
}

type Session interface {
	Close()
	Stats() Stats
}

// ---- interactive login --------------------------------------------------------------

type Choice struct {
	Name  string `json:"name"`
	Label string `json:"label"`
}

type Field struct {
	Name      string   `json:"name"`
	Label     string   `json:"label"`
	Type      string   `json:"type"` // text, password, select
	Value     string   `json:"value"`
	Secondary bool     `json:"secondary"` // a second-factor field
	Options   []Choice `json:"options"`
}

type AuthForm struct {
	RequestID string  `json:"requestId"`
	Tunnel    string  `json:"tunnel"`
	Server    string  `json:"server"`
	Banner    string  `json:"banner"`
	Message   string  `json:"message"`
	Error     string  `json:"error"`
	AuthID    string  `json:"authId"` // the gateway's form id, e.g. "main" or "challenge"
	Attempt   int     `json:"attempt"`
	Fields    []Field `json:"fields"`
}

type AuthReply struct {
	Cancelled bool              `json:"cancelled"`
	Values    map[string]string `json:"values"`
}

type CertPrompt struct {
	RequestID   string `json:"requestId"`
	Tunnel      string `json:"tunnel"`
	Server      string `json:"server"`
	Reason      string `json:"reason"`
	Fingerprint string `json:"fingerprint"`
}

type CertReply struct {
	Accept   bool `json:"accept"`
	Remember bool `json:"remember"`
}

// Prompter asks the user (through the app) for input. Methods block until the user answers
// or ctx is cancelled.
type Prompter interface {
	AuthForm(ctx context.Context, form AuthForm) (AuthReply, error)
	ConfirmCert(ctx context.Context, prompt CertPrompt) (CertReply, error)
	OpenURL(url string)
}
