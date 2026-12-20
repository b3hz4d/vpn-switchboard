// Package wg runs WireGuard tunnels inside the helper with wireguard-go, each on its own
// utun interface. Like Cisco, a tunnel only gets its addresses here: what goes into it is
// decided by VPN Switchboard's rules, not by the config's AllowedIPs (which still say which
// destinations the peer accepts).
package wg

import (
	"bufio"
	"context"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"strconv"
	"strings"
	"sync"
	"time"

	"golang.zx2c4.com/wireguard/conn"
	"golang.zx2c4.com/wireguard/device"
	"golang.zx2c4.com/wireguard/tun"

	"vpnswitchboard/internal/tunnel"
)

// Config is a parsed WireGuard config ([Interface] and [Peer] sections).
type Config struct {
	PrivateKey [32]byte
	Addresses  []netip.Prefix
	DNS        []netip.Addr
	Domains    []string // search domains from the DNS line
	MTU        int
	ListenPort int
	Peers      []Peer
}

type Peer struct {
	PublicKey    [32]byte
	PresharedKey *[32]byte
	AllowedIPs   []netip.Prefix
	Endpoint     string // host:port as written
	Keepalive    int
}

func key(s string) ([32]byte, error) {
	var k [32]byte
	b, err := base64.StdEncoding.DecodeString(strings.TrimSpace(s))
	if err != nil || len(b) != 32 {
		return k, errors.New("not a WireGuard key (44 base64 characters)")
	}
	copy(k[:], b)
	return k, nil
}

func list(v string) []string {
	var out []string
	for _, f := range strings.Split(v, ",") {
		if f = strings.TrimSpace(f); f != "" {
			out = append(out, f)
		}
	}
	return out
}

func prefix(s string) (netip.Prefix, error) {
	if p, err := netip.ParsePrefix(s); err == nil {
		return p, nil
	}
	a, err := netip.ParseAddr(s)
	if err != nil {
		return netip.Prefix{}, fmt.Errorf("%q is not an address or network", s)
	}
	return netip.PrefixFrom(a, a.BitLen()), nil
}

// Parse reads a WireGuard config as the WireGuard app or wg-quick writes it. wg-quick-only
// lines (PostUp, Table…) are ignored.
func Parse(text string) (Config, error) {
	var c Config
	section := ""
	var peer *Peer
	haveKey := false
	sc := bufio.NewScanner(strings.NewReader(text))
	n := 0
	for sc.Scan() {
		n++
		line := sc.Text()
		if i := strings.IndexAny(line, "#;"); i >= 0 {
			line = line[:i]
		}
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		if strings.HasPrefix(line, "[") && strings.HasSuffix(line, "]") {
			section = strings.ToLower(strings.Trim(line, "[] "))
			if section == "peer" {
				c.Peers = append(c.Peers, Peer{})
				peer = &c.Peers[len(c.Peers)-1]
			}
			continue
		}
		k, v, ok := strings.Cut(line, "=")
		if !ok {
			return c, fmt.Errorf("line %d: expected key = value", n)
		}
		k, v = strings.ToLower(strings.TrimSpace(k)), strings.TrimSpace(v)
		fail := func(err error) (Config, error) { return c, fmt.Errorf("line %d (%s): %w", n, k, err) }
		switch section {
		case "interface":
			switch k {
			case "privatekey":
				pk, err := key(v)
				if err != nil {
					return fail(err)
				}
				c.PrivateKey, haveKey = pk, true
			case "address":
				for _, a := range list(v) {
					p, err := prefix(a)
					if err != nil {
						return fail(err)
					}
					c.Addresses = append(c.Addresses, p)
				}
			case "dns":
				for _, a := range list(v) {
					if ip, err := netip.ParseAddr(a); err == nil {
						c.DNS = append(c.DNS, ip)
					} else {
						c.Domains = append(c.Domains, strings.ToLower(strings.TrimSuffix(a, ".")))
					}
				}
			case "mtu":
				m, err := strconv.Atoi(v)
				if err != nil || m < 576 || m > 9000 {
					return fail(errors.New("MTU must be a number between 576 and 9000"))
				}
				c.MTU = m
			case "listenport":
				p, err := strconv.Atoi(v)
				if err != nil || p < 0 || p > 65535 {
					return fail(errors.New("not a port"))
				}
				c.ListenPort = p
			}
		case "peer":
			switch k {
			case "publickey":
				pk, err := key(v)
				if err != nil {
					return fail(err)
				}
				peer.PublicKey = pk
			case "presharedkey":
				psk, err := key(v)
				if err != nil {
					return fail(err)
				}
				peer.PresharedKey = &psk
			case "allowedips":
				for _, a := range list(v) {
					p, err := prefix(a)
					if err != nil {
						return fail(err)
					}
					peer.AllowedIPs = append(peer.AllowedIPs, p.Masked())
				}
			case "endpoint":
				if _, _, err := net.SplitHostPort(v); err != nil {
					return fail(errors.New("expected host:port"))
				}
				peer.Endpoint = v
			case "persistentkeepalive":
				if v == "off" {
					continue
				}
				ka, err := strconv.Atoi(v)
				if err != nil || ka < 0 || ka > 65535 {
					return fail(errors.New("not a number of seconds"))
				}
				peer.Keepalive = ka
			}
		}
	}
	switch {
	case !haveKey:
		return c, errors.New("the [Interface] section needs a PrivateKey")
	case len(c.Addresses) == 0:
		return c, errors.New("the [Interface] section needs an Address")
	case len(c.Peers) == 0:
		return c, errors.New("the config needs a [Peer]")
	}
	for i, p := range c.Peers {
		if p.PublicKey == ([32]byte{}) {
			return c, fmt.Errorf("peer %d needs a PublicKey", i+1)
		}
	}
	return c, nil
}

// Networks are the AllowedIPs that aren't a default route: networks the peer carries.
func (c Config) Networks() []netip.Prefix {
	var out []netip.Prefix
	for _, p := range c.Peers {
		for _, a := range p.AllowedIPs {
			if a.Bits() > 0 {
				out = append(out, a)
			}
		}
	}
	return out
}

// uapi is the device configuration in wireguard-go's text protocol.
func (c Config) uapi(endpoints []netip.AddrPort) string {
	var b strings.Builder
	fmt.Fprintf(&b, "private_key=%s\n", hex.EncodeToString(c.PrivateKey[:]))
	if c.ListenPort != 0 {
		fmt.Fprintf(&b, "listen_port=%d\n", c.ListenPort)
	}
	b.WriteString("replace_peers=true\n")
	for i, p := range c.Peers {
		fmt.Fprintf(&b, "public_key=%s\n", hex.EncodeToString(p.PublicKey[:]))
		if p.PresharedKey != nil {
			fmt.Fprintf(&b, "preshared_key=%s\n", hex.EncodeToString(p.PresharedKey[:]))
		}
		if i < len(endpoints) && endpoints[i].IsValid() {
			fmt.Fprintf(&b, "endpoint=%s\n", endpoints[i])
		}
		if p.Keepalive > 0 {
			fmt.Fprintf(&b, "persistent_keepalive_interval=%d\n", p.Keepalive)
		}
		b.WriteString("replace_allowed_ips=true\n")
		for _, a := range p.AllowedIPs {
			fmt.Fprintf(&b, "allowed_ip=%s\n", a)
		}
	}
	return b.String()
}

// Options for one tunnel.
type Options struct {
	Name   string
	Config string
	// Resolve looks an endpoint's host name up (with the network's own DNS, so a VPN app's
	// fake addresses never get in). nil uses the system resolver.
	Resolve func(host string) ([]netip.Addr, error)
	// Pin gets the servers' addresses before the tunnel starts, to route them via the
	// physical network.
	Pin func([]netip.Addr)
	// OpenTUN creates the tunnel device and returns it and its name. nil creates a utun
	// (needs root). Tests pass a userspace one.
	OpenTUN func(mtu int) (tun.Device, string, error)
	// Configure gives the interface its addresses. nil runs ifconfig.
	Configure func(ifname string, addrs []netip.Prefix, mtu int) error
}

type Session struct {
	opts   Options
	ev     tunnel.Events
	ctx    context.Context
	cancel context.CancelFunc

	mu  sync.Mutex
	dev *device.Device
}

// Connect starts the tunnel in the background; ev.Up reports it, ev.Down its end.
func Connect(o Options, ev tunnel.Events) *Session {
	ctx, cancel := context.WithCancel(context.Background())
	s := &Session{opts: o, ev: ev, ctx: ctx, cancel: cancel}
	go s.run()
	return s
}

func (s *Session) logf(level tunnel.Level, format string, args ...any) {
	if s.ev.Log != nil {
		s.ev.Log(level, fmt.Sprintf(format, args...))
	}
}

func (s *Session) run() {
	err := s.start()
	if err == nil {
		<-s.ctx.Done()
	}
	s.mu.Lock()
	if s.dev != nil {
		s.dev.Close()
		s.dev = nil
	}
	s.mu.Unlock()
	if s.ev.Down != nil {
		s.ev.Down(err)
	}
}

func (s *Session) resolve(endpoint string) (netip.AddrPort, error) {
	host, portStr, _ := net.SplitHostPort(endpoint)
	port, err := strconv.Atoi(portStr)
	if err != nil {
		return netip.AddrPort{}, fmt.Errorf("endpoint %s: bad port", endpoint)
	}
	if a, err := netip.ParseAddr(host); err == nil {
		return netip.AddrPortFrom(a.Unmap(), uint16(port)), nil
	}
	var addrs []netip.Addr
	if s.opts.Resolve != nil {
		addrs, err = s.opts.Resolve(host)
	} else {
		var ips []net.IP
		ips, err = net.DefaultResolver.LookupIP(s.ctx, "ip", host)
		for _, ip := range ips {
			if a, ok := netip.AddrFromSlice(ip); ok {
				addrs = append(addrs, a.Unmap())
			}
		}
	}
	if err != nil || len(addrs) == 0 {
		return netip.AddrPort{}, fmt.Errorf("couldn't look up the server %s: %v", host, err)
	}
	for _, a := range addrs { // prefer IPv4: the physical network is pinned for IPv4
		if a.Is4() {
			return netip.AddrPortFrom(a, uint16(port)), nil
		}
	}
	return netip.AddrPortFrom(addrs[0], uint16(port)), nil
}

func (s *Session) start() error {
	cfg, err := Parse(s.opts.Config)
	if err != nil {
		return fmt.Errorf("WireGuard config: %w", err)
	}
	endpoints := make([]netip.AddrPort, len(cfg.Peers))
	var pins []netip.Addr
	for i, p := range cfg.Peers {
		if p.Endpoint == "" {
			continue
		}
		ap, err := s.resolve(p.Endpoint)
		if err != nil {
			return err
		}
		endpoints[i] = ap
		pins = append(pins, ap.Addr())
	}
	if s.opts.Pin != nil && len(pins) > 0 {
		s.opts.Pin(pins)
	}
	mtu := cfg.MTU
	if mtu == 0 {
		mtu = 1420
	}
	open := s.opts.OpenTUN
	if open == nil {
		open = func(mtu int) (tun.Device, string, error) {
			dev, err := tun.CreateTUN("utun", mtu)
			if err != nil {
				return nil, "", err
			}
			name, err := dev.Name()
			return dev, name, err
		}
	}
	tdev, ifname, err := open(mtu)
	if err != nil {
		return fmt.Errorf("create the tunnel interface: %w", err)
	}
	configure := s.opts.Configure
	if configure == nil {
		configure = ifconfig
	}
	if err := configure(ifname, cfg.Addresses, mtu); err != nil {
		tdev.Close()
		return fmt.Errorf("set up %s: %w", ifname, err)
	}
	logger := &device.Logger{
		Verbosef: func(format string, args ...any) { s.logf(tunnel.LevelDebug, format, args...) },
		Errorf:   func(format string, args ...any) { s.logf(tunnel.LevelDebug, format, args...) },
	}
	dev := device.NewDevice(tdev, conn.NewDefaultBind(), logger)
	if err := dev.IpcSet(cfg.uapi(endpoints)); err != nil {
		dev.Close()
		return fmt.Errorf("configure WireGuard: %w", err)
	}
	if err := dev.Up(); err != nil {
		dev.Close()
		return fmt.Errorf("start WireGuard: %w", err)
	}
	s.mu.Lock()
	if s.ctx.Err() != nil { // closed while starting
		s.mu.Unlock()
		dev.Close()
		return nil
	}
	s.dev = dev
	s.mu.Unlock()
	info := tunnel.Info{
		Name:      s.opts.Name,
		Ifname:    ifname,
		Addresses: cfg.Addresses,
		DNS:       cfg.DNS,
		Domains:   cfg.Domains,
		Endpoints: pins,
		Networks:  cfg.Networks(),
		MTU:       mtu,
	}
	s.logf(tunnel.LevelInfo, "WireGuard up on %s (%s)", ifname, joinPrefixes(cfg.Addresses))
	if s.ev.Up != nil {
		s.ev.Up(info)
	}
	return nil
}

func joinPrefixes(ps []netip.Prefix) string {
	out := make([]string, len(ps))
	for i, p := range ps {
		out[i] = p.String()
	}
	return strings.Join(out, ", ")
}

func (s *Session) Close() { s.cancel() }

// Stats reads the traffic counters and the latest handshake.
func (s *Session) Stats() tunnel.Stats {
	s.mu.Lock()
	dev := s.dev
	s.mu.Unlock()
	if dev == nil {
		return tunnel.Stats{}
	}
	text, err := dev.IpcGet()
	if err != nil {
		return tunnel.Stats{}
	}
	return parseStats(text)
}

func parseStats(text string) tunnel.Stats {
	var st tunnel.Stats
	var latest int64
	for _, line := range strings.Split(text, "\n") {
		k, v, ok := strings.Cut(line, "=")
		if !ok {
			continue
		}
		n, _ := strconv.ParseUint(v, 10, 64)
		switch k {
		case "rx_bytes":
			st.RxBytes += n
		case "tx_bytes":
			st.TxBytes += n
		case "last_handshake_time_sec":
			if int64(n) > latest {
				latest = int64(n)
			}
		}
	}
	if latest > 0 {
		st.LastHandshake = time.Unix(latest, 0)
	}
	return st
}
