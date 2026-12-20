package wg

import (
	"context"
	"encoding/base64"
	"fmt"
	"io"
	"net"
	"net/netip"
	"strings"
	"testing"
	"time"

	"golang.zx2c4.com/wireguard/conn"
	"golang.zx2c4.com/wireguard/device"
	"golang.zx2c4.com/wireguard/tun"
	"golang.zx2c4.com/wireguard/tun/netstack"

	"vpnswitchboard/internal/tunnel"
)

func newKey(t *testing.T) (priv, pub string) {
	t.Helper()
	var k device.NoisePrivateKey
	if _, err := io.ReadFull(randReader{}, k[:]); err != nil {
		t.Fatal(err)
	}
	k[0] &= 248
	k[31] = (k[31] & 127) | 64
	pk := publicKey(k)
	return base64.StdEncoding.EncodeToString(k[:]), base64.StdEncoding.EncodeToString(pk[:])
}

func TestParse(t *testing.T) {
	priv, pub := newKey(t)
	cfg, err := Parse(fmt.Sprintf(`# exported by the WireGuard app
[Interface]
PrivateKey = %s
Address = 10.66.0.2/32, fd66::2/128
DNS = 10.66.0.1, home.example
MTU = 1380
PostUp = echo ignored

[Peer]
PublicKey = %s
AllowedIPs = 0.0.0.0/0, 10.66.0.0/24, ::/0
Endpoint = vpn.example.com:51820
PersistentKeepalive = 25
`, priv, pub))
	if err != nil {
		t.Fatal(err)
	}
	if len(cfg.Addresses) != 2 || cfg.DNS[0].String() != "10.66.0.1" || cfg.Domains[0] != "home.example" || cfg.MTU != 1380 {
		t.Fatalf("interface = %+v", cfg)
	}
	p := cfg.Peers[0]
	if p.Endpoint != "vpn.example.com:51820" || p.Keepalive != 25 || len(p.AllowedIPs) != 3 {
		t.Fatalf("peer = %+v", p)
	}
	if nets := cfg.Networks(); len(nets) != 1 || nets[0].String() != "10.66.0.0/24" {
		t.Fatalf("networks = %v (defaults must be left out)", nets)
	}
	for _, bad := range []string{
		"[Peer]\nPublicKey = " + pub + "\n",
		"[Interface]\nPrivateKey = " + priv + "\n[Peer]\nPublicKey = " + pub + "\n",
		"[Interface]\nPrivateKey = nope\nAddress = 10.0.0.2/32\n[Peer]\nPublicKey = " + pub + "\n",
		"[Interface]\nPrivateKey = " + priv + "\nAddress = 10.0.0.2/32\n",
	} {
		if _, err := Parse(bad); err == nil {
			t.Errorf("expected an error for:\n%s", bad)
		}
	}
}

// Two WireGuard peers in this process on userspace network stacks: the client is started
// the way the helper starts a tunnel, and a TCP connection goes through it.
func TestTunnelCarriesTraffic(t *testing.T) {
	serverPriv, serverPub := newKey(t)
	clientPriv, clientPub := newKey(t)

	// The server: a plain wireguard-go device on a netstack, listening on localhost.
	stun, snet, err := netstack.CreateNetTUN([]netip.Addr{netip.MustParseAddr("10.66.0.1")}, nil, 1420)
	if err != nil {
		t.Fatal(err)
	}
	server := device.NewDevice(stun, conn.NewDefaultBind(), device.NewLogger(device.LogLevelSilent, ""))
	defer server.Close()
	sk, _ := base64.StdEncoding.DecodeString(serverPriv)
	ck, _ := base64.StdEncoding.DecodeString(clientPub)
	if err := server.IpcSet(fmt.Sprintf("private_key=%x\nlisten_port=0\npublic_key=%x\nallowed_ip=10.66.0.2/32\n", sk, ck)); err != nil {
		t.Fatal(err)
	}
	if err := server.Up(); err != nil {
		t.Fatal(err)
	}
	port := listenPort(t, server)
	ln, err := snet.ListenTCP(&net.TCPAddr{IP: net.ParseIP("10.66.0.1"), Port: 8080})
	if err != nil {
		t.Fatal(err)
	}
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			c.Write([]byte("hello through WireGuard\n"))
			c.Close()
		}
	}()

	// The client, as the helper runs it (with a netstack instead of a utun).
	var cnet *netstack.Net
	var pinned []netip.Addr
	up := make(chan tunnel.Info, 1)
	down := make(chan error, 1)
	s := Connect(Options{
		Name: "Home",
		Config: fmt.Sprintf("[Interface]\nPrivateKey = %s\nAddress = 10.66.0.2/32\nDNS = 10.66.0.1\n\n[Peer]\nPublicKey = %s\nAllowedIPs = 10.66.0.0/24\nEndpoint = server.test:%d\nPersistentKeepalive = 5\n",
			clientPriv, serverPub, port),
		Resolve: func(host string) ([]netip.Addr, error) {
			if host != "server.test" {
				return nil, fmt.Errorf("unexpected lookup of %s", host)
			}
			return []netip.Addr{netip.MustParseAddr("127.0.0.1")}, nil
		},
		Pin: func(a []netip.Addr) { pinned = a },
		OpenTUN: func(mtu int) (tun.Device, string, error) {
			d, n, err := netstack.CreateNetTUN([]netip.Addr{netip.MustParseAddr("10.66.0.2")}, nil, mtu)
			cnet = n
			return d, "utun-test", err
		},
		Configure: func(string, []netip.Prefix, int) error { return nil },
	}, tunnel.Events{Up: func(i tunnel.Info) { up <- i }, Down: func(err error) { down <- err }})

	var info tunnel.Info
	select {
	case info = <-up:
	case err := <-down:
		t.Fatalf("tunnel didn't come up: %v", err)
	case <-time.After(10 * time.Second):
		t.Fatal("tunnel didn't come up")
	}
	if info.Ifname != "utun-test" || info.Name != "Home" || len(info.Networks) != 1 || info.DNS[0].String() != "10.66.0.1" {
		t.Fatalf("info = %+v", info)
	}
	if len(pinned) != 1 || pinned[0].String() != "127.0.0.1" || len(info.Endpoints) != 1 {
		t.Fatalf("the server must be pinned before the tunnel starts: pinned %v endpoints %v", pinned, info.Endpoints)
	}

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	c, err := cnet.DialContextTCPAddrPort(ctx, netip.MustParseAddrPort("10.66.0.1:8080"))
	if err != nil {
		t.Fatalf("connect through the tunnel: %v", err)
	}
	got, _ := io.ReadAll(c)
	c.Close()
	if !strings.Contains(string(got), "hello through WireGuard") {
		t.Fatalf("got %q", got)
	}
	if st := s.Stats(); st.RxBytes == 0 || st.TxBytes == 0 || st.LastHandshake.IsZero() {
		t.Fatalf("stats = %+v", st)
	}

	s.Close()
	select {
	case err := <-down:
		if err != nil {
			t.Fatalf("clean close reported %v", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("Down wasn't called after Close")
	}
}

func listenPort(t *testing.T, d *device.Device) int {
	t.Helper()
	text, err := d.IpcGet()
	if err != nil {
		t.Fatal(err)
	}
	for _, line := range strings.Split(text, "\n") {
		if v, ok := strings.CutPrefix(line, "listen_port="); ok {
			var p int
			fmt.Sscan(v, &p)
			return p
		}
	}
	t.Fatal("no listen port")
	return 0
}
