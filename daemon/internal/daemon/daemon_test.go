package daemon

import (
	"bufio"
	"context"
	"encoding/json"
	"fmt"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"vpnswitchboard/internal/config"
	"vpnswitchboard/internal/system"
	"vpnswitchboard/internal/tunnel"
)

// fakeProbe stands in for the network: Shadowrocket running on utun97 and owning the
// default route, Wi-Fi on en0.
type fakeProbe struct {
	mu      sync.Mutex
	running bool
}

func (p *fakeProbe) set(running bool) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.running = running
}

func (p *fakeProbe) DefaultRoutes() (system.Physical, string, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	owner := "en0"
	if p.running {
		owner = "utun97"
	}
	return system.Physical{Gateway: netip.MustParseAddr("192.168.1.1"), Interface: "en0"}, owner, nil
}

func (p *fakeProbe) VPNApp(c config.Connection, _ map[string][]netip.Addr) *tunnel.Info {
	p.mu.Lock()
	defer p.mu.Unlock()
	if !p.running || c.ID != config.ViaShadowrocket {
		return nil
	}
	return &tunnel.Info{Name: c.Name, External: true, OwnsDNS: true, FakeRanges: []netip.Prefix{netip.MustParsePrefix("198.18.0.0/15")},
		Ifname: "utun97", Addresses: []netip.Prefix{netip.MustParsePrefix("198.18.0.1/32")}, DNS: []netip.Addr{netip.MustParseAddr("198.18.0.2")}}
}

func (p *fakeProbe) InterfaceDNS() map[string][]netip.Addr {
	return map[string][]netip.Addr{"en0": {netip.MustParseAddr("9.9.9.9")}}
}

func (p *fakeProbe) GlobalDNS() []netip.Addr { return nil }

// testClient speaks the app's protocol.
type testClient struct {
	t      *testing.T
	conn   net.Conn
	mu     sync.Mutex
	nextID int64
	waits  map[int64]chan map[string]json.RawMessage
	events chan map[string]json.RawMessage
}

func dialClient(t *testing.T, sock string) *testClient {
	var conn net.Conn
	var err error
	for i := 0; i < 100; i++ {
		if conn, err = net.Dial("unix", sock); err == nil {
			break
		}
		time.Sleep(50 * time.Millisecond)
	}
	if err != nil {
		t.Fatal(err)
	}
	c := &testClient{t: t, conn: conn, waits: map[int64]chan map[string]json.RawMessage{}, events: make(chan map[string]json.RawMessage, 512)}
	go func() {
		sc := bufio.NewScanner(conn)
		sc.Buffer(make([]byte, 1<<20), 1<<22)
		for sc.Scan() {
			var msg map[string]json.RawMessage
			if json.Unmarshal(sc.Bytes(), &msg) != nil {
				continue
			}
			if raw, ok := msg["id"]; ok {
				var id int64
				_ = json.Unmarshal(raw, &id)
				c.mu.Lock()
				ch := c.waits[id]
				c.mu.Unlock()
				if ch != nil {
					ch <- msg
				}
				continue
			}
			c.events <- msg
		}
	}()
	return c
}

func (c *testClient) request(method string, params any) map[string]json.RawMessage {
	c.t.Helper()
	c.mu.Lock()
	c.nextID++
	id := c.nextID
	ch := make(chan map[string]json.RawMessage, 1)
	c.waits[id] = ch
	c.mu.Unlock()
	data, _ := json.Marshal(map[string]any{"id": id, "method": method, "params": params})
	if _, err := c.conn.Write(append(data, '\n')); err != nil {
		c.t.Fatal(err)
	}
	select {
	case msg := <-ch:
		return msg
	case <-time.After(10 * time.Second):
		c.t.Fatalf("%s: no response", method)
	}
	return nil
}

func (c *testClient) call(method string, params any) json.RawMessage {
	c.t.Helper()
	msg := c.request(method, params)
	if e, ok := msg["error"]; ok {
		c.t.Fatalf("%s failed: %s", method, e)
	}
	return msg["result"]
}

func (c *testClient) waitEvent(name string, match func(json.RawMessage) bool) json.RawMessage {
	c.t.Helper()
	deadline := time.After(10 * time.Second)
	for {
		select {
		case ev := <-c.events:
			var n string
			_ = json.Unmarshal(ev["event"], &n)
			if n == name && (match == nil || match(ev["data"])) {
				return ev["data"]
			}
		case <-deadline:
			c.t.Fatalf("timed out waiting for %s event", name)
		}
	}
}

func decodeState(raw json.RawMessage) State {
	var st State
	_ = json.Unmarshal(raw, &st)
	return st
}

func routeMap(t *testing.T, c *testClient) map[string]string {
	var list []struct {
		Prefix    string `json:"prefix"`
		Interface string `json:"interface"`
		Gateway   string `json:"gateway"`
	}
	_ = json.Unmarshal(c.call("getRoutes", nil), &list)
	got := map[string]string{}
	for _, r := range list {
		got[r.Prefix] = r.Interface + r.Gateway
	}
	return got
}

func TestCiscoAlongsideShadowrocketOverIPC(t *testing.T) {
	stateDir := t.TempDir()
	sockDir, err := os.MkdirTemp("/tmp", "evpn") // unix socket paths must be short
	if err != nil {
		t.Fatal(err)
	}
	defer os.RemoveAll(sockDir)
	sock := filepath.Join(sockDir, "d.sock")
	resolverDir := filepath.Join(stateDir, "resolver")

	l, _ := net.ListenPacket("udp", "127.0.0.1:0")
	dnsListen := l.LocalAddr().String()
	l.Close()

	probe := &fakeProbe{running: true}
	d := New(Options{StateDir: stateDir, SocketPath: sock, ResolverDir: resolverDir, DNSListen: dnsListen, Simulate: true, Version: "test", Probe: probe})
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- d.Run(ctx) }()

	c := dialClient(t, sock)
	st := decodeState(c.call("getState", nil))
	if st.Tunnels["shadowrocket"].State != StateConnected || st.Tunnels["shadowrocket"].Ifname != "utun97" {
		t.Fatalf("Shadowrocket should be detected: %+v", st.Tunnels["shadowrocket"])
	}
	if st.Routing.Base != "shadowrocket" || !st.DNS.Active {
		t.Fatalf("routing=%+v dns=%+v", st.Routing, st.DNS)
	}

	freePort := func() int {
		l, _ := net.Listen("tcp", "127.0.0.1:0")
		defer l.Close()
		return l.Addr().(*net.TCPAddr).Port
	}
	ciscoPort, srPort, directPort, wgPort, ovpnPort := freePort(), freePort(), freePort(), freePort(), freePort()
	const wgKey = "cGFzc3dvcmRwYXNzd29yZHBhc3N3b3JkcGFzc3dvcmQ="
	wgConfig := "[Interface]\nPrivateKey = " + wgKey + "\nAddress = 10.66.0.2/32\nDNS = 10.66.0.1\n\n[Peer]\nPublicKey = AQAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=\nAllowedIPs = 0.0.0.0/0, 10.66.0.0/24\nEndpoint = 203.0.113.200:51820\n"
	cfg := map[string]any{
		"enabled":  true,
		"appProxy": map[string]any{"enabled": true, "ciscoPort": ciscoPort, "directPort": directPort},
		"connections": []map[string]any{
			{"id": "shadowrocket", "name": "Shadowrocket", "kind": "app", "service": "Shadowrocket", "fakeRange": "198.18.0.0/15", "proxyPort": srPort},
			{"id": "wg-home", "name": "Home", "kind": "wireguard", "wireguard": wgConfig, "connectDirect": true, "proxyPort": wgPort},
			{"id": "ovpn-work", "name": "Work", "kind": "openvpn", "openvpn": "client\nremote vpn.example.net 1194\nauth-user-pass\n", "username": "alex", "proxyPort": ovpnPort},
		},
		"apps":  []map[string]any{{"bundleId": "com.microsoft.VSCode", "name": "Visual Studio Code", "path": "/Applications/Visual Studio Code.app", "via": "cisco"}},
		"cisco": map[string]any{"server": "vpn.example.com", "username": "alex", "reportedOS": "mac-intel", "connectDirect": true},
		"routing": map[string]any{
			"defaultVia": "shadowrocket", "mode": "rules", "useCiscoDomains": true, "blockIPv6Leaks": true, "manageDNS": true,
			"rules": []map[string]any{
				{"match": "intranet.example.org", "via": "cisco"},
				{"match": "10.0.0.0/8", "via": "cisco"},
				{"match": "bank.example", "via": "direct"},
				{"match": "172.20.0.0/16", "via": "wg-home"},
				{"match": "nas.home.example", "via": "wg-home", "lock": true},
			},
		},
	}
	st = decodeState(c.call("setConfig", cfg))
	// Private keys never leave the helper; the app sees placeholders.
	raw, _ := json.Marshal(st.Config)
	if strings.Contains(string(raw), wgKey) || !strings.Contains(string(raw), "PrivateKey = (saved)") {
		t.Fatalf("the state must hide the WireGuard private key: %s", raw)
	}
	// Saving the shown config back keeps the key.
	cfg["connections"].([]map[string]any)[1]["wireguard"] = strings.Replace(wgConfig, wgKey, "(saved)", 1)
	c.call("setConfig", cfg)
	data, _ := os.ReadFile(filepath.Join(stateDir, "config.json"))
	if !strings.Contains(string(data), wgKey) {
		t.Fatal("saving the placeholder must keep the stored private key")
	}
	if msg := c.request("setConfig", map[string]any{"routing": map[string]any{"defaultVia": "nowhere"}}); msg["error"] == nil {
		t.Fatal("a default that isn't a path must be rejected")
	}

	// A WireGuard connection (simulated): its rules route into it, locked ones block while it's down.
	var ex0 struct {
		Via     string
		Blocked bool
	}
	_ = json.Unmarshal(c.call("explain", map[string]string{"target": "nas.home.example"}), &ex0)
	if !ex0.Blocked {
		t.Errorf("locked rule with WireGuard down = %+v", ex0)
	}
	c.call("connect", map[string]any{"tunnel": "wg-home"})
	st = decodeState(c.waitEvent("state", func(raw json.RawMessage) bool { return decodeState(raw).Tunnels["wg-home"].State == StateConnected }))
	wgIf := st.Tunnels["wg-home"].Ifname
	if got := routeMap(t, c); got["172.20.0.0/16"] != wgIf || got["10.66.0.0/24"] != wgIf || got["10.66.0.1/32"] != wgIf {
		t.Errorf("WireGuard routes (on %s): %v", wgIf, got)
	}
	_ = json.Unmarshal(c.call("explain", map[string]string{"target": "nas.home.example"}), &ex0)
	if ex0.Blocked || ex0.Via != "wg-home" {
		t.Errorf("locked rule with WireGuard up = %+v", ex0)
	}
	c.call("disconnect", map[string]any{"tunnel": "wg-home"})
	c.waitEvent("state", func(raw json.RawMessage) bool { return decodeState(raw).Tunnels["wg-home"].State == StateDisconnected })
	if got := routeMap(t, c); got["172.20.0.0/16"] != "" {
		t.Errorf("WireGuard routes left after disconnecting: %v", got)
	}

	// An OpenVPN connection (simulated) signs in through the app's prompt.
	c.call("connect", map[string]any{"tunnel": "ovpn-work"})
	var ovForm struct {
		RequestID string                         `json:"requestId"`
		Tunnel    string                         `json:"tunnel"`
		Fields    []struct{ Name, Value string } `json:"fields"`
	}
	_ = json.Unmarshal(c.waitEvent("authForm", func(raw json.RawMessage) bool { return strings.Contains(string(raw), `"ovpn-work"`) }), &ovForm)
	if ovForm.Tunnel != "ovpn-work" || len(ovForm.Fields) != 2 || ovForm.Fields[0].Value != "alex" {
		t.Fatalf("OpenVPN sign-in = %+v", ovForm)
	}
	c.call("authReply", map[string]any{"requestId": ovForm.RequestID, "values": map[string]string{"username": "alex", "password": "pw"}})
	c.waitEvent("state", func(raw json.RawMessage) bool { return decodeState(raw).Tunnels["ovpn-work"].State == StateConnected })
	c.call("disconnect", map[string]any{"tunnel": "ovpn-work"})
	c.waitEvent("state", func(raw json.RawMessage) bool {
		return decodeState(raw).Tunnels["ovpn-work"].State == StateDisconnected
	})

	// Version 1.0 configs used "wireguard"; it now means Shadowrocket.
	if msg := c.request("setConfig", map[string]any{"routing": map[string]any{"defaultVia": "direct", "rules": []map[string]any{{"match": "not valid", "via": "cisco"}}}}); msg["error"] == nil {
		t.Fatal("an invalid rule should be rejected")
	}

	// Cisco sign-in: password form, then the RADIUS ("Answer") challenge.
	c.call("connect", map[string]any{"tunnel": "cisco"})
	var form struct {
		RequestID string `json:"requestId"`
		Fields    []struct {
			Name      string `json:"name"`
			Secondary bool   `json:"secondary"`
		} `json:"fields"`
	}
	_ = json.Unmarshal(c.waitEvent("authForm", nil), &form)
	if len(form.Fields) != 3 || form.Fields[2].Secondary {
		t.Fatalf("first form = %+v", form)
	}
	c.call("authReply", map[string]any{"requestId": form.RequestID, "values": map[string]string{"group_list": "Employees", "username": "alex", "password": "pw"}})
	_ = json.Unmarshal(c.waitEvent("authForm", func(raw json.RawMessage) bool { return strings.Contains(string(raw), `"challenge"`) }), &form)
	if len(form.Fields) != 1 || !form.Fields[0].Secondary {
		t.Fatalf("challenge = %+v", form)
	}
	c.call("authReply", map[string]any{"requestId": form.RequestID, "values": map[string]string{"password": "123456"}})
	c.waitEvent("state", func(raw json.RawMessage) bool { return decodeState(raw).Tunnels["cisco"].State == StateConnected })

	// Rules mode, default Shadowrocket: rules are carved out of Shadowrocket.
	got := routeMap(t, c)
	if got["10.0.0.0/8"] != "utun98" || got["0.0.0.0/1"] != "" || got["9.9.9.9/32"] != "192.168.1.1" {
		t.Errorf("routes in rules mode: %v", got)
	}
	for _, f := range []string{"intranet.example.org", "corp.example.com", "bank.example", "vpn.example.com"} {
		if _, err := os.Stat(filepath.Join(resolverDir, f)); err != nil {
			t.Errorf("expected a resolver file for %s", f)
		}
	}
	if _, err := os.Stat(filepath.Join(resolverDir, "com")); err == nil {
		t.Error("no TLD resolvers expected while Shadowrocket answers unmatched names")
	}
	var ex struct{ Via, Reason string }
	_ = json.Unmarshal(c.call("explain", map[string]string{"target": "wiki.intranet.example.org"}), &ex)
	if ex.Via != "cisco" {
		t.Errorf("explain intranet = %+v", ex)
	}
	_ = json.Unmarshal(c.call("explain", map[string]string{"target": "news.example.com"}), &ex)
	if ex.Via != "shadowrocket" {
		t.Errorf("explain unmatched = %+v", ex)
	}

	// The menu bar switch: force everything direct, nothing disconnects.
	st = decodeState(c.call("setMode", map[string]string{"mode": "direct"}))
	if st.Routing.EffectiveMode != "direct" || st.Tunnels["cisco"].State != StateConnected || st.Tunnels["shadowrocket"].State != StateConnected {
		t.Fatalf("after forcing direct: %+v %+v", st.Routing, st.Tunnels)
	}
	got = routeMap(t, c)
	if got["0.0.0.0/1"] != "192.168.1.1" || got["10.0.0.0/8"] != "" {
		t.Errorf("forced direct routes: %v", got)
	}
	if _, err := os.Stat(filepath.Join(resolverDir, "com")); err != nil {
		t.Error("forcing direct past Shadowrocket needs a resolver for every TLD")
	}
	st = decodeState(c.call("setMode", map[string]string{"mode": "rules"}))
	if st.Routing.EffectiveMode != "rules" || routeMap(t, c)["10.0.0.0/8"] != "utun98" {
		t.Errorf("back to rules: %+v", st.Routing)
	}

	// Shadowrocket stops: its rules and the default fall back to direct.
	probe.set(false)
	c.waitEvent("state", func(raw json.RawMessage) bool {
		return decodeState(raw).Tunnels["shadowrocket"].State == StateDisconnected
	})
	st = decodeState(c.call("getState", nil))
	if st.Routing.Target != "direct" || st.Routing.Note == "" {
		t.Errorf("without Shadowrocket: %+v", st.Routing)
	}

	c.call("disconnect", map[string]any{"tunnel": "cisco"})
	c.waitEvent("state", func(raw json.RawMessage) bool { return decodeState(raw).Tunnels["cisco"].State == StateDisconnected })

	// App proxies: one per path, all listening; the Cisco one refuses while Cisco is down
	// (an app pinned to Cisco never uses another path).
	st = decodeState(c.call("getState", nil))
	if len(st.AppProxies) != 5 || len(st.Config.Apps) != 1 {
		t.Fatalf("app proxies = %+v, apps = %+v", st.AppProxies, st.Config.Apps)
	}
	for _, ps := range st.AppProxies {
		if !ps.Running {
			t.Errorf("proxy for %s isn't running: %+v", ps.Via, ps)
		}
	}
	pc, err := net.Dial("tcp", net.JoinHostPort("127.0.0.1", fmt.Sprint(ciscoPort)))
	if err != nil {
		t.Fatal(err)
	}
	fmt.Fprintf(pc, "CONNECT example.com:443 HTTP/1.1\r\nHost: example.com:443\r\n\r\n")
	status, _ := bufio.NewReader(pc).ReadString('\n')
	pc.Close()
	if !strings.Contains(status, "503") {
		t.Errorf("Cisco proxy with Cisco down: %q, want 503", status)
	}

	// Master switch off: nothing steered, no resolver files; back on restores them.
	probe.set(true)
	c.waitEvent("state", func(raw json.RawMessage) bool {
		return decodeState(raw).Tunnels["shadowrocket"].State == StateConnected
	})
	if _, err := os.Stat(filepath.Join(resolverDir, "intranet.example.org")); err != nil {
		t.Fatal("expected resolver files with Shadowrocket back")
	}
	st = decodeState(c.call("setEnabled", map[string]bool{"enabled": false}))
	if st.Routing.Enabled || st.Config.Enabled || st.DNS.Active {
		t.Errorf("after switching off: routing=%+v dns=%+v", st.Routing, st.DNS)
	}
	if entries, _ := os.ReadDir(resolverDir); len(entries) != 0 {
		t.Errorf("%d resolver files left while switched off", len(entries))
	}
	st = decodeState(c.call("setEnabled", map[string]bool{"enabled": true}))
	if !st.Routing.Enabled || !st.DNS.Active {
		t.Errorf("after switching on: routing=%+v dns=%+v", st.Routing, st.DNS)
	}
	if _, err := os.Stat(filepath.Join(resolverDir, "intranet.example.org")); err != nil {
		t.Error("resolver files should be back after switching on")
	}

	// Stopping must be quick (launchd kills a slow helper, and an update stops the old one)
	// and must leave nothing behind.
	stopAt := time.Now()
	cancel()
	select {
	case err := <-done:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(15 * time.Second):
		t.Fatal("daemon didn't shut down")
	}
	if took := time.Since(stopAt); took > 4*time.Second {
		t.Errorf("shutdown took %v; launchd may kill it before it restores routes and DNS", took)
	}
	if n := len(d.engine.Installed()); n != 0 {
		t.Errorf("%d routes left after shutdown", n)
	}
	entries, _ := os.ReadDir(resolverDir)
	if len(entries) != 0 {
		t.Errorf("%d resolver files left after shutdown", len(entries))
	}
	if _, err := os.Stat(filepath.Join(stateDir, "routes.json")); err == nil {
		t.Error("routes.json left after shutdown: the next start would think it crashed")
	}
	// A Cisco "down" event arriving after shutdown must not put anything back.
	d.mu.Lock()
	id := d.cisco.connID
	d.mu.Unlock()
	d.onCiscoDown(id, nil)
	if n := len(d.engine.Installed()); n != 0 {
		t.Errorf("a late Cisco event put %d routes back after shutdown", n)
	}
	if entries, _ := os.ReadDir(resolverDir); len(entries) != 0 {
		t.Errorf("a late Cisco event put %d resolver files back after shutdown", len(entries))
	}
}
