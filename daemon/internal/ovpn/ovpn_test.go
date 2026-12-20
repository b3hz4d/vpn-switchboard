package ovpn

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/pem"
	"fmt"
	"math/big"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"vpnswitchboard/internal/tunnel"
)

// A typical provider config: everything it needs passes; what VPN Switchboard takes over (the
// device, DNS scripts, logging) is dropped.
const providerConfig = `client
dev tun
proto udp
remote vpn.example.com 1194
remote 203.0.113.9 443 tcp
resolv-retry infinite
remote-random
nobind
tun-mtu 1500
tun-mtu-extra 32
mssfix 1450
persist-key
persist-tun
ping 15
ping-restart 0
ping-timer-rem
reneg-sec 0
comp-lzo no
remote-cert-tls server
verify-x509-name "vpn.example.com" name
auth-user-pass /Users/someone/creds.txt
static-challenge "Enter your OTP" 1
verb 3
pull
fast-io
cipher AES-256-CBC
auth SHA512
key-direction 1
setenv opt block-outside-dns
script-security 2
up /etc/openvpn/update-resolv-conf
down /etc/openvpn/update-resolv-conf
log /var/log/x.log
user nobody
<ca>
-----BEGIN CERTIFICATE-----
up /tmp/not-a-directive-inside-a-block
-----END CERTIFICATE-----
</ca>
<tls-auth>
-----BEGIN OpenVPN Static key V1-----
00112233
-----END OpenVPN Static key V1-----
</tls-auth>
`

func TestPrepareAcceptsProviderConfigs(t *testing.T) {
	resolve := func(host string) ([]netip.Addr, error) {
		if host != "vpn.example.com" {
			t.Fatalf("unexpected lookup %s", host)
		}
		return []netip.Addr{netip.MustParseAddr("198.51.100.7"), netip.MustParseAddr("2001:db8::7"), netip.MustParseAddr("198.51.100.8")}, nil
	}
	p, err := Prepare(providerConfig, resolve)
	if err != nil {
		t.Fatal(err)
	}
	lines := map[string]bool{}
	for _, l := range strings.Split(p.Text, "\n") {
		lines[l] = true
	}
	for _, gone := range []string{"up /etc/openvpn/update-resolv-conf", "script-security 2", "log /var/log/x.log", "user nobody", "dev tun",
		"setenv opt block-outside-dns", "auth-user-pass /Users/someone/creds.txt"} {
		if lines[gone] {
			t.Errorf("%q should be dropped:\n%s", gone, p.Text)
		}
	}
	for _, kept := range []string{"remote 198.51.100.7 1194", "remote 198.51.100.8 1194", "remote 203.0.113.9 443 tcp", "auth-user-pass",
		"up /tmp/not-a-directive-inside-a-block", "cipher AES-256-CBC", `static-challenge "Enter your OTP" 1`, "verify-x509-name vpn.example.com name"} {
		if !lines[kept] {
			t.Errorf("%q should be in the prepared config:\n%s", kept, p.Text)
		}
	}
	if strings.Contains(p.Text, "2001:db8") {
		t.Error("only IPv4 server addresses are pinned")
	}
	if !p.NeedsAuth || !p.Pull || p.StaticChallenge != "Enter your OTP" || !p.Echo || len(p.Remotes) != 3 {
		t.Errorf("prepared = %+v", p)
	}
	if _, err := Prepare("dev tap\nremote x 1194\n", nil); err == nil {
		t.Error("TAP configs must be refused")
	}
	if _, err := Prepare("client\n", nil); err == nil {
		t.Error("a config without a server must be refused")
	}
}

// Configs that would run code, load libraries or touch files as root are refused, however
// they're spelled. Each was checked against how openvpn 2.7 itself reads configs.
func TestPrepareRefusesWhatCouldRunAsRoot(t *testing.T) {
	base := "client\nremote 198.51.100.7 1194\n"
	for name, bad := range map[string]string{
		"carriage return as a separator":       "up\r/tmp/evil.sh\n",
		"vertical tab as a separator":          "tls-verify\v/tmp/evil.sh\n",
		"form feed as a separator":             "down\f/tmp/evil.sh\n",
		"close tag with text after it":         "<ca>\nAAAA\n</ca>junk\nup /tmp/evil.sh\n</ca>\n",
		"close tag in another case":            "<ca>\nAAAA\n</CA>\nup /tmp/evil.sh\n</ca>\n",
		"single-quoted directive":              "'up' /tmp/evil.sh\n",
		"double-quoted directive":              "\"plugin\" /tmp/evil.dylib\n",
		"backslash in a name":                  "u\\p /tmp/evil.sh\n",
		"unknown block":                        "ignore-unknown-option foo\n<foo bar>\nup /tmp/evil.sh\n</foo bar>\n",
		"block opened with text after it":      "<ca> x\nup /tmp/evil.sh\n</ca>\n",
		"NUL byte":                             "up\x00 /tmp/evil.sh\n",
		"plugin":                               "plugin /tmp/evil.dylib\n",
		"providers (loads a library)":          "providers /tmp/evil.dylib\n",
		"pkcs11-providers (loads a library)":   "pkcs11-providers /tmp/evil.dylib\n",
		"engine":                               "engine dynamic\n",
		"dns-updown (runs a command)":          "dns-updown /tmp/evil.sh\n",
		"tls-crypt-v2-verify (runs a command)": "tls-crypt-v2-verify /tmp/evil.sh\n",
		"replay-persist (writes a file)":       "replay-persist /etc/sudoers\n",
		"genkey (writes a file)":               "genkey tls-auth /etc/evil\n",
		"config include":                       "config /tmp/more.conf\n",
		"cd":                                   "cd /tmp\n",
		"tmp-dir":                              "tmp-dir /tmp\n",
		"ignore-unknown-option":                "ignore-unknown-option up\n",
		"key from a file":                      "key /etc/ssh/ssh_host_ed25519_key\n",
		"ca from a file":                       "ca /etc/x.pem\n",
		"http-proxy password file":             "http-proxy 203.0.113.5 8080 /etc/master.passwd\n",
		"socks-proxy password file":            "socks-proxy 203.0.113.5 1080 /etc/master.passwd\n",
		"unclosed block":                       "<ca>\nAAAA\n",
	} {
		if _, err := Prepare(base+bad, nil); err == nil {
			t.Errorf("%s: should be refused", name)
		}
	}
}

func TestParseEnv(t *testing.T) {
	info := ParseEnv(`dev=utun11
tun_mtu=1500
ifconfig_local=10.8.0.6
ifconfig_netmask=255.255.255.0
ifconfig_ipv6_local=fd00:8::6
ifconfig_ipv6_netbits=64
trusted_ip=198.51.100.7
foreign_option_1=dhcp-option DNS 10.8.0.1
foreign_option_2=dhcp-option DOMAIN corp.example.
foreign_option_3=dhcp-option DNS6 fd00:8::1
route_network_1=10.20.0.0
route_netmask_1=255.255.0.0
route_network_2=0.0.0.0
route_netmask_2=128.0.0.0
dns_server_0_address_0=10.8.0.2
`)
	if info.Ifname != "utun11" || info.MTU != 1500 || len(info.Addresses) != 2 || info.Addresses[0].String() != "10.8.0.6/24" {
		t.Fatalf("interface: %+v", info)
	}
	if len(info.DNS) != 3 || info.Domains[0] != "corp.example" || info.Endpoints[0].String() != "198.51.100.7" {
		t.Fatalf("dns %v domains %v endpoints %v", info.DNS, info.Domains, info.Endpoints)
	}
	if len(info.Networks) != 2 || info.Networks[0].String() != "10.20.0.0/16" {
		t.Fatalf("networks %v", info.Networks)
	}
}

// ---- against the real openvpn program ---------------------------------------------------

func findOpenVPN() string {
	for _, p := range []string{"/opt/homebrew/opt/openvpn/sbin/openvpn", "/usr/local/opt/openvpn/sbin/openvpn"} {
		if _, err := os.Stat(p); err == nil {
			return p
		}
	}
	return ""
}

type pki struct{ ca, serverCert, serverKey, clientCert, clientKey string }

func newPKI(t *testing.T) pki {
	t.Helper()
	pemOf := func(typ string, der []byte) string {
		return string(pem.EncodeToMemory(&pem.Block{Type: typ, Bytes: der}))
	}
	keyPEM := func(k *ecdsa.PrivateKey) string {
		der, err := x509.MarshalPKCS8PrivateKey(k)
		if err != nil {
			t.Fatal(err)
		}
		return pemOf("PRIVATE KEY", der)
	}
	caKey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	ca := &x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "Test CA"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
		IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
	}
	caDER, err := x509.CreateCertificate(rand.Reader, ca, ca, &caKey.PublicKey, caKey)
	if err != nil {
		t.Fatal(err)
	}
	leaf := func(cn string, usage x509.ExtKeyUsage, serial int64) (string, string) {
		k, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		c := &x509.Certificate{
			SerialNumber: big.NewInt(serial), Subject: pkix.Name{CommonName: cn},
			NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
			KeyUsage: x509.KeyUsageDigitalSignature | x509.KeyUsageKeyAgreement, ExtKeyUsage: []x509.ExtKeyUsage{usage},
		}
		der, err := x509.CreateCertificate(rand.Reader, c, ca, &k.PublicKey, caKey)
		if err != nil {
			t.Fatal(err)
		}
		return pemOf("CERTIFICATE", der), keyPEM(k)
	}
	sc, sk := leaf("server", x509.ExtKeyUsageServerAuth, 2)
	cc, ck := leaf("client", x509.ExtKeyUsageClientAuth, 3)
	return pki{ca: pemOf("CERTIFICATE", caDER), serverCert: sc, serverKey: sk, clientCert: cc, clientKey: ck}
}

type answerer struct {
	mu    sync.Mutex
	forms []tunnel.AuthForm
}

func (a *answerer) AuthForm(ctx context.Context, f tunnel.AuthForm) (tunnel.AuthReply, error) {
	a.mu.Lock()
	a.forms = append(a.forms, f)
	a.mu.Unlock()
	return tunnel.AuthReply{Values: map[string]string{"username": "alex", "password": "s3cret", "otp": "123456"}}, nil
}
func (a *answerer) ConfirmCert(context.Context, tunnel.CertPrompt) (tunnel.CertReply, error) {
	return tunnel.CertReply{}, nil
}
func (a *answerer) OpenURL(string) {}

func freeUDPPort(t *testing.T) int {
	l, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	return l.LocalAddr().(*net.UDPAddr).Port
}

func TestAgainstRealOpenVPN(t *testing.T) {
	bin := findOpenVPN()
	if bin == "" {
		t.Skip("openvpn isn't installed (brew install openvpn)")
	}
	dir, err := os.MkdirTemp("/tmp", "ovpn") // unix socket paths must be short
	if err != nil {
		t.Fatal(err)
	}
	defer os.RemoveAll(dir)
	k := newPKI(t)
	write := func(name, data string) string {
		p := filepath.Join(dir, name)
		if err := os.WriteFile(p, []byte(data), 0o600); err != nil {
			t.Fatal(err)
		}
		return p
	}
	port := freeUDPPort(t)
	// The server: client/server mode without a device. It checks a password (recording what
	// it got) and pushes DNS and a route like a real one.
	verify := write("verify.sh", "#!/bin/sh\ncat \"$1\" > \""+filepath.Join(dir, "got-creds")+"\"\nexit 0\n")
	os.Chmod(verify, 0o700)
	server := exec.Command(bin, "--mode", "server", "--tls-server", "--dev", "null", "--topology", "subnet",
		"--proto", "udp", "--local", "127.0.0.1", "--lport", fmt.Sprint(port),
		"--ifconfig", "10.8.0.1", "255.255.255.0", "--ifconfig-pool", "10.8.0.2", "10.8.0.10", "255.255.255.0",
		"--push", "topology subnet", "--push", "route-gateway 10.8.0.1", "--push", "dhcp-option DNS 10.8.0.53",
		"--push", "dhcp-option DOMAIN corp.example", "--push", "route 10.20.0.0 255.255.0.0", "--push", "redirect-gateway def1",
		"--auth-user-pass-verify", verify, "via-file", "--script-security", "2", "--username-as-common-name",
		"--ca", write("ca.pem", k.ca), "--cert", write("server.pem", k.serverCert), "--key", write("server.key", k.serverKey),
		"--dh", "none", "--keepalive", "2", "10", "--verb", "3")
	serverLog := &strings.Builder{}
	server.Stdout, server.Stderr = serverLog, serverLog
	if err := server.Start(); err != nil {
		t.Fatal(err)
	}
	defer func() { server.Process.Kill(); server.Wait() }()

	cfg := fmt.Sprintf(`client
dev tun
proto udp
remote 127.0.0.1 %d
nobind
remote-cert-tls server
auth-user-pass
static-challenge "Enter your one-time code" 0
up /tmp/should-not-run.sh
<ca>
%s</ca>
<cert>
%s</cert>
<key>
%s</key>
`, port, k.ca, k.clientCert, k.clientKey)

	p := &answerer{}
	up := make(chan tunnel.Info, 2)
	down := make(chan error, 1)
	var logs strings.Builder
	var logMu sync.Mutex
	s := Connect(Options{ID: "test", Name: "Work", Binary: bin, Config: cfg, Username: "alex", Dir: dir, Dev: "null"}, p, tunnel.Events{
		Up:   func(i tunnel.Info) { up <- i },
		Down: func(err error) { down <- err },
		Log: func(_ tunnel.Level, m string) {
			logMu.Lock()
			logs.WriteString(m + "\n")
			logMu.Unlock()
		},
	})
	var info tunnel.Info
	select {
	case info = <-up:
	case err := <-down:
		logMu.Lock()
		defer logMu.Unlock()
		t.Fatalf("didn't connect: %v\nclient log:\n%s\nserver log:\n%s", err, logs.String(), serverLog.String())
	case <-time.After(30 * time.Second):
		logMu.Lock()
		defer logMu.Unlock()
		t.Fatalf("didn't connect in time\nclient log:\n%s\nserver log:\n%s", logs.String(), serverLog.String())
	}
	if info.Name != "Work" || len(info.Endpoints) == 0 || info.Endpoints[0].String() != "127.0.0.1" {
		t.Errorf("info = %+v", info)
	}
	// What the server pushed, read from the up script's environment.
	if len(info.Addresses) == 0 || info.Addresses[0].String() != "10.8.0.2/24" || len(info.DNS) == 0 || info.DNS[0].String() != "10.8.0.53" ||
		len(info.Domains) == 0 || info.Domains[0] != "corp.example" || len(info.Networks) == 0 || info.Networks[0].String() != "10.20.0.0/16" {
		t.Errorf("pushed settings = addresses %v dns %v domains %v networks %v", info.Addresses, info.DNS, info.Domains, info.Networks)
	}
	// The password and one-time code reach the server in OpenVPN's static-challenge form.
	creds, _ := os.ReadFile(filepath.Join(dir, "got-creds"))
	wantPW := "SCRV1:" + base64.StdEncoding.EncodeToString([]byte("s3cret")) + ":" + base64.StdEncoding.EncodeToString([]byte("123456"))
	if got := strings.Fields(string(creds)); len(got) != 2 || got[0] != "alex" || got[1] != wantPW {
		t.Errorf("the server got %q, want alex and %s", creds, wantPW)
	}
	p.mu.Lock()
	if len(p.forms) != 1 || len(p.forms[0].Fields) != 3 || p.forms[0].Fields[0].Value != "alex" || p.forms[0].Fields[2].Label != "Enter your one-time code" || !p.forms[0].Fields[2].Secondary {
		t.Errorf("sign-in prompt = %+v", p.forms)
	}
	p.mu.Unlock()
	if _, err := os.Stat("/tmp/should-not-run.sh"); err == nil {
		t.Error("a script from the config ran")
	}

	s.Close()
	select {
	case err := <-down:
		if err != nil {
			t.Fatalf("clean close reported %v", err)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("openvpn didn't stop after Close")
	}
	if _, err := os.Stat(filepath.Join(dir, "test.conf")); err == nil {
		t.Error("the prepared config (it can hold keys) must be removed")
	}
}

// openvpn itself must accept what Prepare makes of a provider config.
func TestRealOpenVPNAcceptsPreparedConfigs(t *testing.T) {
	bin := findOpenVPN()
	if bin == "" {
		t.Skip("openvpn isn't installed (brew install openvpn)")
	}
	p, err := Prepare(providerConfig, func(string) ([]netip.Addr, error) {
		return []netip.Addr{netip.MustParseAddr("127.0.0.1")}, nil
	})
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	conf := filepath.Join(dir, "c.conf")
	if err := os.WriteFile(conf, []byte(p.Text), 0o600); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Second)
	defer cancel()
	out, _ := exec.CommandContext(ctx, bin, "--config", conf, "--dev", "null", "--verb", "1", "--dns-updown", "disable").CombinedOutput()
	t.Logf("openvpn said:\n%s", out)
	if strings.Contains(string(out), "Options error") {
		t.Fatalf("openvpn refused the prepared config:\n%s\n---\n%s", out, p.Text)
	}
}
