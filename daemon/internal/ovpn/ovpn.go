package ovpn

import (
	"bufio"
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"vpnswitchboard/internal/tunnel"
)

// Options for one tunnel.
type Options struct {
	ID       string
	Name     string
	Binary   string // the openvpn program
	Config   string // the .ovpn text
	Username string // suggested at sign-in
	// Dir holds the runtime files (config copy, socket, script); it must be root-only.
	Dir string
	// Resolve looks servers up (the network's own DNS). nil leaves names to openvpn.
	Resolve func(host string) ([]netip.Addr, error)
	// Pin gets the servers' addresses before connecting, to keep them on the physical network.
	Pin func([]netip.Addr)
	// Dev is the device type: "utun" normally; tests use "null" (no device, no root).
	Dev string
}

type Session struct {
	opts   Options
	p      tunnel.Prompter
	ev     tunnel.Events
	ctx    context.Context
	cancel context.CancelFunc

	mu       sync.Mutex
	cmd      *exec.Cmd
	mgmt     net.Conn
	closed   bool
	up       bool
	lastErr  string
	attempt  int
	crv1     *crv1 // a dynamic-challenge answer to send when openvpn asks again
	username string
	prep     Prepared

	rx, tx atomic.Uint64
}

type crv1 struct{ username, password string }

// Connect starts openvpn in the background; ev.Up reports the tunnel, ev.Down its end.
func Connect(o Options, p tunnel.Prompter, ev tunnel.Events) *Session {
	ctx, cancel := context.WithCancel(context.Background())
	if o.Dev == "" {
		o.Dev = "utun"
	}
	s := &Session{opts: o, p: p, ev: ev, ctx: ctx, cancel: cancel, username: o.Username}
	go s.run()
	return s
}

func (s *Session) logf(level tunnel.Level, format string, args ...any) {
	if s.ev.Log != nil {
		s.ev.Log(level, fmt.Sprintf(format, args...))
	}
}

func (s *Session) path(ext string) string {
	return filepath.Join(s.opts.Dir, s.opts.ID+ext)
}

func (s *Session) run() {
	err := s.start()
	if err == nil {
		err = s.wait()
	}
	s.cleanup()
	s.mu.Lock()
	closed := s.closed
	s.mu.Unlock()
	if closed {
		err = nil
	}
	if s.ev.Down != nil {
		s.ev.Down(err)
	}
}

const upScript = `#!/bin/sh
# VPN Switchboard: hand the tunnel's settings to the helper.
/usr/bin/env > "$VPN_SWITCHBOARD_ENV_FILE.tmp" && /bin/mv -f "$VPN_SWITCHBOARD_ENV_FILE.tmp" "$VPN_SWITCHBOARD_ENV_FILE"
exit 0
`

// openvpnEnv is all the environment openvpn gets. Its OpenSSL would otherwise read its
// config (which can load any library) and modules from Homebrew's folders, which any
// program running as the user can change; openvpn runs as root.
var openvpnEnv = []string{
	"PATH=/usr/bin:/bin:/usr/sbin:/sbin",
	"HOME=/var/root",
	"OPENSSL_CONF=/dev/null",
	"OPENSSL_MODULES=/var/empty",
	"OPENSSL_ENGINES=/var/empty",
}

func (s *Session) start() error {
	if s.opts.Binary == "" {
		return errors.New("OpenVPN isn't available: install it with Homebrew (brew install openvpn), then reinstall the helper from VPN Switchboard's settings")
	}
	if err := os.MkdirAll(s.opts.Dir, 0o700); err != nil {
		return err
	}
	prep, err := Prepare(s.opts.Config, s.opts.Resolve)
	if err != nil {
		return fmt.Errorf("OpenVPN config: %w", err)
	}
	s.prep = prep
	if s.opts.Pin != nil && len(prep.Remotes) > 0 {
		s.opts.Pin(prep.Remotes)
	}
	conf, sock, script, env := s.path(".conf"), s.path(".sock"), filepath.Join(s.opts.Dir, "up.sh"), s.path(".env")
	_ = os.Remove(sock)
	_ = os.Remove(env)
	if err := os.WriteFile(conf, []byte(prep.Text), 0o600); err != nil {
		return err
	}
	if err := os.WriteFile(script, []byte(upScript), 0o700); err != nil {
		return err
	}
	args := []string{
		"--config", conf,
		"--dev", s.opts.Dev,
		"--route-noexec", // routes are VPN Switchboard's
		"--script-security", "2",
		"--up", script, "--route-up", script, "--up-restart",
		"--setenv", "VPN_SWITCHBOARD_ENV_FILE", env,
		"--management", sock, "unix",
		"--management-hold", "--management-query-passwords",
		"--auth-retry", "interact", "--auth-nocache",
		"--writepid", s.path(".pid"), // lets a restarted helper stop a copy it left running
		// Its default DNS script lives in Homebrew's folder (the user can change it) and would
		// change the Mac's DNS; VPN Switchboard handles DNS itself.
		"--dns-updown", "disable",
		"--verb", "3",
	}
	if s.opts.Dev != "null" {
		args = append(args, "--persist-tun")
	}
	if prep.Pull {
		args = append(args, "--pull-filter", "ignore", "redirect-gateway", "--pull-filter", "ignore", "block-outside-dns")
	}
	cmd := exec.Command(s.opts.Binary, args...)
	cmd.Dir = s.opts.Dir
	cmd.Env = openvpnEnv
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	out, err := cmd.StdoutPipe()
	if err != nil {
		return err
	}
	cmd.Stderr = cmd.Stdout
	if err := cmd.Start(); err != nil {
		return fmt.Errorf("start openvpn: %w", err)
	}
	s.mu.Lock()
	s.cmd = cmd
	s.mu.Unlock()
	go s.readOutput(out)

	var mgmt net.Conn
	for i := 0; i < 100; i++ {
		if mgmt, err = net.Dial("unix", sock); err == nil {
			break
		}
		if s.exited() {
			break
		}
		time.Sleep(100 * time.Millisecond)
	}
	if mgmt == nil {
		_ = cmd.Process.Kill()
		_ = cmd.Wait()
		return fmt.Errorf("openvpn didn't start: %s", s.lastError("its management socket never appeared"))
	}
	s.mu.Lock()
	s.mgmt = mgmt
	closed := s.closed
	s.mu.Unlock()
	if closed {
		s.send("signal SIGTERM")
	}
	go s.readManagement(mgmt)
	s.send("state on")
	s.send("bytecount 5")
	s.send("hold release")
	return nil
}

func (s *Session) exited() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.cmd != nil && s.cmd.ProcessState != nil
}

func (s *Session) lastError(fallback string) string {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.lastErr != "" {
		return s.lastErr
	}
	return fallback
}

func (s *Session) wait() error {
	err := s.cmd.Wait()
	s.mu.Lock()
	closed := s.closed
	s.mu.Unlock()
	if closed {
		return nil
	}
	reason := s.lastError("")
	switch {
	case reason != "":
		return errors.New(reason)
	case err != nil:
		return fmt.Errorf("openvpn stopped: %v", err)
	}
	return errors.New("openvpn stopped")
}

func (s *Session) cleanup() {
	s.mu.Lock()
	if s.mgmt != nil {
		s.mgmt.Close()
	}
	s.mu.Unlock()
	for _, ext := range []string{".sock", ".env", ".env.tmp", ".conf", ".pid"} {
		_ = os.Remove(s.path(ext))
	}
}

// Close asks openvpn to disconnect, and kills it if it doesn't within a few seconds.
func (s *Session) Close() {
	s.mu.Lock()
	if s.closed {
		s.mu.Unlock()
		return
	}
	s.closed = true
	cmd := s.cmd
	s.mu.Unlock()
	s.cancel()
	s.send("signal SIGTERM")
	if cmd != nil && cmd.Process != nil {
		go func() {
			time.Sleep(4 * time.Second)
			if !s.exited() {
				_ = syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL)
			}
		}()
	}
}

func (s *Session) Stats() tunnel.Stats {
	return tunnel.Stats{RxBytes: s.rx.Load(), TxBytes: s.tx.Load()}
}

func (s *Session) send(line string) {
	s.mu.Lock()
	c := s.mgmt
	s.mu.Unlock()
	if c != nil {
		_, _ = c.Write([]byte(line + "\n"))
	}
}

// quote escapes a value for the management protocol.
func quote(v string) string {
	return `"` + strings.NewReplacer(`\`, `\\`, `"`, `\"`).Replace(v) + `"`
}

func (s *Session) readOutput(r interface{ Read([]byte) (int, error) }) {
	sc := bufio.NewScanner(r)
	for sc.Scan() {
		line := sc.Text()
		// Drop the timestamp openvpn puts in front.
		if len(line) > 25 && line[4] == '-' && line[10] == ' ' {
			if i := strings.Index(line[11:], " "); i >= 0 {
				line = line[11+i+1:]
			}
		}
		s.noteLog(line)
		s.logf(tunnel.LevelDebug, "%s", line)
	}
}

var interesting = regexp.MustCompile(`(?i)(AUTH_FAILED|TLS Error|Cannot resolve|Connection refused|certificate verify failed|Options error|Cannot open|unsupported|No route|Exiting due to fatal error|cipher|VERIFY ERROR)`)

func (s *Session) noteLog(line string) {
	if interesting.MatchString(line) {
		s.mu.Lock()
		s.lastErr = strings.TrimSpace(line)
		s.mu.Unlock()
	}
}

func (s *Session) readManagement(c net.Conn) {
	sc := bufio.NewScanner(c)
	sc.Buffer(make([]byte, 64*1024), 1<<20)
	for sc.Scan() {
		line := sc.Text()
		switch {
		case strings.HasPrefix(line, ">STATE:"):
			s.onState(strings.TrimPrefix(line, ">STATE:"))
		case strings.HasPrefix(line, ">PASSWORD:"):
			go s.onPassword(strings.TrimPrefix(line, ">PASSWORD:"))
		case strings.HasPrefix(line, ">BYTECOUNT:"):
			if in, out, ok := strings.Cut(strings.TrimPrefix(line, ">BYTECOUNT:"), ","); ok {
				a, _ := strconv.ParseUint(in, 10, 64)
				b, _ := strconv.ParseUint(out, 10, 64)
				s.rx.Store(a)
				s.tx.Store(b)
			}
		case strings.HasPrefix(line, ">FATAL:"):
			msg := strings.TrimPrefix(line, ">FATAL:")
			s.mu.Lock()
			s.lastErr = msg
			s.mu.Unlock()
			s.logf(tunnel.LevelError, "%s", msg)
		case strings.HasPrefix(line, ">HOLD:"):
			s.send("hold release")
		case strings.HasPrefix(line, ">INFO:"), strings.HasPrefix(line, "SUCCESS:"), strings.HasPrefix(line, "END"):
		case strings.HasPrefix(line, "ERROR:"):
			s.logf(tunnel.LevelDebug, "management: %s", line)
		}
	}
}

func (s *Session) onState(rest string) {
	// time,state,description,local ip,remote ip,remote port,local address,local port,local ipv6
	f := strings.Split(rest, ",")
	if len(f) < 2 {
		return
	}
	state := f[1]
	switch state {
	case "AUTH", "GET_CONFIG", "ASSIGN_IP", "ADD_ROUTES":
	case "CONNECTED":
		if len(f) > 2 && f[2] != "SUCCESS" {
			s.logf(tunnel.LevelInfo, "connected with errors: %s", f[2])
		}
		s.mu.Lock()
		s.lastErr = ""
		s.attempt = 0
		s.up = true
		s.mu.Unlock()
		info := s.readInfo()
		s.logf(tunnel.LevelInfo, "OpenVPN up on %s (%s)", info.Ifname, joinPrefixes(info.Addresses))
		if s.ev.Up != nil {
			s.ev.Up(info)
		}
	case "RECONNECTING":
		reason := ""
		if len(f) > 2 {
			reason = f[2]
		}
		s.logf(tunnel.LevelInfo, "reconnecting (%s)", strings.ToLower(reason))
	case "EXITING":
		if len(f) > 2 && f[2] != "SIGTERM" && f[2] != "exit-with-notification" {
			s.mu.Lock()
			if s.lastErr == "" {
				s.lastErr = "OpenVPN stopped: " + f[2]
			}
			s.mu.Unlock()
		}
	}
}

// readInfo turns the environment the up script saved into tunnel settings.
func (s *Session) readInfo() tunnel.Info {
	var data []byte
	for i := 0; i < 30; i++ {
		var err error
		if data, err = os.ReadFile(s.path(".env")); err == nil {
			break
		}
		time.Sleep(100 * time.Millisecond)
	}
	info := ParseEnv(string(data))
	info.Name = s.opts.Name
	if len(info.Endpoints) == 0 {
		info.Endpoints = s.prep.Remotes
	}
	return info
}

func joinPrefixes(ps []netip.Prefix) string {
	out := make([]string, len(ps))
	for i, p := range ps {
		out[i] = p.String()
	}
	return strings.Join(out, ", ")
}

var crv1Re = regexp.MustCompile(`CRV1:([^:]*):([^:]*):([^:]*):(.*?)['\]]*$`)

func (s *Session) onPassword(rest string) {
	switch {
	case strings.HasPrefix(rest, "Verification Failed: 'Auth'"):
		if m := crv1Re.FindStringSubmatch(rest); m != nil {
			s.answerChallenge(m)
			return
		}
		s.mu.Lock()
		s.lastErr = "The server rejected the user name or password"
		s.mu.Unlock()
	case strings.HasPrefix(rest, "Verification Failed"):
		s.mu.Lock()
		s.lastErr = "OpenVPN rejected the password: " + rest
		s.mu.Unlock()
	case strings.HasPrefix(rest, "Need 'Auth' username/password"):
		s.askLogin(rest)
	case strings.HasPrefix(rest, "Need 'Private Key' password"):
		s.askSecret("Private Key", "The certificate's private key is protected. Enter its passphrase.", "Passphrase")
	case strings.HasPrefix(rest, "Need 'HTTP Proxy' username/password"):
		s.askLogin(rest)
	case strings.HasPrefix(rest, "Need '"):
		// Another secret (e.g. a token PIN).
		what := strings.TrimPrefix(rest, "Need '")
		if i := strings.Index(what, "'"); i >= 0 {
			what = what[:i]
		}
		s.askSecret(what, "OpenVPN needs the "+what+".", what)
	}
}

func (s *Session) form(msg string, fields []tunnel.Field) (tunnel.AuthReply, bool) {
	return s.formWith("openvpn", msg, fields)
}

func (s *Session) formWith(authID, msg string, fields []tunnel.Field) (tunnel.AuthReply, bool) {
	if s.ev.Authenticating != nil {
		s.ev.Authenticating()
	}
	s.mu.Lock()
	s.attempt++
	attempt := s.attempt
	errText := ""
	if attempt > 1 {
		errText = s.lastErr
		if errText == "" {
			errText = "That didn't work. Try again."
		}
	}
	s.mu.Unlock()
	reply, err := s.p.AuthForm(s.ctx, tunnel.AuthForm{
		Server: s.opts.Name, Message: msg, Error: errText, AuthID: authID, Attempt: attempt, Fields: fields,
	})
	if err != nil || reply.Cancelled {
		s.mu.Lock()
		s.lastErr = "Sign-in cancelled"
		s.mu.Unlock()
		go s.Close()
		return reply, false
	}
	return reply, true
}

func (s *Session) askLogin(rest string) {
	which := "Auth"
	if strings.Contains(rest, "'HTTP Proxy'") {
		which = "HTTP Proxy"
	}
	s.mu.Lock()
	pending := s.crv1
	s.crv1 = nil
	user := s.username
	s.mu.Unlock()
	if pending != nil && which == "Auth" {
		s.send("username " + quote(which) + " " + quote(pending.username))
		s.send("password " + quote(which) + " " + quote(pending.password))
		return
	}
	fields := []tunnel.Field{
		{Name: "username", Label: "User name", Type: "text", Value: user},
		{Name: "password", Label: "Password", Type: "password"},
	}
	authID := "openvpn"
	if which == "HTTP Proxy" {
		// The proxy's own credentials: separate names, so the VPN's saved password is never
		// filled in (or saved over) here.
		user = ""
		fields = []tunnel.Field{
			{Name: "proxy_username", Label: "Proxy user name", Type: "text"},
			{Name: "proxy_password", Label: "Proxy password", Type: "password"},
		}
		authID = "openvpn-proxy"
	}
	// "SC:<flags>,<challenge text>" asks for a one-time code with the password.
	sc, echo := "", false
	if i := strings.Index(rest, "SC:"); i >= 0 {
		v := rest[i+3:]
		if flag, text, ok := strings.Cut(v, ","); ok {
			echo = strings.Contains(flag, "1")
			sc = text
		}
	} else if s.prep.StaticChallenge != "" {
		sc, echo = s.prep.StaticChallenge, s.prep.Echo
	}
	if sc != "" {
		typ := "password"
		if echo {
			typ = "text"
		}
		fields = append(fields, tunnel.Field{Name: "otp", Label: sc, Type: typ, Secondary: true})
	}
	msg := "Sign in to " + s.opts.Name + "."
	if which == "HTTP Proxy" {
		msg = "The HTTP proxy for " + s.opts.Name + " needs a user name and password."
	}
	reply, ok := s.formWith(authID, msg, fields)
	if !ok {
		return
	}
	u, pw := reply.Values["username"], reply.Values["password"]
	if which == "HTTP Proxy" {
		u, pw = reply.Values["proxy_username"], reply.Values["proxy_password"]
	}
	if which == "Auth" {
		s.mu.Lock()
		s.username = u
		s.mu.Unlock()
	}
	if otp := reply.Values["otp"]; sc != "" && which == "Auth" {
		pw = "SCRV1:" + base64.StdEncoding.EncodeToString([]byte(pw)) + ":" + base64.StdEncoding.EncodeToString([]byte(otp))
	}
	s.send("username " + quote(which) + " " + quote(u))
	s.send("password " + quote(which) + " " + quote(pw))
}

// answerChallenge handles a dynamic challenge (CRV1): openvpn reconnects and asks for the
// credentials again, which get the answer.
func (s *Session) answerChallenge(m []string) {
	flags, state, userB64, text := m[1], m[2], m[3], m[4]
	user, _ := base64.StdEncoding.DecodeString(userB64)
	typ := "password"
	if strings.Contains(flags, "E") {
		typ = "text"
	}
	reply, ok := s.form(text, []tunnel.Field{{Name: "answer", Label: "Answer", Type: typ, Secondary: true}})
	if !ok {
		return
	}
	s.mu.Lock()
	s.attempt = 0
	s.crv1 = &crv1{username: string(user), password: "CRV1::" + state + "::" + reply.Values["answer"]}
	s.mu.Unlock()
}

func (s *Session) askSecret(which, msg, label string) {
	reply, ok := s.form(msg, []tunnel.Field{{Name: "secret", Label: label, Type: "password"}})
	if !ok {
		return
	}
	s.send("password " + quote(which) + " " + quote(reply.Values["secret"]))
}

// ParseEnv reads the variables openvpn gives its scripts.
func ParseEnv(text string) tunnel.Info {
	env := map[string]string{}
	for _, line := range strings.Split(text, "\n") {
		if k, v, ok := strings.Cut(line, "="); ok {
			env[k] = v
		}
	}
	var info tunnel.Info
	info.Ifname = env["dev"]
	if mtu, err := strconv.Atoi(env["tun_mtu"]); err == nil {
		info.MTU = mtu
	}
	if a, err := netip.ParseAddr(env["ifconfig_local"]); err == nil {
		bits := 32
		if m, err := netip.ParseAddr(env["ifconfig_netmask"]); err == nil && m.Is4() {
			bits = maskBits(m)
		}
		info.Addresses = append(info.Addresses, netip.PrefixFrom(a, bits))
	}
	if a, err := netip.ParseAddr(env["ifconfig_ipv6_local"]); err == nil {
		bits, err := strconv.Atoi(env["ifconfig_ipv6_netbits"])
		if err != nil {
			bits = 128
		}
		info.Addresses = append(info.Addresses, netip.PrefixFrom(a, bits))
	}
	if a, err := netip.ParseAddr(env["trusted_ip"]); err == nil {
		info.Endpoints = append(info.Endpoints, a.Unmap())
	}
	for i := 1; ; i++ {
		opt, ok := env["foreign_option_"+strconv.Itoa(i)]
		if !ok {
			break
		}
		f := strings.Fields(opt)
		if len(f) < 3 || f[0] != "dhcp-option" {
			continue
		}
		switch strings.ToUpper(f[1]) {
		case "DNS", "DNS6":
			if a, err := netip.ParseAddr(f[2]); err == nil {
				info.DNS = append(info.DNS, a)
			}
		case "DOMAIN", "DOMAIN-SEARCH", "ADAPTER_DOMAIN_SUFFIX":
			info.Domains = append(info.Domains, strings.ToLower(strings.TrimSuffix(f[2], ".")))
		}
	}
	// OpenVPN 2.6+ "dns" option.
	for i := 0; i < 8; i++ {
		for j := 0; j < 8; j++ {
			if a, err := netip.ParseAddr(env[fmt.Sprintf("dns_server_%d_address_%d", i, j)]); err == nil {
				info.DNS = append(info.DNS, a)
			}
		}
		if d := env[fmt.Sprintf("dns_search_domain_%d", i)]; d != "" {
			info.Domains = append(info.Domains, strings.ToLower(d))
		}
	}
	for i := 1; ; i++ {
		n, ok := env["route_network_"+strconv.Itoa(i)]
		if !ok {
			break
		}
		a, err1 := netip.ParseAddr(n)
		m, err2 := netip.ParseAddr(env["route_netmask_"+strconv.Itoa(i)])
		if err1 == nil && err2 == nil && m.Is4() {
			info.Networks = append(info.Networks, netip.PrefixFrom(a, maskBits(m)).Masked())
		}
	}
	for i := 1; ; i++ {
		n, ok := env["route_ipv6_network_"+strconv.Itoa(i)]
		if !ok {
			break
		}
		if p, err := netip.ParsePrefix(n); err == nil {
			info.Networks = append(info.Networks, p.Masked())
		}
	}
	return info
}

func maskBits(m netip.Addr) int {
	bits := 0
	for _, b := range m.As4() {
		for ; b&0x80 != 0; b <<= 1 {
			bits++
		}
	}
	return bits
}

// StopLeftovers stops openvpn processes a previous helper left running (it crashed or was
// killed) and removes their files. Each is found by the pid file it wrote in dir.
func StopLeftovers(dir string, log func(string)) {
	files, _ := filepath.Glob(filepath.Join(dir, "*.pid"))
	for _, f := range files {
		data, _ := os.ReadFile(f)
		pid, err := strconv.Atoi(strings.TrimSpace(string(data)))
		if err == nil && pid > 1 {
			out, _ := exec.Command("/bin/ps", "-p", strconv.Itoa(pid), "-o", "comm=").Output()
			if strings.Contains(string(out), "openvpn") {
				_ = syscall.Kill(pid, syscall.SIGTERM)
				if log != nil {
					log(fmt.Sprintf("Stopped an OpenVPN connection left from a previous run (pid %d)", pid))
				}
			}
		}
		base := strings.TrimSuffix(f, ".pid")
		for _, ext := range []string{".pid", ".sock", ".env", ".env.tmp", ".conf"} {
			_ = os.Remove(base + ext)
		}
	}
}
