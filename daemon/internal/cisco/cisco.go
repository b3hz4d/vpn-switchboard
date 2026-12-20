// Package cisco connects to Cisco AnyConnect / Secure Client gateways with libopenconnect.
//
// Login is fully interactive: every form the gateway sends (username and password, a
// second password / OTP / "push" for Duo, a RADIUS challenge, a group list) is handed to
// the Prompter, which shows it in the app. Browser-based SSO (SAML) opens the user's
// browser. The server's routes are ignored; see vpnc-script.sh.
package cisco

/*
#cgo pkg-config: openconnect gnutls
#include <stdlib.h>
#include "shim.h"
*/
import "C"

import (
	"context"
	_ "embed"
	"errors"
	"fmt"
	"net/netip"
	"runtime"
	"runtime/cgo"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"unsafe"

	"vpnswitchboard/internal/tunnel"
)

// Script is installed by the daemon and passed to libopenconnect as its vpnc-script.
//
//go:embed vpnc-script.sh
var Script []byte

type Options struct {
	Server        string
	AuthGroup     string
	UserAgent     string
	ReportedOS    string
	ClientVersion string
	DisableDTLS   bool
	CertPins      []string
	// TOTPSecret makes libopenconnect fill one-time-password fields itself.
	TOTPSecret string
	ScriptPath string
	// CAFile is the certificates the gateway's may chain to (macOS's trusted roots, kept
	// root-only by the helper). GnuTLS's own "system trust" is Homebrew's bundle, which
	// any program running as the user can add a certificate to.
	CAFile string
}

type Session struct {
	opts     Options
	prompter tunnel.Prompter
	events   tunnel.Events
	ctx      context.Context
	cancel   context.CancelFunc
	handle   cgo.Handle

	mu      sync.Mutex
	vpninfo *C.struct_openconnect_info
	cmdFd   C.int
	closed  bool
	up      bool

	// Only touched from the session's own thread (libopenconnect calls back on it).
	attempt      int
	groupApplied bool
	lastError    string

	rx, tx atomic.Uint64
}

var initSSL sync.Once

// Connect starts logging in on a dedicated OS thread and returns immediately.
// events.Up fires when the tunnel is up; events.Down fires once when the session ends.
func Connect(opts Options, prompter tunnel.Prompter, events tunnel.Events) *Session {
	ctx, cancel := context.WithCancel(context.Background())
	s := &Session{opts: opts, prompter: prompter, events: events, ctx: ctx, cancel: cancel, cmdFd: -1}
	s.handle = cgo.NewHandle(s)
	go s.run()
	return s
}

func (s *Session) logf(level tunnel.Level, format string, args ...any) {
	if s.events.Log != nil {
		s.events.Log(level, fmt.Sprintf(format, args...))
	}
}

func (s *Session) run() {
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()

	err := s.connectAndLoop()

	s.mu.Lock()
	if s.vpninfo != nil {
		C.openconnect_vpninfo_free(s.vpninfo)
		s.vpninfo = nil
	}
	s.cmdFd = -1
	s.mu.Unlock()
	s.handle.Delete()
	s.cancel()
	if s.events.Down != nil {
		s.events.Down(err)
	}
}

func cstr(s string) (*C.char, func()) {
	c := C.CString(s)
	return c, func() { C.free(unsafe.Pointer(c)) }
}

func (s *Session) withReason(msg string) error {
	if s.lastError != "" {
		return fmt.Errorf("%s: %s", msg, s.lastError)
	}
	return errors.New(msg)
}

func (s *Session) connectAndLoop() error {
	initSSL.Do(func() {
		C.ocs_harden_tls()
		C.openconnect_init_ssl()
	})

	// Same default as the openconnect command line. Gateways commonly answer the AnyConnect
	// login only when the client name starts with "AnyConnect"; anything else gets a 404 and
	// openconnect falls back to the old web-form login. The library appends its version.
	ua, freeUA := cstr("AnyConnect-compatible OpenConnect VPN Agent")
	defer freeUA()

	s.mu.Lock()
	if s.closed {
		s.mu.Unlock()
		return nil
	}
	s.vpninfo = C.ocs_new(C.uintptr_t(s.handle), ua)
	if s.vpninfo == nil {
		s.mu.Unlock()
		return errors.New("openconnect: could not create a session")
	}
	s.cmdFd = C.openconnect_setup_cmd_pipe(s.vpninfo)
	v := s.vpninfo
	s.mu.Unlock()

	C.openconnect_set_loglevel(v, C.PRG_INFO)

	if s.opts.CAFile != "" {
		C.openconnect_set_system_trust(v, 0)
		ca, freeCA := cstr(s.opts.CAFile)
		defer freeCA()
		if C.openconnect_set_cafile(v, ca) != 0 {
			return errors.New("openconnect: couldn't use the trusted certificates file")
		}
	}

	proto, freeProto := cstr("anyconnect")
	defer freeProto()
	if C.openconnect_set_protocol(v, proto) != 0 {
		return errors.New("this libopenconnect has no AnyConnect support")
	}
	if s.opts.ReportedOS != "" {
		c, free := cstr(s.opts.ReportedOS)
		C.openconnect_set_reported_os(v, c)
		free()
	}
	if s.opts.ClientVersion != "" {
		c, free := cstr(s.opts.ClientVersion)
		C.openconnect_set_version_string(v, c)
		free()
	}
	if s.opts.UserAgent != "" {
		c, free := cstr(s.opts.UserAgent)
		C.openconnect_set_useragent(v, c)
		free()
	}
	if s.opts.TOTPSecret != "" {
		c, free := cstr(s.opts.TOTPSecret)
		rc := C.openconnect_set_token_mode(v, C.OC_TOKEN_MODE_TOTP, c)
		free()
		if rc != 0 {
			return errors.New("the TOTP secret wasn't accepted (expected base32, or hex with a 0x prefix)")
		}
	}
	if s.opts.DisableDTLS {
		C.openconnect_disable_dtls(v)
	}
	url, freeURL := cstr(s.opts.Server)
	defer freeURL()
	if C.openconnect_parse_url(v, url) != 0 {
		return fmt.Errorf("invalid server address %q", s.opts.Server)
	}

	s.logf(tunnel.LevelInfo, "Connecting to %s", s.opts.Server)
	if C.openconnect_obtain_cookie(v) != 0 {
		if s.ctx.Err() != nil {
			return nil // cancelled by the user
		}
		return s.withReason("login failed")
	}
	if C.openconnect_make_cstp_connection(v) != 0 {
		return s.withReason("could not open the VPN session")
	}
	info := s.readIPInfo(v)
	if !s.opts.DisableDTLS {
		if C.openconnect_setup_dtls(v, 60) != 0 {
			s.logf(tunnel.LevelInfo, "DTLS unavailable; using TLS only")
		}
	}
	script, freeScript := cstr(s.opts.ScriptPath)
	defer freeScript()
	if C.openconnect_setup_tun_device(v, script, nil) != 0 {
		return s.withReason("could not create the tunnel interface")
	}
	info.Ifname = C.GoString(C.openconnect_get_ifname(v))

	s.mu.Lock()
	s.up = true
	s.mu.Unlock()
	if s.events.Up != nil {
		s.events.Up(info)
	}

	// Reconnects (network changes, sleep) are handled inside the loop for up to 5 minutes.
	rc := C.openconnect_mainloop(v, 300, C.RECONNECT_INTERVAL_MIN)
	if s.ctx.Err() != nil {
		return nil
	}
	switch syscall.Errno(-rc) {
	case 0, syscall.EINTR, syscall.ECONNABORTED:
		return nil
	case syscall.EPERM:
		return errors.New("the gateway rejected the session (expired or logged out); connect again")
	case syscall.EPIPE:
		return errors.New("the gateway ended the session")
	case syscall.EIO:
		return s.withReason("unrecoverable network error")
	default:
		return s.withReason(fmt.Sprintf("connection lost (error %d)", -rc))
	}
}

// readIPInfo copies the settings the gateway pushed. Only call it on the session thread.
func (s *Session) readIPInfo(v *C.struct_openconnect_info) tunnel.Info {
	var ip *C.struct_oc_ip_info
	var cstp, dtls *C.struct_oc_vpn_option
	info := tunnel.Info{}
	if C.openconnect_get_ip_info(v, &ip, &cstp, &dtls) != 0 || ip == nil {
		return info
	}
	if addr, err := netip.ParseAddr(C.GoString(ip.addr)); err == nil {
		bits := 32
		if mask, err := netip.ParseAddr(C.GoString(ip.netmask)); err == nil && mask.Is4() {
			b := mask.As4()
			bits = 0
			for _, octet := range b {
				for ; octet&0x80 != 0; octet <<= 1 {
					bits++
				}
			}
		}
		info.Addresses = append(info.Addresses, netip.PrefixFrom(addr, bits))
	}
	if p, err := netip.ParsePrefix(C.GoString(ip.netmask6)); err == nil {
		info.Addresses = append(info.Addresses, p)
	} else if a, err := netip.ParseAddr(C.GoString(ip.addr6)); err == nil {
		info.Addresses = append(info.Addresses, netip.PrefixFrom(a, 128))
	}
	for i := 0; i < 3; i++ {
		if a, err := netip.ParseAddr(C.GoString(C.ocs_ip_dns(ip, C.int(i)))); err == nil {
			info.DNS = append(info.DNS, a)
		}
	}
	for _, d := range strings.FieldsFunc(C.GoString(ip.domain), func(r rune) bool { return r == ' ' || r == ',' }) {
		info.Domains = append(info.Domains, d)
	}
	for n := ip.split_dns; n != nil; n = n.next {
		if d := C.GoString(n.route); d != "" {
			info.Domains = append(info.Domains, d)
		}
	}
	gw := C.GoString(ip.gateway_addr)
	if gw == "" {
		gw = strings.Trim(C.GoString(C.openconnect_get_hostname(v)), "[]")
	}
	if a, err := netip.ParseAddr(gw); err == nil {
		info.Endpoints = append(info.Endpoints, a.Unmap())
	}
	info.MTU = int(ip.mtu)
	return info
}

// Close disconnects (or abandons a login in progress).
func (s *Session) Close() {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return
	}
	s.closed = true
	s.cancel()
	if s.vpninfo != nil && s.cmdFd >= 0 {
		C.ocs_write_cmd(s.cmdFd, 'x')
	}
}

func (s *Session) Stats() tunnel.Stats {
	s.mu.Lock()
	if s.vpninfo != nil && s.cmdFd >= 0 && s.up && !s.closed {
		C.ocs_write_cmd(s.cmdFd, 's') // the reply arrives via goOcStats
	}
	s.mu.Unlock()
	return tunnel.Stats{RxBytes: s.rx.Load(), TxBytes: s.tx.Load()}
}

// ---- callbacks from C ------------------------------------------------------------------

func session(h C.uintptr_t) *Session { return cgo.Handle(h).Value().(*Session) }

//export goOcProgress
func goOcProgress(h C.uintptr_t, level C.int, msg *C.char) {
	s := session(h)
	text := strings.TrimSpace(C.GoString(msg))
	if text == "" {
		return
	}
	lvl := tunnel.LevelDebug
	switch level {
	case C.PRG_ERR:
		lvl = tunnel.LevelError
		s.lastError = text
	case C.PRG_INFO:
		lvl = tunnel.LevelInfo
	}
	if s.events.Log != nil {
		s.events.Log(lvl, text)
	}
}

func setValue(opt *C.struct_oc_form_opt, value string) {
	c, free := cstr(value)
	C.openconnect_set_option_value(opt, c)
	free()
}

func selectChoices(sel *C.struct_oc_form_opt_select) []tunnel.Choice {
	choices := make([]tunnel.Choice, 0, int(sel.nr_choices))
	for i := 0; i < int(sel.nr_choices); i++ {
		c := C.ocs_choice(sel, C.int(i))
		label := C.GoString(c.label)
		if label == "" {
			label = C.GoString(c.name)
		}
		choices = append(choices, tunnel.Choice{Name: C.GoString(c.name), Label: label})
	}
	return choices
}

// secondAuthFlag is OC_FORM_OPT_SECOND_AUTH, which the header only exposes to
// libopenconnect itself; the library sets it on Cisco "second password" fields.
const secondAuthFlag = 0x8000

func cleanLabel(label, name string) string {
	label = strings.TrimSpace(strings.TrimSuffix(strings.TrimSpace(label), ":"))
	if label == "" {
		return name
	}
	return label
}

//export goOcAuthForm
func goOcAuthForm(h C.uintptr_t, form *C.struct_oc_auth_form) C.int {
	return C.int(session(h).processForm(form))
}

func (s *Session) processForm(form *C.struct_oc_auth_form) int {
	if s.events.Authenticating != nil {
		s.events.Authenticating()
	}

	// Pick the configured group first: switching groups makes the gateway send a new form.
	if sel := form.authgroup_opt; sel != nil && s.opts.AuthGroup != "" && !s.groupApplied {
		s.groupApplied = true
		for i, c := range selectChoices(sel) {
			if strings.EqualFold(c.Name, s.opts.AuthGroup) || strings.EqualFold(c.Label, s.opts.AuthGroup) {
				if i != int(form.authgroup_selection) {
					setValue(&sel.form, c.Name)
					return C.OC_FORM_RESULT_NEWGROUP
				}
				break
			}
		}
	}

	s.attempt++
	f := tunnel.AuthForm{
		Tunnel:  "cisco",
		Server:  s.opts.Server,
		Banner:  strings.TrimSpace(C.GoString(form.banner)),
		Message: strings.TrimSpace(C.GoString(form.message)),
		Error:   strings.TrimSpace(C.GoString(form.error)),
		AuthID:  C.GoString(form.auth_id),
		Attempt: s.attempt,
	}
	type ref struct {
		opt *C.struct_oc_form_opt
		sel *C.struct_oc_form_opt_select
		f   tunnel.Field
	}
	var refs []ref
	for o := form.opts; o != nil; o = o.next {
		if o.flags&C.OC_FORM_OPT_IGNORE != 0 {
			continue
		}
		fld := tunnel.Field{
			Name:    C.GoString(o.name),
			Label:   cleanLabel(C.GoString(o.label), C.GoString(o.name)),
			Options: []tunnel.Choice{},
		}
		fld.Secondary = o.flags&secondAuthFlag != 0
		r := ref{opt: o}
		switch C.ocs_opt_type(o) {
		case C.OC_FORM_OPT_TEXT:
			fld.Type = "text"
			fld.Value = C.GoString(C.ocs_opt_value(o))
		case C.OC_FORM_OPT_PASSWORD:
			fld.Type = "password"
		case C.OC_FORM_OPT_SELECT:
			fld.Type = "select"
			r.sel = (*C.struct_oc_form_opt_select)(unsafe.Pointer(o))
			fld.Options = selectChoices(r.sel)
			if r.sel == form.authgroup_opt {
				if i := int(form.authgroup_selection); i >= 0 && i < len(fld.Options) {
					fld.Value = fld.Options[i].Name
				}
			} else if v := C.GoString(C.ocs_opt_value(o)); v != "" {
				fld.Value = v
			}
		default:
			continue // hidden fields, and token fields libopenconnect fills itself
		}
		r.f = fld
		refs = append(refs, r)
		f.Fields = append(f.Fields, fld)
	}
	if len(f.Fields) == 0 {
		return C.OC_FORM_RESULT_OK
	}
	tunnel.MarkSecondFactor(f.Fields, f.AuthID)
	var described []string
	for _, fld := range f.Fields {
		kind := fld.Type
		if fld.Secondary {
			kind += ", second factor"
		}
		described = append(described, fmt.Sprintf("%s (%s)", fld.Name, kind))
	}
	s.logf(tunnel.LevelInfo, "Gateway asks for: %s [form %q]", strings.Join(described, ", "), f.AuthID)

	reply, err := s.prompter.AuthForm(s.ctx, f)
	if err != nil {
		s.lastError = err.Error()
		return C.OC_FORM_RESULT_CANCELLED
	}
	if reply.Cancelled {
		s.lastError = "cancelled"
		return C.OC_FORM_RESULT_CANCELLED
	}
	for _, r := range refs {
		value, ok := reply.Values[r.f.Name]
		if !ok {
			continue
		}
		if r.sel != nil {
			idx := -1
			for i, c := range r.f.Options {
				if c.Name == value {
					idx = i
				}
			}
			if idx < 0 {
				continue
			}
			setValue(r.opt, value)
			if r.sel == form.authgroup_opt && idx != int(form.authgroup_selection) {
				return C.OC_FORM_RESULT_NEWGROUP
			}
			continue
		}
		setValue(r.opt, value)
	}
	return C.OC_FORM_RESULT_OK
}

//export goOcValidateCert
func goOcValidateCert(h C.uintptr_t, reason *C.char) C.int {
	s := session(h)
	s.mu.Lock()
	v := s.vpninfo
	s.mu.Unlock()
	if v == nil {
		return 1
	}
	for _, pin := range s.opts.CertPins {
		c, free := cstr(pin)
		rc := C.openconnect_check_peer_cert_hash(v, c)
		free()
		if rc == 0 {
			return 0
		}
	}
	fingerprint := C.GoString(C.openconnect_get_peer_cert_hash(v))
	reply, err := s.prompter.ConfirmCert(s.ctx, tunnel.CertPrompt{
		Tunnel:      "cisco",
		Server:      C.GoString(C.openconnect_get_dnsname(v)),
		Reason:      strings.TrimSpace(C.GoString(reason)),
		Fingerprint: fingerprint,
	})
	if err != nil || !reply.Accept {
		s.lastError = "the server certificate was not accepted"
		return 1
	}
	s.opts.CertPins = append(s.opts.CertPins, fingerprint) // reconnects re-check it
	if reply.Remember && s.events.CertAccepted != nil {
		s.events.CertAccepted(fingerprint)
	}
	return 0
}

//export goOcOpenURL
func goOcOpenURL(h C.uintptr_t, uri *C.char) C.int {
	s := session(h)
	url := C.GoString(uri)
	s.logf(tunnel.LevelInfo, "Single sign-on: continue in your browser")
	s.prompter.OpenURL(url)
	return 0
}

//export goOcReconnected
func goOcReconnected(h C.uintptr_t) {
	s := session(h)
	s.mu.Lock()
	v := s.vpninfo
	s.mu.Unlock()
	if v == nil {
		return
	}
	info := s.readIPInfo(v)
	info.Ifname = C.GoString(C.openconnect_get_ifname(v))
	s.logf(tunnel.LevelInfo, "Reconnected to the gateway")
	if s.events.Up != nil {
		s.events.Up(info)
	}
}

//export goOcStats
func goOcStats(h C.uintptr_t, rx, tx C.uint64_t) {
	s := session(h)
	s.rx.Store(uint64(rx))
	s.tx.Store(uint64(tx))
}
