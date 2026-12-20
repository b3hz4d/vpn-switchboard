// Package sim provides a fake Cisco session so the daemon and the app can be
// exercised without root, a VPN server or network changes (vpn-switchboard-helper --simulate).
package sim

import (
	"context"
	"errors"
	"net/netip"
	"strings"
	"sync"
	"time"

	"vpnswitchboard/internal/tunnel"
)

type Session struct {
	cancel    context.CancelFunc
	closeOnce sync.Once
	started   time.Time
}

func (s *Session) Close() { s.closeOnce.Do(s.cancel) }

func (s *Session) Stats() tunnel.Stats {
	secs := uint64(time.Since(s.started).Seconds())
	return tunnel.Stats{RxBytes: secs * 48_000, TxBytes: secs * 9_000, LastHandshake: time.Now().Add(-20 * time.Second)}
}

// Cisco imitates a gateway with a group list, password and Duo-style second factor.
func Cisco(server, group string, p tunnel.Prompter, ev tunnel.Events) *Session {
	ctx, cancel := context.WithCancel(context.Background())
	s := &Session{cancel: cancel, started: time.Now()}
	go func() {
		err := runCisco(ctx, server, group, p, ev)
		if ctx.Err() != nil {
			err = nil
		}
		ev.Down(err)
	}()
	return s
}

func runCisco(ctx context.Context, server, group string, p tunnel.Prompter, ev tunnel.Events) error {
	ev.Log(tunnel.LevelInfo, "[simulate] Connecting to "+server)
	ev.Authenticating()
	if group == "" {
		group = "Employees"
	}
	// Like a gateway with RADIUS two-factor (privacyIDEA): username and password first,
	// then a separate "Answer" challenge whose field is also named "password".
	main := tunnel.AuthForm{
		Tunnel:  "cisco",
		Server:  server,
		Banner:  "Authorized users only. Activity may be monitored.",
		Message: "Please enter your username and password.",
		AuthID:  "main",
		Fields: []tunnel.Field{
			{Name: "group_list", Label: "Group", Type: "select", Value: group, Options: []tunnel.Choice{{Name: group, Label: group}, {Name: "Contractors", Label: "Contractors"}}},
			{Name: "username", Label: "Username", Type: "text", Options: []tunnel.Choice{}},
			{Name: "password", Label: "Password", Type: "password", Options: []tunnel.Choice{}},
		},
	}
	challenge := tunnel.AuthForm{
		Tunnel:  "cisco",
		Server:  server,
		Message: "Please enter the second password via privacyIDEA:",
		AuthID:  "challenge",
		Fields:  []tunnel.Field{{Name: "password", Label: "Answer", Type: "password", Options: []tunnel.Choice{}}},
	}
	tunnel.MarkSecondFactor(main.Fields, main.AuthID)
	tunnel.MarkSecondFactor(challenge.Fields, challenge.AuthID)

	attempt := 0
	ask := func(f tunnel.AuthForm) (tunnel.AuthReply, error) {
		attempt++
		f.Attempt = attempt
		reply, err := p.AuthForm(ctx, f)
		if err == nil && reply.Cancelled {
			err = errors.New("login failed: cancelled")
		}
		return reply, err
	}
	for {
		reply, err := ask(main)
		if err != nil {
			return err
		}
		if reply.Values["password"] == "" || reply.Values["username"] == "" {
			main.Error = "Login failed. Enter your username and password."
			continue
		}
		answer, err := ask(challenge)
		if err != nil {
			return err
		}
		code := strings.TrimSpace(answer.Values["password"])
		if code == "" || code == "000000" || code == reply.Values["password"] {
			main.Error = "Login failed."
			continue
		}
		{
			ev.Up(tunnel.Info{
				Ifname:    "utun98",
				Addresses: []netip.Prefix{netip.MustParsePrefix("10.70.5.17/24")},
				DNS:       []netip.Addr{netip.MustParseAddr("10.0.0.53"), netip.MustParseAddr("10.0.0.54")},
				Domains:   []string{"corp.example.com"},
				Endpoints: []netip.Addr{netip.MustParseAddr("198.51.100.10")},
				MTU:       1300,
			})
			<-ctx.Done()
			return nil
		}
	}
}

// Tunnel imitates a WireGuard or OpenVPN connection: it comes up on a made-up interface
// with the settings it's given. With askLogin it first asks for a user name and password,
// like an OpenVPN config with auth-user-pass.
func Tunnel(info tunnel.Info, askLogin bool, user string, p tunnel.Prompter, ev tunnel.Events) *Session {
	ctx, cancel := context.WithCancel(context.Background())
	s := &Session{cancel: cancel, started: time.Now()}
	go func() {
		err := func() error {
			if askLogin {
				if ev.Authenticating != nil {
					ev.Authenticating()
				}
				for attempt := 1; ; attempt++ {
					form := tunnel.AuthForm{Server: info.Name, Message: "Sign in to " + info.Name + ".", AuthID: "openvpn", Attempt: attempt,
						Fields: []tunnel.Field{{Name: "username", Label: "User name", Type: "text", Value: user}, {Name: "password", Label: "Password", Type: "password"}}}
					if attempt > 1 {
						form.Error = "The server rejected the user name or password"
					}
					reply, err := p.AuthForm(ctx, form)
					if err != nil {
						return err
					}
					if reply.Cancelled {
						return errors.New("sign-in cancelled")
					}
					if reply.Values["password"] != "" && reply.Values["password"] != "wrong" {
						break
					}
				}
			}
			select {
			case <-ctx.Done():
				return nil
			case <-time.After(700 * time.Millisecond):
			}
			if ev.Up != nil {
				ev.Up(info)
			}
			<-ctx.Done()
			return nil
		}()
		if ev.Down != nil {
			ev.Down(err)
		}
	}()
	return s
}
