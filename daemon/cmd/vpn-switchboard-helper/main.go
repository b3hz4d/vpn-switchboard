// vpn-switchboard-helper is the privileged helper behind the VPN Switchboard app. It runs as root
// (installed as a launchd daemon) because creating tunnel interfaces, changing routes
// and setting DNS all need root.
package main

import (
	"context"
	"flag"
	"fmt"
	"os"
	"os/signal"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"

	"vpnswitchboard/internal/daemon"
)

const version = "1.4.0"

func main() {
	var (
		stateDir  = flag.String("state-dir", "/Library/Application Support/VPNSwitchboard", "where config and backups are kept")
		socket    = flag.String("socket", "/var/run/vpn-switchboard.sock", "IPC socket for the app")
		script    = flag.String("script", "/var/run/vpn-switchboard-vpnc-script", "where to install the vpnc-script for libopenconnect")
		resolvers = flag.String("resolver-dir", "/etc/resolver", "where per-domain resolver files go")
		dnsListen = flag.String("dns-listen", "127.0.0.1:53", "local DNS resolver address")
		allowUIDs = flag.String("allow-uid", "", "comma-separated user IDs allowed to control the helper (besides root)")
		simulate  = flag.Bool("simulate", false, "run without root: fake tunnels, log system changes instead of making them")
		verbose   = flag.Bool("verbose", false, "include debug messages in the log")
		cleanup   = flag.Bool("cleanup", false, "restore DNS settings and remove routes left by a previous run, then exit")
		showVer   = flag.Bool("version", false, "print the version and exit")
	)
	flag.Parse()
	if *showVer {
		fmt.Println(version)
		return
	}

	set := map[string]bool{}
	flag.Visit(func(f *flag.Flag) { set[f.Name] = true })
	if *simulate {
		home, _ := os.UserHomeDir()
		if !set["state-dir"] {
			*stateDir = filepath.Join(home, "Library", "Application Support", "VPNSwitchboard-Simulator")
		}
		if !set["socket"] {
			*socket = filepath.Join(os.TempDir(), "vpn-switchboard-sim.sock")
		}
		if !set["dns-listen"] {
			*dnsListen = "127.0.0.1:15353"
		}
		if !set["resolver-dir"] {
			*resolvers = filepath.Join(*stateDir, "resolver")
		}
	} else if os.Geteuid() != 0 {
		fmt.Fprintln(os.Stderr, "vpn-switchboard-helper must run as root. Install it from the VPN Switchboard app or with scripts/install-helper.sh, or try it with --simulate.")
		os.Exit(1)
	}

	uids := map[uint32]bool{}
	for _, s := range strings.Split(*allowUIDs, ",") {
		if s = strings.TrimSpace(s); s == "" {
			continue
		}
		n, err := strconv.ParseUint(s, 10, 32)
		if err != nil {
			fmt.Fprintf(os.Stderr, "bad --allow-uid %q\n", s)
			os.Exit(2)
		}
		uids[uint32(n)] = true
	}

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGTERM, syscall.SIGINT)
	defer stop()

	d := daemon.New(daemon.Options{
		StateDir:    *stateDir,
		SocketPath:  *socket,
		ScriptPath:  *script,
		ResolverDir: *resolvers,
		DNSListen:   *dnsListen,
		Simulate:    *simulate,
		Verbose:     *verbose,
		AllowUIDs:   uids,
		Version:     version,
	})
	if *cleanup {
		d.Cleanup()
		return
	}
	if err := d.Run(ctx); err != nil {
		fmt.Fprintln(os.Stderr, "vpn-switchboard-helper:", err)
		os.Exit(1)
	}
}
