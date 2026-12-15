// Command cnapp-agent is the CNAPP endpoint agent for Windows, macOS and Linux servers.
//
//	cnapp-agent enroll --server https://cnapp.example.com --token cne_...
//	cnapp-agent configure --server URL --token-stdin   # pending enrollment for the service (installers, MDM)
//	cnapp-agent install            # Windows service / macOS LaunchDaemon / Linux systemd unit (elevated)
//	cnapp-agent status
//	cnapp-agent inventory --print  # collect and print JSON, no network
//	cnapp-agent checkin            # one check-in + command poll now
//	cnapp-agent uninstall [--purge]
//	cnapp-agent run                # foreground loop (what the service runs)
package main

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"os"
	"os/signal"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/Amechi-demigod/CloudSecurity/endpoint-agent/internal/agent"
	"github.com/Amechi-demigod/CloudSecurity/endpoint-agent/internal/collect"
	"github.com/Amechi-demigod/CloudSecurity/endpoint-agent/internal/logx"
	"github.com/Amechi-demigod/CloudSecurity/endpoint-agent/internal/lostmode"
	"github.com/Amechi-demigod/CloudSecurity/endpoint-agent/internal/remote/helper"
	"github.com/Amechi-demigod/CloudSecurity/endpoint-agent/internal/scripts"
	"github.com/Amechi-demigod/CloudSecurity/endpoint-agent/internal/service"
	"github.com/Amechi-demigod/CloudSecurity/endpoint-agent/internal/signin"
	"github.com/Amechi-demigod/CloudSecurity/endpoint-agent/internal/state"
	"github.com/Amechi-demigod/CloudSecurity/endpoint-agent/internal/update"
	"github.com/Amechi-demigod/CloudSecurity/endpoint-agent/internal/version"
	"github.com/Amechi-demigod/CloudSecurity/endpoint-agent/internal/wipe"
)

const usage = `cnapp-agent %s - CNAPP endpoint agent (inventory, posture, allow-listed remote actions)

Usage:
  cnapp-agent enroll --server URL (--token TOKEN | --token-stdin) [--insecure-dev] [--ca-file PEM]
  cnapp-agent configure --server URL (--token TOKEN | --token-stdin) [--ca-file PEM | --ca-b64 B64]
  cnapp-agent configure --from-file enroll.json   (the MSI also passes --preset)
  cnapp-agent configure ... --reenroll            an already enrolled device normally keeps its enrollment; with
                                      --reenroll (MSI: CNAPP_REENROLL=1) a different server replaces it on the
                                      next service start (new identity; the old credential is removed after
                                      the new enrollment succeeded)
  cnapp-agent configure --allow-wipe=1|0          opt this device in to / out of remote wipe (Windows; MSI
                                      property CNAPP_ALLOW_WIPE). Stored in the protected local policy;
                                      the CNAPP server cannot change it
                                      store a pending enrollment (protected enroll.json); the service
                                      enrolls with it on start, then deletes the token (used by the
                                      MSI / pkg installers and MDM scripts; no-op if already enrolled)
  cnapp-agent install [--wait-for-enrollment]
                                      register and start the OS service (run elevated; on Linux: the systemd
                                      unit, see the .deb / .rpm packages); without
                                      enrollment or a pending config it needs --wait-for-enrollment
  cnapp-agent uninstall [--purge]     stop and remove the service (--purge also deletes credentials and logs)
  cnapp-agent purge                   delete credentials, pending enrollment and logs (service untouched)
  cnapp-agent status                  show enrollment state (never prints the secret)
  cnapp-agent inventory --print       collect inventory/posture and print JSON (no network)
  cnapp-agent checkin                 run one check-in and command poll now
  cnapp-agent run                     run in the foreground (used by the service)
  cnapp-agent version
  cnapp-agent systemd-unit            print the systemd unit file of the Linux packages (used to build the .deb / .rpm)
  cnapp-agent update-keys             list the release-signing keys this build trusts for self-update
  cnapp-agent script-keys             list the script-signing keys this build trusts for approved scripts
  cnapp-agent wipe-readiness          print the remote-wipe readiness JSON (run as SYSTEM: WinRE, MDM_RemoteWipe)

Remote sessions (Windows): the service starts "cnapp-agent remote-helper" in the signed-in user's
session itself (consent prompt, indicator, capture); it only talks to the service's pipes.

Self-update: the service installs agent releases the CNAPP server offers, but only
if their manifest is signed by a release key compiled into this binary (see
docs/AGENT_UPDATES.md); a failed update is rolled back automatically.

--ca-file PEM (or env CNAPP_CA_FILE) trusts a private/internal CA (e.g. an on-prem server's
              CA) in addition to the system store; it is copied next to the credentials.

Common flags: --home DIR  keep state and logs under DIR instead of the system location
              (also CNAPP_AGENT_HOME; for testing)
`

func main() {
	if e2eBrokenBuild && len(os.Args) > 1 && os.Args[1] != "version" {
		fmt.Fprintln(os.Stderr, "this is a deliberately broken e2e test build: exiting")
		os.Exit(1)
	}
	if service.IsService() {
		os.Exit(runService())
	}
	if len(os.Args) < 2 {
		fmt.Fprintf(os.Stderr, usage, version.Version)
		os.Exit(2)
	}
	cmd, args := os.Args[1], os.Args[2:]
	var err error
	switch cmd {
	case "enroll":
		err = cmdEnroll(args)
	case "configure":
		err = cmdConfigure(args)
	case "purge":
		err = cmdPurge(args)
	case "service-recovery": // used by the MSI (Windows): restart-on-failure actions
		err = service.ConfigureRecovery()
	case "install":
		err = cmdInstall(args)
	case "uninstall":
		err = cmdUninstall(args)
	case "status":
		err = cmdStatus(args)
	case "inventory":
		err = cmdInventory(args)
	case "checkin":
		err = cmdCheckin(args)
	case "run":
		err = cmdRun(args)
	case "version", "--version", "-v":
		fmt.Println(version.Version)
	case "systemd-unit": // build tooling: the unit the .deb / .rpm ship (internal/service/unit.go)
		fmt.Print(service.SystemdUnit(service.PackageBinaryPath, []string{"run"}))
	case "update-keys":
		err = cmdUpdateKeys()
	case "script-keys":
		err = cmdScriptKeys()
	case "wipe-readiness":
		err = cmdWipeReadiness(args)
	case "update-watchdog": // started detached by the service during a self-update
		err = cmdUpdateWatchdog(args)
	case "remote-helper": // started by the service in the user's session (remote sessions)
		os.Exit(cmdRemoteHelper(args))
	case "help", "--help", "-h":
		fmt.Printf(usage, version.Version)
	default:
		fmt.Fprintf(os.Stderr, "unknown command %q\n\n"+usage, cmd, version.Version)
		os.Exit(2)
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, "error:", err)
		os.Exit(1)
	}
}

func flags(name string) (*flag.FlagSet, *string) {
	fs := flag.NewFlagSet(name, flag.ExitOnError)
	home := fs.String("home", "", "directory for state and logs (testing; default: system location)")
	return fs, home
}

func quietLogs() { _, _ = logx.Setup("", true, slog.LevelWarn) }

func cmdEnroll(args []string) error {
	fs, home := flags("enroll")
	server := fs.String("server", "", "CNAPP server URL, e.g. https://cnapp.example.com")
	token := fs.String("token", "", "enrollment token (or use --token-stdin / CNAPP_ENROLL_TOKEN)")
	tokenStdin := fs.Bool("token-stdin", false, "read the enrollment token from stdin")
	insecure := fs.Bool("insecure-dev", false, "allow plain http:// (local testing only, never in production)")
	caFile := fs.String("ca-file", os.Getenv("CNAPP_CA_FILE"),
		"PEM CA certificate(s) of a private/internal CA to trust in addition to the system store "+
			"(env CNAPP_CA_FILE); a copy is kept with the agent's credentials")
	_ = fs.Parse(args)
	quietLogs()
	tok, err := readToken(*token, *tokenStdin)
	if err != nil {
		return err
	}
	if *server == "" || tok == "" {
		return errors.New("--server and an enrollment token are required")
	}
	if *insecure {
		fmt.Fprintln(os.Stderr, "WARNING: --insecure-dev allows unencrypted http; use only for local testing")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
	defer cancel()
	p := state.Resolve(*home)
	resp, err := agent.Enroll(ctx, p, agent.EnrollOptions{Server: *server, Token: tok, InsecureDev: *insecure, CAFile: *caFile})
	if err != nil {
		return err
	}
	verb := "Enrolled"
	if resp.Reenrolled {
		verb = "Re-enrolled"
	}
	fmt.Printf("%s as device %s. Credentials saved to %s\n", verb, resp.DeviceID, p.StateFile())
	fmt.Println("Next: run `cnapp-agent install` (elevated) to start the service, or `cnapp-agent checkin` to report now.")
	return nil
}

func readToken(token string, fromStdin bool) (string, error) {
	tok := token
	if fromStdin {
		line, err := bufio.NewReader(os.Stdin).ReadString('\n')
		if err != nil && !errors.Is(err, io.EOF) {
			return "", err
		}
		tok = line
	}
	if tok == "" {
		tok = os.Getenv("CNAPP_ENROLL_TOKEN")
	}
	return strings.TrimSpace(tok), nil
}

// cmdConfigure stores a pending enrollment for the service (installers, MDM).
func cmdConfigure(args []string) error {
	fs, home := flags("configure")
	server := fs.String("server", "", "CNAPP server URL (https://...)")
	token := fs.String("token", "", "enrollment token (or --token-stdin / CNAPP_ENROLL_TOKEN)")
	tokenStdin := fs.Bool("token-stdin", false, "read the enrollment token from stdin")
	caFile := fs.String("ca-file", "", "PEM CA certificate(s) of a private CA (optional)")
	caB64 := fs.String("ca-b64", "", "base64 of the PEM (or DER) CA certificate (optional; MSI property CNAPP_CA_B64)")
	fromFile := fs.String("from-file", "", "read server, token and CA from an enroll.json document")
	preset := fs.String("preset", "", "MSI property CNAPP_PRESET (set by a pre-configured download; used by the MSI)")
	allowWipe := fs.String("allow-wipe", "", "1 or 0: opt this device in to / out of remote wipe (MSI property "+
		"CNAPP_ALLOW_WIPE; empty = keep the current setting)")
	var reenroll boolish
	fs.Var(&reenroll, "reenroll", "move an already enrolled device to this (different) server: it gets a new identity there "+
		"on the next service start and the old credential is removed once that succeeds (MSI property CNAPP_REENROLL=1)")
	_ = fs.Parse(args)
	quietLogs()
	p := state.Resolve(*home)
	var cfg *state.EnrollConfig
	wipeSetting, err := state.ParseBoolSetting(*allowWipe)
	if err != nil {
		return fmt.Errorf("--allow-wipe: %w", err)
	}
	if wipeSetting != nil {
		if err := setWipePolicy(p, *wipeSetting, "configure --allow-wipe"); err != nil {
			return err
		}
	}
	tok, err := readToken(*token, *tokenStdin)
	if err != nil {
		return err
	}
	if wipeSetting != nil && *server == "" && tok == "" && *fromFile == "" && !isFlagSet(fs, "preset") {
		return nil // only the wipe opt-in was changed
	}
	// The MSI passes every source; explicit CNAPP_SERVER/CNAPP_TOKEN properties win over
	// the preset, and with neither (generic MSI, no properties) there is nothing to do.
	msiMode := isFlagSet(fs, "preset")
	if msiMode && *fromFile == "" && tok == "" {
		if cfg, err = state.DecodePreset(*preset); err != nil {
			return err
		}
		if cfg == nil {
			fmt.Println("No enrollment configuration given (generic MSI without CNAPP_SERVER/CNAPP_TOKEN): " +
				"the service waits for `cnapp-agent configure` or `cnapp-agent enroll`.")
			return nil
		}
	} else if *fromFile != "" {
		b, err := os.ReadFile(*fromFile)
		if err != nil {
			return err
		}
		if cfg, err = state.ParseEnrollConfig(b); err != nil {
			return fmt.Errorf("%s: %w", *fromFile, err)
		}
	} else {
		cfg = &state.EnrollConfig{ServerURL: *server, Token: tok}
		switch {
		case *caFile != "":
			b, err := os.ReadFile(*caFile)
			if err != nil {
				return fmt.Errorf("reading CA file: %w", err)
			}
			cfg.CAPEM = string(b)
		case strings.TrimSpace(*caB64) != "":
			if cfg.CAPEM, err = state.DecodeCAB64(*caB64); err != nil {
				return err
			}
		}
	}
	if cfg.AllowWipe && wipeSetting == nil {
		if err := setWipePolicy(p, true, "installer preset (Allow remote wipe)"); err != nil {
			return err
		}
	}
	if st, err := state.Load(p); err == nil {
		return configureEnrolled(p, st, cfg, bool(reenroll))
	}
	if err := state.SaveEnrollConfig(p, cfg); err != nil {
		return err
	}
	fmt.Printf("Enrollment config for %s saved to %s; the service enrolls with it on start.\n", cfg.ServerURL, p.EnrollFile())
	return nil
}

// boolish is a bool flag that also accepts an empty value (an unset MSI
// property: --reenroll="") as false.
type boolish bool

func (b *boolish) String() string   { return strconv.FormatBool(bool(*b)) }
func (b *boolish) IsBoolFlag() bool { return true }
func (b *boolish) Set(v string) error {
	switch strings.ToLower(strings.TrimSpace(v)) {
	case "", "0", "false", "no":
		*b = false
	case "1", "true", "yes":
		*b = true
	default:
		return fmt.Errorf("%q is not 1, 0, true or false", v)
	}
	return nil
}

// configureEnrolled handles `configure` on a device that is already enrolled.
// It never fails the installer: a kept enrollment is explained, not an error.
func configureEnrolled(p state.Paths, st *state.State, cfg *state.EnrollConfig, reenroll bool) error {
	// The installer log gets the message on stdout; the agent log gets it too.
	if closer, err := logx.Setup(p.LogFile(), false, slog.LevelInfo); err == nil {
		// Reset the logger first, then release the file (Windows cannot delete an open file).
		defer func() { quietLogs(); _ = closer.Close() }()
	} else {
		defer quietLogs()
	}
	if state.SameServer(cfg.ServerURL, st.ServerURL) {
		fmt.Printf("Already enrolled as device %s with %s: enrollment config not written "+
			"(use `cnapp-agent enroll` to re-enroll).\n", st.DeviceID, st.ServerURL)
		return nil
	}
	if !reenroll && !cfg.Reenroll {
		fmt.Println(agent.NoteIgnoredEnrollment(p, st, cfg.ServerURL))
		fmt.Println("Or install again with --reenroll (MSI: CNAPP_REENROLL=1; MDM: configure --from-file enroll.json --reenroll).")
		return nil
	}
	cfg.Reenroll = true
	if err := state.SaveEnrollConfig(p, cfg); err != nil {
		return err
	}
	state.ClearIgnored(p)
	msg := fmt.Sprintf("Re-enroll requested: this device is enrolled with %s (device %s); the service moves it to %s "+
		"the next time it starts (new device identity there; the old credential is removed only after that succeeds).",
		st.ServerURL, st.DeviceID, cfg.ServerURL)
	slog.Info(msg)
	fmt.Println(msg)
	return nil
}

func isFlagSet(fs *flag.FlagSet, name string) bool {
	set := false
	fs.Visit(func(f *flag.Flag) { set = set || f.Name == name })
	return set
}

// setWipePolicy records the local remote-wipe opt-in (policy.json).
func setWipePolicy(p state.Paths, allow bool, source string) error {
	pol, err := state.LoadPolicy(p)
	if err != nil {
		pol = state.Policy{}
	}
	pol.AllowWipe, pol.UpdatedAt, pol.Source = allow, time.Now().UTC(), source
	if err := state.SavePolicy(p, pol); err != nil {
		return fmt.Errorf("saving the local policy: %w", err)
	}
	if allow {
		fmt.Println("Remote wipe ENABLED for this device: after a two-person approval in the console, an admin can " +
			"reset this device (Windows only).")
		if runtime.GOOS != "windows" {
			fmt.Println("Note: remote wipe is only supported on Windows; the setting has no effect here.")
		}
	} else {
		fmt.Println("Remote wipe disabled for this device.")
	}
	return nil
}

func purge(p state.Paths) error {
	// Leave no lost-mode message behind: restore the previous sign-in notice first.
	if out, err := lostmode.New(p, nil).Disable(context.Background()); err != nil {
		fmt.Fprintln(os.Stderr, "warning: could not restore the pre-lost-mode settings:", err)
	} else if !strings.Contains(out, "not active") {
		fmt.Println(out)
	}
	// An uninstall must never leave a device unable to sign in: restore sign-in (if suspended) too.
	if out, err := signin.New(p).Restore(context.Background()); err != nil {
		fmt.Fprintln(os.Stderr, "warning: could not restore sign-in before uninstall:", err)
	} else if !strings.Contains(out, "not suspended") {
		fmt.Println(out)
	}
	if err := state.Remove(p); err != nil {
		return err
	}
	_ = os.RemoveAll(p.LogDir)
	_ = os.Remove(p.StateDir)
	return nil
}

func cmdPurge(args []string) error {
	fs, home := flags("purge")
	_ = fs.Parse(args)
	quietLogs()
	if err := purge(state.Resolve(*home)); err != nil {
		return err
	}
	fmt.Println("Credentials, pending enrollment and logs deleted.")
	return nil
}

func cmdInstall(args []string) error {
	fs, home := flags("install")
	wait := fs.Bool("wait-for-enrollment", false,
		"install even if not enrolled and no enrollment config is present (the service waits for one)")
	_ = fs.Parse(args)
	quietLogs()
	p := state.Resolve(*home)
	if _, err := state.Load(p); err != nil {
		if _, cerr := state.LoadEnrollConfig(p); cerr != nil && !*wait {
			return fmt.Errorf("%w; enroll (or `cnapp-agent configure`) before installing the service, "+
				"or pass --wait-for-enrollment", err)
		}
	}
	if err := service.Install(service.Options{Home: *home}); err != nil {
		return err
	}
	fmt.Println("Service installed and started.")
	return nil
}

func cmdUninstall(args []string) error {
	fs, home := flags("uninstall")
	purgeAll := fs.Bool("purge", false, "also delete the device credential and agent logs")
	_ = fs.Parse(args)
	quietLogs()
	if err := service.Uninstall(); err != nil {
		return err
	}
	if *purgeAll {
		if err := purge(state.Resolve(*home)); err != nil {
			return err
		}
		fmt.Println("Service removed; credentials and logs deleted. Revoke or delete the device in the CNAPP console as well.")
		return nil
	}
	fmt.Println("Service removed. The device credential was kept (use --purge to delete it).")
	return nil
}

func cmdStatus(args []string) error {
	fs, home := flags("status")
	_ = fs.Parse(args)
	p := state.Resolve(*home)
	st, err := state.Load(p)
	if errors.Is(err, state.ErrNotEnrolled) {
		cfg, cerr := state.LoadEnrollConfig(p)
		if cerr != nil {
			return err
		}
		out := map[string]any{"agent_version": version.Version, "enrolled": false, "log_file": p.LogFile(),
			"pending_enrollment": map[string]any{"server_url": cfg.ServerURL, "config_file": p.EnrollFile(),
				"private_ca": cfg.CAPEM != ""}}
		b, _ := json.MarshalIndent(out, "", "  ")
		fmt.Println(string(b))
		return nil
	}
	if err != nil {
		return err
	}
	pol, perr := state.LoadPolicy(p)
	policy := map[string]any{"allow_wipe": pol.AllowWipe, "source": pol.Source}
	if perr != nil {
		policy["error"] = perr.Error()
	}
	out := map[string]any{"enrolled": true, "agent_version": version.Version, "state_file": p.StateFile(), "log_file": p.LogFile(),
		"state": st.Redacted(), "update": update.LoadFile(p), "policy": policy,
		"lost_mode": lostmode.New(p, nil).Status(), "signin": signin.New(p).Status()}
	if ig := state.LoadIgnored(p); ig != nil {
		out["last_ignored_enrollment"] = ig // the server it was for, when and why; never a token
	}
	if st.ServerCompat != nil {
		out["server_compat"] = st.ServerCompat // the server is older than this agent
	}
	b, _ := json.MarshalIndent(out, "", "  ")
	fmt.Println(string(b))
	return nil
}

func cmdInventory(args []string) error {
	fs, _ := flags("inventory")
	print := fs.Bool("print", false, "print the collected JSON report to stdout")
	noSoftware := fs.Bool("no-software", false, "skip the installed-software list")
	_ = fs.Parse(args)
	quietLogs()
	if !*print {
		return errors.New("use --print (inventory never sends anything)")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Minute)
	defer cancel()
	r := collect.Collect(ctx, collect.Options{Software: !*noSoftware})
	enc := json.NewEncoder(os.Stdout)
	enc.SetIndent("", "  ")
	return enc.Encode(r)
}

// enrolledAgent waits for (auto-)enrollment if needed, then loads the agent.
func enrolledAgent(ctx context.Context, home string) (*agent.Agent, error) {
	p := state.Resolve(home)
	if !p.Custom {
		// Re-assert the protected ACL / mode of the system state directory.
		if err := state.SecureDir(p.StateDir); err != nil {
			slog.Warn("could not secure the state directory", "dir", p.StateDir, "err", err)
		}
	}
	st, err := state.Load(p)
	switch {
	case err == nil:
		agent.ApplyEnrollConfig(ctx, p, st)
	case errors.Is(err, state.ErrNotEnrolled):
		if err := agent.AutoEnroll(ctx, p); err != nil {
			return nil, err
		}
	default:
		return nil, err
	}
	return load(home)
}

func load(home string) (*agent.Agent, error) {
	a, err := agent.Load(state.Resolve(home))
	if err != nil {
		return nil, err
	}
	a.Restart = restart
	return a, nil
}

func restart() {
	slog.Info("restart requested; exiting so the service manager restarts the agent")
	os.Exit(3)
}

// newUpdater builds the self-updater for the running binary.
func newUpdater(home string, t update.Transport) (*update.Updater, error) {
	keys, err := update.BuiltinKeys()
	if err != nil {
		return nil, err
	}
	exe, err := os.Executable()
	if err != nil {
		return nil, err
	}
	if resolved, err := filepath.EvalSymlinks(exe); err == nil {
		exe = resolved
	}
	var wargs []string
	if home != "" {
		wargs = []string{"--home", home}
	}
	return &update.Updater{Keys: keys, Current: version.Version, GOOS: runtime.GOOS, GOARCH: runtime.GOARCH,
		BinaryPath: exe, Paths: state.Resolve(home), Transport: t, Platform: update.OSPlatform{},
		WatchdogArgs: wargs}, nil
}

// startUpdates runs the update start-up hook and enables self-update when the
// OS service manager runs the agent (it is what starts the new binary).
func startUpdates(home string, a *agent.Agent) {
	if !service.ManagedByServiceManager() {
		slog.Info("self-update disabled: not running under the service manager")
		return
	}
	u, err := newUpdater(home, a.UpdateTransport())
	if err != nil {
		slog.Error("self-update disabled", "err", err)
		return
	}
	if u.OnStart() {
		restart()
	}
	if len(u.Keys) == 0 {
		slog.Warn("self-update disabled: this build trusts no release-signing keys")
		return
	}
	a.Updater = u
}

// signinOnStart detects a suspend-sign-in that was half-applied or
// half-restored when the agent last exited and finishes or rolls it back.
// Unlike startUpdates, this never needs the process to restart: the agent
// binary itself doesn't change here.
func signinOnStart(home string, a *agent.Agent) {
	if a.Signin == nil {
		return
	}
	if a.Signin.OnStart(context.Background()) {
		slog.Info("suspend sign-in: resolved an interrupted operation at startup")
	}
}

func cmdUpdateKeys() error {
	keys, err := update.BuiltinKeys()
	if err != nil {
		return err
	}
	if len(keys) == 0 {
		fmt.Println("This build trusts no release-signing keys: self-update is disabled.")
		return nil
	}
	for _, k := range keys {
		fmt.Println(k.ID)
	}
	return nil
}

func cmdScriptKeys() error {
	keys, err := scripts.BuiltinKeys()
	if err != nil {
		return err
	}
	if len(keys) == 0 {
		fmt.Println("This build trusts no script-signing keys: approved scripts are disabled.")
		return nil
	}
	for _, k := range keys {
		fmt.Println(k.ID)
	}
	return nil
}

// cmdWipeReadiness prints what the agent reports about remote wipe (CI runs it
// as SYSTEM on windows-latest to check that MDM_RemoteWipe and its methods
// exist, without calling them).
func cmdWipeReadiness(args []string) error {
	fs, home := flags("wipe-readiness")
	_ = fs.Parse(args)
	quietLogs()
	pol, _ := state.LoadPolicy(state.Resolve(*home))
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
	defer cancel()
	r := wipe.Probe(ctx, pol.AllowWipe)
	b, _ := json.MarshalIndent(r, "", "  ")
	fmt.Println(string(b))
	return nil
}

// cmdUpdateWatchdog rolls a self-update back if the new binary does not check
// in successfully in time. It runs from the previous binary (the backup).
func cmdUpdateWatchdog(args []string) error {
	fs, home := flags("update-watchdog")
	_ = fs.Parse(args)
	p := state.Resolve(*home)
	if closer, err := logx.Setup(p.LogFile(), false, slog.LevelInfo); err == nil {
		defer closer.Close()
	}
	slog.Info("update watchdog started", "pid", os.Getpid(), "version", version.Version)
	u := &update.Updater{Current: version.Version, Paths: p, Platform: update.OSPlatform{}}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Hour)
	defer cancel()
	err := u.Watchdog(ctx, 2*time.Second)
	if err != nil {
		slog.Error("update watchdog failed", "err", err)
	}
	return err
}

func cmdCheckin(args []string) error {
	fs, home := flags("checkin")
	_ = fs.Parse(args)
	// Log to the agent log as well (so collect_logs bundles include manual runs); console only if not writable.
	if closer, err := logx.Setup(state.Resolve(*home).LogFile(), true, slog.LevelInfo); err == nil {
		defer closer.Close()
	} else {
		_, _ = logx.Setup("", true, slog.LevelInfo)
	}
	a, err := load(*home)
	if err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Minute)
	defer cancel()
	if err := a.CheckIn(ctx); err != nil {
		return fmt.Errorf("check-in: %w", err)
	}
	if err := a.PollCommands(ctx); err != nil {
		return fmt.Errorf("command poll: %w", err)
	}
	if a.Remote != nil && a.Remote.Busy() {
		// The session runs in this process: exiting now would end it.
		fmt.Println("A remote session started; waiting until it ends.")
		a.Remote.Wait()
	}
	if a.DirectorySyncBusy() {
		// The sync runs in this process: exiting now would cancel it.
		fmt.Println("A directory sync started; waiting until it finishes.")
		a.WaitDirectorySync(6 * time.Hour)
	}
	fmt.Println("Check-in and command poll completed.")
	return nil
}

func runLoop(home string, console bool) error {
	p := state.Resolve(home)
	closer, err := logx.Setup(p.LogFile(), console, slog.LevelInfo)
	if err != nil {
		return fmt.Errorf("opening log file: %w", err)
	}
	defer closer.Close()
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	a, err := enrolledAgent(ctx, home)
	if err != nil {
		if ctx.Err() != nil {
			return nil
		}
		slog.Error("cannot start", "err", err)
		return err
	}
	startUpdates(home, a)
	signinOnStart(home, a)
	return a.Run(ctx)
}

func cmdRun(args []string) error {
	fs, home := flags("run")
	_ = fs.Parse(args)
	return runLoop(*home, true)
}

// runService is the Windows service entry point (args come from the service config).
func runService() int {
	home := ""
	for i, a := range os.Args {
		if a == "--home" && i+1 < len(os.Args) {
			home = os.Args[i+1]
		}
	}
	err := service.RunService(func(ctx context.Context) error {
		p := state.Resolve(home)
		closer, err := logx.Setup(p.LogFile(), false, slog.LevelInfo)
		if err != nil {
			return err
		}
		defer closer.Close()
		a, err := enrolledAgent(ctx, home)
		if err != nil {
			if ctx.Err() != nil {
				return nil
			}
			slog.Error("cannot start", "err", err)
			return err
		}
		startUpdates(home, a)
		signinOnStart(home, a)
		return a.Run(ctx)
	})
	if err != nil {
		return 1
	}
	return 0
}

// cmdRemoteHelper is the remote-session helper (internal/remote/helper). It is
// only useful when started by the service, which passes the parameters over
// a SYSTEM-owned pipe, not on the command line.
func cmdRemoteHelper(args []string) int {
	fs := flag.NewFlagSet("remote-helper", flag.ExitOnError)
	pipe := fs.String("pipe", "", "pipe name (set by the service)")
	_ = fs.Parse(args)
	return helper.Run(*pipe)
}
