// Package agent runs the check-in / command-poll loop.
package agent

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"math/rand/v2"
	"runtime"
	"sync"
	"sync/atomic"
	"time"

	"github.com/Amechi-demigod/CloudSecurity/endpoint-agent/internal/actions"
	"github.com/Amechi-demigod/CloudSecurity/endpoint-agent/internal/backoff"
	"github.com/Amechi-demigod/CloudSecurity/endpoint-agent/internal/client"
	"github.com/Amechi-demigod/CloudSecurity/endpoint-agent/internal/collect"
	"github.com/Amechi-demigod/CloudSecurity/endpoint-agent/internal/commands"
	"github.com/Amechi-demigod/CloudSecurity/endpoint-agent/internal/directory"
	"github.com/Amechi-demigod/CloudSecurity/endpoint-agent/internal/lostmode"
	"github.com/Amechi-demigod/CloudSecurity/endpoint-agent/internal/model"
	"github.com/Amechi-demigod/CloudSecurity/endpoint-agent/internal/remote"
	"github.com/Amechi-demigod/CloudSecurity/endpoint-agent/internal/scripts"
	"github.com/Amechi-demigod/CloudSecurity/endpoint-agent/internal/signin"
	"github.com/Amechi-demigod/CloudSecurity/endpoint-agent/internal/state"
	"github.com/Amechi-demigod/CloudSecurity/endpoint-agent/internal/update"
	"github.com/Amechi-demigod/CloudSecurity/endpoint-agent/internal/wipe"
)

// wipeProbeTTL: how long the (slow-ish) wipe readiness probe result is reused.
const wipeProbeTTL = time.Hour

const (
	defaultInterval    = 15 * time.Minute
	defaultCommandPoll = 60 * time.Second
	// After the server rejects the credential (revoked / re-enrolled elsewhere)
	// the agent keeps running but only retries hourly, until it is re-enrolled.
	unauthorizedRetry = time.Hour
)

// Agent is an enrolled agent.
type Agent struct {
	Paths   state.Paths
	Restart func() // called after restart_agent has been reported

	mu     sync.Mutex
	st     *state.State
	client *client.Client
	skew   time.Duration // server time - local time
	policy backoff.Policy
	// Collect is replaceable in tests.
	Collect func(ctx context.Context, o collect.Options) *model.Report
	Lock    func(ctx context.Context) (string, error)

	// Updater applies signed self-updates (nil: self-update disabled, e.g. not
	// running under the service manager).
	Updater    *update.Updater
	offer      *update.Offer
	nextUpdate time.Time

	// Lost mode, remote wipe, approved scripts and suspend-sign-in (replaceable in tests).
	LostMode     *lostmode.Manager
	WipeProbe    func(ctx context.Context, optIn bool) wipe.Readiness
	WipeExec     wipe.Executor
	GOOS         string
	ScriptKeys   []update.TrustedKey
	ScriptRunner scripts.Runner
	Signin       *signin.Manager
	// Remote runs attended remote sessions (nil: not available).
	Remote *remote.Controller
	// Actions runs the built-in endpoint actions (services, uninstall, USB
	// storage) and reports the services inventory and USB state (nil: not available).
	Actions *actions.Manager
	// DirectoryConnect connects to the directory for directory_sync
	// (nil: the real LDAP backend; replaced in tests).
	DirectoryConnect     directory.Connector
	directoryRetryDelays []time.Duration
	dirRunning           atomic.Bool
	dirWG                sync.WaitGroup
	// OSUpdateScan runs one Windows Update search (nil: osupdates.Scan;
	// replaced in tests); osUpd* track the background search and its schedule.
	OSUpdateScan        func(ctx context.Context) (model.OSUpdateReport, error)
	osUpdRunning        atomic.Bool
	osUpdWG             sync.WaitGroup
	nextOSUpdateScan    time.Time
	osUpdateRetryDelays []time.Duration
	// baseCtx is Run's context: background work (directory syncs) outlives
	// the command poll that started it but stops with the agent.
	baseCtx context.Context

	hostname            string
	probe               *wipe.Readiness
	probedAt            time.Time
	nextRelock          time.Time
	nextSigninReenforce time.Time
	// forceUpdate is set while check_for_update runs its check-in: an offer
	// it returns starts without the random jitter.
	forceUpdate bool
}

// maxImmediateDelay bounds the server's stagger for "Update now" offers.
const maxImmediateDelay = 10 * time.Minute

// UpdateTransport exposes the API client to the updater.
func (a *Agent) UpdateTransport() update.Transport { return a.client }

// Load reads the enrollment state and builds the API client.
func Load(p state.Paths) (*Agent, error) {
	st, err := state.Load(p)
	if err != nil {
		return nil, err
	}
	c, err := client.New(st.ServerURL, st.DeviceSecret, client.Options{InsecureDev: st.InsecureDev, CAFile: st.CAFile})
	if err != nil {
		return nil, err
	}
	a := &Agent{Paths: p, st: st, client: c, policy: backoff.Default, Collect: collect.Collect, Lock: commands.Lock,
		WipeProbe: wipe.Probe, WipeExec: wipe.WMIExecutor{}, GOOS: runtime.GOOS, ScriptRunner: scripts.OSRunner{}}
	a.LostMode = lostmode.New(p, func(ctx context.Context) (string, error) { return a.Lock(ctx) })
	a.Signin = signin.New(p)
	base, secret, pinned, insecure := c.RelayConfig()
	a.Remote = remote.New(remote.DefaultPlatform(), remote.NewDialer(remote.DialConfig{
		ServerURL: base, Secret: secret, TLS: pinned, InsecureDev: insecure}))
	a.Actions = actions.New(p)
	a.Actions.RemoteActive = a.Remote.Busy
	if keys, err := scripts.BuiltinKeys(); err != nil {
		slog.Error("script-signing keys unusable; scripts disabled", "err", err)
	} else {
		a.ScriptKeys = keys
	}
	return a, nil
}

// State returns a copy of the current state.
func (a *Agent) State() state.State {
	a.mu.Lock()
	defer a.mu.Unlock()
	return *a.st
}

func (a *Agent) save() error {
	return state.Save(a.Paths, a.st)
}

func (a *Agent) interval() time.Duration {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.st.CheckInIntervalSeconds >= commands.MinIntervalSeconds {
		return time.Duration(a.st.CheckInIntervalSeconds) * time.Second
	}
	return defaultInterval
}

func (a *Agent) pollInterval() time.Duration {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.st.CommandPollSeconds >= 15 {
		return time.Duration(a.st.CommandPollSeconds) * time.Second
	}
	return defaultCommandPoll
}

func (a *Agent) noteServerTime(t time.Time) {
	if !t.IsZero() {
		a.mu.Lock()
		a.skew = time.Until(t)
		a.mu.Unlock()
	}
}

func (a *Agent) serverNow() time.Time {
	a.mu.Lock()
	defer a.mu.Unlock()
	return time.Now().Add(a.skew)
}

// CheckIn collects a full report and sends it.
func (a *Agent) CheckIn(ctx context.Context) error {
	start := time.Now()
	r := a.Collect(ctx, collect.Options{Software: true})
	a.addAgentPosture(ctx, r)
	resp, err := a.client.CheckIn(ctx, r)
	if err != nil {
		return err
	}
	a.noteServerTime(resp.ServerTime)
	a.mu.Lock()
	a.st.LastCheckIn = time.Now().UTC()
	a.noteServerCompat(resp.StrippedFields)
	err = a.save()
	a.mu.Unlock()
	a.afterCheckIn(ctx, resp.Update)
	slog.Info("check-in complete", "duration", time.Since(start).Round(time.Millisecond), "issues", resp.Issues,
		"pending_commands", resp.PendingCommands, "collector_errors", len(r.Errors))
	return err
}

// noteServerCompat records (and logs) that the server is older than this
// agent and rejected optional check-in fields; it clears the note once a
// check-in goes through complete. The caller holds a.mu.
func (a *Agent) noteServerCompat(omitted []string) {
	if len(omitted) == 0 {
		if a.st.ServerCompat != nil {
			slog.Info("server accepts every check-in field again")
			a.st.ServerCompat = nil
		}
		return
	}
	now := time.Now().UTC()
	since := now
	if a.st.ServerCompat != nil {
		since = a.st.ServerCompat.Since
	}
	note := client.StrippedNote(omitted)
	a.st.ServerCompat = &state.ServerCompat{OmittedFields: omitted, Since: since, LastSeen: now, Note: note}
	slog.Warn(note, "server", a.st.ServerURL)
}

// PollCommands fetches pending commands and executes them (at most once each).
func (a *Agent) PollCommands(ctx context.Context) error {
	list, err := a.client.Commands(ctx)
	if err != nil {
		return err
	}
	a.noteServerTime(list.ServerTime)
	for _, c := range list.Commands {
		a.handle(ctx, c)
	}
	return nil
}

func (a *Agent) handle(ctx context.Context, c model.Command) {
	log := slog.With("command_id", c.ID, "type", c.Type)
	a.mu.Lock()
	deviceID := a.st.DeviceID
	a.mu.Unlock()
	if err := commands.Validate(c, deviceID, a.serverNow()); err != nil {
		log.Warn("command rejected", "err", err)
		if rerr := a.client.Result(ctx, c, "rejected", err.Error()); rerr != nil {
			log.Warn("reporting rejection failed", "err", rerr)
		}
		return
	}
	// Persist "executed" before running so a crash mid-way never re-runs it.
	a.mu.Lock()
	fresh := a.st.MarkExecuted(c.ID)
	serr := a.save()
	a.mu.Unlock()
	if !fresh {
		log.Warn("command already executed; ignoring replay")
		return
	}
	if serr != nil {
		log.Error("cannot persist command state; refusing to execute", "err", serr)
		_ = a.client.Result(ctx, c, "failed", "agent could not persist its state: "+serr.Error())
		return
	}
	log.Info("executing command")
	out := commands.Execute(ctx, c, commands.Deps{
		CheckIn:        a.CheckIn,
		BuildLogs:      a.BuildLogs,
		UploadLogs:     a.client.UploadLogs,
		SetInterval:    a.setInterval,
		Lock:           a.Lock,
		LostMode:       a.lostMode,
		Wipe:           a.wipe,
		RunScript:      a.runScript,
		CheckForUpdate: a.CheckForUpdate,
		IsolateHost:    a.isolateHost,
		RestoreHost:    a.restoreHost,
		RemoteSession:  a.remoteSession,
		DirectorySync:  a.directorySync,
		EndpointAction: a.endpointAction,
		ScanOSUpdates:  a.scanOSUpdates,
	}, a.Restart)
	log.Info("command finished", "status", out.Status, "output", out.Output)
	if err := a.client.ResultFull(ctx, c, out.Status, out.Output, out.ExitCode, out.ResultData); err != nil {
		log.Warn("reporting result failed", "err", err)
	}
	if out.After != nil {
		out.After()
	}
}

// CheckForUpdate (remote command check_for_update) checks in now and, when
// the server offers a release, schedules it without the random jitter. The
// update itself goes through Updater.Apply like any other: signed manifest,
// SHA-256, size, version policy and pre-flight checks all still apply.
func (a *Agent) CheckForUpdate(ctx context.Context) (string, error) {
	if a.Updater == nil {
		return "", errors.New("self-update is disabled on this agent (not running as the OS service, or this build trusts no release-signing key)")
	}
	a.mu.Lock()
	a.forceUpdate = true
	a.mu.Unlock()
	err := a.CheckIn(ctx)
	a.mu.Lock()
	a.forceUpdate = false
	o, at := a.offer, a.nextUpdate
	a.mu.Unlock()
	if err != nil {
		return "", fmt.Errorf("check-in failed: %w", err)
	}
	if o == nil {
		return "checked in; no update offered (up to date, no target release, or not eligible)", nil
	}
	if d := time.Until(at).Round(time.Second); d > 0 {
		return fmt.Sprintf("update to %s offered; starting in %s (signature and hashes are verified before installing)", o.Version, d), nil
	}
	return fmt.Sprintf("update to %s offered; starting now (signature and hashes are verified before installing)", o.Version), nil
}

// offerDelay is how long to wait before applying an offer: a random jitter
// up to the server's jitter_seconds (so a fleet does not download at once),
// or, for "Update now" (forced locally or marked immediate by the server),
// exactly the server's small stagger (0 when forced without one).
func offerDelay(o update.Offer, forced bool) time.Duration {
	if o.Immediate {
		return min(time.Duration(max(o.JitterSeconds, 0))*time.Second, maxImmediateDelay)
	}
	if forced || o.JitterSeconds <= 0 {
		return 0
	}
	return time.Duration(rand.Int64N(int64(min(o.JitterSeconds, 6*3600))+1)) * time.Second
}

// afterCheckIn completes a pending update's health check and schedules an
// offered update with random jitter (so a fleet does not download at once).
func (a *Agent) afterCheckIn(ctx context.Context, offer *update.Offer) {
	if a.Updater == nil {
		if offer != nil {
			slog.Debug("update offered but self-update is disabled in this mode", "version", offer.Version)
		}
		return
	}
	a.Updater.MarkHealthy()
	a.Updater.ReportOutcome(ctx)
	a.mu.Lock()
	defer a.mu.Unlock()
	a.scheduleOffer(offer, time.Now())
}

// scheduleOffer records the offer from a check-in (caller holds a.mu).
func (a *Agent) scheduleOffer(offer *update.Offer, now time.Time) {
	if offer == nil {
		a.offer = nil
		return
	}
	immediate := a.forceUpdate || offer.Immediate
	o := *offer
	delay := offerDelay(o, a.forceUpdate)
	if a.offer != nil && a.offer.ReleaseID == offer.ReleaseID {
		// Already scheduled: keep the time unless "Update now" brings it forward.
		if !immediate || !now.Add(delay).Before(a.nextUpdate) {
			return
		}
	}
	a.offer = &o
	a.nextUpdate = now.Add(delay)
	slog.Info("update offered", "version", o.Version, "release_id", o.ReleaseID, "starts_in", delay, "immediate", immediate)
}

// maybeUpdate applies a scheduled offer when due. It returns true when the
// agent must exit so the service manager starts the new binary.
func (a *Agent) maybeUpdate(ctx context.Context) bool {
	a.mu.Lock()
	o := a.offer
	due := o != nil && !time.Now().Before(a.nextUpdate)
	if due {
		a.offer = nil // re-offered at the next check-in if it failed transiently
	}
	a.mu.Unlock()
	if !due || a.Updater == nil {
		return false
	}
	err := a.Updater.Apply(ctx, *o)
	if errors.Is(err, update.ErrRestartRequired) {
		return true
	}
	if err != nil {
		slog.Warn("update not applied", "version", o.Version, "err", err)
	}
	return false
}

func (a *Agent) updateWait() (time.Duration, bool) {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.offer == nil {
		return 0, false
	}
	return time.Until(a.nextUpdate), true
}

func (a *Agent) setInterval(seconds int) error {
	if seconds < commands.MinIntervalSeconds || seconds > commands.MaxIntervalSeconds {
		return fmt.Errorf("interval %d out of range", seconds)
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	a.st.CheckInIntervalSeconds = seconds
	return a.save()
}

// Run loops until ctx is cancelled: a full check-in every interval (with
// jitter) and a lightweight command poll every ~60s, each with exponential
// backoff on failure.
func (a *Agent) Run(ctx context.Context) error {
	st := a.State()
	slog.Info("agent started", "device_id", st.DeviceID, "server", st.ServerURL, "interval", a.interval())
	a.mu.Lock()
	a.baseCtx = ctx
	a.mu.Unlock()
	// On shutdown give a running directory sync time to report its final batch.
	defer a.WaitDirectorySync(20 * time.Second)
	nextCheckIn := time.Now()
	nextPoll := time.Now().Add(5 * time.Second)
	checkInFailures, pollFailures := 0, 0
	for {
		wait := time.Until(nextCheckIn)
		if w := time.Until(nextPoll); w < wait {
			wait = w
		}
		if w, ok := a.updateWait(); ok && w < wait {
			wait = w
		}
		if wait > 0 {
			t := time.NewTimer(wait)
			select {
			case <-ctx.Done():
				t.Stop()
				slog.Info("agent stopping")
				return nil
			case <-t.C:
			}
		}
		if ctx.Err() != nil {
			return nil
		}
		if !time.Now().Before(nextCheckIn) {
			err := a.CheckIn(ctx)
			checkInFailures, nextCheckIn = a.schedule(err, checkInFailures, a.interval(), "check-in")
		}
		if !time.Now().Before(nextPoll) {
			err := a.PollCommands(ctx)
			pollFailures, nextPoll = a.schedule(err, pollFailures, a.pollInterval(), "command poll")
		}
		if a.maybeUpdate(ctx) && a.Restart != nil {
			a.Restart()
			return nil
		}
		a.maybeRelock(ctx)
		a.maybeReenforceSignin(ctx)
		a.maybeScanOSUpdates()
	}
}

func (a *Agent) schedule(err error, failures int, interval time.Duration, what string) (int, time.Time) {
	if err == nil {
		return 0, time.Now().Add(a.policy.Next(interval))
	}
	if errors.Is(err, context.Canceled) {
		return failures, time.Now()
	}
	failures++
	delay := a.policy.Retry(failures)
	if client.IsUnauthorized(err) {
		delay = unauthorizedRetry
		slog.Error(what+" rejected: this device must be re-enrolled (cnapp-agent enroll)", "err", err)
	} else {
		slog.Warn(what+" failed; backing off", "err", err, "attempt", failures, "retry_in", delay.Round(time.Second))
	}
	return failures, time.Now().Add(delay)
}
