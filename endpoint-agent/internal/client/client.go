// Package client talks to the CNAPP server's /api/agent/* endpoints (and, for
// the dedicated directory collector, /api/collector/*).
//
// The agent only makes outbound HTTPS requests (pull model); it never listens
// on a port. Plain http is refused unless the agent was enrolled with
// --insecure-dev. Redirects are never followed, so the device credential can
// only ever be sent to the enrolled server.
package client

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"strings"
	"time"

	"github.com/Amechi-demigod/CloudSecurity/endpoint-agent/internal/model"
	"github.com/Amechi-demigod/CloudSecurity/endpoint-agent/internal/state"
	"github.com/Amechi-demigod/CloudSecurity/endpoint-agent/internal/update"
	"github.com/Amechi-demigod/CloudSecurity/endpoint-agent/internal/version"
)

const maxResponse = 1 << 20

// HTTPError is a non-2xx response.
type HTTPError struct {
	Status int
	Detail string
}

func (e *HTTPError) Error() string { return fmt.Sprintf("server returned %d: %s", e.Status, e.Detail) }

// StatusCode is the HTTP status (used by internal/directory's retry policy).
func (e *HTTPError) StatusCode() int { return e.Status }

// IsUnauthorized reports a rejected or superseded credential (401) or a revoked device (403).
func IsUnauthorized(err error) bool {
	var he *HTTPError
	return errors.As(err, &he) && (he.Status == http.StatusUnauthorized || he.Status == http.StatusForbidden)
}

// Client is an agent API client.
type Client struct {
	base   string
	secret string
	http   *http.Client
	dl     *http.Client // no overall timeout (large downloads); bounded by the context
	// pinned trusts ONLY the enrollment CA (nil: system roots); used for the
	// remote-session relay socket.
	pinned      *tls.Config
	insecureDev bool
	// prefix: "/api/agent" (endpoint agent) or "/api/collector" (dedicated
	// directory collector); userAgent / features: request identity headers.
	prefix    string
	userAgent string
	features  string
}

// Options configure transport security.
type Options struct {
	InsecureDev bool   // allow http:// (local testing only)
	CAFile      string // extra PEM CA bundle (private PKI); system roots are always trusted
	CAPEM       []byte // same, in memory (used instead of CAFile when set)
	Timeout     time.Duration
	// APIPrefix of every call ("/api/agent" when empty). The dedicated
	// directory collector uses "/api/collector" with its own UserAgent and
	// Features (it never sends the endpoint agent's).
	APIPrefix string
	UserAgent string
	Features  string
}

// New builds a client for serverURL authenticating with the device secret (may be empty for Enroll).
func New(serverURL, secret string, o Options) (*Client, error) {
	base, err := state.ValidateServerURL(serverURL, o.InsecureDev)
	if err != nil {
		return nil, err
	}
	tlsCfg := &tls.Config{MinVersion: tls.VersionTLS12}
	var pinned *tls.Config
	if o.CAFile != "" || len(o.CAPEM) > 0 {
		pem := o.CAPEM
		if len(pem) == 0 {
			if pem, err = os.ReadFile(o.CAFile); err != nil {
				return nil, fmt.Errorf("reading CA file: %w", err)
			}
		}
		pool, err := x509.SystemCertPool()
		if err != nil || pool == nil {
			pool = x509.NewCertPool()
		}
		if !pool.AppendCertsFromPEM(pem) {
			return nil, errors.New("CA file contains no PEM certificates")
		}
		tlsCfg.RootCAs = pool
		only := x509.NewCertPool()
		only.AppendCertsFromPEM(pem)
		pinned = &tls.Config{MinVersion: tls.VersionTLS12, RootCAs: only}
	}
	if o.Timeout == 0 {
		o.Timeout = 60 * time.Second
	}
	tr := http.DefaultTransport.(*http.Transport).Clone()
	tr.TLSClientConfig = tlsCfg
	noRedirect := func(*http.Request, []*http.Request) error { return errors.New("redirects are not followed") }
	if o.APIPrefix == "" {
		o.APIPrefix = "/api/agent"
	}
	if o.UserAgent == "" {
		o.UserAgent, o.Features = version.UserAgent(), version.Features
	}
	return &Client{base: base, secret: secret, prefix: o.APIPrefix, userAgent: o.UserAgent, features: o.Features,
		http:   &http.Client{Transport: tr, Timeout: o.Timeout, CheckRedirect: noRedirect},
		dl:     &http.Client{Transport: tr, CheckRedirect: noRedirect},
		pinned: pinned, insecureDev: o.InsecureDev,
	}, nil
}

// RelayConfig is what the remote-session dialer needs: the enrolled server
// URL, the device credential and a TLS config that trusts only the enrollment
// CA when there is one (system roots otherwise).
func (c *Client) RelayConfig() (base, secret string, pinned *tls.Config, insecureDev bool) {
	if c.pinned != nil {
		pinned = c.pinned.Clone()
	}
	return c.base, c.secret, pinned, c.insecureDev
}

func (c *Client) do(ctx context.Context, method, path, contentType string, body []byte, hdr map[string]string, out any) error {
	req, err := http.NewRequestWithContext(ctx, method, c.base+path, bytes.NewReader(body))
	if err != nil {
		return err
	}
	req.Header.Set("User-Agent", c.userAgent)
	if c.features != "" {
		req.Header.Set("X-CNAPP-Agent-Features", c.features)
	}
	req.Header.Set("Accept", "application/json")
	if body != nil {
		req.Header.Set("Content-Type", contentType)
	}
	if c.secret != "" {
		req.Header.Set("Authorization", "Bearer "+c.secret)
	}
	for k, v := range hdr {
		req.Header.Set(k, v)
	}
	resp, err := c.http.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	data, err := io.ReadAll(io.LimitReader(resp.Body, maxResponse))
	if err != nil {
		return err
	}
	if resp.StatusCode < 200 || resp.StatusCode > 299 {
		detail := strings.TrimSpace(string(data))
		var e struct {
			Detail any `json:"detail"`
		}
		if json.Unmarshal(data, &e) == nil && e.Detail != nil {
			if s, ok := e.Detail.(string); ok {
				detail = s
			} else if b, err := json.Marshal(e.Detail); err == nil {
				detail = string(b)
			}
		}
		if len(detail) > 2000 {
			detail = detail[:2000]
		}
		return &HTTPError{Status: resp.StatusCode, Detail: detail}
	}
	if out != nil && len(data) > 0 {
		return json.Unmarshal(data, out)
	}
	return nil
}

// PostJSON posts a JSON document to path (relative to the server URL) and decodes the response into out.
func (c *Client) PostJSON(ctx context.Context, path string, in, out any) error {
	return c.postJSON(ctx, path, in, out)
}

// GetJSON fetches path and decodes the JSON response into out.
func (c *Client) GetJSON(ctx context.Context, path string, out any) error {
	return c.do(ctx, http.MethodGet, path, "", nil, nil, out)
}

// Prefix is the API prefix of this client ("/api/agent" or "/api/collector").
func (c *Client) Prefix() string { return c.prefix }

func (c *Client) postJSON(ctx context.Context, path string, in, out any) error {
	b, err := json.Marshal(in)
	if err != nil {
		return err
	}
	return c.do(ctx, http.MethodPost, path, "application/json", b, nil, out)
}

// EnrollDevice identifies the machine at enrollment.
type EnrollDevice struct {
	Hostname     string `json:"hostname"`
	OSFamily     string `json:"os_family"`
	OSName       string `json:"os_name"`
	OSVersion    string `json:"os_version"`
	SerialNumber string `json:"serial_number"`
	MachineID    string `json:"machine_id"`
	AgentVersion string `json:"agent_version"`
}

// EnrollResponse carries the per-device credential.
type EnrollResponse struct {
	DeviceID               string    `json:"device_id"`
	DeviceSecret           string    `json:"device_secret"`
	CheckInIntervalSeconds int       `json:"check_in_interval_seconds"`
	CommandPollSeconds     int       `json:"command_poll_seconds"`
	ServerTime             time.Time `json:"server_time"`
	Reenrolled             bool      `json:"reenrolled"`
}

// Enroll exchanges an enrollment token for a device credential.
func (c *Client) Enroll(ctx context.Context, token string, d EnrollDevice) (*EnrollResponse, error) {
	var out EnrollResponse
	err := c.postJSON(ctx, c.prefix+"/enroll", map[string]any{"token": token, "device": d}, &out)
	if err != nil {
		return nil, err
	}
	if out.DeviceID == "" || out.DeviceSecret == "" {
		return nil, errors.New("server returned an incomplete enrollment response")
	}
	return &out, nil
}

// CheckinResponse is returned by CheckIn.
type CheckinResponse struct {
	DeviceID        string    `json:"device_id"`
	ServerTime      time.Time `json:"server_time"`
	PendingCommands int       `json:"pending_commands"`
	Issues          []string  `json:"issues"`
	// Update is set when the server wants this device to run another
	// (signed) agent release; older servers omit it.
	Update *update.Offer `json:"update,omitempty"`
	// StrippedFields lists optional check-in fields the server rejected as
	// unknown (an older server) and this check-in was therefore sent without.
	StrippedFields []string `json:"-"`
}

// CheckIn sends a full inventory/posture report.
func (c *Client) CheckIn(ctx context.Context, r *model.Report) (*CheckinResponse, error) {
	r.Normalize()
	body, err := json.Marshal(r)
	if err != nil {
		return nil, err
	}
	var out CheckinResponse
	err = c.do(ctx, http.MethodPost, c.prefix+"/checkin", "application/json", body, nil, &out)
	if err == nil {
		return &out, nil
	}
	// A server older than this agent rejects fields it does not know (422
	// extra_forbidden). Retry once, in this cycle, without the optional
	// (added-later) fields it named; identity and auth are never dropped.
	named := ExtraForbiddenFields(err)
	if len(named) == 0 {
		return nil, err
	}
	trimmed, removed, serr := StripFields(body, named)
	if serr != nil || len(removed) == 0 {
		return nil, err
	}
	out = CheckinResponse{}
	if err := c.do(ctx, http.MethodPost, c.prefix+"/checkin", "application/json", trimmed, nil, &out); err != nil {
		return nil, err
	}
	out.StrippedFields = removed
	return &out, nil
}

// Commands fetches (and thereby receives exactly once) pending commands.
func (c *Client) Commands(ctx context.Context) (*model.CommandList, error) {
	var out model.CommandList
	if err := c.do(ctx, http.MethodGet, c.prefix+"/commands", "", nil, nil, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

// Result reports a command's outcome.
func (c *Client) Result(ctx context.Context, cmd model.Command, status, output string) error {
	return c.ResultFull(ctx, cmd, status, output, nil, nil)
}

// ResultWithExit reports a command's outcome with a script exit code.
func (c *Client) ResultWithExit(ctx context.Context, cmd model.Command, status, output string, exitCode *int) error {
	return c.ResultFull(ctx, cmd, status, output, exitCode, nil)
}

// ResultFull reports a command's outcome with an optional script exit code
// and/or result_data (isolate_host/restore_host pre-flight findings and
// crash-recovery outcomes - see commands.Outcome.ResultData, strictly
// validated server-side against schemas_devices.IsolateHostResultData /
// RestoreHostResultData). Both are left out of the request body entirely
// when nil/empty, not sent as null/{}.
func (c *Client) ResultFull(ctx context.Context, cmd model.Command, status, output string, exitCode *int,
	resultData map[string]any) error {
	if len(output) > 16000 {
		output = output[:16000] + "\n[truncated]"
	}
	body := map[string]any{"nonce": cmd.Nonce, "status": status, "output": output}
	if exitCode != nil {
		body["exit_code"] = *exitCode
	}
	if len(resultData) > 0 {
		body["result_data"] = resultData
	}
	return c.postJSON(ctx, c.prefix+"/commands/"+cmd.ID+"/result", body, nil)
}

// Ack sends the final acknowledgement of a wipe_device command. It succeeds
// only when the server confirms with {"proceed": true}.
func (c *Client) Ack(ctx context.Context, cmd model.Command) error {
	var out struct {
		Proceed bool `json:"proceed"`
	}
	if err := c.postJSON(ctx, c.prefix+"/commands/"+cmd.ID+"/ack", map[string]string{"nonce": cmd.Nonce}, &out); err != nil {
		return err
	}
	if !out.Proceed {
		return errors.New("server did not confirm the acknowledgement")
	}
	return nil
}

// UploadLogs uploads a gzip log bundle for a collect_logs command.
func (c *Client) UploadLogs(ctx context.Context, cmd model.Command, gz []byte) error {
	return c.do(ctx, http.MethodPost, c.prefix+"/commands/"+cmd.ID+"/logs", "application/gzip", gz,
		map[string]string{"X-Command-Nonce": cmd.Nonce}, nil)
}

// UploadDirectoryBatch posts one gzip-compressed JSON batch of a
// directory_sync run (internal/directory). Only <prefix>/directory/runs/...
// on the enrolled server is accepted; the single-use sync token travels in
// X-Directory-Sync-Token next to the device credential.
func (c *Client) UploadDirectoryBatch(ctx context.Context, path, token string, gz []byte) error {
	if !strings.HasPrefix(path, c.prefix+"/directory/runs/") || strings.Contains(path, "..") ||
		strings.ContainsAny(path, "?# ") || strings.ContainsRune(path, '\\') {
		return fmt.Errorf("refusing to upload to %q", path)
	}
	return c.do(ctx, http.MethodPost, path, "application/json", gz,
		map[string]string{"Content-Encoding": "gzip", "X-Directory-Sync-Token": token}, nil)
}

// UploadNetworkBatch posts one JSON batch of a network_scan run
// (internal/netscan) with the collector's credential. Only paths under
// <prefix>/ of the enrolled server are accepted (the scan's upload_url as
// delivered by the server, reduced to a path); the body is sent as is so a
// retry of the same batch is byte-identical.
func (c *Client) UploadNetworkBatch(ctx context.Context, path string, body []byte) error {
	if c.prefix != "/api/collector" || !strings.HasPrefix(path, c.prefix+"/") || strings.Contains(path, "..") ||
		strings.ContainsAny(path, "?# \\") {
		return fmt.Errorf("refusing to upload to %q", path)
	}
	return c.do(ctx, http.MethodPost, path, "application/json", body, nil, nil)
}

// Host is the enrolled server's host[:port] (used to validate absolute URLs
// the server sends, e.g. a scan's upload_url).
func (c *Client) Host() string {
	if u, err := url.Parse(c.base); err == nil {
		return u.Host
	}
	return ""
}

// Fetch downloads an /api/agent/updates/ or /api/agent/scripts/ resource into
// w (at most max bytes; more is an error). Only paths on the enrolled server
// are ever fetched.
func (c *Client) Fetch(ctx context.Context, path string, max int64, w io.Writer) (int64, error) {
	allowed := strings.HasPrefix(path, c.prefix+"/updates/") ||
		(c.prefix == "/api/agent" && strings.HasPrefix(path, "/api/agent/scripts/"))
	if !allowed || strings.Contains(path, "..") || strings.ContainsAny(path, "?#\\") {
		return 0, fmt.Errorf("refusing to fetch %q", path)
	}
	ctx, cancel := context.WithTimeout(ctx, 30*time.Minute)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, c.base+path, nil)
	if err != nil {
		return 0, err
	}
	req.Header.Set("User-Agent", c.userAgent)
	req.Header.Set("Authorization", "Bearer "+c.secret)
	resp, err := c.dl.Do(req)
	if err != nil {
		return 0, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		b, _ := io.ReadAll(io.LimitReader(resp.Body, 2000))
		return 0, &HTTPError{Status: resp.StatusCode, Detail: strings.TrimSpace(string(b))}
	}
	if resp.ContentLength > max {
		return 0, fmt.Errorf("%w: response of %d bytes exceeds the %d byte limit", update.ErrSizeMismatch, resp.ContentLength, max)
	}
	n, err := io.Copy(w, io.LimitReader(resp.Body, max+1))
	if err != nil {
		return n, err
	}
	if n > max {
		return n, fmt.Errorf("%w: response exceeds the %d byte limit", update.ErrSizeMismatch, max)
	}
	return n, nil
}

// ReportOSUpdates uploads a missing-OS-updates report (internal/osupdates).
func (c *Client) ReportOSUpdates(ctx context.Context, r *model.OSUpdateReport) error {
	return c.postJSON(ctx, "/api/agent/os-updates", r, nil)
}

// ReportUpdate sends an update status (downloading, verified, installed, rolled_back, ...).
func (c *Client) ReportUpdate(ctx context.Context, r update.Report) error {
	return c.postJSON(ctx, c.prefix+"/updates/status", r, nil)
}
