package state

import (
	"encoding/json"
	"errors"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"time"
)

// IgnoredFileName records the last installer enrollment that was NOT applied
// because the device is already enrolled with another server. It never holds
// a token.
const IgnoredFileName = "ignored-enrollment.json"

// IgnoredEnrollment is shown by `cnapp-agent status` as last_ignored_enrollment.
type IgnoredEnrollment struct {
	ServerURL  string    `json:"server_url"`  // the server the installer was for
	At         time.Time `json:"at"`          // when it was ignored
	Reason     string    `json:"reason"`      // why
	EnrolledTo string    `json:"enrolled_to"` // the server the device stays enrolled with
	DeviceID   string    `json:"device_id"`
}

// IgnoredFile is the full path of ignored-enrollment.json.
func (p Paths) IgnoredFile() string { return filepath.Join(p.StateDir, IgnoredFileName) }

// SaveIgnored writes the record (protected like state.json).
func SaveIgnored(p Paths, r IgnoredEnrollment) error {
	b, err := json.MarshalIndent(r, "", "  ")
	if err != nil {
		return err
	}
	return writeSecure(p.StateDir, p.IgnoredFile(), b)
}

// LoadIgnored returns the record, or nil when there is none.
func LoadIgnored(p Paths) *IgnoredEnrollment {
	b, err := os.ReadFile(p.IgnoredFile())
	if err != nil {
		return nil
	}
	var r IgnoredEnrollment
	if json.Unmarshal(b, &r) != nil || r.ServerURL == "" {
		return nil
	}
	return &r
}

// ClearIgnored removes the record.
func ClearIgnored(p Paths) {
	if err := os.Remove(p.IgnoredFile()); err != nil && !errors.Is(err, os.ErrNotExist) {
		return
	}
}

// NormalizeServerURL reduces a server URL to a comparable form: lower-case
// scheme and host, default port removed, no trailing slash, no query.
func NormalizeServerURL(raw string) string {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil || u.Host == "" {
		return strings.ToLower(strings.TrimRight(strings.TrimSpace(raw), "/"))
	}
	host := strings.ToLower(u.Hostname())
	port := u.Port()
	if (u.Scheme == "https" && port == "443") || (u.Scheme == "http" && port == "80") {
		port = ""
	}
	if strings.Contains(host, ":") {
		host = "[" + host + "]"
	}
	if port != "" {
		host += ":" + port
	}
	return strings.ToLower(u.Scheme) + "://" + host + strings.TrimRight(u.Path, "/")
}

// SameServer reports whether two server URLs name the same server.
func SameServer(a, b string) bool { return NormalizeServerURL(a) == NormalizeServerURL(b) }
