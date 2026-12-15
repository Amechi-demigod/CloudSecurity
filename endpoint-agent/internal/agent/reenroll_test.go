package agent

import (
	"context"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/Amechi-demigod/CloudSecurity/endpoint-agent/internal/state"
)

const oldServerURL = "https://old.example"

func enrolledOld(t *testing.T) (state.Paths, *state.State) {
	p := state.Resolve(t.TempDir())
	st := &state.State{ServerURL: oldServerURL, DeviceID: "dev-old", DeviceSecret: "cnd_old"}
	if err := state.Save(p, st); err != nil {
		t.Fatal(err)
	}
	return p, st
}

func TestDifferentServerInstallerIsIgnoredAndRecorded(t *testing.T) {
	e := newEnrollServer(t)
	p, st := enrolledOld(t)
	if err := state.SaveEnrollConfig(p, &state.EnrollConfig{ServerURL: e.srv.URL, Token: goodToken}); err != nil {
		t.Fatal(err)
	}
	if ApplyEnrollConfig(context.Background(), p, st) {
		t.Fatal("moved without --reenroll")
	}
	if e.attempts != 0 {
		t.Fatal("contacted the new server without --reenroll")
	}
	if _, err := os.Stat(p.EnrollFile()); !os.IsNotExist(err) {
		t.Fatal("token kept on disk")
	}
	got := state.LoadIgnored(p)
	if got == nil || got.ServerURL != e.srv.URL || got.EnrolledTo != oldServerURL || got.DeviceID != "dev-old" || got.Reason == "" {
		t.Fatalf("ignored record %+v", got)
	}
	if now, _ := state.Load(p); now.DeviceID != "dev-old" {
		t.Fatal("identity changed")
	}
}

func TestSameServerInstallerNotRecordedAsIgnored(t *testing.T) {
	p, st := enrolledOld(t)
	if err := state.SaveEnrollConfig(p, &state.EnrollConfig{ServerURL: oldServerURL + "/", Token: goodToken, Reenroll: true}); err != nil {
		t.Fatal(err)
	}
	if ApplyEnrollConfig(context.Background(), p, st) {
		t.Fatal("a same-server upgrade re-enrolled")
	}
	if state.LoadIgnored(p) != nil {
		t.Fatal("same server recorded as ignored")
	}
	if _, err := os.Stat(p.EnrollFile()); !os.IsNotExist(err) {
		t.Fatal("token kept on disk")
	}
}

func TestReenrollSwitchesServerAndReplacesIdentity(t *testing.T) {
	e := newEnrollServer(t)
	p, st := enrolledOld(t)
	_ = state.SaveIgnored(p, state.IgnoredEnrollment{ServerURL: e.srv.URL, At: time.Now(), Reason: "x"})
	if err := state.SaveEnrollConfig(p, &state.EnrollConfig{ServerURL: e.srv.URL, Token: goodToken, CAPEM: e.caPEM(), Reenroll: true}); err != nil {
		t.Fatal(err)
	}
	if !ApplyEnrollConfig(context.Background(), p, st) {
		t.Fatal("did not move")
	}
	now, err := state.Load(p)
	if err != nil || now.DeviceID != "dev-auto" || now.DeviceSecret != "cnd_auto" || now.ServerURL != e.srv.URL {
		t.Fatalf("state %+v %v", now, err)
	}
	if _, err := os.Stat(p.EnrollFile()); !os.IsNotExist(err) {
		t.Fatal("token kept on disk")
	}
	if state.LoadIgnored(p) != nil {
		t.Fatal("stale ignored record kept")
	}
}

func TestFailedReenrollKeepsOldIdentity(t *testing.T) {
	e := newEnrollServer(t)
	e.accept = false // the new server rejects the token
	p, st := enrolledOld(t)
	if err := state.SaveEnrollConfig(p, &state.EnrollConfig{ServerURL: e.srv.URL, Token: goodToken, CAPEM: e.caPEM(), Reenroll: true}); err != nil {
		t.Fatal(err)
	}
	if ApplyEnrollConfig(context.Background(), p, st) {
		t.Fatal("moved although enrollment failed")
	}
	now, err := state.Load(p)
	if err != nil || now.DeviceID != "dev-old" || now.DeviceSecret != "cnd_old" || now.ServerURL != oldServerURL {
		t.Fatalf("old enrollment damaged: %+v %v", now, err)
	}
	if _, err := os.Stat(p.EnrollFile()); !os.IsNotExist(err) {
		t.Fatal("rejected token kept on disk")
	}
}

func TestNoteServerCompat(t *testing.T) {
	a := &Agent{st: &state.State{ServerURL: oldServerURL}}
	a.noteServerCompat([]string{"device.classification"})
	if a.st.ServerCompat == nil || a.st.ServerCompat.OmittedFields[0] != "device.classification" ||
		a.st.ServerCompat.Note == "" {
		t.Fatalf("%+v", a.st.ServerCompat)
	}
	since := a.st.ServerCompat.Since
	a.noteServerCompat([]string{"device.classification"})
	if !a.st.ServerCompat.Since.Equal(since) {
		t.Fatal("since moved")
	}
	a.noteServerCompat(nil)
	if a.st.ServerCompat != nil {
		t.Fatal("note not cleared after a full check-in")
	}
}

func TestIgnoredMessageNamesBothServers(t *testing.T) {
	msg := IgnoredMessage(&state.State{ServerURL: oldServerURL, DeviceID: "dev-old"}, "https://console.example")
	for _, want := range []string{"already enrolled with https://old.example (device dev-old)",
		"installer was for https://console.example and was NOT applied", "cnapp-agent enroll --server https://console.example --token-stdin"} {
		if !strings.Contains(msg, want) {
			t.Errorf("missing %q in %q", want, msg)
		}
	}
}
