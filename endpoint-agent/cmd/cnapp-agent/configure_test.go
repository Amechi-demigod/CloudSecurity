package main

import (
	"os"
	"testing"

	"github.com/Amechi-demigod/CloudSecurity/endpoint-agent/internal/state"
)

const testToken = "cne_installer-token-0123456789abcdef"

func enrolledHome(t *testing.T) (state.Paths, *state.State) {
	p := state.Resolve(t.TempDir())
	st := &state.State{ServerURL: "https://old.example", DeviceID: "dev-old", DeviceSecret: "cnd_old"}
	if err := state.Save(p, st); err != nil {
		t.Fatal(err)
	}
	return p, st
}

func TestConfigureDifferentServerIsKeptAndRecorded(t *testing.T) {
	p, st := enrolledHome(t)
	cfg := &state.EnrollConfig{ServerURL: "https://console.example", Token: testToken}
	if err := configureEnrolled(p, st, cfg, false); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(p.EnrollFile()); !os.IsNotExist(err) {
		t.Fatal("enroll.json written without --reenroll")
	}
	ig := state.LoadIgnored(p)
	if ig == nil || ig.ServerURL != "https://console.example" || ig.EnrolledTo != "https://old.example" {
		t.Fatalf("ignored %+v", ig)
	}
	if b, _ := os.ReadFile(p.LogFile()); len(b) == 0 {
		t.Fatal("nothing written to the agent log")
	}
}

func TestConfigureSameServerWritesNothing(t *testing.T) {
	p, st := enrolledHome(t)
	cfg := &state.EnrollConfig{ServerURL: "https://OLD.example/", Token: testToken}
	if err := configureEnrolled(p, st, cfg, true); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(p.EnrollFile()); !os.IsNotExist(err) {
		t.Fatal("same-server upgrade wrote enroll.json")
	}
	if state.LoadIgnored(p) != nil {
		t.Fatal("same server recorded as ignored")
	}
}

func TestConfigureReenrollStoresConfigForNextStart(t *testing.T) {
	p, st := enrolledHome(t)
	cfg := &state.EnrollConfig{ServerURL: "https://console.example", Token: testToken}
	if err := configureEnrolled(p, st, cfg, true); err != nil {
		t.Fatal(err)
	}
	got, err := state.LoadEnrollConfig(p)
	if err != nil || !got.Reenroll || got.ServerURL != "https://console.example" {
		t.Fatalf("%+v %v", got, err)
	}
	if now, _ := state.Load(p); now.DeviceID != "dev-old" || now.DeviceSecret != "cnd_old" {
		t.Fatal("old enrollment touched before the new one succeeded")
	}
}

func TestBoolishAcceptsEmptyMSIProperty(t *testing.T) {
	var b boolish
	for v, want := range map[string]bool{"": false, "0": false, "1": true, "true": true} {
		if err := b.Set(v); err != nil || bool(b) != want {
			t.Errorf("%q: %v %v", v, b, err)
		}
	}
	if err := b.Set("maybe"); err == nil {
		t.Error("garbage accepted")
	}
}
