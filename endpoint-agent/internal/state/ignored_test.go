package state

import (
	"os"
	"strings"
	"testing"
	"time"
)

func TestSameServerNormalises(t *testing.T) {
	same := [][2]string{
		{"https://Console.Example.com", "https://console.example.com/"},
		{"https://console.example.com:443", "https://console.example.com"},
		{" https://console.example.com/ ", "https://console.example.com"},
	}
	for _, c := range same {
		if !SameServer(c[0], c[1]) {
			t.Errorf("%s != %s", c[0], c[1])
		}
	}
	diff := [][2]string{
		{"https://old.example", "https://console.example"},
		{"https://console.example:8443", "https://console.example"},
		{"https://console.example/a", "https://console.example"},
	}
	for _, c := range diff {
		if SameServer(c[0], c[1]) {
			t.Errorf("%s == %s", c[0], c[1])
		}
	}
}

func TestIgnoredEnrollmentRoundTripHasNoToken(t *testing.T) {
	p := Resolve(t.TempDir())
	if LoadIgnored(p) != nil {
		t.Fatal("unexpected record")
	}
	if err := SaveIgnored(p, IgnoredEnrollment{ServerURL: "https://console.example", At: time.Now(), Reason: "why",
		EnrolledTo: "https://old.example", DeviceID: "d1"}); err != nil {
		t.Fatal(err)
	}
	got := LoadIgnored(p)
	if got == nil || got.ServerURL != "https://console.example" || got.DeviceID != "d1" {
		t.Fatalf("%+v", got)
	}
	b, _ := os.ReadFile(p.IgnoredFile())
	if strings.Contains(strings.ToLower(string(b)), "token") || strings.Contains(string(b), "cne_") {
		t.Fatalf("token in record: %s", b)
	}
	if err := Save(p, &State{ServerURL: "https://old.example", DeviceID: "d1", DeviceSecret: "s"}); err != nil {
		t.Fatal(err)
	}
	if err := Remove(p); err != nil {
		t.Fatal(err)
	}
	if LoadIgnored(p) != nil {
		t.Fatal("purge kept the record")
	}
}
