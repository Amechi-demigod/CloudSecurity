package client

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"

	"github.com/Amechi-demigod/CloudSecurity/endpoint-agent/internal/model"
)

// The 422 an older server returned for a newer agent's check-in.
const incident422 = `[{"type":"extra_forbidden","loc":["body","device","classification"],"msg":"Extra inputs are not permitted",` +
	`"input":{"chassis_type":null,"form_factor":"laptop","role":"workstation"}}]`

func TestExtraForbiddenFields(t *testing.T) {
	err := &HTTPError{Status: 422, Detail: incident422}
	got := ExtraForbiddenFields(err)
	if len(got) != 1 || got[0] != "device.classification" {
		t.Fatalf("got %v", got)
	}
	list := &HTTPError{Status: 422, Detail: `[{"type":"extra_forbidden","loc":["body","software",3,"ecosystem"]},` +
		`{"type":"string_too_long","loc":["body","device","hostname"]}]`}
	if got := ExtraForbiddenFields(list); len(got) != 1 || got[0] != "software[].ecosystem" {
		t.Fatalf("got %v", got)
	}
	for _, e := range []error{&HTTPError{Status: 400, Detail: incident422}, &HTTPError{Status: 422, Detail: "nope"},
		io.EOF, nil} {
		if got := ExtraForbiddenFields(e); got != nil {
			t.Fatalf("%v: got %v", e, got)
		}
	}
}

func TestStrippableNeverIdentityOrAuth(t *testing.T) {
	for _, p := range []string{"device.classification", "device.classification.role", "services", "software[].ecosystem"} {
		if !Strippable(p) {
			t.Errorf("%s should be optional", p)
		}
	}
	for _, p := range []string{"device", "device.hostname", "device.os_family", "device.serial_number", "device.agent_version",
		"posture", "software", "schema_version", "collected_at", "token", "authorization", "device.machine_id"} {
		if Strippable(p) {
			t.Errorf("%s must never be stripped", p)
		}
	}
}

func TestStripFields(t *testing.T) {
	body := []byte(`{"device":{"hostname":"h","classification":{"role":"x"}},"software":[{"name":"a","ecosystem":"deb"},{"name":"b"}],"services":[1]}`)
	out, removed, err := StripFields(body, []string{"device.classification", "software[].ecosystem", "device.hostname", "services"})
	if err != nil {
		t.Fatal(err)
	}
	if strings.Join(removed, ",") != "device.classification,software[].ecosystem,services" {
		t.Fatalf("removed %v", removed)
	}
	var doc map[string]any
	_ = json.Unmarshal(out, &doc)
	dev := doc["device"].(map[string]any)
	if _, ok := dev["classification"]; ok || dev["hostname"] != "h" {
		t.Fatalf("device %v", dev)
	}
	if _, ok := doc["services"]; ok {
		t.Fatal("services kept")
	}
	if sw := doc["software"].([]any)[0].(map[string]any); sw["ecosystem"] != nil || sw["name"] != "a" {
		t.Fatalf("software %v", sw)
	}
}

type oldServer struct {
	mu     sync.Mutex
	bodies []string
	reject string // field name in device that the server rejects ("" = accept all)
}

func (o *oldServer) handler(w http.ResponseWriter, r *http.Request) {
	b, _ := io.ReadAll(r.Body)
	o.mu.Lock()
	o.bodies = append(o.bodies, string(b))
	o.mu.Unlock()
	var doc struct {
		Device map[string]any `json:"device"`
	}
	_ = json.Unmarshal(b, &doc)
	if _, bad := doc.Device[o.reject]; o.reject != "" && bad {
		w.WriteHeader(422)
		_, _ = io.WriteString(w, `{"detail":[{"type":"extra_forbidden","loc":["body","device","`+o.reject+`"],"msg":"Extra inputs are not permitted"}]}`)
		return
	}
	_, _ = io.WriteString(w, `{"device_id":"d1","server_time":"2026-10-15T10:00:00Z","pending_commands":0,"issues":[]}`)
}

func newReport() *model.Report {
	r := &model.Report{}
	r.Device.Hostname, r.Device.OSFamily = "h", "macos"
	r.Device.Classification = &model.Classification{Role: "workstation"}
	return r
}

func TestCheckInRetriesOnceWithoutOptionalField(t *testing.T) {
	o := &oldServer{reject: "classification"}
	srv := httptest.NewServer(http.HandlerFunc(o.handler))
	defer srv.Close()
	c, err := New(srv.URL, "cnd_x", Options{InsecureDev: true})
	if err != nil {
		t.Fatal(err)
	}
	resp, err := c.CheckIn(context.Background(), newReport())
	if err != nil {
		t.Fatal(err)
	}
	if len(o.bodies) != 2 || !strings.Contains(o.bodies[0], "classification") || strings.Contains(o.bodies[1], "classification") {
		t.Fatalf("bodies: %v", o.bodies)
	}
	if !strings.Contains(o.bodies[1], `"hostname":"h"`) {
		t.Fatal("identity dropped from the retry")
	}
	if len(resp.StrippedFields) != 1 || resp.StrippedFields[0] != "device.classification" {
		t.Fatalf("stripped %v", resp.StrippedFields)
	}
	if !strings.Contains(StrippedNote(resp.StrippedFields), "server is older than this agent; sent check-in without fields device.classification. Upgrade the server.") {
		t.Fatal(StrippedNote(resp.StrippedFields))
	}
}

func TestCheckInDoesNotStripIdentity(t *testing.T) {
	o := &oldServer{reject: "hostname"}
	srv := httptest.NewServer(http.HandlerFunc(o.handler))
	defer srv.Close()
	c, _ := New(srv.URL, "cnd_x", Options{InsecureDev: true})
	if _, err := c.CheckIn(context.Background(), newReport()); err == nil {
		t.Fatal("expected the 422 to be returned")
	}
	if len(o.bodies) != 1 {
		t.Fatalf("retried without need: %d requests", len(o.bodies))
	}
}

func TestCheckInNoRetryWhenAccepted(t *testing.T) {
	o := &oldServer{}
	srv := httptest.NewServer(http.HandlerFunc(o.handler))
	defer srv.Close()
	c, _ := New(srv.URL, "cnd_x", Options{InsecureDev: true})
	resp, err := c.CheckIn(context.Background(), newReport())
	if err != nil || len(resp.StrippedFields) != 0 || len(o.bodies) != 1 {
		t.Fatalf("%v %+v %d", err, resp, len(o.bodies))
	}
}
