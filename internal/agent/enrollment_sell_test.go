package agent

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"

	"github.com/FyberLabs/hypermesh-host/internal/api"
)

func TestEnrollRecordsUnadvertisedNotPaused(t *testing.T) {
	mux := http.NewServeMux()
	mux.HandleFunc(api.PathEnroll, func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, http.StatusOK, api.EnrollResponse{DeviceID: testDevice, DeviceSecret: testSecret})
	})
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)
	dir := t.TempDir()
	uptime := filepath.Join(dir, "uptime")
	if err := os.WriteFile(uptime, []byte("1 1\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	a := newTestAgent(t, srv.URL, dir, uptime, "enroll-token", "")
	if err := a.ensureEnrolled(context.Background()); err != nil {
		t.Fatal(err)
	}
	raw, err := os.ReadFile(filepath.Join(dir, "sell.json"))
	if err != nil {
		t.Fatal(err)
	}
	var posture SellPosture
	if err := json.Unmarshal(raw, &posture); err != nil {
		t.Fatal(err)
	}
	if posture.SellState != api.SellNA {
		t.Fatalf("enroll posture %+v", posture)
	}
	if posture.SellState == api.SellPaused || posture.Source != "" {
		t.Fatalf("enroll must not pause or hold selling: %+v", posture)
	}
	if sell := a.effectiveSell(); sell.SellState != api.SellNA {
		t.Fatalf("effective sell after enroll %+v", sell)
	}
}

func TestServiceCredentialSellPauseRefused(t *testing.T) {
	dir := t.TempDir()
	uptime := filepath.Join(dir, "uptime")
	if err := os.WriteFile(uptime, []byte("1 1\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	a := newTestAgent(t, "http://127.0.0.1:9", dir, uptime, "", "")
	a.state.DeviceID = testDevice
	out := a.runJob(context.Background(), api.Job{JobID: "svc", Kind: api.KindSellPause, DeviceID: testDevice})
	if out.Passed || out.Reason != "sell_pause requires owner authorization" {
		t.Fatalf("service credential pause %+v", out)
	}
	if got := a.effectiveSell(); got.SellState == api.SellPaused {
		t.Fatalf("must stay unpaused %+v", got)
	}
}

func TestOwnerSellPauseStillApplies(t *testing.T) {
	a := newOwnerTestAgent(t)
	startTestOwner(t, a)
	out := a.sellPauseOwner(context.Background(), api.Job{Kind: api.KindSellPause, DeviceID: testDevice})
	if !out.Passed || out.SellState != api.SellPaused {
		t.Fatalf("owner pause %+v", out)
	}
}