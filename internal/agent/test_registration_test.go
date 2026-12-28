//go:build linux || darwin

package agent

import (
	"context"
	"crypto/sha256"
	"fmt"
	"io"
	"net/http"
	"os"
	"strings"
	"testing"

	"github.com/FyberLabs/hypermesh-host/internal/api"
)

func TestScopedRecovery(t *testing.T) {
	for _, mode := range []string{"accepted", "unchanged", "denied", "conflict", "browser", "lease", "production", "interrupted", "pending"} {
		t.Run(mode, func(t *testing.T) {
			cfg := Config{StateDir: t.TempDir(), ControlPlaneURL: defaultControlPlane, TenantID: "4592ac2e-5786-4100-a324-c06ceaff6211", ManagedDeviceID: "cbb164d9-6b66-4d2f-b302-b62fd354e263", HostName: "test-host", EnrollToken: "fresh-owner-grant"}
			if mode == "production" {
				cfg.ControlPlaneURL = "https://production.example"
			}
			st := cfg.RegisteredProfileState("old-dir", "old", "old-secret")
			st.EnrollTokenHash = fmt.Sprintf("%x", sha256.Sum256([]byte("previous")))
			digest := fmt.Sprintf("%x", sha256.Sum256([]byte(cfg.EnrollToken)))
			if mode == "browser" {
				st.EnrollTokenHash = ""
			}
			if mode == "unchanged" {
				st.EnrollTokenHash = digest
			}
			a := &Agent{cfg: cfg, client: api.NewClient(cfg.ControlPlaneURL, cfg.TenantID)}
			if err := a.saveState(st); err != nil {
				t.Fatal(err)
			}
			if mode == "lease" {
				if err := os.WriteFile(cfg.StateDir+"/lease.json", []byte("{}"), 0600); err != nil {
					t.Fatal(err)
				}
			}
			if err := a.saveSell(SellPosture{SellState: api.SellPaused}); err != nil {
				t.Fatal(err)
			}
			if mode == "pending" {
				checkpoint := fmt.Sprintf(`{"schema":1,"base":%q,"tenant_id":%q,"device_id":%q,"request_id":%q,"pending":"rotation"}`, cfg.ControlPlaneURL, cfg.TenantID, st.DeviceID, st.DeviceID)
				if err := os.WriteFile(machineIdentityPath(cfg), []byte(checkpoint), 0600); err != nil {
					t.Fatal(err)
				}
			}
			before, _ := os.ReadFile(a.sellPath())
			calls := 0
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			a.client.HTTP.Transport = enrollmentRoundTripper(func(req *http.Request) (*http.Response, error) {
				calls++
				if req.URL.Path != api.PathEnroll+"/"+cfg.ManagedDeviceID || req.Header.Get("Authorization") != "" {
					t.Fatal("unexpected recovery scope")
				}
				code := 204
				switch mode {
				case "denied":
					code = 401
				case "conflict":
					code = 409
				case "interrupted":
					cancel()
					code = 503
				}
				return &http.Response{StatusCode: code, Body: io.NopCloser(strings.NewReader(""))}, nil
			})
			next, err := a.recoverRegistration(ctx, st, digest)
			if mode == "interrupted" {
				if err == nil || calls != 1 {
					t.Fatal("expected bounded cancellation")
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			want := 0
			if mode == "accepted" || mode == "denied" || mode == "conflict" {
				want = 1
			}
			if mode == "accepted" {
				if next.EnrollTokenHash != digest || next.DeviceSecret == st.DeviceSecret || next.DeviceID != st.DeviceID {
					t.Fatal("replacement missing or wrong device")
				}
				if _, err = a.recoverRegistration(ctx, next, digest); err != nil {
					t.Fatal(err)
				}
			} else if next.DeviceSecret != st.DeviceSecret || next.EnrollTokenHash != st.EnrollTokenHash {
				t.Fatal("unexpected replacement")
			}
			after, _ := os.ReadFile(a.sellPath())
			if calls != want || string(before) != string(after) {
				t.Fatal("unexpected requests or owner posture change")
			}
		})
	}
}
