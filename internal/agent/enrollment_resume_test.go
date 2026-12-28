package agent

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/FyberLabs/hypermesh-host/internal/api"
	"github.com/FyberLabs/hypermesh-host/internal/tunnel"
)

func TestResumeSyntheticEnrollment(t *testing.T) {
	for _, committed := range []bool{false, true} {
		t.Run(fmt.Sprintf("committed=%v", committed), func(t *testing.T) {
			cfg := Config{StateDir: t.TempDir(), ControlPlaneURL: "https://api.test.hyperme.sh", TenantID: "8f8e8d8c-7b6a-4a59-8c3d-2e1f0a9b8c7d", UpdateChannel: "test", ManagedDeviceID: "cbb164d9-6b66-4d2f-b302-b62fd354e263", HostName: "agx64-1", WGIface: "hmtest", TestFixtureTerms: "hypermesh-terms-inline-2026-11-05-r1", EnrollToken: strings.Repeat("a", 32)}
			ctx := context.Background()
			client := api.NewClient(cfg.ControlPlaneURL, cfg.TenantID)
			a := &Agent{cfg: cfg, client: client}
			var original api.ManagedEnrollRequest
			code, calls, registrations := 0, 0, 0
			client.HTTP.Transport = enrollmentRoundTripper(func(r *http.Request) (*http.Response, error) {
				var req api.ManagedEnrollRequest
				if json.NewDecoder(r.Body).Decode(&req) != nil || !strings.HasSuffix(r.URL.Path, cfg.ManagedDeviceID) {
					t.Fatal("bad request")
				}
				if calls == 0 {
					original = req
				} else if req != original {
					t.Fatal("changed request")
				}
				calls++
				if registrations == 0 && (committed || code == 200) {
					registrations++
				}
				if code == 0 {
					return nil, io.ErrUnexpectedEOF
				}
				return &http.Response{StatusCode: code, Body: io.NopCloser(strings.NewReader(fmt.Sprintf(`{"synthetic_terms_version":%q}`, cfg.TestFixtureTerms)))}, nil
			})
			digest := (pendingRequest{Request: api.ManagedEnrollRequest{EnrollToken: cfg.EnrollToken}}).digest()
			dir := filepath.Join(cfg.StateDir, "enrollment-keys", digest)
			_, pub, err := tunnel.LoadOrCreatePrivateKey(dir)
			if err != nil {
				t.Fatal(err)
			}
			if _, err = a.enrollManaged(ctx, dir, pub); err == nil {
				t.Fatal("unexpected confirmation")
			}
			journalPath := filepath.Join(cfg.StateDir, pendingTest)
			journal, err := privateBytes(journalPath)
			if err != nil || strings.Contains(string(journal), cfg.EnrollToken) {
				t.Fatal("missing or plaintext staging")
			}
			cfg.EnrollToken = ""
			b := &Agent{cfg: cfg, client: client}
			count := calls
			b.cfg.HostName = "other"
			if b.resumeTest(ctx) != errRecoveryBlocked {
				t.Fatal("changed alias")
			}
			b.cfg = cfg
			for _, name := range []string{leaseFile, sellOwnerFile, "maintenance.json", stateFile} {
				path := filepath.Join(cfg.StateDir, name)
				if err := os.WriteFile(path, []byte("{}"), 0600); err != nil {
					t.Fatal(err)
				}
				if b.resumeTest(ctx) != errRecoveryBlocked {
					t.Fatal(name)
				}
				if err := os.Remove(path); err != nil {
					t.Fatal(err)
				}
			}
			if calls != count {
				t.Fatal("contacted Plane while blocked")
			}
			for _, code = range []int{0, 0, 401, 403, 404, 409} {
				want := errRecoveryBlocked
				if code == 0 {
					want = ErrRecoveryRetry
				}
				if b.resumeTest(ctx) != want || cfg.SyntheticLabReceiptCurrent() {
					t.Fatalf("incorrect result for %d", code)
				}
			}
			code = 200
			if err := b.resumeTest(ctx); err != nil {
				t.Fatal(err)
			}
			count = calls
			if b.resumeTest(ctx) != nil || !cfg.SyntheticLabReceiptCurrent() || registrations != 1 {
				t.Fatal("recovery failed")
			}
			for _, path := range []string{filepath.Join(cfg.StateDir, pendingTest), filepath.Join(dir, "managed-device-secret.json")} {
				if _, err := os.Stat(path); !os.IsNotExist(err) {
					t.Fatal("staging retained")
				}
			}
			// Simulate a crash after publication and before staging cleanup.
			st, err := b.loadState()
			if err != nil || writeJSON0600(filepath.Join(dir, "managed-device-secret.json"), st.DeviceSecret) != nil || os.WriteFile(journalPath, journal, 0600) != nil {
				t.Fatal("stage cleanup fixture")
			}
			launch := &Agent{cfg: cfg, client: client, log: slog.Default()}
			if err := launch.ensureEnrolled(ctx); err != nil || launch.keyDir != dir || calls != count {
				t.Fatal("launch did not reuse registration")
			}
			if _, err := os.Stat(journalPath); !os.IsNotExist(err) {
				t.Fatal("restart left staging")
			}
		})
	}
}

func TestStagingUnderSystemAlias(t *testing.T) {
	parent := t.TempDir()
	alias := filepath.Join(t.TempDir(), "var")
	if err := os.Symlink(parent, alias); err != nil {
		t.Skip(err)
	}
	dir := filepath.Join(alias, "slot", "enrollment-keys", "digest")
	if err := os.MkdirAll(dir, 0700); err != nil {
		t.Fatal(err)
	}
	if !ordinaryKeyDirs(dir) {
		t.Fatal("blocked parent alias")
	}
	link := filepath.Join(filepath.Dir(dir), "other")
	if err := os.Symlink(dir, link); err != nil {
		t.Fatal(err)
	}
	if ordinaryKeyDirs(link) {
		t.Fatal("followed staged key link")
	}
}
