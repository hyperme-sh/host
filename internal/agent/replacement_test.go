package agent

import (
	"crypto/sha256"
	"fmt"
	"os"
	"path/filepath"
	"testing"

	"github.com/FyberLabs/hypermesh-host/internal/api"
)

func TestReserveReplacement(t *testing.T) {
	for _, scenario := range []string{"fresh", "lease", "maintenance", "owner", "paused", "existing", "browser", "alias", "same", "grant", "production", "symlink"} {
		t.Run(scenario, func(t *testing.T) {
			base := t.TempDir()
			old := filepath.Join(base, "previous")
			cfg := Config{StateDir: old, ControlPlaneURL: defaultControlPlane, TenantID: "8f8e8d8c-7b6a-4a59-8c3d-2e1f0a9b8c7d", ManagedDeviceID: "cbb164d9-6b66-4d2f-b302-b62fd354e263", HostName: "agx64-1", EnrollToken: "fresh", WGIface: "hmtest2"}
			a := Agent{cfg: cfg}
			st := cfg.RegisteredProfileState("", "", "old")
			st.EnrollTokenHash = fmt.Sprintf("%x", sha256.Sum256([]byte("old")))
			cfg.StateDir = filepath.Join(base, "replacement")
			cfg.ManagedDeviceID = "cbb164d9-6b66-4d2f-b302-b62fd354e264"
			sell := SellPosture{SellState: api.SellSelling}
			switch scenario {
			case "browser":
				st.EnrollTokenHash = ""
			case "alias":
				cfg.HostName = "other"
			case "same":
				cfg.ManagedDeviceID = st.DeviceID
			case "production":
				cfg.ControlPlaneURL = "https://production.example"
			case "grant":
				cfg.EnrollToken = "old"
			case "paused":
				sell.SellState = api.SellPaused
			case "existing":
				if err := os.Mkdir(cfg.StateDir, 0700); err != nil {
					t.Fatal(err)
				}
			case "symlink":
				if err := os.Symlink(old, cfg.StateDir); err != nil {
					t.Skip(err)
				}
			}
			if err := a.saveState(st); err != nil {
				t.Fatal(err)
			}
			if err := writeJSON0600(a.sellPath(), sell); err != nil {
				t.Fatal(err)
			}
			if marker := map[string]string{"lease": leaseFile, "maintenance": "maintenance.json", "owner": sellOwnerFile}[scenario]; marker != "" {
				if err := writeJSON0600(filepath.Join(old, marker), true); err != nil {
					t.Fatal(err)
				}
			}
			err := cfg.reserveReplacement(old)
			if scenario != "fresh" {
				if err == nil {
					t.Fatal("unsafe replacement")
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			if entries, err := os.ReadDir(cfg.StateDir); err != nil || len(entries) != 0 {
				t.Fatal("replacement must start empty")
			}
			if cfg.reserveReplacement(old) == nil {
				t.Fatal("reservation clobbered on retry")
			}
			if got, err := a.loadState(); err != nil || got.DeviceSecret != "old" {
				t.Fatal("old identity changed")
			}
		})
	}
}
