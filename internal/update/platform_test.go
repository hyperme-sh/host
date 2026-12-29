package update

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

func TestUnsupportedUpdatePlatform(t *testing.T) {
	for _, goos := range []string{"darwin", "windows", "unknown"} {
		hooks := Hooks{ReadFile: func(string) ([]byte, error) { t.Fatal("non-Linux updater read installation files"); return nil, nil }, Install: func(string, []byte, string) (string, error) {
			t.Fatal("non-Linux updater installed Linux payload")
			return "", nil
		}}
		plan, err := tickForOS(goos, context.Background(), Config{Channel: "test", Arch: "amd64"}, hooks)
		if err != nil || plan.Action != ActionOff {
			t.Fatal(plan, err)
		}
	}
}

func TestInstalledProfileRestart(t *testing.T) {
	const managedBinary = "/usr/local/lib/host-health/hypermesh-agent-test"
	const managedState = "/var/lib/hypermesh-test/4538ae52-52df-44ac-99c6-38b51e7420c1"
	const haloBinary = "/etc/hypermesh-halo-test/hypermesh-agent"
	const haloState = "/var/lib/hypermesh-halo-test"
	for _, tc := range []struct {
		platform, binary, state, channel, executable string
		args                                         []string
	}{
		{"linux", managedBinary, managedState, "test", "/usr/bin/systemctl", []string{"--no-block", "restart", "hypermesh-agent-test.service"}},
		{"darwin", managedBinary, "/private" + managedState, "test", "/bin/launchctl", []string{"kickstart", "-k", "system/com.fyberlabs.hypermesh-agent-test"}},
		{"darwin", managedBinary, managedState, "test", "/bin/launchctl", []string{"kickstart", "-k", "system/com.fyberlabs.hypermesh-agent-test"}},
		{"linux", managedBinary, managedState, "prod", "", nil},
		{"darwin", managedBinary, managedState, "prod", "", nil},
		{"linux", StandardAgentBinary, managedState, "test", "", nil},
		{"linux", managedBinary, StandardAgentState, "test", "", nil},
		{"linux", managedBinary, "/private" + managedState, "test", "", nil},
		{"linux", managedBinary, managedState + "/nested", "test", "", nil},
		{"linux", managedBinary, "/var/lib/hypermesh-test/current", "test", "", nil},
		{"linux", managedBinary, "/var/lib/hypermesh-test/00000000-0000-0000-0000-000000000000", "test", "", nil},
		{"linux", haloBinary, haloState, "test", "/usr/bin/systemctl", []string{"--no-block", "restart", "hypermesh-halo-test-agent.service"}},
		{"linux", "/etc/hypermesh-forum-test/hypermesh-agent", "/var/lib/hypermesh-forum-test", "test", "/usr/bin/systemctl", []string{"--no-block", "restart", "hypermesh-forum-test-agent.service"}},
		{"linux", StandardAgentBinary, StandardAgentState, "prod", "/usr/bin/systemctl", []string{"--no-block", "restart", "hypermesh-agent"}},
		{"darwin", StandardAgentBinary, StandardAgentState, "test", "/bin/launchctl", []string{"kickstart", "-k", "system/com.fyberlabs.hypermesh-agent"}},
		{"darwin", StandardAgentBinary, "/private" + StandardAgentState, "prod", "/bin/launchctl", []string{"kickstart", "-k", "system/com.fyberlabs.hypermesh-agent"}},
		{"linux", haloBinary, StandardAgentState, "test", "", nil},
		{"linux", StandardAgentBinary, haloState, "test", "", nil},
		{"linux", haloBinary, haloState, "prod", "", nil},
		{"darwin", haloBinary, haloState, "test", "", nil},
		{"darwin", "/tmp/hypermesh-agent", StandardAgentState, "test", "", nil},
		{"darwin", StandardAgentBinary, "/tmp/custom-state", "test", "", nil},
	} {
		r, err := installedAgentRestart(tc.platform, tc.binary, tc.state, tc.channel)
		if (err == nil) != (tc.executable != "") || r.program != tc.executable || !slices.Equal(r.args, tc.args) {
			t.Errorf("%s %s %s %s: got %+v (%v)", tc.platform, tc.binary, tc.state, tc.channel, r, err)
		}
	}
}

func TestMovingSignedUpdatePlatformContract(t *testing.T) {
	for _, tc := range []struct {
		name, platform, arch, artifact, currentChannel string
		want                                           Action
	}{
		{"apple silicon", "darwin", "arm64", "darwin_arm64", "test", ActionInstall},
		{"AMD Halo", "linux", "amd64", "linux_amd64", "test", ActionInstall},
		{"mac rejects Linux ARM", "darwin", "arm64", "linux_arm64", "test", ActionReject},
		{"linux rejects Mac ARM", "linux", "arm64", "darwin_arm64", "test", ActionReject},
		{"mac prod stays separate", "darwin", "arm64", "darwin_arm64", "prod", ActionReject},
	} {
		t.Run(tc.name, func(t *testing.T) {
			m := Manifest{Channel: "test", Version: "0.0.229", Build: 229, Commit: strings.Repeat("b", 40), ReleaseID: "229-bbbbbbbbbbbb"}
			manifest, err := json.Marshal(m)
			if err != nil {
				t.Fatal(err)
			}
			payload, signature := []byte("agent for "+tc.artifact), []byte("signature fixture")
			name := "hypermesh-agent_" + m.Version + "_" + tc.artifact
			sums := []byte(fmt.Sprintf("%x  %s\n%x  %s\n", sha256.Sum256(payload), name, sha256.Sum256(manifest), ManifestName))
			dir := t.TempDir()
			cfg := Config{Channel: "test", CurrentChannel: tc.currentChannel, CurrentBuild: 228,
				CurrentCommit: strings.Repeat("a", 40), Arch: tc.arch, BinaryPath: filepath.Join(dir, "agent"), MarkerPath: filepath.Join(dir, MarkerName)}
			verified, installed, restarted := false, false, false
			plan, err := tickForOS(tc.platform, context.Background(), cfg, Hooks{
				Source:   planeSource(m, sums, signature, manifest, name, payload),
				ReadFile: func(string) ([]byte, error) { return []byte("trusted fixture key"), nil },
				Verify:   func(_, _, _ []byte) error { verified = true; return nil },
				Install: func(dest string, got []byte, _ string) (string, error) {
					if !verified || !slices.Equal(got, payload) || dest != cfg.BinaryPath {
						t.Fatal("wrong or unverified artifact selected")
					}
					installed = true
					return dest + ".pre-228", nil
				},
				Restart: func(context.Context) error {
					marker, err := ReadMarker(cfg.MarkerPath)
					if !installed || err != nil || marker == nil || marker.Build != m.Build {
						t.Fatal("restart without the candidate pending on disk", marker, err)
					}
					restarted = true
					return nil
				},
			})
			wantInstall := tc.want == ActionInstall
			if err != nil || plan.Action != tc.want || installed != wantInstall || restarted != wantInstall {
				t.Fatalf("%+v, %v, installed=%v, restarted=%v", plan, err, installed, restarted)
			}
		})
	}
}
