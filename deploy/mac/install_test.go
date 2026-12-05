package mac_test

import (
	"os"
	"strings"
	"testing"
)

func TestAgentPlistRunsBinary(t *testing.T) {
	body := string(mustRead(t, "com.fyberlabs.hypermesh-agent.plist"))
	for _, needle := range []string{
		"<string>com.fyberlabs.hypermesh-agent</string>",
		"<string>/usr/local/bin/hypermesh-agent</string>",
		"<key>WorkingDirectory</key>",
		"<string>/var/lib/hypermesh</string>",
		"<key>KeepAlive</key>",
		"<true/>",
		"<string>/usr/local/libexec/hypermesh:/usr/bin:/bin:/usr/sbin:/sbin</string>",
	} {
		if !strings.Contains(body, needle) {
			t.Fatalf("agent plist missing %s", needle)
		}
	}
	if strings.Contains(body, "/bin/sh") {
		t.Fatal("agent plist must run hypermesh-agent, which reads agent.env itself")
	}
	assertNoHomebrew(t, body)
	assertPathDirs(t, body, "/usr/local/libexec/hypermesh", "/usr/bin", "/bin", "/usr/sbin", "/sbin")
}

func TestWireGuardPlistOwnsUtun(t *testing.T) {
	body := string(mustRead(t, "com.fyberlabs.hypermesh-wg.plist"))
	for _, needle := range []string{
		"<string>com.fyberlabs.hypermesh-wg</string>",
		"<string>/usr/local/libexec/hypermesh/wireguard-go</string>",
		"<string>-f</string>",
		"<string>utun8</string>",
		"<key>KeepAlive</key>",
		"<string>/usr/bin:/bin:/usr/sbin:/sbin</string>",
	} {
		if !strings.Contains(body, needle) {
			t.Fatalf("wg plist missing %s", needle)
		}
	}
	assertNoHomebrew(t, body)
	assertPathDirs(t, body, "/usr/bin", "/bin", "/usr/sbin", "/sbin")
}

func TestCaffeinatePlistKeepsTheMacAwakeOnAC(t *testing.T) {
	body := string(mustRead(t, "com.fyberlabs.hypermesh-caffeinate.plist"))
	for _, needle := range []string{
		"<string>com.fyberlabs.hypermesh-caffeinate</string>",
		"<key>RunAtLoad</key>\n\t<true/>",
		"<key>KeepAlive</key>\n\t<true/>",
		"<string>/usr/bin/caffeinate</string>\n\t\t<string>-s</string>",
	} {
		if !strings.Contains(body, needle) {
			t.Fatalf("caffeinate plist missing %s", needle)
		}
	}
	for _, argument := range []string{"-i", "-m", "-d"} {
		if strings.Contains(body, "<string>"+argument+"</string>") {
			t.Fatalf("caffeinate plist applies an assertion outside AC power: %s", argument)
		}
	}
	assertNoHomebrew(t, body)
}

func TestInstallDocumentsProtectedBinaries(t *testing.T) {
	body := string(mustRead(t, "README.md"))
	const rootBin = "/usr/local/libexec/hypermesh"
	firstInstall := strings.Index(body, "sudo install ")
	if firstInstall < 0 {
		t.Fatal("README missing agent binary installation")
	}
	for _, command := range []string{"sudo mkdir -p", "sudo chown root:wheel", "sudo chmod 0755"} {
		found := false
		for _, line := range strings.Split(body[:firstInstall], "\n") {
			if !strings.HasPrefix(line, command+" ") {
				continue
			}
			for _, arg := range strings.Fields(strings.TrimPrefix(line, command)) {
				if arg == "/usr/local/bin" {
					found = true
				}
			}
		}
		if !found {
			t.Fatalf("README must prepare /usr/local/bin with %s before installing the agent", command)
		}
	}

	packages := strings.Index(body, "\n./hypermesh-host apply-setup --install-packages > mac-setup-plan.json\n")
	plan := strings.Index(body, "./hypermesh-host plan-setup > mac-setup-plan.json")
	apply := strings.Index(body, "sudo ./hypermesh-host apply-setup --plan mac-setup-plan.json --approve-plan REVIEWED_PLAN_SHA256")
	metal := strings.Index(body, "sudo install -o root -g wheel -m 0755 llama.cpp-v0.5.0/build/bin/llama-server "+rootBin+"/llama-server")
	if packages < firstInstall || plan < packages || apply < plan || metal < apply {
		t.Fatal("README must document unprivileged Homebrew setup and reviewed WireGuard staging before installing the optional Metal runner")
	}
	tools := body[apply:metal]
	if !strings.Contains(tools, rootBin) || !strings.Contains(tools, "The LaunchDaemons execute the protected copies.") {
		t.Fatal("README must describe the protected WireGuard files used by LaunchDaemons")
	}
	assertNoHomebrew(t, string(mustRead(t, "com.fyberlabs.hypermesh-agent.plist")))
	assertNoHomebrew(t, string(mustRead(t, "com.fyberlabs.hypermesh-wg.plist")))
}

func assertNoHomebrew(t *testing.T, body string) {
	t.Helper()
	if strings.Contains(body, "homebrew") || strings.Contains(body, "/opt/") {
		t.Fatalf("launchd file references a user-writable prefix:\n%s", body)
	}
}

func assertPathDirs(t *testing.T, body string, want ...string) {
	t.Helper()
	const key = "<key>PATH</key>\n\t\t<string>"
	i := strings.Index(body, key)
	if i < 0 {
		t.Fatal("PATH missing")
	}
	rest := body[i+len(key):]
	end := strings.Index(rest, "</string>")
	if end < 0 {
		t.Fatal("PATH string not closed")
	}
	got := strings.Split(rest[:end], ":")
	if strings.Join(got, ":") != strings.Join(want, ":") {
		t.Fatalf("PATH %q want %q", got, want)
	}
}

func TestEnvExampleDefersToInstalledUpdateProfile(t *testing.T) {
	body := string(mustRead(t, "agent.env.example"))
	for _, needle := range []string{
		"HYPERMESH_CONTROL_PLANE_URL=https://api.test.hyperme.sh",
		"HYPERMESH_TENANT_ID=",
		"HYPERMESH_ENROLL_TOKEN=",
		"HYPERMESH_HOST_NAME=",
		"HYPERMESH_STATE_DIR=/var/lib/hypermesh",
		"HYPERMESH_GGUF_PATH=/var/lib/hypermesh/models/model.gguf",
		"HYPERMESH_WG_USERSPACE=1",
		"HYPERMESH_LICENSE_ACCEPT",
		"# HYPERMESH_UPDATE_CHANNEL=",
	} {
		if !strings.Contains(body, needle) {
			t.Fatalf("env example missing %s", needle)
		}
	}
	for _, line := range strings.Split(body, "\n") {
		line = strings.TrimSpace(line)
		if strings.HasPrefix(line, "HYPERMESH_UPDATE_CHANNEL=") {
			t.Fatalf("darwin example overrides the installed update channel: %s", line)
		}
		if strings.HasPrefix(line, "HYPERMESH_LICENSE_ACCEPT=") {
			t.Fatalf("darwin example accepted the Terms: %s", line)
		}
	}
}

func mustRead(t *testing.T, name string) []byte {
	t.Helper()
	b, err := os.ReadFile(name)
	if err != nil {
		t.Fatal(err)
	}
	return b
}
