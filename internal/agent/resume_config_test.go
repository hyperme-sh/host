package agent

import (
	"context"
	"testing"

	"github.com/FyberLabs/hypermesh-host/terms"
)

func TestResumeNamesOnlyInvalidSettings(t *testing.T) {
	valid := Config{TestFixtureTerms: terms.Version, UpdateChannel: "test", ControlPlaneURL: labPlane, TenantID: labTenant, ManagedDeviceID: "cbb164d9-6b66-4d2f-b302-b62fd354e263", HostName: "agx64-1", WGIface: "hmtest", StateDir: t.TempDir()}
	if err := valid.validateResumeConfig(); err != nil {
		t.Fatal(err)
	}
	for key, change := range map[string]func(*Config, string){
		"TEST_FIXTURE_TERMS": func(c *Config, v string) { c.TestFixtureTerms = v },
		"UPDATE_CHANNEL":     func(c *Config, v string) { c.UpdateChannel = v },
		"CONTROL_PLANE_URL":  func(c *Config, v string) { c.ControlPlaneURL = v },
		"TENANT_ID":          func(c *Config, v string) { c.TenantID = v },
		"MANAGED_DEVICE_ID":  func(c *Config, v string) { c.ManagedDeviceID = v },
		"HOST_NAME":          func(c *Config, v string) { c.HostName = v },
		"WG_IFACE":           func(c *Config, v string) { c.WGIface = v },
		"STATE_DIR":          func(c *Config, v string) { c.StateDir = v },
	} {
		for _, value := range []string{"", "private/value"} {
			c := valid
			change(&c, value)
			err := RunEnrollCLI(context.Background(), c, []string{"--resume-test-profile"})
			if err == nil || err.Error() != "hypermesh: missing or invalid TEST recovery configuration: HYPERMESH_"+key {
				t.Errorf("incorrect diagnostic for %s", key)
			}
		}
	}
}
