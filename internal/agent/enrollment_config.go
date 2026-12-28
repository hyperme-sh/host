package agent

import (
	"fmt"
	"path/filepath"
	"strings"

	"github.com/FyberLabs/hypermesh-host/terms"
)

// missingEnrollmentConfig only reports configuration keys, never their values.
// A saved identity (including the documented recovery override) needs no token.
func missingEnrollmentConfig(cfg Config, st State) error {
	var missing []string
	if strings.TrimSpace(cfg.TenantID) == "" {
		missing = append(missing, "HYPERMESH_TENANT_ID")
	}
	secret := st.DeviceSecret
	if secret == "" {
		secret = cfg.DeviceSecret
	}
	haveIdentity := strings.TrimSpace(st.DeviceID) != "" && strings.TrimSpace(secret) != ""
	if !haveIdentity && strings.TrimSpace(cfg.EnrollToken) == "" {
		missing = append(missing, "HYPERMESH_ENROLL_TOKEN")
	}
	if len(missing) == 0 {
		return nil
	}
	return fmt.Errorf("hypermesh: missing required configuration: %s; complete owner registration, or set the missing keys for secondary token enrollment before restarting the agent", strings.Join(missing, ", "))
}

// validateResumeConfig reports all profile problems before New can fail on
// the first one. Only constant names may enter the diagnostic.
func (c Config) validateResumeConfig() error {
	var invalid []string
	check := func(key string, ok bool) {
		if !ok {
			invalid = append(invalid, "HYPERMESH_"+key)
		}
	}
	check("TEST_FIXTURE_TERMS", c.TestFixtureTerms == terms.Version)
	check("UPDATE_CHANNEL", !c.defaultedChannel && c.UpdateChannel == "test")
	check("CONTROL_PLANE_URL", !c.defaultedPlane && c.ControlPlaneURL == labPlane)
	check("TENANT_ID", c.TenantID == labTenant)
	check("MANAGED_DEVICE_ID", uuidRE.MatchString(c.ManagedDeviceID) && c.ManagedDeviceID != "00000000-0000-0000-0000-000000000000")
	check("HOST_NAME", managedAlias.MatchString(c.HostName) && len(c.HostName) <= 100)
	check("WG_IFACE", c.validateManagedRuntime() == nil)
	check("STATE_DIR", filepath.IsAbs(c.StateDir) && filepath.Clean(c.StateDir) != defaultStateDir)
	check("HOST_TYPE", strings.TrimSpace(c.HostType) == "" || strings.EqualFold(strings.TrimSpace(c.HostType), HostTypeModel))
	check("ENROLL_TOKEN", c.EnrollToken == "")
	check("DEVICE_SECRET", c.DeviceSecret == "")
	check("REENROLL", !c.Reenroll)
	if len(invalid) > 0 {
		return fmt.Errorf("hypermesh: missing or invalid TEST recovery configuration: %s", strings.Join(invalid, ", "))
	}
	return nil
}
