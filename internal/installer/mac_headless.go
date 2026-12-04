//go:build linux || darwin

package installer

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	mac "github.com/FyberLabs/hypermesh-host/deploy/mac"
)

const macWireGuardLabel = "com.fyberlabs.hypermesh-wg"

type macLaunchDaemon struct {
	label string
	plist string
}

var macHostDaemons = []macLaunchDaemon{
	{label: macWireGuardLabel, plist: mac.WireGuardPlist},
	{label: "com.fyberlabs.hypermesh-agent", plist: mac.AgentPlist},
}

var macCaffeinate = macLaunchDaemon{
	label: "com.fyberlabs.hypermesh-caffeinate", plist: mac.CaffeinatePlist,
}

func (daemon macLaunchDaemon) path() string {
	return "/Library/LaunchDaemons/" + daemon.label + ".plist"
}

func (daemon macLaunchDaemon) verify(root string, allowMissing bool) error {
	path := macPath(root, daemon.path())
	if err := macDirectory(filepath.Dir(path), false, false); err != nil {
		return err
	}
	if _, err := os.Lstat(path); os.IsNotExist(err) && allowMissing {
		return nil
	}
	raw, err := macRead(path, 0o644, 1<<20)
	if err != nil {
		return err
	}
	if string(raw) != daemon.plist {
		return fmt.Errorf("installed LaunchDaemon %s differs from the reviewed definition", daemon.label)
	}
	return nil
}

func (daemon macLaunchDaemon) bootstrap(ctx context.Context, d macRegistrationDeps) error {
	if err := macWriteFile(macPath(d.root, daemon.path()), []byte(daemon.plist), 0o644, false, false); err != nil {
		return fmt.Errorf("install LaunchDaemon %s: %w", daemon.label, err)
	}
	_, err := d.command(ctx, "/bin/launchctl", "bootstrap", "system", daemon.path())
	return err
}

func configureMacHeadlessPower(ctx context.Context, d macRegistrationDeps, scope string) error {
	raw, err := d.command(ctx, "/usr/bin/pmset", "-g", "custom")
	if err != nil {
		return fmt.Errorf("cannot read macOS power profiles: %w", err)
	}
	profiles := macPowerProfiles(string(raw))
	ac := profiles["AC Power"]
	if _, ok := ac["sleep"]; !ok {
		return fmt.Errorf("macOS AC power profile does not report the system sleep setting")
	}
	flag := "-c"
	if scope == "all" {
		if _, battery := profiles["Battery Power"]; battery {
			return fmt.Errorf("headless power scope all is for desktop Macs without an internal battery; use ac")
		}
		flag = "-a"
	}

	if err := macCaffeinate.verify(d.root, true); err != nil {
		return err
	}
	_, loadedErr := d.command(ctx, "/bin/launchctl", "print", "system/"+macCaffeinate.label)
	if loadedErr == nil {
		if err := macCaffeinate.verify(d.root, false); err != nil {
			return err
		}
	} else if !d.absent(loadedErr) {
		return fmt.Errorf("cannot determine caffeinate LaunchDaemon state: %w", loadedErr)
	}

	settings := []struct{ key, value string }{
		{"sleep", "0"}, {"displaysleep", "0"}, {"disksleep", "0"},
		{"standby", "0"}, {"autopoweroff", "0"}, {"powernap", "0"},
		{"womp", "1"}, {"autorestart", "1"},
	}
	args := []string{flag}
	for _, setting := range settings {
		if current, ok := ac[setting.key]; ok {
			ups := profiles["UPS Power"][setting.key]
			if current != setting.value || (scope == "all" && ups != "" && ups != setting.value) {
				args = append(args, setting.key, setting.value)
			}
		}
	}
	if len(args) > 1 {
		if _, err := d.command(ctx, "/usr/bin/pmset", args...); err != nil {
			return fmt.Errorf("cannot apply macOS headless power settings: %w", err)
		}
	}
	if loadedErr != nil {
		if err := macCaffeinate.bootstrap(ctx, d); err != nil {
			return fmt.Errorf("start caffeinate LaunchDaemon: %w", err)
		}
	}
	return nil
}

func macPowerProfiles(raw string) map[string]map[string]string {
	profiles := make(map[string]map[string]string)
	var profile map[string]string
	for _, line := range strings.Split(raw, "\n") {
		line = strings.TrimSpace(line)
		if name, header := strings.CutSuffix(line, ":"); header {
			profile = make(map[string]string)
			profiles[name] = profile
		} else if fields := strings.Fields(line); profile != nil && len(fields) >= 2 {
			profile[fields[0]] = fields[1]
		}
	}
	return profiles
}
