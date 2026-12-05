//go:build linux || darwin

package installer

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"syscall"
)

const (
	macHomebrewPrefix = "/opt/homebrew"
	macToolDirectory  = "/usr/local/libexec/hypermesh"
	macWireGuardGo    = macToolDirectory + "/wireguard-go"
	macWG             = macToolDirectory + "/wg"
	macToolLimit      = 32 << 20
)

var macSetupTools = [...]struct{ destination, formula string }{
	{macWireGuardGo, "wireguard-go"},
	{macWG, "wireguard-tools"},
}

type macSetupTool struct {
	Name        string `json:"name"`
	Destination string `json:"destination"`
	Status      string `json:"status"`
	Source      string `json:"source,omitempty"`
	SHA256      string `json:"sha256,omitempty"`
	Blocker     string `json:"blocker,omitempty"`
}

type macSetupPlan struct {
	SchemaVersion     int            `json:"schema_version"`
	OS                string         `json:"os"`
	Architecture      string         `json:"architecture"`
	Reviewable        bool           `json:"reviewable"`
	RequiresElevation bool           `json:"requires_elevation"`
	Tools             []macSetupTool `json:"tools"`
	PlanSHA256        string         `json:"plan_sha256"`
}

func macSetupDigest(plan macSetupPlan) string {
	plan.PlanSHA256 = ""
	data, _ := json.Marshal(plan)
	return macDigest(data)
}

func macSetupSource(name string) string {
	return filepath.Join(macHomebrewPrefix, "bin", name)
}

// Read the installed file from the same protected location used by the service.
func readInstalledMacTool(root, dest string, owner uint32) ([]byte, error) {
	path := macPath(root, dest)
	if _, err := os.Lstat(path); err != nil {
		return nil, err
	}
	raw, err := macReadOwned(path, 0o755, macToolLimit, owner)
	if err == nil && len(raw) == 0 {
		return nil, fmt.Errorf("installed executable is empty")
	}
	return raw, err
}

// Homebrew's bin entries may be symlinks into its Cellar. Root confines those
// lookups to the prefix, and setup copies the reviewed bytes without running them.
func readMacHomebrewTool(root, name string) ([]byte, error) {
	brew, err := os.OpenRoot(macPath(root, macHomebrewPrefix))
	if err != nil {
		return nil, err
	}
	defer brew.Close()
	file, err := brew.OpenFile(filepath.Join("bin", name), os.O_RDONLY|syscall.O_NONBLOCK, 0)
	if err != nil {
		return nil, err
	}
	defer file.Close()
	info, err := file.Stat()
	if err != nil || !info.Mode().IsRegular() || info.Mode().Perm()&0o111 == 0 {
		return nil, fmt.Errorf("Homebrew input is not an executable regular file")
	}
	raw, err := io.ReadAll(io.LimitReader(file, macToolLimit+1))
	if err != nil || len(raw) == 0 || len(raw) > macToolLimit {
		return nil, fmt.Errorf("cannot read Homebrew tool within the size limit")
	}
	return raw, nil
}

func inspectMacSetup(root string, owner uint32) macSetupPlan {
	plan := macSetupPlan{SchemaVersion: 1, OS: "darwin", Architecture: "arm64", Reviewable: true}
	for _, spec := range macSetupTools {
		dest := spec.destination
		tool := macSetupTool{Name: filepath.Base(dest), Destination: dest}
		raw, err := readInstalledMacTool(root, dest, owner)
		switch {
		case err == nil:
			tool.Status, tool.SHA256 = "installed", macDigest(raw)
		case errors.Is(err, os.ErrNotExist):
			source, err := readMacHomebrewTool(root, tool.Name)
			if err != nil {
				tool.Status = "blocked"
				tool.Blocker = fmt.Sprintf("prepare a readable executable at %s with Apple silicon Homebrew", macSetupSource(tool.Name))
				plan.Reviewable = false
				break
			}
			tool.Status, tool.Source, tool.SHA256 = "install", macSetupSource(tool.Name), macDigest(source)
			plan.RequiresElevation = true
		default:
			tool.Status = "blocked"
			tool.Blocker = fmt.Sprintf("repair the protected tool or directory at %s", dest)
			plan.Reviewable = false
		}
		plan.Tools = append(plan.Tools, tool)
	}
	plan.PlanSHA256 = macSetupDigest(plan)
	return plan
}

func installMacPackages(ctx context.Context, root string, owner uint32, brew func(context.Context, ...string) ([]byte, error)) error {
	var missing []string
	for _, tool := range macSetupTools {
		name := filepath.Base(tool.destination)
		if _, err := readInstalledMacTool(root, tool.destination, owner); err == nil {
			continue
		} else if !errors.Is(err, os.ErrNotExist) {
			return fmt.Errorf("repair the protected tool or directory at %s", tool.destination)
		}
		if _, err := readMacHomebrewTool(root, name); err == nil {
			continue
		} else if !errors.Is(err, os.ErrNotExist) {
			return fmt.Errorf("repair the Homebrew tool at %s", macSetupSource(name))
		}
		missing = append(missing, tool.formula)
	}
	if len(missing) == 0 {
		return nil
	}
	installed, err := brew(ctx, "list", "--formula", "--full-name")
	if err != nil {
		return fmt.Errorf("cannot list Apple silicon Homebrew formulas: %w", err)
	}
	known := strings.Fields(string(installed))
	args := []string{"install", "--formula"}
	for _, formula := range missing {
		qualified := "homebrew/core/" + formula
		if slices.Contains(known, formula) || slices.Contains(known, qualified) {
			return fmt.Errorf("Homebrew formula %s is installed but its tool is missing; repair the formula before continuing", formula)
		}
		args = append(args, qualified)
	}
	if _, err := brew(ctx, args...); err != nil {
		return fmt.Errorf("install missing WireGuard formulas with Homebrew: %w", err)
	}
	return nil
}

func applyMacSetup(root string, owner uint32, plan macSetupPlan, approved string) error {
	if plan.SchemaVersion != 1 || plan.OS != "darwin" || plan.Architecture != "arm64" ||
		!plan.Reviewable || len(plan.Tools) != len(macSetupTools) ||
		!macSHA.MatchString(approved) || plan.PlanSHA256 != approved || macSetupDigest(plan) != approved {
		return fmt.Errorf("macOS prerequisites require a reviewed plan for Apple silicon")
	}
	var install [len(macSetupTools)][]byte
	for i, spec := range macSetupTools {
		dest := spec.destination
		tool := plan.Tools[i]
		name := filepath.Base(dest)
		if tool.Name != name || tool.Destination != dest || !macSHA.MatchString(tool.SHA256) ||
			(tool.Status != "installed" && tool.Status != "install") ||
			(tool.Status == "install" && tool.Source != macSetupSource(name)) ||
			(tool.Status == "installed" && tool.Source != "") {
			return fmt.Errorf("invalid reviewed macOS tool entry for %s", name)
		}
		raw, err := readInstalledMacTool(root, dest, owner)
		if err == nil {
			if macDigest(raw) != tool.SHA256 {
				return fmt.Errorf("installed %s differs from the reviewed bytes; preserve it and plan again", name)
			}
			continue
		}
		if tool.Status != "install" || !errors.Is(err, os.ErrNotExist) {
			return fmt.Errorf("cannot use the protected location for %s; plan again", name)
		}
		raw, err = readMacHomebrewTool(root, name)
		if err != nil || macDigest(raw) != tool.SHA256 {
			return fmt.Errorf("Homebrew %s changed after planning; review a fresh plan", name)
		}
		install[i] = raw
	}

	for i, raw := range install {
		if raw == nil {
			continue
		}
		path := macPath(root, macSetupTools[i].destination)
		if err := macDirectoryMode(filepath.Dir(path), true, false, 0o755); err != nil {
			return err
		}
		if err := macWriteFileLimit(path, raw, 0o755, false, false, macToolLimit); err != nil {
			return fmt.Errorf("install %s: %w", plan.Tools[i].Name, err)
		}
	}
	return nil
}
