//go:build linux || darwin

package installer

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func prepareMacSetupFixture(t *testing.T) string {
	t.Helper()
	root, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	for _, tool := range []struct{ pkg, name string }{
		{"wireguard-go", "wireguard-go"},
		{"wireguard-tools", "wg"},
	} {
		relative := filepath.Join("Cellar", tool.pkg, "fixture", "bin", tool.name)
		target := filepath.Join(macPath(root, macHomebrewPrefix), relative)
		source := macPath(root, macSetupSource(tool.name))
		if err := os.MkdirAll(filepath.Dir(target), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(target, []byte("reviewed "+tool.name), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.MkdirAll(filepath.Dir(source), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(filepath.Join("..", relative), source); err != nil {
			t.Fatal(err)
		}
	}
	return root
}

func TestMacSetupPlansAndStagesBothToolsIdempotently(t *testing.T) {
	root := prepareMacSetupFixture(t)
	owner := uint32(os.Geteuid())
	plan := inspectMacSetup(root, owner)
	if !plan.Reviewable || !plan.RequiresElevation || len(plan.Tools) != 2 {
		t.Fatalf("unexpected plan: %+v", plan)
	}
	for _, tool := range plan.Tools {
		if tool.Status != "install" || tool.Source != macSetupSource(tool.Name) || tool.SHA256 == "" {
			t.Fatalf("unexpected tool plan: %+v", tool)
		}
		if _, err := os.Lstat(macPath(root, tool.Destination)); !os.IsNotExist(err) {
			t.Fatalf("planning changed the protected directory: %v", err)
		}
	}
	if err := applyMacSetup(root, owner, plan, plan.PlanSHA256); err != nil {
		t.Fatal(err)
	}
	if err := os.RemoveAll(macPath(root, macHomebrewPrefix)); err != nil {
		t.Fatal(err)
	}
	if err := applyMacSetup(root, owner, plan, plan.PlanSHA256); err != nil {
		t.Fatalf("reapplying a completed plan: %v", err)
	}
	ready := inspectMacSetup(root, owner)
	if !ready.Reviewable || ready.RequiresElevation {
		t.Fatalf("installed tools did not converge: %+v", ready)
	}
	for _, tool := range ready.Tools {
		data, err := readInstalledMacTool(root, tool.Destination, owner)
		if err != nil || tool.Status != "installed" || tool.Source != "" || string(data) != "reviewed "+tool.Name {
			t.Fatalf("unexpected installed tool %+v: %v", tool, err)
		}
	}
}

func TestMacSetupRevalidatesAllSourcesBeforeCopying(t *testing.T) {
	root := prepareMacSetupFixture(t)
	owner := uint32(os.Geteuid())
	plan := inspectMacSetup(root, owner)
	if err := os.WriteFile(macPath(root, macSetupSource("wg")), []byte("new bytes"), 0o755); err != nil {
		t.Fatal(err)
	}
	err := applyMacSetup(root, owner, plan, plan.PlanSHA256)
	if err == nil || !strings.Contains(err.Error(), "Homebrew wg changed") {
		t.Fatalf("changed source result: %v", err)
	}
	for _, dest := range macSetupDestinations {
		if _, err := os.Lstat(macPath(root, dest)); !os.IsNotExist(err) {
			t.Fatalf("copied %s even though source validation failed: %v", dest, err)
		}
	}
}

func TestMacSetupBlocksMissingOrEscapingHomebrewTools(t *testing.T) {
	root := prepareMacSetupFixture(t)
	source := macPath(root, macSetupSource("wg"))
	if err := os.Remove(source); err != nil {
		t.Fatal(err)
	}
	owner := uint32(os.Geteuid())
	plan := inspectMacSetup(root, owner)
	if plan.Reviewable || plan.Tools[1].Status != "blocked" {
		t.Fatalf("missing prerequisite was not reported: %+v", plan)
	}
	outside := filepath.Join(root, "outside-homebrew")
	if err := os.WriteFile(outside, []byte("outside source"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("../../../outside-homebrew", source); err != nil {
		t.Fatal(err)
	}
	plan = inspectMacSetup(root, owner)
	if plan.Reviewable || plan.Tools[1].Status != "blocked" {
		t.Fatalf("symlink outside Homebrew was accepted: %+v", plan)
	}
}

func TestMacSetupPreservesExistingBinariesAndRejectsChangedPlan(t *testing.T) {
	root := prepareMacSetupFixture(t)
	owner := uint32(os.Geteuid())
	plan := inspectMacSetup(root, owner)
	changed := plan
	changed.Tools = append([]macSetupTool(nil), plan.Tools...)
	changed.Tools[0].Destination = "/usr/local/bin/other"
	if err := applyMacSetup(root, owner, changed, plan.PlanSHA256); err == nil {
		t.Fatal("modified plan was accepted")
	}
	changed.PlanSHA256 = macSetupDigest(changed)
	if err := applyMacSetup(root, owner, changed, changed.PlanSHA256); err == nil {
		t.Fatal("an approved digest allowed a destination outside the prerequisite layout")
	}
	dest := macPath(root, macWireGuardGo)
	if err := os.MkdirAll(filepath.Dir(dest), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(dest, []byte("existing operator installation"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := applyMacSetup(root, owner, plan, plan.PlanSHA256); err == nil {
		t.Fatal("apply replaced an existing binary that differed from the reviewed bytes")
	}
	data, err := os.ReadFile(dest)
	if err != nil || string(data) != "existing operator installation" {
		t.Fatalf("operator installation changed: %q, %v", data, err)
	}
	fresh := inspectMacSetup(root, owner)
	if fresh.Tools[0].Status != "installed" || fresh.Tools[1].Status != "install" {
		t.Fatalf("fresh plan did not preserve the existing protected tool: %+v", fresh)
	}
}
