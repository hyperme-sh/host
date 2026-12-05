//go:build darwin

package installer

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"os"
	"os/exec"
	"runtime"
	"syscall"
	"time"
)

func runOtherSetupPlan(args []string, out, diagnostic io.Writer) int {
	flags := flag.NewFlagSet("plan-setup", flag.ContinueOnError)
	flags.SetOutput(diagnostic)
	flags.Usage = func() {
		fmt.Fprintln(diagnostic, "plan-setup reports Apple silicon WireGuard prerequisites as JSON.")
	}
	if err := flags.Parse(args); err != nil {
		if err == flag.ErrHelp {
			return 0
		}
		return 2
	}
	if flags.NArg() != 0 {
		flags.Usage()
		return 2
	}
	if runtime.GOARCH != "arm64" {
		fmt.Fprintln(diagnostic, "macOS prerequisite setup requires Apple silicon")
		return 1
	}
	plan := inspectMacSetup("", 0)
	if err := writeMacSetupPlan(out, plan); err != nil {
		fmt.Fprintln(diagnostic, err)
		return 1
	}
	if !plan.Reviewable {
		return 1
	}
	return 0
}

func RunApplySetup(ctx context.Context, args []string, out, diagnostic io.Writer) int {
	flags := flag.NewFlagSet("apply-setup", flag.ContinueOnError)
	flags.SetOutput(diagnostic)
	planFile := flags.String("plan", "", "reviewed macOS prerequisite plan JSON")
	approved := flags.String("approve-plan", "", "reviewed plan_sha256")
	packages := flags.Bool("install-packages", false, "install missing Homebrew WireGuard formulas as the Homebrew user and print a staging plan")
	if err := flags.Parse(args); err != nil {
		if err == flag.ErrHelp {
			return 0
		}
		return 2
	}
	if *packages {
		if flags.NArg() != 0 || *planFile != "" || *approved != "" {
			fmt.Fprintln(diagnostic, "use --install-packages by itself to install Homebrew formulas")
			return 2
		}
		if os.Getuid() == 0 || os.Geteuid() == 0 || runtime.GOARCH != "arm64" {
			fmt.Fprintln(diagnostic, "--install-packages requires the unprivileged Homebrew user on Apple silicon")
			return 1
		}
		if err := installMacPackages(ctx, "", 0, func(ctx context.Context, args ...string) ([]byte, error) {
			return runMacHomebrew(ctx, diagnostic, args...)
		}); err != nil {
			fmt.Fprintln(diagnostic, err)
			return 1
		}
		plan := inspectMacSetup("", 0)
		if err := writeMacSetupPlan(out, plan); err != nil {
			fmt.Fprintln(diagnostic, err)
			return 1
		}
		if !plan.Reviewable {
			return 1
		}
		return 0
	}
	if flags.NArg() != 0 || *planFile == "" || !macSHA.MatchString(*approved) {
		fmt.Fprintln(diagnostic, "require --plan FILE and --approve-plan SHA256")
		return 2
	}
	if os.Geteuid() != 0 || runtime.GOARCH != "arm64" {
		fmt.Fprintln(diagnostic, "apply-setup requires root on Apple silicon")
		return 1
	}
	plan, err := readMacSetupPlan(*planFile)
	if err == nil {
		err = applyMacSetup("", 0, plan, *approved)
	}
	if err == nil {
		err = writeMacSetupPlan(out, inspectMacSetup("", 0))
	}
	if err != nil {
		fmt.Fprintln(diagnostic, err)
		return 1
	}
	return 0
}

func runMacHomebrew(ctx context.Context, diagnostic io.Writer, args ...string) ([]byte, error) {
	ctx, cancel := context.WithTimeout(ctx, 20*time.Minute)
	defer cancel()
	cmd := exec.CommandContext(ctx, macHomebrewPrefix+"/bin/brew", args...)
	cmd.Env = append(os.Environ(),
		"HOMEBREW_NO_AUTO_UPDATE=1",
		"HOMEBREW_NO_INSTALL_UPGRADE=1",
		"HOMEBREW_NO_INSTALLED_DEPENDENTS_CHECK=1",
		"HOMEBREW_NO_INSTALL_CLEANUP=1",
		"HOMEBREW_NO_SUDO=1",
	)
	cmd.Stderr = diagnostic
	cmd.WaitDelay = 5 * time.Second
	if args[0] == "install" {
		cmd.Stdin = os.Stdin
		cmd.Stdout = diagnostic
		return nil, cmd.Run()
	}
	var output setupOutput
	cmd.Stdout = &output
	err := cmd.Run()
	return output.Bytes(), err
}

func readMacSetupPlan(path string) (macSetupPlan, error) {
	var plan macSetupPlan
	file, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if err != nil {
		return plan, fmt.Errorf("cannot open reviewed macOS prerequisite plan: %w", err)
	}
	defer file.Close()
	info, err := file.Stat()
	if err != nil || !info.Mode().IsRegular() {
		return plan, fmt.Errorf("macOS prerequisite plan must be a regular file")
	}
	const limit = 64 << 10
	raw, err := io.ReadAll(io.LimitReader(file, limit+1))
	if err != nil || len(raw) > limit {
		return plan, fmt.Errorf("cannot read macOS prerequisite plan within the size limit")
	}
	if err := macDecode(raw, &plan); err != nil {
		return plan, err
	}
	return plan, nil
}

func writeMacSetupPlan(out io.Writer, plan macSetupPlan) error {
	encoder := json.NewEncoder(out)
	encoder.SetIndent("", "  ")
	return encoder.Encode(plan)
}

func RunSetupStatus(_ context.Context, _ []string, _ io.Writer, diagnostic io.Writer) int {
	fmt.Fprintln(diagnostic, "use plan-setup to report current macOS prerequisites")
	return 1
}
