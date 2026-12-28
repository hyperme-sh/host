package agent

import (
	"context"
	"flag"
	"fmt"
	"os"
)

// RunEnrollCLI enrolls once and exits. --yes is accepted as a flag so it
// cannot be mistaken for Terms acceptance; it does not accept the Terms.
func RunEnrollCLI(ctx context.Context, cfg Config, args []string) error {
	fs := flag.NewFlagSet("enroll", flag.ContinueOnError)
	fs.SetOutput(os.Stderr)
	resume := fs.Bool("resume-test-profile", false, "finish an interrupted synthetic TEST enrollment")
	previous := fs.String("replace-test-profile", "", "reserve a fresh sibling for an owner-approved TEST UUID change")
	license := fs.String("license", "", "accept the Hypermesh Terms; the only value is accept")
	fs.Bool("yes", false, "ignored; does not accept the Hypermesh Terms")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if fs.NArg() != 0 {
		return fmt.Errorf("hypermesh: enroll does not take arguments")
	}
	if *resume {
		// Explicit global flags override FromEnv defaults.
		flag.Visit(func(f *flag.Flag) {
			switch f.Name {
			case "control-plane-url":
				cfg.defaultedPlane = false
			case "update-channel":
				cfg.defaultedChannel = false
			}
		})
		if err := cfg.validateResumeConfig(); err != nil {
			return err
		}
		if *license != "" || *previous != "" {
			return errRecoveryBlocked
		}
	}
	if err := ApplyLicenseFlag(&cfg, *license); err != nil {
		return err
	}
	a, err := New(cfg, nil)
	if err != nil {
		return err
	}
	var replace bool
	fs.Visit(func(f *flag.Flag) {
		if f.Name == "replace-test-profile" {
			replace = true
		}
	})
	if *resume {
		if replace {
			return errRecoveryBlocked
		}
		return a.resumeTest(ctx)
	}
	if replace {
		if err := cfg.reserveReplacement(*previous); err != nil {
			return err
		}
	}
	if err := a.ensureEnrolled(ctx); err != nil {
		return err
	}
	fmt.Fprintf(os.Stdout, "enrolled %s\n", a.state.DeviceID)
	return nil
}
