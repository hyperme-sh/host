//go:build linux || darwin

package installer

import (
	"context"
	"strings"
	"testing"
)

func TestMacHeadlessRunsBeforeApprovalAndLeavesBatteryAlone(t *testing.T) {
	f := newMacFixture(t)
	baseCommand := f.d.command
	applyCount := 0
	current := "Battery Power:\n sleep 5\nAC Power:\n sleep 30\n displaysleep 10\n womp 0\n"
	f.d.command = func(ctx context.Context, name string, args ...string) ([]byte, error) {
		if name != "/usr/bin/pmset" {
			return baseCommand(ctx, name, args...)
		}
		switch strings.Join(args, " ") {
		case "-g custom":
			return []byte(current), nil
		case "-c sleep 0 displaysleep 0 womp 1":
			applyCount++
			current = "Battery Power:\n sleep 5\nAC Power:\n sleep 0\n displaysleep 0\n womp 1\n"
			return nil, nil
		default:
			t.Fatalf("unexpected pmset arguments: %v", args)
			return nil, nil
		}
	}
	f.r.beforeComplete = func() {
		if !f.loaded[macCaffeinate.label] {
			t.Fatal("headless sleep prevention was not running during approval")
		}
		for _, daemon := range macHostDaemons {
			if f.loaded[daemon.label] {
				t.Fatalf("%s started before approval", daemon.label)
			}
		}
	}
	for i := 0; i < 2; i++ {
		if code, _, diag := f.run("--headless-power", "ac"); code != 0 {
			t.Fatal(code, diag)
		}
	}
	if err := macCaffeinate.verify(f.d.root, false); err != nil {
		t.Fatal(err)
	}
	bootstraps := strings.Count(strings.Join(f.commands, "\n"), "bootstrap system "+macCaffeinate.path())
	if applyCount != 1 || bootstraps != 1 {
		t.Fatalf("headless retry applied power %d times and bootstrapped %d times", applyCount, bootstraps)
	}
}

func TestMacHeadlessAllPowerRequiresDesktop(t *testing.T) {
	for _, test := range []struct {
		name, profiles string
		want           string
	}{
		{name: "desktop with UPS", profiles: "UPS Power:\n sleep 3\nAC Power:\n sleep 0\n", want: "-a sleep 0"},
		{name: "laptop", profiles: "Battery Power:\n sleep 3\nAC Power:\n sleep 5\n"},
	} {
		t.Run(test.name, func(t *testing.T) {
			f := newMacFixture(t)
			baseCommand := f.d.command
			var write string
			f.d.command = func(ctx context.Context, name string, args ...string) ([]byte, error) {
				if name != "/usr/bin/pmset" {
					return baseCommand(ctx, name, args...)
				}
				if strings.Join(args, " ") == "-g custom" {
					return []byte(test.profiles), nil
				}
				write = strings.Join(args, " ")
				return nil, nil
			}
			err := configureMacHeadlessPower(context.Background(), f.d, "all")
			if test.want == "" {
				if err == nil || !strings.Contains(err.Error(), "without an internal battery") || write != "" || f.loaded[macCaffeinate.label] {
					t.Fatalf("all-power setup changed laptop state: %q %v", write, err)
				}
			} else if err != nil || write != test.want || !f.loaded[macCaffeinate.label] {
				t.Fatalf("desktop power setup: %q %v", write, err)
			}
		})
	}
}
