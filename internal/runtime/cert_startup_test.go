package runtime

import (
	"context"
	"testing"
)

func TestStartupFailure(t *testing.T) {
	h := &Handle{ContainerID: "fixture", Backend: BackendLlamaCppVulkan}
	for raw, want := range map[string]string{
		`{"Status":"exited","ExitCode":1,"Error":"private"}`:  "runtime_exit_1",
		`{"Status":"exited","ExitCode":78}`:                   "runtime_driver_manifest_missing",
		`{"Status":"exited","ExitCode":137,"OOMKilled":true}`: "runtime_oom",
		`{"Status":"running","Running":true}`:                 "",
		`{"Status":"created"}`:                                "",
		"invalid":                                             "",
	} {
		run := func(_ context.Context, args ...string) ([]byte, error) {
			if args[len(args)-1] != "fixture" {
				t.Fatal("wrong container")
			}
			return []byte(raw), nil
		}
		if got := certificationFailure(context.Background(), run, h); got != want {
			t.Fatalf("%s: %q", raw, got)
		}
		if want != "" {
			run = func(context.Context, ...string) ([]byte, error) { return []byte(`{"State":` + raw + `}`), nil }
			if _, err := certificationEndpoint(context.Background(), run, h); err == nil || err.Error() != want {
				t.Fatalf("initial: %v", err)
			}
		}
	}
}
