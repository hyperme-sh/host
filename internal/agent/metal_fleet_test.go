package agent

import (
	"strings"
	"testing"

	"github.com/FyberLabs/hypermesh-host/internal/api"
	"github.com/FyberLabs/hypermesh-host/internal/pathb"
)

func TestMetalAssignment(t *testing.T) {
	j := api.Job{Kind: api.KindCompactCert, Runtime: "metal", Backend: "metal", SuiteID: pathb.SuitePackV1, CertificationContextTokens: 16384,
		Benchmark: &api.FleetBenchmark{Approval: &api.FleetApproval{RuntimeHash: strings.Repeat("a", 64), Task: "chat", Runner: metalFleetRunner, MinMS: 60000}}}
	if !metalAssignment(j) {
		t.Fatal("reviewed native job rejected")
	}
	for _, mutate := range []func(*api.Job){
		func(j *api.Job) { j.Runtime = "cpu" }, func(j *api.Job) { j.Backend = "cpu" }, func(j *api.Job) { j.ImageRef = "container" },
		func(j *api.Job) { j.CertificationContextTokens = 0 }, func(j *api.Job) { j.SuiteID = pathb.SuiteThinV1 }, func(j *api.Job) { j.Benchmark = nil },
	} {
		bad := j
		mutate(&bad)
		if metalAssignment(bad) {
			t.Fatal("accepted incompatible assignment")
		}
	}
	j.Benchmark.Approval.RuntimeHash = ""
	if !metalAssignment(j) || !matchesFleetRuntime(j, strings.Repeat("b", 64)) {
		t.Fatal("channel approval rejected")
	}
	j.Benchmark.Approval.RuntimeHash = "bad"
	if metalAssignment(j) {
		t.Fatal("invalid pin")
	}
}
