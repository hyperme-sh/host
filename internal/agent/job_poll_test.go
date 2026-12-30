package agent

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"

	"github.com/FyberLabs/hypermesh-host/internal/api"
)

func TestJobPollRecovery(t *testing.T) {
	for _, tc := range []struct {
		name        string
		first, last int
		retryAfter  string
		detail      string
		calls       int32
		wantError   bool
	}{
		{"recovered", 502, 204, "", "", 2, false},
		{"unavailable", 502, 502, "", "", 2, true},
		{"waiting", 403, 0, "", "A current assigned recertification job is required", 1, false},
		{"refused", 403, 0, "", "Host intake and certification must pass before workload dispatch", 1, true},
		{"capacity", 503, 204, "1", "", 2, false},
		{"sharedBudget", 503, 502, "1", "", 2, true},
		{"longDelay", 503, 0, "60", "", 1, true},
		{"malformed", 503, 0, "invalid", "", 1, true},
		{"rateLimited", 429, 0, "1", "", 1, true},
		{"busy", 503, 0, "", "", 1, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			a, _, _ := certFixture(t, 200)
			var calls atomic.Int32
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.Method != http.MethodGet || r.URL.Path != api.PathJobs || r.URL.Query().Get("device_id") != a.state.DeviceID {
					t.Error("unexpected job request")
				}
				if tc.retryAfter != "" {
					w.Header().Set("Retry-After", tc.retryAfter)
				}
				code := tc.first
				if calls.Add(1) > 1 {
					code = tc.last
				}
				if code == 0 {
					t.Error("unexpected retry")
					code = 500
				}
				if code == 204 {
					w.WriteHeader(code)
					return
				}
				writeJSON(w, code, map[string]string{"detail": tc.detail})
			}))
			defer server.Close()
			a.client.BaseURL = server.URL
			err := a.pullAndRun(context.Background())
			if (err != nil) != tc.wantError || calls.Load() != tc.calls {
				t.Fatalf("calls=%d error=%v", calls.Load(), err)
			}
		})
	}
}

func TestCancelledJobPoll(t *testing.T) {
	a, _, _ := certFixture(t, 200)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	cancel()
	if _, err := a.pollJob(ctx); !errors.Is(err, context.Canceled) {
		t.Fatalf("cancelled poll: %v", err)
	}
}
