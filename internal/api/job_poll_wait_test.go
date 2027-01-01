package api

import (
	"context"
	"net/http"
	"testing"
	"time"
)

func TestJobPollWaitScope(t *testing.T) {
	const origin = "https://api.test.hyperme.sh"
	for _, tc := range []struct {
		name, base, path  string
		timeout, deadline time.Duration
		want              string
	}{
		{"test", origin, PathJobs, 15 * time.Second, 0, "30"},
		{"other origin", "https://other.example", PathJobs, 15 * time.Second, 0, ""},
		{"other port", origin + ":9443", PathJobs, 15 * time.Second, 0, ""},
		{"http", "http://api.test.hyperme.sh", PathJobs, 15 * time.Second, 0, ""},
		{"heartbeat", origin, PathHeartbeat, 15 * time.Second, 0, ""},
		{"custom timeout", origin, PathJobs, 5 * time.Second, 0, ""},
		{"caller deadline", origin, PathJobs, 15 * time.Second, 10 * time.Second, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c := NewClient(tc.base, testTenant)
			c.DeviceSecret = testSecret
			c.HTTP.Timeout = tc.timeout
			c.HTTP.Transport = fixtureTransport(func(r *http.Request) (*http.Response, error) {
				if got := r.Header.Get("X-Hypermesh-Poll-Wait"); got != tc.want {
					t.Fatalf("poll wait = %q, want %q", got, tc.want)
				}
				deadline, ok := r.Context().Deadline()
				want := tc.timeout
				if tc.want != "" {
					want = 45 * time.Second
				}
				if tc.deadline != 0 {
					want = tc.deadline
				}
				if left := time.Until(deadline); !ok || left > want || left < want-3*time.Second {
					t.Fatalf("unexpected HTTP deadline, remaining %v", left)
				}
				return &http.Response{StatusCode: http.StatusNoContent, Body: http.NoBody}, nil
			})
			ctx := context.Background()
			if tc.deadline != 0 {
				var cancel context.CancelFunc
				ctx, cancel = context.WithTimeout(ctx, tc.deadline)
				defer cancel()
			}
			if tc.path == PathJobs {
				if _, err := c.PullJob(ctx, testDevice); err != nil {
					t.Fatal(err)
				}
			} else if err := c.doJSON(ctx, http.MethodPost, tc.path, nil, struct{}{}, 200, nil, true); err != errNoContent {
				t.Fatalf("heartbeat response: %v", err)
			}
			if c.HTTP.Timeout != tc.timeout {
				t.Fatal("poll changed the shared client timeout")
			}
		})
	}
}
