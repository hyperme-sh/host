package agent

import (
	"context"
	"errors"
	"net/http"
	"time"

	"github.com/FyberLabs/hypermesh-host/internal/api"
)

// Retry only the dequeue request. A pending assignment may be redelivered
// by Plane, but no workload or result submission has started here.
func (a *Agent) pollJob(ctx context.Context) (*api.Job, error) {
	device := a.state.DeviceID
	job, err := a.client.PullJob(ctx, device)
	var status *api.StatusError
	if !errors.As(err, &status) ||
		status.Path != api.PathJobs || status.Method != http.MethodGet {
		return job, err
	}
	// Plane requests a one-second retry when database admission is busy.
	// Keep the existing single retry budget even if the next status changes.
	busy := status.StatusCode == http.StatusServiceUnavailable &&
		status.HasRetryAfter && status.RetryAfter == time.Second
	if status.StatusCode != http.StatusBadGateway && !busy {
		return job, err
	}
	a.log.Warn("job poll failed, retrying once", "status", status.StatusCode)
	select {
	case <-ctx.Done():
		return nil, ctx.Err()
	case <-time.After(time.Second):
		return a.client.PullJob(ctx, device)
	}
}
