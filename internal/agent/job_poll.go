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
	if !errors.As(err, &status) || status.StatusCode != http.StatusBadGateway ||
		status.Path != api.PathJobs || status.Method != http.MethodGet {
		return job, err
	}
	a.log.Warn("job poll returned HTTP 502, retrying once")
	select {
	case <-ctx.Done():
		return nil, ctx.Err()
	case <-time.After(time.Second):
		return a.client.PullJob(ctx, device)
	}
}
