package api

import (
	"net/http"
	"time"
)

// configureTestJobPoll receives the per-request copy, never the shared client.
func configureTestJobPoll(req *http.Request, client *http.Client) {
	if req.Method != http.MethodGet || req.Body != nil || req.URL.Path != PathJobs ||
		req.URL.Scheme != "https" || req.URL.Host != "api.test.hyperme.sh" ||
		req.URL.User != nil || client.Timeout != 15*time.Second {
		return
	}
	const pollTimeout = 45 * time.Second
	if deadline, ok := req.Context().Deadline(); ok && time.Until(deadline) < pollTimeout {
		return
	}
	client.Timeout = pollTimeout
	req.Header.Set("X-Hypermesh-Poll-Wait", "30")
}
