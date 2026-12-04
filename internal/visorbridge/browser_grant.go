package visorbridge

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"slices"
	"strings"
	"time"
)

type browserWorkerScope struct {
	Version    int    `json:"version"`
	Tenant     string `json:"tenant_id"`
	Device     string `json:"device_id"`
	Bot        string `json:"bot_id"`
	Assignment string `json:"assignment_id"`
	Session    string `json:"session_id"`
	Project    string `json:"project_id"`
	Task       string `json:"task_id"`
	Delivery   string `json:"delivery_id"`
	Grant      string `json:"grant_id"`
	Generation int    `json:"worker_generation"`
}

type browserGrantAction struct {
	Session string `json:"browser_session_id"`
	Origin  string `json:"origin"`
	Action  string `json:"action"`
}

type browserGrantRequest struct {
	browserWorkerScope
	Action *browserGrantAction `json:"browser_action,omitempty"`
}

type browserGrantScope struct {
	Session string   `json:"browser_session_id"`
	Origins []string `json:"allowed_origins"`
	Actions []string `json:"actions"`
}

type browserGrantReply struct {
	browserWorkerScope
	State        string            `json:"state"`
	Expires      int64             `json:"expires_at_ms"`
	GrantExpires int64             `json:"grant_expires_at_ms"`
	Browser      browserGrantScope `json:"browser"`
}

var printableProject = regexp.MustCompile(`^[!-~]{1,256}$`)

func validBrowserAction(action string) bool {
	return action == "navigate" || action == "read_text"
}

func validBrowserOrigin(value string) bool {
	if !printableProject.MatchString(value) {
		return false
	}
	u, err := url.Parse(value)
	return err == nil && u.Hostname() != "" && u.User == nil && value == "https://"+u.Host &&
		u.Host == strings.ToLower(u.Host) && !strings.ContainsAny(u.Host, "*%\\") &&
		u.Port() != "0" && u.Port() != "443"
}

func validBrowserList(values []string, max int, valid func(string) bool) bool {
	if len(values) == 0 || len(values) > max {
		return false
	}
	for i, value := range values {
		if !valid(value) || slices.Contains(values[:i], value) {
			return false
		}
	}
	return true
}

func (input browserGrantRequest) matches(config Config) bool {
	p := config.MachinePrompt
	return input.Version == 1 && nonzeroID(config.Tenant) && input.Tenant == config.Tenant &&
		nonzeroID(config.Device) && input.Device == config.Device &&
		input.Bot == p.Bot && input.Assignment == p.Assignment && input.Session == p.Session &&
		printableProject.MatchString(input.Project) && nonzeroID(input.Task) &&
		nonzeroID(input.Delivery) && nonzeroID(input.Grant) &&
		input.Generation >= 1 && input.Generation <= 256 &&
		(input.Action == nil || nonzeroID(input.Action.Session) &&
			validBrowserOrigin(input.Action.Origin) && validBrowserAction(input.Action.Action))
}

func (result browserGrantReply) matches(input browserGrantRequest, now time.Time) bool {
	return result.browserWorkerScope == input.browserWorkerScope && result.State == "active" &&
		result.Expires > now.UnixMilli() && result.Expires <= now.Add(11*time.Second).UnixMilli() &&
		result.Expires <= result.GrantExpires && nonzeroID(result.Browser.Session) &&
		validBrowserList(result.Browser.Origins, 8, validBrowserOrigin) &&
		validBrowserList(result.Browser.Actions, 2, validBrowserAction) &&
		(input.Action == nil || input.Action.Session == result.Browser.Session &&
			slices.Contains(result.Browser.Origins, input.Action.Origin) &&
			slices.Contains(result.Browser.Actions, input.Action.Action))
}

func (b *Bridge) browserGrant(w http.ResponseWriter, r *http.Request) {
	p := b.config.MachinePrompt
	fail := func() { http.Error(w, "Assigned browser grant unavailable", http.StatusServiceUnavailable) }
	if p == nil || !p.valid() || b.credential == nil ||
		r.Header.Get("Origin") != "" || r.Header.Get("Sec-Fetch-Site") != "" {
		fail()
		return
	}
	raw, err := io.ReadAll(http.MaxBytesReader(w, r.Body, 2048))
	var input browserGrantRequest
	if err != nil || decode(raw, &input) != nil || !input.matches(b.config) {
		fail()
		return
	}

	select {
	case b.busy <- struct{}{}:
		defer func() { <-b.busy }()
	default:
		fail()
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 15*time.Second)
	defer cancel()
	credential, err := b.credential(ctx)
	if err != nil || credential == "" {
		fail()
		return
	}
	type query struct {
		browserGrantRequest
		Kind string `json:"kind"`
	}
	envelope, err := json.Marshal(struct {
		Credential string `json:"credential"`
		Request    query  `json:"request"`
	}{Credential: credential, Request: query{browserGrantRequest: input, Kind: "browser"}})
	if err != nil {
		fail()
		return
	}
	output, err := b.command(ctx, "worker-grant", envelope, 8192)
	var view struct {
		browserGrantReply
		Workspace  string `json:"workspace"`
		SourceTask string `json:"source_task_id"`
	}
	if err != nil || ctx.Err() != nil || decode(output, &view) != nil ||
		view.Workspace != p.Workspace || !nonzeroID(view.SourceTask) ||
		!view.browserGrantReply.matches(input, b.now()) {
		fail()
		return
	}
	json.NewEncoder(w).Encode(view.browserGrantReply)
}
