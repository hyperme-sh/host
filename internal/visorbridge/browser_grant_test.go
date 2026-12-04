package visorbridge

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/google/uuid"
)

func TestBrowserGrantForwarding(t *testing.T) {
	b, _, _, _ := fixture(t)
	b.config.Tenant, b.config.Device = uuid.NewString(), uuid.NewString()
	p := &PromptConfig{
		PreviewBinding: PreviewBinding{
			Bot: uuid.NewString(), Assignment: uuid.NewString(),
			Session: uuid.NewString(), Organization: uuid.NewString(),
		},
		Workspace: "/project", Socket: "/private/conductor.sock",
		Class: "coding", Destination: "configured", MaxOutput: 1024,
	}
	b.config.MachinePrompt = p
	input := browserGrantRequest{browserWorkerScope: browserWorkerScope{
		Version: 1, Tenant: b.config.Tenant, Device: b.config.Device,
		Bot: p.Bot, Assignment: p.Assignment, Session: p.Session, Project: "fixture-project",
		Task: uuid.NewString(), Delivery: uuid.NewString(), Grant: uuid.NewString(), Generation: 3,
	}}
	browser := browserGrantScope{Session: uuid.NewString(),
		Origins: []string{"https://fixture.test:8443"}, Actions: []string{"navigate", "read_text"}}
	sourceTask := uuid.NewString()
	result := browserGrantReply{
		browserWorkerScope: input.browserWorkerScope, State: "active", Browser: browser,
		Expires: b.now().Add(5 * time.Second).UnixMilli(), GrantExpires: b.now().Add(time.Minute).UnixMilli(),
	}
	credentialCalls, commandCalls := 0, 0
	fixtureCredential := "fixture-credential"
	b.credential = func(context.Context) (string, error) {
		credentialCalls++
		return fixtureCredential, nil
	}
	var forward browserGrantRequest
	var replyError error
	var mutate func(map[string]any)
	b.command = func(ctx context.Context, action string, raw []byte, limit int) ([]byte, error) {
		commandCalls++
		if action != "worker-grant" || limit != 8192 {
			t.Fatal("browser grant used the wrong command or output limit")
		}
		if _, ok := ctx.Deadline(); !ok {
			t.Fatal("child command has no deadline")
		}
		var envelope struct {
			Credential string `json:"credential"`
			Request    struct {
				browserGrantRequest
				Kind string `json:"kind"`
			} `json:"request"`
		}
		if decode(raw, &envelope) != nil || envelope.Credential != fixtureCredential || envelope.Request.Kind != "browser" {
			t.Fatal("incorrect worker grant envelope")
		}
		forward = envelope.Request.browserGrantRequest
		if replyError != nil {
			return nil, replyError
		}
		raw, err := json.Marshal(result)
		if err != nil {
			t.Fatal(err)
		}
		var body map[string]any
		if json.Unmarshal(raw, &body) != nil {
			t.Fatal("invalid fixture response")
		}
		body["workspace"], body["source_task_id"] = p.Workspace, sourceTask
		if mutate != nil {
			mutate(body)
		}
		return json.Marshal(body)
	}
	send := func(body any, uid uint32, origin string) *httptest.ResponseRecorder {
		t.Helper()
		raw, err := json.Marshal(body)
		if err != nil {
			t.Fatal(err)
		}
		r := httptest.NewRequest(http.MethodPost, "/browser-grant", bytes.NewReader(raw))
		r = r.WithContext(context.WithValue(r.Context(), peerKey{}, uid))
		if origin != "" {
			r.Header.Set("Origin", origin)
		}
		w := httptest.NewRecorder()
		b.Handler().ServeHTTP(w, r)
		if bytes.Contains(w.Body.Bytes(), []byte(fixtureCredential)) || w.Header().Get("Cache-Control") != "no-store" {
			t.Fatal("worker grant response can disclose or cache private data")
		}
		return w
	}
	w := send(input, 1001, "")
	var view browserGrantReply
	if w.Code != http.StatusOK || decode(w.Body.Bytes(), &view) != nil ||
		view.Browser.Session != browser.Session || view.browserWorkerScope != input.browserWorkerScope ||
		forward.Action != nil {
		t.Fatalf("attachment did not return browser-only scope: %d %s", w.Code, w.Body)
	}
	input.Action = &browserGrantAction{Session: browser.Session, Origin: browser.Origins[0], Action: "navigate"}
	if send(input, 1001, "").Code != http.StatusOK || forward.Action == nil || *forward.Action != *input.Action {
		t.Fatal("exact browser action was not forwarded")
	}

	before := commandCalls
	bad := input
	bad.Device = uuid.NewString()
	if send(bad, 1001, "").Code == http.StatusOK || send(input, 1002, "").Code == http.StatusOK ||
		send(input, 0, "").Code == http.StatusOK || send(input, 1001, "https://fixture.test").Code == http.StatusOK ||
		send(map[string]any{"credential": "caller-provided"}, 1001, "").Code == http.StatusOK ||
		commandCalls != before || credentialCalls != before {
		t.Fatal("invalid peer or machine scope reached the credential boundary")
	}

	for _, action := range []browserGrantAction{
		{uuid.NewString(), browser.Origins[0], "navigate"},
		{browser.Session, "https://other.test", "navigate"},
		{browser.Session, browser.Origins[0], "execute_script"},
	} {
		bad = input
		bad.Action = &action
		if send(bad, 1001, "").Code == http.StatusOK {
			t.Fatal("out-of-scope browser action was accepted")
		}
	}
	for _, change := range []struct {
		field string
		value any
	}{
		{"task_id", uuid.NewString()}, {"worker_generation", 2}, {"delivery_id", uuid.NewString()},
		{"state", "paused"}, {"expires_at_ms", b.now().UnixMilli()},
		{"workspace", "/another-project"}, {"credential", fixtureCredential},
	} {
		mutate = func(body map[string]any) { body[change.field] = change.value }
		if send(input, 1001, "").Code == http.StatusOK {
			t.Fatalf("invalid result field accepted: %s", change.field)
		}
	}
	mutate = nil
	replyError = errors.New("authority unavailable")
	before = commandCalls
	if send(input, 1001, "").Code == http.StatusOK || commandCalls != before+1 {
		t.Fatal("failed authority check was accepted or retried")
	}
}
