package api

import (
	"context"
	"io"
	"net/http"
	"strings"
	"testing"
)

type fixtureTransport func(*http.Request) (*http.Response, error)

func (f fixtureTransport) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

type droppedReceipt struct{}

func (droppedReceipt) Read([]byte) (int, error) { return 0, io.ErrUnexpectedEOF }

func TestManagedFixtureReceiptRecovery(t *testing.T) {
	for _, tc := range []struct {
		name    string
		calls   int
		success bool
	}{
		{"lost", 2, true}, {"truncated", 2, true}, {"lost twice", 2, false},
		{"denied", 1, false}, {"wrong version", 1, false}, {"cancelled", 1, false}, {"ordinary", 1, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			req := ManagedEnrollRequest{SyntheticTermsVersion: "fixture", HostName: "lab", EnrollToken: "example", WGPublicKey: "public", DeviceSecretSHA256: "example-digest", CredentialPrefix: "prefix"}
			if tc.name == "ordinary" {
				req.SyntheticTermsVersion = ""
			}
			c := NewClient("https://example.invalid", "tenant")
			calls := 0
			var original string
			c.HTTP.Transport = fixtureTransport(func(r *http.Request) (*http.Response, error) {
				defer r.Body.Close()
				raw, err := io.ReadAll(r.Body)
				if err != nil {
					t.Fatal(err)
				}
				calls++
				if calls == 1 {
					original = string(raw)
				} else if original != string(raw) {
					t.Fatal("enrollment changed on retry")
				}
				if r.URL.Path != PathEnroll+"/slot" || r.Method != "POST" || r.Header.Get(HeaderTenantID) != "tenant" {
					t.Fatal("unexpected scope")
				}
				status := http.StatusOK
				var body io.Reader = strings.NewReader(`{"synthetic_terms_version":"fixture"}`)
				switch tc.name {
				case "cancelled":
					cancel()
					return nil, io.EOF
				case "lost twice", "ordinary":
					return nil, io.EOF
				case "lost":
					if calls == 1 {
						return nil, io.EOF
					}
				case "truncated":
					if calls == 1 {
						body = io.MultiReader(strings.NewReader("{"), droppedReceipt{})
					}
				case "wrong version":
					body = strings.NewReader(`{"synthetic_terms_version":"other"}`)
				case "denied":
					status = http.StatusForbidden
					body = droppedReceipt{}
				}
				return &http.Response{StatusCode: status, Body: io.NopCloser(body), Header: make(http.Header)}, nil
			})
			err := c.EnrollManaged(ctx, "slot", req)
			if (err == nil) != tc.success || calls != tc.calls {
				t.Fatalf("success=%v attempts=%d", err == nil, calls)
			}
		})
	}
}
