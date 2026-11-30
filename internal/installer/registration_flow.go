//go:build linux || darwin

package installer

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"time"

	"github.com/FyberLabs/hypermesh-host/internal/agent"
	"github.com/FyberLabs/hypermesh-host/internal/deviceauth"
	"github.com/FyberLabs/hypermesh-host/internal/hostregistration"
)

var errRegistrationExpired = errors.New("registration approval expired")

// This private journal is the recovery authority. Never encode it to diagnostics.
type registrationJournal struct {
	Schema       int                      `json:"schema"`
	PlanSHA256   string                   `json:"plan_sha256"`
	Issuer       string                   `json:"issuer"`
	Dashboard    string                   `json:"dashboard"`
	Owner        string                   `json:"owner"`
	Request      hostregistration.Request `json:"request"`
	PrivateKey   string                   `json:"private_key"`
	DeviceSecret string                   `json:"device_secret"`
	DeviceID     string                   `json:"device_id"`
	State        string                   `json:"state"`
	Terms        *agent.TermsAcceptance   `json:"terms,omitempty"`
	ExpiresAt    time.Time                `json:"expires_at,omitempty"`
}

func (registrationJournal) String() string   { return "[redacted private registration journal]" }
func (registrationJournal) GoString() string { return "[redacted private registration journal]" }

type registrationStatus struct {
	PlanSHA256 string `json:"plan_sha256"`
	RequestID  string `json:"request_id"`
	HostName   string `json:"host_name"`
	DeviceID   string `json:"device_id,omitempty"`
	State      string `json:"state"`
	NextAction string `json:"next_action"`
}

func publicRegistration(j registrationJournal) registrationStatus {
	next := "Rerun register-agent with the same plan and login to recover; do not delete the private journal."
	switch j.State {
	case "expired":
		next = "Rerun the same register-agent command to authenticate again and renew browser approval automatically; previous request history is preserved. If using guided setup, rerun the same installer."
	case "denied":
		next = "Approval ended. Rerun with --restart-approval to archive this request and require new browser approval with fresh keys."
	case "retired":
		next = "Host was retired. Do not restore its identity; use a fresh reinstall workflow."
	case "registered-inactive":
		next = "Host registration complete. Compatibility, certification and service activation remain pending."
	}
	return registrationStatus{j.PlanSHA256, j.Request.RequestID, j.Request.HostName, j.DeviceID, j.State, next}
}
func waitRegistration(ctx context.Context, d time.Duration) error {
	timer := time.NewTimer(d)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return fmt.Errorf("approval interrupted; rerun to recover")
	case <-timer.C:
		return nil
	}
}

type registrationTermsConfig struct{}

func withRegistrationTerms(ctx context.Context, flag string, out io.Writer, input io.Reader) (context.Context, error) {
	cfg, inherited := ctx.Value(registrationTermsConfig{}).(agent.Config)
	if !inherited {
		cfg = agent.Config{LicenseAcceptEnv: os.Getenv("HYPERMESH_LICENSE_ACCEPT"), TermsStdout: out}
	}
	if err := agent.ApplyLicenseFlag(&cfg, flag); err != nil {
		return ctx, err
	}
	if input != nil {
		tty := agent.IsTermsTerminal(os.Stdin)
		cfg.TermsStdin, cfg.TermsTTY = input, &tty
	}
	return context.WithValue(ctx, registrationTermsConfig{}, cfg), nil
}

func (j registrationJournal) termsIdentity(state agent.State) agent.State {
	if j.Terms != nil {
		state.TermsVersion, state.TermsSHA256, state.AcceptedAt = j.Terms.Version, j.Terms.SHA256, j.Terms.AcceptedAt
	}
	return state
}

func finishRegistration(ctx context.Context, j *registrationJournal, remote registrationRemote, save func(registrationJournal) error, publish func(registrationJournal) error, display io.Writer, wait func(context.Context, time.Duration) error) error {
	// A completed identity predating this gate can be recovered without creating
	// an acceptance record on its owner's behalf.
	if j.DeviceID == "" && (j.Terms == nil || !j.Terms.Current()) {
		cfg, _ := ctx.Value(registrationTermsConfig{}).(agent.Config)
		if cfg.TermsStdout == nil {
			cfg.TermsStdout = display
		}
		accepted, err := cfg.AcceptedTerms(ctx)
		if err != nil {
			return err
		}
		j.Terms = &accepted
		if err := save(*j); err != nil {
			return err
		}
	}
	request := j.Request
	if j.Terms != nil {
		request.TermsVersion, request.TermsSHA256, request.AcceptedAt = j.Terms.Version, j.Terms.SHA256, j.Terms.AcceptedAt
	}
	// Retrying Create is idempotent, including after a lost completion response.
	s, err := remote.Create(ctx, request)
	if err != nil {
		return err
	}
	printed := false
	for {
		if j.DeviceID != "" && (s.DeviceID == nil || *s.DeviceID != j.DeviceID) {
			return fmt.Errorf("server device identity changed; preserve local state")
		}
		j.State = s.State
		if expiry, e := time.Parse(time.RFC3339Nano, s.ExpiresAt); e == nil {
			j.ExpiresAt = expiry
		}
		if s.DeviceID != nil {
			j.DeviceID = *s.DeviceID
		}
		if err = save(*j); err != nil {
			return err
		}
		switch s.State {
		case "completed":
			if err = publish(*j); err != nil {
				return err
			}
			j.State = "registered-inactive"
			return save(*j)
		case "expired":
			return errRegistrationExpired
		case "denied", "retired":
			return fmt.Errorf("registration %s; identity retained and service inactive", s.State)
		case "approved":
			s, err = remote.Complete(ctx, j.Request)
		case "pending":
			if !printed {
				setupURL, setupErr := deviceauth.RegistrationURL(j.Dashboard, j.Request.RequestID)
				if setupErr != nil {
					return setupErr
				}
				if err = displayHostApproval(display, j.Dashboard+s.ApprovalPath, setupURL); err != nil {
					return err
				}
				printed = true
			}
			if err = wait(ctx, 5*time.Second); err != nil {
				return err
			}
			s, err = remote.Get(ctx, j.Request)
		default:
			return fmt.Errorf("unknown registration state")
		}
		if err != nil {
			return err
		}
	}
}

type registrationRemote interface {
	Create(context.Context, hostregistration.Request) (hostregistration.Status, error)
	Get(context.Context, hostregistration.Request) (hostregistration.Status, error)
	Complete(context.Context, hostregistration.Request) (hostregistration.Status, error)
}
