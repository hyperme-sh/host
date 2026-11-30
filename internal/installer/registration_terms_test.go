//go:build linux || darwin

package installer

import (
	"context"
	"errors"
	"io"
	"path/filepath"
	"testing"
	"time"

	"github.com/FyberLabs/hypermesh-host/internal/agent"
	"github.com/FyberLabs/hypermesh-host/internal/hostregistration"
)

type termsRegistrationRemote struct {
	registrationRemote
	create func(hostregistration.Request) (hostregistration.Status, error)
}

func (r termsRegistrationRemote) Create(_ context.Context, request hostregistration.Request) (hostregistration.Status, error) {
	return r.create(request)
}

func TestRegistrationPersistsTermsBeforeSubmitting(t *testing.T) {
	tty := false
	cfg := agent.Config{TermsTTY: &tty, LicenseEnvFile: filepath.Join(t.TempDir(), "agent.env")}
	ctx := context.WithValue(context.Background(), registrationTermsConfig{}, cfg)
	journal := registrationJournal{State: "prepared"}
	var recorded *agent.TermsAcceptance
	sent := 0
	interrupted := errors.New("interrupted after submission")
	remote := termsRegistrationRemote{create: func(request hostregistration.Request) (hostregistration.Status, error) {
		sent++
		if recorded == nil || !recorded.Current() || request.TermsVersion != recorded.Version ||
			request.TermsSHA256 != recorded.SHA256 || request.AcceptedAt != recorded.AcceptedAt {
			t.Fatal("registration request did not carry the saved Terms acceptance")
		}
		return hostregistration.Status{}, interrupted
	}}
	save := func(j registrationJournal) error {
		recorded = j.Terms
		return nil
	}
	run := func(ctx context.Context) error {
		return finishRegistration(ctx, &journal, remote, save, nil, io.Discard, func(context.Context, time.Duration) error {
			t.Fatal("polled after failed submission")
			return nil
		})
	}
	if err := run(ctx); !errors.Is(err, agent.ErrTermsNotAccepted) || recorded != nil || sent != 0 {
		t.Fatalf("enrollment advanced without agreement: %v", err)
	}

	cfg.LicenseAccept = true
	if err := run(context.WithValue(ctx, registrationTermsConfig{}, cfg)); !errors.Is(err, interrupted) {
		t.Fatal(err)
	}
	first := recorded
	if err := run(ctx); !errors.Is(err, interrupted) || sent != 2 || recorded != first {
		t.Fatalf("retry did not preserve Terms acceptance: %v", err)
	}
	state := journal.termsIdentity(agent.State{})
	if state.TermsVersion != first.Version || state.TermsSHA256 != first.SHA256 || state.AcceptedAt != first.AcceptedAt {
		t.Fatal("Terms acceptance was not copied to device state")
	}
}

func TestRegistrationKeepsGuidedLicenseFlag(t *testing.T) {
	guided, err := withRegistrationTerms(context.Background(), "accept", io.Discard, nil)
	if err != nil {
		t.Fatal(err)
	}
	direct, err := withRegistrationTerms(guided, "", io.Discard, nil)
	if err != nil {
		t.Fatal(err)
	}
	cfg := direct.Value(registrationTermsConfig{}).(agent.Config)
	if !cfg.LicenseAccept {
		t.Fatal("native registration lost acceptance from the guided install")
	}
}
