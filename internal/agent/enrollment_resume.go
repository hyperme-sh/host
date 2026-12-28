package agent

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/FyberLabs/hypermesh-host/internal/api"
	"github.com/FyberLabs/hypermesh-host/internal/tunnel"
)

const pendingTest = "pending-enrollment.json"

var errRecoveryBlocked = errors.New("TEST enrollment recovery blocked")
var ErrRecoveryRetry = errors.New("TEST enrollment confirmation unavailable")

type pendingRequest struct {
	Scope   managedScope
	Request api.ManagedEnrollRequest
}

func (p pendingRequest) digest() string {
	return fmt.Sprintf("%x", sha256.Sum256([]byte(p.Request.EnrollToken)))
}

func privateBytes(path string) ([]byte, error) {
	info, err := os.Lstat(path)
	if err != nil || !info.Mode().IsRegular() || info.Mode().Perm() != 0600 || info.Size() > 8192 {
		return nil, errRecoveryBlocked
	}
	return os.ReadFile(path)
}

func (a *Agent) pendingRequest() (pendingRequest, error) {
	var p pendingRequest
	raw, err := privateBytes(filepath.Join(a.cfg.StateDir, pendingTest))
	if err != nil || json.Unmarshal(raw, &p) != nil || p.Scope != *a.cfg.scope() || p.Request.SyntheticTermsVersion != a.cfg.TestFixtureTerms || p.Request.EnrollToken == "" {
		return p, errRecoveryBlocked
	}
	return p, nil
}

func (a *Agent) stageTest(public, secret string) error {
	path := filepath.Join(a.cfg.StateDir, pendingTest)
	next := pendingRequest{*a.cfg.scope(), a.managedRequest(public, secret)}
	if _, err := os.Lstat(path); !os.IsNotExist(err) {
		old, err := a.pendingRequest()
		// A newly issued grant supersedes an expired pre-commit attempt.
		if err != nil || (old.digest() == next.digest() && old != next) {
			return errRecoveryBlocked
		}
	}
	return writeJSON0600(path, next)
}

func (a *Agent) clearTest(st State) {
	p, err := a.pendingRequest()
	if err == nil && p.digest() == st.EnrollTokenHash && st.WGKeyDir == filepath.Join(a.cfg.StateDir, "enrollment-keys", p.digest()) {
		_ = os.Remove(filepath.Join(st.WGKeyDir, "managed-device-secret.json"))
		_ = os.Remove(filepath.Join(a.cfg.StateDir, pendingTest))
	}
}

func (a *Agent) idleTest() bool {
	for _, name := range []string{leaseFile, sellOwnerFile, "maintenance.json", stateFile} {
		if _, err := os.Lstat(filepath.Join(a.cfg.StateDir, name)); !os.IsNotExist(err) {
			return false
		}
	}
	raw, err := privateBytes(a.sellPath())
	var sell SellPosture
	return err == nil && json.Unmarshal(raw, &sell) == nil && sell == (SellPosture{SellState: api.SellNA})
}

func (a *Agent) resumeTest(ctx context.Context) error {
	if !a.cfg.syntheticLab() {
		return errRecoveryBlocked
	}
	if a.cfg.SyntheticLabReceiptCurrent() {
		return nil
	}
	p, err := a.pendingRequest()
	if err != nil || !a.idleTest() {
		return errRecoveryBlocked
	}
	dir := filepath.Join(a.cfg.StateDir, "enrollment-keys", p.digest())
	if real, err := filepath.EvalSymlinks(dir); err != nil || real != dir {
		return errRecoveryBlocked
	}
	key, err := privateBytes(filepath.Join(dir, "hypermesh.key"))
	if err != nil {
		return errRecoveryBlocked
	}
	public, err := tunnel.PublicFromPrivate(strings.TrimSpace(string(key)))
	if err != nil {
		return errRecoveryBlocked
	}
	secret, err := readCredential(dir)
	if err != nil {
		return errRecoveryBlocked
	}
	expected := a.managedRequest(public, secret)
	expected.EnrollToken = p.Request.EnrollToken
	if expected != p.Request {
		return errRecoveryBlocked
	}
	if err := a.client.EnrollManaged(ctx, p.Scope.DeviceID, p.Request); err != nil {
		var status *api.StatusError
		if errors.Is(err, api.ErrUnknownDevice) || errors.Is(err, api.ErrInvalidEnrollToken) || errors.Is(err, api.ErrEnrollTokenUsed) || errors.Is(err, api.ErrUnauthorized) || errors.Is(err, api.ErrSecretMismatch) || (errors.As(err, &status) && status.StatusCode >= 400 && status.StatusCode < 500 && status.StatusCode != 429) {
			return errRecoveryBlocked
		}
		return ErrRecoveryRetry
	}
	st := a.cfg.RegisteredProfileState(dir, expected.CredentialPrefix, secret)
	st.EnrollTokenHash = p.digest()
	st.SyntheticTermsVersion = expected.SyntheticTermsVersion
	// Publish without replacing a concurrently installed device.
	tmp, err := os.MkdirTemp(a.cfg.StateDir, ".resume-")
	if err != nil {
		return ErrRecoveryRetry
	}
	defer os.RemoveAll(tmp)
	path := filepath.Join(tmp, stateFile)
	if writeJSON0600(path, st) != nil {
		return ErrRecoveryRetry
	}
	if current, err := a.pendingRequest(); err != nil || current != p || !a.idleTest() {
		return errRecoveryBlocked
	}
	if os.Link(path, a.statePath()) != nil {
		return ErrRecoveryRetry
	}
	root, err := os.Open(a.cfg.StateDir)
	if err != nil {
		return ErrRecoveryRetry
	}
	defer root.Close()
	if root.Sync() != nil {
		return ErrRecoveryRetry
	}
	a.clearTest(st)
	return nil
}
