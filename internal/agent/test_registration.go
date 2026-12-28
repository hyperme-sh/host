package agent

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"time"

	"github.com/FyberLabs/hypermesh-host/internal/api"
	"github.com/FyberLabs/hypermesh-host/internal/tunnel"
)

// Only a newly provisioned, device-scoped grant authorizes a replacement.
// A missing heartbeat, 401 or empty inventory never constitutes that grant.
func (a *Agent) recoverRegistration(ctx context.Context, st State, digest string) (State, error) {
	if (runtime.GOOS != "linux" && runtime.GOOS != "darwin") || st.ManagedScope == nil || a.cfg.scope() == nil || a.cfg.scope().Plane != defaultControlPlane ||
		st.EnrollTokenHash == "" || strings.TrimSpace(a.cfg.EnrollToken) == "" || digest == st.EnrollTokenHash {
		return st, nil
	}
	if err := a.cfg.validateStateScope(st); err != nil {
		return st, err
	}
	if _, err := os.Lstat(filepath.Join(a.cfg.StateDir, leaseFile)); !os.IsNotExist(err) {
		if a.log != nil {
			a.log.Warn("TEST registration recovery deferred: check local lease before replacing registration")
		}
		return st, nil
	}
	// A separate grant stages a new verifier and WireGuard pair. Replays
	// after a dropped reply or a crash reuse exactly the staged material.
	dir := filepath.Join(a.cfg.StateDir, "enrollment-keys", digest)
	_, public, err := tunnel.LoadOrCreatePrivateKey(dir)
	if err != nil {
		return st, err
	}
	secret, err := a.managedCredential(dir)
	if err != nil {
		return st, err
	}
	for attempt := 1; attempt <= 3; attempt++ {
		submitted := false
		err = replaceManagedBinding(ctx, a.cfg, func() error {
			submitted = true
			return a.submitManaged(ctx, public, secret)
		})
		if !submitted {
			if attempt > 1 {
				return st, fmt.Errorf("TEST enrollment outcome uncertain: %w", err)
			}
			if a.log != nil {
				a.log.Warn("TEST replacement deferred; check signing scope or pending rotation")
			}
			return st, nil
		}
		if err == nil {
			break
		}
		var status *api.StatusError
		if errors.Is(err, api.ErrUnauthorized) || errors.Is(err, api.ErrSecretMismatch) || errors.Is(err, api.ErrUnknownDevice) ||
			(errors.As(err, &status) && status.StatusCode < 500 && status.StatusCode != 429) {
			// A healthy existing registration may reject a stale grant. Preserve it.
			if a.log != nil {
				a.log.Warn("TEST replacement not accepted; retaining local registration. Owner must verify scoped grant, device and organization")
			}
			return st, nil
		}
		if attempt == 3 {
			return st, fmt.Errorf("TEST replacement outcome uncertain after three attempts, retry staged enrollment: %w", err)
		}
		select {
		case <-ctx.Done():
			return st, ctx.Err()
		case <-time.After(a.heartbeatBackoff(attempt, err)):
		}
	}
	next := st
	next.DeviceSecret = secret
	next.CredentialPrefix = secret[len("hm_dev_") : len("hm_dev_")+8]
	next.EnrollTokenHash = digest
	next.WGKeyDir = dir
	if err := a.saveState(next); err != nil {
		return st, err
	}
	_ = os.Remove(filepath.Join(dir, "managed-device-secret.json"))
	return next, nil
}

func registrationAdvice(err error) string {
	switch {
	case errors.Is(err, api.ErrUnknownDevice):
		return "device absent: verify Plane enrollment and provision a fresh scoped grant or register-agent with owner approval"
	case errors.Is(err, api.ErrUnauthorized), errors.Is(err, api.ErrSecretMismatch):
		return "authorization rejected: check revocation, owner and tenant before approved re-registration"
	default:
		return "check connectivity and Plane availability"
	}
}
