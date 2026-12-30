package agent

import (
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/sha256"
	"encoding/hex"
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

// A journal alone must not disclose a usable grant. Its key is derived
// from the independently generated private staging credential.
type testJournal struct {
	Digest string
	Sealed []byte
}

func journalCipher(secret string) (cipher.AEAD, error) {
	key := sha256.Sum256([]byte("hypermesh/test-enrollment/v1\x00" + secret))
	block, err := aes.NewCipher(key[:])
	if err != nil {
		return nil, err
	}
	return cipher.NewGCMWithRandomNonce(block)
}

// The trusted parent may use a system alias such as /var on macOS.
// Check the slot itself, enrollment-keys and its digest without following links.
func ordinaryKeyDirs(dir string) bool {
	for range 3 {
		info, err := os.Lstat(dir)
		if err != nil || !info.IsDir() {
			return false
		}
		dir = filepath.Dir(dir)
	}
	return true
}

func (a *Agent) pendingRequest() (pendingRequest, error) {
	var p pendingRequest
	var journal testJournal
	raw, err := privateBytes(filepath.Join(a.cfg.StateDir, pendingTest))
	if err != nil || json.Unmarshal(raw, &journal) != nil || len(journal.Digest) != 64 {
		return p, errRecoveryBlocked
	}
	if _, err := hex.DecodeString(journal.Digest); err != nil {
		return p, errRecoveryBlocked
	}
	dir := filepath.Join(a.cfg.StateDir, "enrollment-keys", journal.Digest)
	if !ordinaryKeyDirs(dir) {
		return p, errRecoveryBlocked
	}
	secret, err := readCredential(dir)
	if err != nil {
		return p, errRecoveryBlocked
	}
	box, err := journalCipher(secret)
	if err != nil {
		return p, errRecoveryBlocked
	}
	plain, err := box.Open(nil, nil, journal.Sealed, []byte(journal.Digest))
	if err != nil || json.Unmarshal(plain, &p) != nil || p.digest() != journal.Digest || p.Scope != *a.cfg.scope() || p.Request.SyntheticTermsVersion != a.cfg.TestFixtureTerms || p.Request.EnrollToken == "" {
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
	box, err := journalCipher(secret)
	if err != nil {
		return errRecoveryBlocked
	}
	raw, err := json.Marshal(next)
	if err != nil {
		return errRecoveryBlocked
	}
	digest := next.digest()
	return writeJSON0600(path, testJournal{digest, box.Seal(nil, nil, raw, []byte(digest))})
}

func (a *Agent) clearTest(st State) {
	p, err := a.pendingRequest()
	if err == nil && st.SyntheticTermsVersion == p.Request.SyntheticTermsVersion && p.Request.DeviceSecretSHA256 == fmt.Sprintf("%x", sha256.Sum256([]byte(st.DeviceSecret))) && p.digest() == st.EnrollTokenHash && st.WGKeyDir == filepath.Join(a.cfg.StateDir, "enrollment-keys", p.digest()) {
		if os.Remove(filepath.Join(a.cfg.StateDir, pendingTest)) == nil {
			_ = os.Remove(filepath.Join(st.WGKeyDir, "managed-device-secret.json"))
		}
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
	return err == nil && json.Unmarshal(raw, &sell) == nil &&
		(sell == (SellPosture{SellState: api.SellSelling}) || sell == (SellPosture{}))
}

func (a *Agent) resumeTest(ctx context.Context) error {
	if !a.cfg.syntheticLab() {
		return errRecoveryBlocked
	}
	if st, ok := readDeviceState(a.cfg.StateDir); ok && st.SyntheticTermsVersion == a.cfg.TestFixtureTerms && a.cfg.validateStateScope(st) == nil {
		a.clearTest(st)
		return nil
	}
	p, err := a.pendingRequest()
	if err != nil || !a.idleTest() {
		return errRecoveryBlocked
	}
	dir := filepath.Join(a.cfg.StateDir, "enrollment-keys", p.digest())
	if !ordinaryKeyDirs(dir) {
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
