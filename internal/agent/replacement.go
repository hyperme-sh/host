package agent

import (
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/FyberLabs/hypermesh-host/internal/api"
)

// reserveReplacement runs once, after Config.Validate. The owner has stopped
// the previous TEST service. Ordinary enroll handles retries in the new profile.
func (c Config) reserveReplacement(previous string) error {
	next := c.scope()
	if next == nil || next.Plane != defaultControlPlane || next.TenantID != "8f8e8d8c-7b6a-4a59-8c3d-2e1f0a9b8c7d" ||
		strings.TrimSpace(c.EnrollToken) == "" || strings.TrimSpace(c.EnrollToken) != c.EnrollToken {
		return errors.New("replacement requires a fresh managed TEST grant")
	}
	if err := c.validateManagedRuntime(); err != nil {
		return err
	}
	if !filepath.IsAbs(previous) || previous != filepath.Clean(previous) || c.StateDir != filepath.Clean(c.StateDir) ||
		filepath.Dir(previous) != filepath.Dir(c.StateDir) || previous == c.StateDir || previous == defaultStateDir {
		return errors.New("replacement requires separate absolute sibling profiles")
	}
	root, err := os.OpenRoot(filepath.Dir(previous))
	if err != nil {
		return err
	}
	defer root.Close()
	name := filepath.Base(previous)
	info, err := root.Lstat(name)
	if err != nil || !info.IsDir() {
		return errors.New("previous profile must be a directory")
	}
	prior, err := root.OpenRoot(name)
	if err != nil {
		return err
	}
	defer prior.Close()
	if err := checkPrevious(prior, *next, c.EnrollToken); err != nil {
		return err
	}
	return root.Mkdir(filepath.Base(c.StateDir), 0700)
}

func checkPrevious(dir *os.Root, next managedScope, token string) error {
	for _, name := range []string{leaseFile, sellOwnerFile, "maintenance.json"} {
		if _, err := dir.Lstat(name); !os.IsNotExist(err) {
			return errors.New("resolve outstanding lease, maintenance or saved owner intent before replacement")
		}
	}
	var st State
	var sell SellPosture
	for name, target := range map[string]any{stateFile: &st, sellFile: &sell} {
		info, err := dir.Lstat(name)
		if err != nil || !info.Mode().IsRegular() || info.Size() > 65536 {
			return errors.New("previous profile is incomplete or unsafe")
		}
		raw, err := dir.ReadFile(name)
		if err != nil || json.Unmarshal(raw, target) != nil {
			return errors.New("cannot verify previous profile")
		}
	}
	if sell.SellState != api.SellNA && sell.SellState != api.SellSelling || sell.Until != "" || sell.Source != "" {
		return errors.New("owner must review previous selling posture before replacement")
	}
	if !uuidRE.MatchString(st.DeviceID) || st.DeviceID == "00000000-0000-0000-0000-000000000000" ||
		strings.EqualFold(st.DeviceID, next.DeviceID) || st.ManagedScope == nil || st.DeviceSecret == "" ||
		len(st.EnrollTokenHash) != 64 || strings.EqualFold(st.EnrollTokenHash, fmt.Sprintf("%x", sha256.Sum256([]byte(token)))) {
		return errors.New("expected a different managed identity and fresh grant")
	}
	next.DeviceID = strings.ToLower(st.DeviceID)
	if *st.ManagedScope != next {
		return errors.New("previous TEST scope mismatch")
	}
	return nil
}
