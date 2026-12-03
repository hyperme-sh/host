//go:build linux || darwin

package installer

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/FyberLabs/hypermesh-host/internal/update"
)

// rollbackExpiredMacUpdate covers a candidate that cannot start far enough
// to run its heartbeat watch. The caller holds the installed profile lock.
func (h hostRecovery) rollbackExpiredMacUpdate(ctx context.Context, now time.Time) (bool, error) {
	state := macPath("", h.profile.state)
	markerPath := filepath.Join(state, update.MarkerName)
	marker, err := update.ReadMarker(markerPath)
	if err != nil || marker == nil || now.Before(marker.Deadline) {
		return false, err
	}
	if marker.Binary != h.profile.agent || filepath.Dir(marker.Backup) != filepath.Dir(h.profile.agent) ||
		!strings.HasPrefix(marker.Backup, h.profile.agent+".pre-") {
		return false, errors.New("pending update does not match the installed macOS profile")
	}
	health, err := h.inspect(ctx, true)
	if err != nil || !health.IdentityPresent || !health.OwnershipKnownIdle {
		return false, err
	}
	backup, err := macRead(marker.Backup, 0755, update.MaxDownloadBytes)
	if err != nil {
		return false, err
	}
	digest := digestSetupBytes(backup)
	if digest != h.config.SHA256 {
		raw, err := macRead(filepath.Join(state, "update-history", digest+".json"), 0600, 1<<20)
		if err != nil {
			return false, err
		}
		var proof update.Evidence
		if json.Unmarshal(raw, &proof) != nil || proof.SHA256 != digest {
			return false, errors.New("previous macOS agent is missing signed evidence")
		}
		if _, err := proof.Validate(h.config.Key, h.config.Fingerprints, h.config.Channel,
			"darwin", "arm64", 1, update.VerifyInstalled); err != nil {
			return false, err
		}
	}
	health, err = h.inspect(ctx, true)
	if err != nil || !health.IdentityPresent || !health.OwnershipKnownIdle || ctx.Err() != nil {
		return false, errors.Join(err, ctx.Err())
	}
	if err := update.RollbackFile(marker.Binary, marker.Backup); err != nil {
		return false, err
	}
	if err := update.WriteBadBuild(filepath.Join(state, update.BadName), marker.Build, marker.ReleaseID); err != nil {
		return false, err
	}
	if err := os.Remove(markerPath); err != nil && !errors.Is(err, os.ErrNotExist) {
		return false, err
	}
	return true, nil
}
