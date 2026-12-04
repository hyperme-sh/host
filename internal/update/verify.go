package update

import (
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"errors"
	"fmt"
	"strings"
)

// ErrRejected means the candidate must not be installed.
var ErrRejected = errors.New("hypermesh update: rejected")

// checksumFor returns the sha256 hex for name from a sha256sum file.
func checksumFor(text, name string) (string, error) {
	var found string
	for _, line := range strings.Split(text, "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		fields := strings.Fields(line)
		if len(fields) != 2 || fields[1] != name {
			continue
		}
		sum := strings.ToLower(fields[0])
		if found != "" && found != sum {
			return "", fmt.Errorf("%w: duplicate checksum for %s", ErrRejected, name)
		}
		found = sum
	}
	if found == "" {
		return "", fmt.Errorf("%w: checksum missing for %s", ErrRejected, name)
	}
	if len(found) != 64 || strings.IndexFunc(found, func(r rune) bool {
		return !((r >= '0' && r <= '9') || (r >= 'a' && r <= 'f'))
	}) >= 0 {
		return "", fmt.Errorf("%w: checksum for %s is not sha256", ErrRejected, name)
	}
	return found, nil
}

// CheckHash reports whether payload matches the signed checksum line for name.
func CheckHash(checksums []byte, name string, payload []byte) error {
	want, err := checksumFor(string(checksums), name)
	if err != nil {
		return err
	}
	sum := sha256.Sum256(payload)
	got := hex.EncodeToString(sum[:])
	if subtle.ConstantTimeCompare([]byte(got), []byte(want)) != 1 {
		return fmt.Errorf("%w: checksum mismatch for %s", ErrRejected, name)
	}
	return nil
}

// SelectBinary is the unique hypermesh-agent linux asset for arch in
// the signed checksum file. Deploy archives are ignored.
func SelectBinary(checksums, arch string) (string, error) {
	return selectBinary(checksums, "linux", arch)
}

func selectBinary(checksums, platform, arch string) (string, error) {
	arch = strings.TrimSpace(arch)
	if !(platform == "linux" && (arch == "arm64" || arch == "amd64")) && !(platform == "darwin" && arch == "arm64") {
		return "", fmt.Errorf("%w: unsupported platform %s/%s", ErrRejected, platform, arch)
	}
	suffix := "_" + platform + "_" + arch
	var match string
	for _, line := range strings.Split(string(checksums), "\n") {
		fields := strings.Fields(strings.TrimSpace(line))
		if len(fields) != 2 {
			continue
		}
		name := fields[1]
		if !strings.HasPrefix(name, "hypermesh-agent_") || !strings.HasSuffix(name, suffix) {
			continue
		}
		if match != "" && match != name {
			return "", fmt.Errorf("%w: more than one %s agent binary", ErrRejected, arch)
		}
		match = name
	}
	if match == "" {
		return "", fmt.Errorf("%w: no %s/%s agent binary in checksums", ErrRejected, platform, arch)
	}
	return match, nil
}

// ParseFingerprints splits a config value on commas and whitespace.
// Each entry must be 40 or 64 hex characters. An empty value is an
// empty list, which fails closed at verify time.
func ParseFingerprints(raw string) ([]string, error) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return nil, nil
	}
	parts := strings.FieldsFunc(raw, func(r rune) bool {
		switch r {
		case ',', ' ', '\n', '\t', ';':
			return true
		default:
			return false
		}
	})
	out := make([]string, 0, len(parts))
	for _, p := range parts {
		fp := normalizeFingerprint(p)
		if !fingerprintHex(fp) {
			return nil, fmt.Errorf("hypermesh: fingerprint %q is not 40 or 64 hex characters", strings.TrimSpace(p))
		}
		out = append(out, fp)
	}
	return out, nil
}

func fingerprintSet(allow []string) (map[string]struct{}, error) {
	set := map[string]struct{}{}
	for _, fp := range allow {
		norm := normalizeFingerprint(fp)
		if !fingerprintHex(norm) {
			return nil, fmt.Errorf("hypermesh: fingerprint %q is not 40 or 64 hex characters", fp)
		}
		set[norm] = struct{}{}
	}
	return set, nil
}

func fingerprintHex(fp string) bool {
	if len(fp) != 40 && len(fp) != 64 {
		return false
	}
	for _, r := range fp {
		if (r < '0' || r > '9') && (r < 'A' || r > 'F') {
			return false
		}
	}
	return true
}

func normalizeFingerprint(fp string) string {
	return strings.ToUpper(strings.TrimSpace(fp))
}
