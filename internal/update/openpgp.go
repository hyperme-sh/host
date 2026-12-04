package update

import (
	"bytes"
	"encoding/hex"
	"fmt"
	"io"
	"strings"
	"time"

	"github.com/ProtonMail/go-crypto/openpgp/armor"
	"github.com/ProtonMail/go-crypto/openpgp/packet"
	openpgp "github.com/ProtonMail/go-crypto/openpgp/v2"
)

// VerifySignature verifies detached OpenPGP signatures using the public keys
// installed on the host. Every signature must come from a configured signing
// key or its configured primary key.
func VerifySignature(checksums, signature, publicKeys []byte, fingerprints []string) error {
	return verifySignatureAt(checksums, signature, publicKeys, fingerprints, time.Now())
}

func verifySignatureAt(checksums, signature, publicKeys []byte, fingerprints []string, now time.Time) error {
	if len(checksums) == 0 || len(signature) == 0 || len(publicKeys) == 0 {
		return fmt.Errorf("%w: checksums, signature, and pubkey are required", ErrRejected)
	}
	trusted, err := fingerprintSet(fingerprints)
	if err != nil || len(trusted) == 0 {
		return fmt.Errorf("%w: update fingerprints are required", ErrRejected)
	}
	keys, err := updateKeyRing(publicKeys)
	if err != nil {
		return err
	}
	signature, err = decodeOpenPGPArmor(signature, openpgp.SignatureType)
	if err != nil {
		return fmt.Errorf("%w: invalid checksum signature armor", ErrRejected)
	}
	if err := checkDetachedPackets(signature); err != nil {
		return err
	}
	config := &packet.Config{Time: func() time.Time { return now }}
	message, err := openpgp.VerifyDetachedSignatureReader(keys, bytes.NewReader(checksums), bytes.NewReader(signature), config)
	if err != nil {
		return fmt.Errorf("%w: checksum signature", ErrRejected)
	}
	if _, err := io.Copy(io.Discard, message.UnverifiedBody); err != nil || !message.IsVerified {
		return fmt.Errorf("%w: checksum signature", ErrRejected)
	}
	for _, candidate := range message.SignatureCandidates {
		key := candidate.SignedBy
		if candidate.SignatureError != nil || key == nil {
			return fmt.Errorf("%w: checksum signature", ErrRejected)
		}
		signature := candidate.CorrespondingSig
		if lifetimeElapsed(signature.CreationTime, now, signature.SigLifetimeSecs) {
			return fmt.Errorf("%w: checksum signature is expired", ErrRejected)
		}
		_, signingKeyTrusted := trusted[openPGPFingerprint(key.PublicKey.Fingerprint)]
		_, primaryKeyTrusted := trusted[openPGPFingerprint(key.Entity.PrimaryKey.Fingerprint)]
		if !signingKeyTrusted && !primaryKeyTrusted {
			return fmt.Errorf("%w: checksum signer is not configured", ErrRejected)
		}
		// OpenPGP verifies the key at the time of signing. Also require
		// that the exact key is still valid at the time of the update.
		current, ok := key.Entity.SigningKeyById(now, key.PublicKey.KeyId, config)
		primary := key.Entity.PrimaryKey
		if !ok || !bytes.Equal(current.PublicKey.Fingerprint, key.PublicKey.Fingerprint) || hasRevocation(key) ||
			lifetimeElapsed(primary.CreationTime, now, current.PrimarySelfSignature.KeyLifetimeSecs) ||
			lifetimeElapsed(current.PublicKey.CreationTime, now, current.SelfSignature.KeyLifetimeSecs) {
			return fmt.Errorf("%w: signing key is expired or revoked", ErrRejected)
		}
	}
	return nil
}

func checkDetachedPackets(signature []byte) error {
	packets := bytes.NewReader(signature)
	for packets.Len() > 0 {
		p, err := packet.Read(packets)
		if err != nil {
			return fmt.Errorf("%w: invalid checksum signature packet", ErrRejected)
		}
		switch p.(type) {
		case *packet.Signature, *packet.Marker:
		default:
			return fmt.Errorf("%w: unexpected checksum signature packet", ErrRejected)
		}
	}
	return nil
}

func hasRevocation(key *openpgp.Key) bool {
	// The installed keyring is trusted configuration. Reject revocation
	// records for this signer even if OpenPGP cannot verify their issuer.
	if len(key.Entity.Revocations) > 0 {
		return true
	}
	for _, subkey := range key.Entity.Subkeys {
		if subkey.PublicKey == key.PublicKey {
			return len(subkey.Revocations) > 0
		}
	}
	return false
}

func updateKeyRing(publicKeys []byte) (openpgp.EntityList, error) {
	raw, err := decodeOpenPGPArmor(publicKeys, openpgp.PublicKeyType)
	if err != nil {
		return nil, fmt.Errorf("%w: invalid update public key armor", ErrRejected)
	}
	keys, err := openpgp.ReadKeyRing(bytes.NewReader(raw))
	if err != nil || len(keys) == 0 {
		return nil, fmt.Errorf("%w: invalid update public key", ErrRejected)
	}
	seen := make(map[string]struct{}, len(keys))
	for _, key := range keys {
		fingerprint := openPGPFingerprint(key.PrimaryKey.Fingerprint)
		// Avoid ambiguity between copies with different revocation records.
		if _, exists := seen[fingerprint]; exists {
			return nil, fmt.Errorf("%w: duplicate update public key", ErrRejected)
		}
		seen[fingerprint] = struct{}{}
	}
	return keys, nil
}

// A key file can hold several ASCII-armored blocks during key rotation.
// Decode each block separately because armor.Decode reads ahead.
func decodeOpenPGPArmor(data []byte, kind string) ([]byte, error) {
	if len(data) != 0 && data[0]&0x80 != 0 {
		return data, nil
	}
	start := []byte("-----BEGIN " + kind + "-----")
	end := []byte("-----END " + kind + "-----")
	var decoded bytes.Buffer
	for data = bytes.TrimSpace(data); len(data) > 0; data = bytes.TrimSpace(data) {
		footer := bytes.Index(data, end)
		if !bytes.HasPrefix(data, start) || footer < 0 {
			return nil, armor.ArmorCorrupt
		}
		next := footer + len(end)
		block, err := armor.Decode(bytes.NewReader(data[:next]))
		if err != nil || block.Type != kind {
			return nil, armor.ArmorCorrupt
		}
		if _, err := io.Copy(&decoded, block.Body); err != nil {
			return nil, err
		}
		data = data[next:]
	}
	return decoded.Bytes(), nil
}

func openPGPFingerprint(raw []byte) string {
	return strings.ToUpper(hex.EncodeToString(raw))
}

func lifetimeElapsed(created, now time.Time, lifetime *uint32) bool {
	return lifetime != nil && *lifetime != 0 && !now.Before(created.Add(time.Duration(*lifetime)*time.Second))
}
