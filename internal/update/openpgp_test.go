package update

import (
	"bytes"
	"crypto"
	"errors"
	"testing"
	"time"

	"github.com/ProtonMail/go-crypto/openpgp/packet"
	openpgp "github.com/ProtonMail/go-crypto/openpgp/v2"
)

func TestVerifySignatureRejectsUnverifiableRevocation(t *testing.T) {
	start := time.Date(2026, 1, 5, 12, 0, 0, 0, time.UTC)
	config := signingConfig(start)
	signer := newSigningEntity(t, config)
	other := newSigningEntity(t, config)
	payload := []byte("signed checksums\n")
	var signature bytes.Buffer
	if err := openpgp.DetachSign(&signature, []*openpgp.Entity{signer}, bytes.NewReader(payload), config); err != nil {
		t.Fatal(err)
	}
	revocation := &packet.Signature{
		Version: other.PrimaryKey.Version, SigType: packet.SigTypeKeyRevocation,
		PubKeyAlgo: other.PrimaryKey.PubKeyAlgo, Hash: crypto.SHA256,
		CreationTime: start, IssuerKeyId: &other.PrimaryKey.KeyId,
	}
	if err := revocation.RevokeKey(signer.PrimaryKey, other.PrivateKey, config); err != nil {
		t.Fatal(err)
	}
	signer.Revocations = append(signer.Revocations, packet.NewVerifiableSig(revocation))
	fingerprints := []string{openPGPFingerprint(signer.PrimaryKey.Fingerprint)}
	if err := verifySignatureAt(payload, signature.Bytes(), exportedSigningKey(t, signer), fingerprints, start); !errors.Is(err, ErrRejected) {
		t.Fatalf("accepted a signer with an unverifiable revocation: %v", err)
	}
}

func TestVerifySignatureWithSigningSubkey(t *testing.T) {
	t.Setenv("PATH", t.TempDir())
	start := time.Now().Truncate(time.Second).Add(-time.Minute)
	config := signingConfig(start)
	entity := newSigningEntity(t, config)
	if err := entity.AddSigningSubkey(config); err != nil {
		t.Fatal(err)
	}
	key, ok := entity.SigningKey(start, config)
	if !ok || key.IsPrimary() {
		t.Fatal("fixture must sign with a subkey")
	}
	payload := []byte("signed checksums\n")
	var signature bytes.Buffer
	if err := openpgp.ArmoredDetachSign(&signature, []*openpgp.Entity{entity}, bytes.NewReader(payload),
		&openpgp.SignParams{Config: config}); err != nil {
		t.Fatal(err)
	}
	publicKey := exportedSigningKey(t, entity)
	fingerprints := []string{
		openPGPFingerprint(entity.PrimaryKey.Fingerprint),
		openPGPFingerprint(key.PublicKey.Fingerprint),
	}
	for _, fingerprint := range fingerprints {
		if err := VerifySignature(payload, signature.Bytes(), publicKey, []string{fingerprint}); err != nil {
			t.Errorf("configured fingerprint %s: %v", fingerprint, err)
		}
	}
	if err := entity.Subkeys[len(entity.Subkeys)-1].Revoke(packet.KeyRetired, "test rotation",
		signingConfig(start.Add(time.Second))); err != nil {
		t.Fatal(err)
	}
	if err := VerifySignature(payload, signature.Bytes(), exportedSigningKey(t, entity), fingerprints); !errors.Is(err, ErrRejected) {
		t.Fatalf("revoked signing subkey: %v", err)
	}
}

func TestVerifySignatureRejectsExpiredOrRevokedSigners(t *testing.T) {
	start := time.Date(2026, 1, 5, 12, 0, 0, 0, time.UTC)
	for _, test := range []struct {
		name                     string
		keyLifetime, sigLifetime uint32
		revoke                   bool
	}{
		{name: "expired key", keyLifetime: 60},
		{name: "expired signature", sigLifetime: 59},
		{name: "revoked primary key", revoke: true},
	} {
		t.Run(test.name, func(t *testing.T) {
			config := signingConfig(start)
			config.KeyLifetimeSecs = test.keyLifetime
			entity := newSigningEntity(t, config)
			config = signingConfig(start.Add(time.Second))
			config.SigLifetimeSecs = test.sigLifetime
			payload := []byte("signed checksums\n")
			var signature bytes.Buffer
			if err := openpgp.DetachSign(&signature, []*openpgp.Entity{entity}, bytes.NewReader(payload), config); err != nil {
				t.Fatal(err)
			}
			fingerprints := []string{openPGPFingerprint(entity.PrimaryKey.Fingerprint)}
			if err := verifySignatureAt(payload, signature.Bytes(), exportedSigningKey(t, entity),
				fingerprints, start.Add(2*time.Second)); err != nil {
				t.Fatalf("valid signature fixture: %v", err)
			}
			if test.revoke {
				if err := entity.Revoke(packet.KeyRetired, "test rotation", signingConfig(start.Add(5*time.Second))); err != nil {
					t.Fatal(err)
				}
			}
			if err := verifySignatureAt(payload, signature.Bytes(), exportedSigningKey(t, entity),
				fingerprints, start.Add(time.Minute)); !errors.Is(err, ErrRejected) {
				t.Fatalf("expected rejection, got %v", err)
			}
		})
	}
}

func signingConfig(at time.Time) *packet.Config {
	return &packet.Config{Algorithm: packet.PubKeyAlgoEdDSA, Time: func() time.Time { return at }}
}

func newSigningEntity(t *testing.T, config *packet.Config) *openpgp.Entity {
	t.Helper()
	entity, err := openpgp.NewEntity("TEST signer", "", "signer@example.invalid", config)
	if err != nil {
		t.Fatal(err)
	}
	return entity
}

func exportedSigningKey(t *testing.T, entity *openpgp.Entity) []byte {
	t.Helper()
	var key bytes.Buffer
	if err := entity.Serialize(&key); err != nil {
		t.Fatal(err)
	}
	return key.Bytes()
}
