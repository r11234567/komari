package enrollment

// Control-plane signing keys.
//
// The panel signs privileged instructions so an Agent can tell a real
// instruction from one injected by whatever sits between them. TLS cannot
// provide that: it commonly terminates at a reverse proxy or access gateway
// that sees plaintext, and anything past that point could forge a message.
//
// Only the public half is stored in the database. The private half lives in
// the secure config store, encrypted at rest, because a database dump that
// included signing keys would let an attacker mint instructions for every
// machine at once.

import (
	"bytes"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"fmt"
	"os"
	"strings"
	"sync"
	"time"

	"github.com/komari-monitor/komari/database/dbcore"
	"github.com/komari-monitor/komari/database/models"
	"github.com/komari-monitor/komari/utils/secureconfig"
	enrollmentv1 "github.com/r11234567/komari-proto/gen/go/komari/enrollment/v1"
	securityv1 "github.com/r11234567/komari-proto/gen/go/komari/security/v1"
	"github.com/r11234567/komari-proto/signatures"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/timestamppb"
	"gorm.io/gorm"
)

var signingKeyLock sync.Mutex

func ControlSigningAlgorithm() securityv1.SignatureAlgorithm {
	if os.Getenv("KOMARI_AGENT_PQ_SAME_ORIGIN") == "1" || strings.TrimSpace(os.Getenv("KOMARI_AGENT_PQ_LISTEN")) != "" {
		return signatures.MLDSA65
	}
	return signatures.Ed25519
}

func AllowsLegacyAgentPlane() bool {
	return ControlSigningAlgorithm() == signatures.Ed25519 || os.Getenv("KOMARI_AGENT_PQ_ALLOW_LEGACY") == "1"
}

// SigningKey is a usable control-plane key pair.
type SigningKey struct {
	KeyID      string
	Algorithm  int32
	PublicKey  []byte
	PrivateKey []byte
	Revision   uint64
}

// ActiveSigningKey returns the key to sign with, creating one on first use.
//
// Generating on demand means a deployment that never configured signing still
// gets it, rather than silently shipping unsigned instructions because a
// setup step was missed.
func ActiveSigningKey() (SigningKey, error) {
	return ActiveSigningKeyFor(ControlSigningAlgorithm())
}

func ActiveSigningKeyFor(algorithm securityv1.SignatureAlgorithm) (SigningKey, error) {
	signingKeyLock.Lock()
	defer signingKeyLock.Unlock()
	return activeSigningKey(algorithm)
}

// AgentExchangeSigningKey retrieves the independently pinned key during its
// validity window, including the existing signing-key rotation grace period.
func AgentExchangeSigningKey(digest []byte) (SigningKey, error) {
	if len(digest) != sha256.Size {
		return SigningKey{}, errors.New("invalid Agent transport key digest")
	}
	keyID := base64.RawURLEncoding.EncodeToString(digest[:16])
	now := time.Now().UTC()
	var row models.ControlPlaneKey
	if err := dbcore.GetDBInstance().Where("key_id = ? AND algorithm = ? AND not_before <= ? AND (not_after IS NULL OR not_after > ?)",
		keyID, signatures.MLDSA65, now, now).First(&row).Error; err != nil {
		return SigningKey{}, err
	}
	key, err := loadPrivateKey(row)
	if err != nil {
		return SigningKey{}, err
	}
	actual := sha256.Sum256(key.PublicKey)
	if !bytes.Equal(digest, actual[:]) {
		clear(key.PrivateKey)
		return SigningKey{}, errors.New("Agent transport key digest mismatch")
	}
	return key, nil
}

func ActiveSigningKeyForAgent(agentID string) (SigningKey, error) {
	algorithm := ControlSigningAlgorithm()
	if algorithm == signatures.MLDSA65 && AllowsLegacyAgentPlane() {
		credential, err := GetCredential(agentID)
		if err != nil && !errors.Is(err, gorm.ErrRecordNotFound) {
			return SigningKey{}, err
		}
		if credential.KeyAlgorithm != int32(signatures.MLDSA65) {
			algorithm = signatures.Ed25519
		}
	}
	return ActiveSigningKeyFor(algorithm)
}

func activeSigningKey(algorithm securityv1.SignatureAlgorithm) (SigningKey, error) {
	keys, err := listControlPlaneKeys(algorithm)
	if err != nil {
		return SigningKey{}, err
	}
	now := time.Now().UTC()
	for _, key := range keys {
		if key.NotAfter != nil && !now.Before(*key.NotAfter) {
			continue
		}
		if now.Before(key.NotBefore) {
			continue
		}
		return loadPrivateKey(key)
	}
	if len(keys) != 0 {
		return SigningKey{}, errors.New("no active control plane signing key can be used")
	}
	return createSigningKey(now, SigningKey{}, now, algorithm)
}

// ListControlPlaneKeys returns every published key, newest first.
func ListControlPlaneKeys() ([]models.ControlPlaneKey, error) {
	return listControlPlaneKeys(ControlSigningAlgorithm())
}

func listControlPlaneKeys(algorithm securityv1.SignatureAlgorithm) ([]models.ControlPlaneKey, error) {
	var rows []models.ControlPlaneKey
	if err := dbcore.GetDBInstance().Where("algorithm = ?", algorithm).Order("trust_revision DESC, created_at DESC, key_id DESC").Find(&rows).Error; err != nil {
		return nil, err
	}
	return rows, nil
}

// TrustSigningState snapshots the current signer and its published history.
func TrustSigningState(algorithm securityv1.SignatureAlgorithm) (SigningKey, []models.ControlPlaneKey, error) {
	signingKeyLock.Lock()
	defer signingKeyLock.Unlock()
	key, err := activeSigningKey(algorithm)
	if err != nil {
		return SigningKey{}, nil, err
	}
	keys, err := listControlPlaneKeys(algorithm)
	return key, keys, err
}

// Sign produces a detached signature over payload with the active key.
func SignForAgent(agentID string, payload []byte) (keyID string, algorithm int32, signature []byte, err error) {
	key, err := ActiveSigningKeyForAgent(agentID)
	if err != nil {
		return "", 0, nil, err
	}
	signature, err = signatures.Sign(securityv1.SignatureAlgorithm(key.Algorithm), key.PrivateKey, payload)
	return key.KeyID, key.Algorithm, signature, err
}

// RotateSigningKey publishes a new key and retires the current one after a
// grace period.
//
// The old key keeps verifying during the grace window on purpose: Agents pin
// what they were told, and retiring a key instantly would reject every Agent
// that has not re-fetched the bundle yet.
func RotateSigningKey(grace time.Duration) (SigningKey, error) {
	signingKeyLock.Lock()
	defer signingKeyLock.Unlock()
	previous, err := activeSigningKey(ControlSigningAlgorithm())
	if err != nil {
		return SigningKey{}, err
	}
	now := time.Now().UTC()
	return createSigningKey(now, previous, now.Add(max(grace, 0)), securityv1.SignatureAlgorithm(previous.Algorithm))
}

func createSigningKey(now time.Time, previous SigningKey, retireAt time.Time, algorithm securityv1.SignatureAlgorithm) (SigningKey, error) {
	public, private, err := signatures.Generate(algorithm)
	if err != nil {
		return SigningKey{}, fmt.Errorf("generate control plane signing key: %w", err)
	}
	digest := sha256.Sum256(public)
	keyID := base64.RawURLEncoding.EncodeToString(digest[:16])

	sealed, err := secureconfig.EncryptString(base64.StdEncoding.EncodeToString(private))
	if err != nil {
		return SigningKey{}, fmt.Errorf("seal control plane signing key: %w", err)
	}

	row := models.ControlPlaneKey{
		KeyID:         keyID,
		Algorithm:     int32(algorithm),
		PublicKey:     base64.StdEncoding.EncodeToString(public),
		NotBefore:     now,
		CreatedAt:     now,
		TrustRevision: 1,
	}
	if previous.KeyID != "" {
		row.TrustRevision = previous.Revision + 1
		rotation := &enrollmentv1.TrustKeyRotation{
			PreviousKeyId: previous.KeyID, Revision: row.TrustRevision,
			Key: &securityv1.PublicKey{KeyId: keyID, Value: public, Algorithm: algorithm, NotBefore: timestamppb.New(now)},
		}
		binding, err := proto.Marshal(rotation)
		if err != nil {
			return SigningKey{}, err
		}
		proof, err := previous.Envelope(binding)
		if err != nil {
			return SigningKey{}, err
		}
		row.RotationProof, err = proto.Marshal(proof)
		if err != nil {
			return SigningKey{}, err
		}
	}
	if err := dbcore.GetDBInstance().Transaction(func(tx *gorm.DB) error {
		if previous.KeyID != "" {
			if err := tx.Model(&models.ControlPlaneKey{}).Where("algorithm = ? AND (not_after IS NULL OR not_after > ?)", algorithm, retireAt).
				Updates(map[string]any{"not_after": retireAt, "updated_at": now}).Error; err != nil {
				return err
			}
		}
		if err := tx.Create(&row).Error; err != nil {
			return err
		}
		return tx.Create(&models.ControlPlanePrivateKey{KeyID: keyID, Sealed: sealed, CreatedAt: now}).Error
	}); err != nil {
		return SigningKey{}, err
	}
	return SigningKey{KeyID: keyID, Algorithm: int32(algorithm), PublicKey: public, PrivateKey: private, Revision: row.TrustRevision}, nil
}

func (key SigningKey) Envelope(payload []byte) (*securityv1.SignedEnvelope, error) {
	algorithm := securityv1.SignatureAlgorithm(key.Algorithm)
	signature, err := signatures.Sign(algorithm, key.PrivateKey, payload)
	if err != nil {
		return nil, err
	}
	return &securityv1.SignedEnvelope{Payload: payload, Signatures: []*securityv1.Signature{
		{Algorithm: algorithm, KeyId: key.KeyID, Value: signature},
	}}, nil
}

func loadPrivateKey(key models.ControlPlaneKey) (SigningKey, error) {
	var row models.ControlPlanePrivateKey
	if err := dbcore.GetDBInstance().Where("key_id = ?", key.KeyID).First(&row).Error; err != nil {
		return SigningKey{}, err
	}
	plaintext, err := secureconfig.DecryptString(row.Sealed)
	if err != nil {
		return SigningKey{}, fmt.Errorf("unseal control plane signing key: %w", err)
	}
	private, err := base64.StdEncoding.DecodeString(plaintext)
	if err != nil {
		return SigningKey{}, errors.New("stored control plane signing key is malformed")
	}
	public, err := base64.StdEncoding.DecodeString(key.PublicKey)
	if err != nil {
		return SigningKey{}, errors.New("stored control plane public key is malformed")
	}
	derived, err := signatures.Public(securityv1.SignatureAlgorithm(key.Algorithm), private)
	if err != nil || !bytes.Equal(public, derived) {
		return SigningKey{}, errors.New("stored control plane key pair does not match")
	}
	return SigningKey{
		KeyID: key.KeyID, Algorithm: key.Algorithm,
		PublicKey: public, PrivateKey: private, Revision: max(1, key.TrustRevision),
	}, nil
}
