package claims

import (
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
)

const (
	// keyIDPrefix namespaces agentrunner key identifiers.
	keyIDPrefix = "ed25519:"
	// keyIDHexLen is the number of hex-encoded SHA-256 bytes of the public key
	// carried in a keyid: the first 16 bytes (32 hex chars) of sha256(raw 32-byte
	// Ed25519 public key).
	keyIDHexLen = 32
	// paePrefix is the DSSE pre-authentication encoding magic (see PAE).
	paePrefix = "DSSEv1 "
)

// PAE returns the DSSE Pre-Authentication Encoding of (payloadType, body):
//
//	"DSSEv1" SP <decimal length of payloadType> SP payloadType SP
//	<decimal length of body> SP body
//
// Signatures are computed over PAE(payloadType, body), not the raw payload,
// so the payloadType is cryptographically bound to the envelope and standard
// DSSE verifiers (dsse-go, in-toto tooling) can verify these signatures.
func PAE(payloadType string, body []byte) []byte {
	header := paePrefix + fmt.Sprintf("%d %s %d ", len(payloadType), payloadType, len(body))
	out := make([]byte, 0, len(header)+len(body))
	out = append(out, header...)
	out = append(out, body...)
	return out
}

// Signature is one DSSE signature entry.
type Signature struct {
	KeyID string `json:"keyid"`
	Sig   string `json:"sig"`
}

// Envelope is a DSSE envelope over a ClaimPayload.
type Envelope struct {
	PayloadType string      `json:"payloadType"`
	Payload     string      `json:"payload"`
	Signatures  []Signature `json:"signatures"`
}

// KeyID returns the agentrunner keyid for an Ed25519 public key:
// "ed25519:" + hex(SHA-256(pubkey)[0:16]).
func KeyID(pub ed25519.PublicKey) (string, error) {
	if len(pub) != ed25519.PublicKeySize {
		return "", fmt.Errorf("claims: ed25519 public key must be %d bytes, got %d", ed25519.PublicKeySize, len(pub))
	}
	sum := sha256.Sum256(pub)
	return keyIDPrefix + hex.EncodeToString(sum[:keyIDHexLen/2]), nil
}

// ValidKeyID reports whether s has the agentrunner keyid format.
func ValidKeyID(s string) bool {
	rest, ok := strings.CutPrefix(s, keyIDPrefix)
	if !ok || len(rest) != keyIDHexLen {
		return false
	}
	_, err := hex.DecodeString(rest)
	return err == nil
}

// Seal marshals payload, signs PAE(payloadType, canonical JSON bytes) with
// key, and returns the DSSE envelope carrying a single Ed25519 signature.
func Seal(payload ClaimPayload, key ed25519.PrivateKey) (Envelope, error) {
	pub, ok := key.Public().(ed25519.PublicKey)
	if !ok {
		return Envelope{}, errors.New("claims: key is not an Ed25519 private key")
	}
	if len(pub) != ed25519.PublicKeySize {
		return Envelope{}, fmt.Errorf("claims: signing public key must be %d bytes, got %d", ed25519.PublicKeySize, len(pub))
	}
	body, err := json.Marshal(payload)
	if err != nil {
		return Envelope{}, fmt.Errorf("claims: marshal payload: %w", err)
	}
	keyID, err := KeyID(pub)
	if err != nil {
		return Envelope{}, err
	}
	sig := ed25519.Sign(key, PAE(PayloadType, body))
	return Envelope{
		PayloadType: PayloadType,
		Payload:     base64.StdEncoding.EncodeToString(body),
		Signatures:  []Signature{{KeyID: keyID, Sig: base64.StdEncoding.EncodeToString(sig)}},
	}, nil
}

// Verify checks a DSSE envelope against a trusted key set and returns the
// decoded ClaimPayload. lookup maps a keyid to the trusted Ed25519 public key;
// an envelope is rejected unless every signature keyid is trusted and at least
// one signature verifies over PAE(payloadType, payload). Any tampering with
// the payload, the payloadType, a signature, or the keyid binding fails
// verification.
func Verify(env Envelope, lookup func(keyID string) (ed25519.PublicKey, bool)) (*ClaimPayload, error) {
	if env.PayloadType != PayloadType {
		return nil, fmt.Errorf("claims: unexpected payloadType %q", env.PayloadType)
	}
	body, err := base64.StdEncoding.DecodeString(env.Payload)
	if err != nil {
		return nil, fmt.Errorf("claims: payload is not valid base64: %w", err)
	}
	if len(env.Signatures) == 0 {
		return nil, errors.New("claims: envelope has no signatures")
	}
	verified := false
	for _, sig := range env.Signatures {
		if !ValidKeyID(sig.KeyID) {
			return nil, fmt.Errorf("claims: signature keyid %q has invalid format", sig.KeyID)
		}
		pub, ok := lookup(sig.KeyID)
		if !ok {
			return nil, fmt.Errorf("claims: keyid %q is not a trusted key", sig.KeyID)
		}
		if len(pub) != ed25519.PublicKeySize {
			return nil, fmt.Errorf("claims: keyid %q maps to a %d-byte public key, want %d", sig.KeyID, len(pub), ed25519.PublicKeySize)
		}
		raw, err := base64.StdEncoding.DecodeString(sig.Sig)
		if err != nil {
			return nil, fmt.Errorf("claims: signature %q is not valid base64", sig.KeyID)
		}
		if len(raw) == ed25519.SignatureSize && ed25519.Verify(pub, PAE(env.PayloadType, body), raw) {
			verified = true
		}
	}
	if !verified {
		return nil, errors.New("claims: no signature verifies against the trusted keys")
	}
	var payload ClaimPayload
	if err := json.Unmarshal(body, &payload); err != nil {
		return nil, fmt.Errorf("claims: payload is not a valid ClaimPayload: %w", err)
	}
	return &payload, nil
}
