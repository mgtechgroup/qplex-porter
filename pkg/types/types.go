// Package types defines shared data structures used across qplex-porter.
package types

import "time"

// DeviceID is a SHA3-256 hash uniquely identifying a physical device.
type DeviceID [32]byte

// TokenID is a unique session token identifier.
type TokenID [32]byte

// AuditEntryHash is a SHA3-256 hash of an audit log entry.
type AuditEntryHash [32]byte

// DualSignature holds both a post-quantum (Dilithium3) and classical (ECDSA-P384)
// signature over the same payload. Both must verify independently.
type DualSignature struct {
	Dilithium []byte // NIST FIPS 204 Dilithium3 signature
	ECDSA     []byte // ECDSA-P384 signature (DER-encoded)
}

// PQCPublicKey holds a user's hybrid public key pair.
type PQCPublicKey struct {
	DilithiumPub []byte // Dilithium3 verification key
	ECDSAPub     []byte // ECDSA-P384 public key (uncompressed, 65 bytes)
	KyberPub     []byte // Kyber-1024 encapsulation key
	ECDHPub      []byte // ECDH-P384 public key
}

// AuthRequest is sent by a client to authenticate.
type AuthRequest struct {
	UserID      string        // WebAuthn user handle
	DeviceID    DeviceID      // Hardware device fingerprint
	PasskeySig  DualSignature // Signature over challenge with passkey
	DeviceSig   DualSignature // Signature over challenge with device-bound key
	BiometricOK bool          // Biometric assertion present (from authenticator)
	Challenge   []byte        // Server-issued nonce
	Timestamp   time.Time
}

// Token is issued after successful authentication.
type Token struct {
	ID        TokenID
	UserID    string
	DeviceID  DeviceID
	IssuedAt  time.Time
	ExpiresAt time.Time
	Scope     []string
}

// ServiceRoute maps an incoming connection to a backend service.
type ServiceRoute struct {
	Name       string
	MatchHost  string // HTTP Host header or TLS SNI to match
	BackendIP  string
	BackendPort int
	TLS        bool
}

// PortConfig configures a shared external port.
type PortConfig struct {
	ExternalPort int
	Protocol     string // "tcp", "http", "https"
	Services     []ServiceRoute
}

// AuditAction categorises what operation was audited.
type AuditAction string

const (
	ActionAuth        AuditAction = "AUTH"
	ActionAuthFailure AuditAction = "AUTH_FAILURE"
	ActionRoute       AuditAction = "ROUTE"
	ActionKeyRotate   AuditAction = "KEY_ROTATE"
	ActionDeviceRevoke AuditAction = "DEVICE_REVOKE"
	ActionEnclaveOp   AuditAction = "ENCLAVE_OP"
	ActionConfigChange AuditAction = "CONFIG_CHANGE"
)
