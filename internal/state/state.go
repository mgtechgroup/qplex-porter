// Package state manages distributed configuration and runtime state via etcd.
//
// All values stored in etcd are encrypted at rest with AES-256-GCM using a key
// derived from the master key via HKDF-SHA3-256.  The master key itself is
// stored only in the enclave / TPM — it is never written to etcd or disk.
//
// Key namespace:
//
//	/qplex/porter/users/{userID}         → User registration (encrypted)
//	/qplex/porter/devices/{deviceID}     → Device registration (encrypted)
//	/qplex/porter/tokens/{tokenID}       → Active session tokens (encrypted, TTL-leased)
//	/qplex/porter/ports/{port}           → Port routing config (encrypted)
//	/qplex/porter/agents/{agentID}       → Agent heartbeat and status
//	/qplex/porter/audit/head             → Latest audit chain hash
package state

import (
	"context"
	"crypto/aes"
	"crypto/cipher"
	"errors"
	"fmt"
	"time"

	clientv3 "go.etcd.io/etcd/client/v3"
	"go.uber.org/zap"

	qcrypto "github.com/qplex/porter/internal/crypto"
)

const (
	prefixUsers   = "/qplex/porter/users/"
	prefixDevices = "/qplex/porter/devices/"
	prefixTokens  = "/qplex/porter/tokens/"
	prefixPorts   = "/qplex/porter/ports/"
	prefixAgents  = "/qplex/porter/agents/"
	keyAuditHead  = "/qplex/porter/audit/head"
)

// Store wraps an etcd client with at-rest encryption.
type Store struct {
	client  *clientv3.Client
	aesKey  []byte // 32-byte AES-256 key (HKDF-SHA3-256 derived)
	log     *zap.Logger
}

// Config holds etcd connection parameters.
type Config struct {
	Endpoints   []string
	DialTimeout time.Duration
	TLSCertFile string
	TLSKeyFile  string
	TLSCAFile   string
}

// New connects to etcd and returns a Store.
// masterKey is used to derive the AES-256 encryption key.
func New(ctx context.Context, cfg Config, masterKey []byte, log *zap.Logger) (*Store, error) {
	if cfg.DialTimeout == 0 {
		cfg.DialTimeout = 5 * time.Second
	}

	etcdCfg := clientv3.Config{
		Endpoints:   cfg.Endpoints,
		DialTimeout: cfg.DialTimeout,
	}

	client, err := clientv3.New(etcdCfg)
	if err != nil {
		return nil, fmt.Errorf("state: etcd connect: %w", err)
	}

	// Derive AES-256 key from master key
	aesKey, err := qcrypto.HKDF(masterKey, nil, []byte("qplex-porter-etcd-aes-v1"), 32)
	if err != nil {
		return nil, fmt.Errorf("state: derive aes key: %w", err)
	}

	return &Store{client: client, aesKey: aesKey, log: log}, nil
}

// Put stores an encrypted value at key with an optional TTL lease (seconds).
// ttlSec=0 means no expiry.
func (s *Store) Put(ctx context.Context, key string, value []byte, ttlSec int64) error {
	ciphertext, err := s.encrypt(value)
	if err != nil {
		return fmt.Errorf("state: encrypt: %w", err)
	}

	var opts []clientv3.OpOption
	if ttlSec > 0 {
		lease, err := s.client.Grant(ctx, ttlSec)
		if err != nil {
			return fmt.Errorf("state: grant lease: %w", err)
		}
		opts = append(opts, clientv3.WithLease(lease.ID))
	}

	_, err = s.client.Put(ctx, key, string(ciphertext), opts...)
	return err
}

// Get retrieves and decrypts the value at key.
// Returns nil, nil if the key does not exist.
func (s *Store) Get(ctx context.Context, key string) ([]byte, error) {
	resp, err := s.client.Get(ctx, key)
	if err != nil {
		return nil, fmt.Errorf("state: get %q: %w", key, err)
	}
	if len(resp.Kvs) == 0 {
		return nil, nil
	}
	return s.decrypt(resp.Kvs[0].Value)
}

// Delete removes a key.
func (s *Store) Delete(ctx context.Context, key string) error {
	_, err := s.client.Delete(ctx, key)
	return err
}

// Watch returns a channel that receives raw (encrypted) values when key changes.
// The caller is responsible for decrypting via Decrypt().
func (s *Store) Watch(ctx context.Context, prefix string) clientv3.WatchChan {
	return s.client.Watch(ctx, prefix, clientv3.WithPrefix())
}

// Decrypt exposes decryption for use with Watch results.
func (s *Store) Decrypt(ciphertext []byte) ([]byte, error) {
	return s.decrypt(ciphertext)
}

// Close shuts down the etcd client.
func (s *Store) Close() error {
	return s.client.Close()
}

// --- AES-256-GCM encrypt/decrypt ------------------------------------------

func (s *Store) encrypt(plaintext []byte) ([]byte, error) {
	block, err := aes.NewCipher(s.aesKey)
	if err != nil {
		return nil, err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	nonce, err := qcrypto.RandomBytes(gcm.NonceSize())
	if err != nil {
		return nil, err
	}
	ciphertext := gcm.Seal(nonce, nonce, plaintext, nil)
	return ciphertext, nil
}

func (s *Store) decrypt(data []byte) ([]byte, error) {
	block, err := aes.NewCipher(s.aesKey)
	if err != nil {
		return nil, err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	nonceSize := gcm.NonceSize()
	if len(data) < nonceSize {
		return nil, errors.New("state: ciphertext too short")
	}
	nonce, ciphertext := data[:nonceSize], data[nonceSize:]
	return gcm.Open(nil, nonce, ciphertext, nil)
}

// --- Convenience key builders ---------------------------------------------

func UserKey(userID string) string   { return prefixUsers + userID }
func DeviceKey(devID string) string  { return prefixDevices + devID }
func TokenKey(tokenID string) string { return prefixTokens + tokenID }
func PortKey(port int) string        { return fmt.Sprintf("%s%d", prefixPorts, port) }
func AgentKey(agentID string) string { return prefixAgents + agentID }
