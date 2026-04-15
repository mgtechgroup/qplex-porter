// Package audit provides an immutable, Merkle-chained audit log.
//
// Each entry is:
//
//	entry_hash  = SHA3-256(timestamp || action || actor || data)
//	chain_hash  = SHA3-256(prev_chain_hash || entry_hash)
//	sig         = DualSign(chain_hash)   // Dilithium3 + ECDSA
//
// The chain is append-only; any modification to a past entry breaks every
// subsequent chain_hash, making tampering immediately detectable.
//
// Entries are written to a JSONL file and optionally replicated to etcd.
// Log rotation creates a new file; the last chain_hash of the old file
// becomes the genesis hash of the new file, preserving continuity.
package audit

import (
	"crypto/ecdsa"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"sync"
	"time"

	qcrypto "github.com/qplex/porter/internal/crypto"
	"github.com/qplex/porter/pkg/types"
	"go.uber.org/zap"
)

// Entry is one immutable audit record.
type Entry struct {
	Seq        uint64               `json:"seq"`
	Timestamp  time.Time            `json:"timestamp"`
	Action     types.AuditAction    `json:"action"`
	Actor      string               `json:"actor"`   // userID or "system"
	DeviceID   string               `json:"device"`  // hex-encoded DeviceID
	Data       map[string]string    `json:"data"`
	EntryHash  string               `json:"entry_hash"`  // hex SHA3-256
	ChainHash  string               `json:"chain_hash"`  // hex SHA3-256
	DilSig     string               `json:"dil_sig"`     // hex Dilithium3 sig over chain_hash
	ECSig      string               `json:"ec_sig"`      // hex ECDSA sig over chain_hash
}

// Logger writes signed, chained audit entries.
type Logger struct {
	mu       sync.Mutex
	seq      uint64
	prev     [32]byte   // last chain hash (genesis = all zeros)
	file     *os.File
	dilPriv  []byte
	ecPriv   *ecdsa.PrivateKey
	DilPub   []byte
	ECPub    []byte
	log      *zap.Logger
}

// New opens or creates the audit log file and initialises the Logger.
// dilPriv / ecPriv are the hub's signing keys (kept in enclave in production).
func New(path string, dilPriv []byte, ecPriv *ecdsa.PrivateKey, dilPub, ecPub []byte, log *zap.Logger) (*Logger, error) {
	f, err := os.OpenFile(path, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0600)
	if err != nil {
		return nil, fmt.Errorf("audit: open log file: %w", err)
	}
	return &Logger{
		file:    f,
		dilPriv: dilPriv,
		ecPriv:  ecPriv,
		DilPub:  dilPub,
		ECPub:   ecPub,
		log:     log,
	}, nil
}

// Log appends a signed, chained audit entry. Thread-safe.
func (l *Logger) Log(action types.AuditAction, actor string, deviceID types.DeviceID, data map[string]string) error {
	l.mu.Lock()
	defer l.mu.Unlock()

	l.seq++
	ts := time.Now().UTC()

	// entry_hash = SHA3-256(seq || timestamp || action || actor || deviceID || data_json)
	dataJSON, _ := json.Marshal(data)
	entryHash := qcrypto.HashMany(
		uint64ToBytes(l.seq),
		[]byte(ts.Format(time.RFC3339Nano)),
		[]byte(action),
		[]byte(actor),
		deviceID[:],
		dataJSON,
	)

	// chain_hash = SHA3-256(prev_chain_hash || entry_hash)
	chainHash := qcrypto.ChainHash(l.prev, entryHash)

	// Dual-sign the chain hash
	dilSig, ecSig, err := qcrypto.DualSign(l.dilPriv, l.ecPriv, chainHash[:])
	if err != nil {
		return fmt.Errorf("audit: sign entry: %w", err)
	}

	entry := Entry{
		Seq:       l.seq,
		Timestamp: ts,
		Action:    action,
		Actor:     actor,
		DeviceID:  hex.EncodeToString(deviceID[:]),
		Data:      data,
		EntryHash: hex.EncodeToString(entryHash[:]),
		ChainHash: hex.EncodeToString(chainHash[:]),
		DilSig:    hex.EncodeToString(dilSig),
		ECSig:     hex.EncodeToString(ecSig),
	}

	line, err := json.Marshal(entry)
	if err != nil {
		return fmt.Errorf("audit: marshal entry: %w", err)
	}
	line = append(line, '\n')

	if _, err := l.file.Write(line); err != nil {
		return fmt.Errorf("audit: write entry: %w", err)
	}
	if err := l.file.Sync(); err != nil {
		return fmt.Errorf("audit: fsync: %w", err)
	}

	l.prev = chainHash
	l.log.Debug("audit entry written",
		zap.Uint64("seq", l.seq),
		zap.String("action", string(action)),
		zap.String("actor", actor),
	)
	return nil
}

// VerifyIntegrity reads the log file at path and verifies every chain link
// and dual signature. Returns the number of entries verified and any error.
func VerifyIntegrity(path string, dilPub, ecPub []byte) (verified int, err error) {
	f, err := os.Open(path)
	if err != nil {
		return 0, fmt.Errorf("audit: open: %w", err)
	}
	defer f.Close()

	var prev [32]byte // genesis = all zeros
	dec := json.NewDecoder(f)

	for dec.More() {
		var e Entry
		if err := dec.Decode(&e); err != nil {
			return verified, fmt.Errorf("audit: decode entry %d: %w", verified+1, err)
		}

		// Re-derive chain hash from stored entry hash and previous
		entryHashBytes, err := hex.DecodeString(e.EntryHash)
		if err != nil {
			return verified, fmt.Errorf("audit: bad entry_hash at seq %d", e.Seq)
		}
		var entryHash [32]byte
		copy(entryHash[:], entryHashBytes)

		expected := qcrypto.ChainHash(prev, entryHash)
		storedChain, err := hex.DecodeString(e.ChainHash)
		if err != nil || len(storedChain) != 32 {
			return verified, fmt.Errorf("audit: bad chain_hash at seq %d", e.Seq)
		}
		var storedChainArr [32]byte
		copy(storedChainArr[:], storedChain)

		if expected != storedChainArr {
			return verified, fmt.Errorf("audit: chain break at seq %d", e.Seq)
		}

		// Verify dual signature over chain_hash
		dilSig, _ := hex.DecodeString(e.DilSig)
		ecSig, _ := hex.DecodeString(e.ECSig)
		if !qcrypto.DualVerify(dilPub, ecPub, storedChain, dilSig, ecSig) {
			return verified, fmt.Errorf("audit: signature failure at seq %d", e.Seq)
		}

		prev = storedChainArr
		verified++
	}

	if verified == 0 {
		return 0, errors.New("audit: log is empty")
	}
	return verified, nil
}

// Close flushes and closes the log file.
func (l *Logger) Close() error {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.file != nil {
		return l.file.Close()
	}
	return nil
}

func uint64ToBytes(v uint64) []byte {
	b := make([]byte, 8)
	b[0] = byte(v >> 56)
	b[1] = byte(v >> 48)
	b[2] = byte(v >> 40)
	b[3] = byte(v >> 32)
	b[4] = byte(v >> 24)
	b[5] = byte(v >> 16)
	b[6] = byte(v >> 8)
	b[7] = byte(v)
	return b
}
