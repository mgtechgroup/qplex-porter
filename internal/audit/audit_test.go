package audit_test

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/qplex/porter/internal/audit"
	"github.com/qplex/porter/internal/crypto"
	"github.com/qplex/porter/pkg/types"
	"go.uber.org/zap"
)

func TestAuditLog(t *testing.T) {
	dir := t.TempDir()
	logPath := filepath.Join(dir, "audit.jsonl")

	dilPub, dilPriv, err := crypto.DilithiumKeyPair()
	if err != nil {
		t.Fatal(err)
	}
	ecPub, ecPriv, err := crypto.ECDSAKeyPair()
	if err != nil {
		t.Fatal(err)
	}

	log := zap.NewNop()
	logger, err := audit.New(logPath, dilPriv, ecPriv, dilPub, ecPub, log)
	if err != nil {
		t.Fatal(err)
	}

	// Write several entries
	for i := 0; i < 5; i++ {
		err := logger.Log(types.ActionAuth, "user-1", types.DeviceID{}, map[string]string{
			"attempt": "1",
		})
		if err != nil {
			t.Fatalf("log entry %d: %v", i, err)
		}
	}
	logger.Close()

	// Verify integrity of the written log
	n, err := audit.VerifyIntegrity(logPath, dilPub, ecPub)
	if err != nil {
		t.Fatalf("VerifyIntegrity: %v", err)
	}
	if n != 5 {
		t.Errorf("expected 5 entries verified, got %d", n)
	}
}

func TestAuditTamperDetection(t *testing.T) {
	dir := t.TempDir()
	logPath := filepath.Join(dir, "audit.jsonl")

	dilPub, dilPriv, _ := crypto.DilithiumKeyPair()
	ecPub, ecPriv, _ := crypto.ECDSAKeyPair()
	log := zap.NewNop()

	logger, _ := audit.New(logPath, dilPriv, ecPriv, dilPub, ecPub, log)
	logger.Log(types.ActionAuth, "user-1", types.DeviceID{}, map[string]string{"k": "v"})
	logger.Close()

	// Tamper with the log file
	data, _ := os.ReadFile(logPath)
	// Flip a byte in the middle of the file
	if len(data) > 20 {
		data[20] ^= 0xFF
	}
	os.WriteFile(logPath, data, 0600)

	_, err := audit.VerifyIntegrity(logPath, dilPub, ecPub)
	if err == nil {
		t.Fatal("expected integrity verification to fail on tampered log")
	}
	t.Logf("tamper correctly detected: %v", err)
}
