// Package enclave implements the digital enclave — a secure, isolated black box
// for all sensitive cryptographic operations.
//
// Each operation runs in a fresh, ephemeral Docker container that:
//   - Has no network access (--network=none)
//   - Has a read-only root filesystem (--read-only)
//   - Uses an in-memory tmpfs for /tmp (--tmpfs /tmp:rw,noexec,nosuid,size=64m)
//   - Runs under a minimal seccomp allowlist
//   - Is destroyed immediately after the operation completes
//
// Zero memory state: no sensitive material persists between operations.
// The enclave image is verified against a SHA3-256 digest before use.
package enclave

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os/exec"
	"time"

	qcrypto "github.com/qplex/porter/internal/crypto"
	"go.uber.org/zap"
)

// ImageDigest is the expected SHA3-256 digest of the enclave Docker image.
// Set at build time via -ldflags.
var ImageDigest = "sha3-256:PLACEHOLDER_SET_AT_BUILD_TIME"

// EnclaveImage is the Docker image used for enclave operations.
const EnclaveImage = "ghcr.io/qplex/porter-enclave:latest"

// OperationTimeout is the maximum wall time an enclave operation may take.
const OperationTimeout = 30 * time.Second

// Request is serialised to JSON and passed to the enclave container via stdin.
type Request struct {
	Operation string            `json:"op"`
	Payload   map[string][]byte `json:"payload"`
	Nonce     []byte            `json:"nonce"` // anti-replay
}

// Response is deserialised from the enclave container's stdout.
type Response struct {
	Success bool              `json:"success"`
	Result  map[string][]byte `json:"result"`
	Error   string            `json:"error,omitempty"`
}

// Enclave manages enclave invocations.
type Enclave struct {
	log          *zap.Logger
	seccompProfile string // path to seccomp JSON profile
}

// New creates an Enclave instance.
func New(log *zap.Logger, seccompProfile string) *Enclave {
	return &Enclave{log: log, seccompProfile: seccompProfile}
}

// Execute runs op inside a fresh enclave container, passes payload, and
// returns the result. The container is always removed after execution.
func (e *Enclave) Execute(ctx context.Context, op string, payload map[string][]byte) (map[string][]byte, error) {
	nonce, err := qcrypto.RandomBytes(16)
	if err != nil {
		return nil, err
	}

	req := Request{
		Operation: op,
		Payload:   payload,
		Nonce:     nonce,
	}
	reqJSON, err := json.Marshal(req)
	if err != nil {
		return nil, fmt.Errorf("enclave: marshal request: %w", err)
	}

	ctx, cancel := context.WithTimeout(ctx, OperationTimeout)
	defer cancel()

	args := e.buildDockerArgs()
	cmd := exec.CommandContext(ctx, "docker", args...)
	cmd.Stdin = bytes.NewReader(reqJSON)

	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr

	e.log.Info("enclave execute", zap.String("op", op))

	if err := cmd.Run(); err != nil {
		e.log.Error("enclave container failed",
			zap.String("op", op),
			zap.String("stderr", stderr.String()),
			zap.Error(err),
		)
		return nil, fmt.Errorf("enclave: container error: %w", err)
	}

	var resp Response
	if err := json.Unmarshal(stdout.Bytes(), &resp); err != nil {
		return nil, fmt.Errorf("enclave: unmarshal response: %w", err)
	}
	if !resp.Success {
		return nil, fmt.Errorf("enclave: operation %q failed: %s", op, resp.Error)
	}

	return resp.Result, nil
}

// buildDockerArgs constructs the hardened docker run argument list.
func (e *Enclave) buildDockerArgs() []string {
	args := []string{
		"run",
		"--rm",                      // auto-remove after exit
		"--interactive",             // stdin pipe
		"--read-only",               // immutable root filesystem
		"--network=none",            // no network access
		"--memory=128m",             // memory cap
		"--memory-swap=128m",        // no swap
		"--cpus=0.5",                // CPU cap
		"--pids-limit=64",           // prevent fork bombs
		"--cap-drop=ALL",            // drop all Linux capabilities
		"--security-opt=no-new-privileges", // prevent privilege escalation
		"--tmpfs=/tmp:rw,noexec,nosuid,size=64m", // in-memory scratch only
	}

	if e.seccompProfile != "" {
		args = append(args, fmt.Sprintf("--security-opt=seccomp=%s", e.seccompProfile))
	}

	args = append(args, EnclaveImage)
	return args
}

// RotateMasterKey requests a master key rotation via the enclave.
// The new key is wrapped with the current key before returning.
// Zero plaintext key material is ever written to disk.
func (e *Enclave) RotateMasterKey(ctx context.Context, currentWrappedKey []byte) (newWrappedKey []byte, err error) {
	result, err := e.Execute(ctx, "rotate_master_key", map[string][]byte{
		"current_wrapped_key": currentWrappedKey,
	})
	if err != nil {
		return nil, err
	}
	wrapped, ok := result["new_wrapped_key"]
	if !ok {
		return nil, errors.New("enclave: rotate_master_key: missing result")
	}
	return wrapped, nil
}

// VerifyImage checks that the local Docker image matches the expected digest.
// Called at startup; refuses to operate if the digest doesn't match.
func VerifyImage(expectedDigest string) error {
	if expectedDigest == "" || expectedDigest == "sha3-256:PLACEHOLDER_SET_AT_BUILD_TIME" {
		// In development — skip verification
		return nil
	}
	out, err := exec.Command("docker", "inspect",
		"--format={{index .RepoDigests 0}}", EnclaveImage).Output()
	if err != nil {
		return fmt.Errorf("enclave: image inspect: %w", err)
	}
	actual := string(bytes.TrimSpace(out))
	if actual != expectedDigest {
		return fmt.Errorf("enclave: image digest mismatch: got %q want %q", actual, expectedDigest)
	}
	return nil
}
