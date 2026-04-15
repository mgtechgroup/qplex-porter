# Contributing to qplex-porter

Thank you for contributing. Security is the top priority — every change must maintain or improve the security posture.

---

## Security Requirements (Non-Negotiable)

- **No passwords anywhere.** Authentication is passkey + biometric only.
- **SHA3-256 only.** Do not introduce MD5, SHA1, or SHA2.
- **Dual signatures required.** Any new signing code must use both Dilithium3 and ECDSA-P384.
- **All audit events logged.** Any new security-relevant operation must call `auditLog.Log(...)`.
- **No blocking on the routing hot path.** Telemetry writes must use the non-blocking ring buffer.
- **All secrets through the enclave.** Never handle plaintext keys in hub or agent code.

---

## Development Setup

```bash
git clone https://github.com/qplex/porter.git
cd porter

# Install Go 1.22 (if not present)
bash scripts/install.sh

# Download dependencies
make install

# Build
make build

# Run tests
make test

# Lint
make lint
```

---

## Pull Request Process

1. **Fork** the repository and create a feature branch: `git checkout -b feat/your-feature`
2. **Write tests** — all new packages must have `_test.go` files
3. **Run the full suite:** `make test && make lint`
4. **Verify deps:** `make verify-deps`
5. **Submit a PR** with a clear description of the change and its security implications
6. **Security review** is required for any changes to `internal/crypto`, `internal/auth`, `internal/audit`, or `internal/enclave`

---

## Commit Convention

```
feat(multiplexer): add QUIC/HTTP3 SNI routing
fix(auth): reject challenges with future timestamps
sec(enclave): tighten seccomp to 15 syscalls
docs(api): document device revocation endpoint
test(crypto): add HKDF edge-case tests
```

---

## Reporting Security Vulnerabilities

**Do not open a public GitHub issue for security vulnerabilities.**

Email: `security@qplex.io` with:
- Description of the vulnerability
- Steps to reproduce
- Potential impact

We respond within 48 hours and aim to patch critical issues within 7 days.

---

## Code Style

- Standard `gofmt` formatting (enforced by CI)
- Package comments on every `package` declaration
- Every exported function must have a godoc comment
- Error messages: lowercase, no trailing punctuation
- Constants: grouped and documented
- No `init()` functions
