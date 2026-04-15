# qplex-porter — Architecture

## System Overview

qplex-porter is a production-grade, zero-trust multiserver management hub. Its core innovation is **content-aware port multiplexing** — multiple services share the same external port simultaneously with no time-slicing or delays.

```
╔══════════════════════════════════════════════════════════════════════╗
║                        INTERNET / CLIENTS                            ║
╚══════════════════════════════════════════════════════════════════════╝
                               │ port 80 / 443
                               ▼
╔══════════════════════════════════════════════════════════════════════╗
║                    PORT MULTIPLEXER (Hub)                            ║
║  Peek connection → HTTP Host / TLS SNI → route to backend           ║
║  Fallback: round-robin for raw TCP                                   ║
╠══════════════╦═══════════════╦══════════════════════════════════════╣
║  web-app     ║  api-gateway  ║  admin      (same port 80/443)       ║
║  :13001      ║  :13002       ║  :13003                              ║
╚══════════════╩═══════════════╩══════════════════════════════════════╝
        │
        ▼
╔══════════════════════════════════════════════════════════════════════╗
║                        CONTROL PLANE (Hub)                           ║
║  Auth(4-factor) · AuditLog(Merkle) · Telemetry(ring) · State(etcd) ║
║  ┌──────────────────── DIGITAL ENCLAVE ────────────────────────┐   ║
║  │  Docker --network=none --read-only --tmpfs --cap-drop=ALL    │   ║
║  └──────────────────────────────────────────────────────────────┘   ║
╚══════════════════════════════════════════════════════════════════════╝
        │ gRPC + mTLS (TLS 1.3)
        ▼
╔══════════════════════════════════════════════════════════════════════╗
║                     AGENTS (per managed server)                      ║
║  Device fingerprint · Heartbeat · Routing execution                 ║
╚══════════════════════════════════════════════════════════════════════╝
```

---

## 1. Port Multiplexer

**Problem:** Three services need port 80 simultaneously.

**Solution:** Content-aware routing. The multiplexer peeks at the first bytes of each connection *without consuming them*, determines the destination, and proxies the full byte stream.

### Routing Priority

| Priority | Method | Protocol |
|---|---|---|
| 1st | TLS SNI (ClientHello peek, RFC 6066) | HTTPS/TLS |
| 2nd | HTTP `Host:` header | HTTP |
| 3rd | Round-robin (atomic counter, lock-free) | Raw TCP |

### SNI Peek Flow

```
Client → TLS ClientHello → Multiplexer peeks 1024 bytes
  Parse: TLS record (0x16) → Handshake (0x01) → Extensions → SNI (0x0000)
  Extract: "api.example.com"
  Route: → api-gateway :13002
  Replay peeked bytes + bidirectional io.Copy pipe
```

---

## 2. Authentication — 4-Factor Zero-Password

All four factors must pass simultaneously. No passwords exist anywhere.

```
Factor 1: passkey_sig  = DualSign(challenge, dilithium_priv ‖ ecdsa_priv)
Factor 2: device_sig   = ECDSASign(challenge, device_bound_key)
Factor 3: device_id    = SHA3-256(serial ‖ mac ‖ bios ‖ tpm ‖ os)
Factor 4: biometric_ok = WebAuthn UV flag asserted by authenticator
```

### Compromise Detection via Asymmetric Failure

| passkey_sig | device_sig | Result |
|---|---|---|
| ✓ | ✓ | Authenticated → issue token |
| ✗ | ✗ | Normal failure → retry |
| ✓ | ✗ | **ALERT: passkey stolen, used on different hardware** |
| ✗ | ✓ | **ALERT: device cloned, passkey key missing** |

---

## 3. Post-Quantum Cryptography

### Hybrid KEM (NIST FIPS 203)

```
session_key = HKDF-SHA3-256(kyber_1024_ss ‖ ecdh_p384_ss)
```

Breaking requires breaking both simultaneously. Quantum-safe (Kyber) and classically secure (ECDH).

### Dual Signatures (NIST FIPS 204)

```
DualSign(msg)   = { Dilithium3.Sign(msg),  ECDSA-P384.Sign(SHA3-256(msg)) }
DualVerify(msg) = Dilithium3.Verify() AND ECDSA-P384.Verify()  ← both required
```

### SHA3-256 Everywhere

| Use | Algorithm |
|---|---|
| Hashing | SHA3-256 |
| Key derivation | HKDF-SHA3-256 |
| Audit chain | SHA3-256 Merkle |
| Binary signing | ECDSA over SHA3-256 digest |
| Device ID | SHA3-256(hardware identifiers) |

No MD5, SHA1, or SHA2 used anywhere.

---

## 4. Device Fingerprinting

```go
DeviceID = SHA3-256(board_serial ‖ sorted_macs ‖ bios_ver ‖ tpm_ver ‖ os_release ‖ arch)
```

Computed fresh on each auth attempt. A stolen passkey cannot authenticate from different hardware because `device_sig` fails even if `passkey_sig` succeeds.

---

## 5. Immutable Audit Log

```
entry_hash[n]  = SHA3-256(seq ‖ ts ‖ action ‖ actor ‖ device_id ‖ data_json)
chain_hash[n]  = SHA3-256(chain_hash[n-1] ‖ entry_hash[n])
signature[n]   = DualSign(chain_hash[n])          ← Dilithium3 + ECDSA
```

Modifying any past entry breaks every subsequent `chain_hash`. `VerifyIntegrity()` detects tampering in O(n).

---

## 6. Digital Enclave

Ephemeral Docker container for sensitive operations. Destroyed after each call.

```
--rm  --interactive  --read-only  --network=none  --memory=128m
--cap-drop=ALL  --security-opt=no-new-privileges
--tmpfs=/tmp:rw,noexec,nosuid,size=64m
--security-opt=seccomp=enclave.json   (18 syscalls allowed)
```

Operations: `rotate_master_key`, `sign_dual`, `derive_key`, `sha3_hash`

---

## 7. Telemetry (Always Non-Blocking)

```
Connection → Write(Metric) [O(1), select+default drop] → channel
                                        ↓ async goroutine
                                   DrainLoop() → Prometheus counters
```

16,384-slot buffered channel. Full buffer = metrics silently dropped, routing never delayed.

---

## 8. State (etcd + AES-256-GCM)

```
All values: AES-256-GCM(HKDF-SHA3-256(master_key, "etcd-aes-v1"), plaintext)

Key namespace:
  /qplex/porter/users/{id}     encrypted User
  /qplex/porter/devices/{id}   encrypted Device
  /qplex/porter/tokens/{id}    encrypted Token (TTL lease)
  /qplex/porter/ports/{port}   encrypted PortConfig
  /qplex/porter/agents/{id}    Agent heartbeat
  /qplex/porter/audit/head     Latest chain_hash
```

---

## Package Map

```
github.com/qplex/porter/
├── cmd/hub/          Control plane binary   (ports :19443, :19090)
├── cmd/agent/        Data plane binary      (port  :19191)
├── cmd/enclave/      Enclave binary         (stdin→stdout, no network)
├── internal/
│   ├── crypto/       SHA3, Dilithium3, ECDSA, HKDF, Merkle chain
│   ├── device/       Hardware fingerprinting + device-bound ECDSA key
│   ├── auth/         4-factor auth, challenge/response, replay prevention
│   ├── multiplexer/  SNI peek, HTTP Host routing, round-robin fallback
│   ├── audit/        Merkle-chained dual-signed append-only JSONL log
│   ├── enclave/      Docker invocation + image digest verification
│   ├── telemetry/    Buffered-channel ring buffer + Prometheus export
│   └── state/        etcd client + AES-256-GCM at-rest encryption
└── pkg/types/        DeviceID, Token, AuthRequest, DualSignature, …
```
