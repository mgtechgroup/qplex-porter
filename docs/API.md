# qplex-porter — API Reference

Base URL: `http(s)://<hub-addr>:19443`

All endpoints require a valid Bearer token (obtained via `/api/v1/auth`) except `/api/v1/health` and `/api/v1/auth`.

---

## Health

### `GET /api/v1/health`

Returns hub operational status. No authentication required.

**Response `200`:**
```json
{
  "status": "healthy",
  "version": "1.0.0"
}
```

---

## Authentication

### `GET /api/v1/auth/challenge?user_id=<id>`

Issues a one-time 32-byte challenge. Challenge expires in 90 seconds.

**Response `200`:**
```json
{
  "challenge": "<base64-encoded 32 bytes>",
  "expires_at": "2026-04-15T12:01:30Z"
}
```

---

### `POST /api/v1/auth`

Authenticate with all four factors. Returns a session token.

**Request body:**
```json
{
  "user_id": "alice",
  "challenge": "<base64>",
  "passkey_sig": {
    "dilithium": "<base64 Dilithium3 signature>",
    "ecdsa": "<base64 DER-encoded ECDSA-P384 signature>"
  },
  "device_sig": {
    "ecdsa": "<base64 device-bound ECDSA signature>"
  },
  "device_id": "<hex SHA3-256 device fingerprint>",
  "biometric_ok": true
}
```

**Response `200`:**
```json
{
  "token": "<opaque bearer token>",
  "expires_at": "2026-04-15T20:00:00Z",
  "scope": ["hub:read", "hub:write", "agent:connect"]
}
```

**Response `401` (any factor failure):**
```json
{ "error": "authentication failed" }
```

**Response `403` (compromise detected):**
```json
{ "error": "possible compromise detected" }
```

---

## Port Configuration

### `GET /api/v1/ports`

List all configured port multiplexer rules.

**Response `200`:**
```json
{
  "ports": [
    {
      "external_port": 80,
      "protocol": "http",
      "services": [
        {
          "name": "web-app",
          "match_host": "app.example.com",
          "backend_ip": "127.0.0.1",
          "backend_port": 13001
        }
      ]
    }
  ]
}
```

---

### `PUT /api/v1/ports/:port`

Add or update a port configuration. Requires `hub:write` scope.

**Request body:**
```json
{
  "external_port": 80,
  "protocol": "http",
  "services": [
    {
      "name": "new-service",
      "match_host": "new.example.com",
      "backend_ip": "127.0.0.1",
      "backend_port": 13004
    }
  ]
}
```

**Response `200`:** Updated config. Change is logged to audit.

---

### `DELETE /api/v1/ports/:port`

Remove a port configuration. Requires `hub:write` scope.

---

## Agents

### `GET /api/v1/agents`

List all registered agents and their heartbeat status.

**Response `200`:**
```json
{
  "agents": [
    {
      "id": "server-01",
      "device_id": "a3f2b1...",
      "last_heartbeat": "2026-04-15T11:59:45Z",
      "status": "healthy"
    }
  ]
}
```

---

### `POST /api/v1/agents/:id/heartbeat`

Agent heartbeat — sent by agents every 30s. Requires `agent:connect` scope.

**Response `200`:**
```json
{ "ok": true }
```

---

## Devices

### `GET /api/v1/devices`

List registered devices. Requires `hub:read` scope.

---

### `POST /api/v1/devices/:device_id/revoke`

Immediately revoke a device. All tokens bound to the device are invalidated. Requires `hub:write` scope. Action is logged to audit.

**Response `200`:**
```json
{ "revoked": true, "device_id": "<hex>" }
```

---

## Audit

### `GET /api/v1/audit?since=<RFC3339>&limit=<n>`

Stream audit log entries. Requires `hub:read` scope.

**Response `200` (JSONL stream):**
```
{"seq":1,"action":"AUTH","actor":"alice",...}
{"seq":2,"action":"ROUTE","actor":"system",...}
```

---

### `POST /api/v1/audit/verify`

Trigger a full Merkle-chain integrity verification. Returns count of verified entries or the first tampered entry. Requires `hub:write` scope.

**Response `200`:**
```json
{ "verified": 4821, "status": "ok" }
```

**Response `409` (tampered log):**
```json
{ "error": "chain break at seq 382", "status": "tampered" }
```

---

## Key Management

### `POST /api/v1/keys/rotate`

Rotate the master encryption key via the Digital Enclave. Zero downtime — all data is re-encrypted in the background. Requires `hub:write` scope. Action is logged to audit.

**Response `202`:**
```json
{ "rotation_id": "<uuid>", "status": "in_progress" }
```

---

## Metrics

### `GET :19090/metrics`

Prometheus metrics endpoint. No authentication (bind to internal interface only in production).

**Key metrics:**

| Metric | Type | Description |
|---|---|---|
| `qplex_porter_connections_total` | Counter | TCP connections accepted |
| `qplex_porter_route_hits_total` | Counter | Successful route matches |
| `qplex_porter_route_misses_total` | Counter | Connections with no route |
| `qplex_porter_auth_success_total` | Counter | Successful authentications |
| `qplex_porter_auth_failures_total` | Counter | Failed auth attempts |
| `qplex_porter_bytes_sent_total` | Counter | Bytes proxied to backends |
| `qplex_porter_bytes_received_total` | Counter | Bytes received from clients |
| `qplex_porter_route_latency_microseconds` | Histogram | Route decision latency (µs) |

---

## Error Codes

| HTTP Code | Meaning |
|---|---|
| 200 | Success |
| 202 | Accepted (async operation started) |
| 400 | Bad request — malformed body |
| 401 | Authentication required or failed |
| 403 | Compromise detected — immediate investigation required |
| 404 | Resource not found |
| 409 | Conflict — e.g. tampered audit log |
| 500 | Internal server error |
