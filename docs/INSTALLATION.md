# qplex-porter — Installation Guide

## Prerequisites

| Requirement | Minimum | Notes |
|---|---|---|
| Go | 1.22+ | Installed by `scripts/install.sh` automatically |
| Docker | 24+ | Required for Digital Enclave |
| Git | 2.x | For cloning the repo |
| Linux / macOS / WSL2 | Any | Native Windows not supported |
| RAM | 512 MB | Hub + etcd + agents |
| Disk | 1 GB | Binaries + logs |

---

## Quick Start (Development)

```bash
git clone https://github.com/qplex/porter.git
cd porter
make build
./bin/hub --config configs/hub.yaml
```

Hub starts on `:19443` (API) and `:19090` (Prometheus metrics).

---

## Full Production Install

### Step 1 — Bootstrap

```bash
git clone https://github.com/qplex/porter.git
cd porter
sudo bash scripts/install.sh
```

Installs Go 1.22, builds binaries, places them at `/usr/local/bin/qplex-hub` and `/usr/local/bin/qplex-agent`, installs systemd units, and creates config/log directories.

---

### Step 2 — Generate TLS Certificates

```bash
mkdir -p /etc/qplex-porter/tls && cd /etc/qplex-porter/tls

# Hub CA
openssl ecparam -name P-384 -genkey -noout -out hub-ca.key
openssl req -new -x509 -key hub-ca.key -out hub-ca.crt \
  -days 3650 -subj "/CN=qplex-porter CA"

# Hub server cert
openssl ecparam -name P-384 -genkey -noout -out hub.key
openssl req -new -key hub.key -out hub.csr -subj "/CN=hub.internal"
openssl x509 -req -in hub.csr -CA hub-ca.crt -CAkey hub-ca.key \
  -CAcreateserial -out hub.crt -days 365

# Agent cert (repeat per agent, change CN)
openssl ecparam -name P-384 -genkey -noout -out agent-01.key
openssl req -new -key agent-01.key -out agent-01.csr -subj "/CN=agent-01"
openssl x509 -req -in agent-01.csr -CA hub-ca.crt -CAkey hub-ca.key \
  -CAcreateserial -out agent-01.crt -days 365
```

---

### Step 3 — Start etcd

```bash
# Single-node (dev). Production: 3-node cluster with TLS.
docker run -d --name etcd \
  -p 2379:2379 \
  quay.io/coreos/etcd:v3.5.13 \
  etcd \
  --advertise-client-urls http://0.0.0.0:2379 \
  --listen-client-urls http://0.0.0.0:2379
```

---

### Step 4 — Configure the Hub

Edit `/etc/qplex-porter/hub.yaml`:

```yaml
listen_addr:  ":19443"
metrics_addr: ":19090"
audit_log:    "/var/log/qplex-porter/audit.jsonl"
seccomp_profile: "/etc/qplex-porter/seccomp/enclave.json"

etcd:
  endpoints: ["http://localhost:2379"]

ports:
  - external_port: 80
    protocol: http
    services:
      - name: web-app
        match_host: "app.yourdomain.com"
        backend_ip: "127.0.0.1"
        backend_port: 13001
      - name: api
        match_host: "api.yourdomain.com"
        backend_ip: "127.0.0.1"
        backend_port: 13002

  - external_port: 443
    protocol: https
    services:
      - name: web-app-tls
        match_host: "app.yourdomain.com"
        backend_ip: "127.0.0.1"
        backend_port: 13001
      - name: api-tls
        match_host: "api.yourdomain.com"
        backend_ip: "127.0.0.1"
        backend_port: 13002
```

---

### Step 5 — Verify and Start Enclave

```bash
# Install seccomp profile
cp configs/seccomp/enclave.json /etc/qplex-porter/seccomp/

# Pull enclave image and capture digest
docker pull ghcr.io/qplex/porter-enclave:latest
docker inspect --format='{{index .RepoDigests 0}}' \
  ghcr.io/qplex/porter-enclave:latest
# Add the printed digest to hub.yaml as enclave_image_digest
```

---

### Step 6 — Start Services

```bash
systemctl enable --now qplex-hub
systemctl status qplex-hub

# Verify
curl -s http://localhost:19443/api/v1/health
curl -s http://localhost:19090/metrics | grep qplex
```

---

### Step 7 — Deploy Agents

On each managed server:

```bash
scp bin/agent user@server:/usr/local/bin/qplex-agent
scp configs/agent.yaml user@server:/etc/qplex-porter/
# Copy TLS certs: agent-01.crt, agent-01.key, hub-ca.crt
```

Edit agent config:

```yaml
hub_addr: "https://hub.yourdomain.com:19443"
agent_id: "server-01"
health_addr: ":19191"
heartbeat_interval: 30s
```

```bash
systemctl enable --now qplex-agent
```

---

## Docker Compose (POC / Home Lab)

```yaml
version: "3.9"
services:
  etcd:
    image: quay.io/coreos/etcd:v3.5.13
    command: >
      etcd
      --advertise-client-urls http://etcd:2379
      --listen-client-urls http://0.0.0.0:2379
    ports: ["2379:2379"]

  hub:
    image: ghcr.io/qplex/porter-hub:latest
    ports:
      - "80:80"
      - "443:443"
      - "19443:19443"
      - "19090:19090"
    volumes:
      - ./configs:/etc/qplex-porter:ro
      - ./logs:/var/log/qplex-porter
      - /var/run/docker.sock:/var/run/docker.sock
    depends_on: [etcd]
    environment:
      ETCD_ENDPOINTS: http://etcd:2379

  agent:
    image: ghcr.io/qplex/porter-agent:latest
    ports: ["19191:19191"]
    volumes:
      - ./configs/agent.yaml:/etc/qplex-porter/agent.yaml:ro
    depends_on: [hub]
```

```bash
docker compose up -d
docker compose logs -f hub
```

---

## Port Reference

| Port | Service | Description |
|---|---|---|
| 80 | Hub Multiplexer | HTTP Host-based routing |
| 443 | Hub Multiplexer | TLS SNI routing |
| 19443 | Hub API | Management REST API |
| 19090 | Hub Metrics | Prometheus /metrics |
| 19191 | Agent Health | Agent /healthz + /metrics |
| 2379 | etcd | Distributed state store |

> **Dev/test:** All internal ports use the 19000-range — they never conflict with production services running on standard ports.

---

## Operational Commands

```bash
# Health
curl http://localhost:19443/api/v1/health

# Live metrics
curl -s http://localhost:19090/metrics | grep qplex_porter

# Verify audit log integrity (full chain + signature check)
qplex-hub verify-audit --log /var/log/qplex-porter/audit.jsonl

# Rotate master encryption key
qplex-hub rotate-key

# Revoke a compromised device
qplex-hub device revoke --device-id <sha3-256-hex>

# List active agents
qplex-hub agents list

# Export audit log
qplex-hub audit export --since 24h --format json > audit.json
```

---

## Makefile Quick Reference

```bash
make build          # Compile hub + agent + enclave
make test           # Run all unit tests
make lint           # golangci-lint
make docker         # Build all Docker images
make sign           # Sign binaries with ECDSA-SHA3-256
make verify-deps    # Verify all dependency hashes (go mod verify)
make clean          # Remove build artifacts
make dev            # Run hub locally with dev config
```

---

## Upgrade Procedure

```bash
git pull origin main
make build
make test                        # all tests must pass
systemctl stop qplex-hub
install -m 755 bin/hub /usr/local/bin/qplex-hub
systemctl start qplex-hub
systemctl status qplex-hub
```

---

## Troubleshooting

| Symptom | Fix |
|---|---|
| Hub won't start | `journalctl -u qplex-hub -n 50`; check etcd, port conflicts |
| Audit verify fails | `qplex-hub verify-audit --verbose` — shows exact tampered entry |
| Port conflict | `netstat -tlnp \| grep :19443` — identify and stop conflicting process |
| Agent can't connect | Test with `curl -k https://hub:19443/api/v1/health`; verify TLS CN |
| Enclave image mismatch | Re-pull image, update `enclave_image_digest` in hub.yaml |

---

## Maintenance Schedule

| Frequency | Task |
|---|---|
| Daily | Review auth failure alerts |
| Weekly | `make verify-deps`; check agent heartbeat status |
| Monthly | Rotate master key — `qplex-hub rotate-key` |
| Quarterly | Full audit log integrity check |
| Annually | Renew TLS certificates |
