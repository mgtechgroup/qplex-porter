# syntax=docker/dockerfile:1
# The enclave image is a minimal, statically linked binary that accepts a
# JSON operation request on stdin and writes a JSON response to stdout.
# It has NO network access at runtime (--network=none enforced by the caller).

FROM golang:1.22-alpine AS builder

RUN apk add --no-cache git ca-certificates

WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download && go mod verify

COPY . .
RUN CGO_ENABLED=0 go build \
    -trimpath \
    -ldflags="-s -w" \
    -o /bin/enclave \
    ./cmd/enclave

FROM scratch
COPY --from=builder /bin/enclave /enclave

# Read-only root + no-new-privileges enforced at runtime by the hub
USER 65534:65534

ENTRYPOINT ["/enclave"]
