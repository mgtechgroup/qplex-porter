# syntax=docker/dockerfile:1
# --- Build stage -----------------------------------------------------------
FROM golang:1.22-alpine AS builder

RUN apk add --no-cache git ca-certificates tzdata

WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download && go mod verify

COPY . .
RUN CGO_ENABLED=0 go build \
    -trimpath \
    -ldflags="-s -w" \
    -o /bin/hub \
    ./cmd/hub

# --- Runtime stage ---------------------------------------------------------
FROM scratch

COPY --from=builder /etc/ssl/certs/ca-certificates.crt /etc/ssl/certs/
COPY --from=builder /usr/share/zoneinfo /usr/share/zoneinfo
COPY --from=builder /bin/hub /hub

# Non-root user (uid 65534 = nobody)
USER 65534:65534

EXPOSE 19443 19090

ENTRYPOINT ["/hub"]
CMD ["--config", "/etc/qplex-porter/hub.yaml"]
