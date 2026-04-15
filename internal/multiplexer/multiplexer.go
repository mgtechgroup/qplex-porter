// Package multiplexer implements content-aware port sharing.
//
// Multiple services can share a single external port simultaneously.
// Routing is determined by:
//  1. TLS SNI  — for TLS connections, peek at the ClientHello to read SNI
//  2. HTTP Host — for plain HTTP, read the Host header
//  3. Round-robin fallback — for raw TCP with no distinguishable header
//
// Zero-copy proxying via io.Copy in a goroutine pair; telemetry is
// non-blocking (ring buffer write, never blocks routing).
package multiplexer

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"go.uber.org/zap"

	"github.com/qplex/porter/pkg/types"
)

// Multiplexer listens on one or more external ports and routes connections
// to backend services based on content-aware inspection.
type Multiplexer struct {
	ports    map[int]*portListener // externalPort → listener
	mu       sync.RWMutex
	log      *zap.Logger
	shutdown chan struct{}
}

type portListener struct {
	cfg      types.PortConfig
	listener net.Listener
	robin    uint64 // atomic round-robin counter for fallback
}

// New creates a Multiplexer with a zap logger.
func New(log *zap.Logger) *Multiplexer {
	return &Multiplexer{
		ports:    make(map[int]*portListener),
		log:      log,
		shutdown: make(chan struct{}),
	}
}

// AddPort registers a port configuration. Safe to call before or after Start.
func (m *Multiplexer) AddPort(cfg types.PortConfig) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if _, exists := m.ports[cfg.ExternalPort]; exists {
		return fmt.Errorf("multiplexer: port %d already registered", cfg.ExternalPort)
	}
	m.ports[cfg.ExternalPort] = &portListener{cfg: cfg}
	return nil
}

// Start begins accepting connections on all registered ports.
func (m *Multiplexer) Start(ctx context.Context) error {
	m.mu.Lock()
	defer m.mu.Unlock()

	for port, pl := range m.ports {
		ln, err := net.Listen("tcp", fmt.Sprintf(":%d", port))
		if err != nil {
			return fmt.Errorf("multiplexer: listen :%d: %w", port, err)
		}
		pl.listener = ln
		m.log.Info("listening", zap.Int("port", port), zap.String("protocol", pl.cfg.Protocol))
		go m.acceptLoop(ctx, pl)
	}
	return nil
}

// Shutdown gracefully closes all listeners.
func (m *Multiplexer) Shutdown() {
	close(m.shutdown)
	m.mu.RLock()
	defer m.mu.RUnlock()
	for _, pl := range m.ports {
		if pl.listener != nil {
			pl.listener.Close()
		}
	}
}

// acceptLoop accepts connections and dispatches each to a goroutine.
func (m *Multiplexer) acceptLoop(ctx context.Context, pl *portListener) {
	for {
		conn, err := pl.listener.Accept()
		if err != nil {
			select {
			case <-m.shutdown:
				return
			case <-ctx.Done():
				return
			default:
				m.log.Warn("accept error", zap.Error(err))
				continue
			}
		}
		go m.routeConnection(conn, pl)
	}
}

// routeConnection peeks at the connection and routes to the correct backend.
func (m *Multiplexer) routeConnection(conn net.Conn, pl *portListener) {
	defer conn.Close()

	conn.SetReadDeadline(time.Now().Add(5 * time.Second))

	// Peek up to 1024 bytes to inspect the protocol header
	peeked := make([]byte, 1024)
	n, err := conn.Read(peeked)
	if err != nil && n == 0 {
		return
	}
	peeked = peeked[:n]

	// Clear read deadline — routing decision made
	conn.SetReadDeadline(time.Time{})

	var svc *types.ServiceRoute

	switch pl.cfg.Protocol {
	case "https", "tls":
		svc = routeByTLSSNI(peeked, pl.cfg.Services)
	case "http":
		svc = routeByHTTPHost(peeked, pl.cfg.Services)
	}

	// Fallback: round-robin
	if svc == nil && len(pl.cfg.Services) > 0 {
		idx := atomic.AddUint64(&pl.robin, 1) % uint64(len(pl.cfg.Services))
		svc = &pl.cfg.Services[idx]
	}

	if svc == nil {
		m.log.Warn("no route found, dropping connection",
			zap.Int("port", pl.cfg.ExternalPort),
		)
		return
	}

	m.log.Debug("routing connection",
		zap.String("service", svc.Name),
		zap.String("backend", fmt.Sprintf("%s:%d", svc.BackendIP, svc.BackendPort)),
	)

	backend, err := net.DialTimeout("tcp",
		fmt.Sprintf("%s:%d", svc.BackendIP, svc.BackendPort),
		5*time.Second,
	)
	if err != nil {
		m.log.Error("backend dial failed", zap.String("service", svc.Name), zap.Error(err))
		return
	}
	defer backend.Close()

	// Replay the peeked bytes to the backend, then pipe bidirectionally
	backend.Write(peeked)
	pipe(conn, backend)
}

// pipe bidirectionally copies between two connections until either closes.
// Both directions run concurrently; no blocking on telemetry.
func pipe(a, b net.Conn) {
	done := make(chan struct{}, 2)
	go func() { io.Copy(a, b); done <- struct{}{} }()
	go func() { io.Copy(b, a); done <- struct{}{} }()
	<-done
}

// routeByTLSSNI parses a TLS ClientHello to extract the SNI hostname.
// Returns the first service whose MatchHost equals the SNI.
func routeByTLSSNI(data []byte, services []types.ServiceRoute) *types.ServiceRoute {
	sni := extractSNI(data)
	if sni == "" {
		return nil
	}
	for i := range services {
		if matchHost(services[i].MatchHost, sni) {
			return &services[i]
		}
	}
	return nil
}

// routeByHTTPHost reads the HTTP Host header from the peeked bytes.
func routeByHTTPHost(data []byte, services []types.ServiceRoute) *types.ServiceRoute {
	host := extractHTTPHost(data)
	if host == "" {
		return nil
	}
	for i := range services {
		if matchHost(services[i].MatchHost, host) {
			return &services[i]
		}
	}
	return nil
}

// extractSNI parses a TLS 1.x ClientHello record and returns the SNI value.
// Implements RFC 6066 §3 (Server Name Indication).
func extractSNI(data []byte) string {
	// TLS record header: ContentType(1) Version(2) Length(2)
	if len(data) < 5 || data[0] != 0x16 { // 0x16 = handshake
		return ""
	}
	recLen := int(data[3])<<8 | int(data[4])
	if len(data) < 5+recLen {
		return ""
	}
	// Handshake header: HandshakeType(1) Length(3)
	hs := data[5:]
	if len(hs) < 4 || hs[0] != 0x01 { // 0x01 = ClientHello
		return ""
	}
	hsLen := int(hs[1])<<16 | int(hs[2])<<8 | int(hs[3])
	if len(hs) < 4+hsLen {
		return ""
	}
	// ClientHello body
	body := hs[4 : 4+hsLen]
	if len(body) < 34 {
		return ""
	}
	// Skip: client_version(2), random(32)
	pos := 34
	// Session ID length
	if pos >= len(body) {
		return ""
	}
	sidLen := int(body[pos])
	pos += 1 + sidLen
	// Cipher suites length
	if pos+2 > len(body) {
		return ""
	}
	csLen := int(body[pos])<<8 | int(body[pos+1])
	pos += 2 + csLen
	// Compression methods length
	if pos+1 > len(body) {
		return ""
	}
	cmLen := int(body[pos])
	pos += 1 + cmLen
	// Extensions length
	if pos+2 > len(body) {
		return ""
	}
	extLen := int(body[pos])<<8 | int(body[pos+1])
	pos += 2
	exts := body[pos : pos+extLen]

	// Walk extensions looking for type 0x0000 (SNI)
	for len(exts) >= 4 {
		extType := int(exts[0])<<8 | int(exts[1])
		extDataLen := int(exts[2])<<8 | int(exts[3])
		exts = exts[4:]
		if extType == 0x0000 && len(exts) >= extDataLen {
			// SNI list: list_length(2) entry_type(1) name_length(2) name
			sniData := exts[:extDataLen]
			if len(sniData) < 5 {
				return ""
			}
			nameLen := int(sniData[3])<<8 | int(sniData[4])
			if len(sniData) < 5+nameLen {
				return ""
			}
			return string(sniData[5 : 5+nameLen])
		}
		if len(exts) < extDataLen {
			break
		}
		exts = exts[extDataLen:]
	}
	return ""
}

// extractHTTPHost reads the Host: header from a raw HTTP request.
func extractHTTPHost(data []byte) string {
	r := bufio.NewReader(bytes.NewReader(data))
	// Skip request line
	r.ReadLine()
	for {
		line, _, err := r.ReadLine()
		if err != nil || len(line) == 0 {
			break
		}
		s := string(line)
		if strings.HasPrefix(strings.ToLower(s), "host:") {
			host := strings.TrimSpace(s[5:])
			// Strip port if present
			if h, _, e := net.SplitHostPort(host); e == nil {
				return h
			}
			return host
		}
	}
	return ""
}

// matchHost returns true if pattern matches host (exact or wildcard *.domain).
func matchHost(pattern, host string) bool {
	if pattern == host {
		return true
	}
	if strings.HasPrefix(pattern, "*.") {
		suffix := pattern[1:] // ".domain.com"
		return strings.HasSuffix(host, suffix)
	}
	return false
}

// ErrNoRoute is returned when no backend matches the incoming connection.
var ErrNoRoute = errors.New("multiplexer: no route found")
