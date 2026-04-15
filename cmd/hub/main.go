// Command hub is the qplex-porter control plane.
//
// It starts the port multiplexer, auth service, audit logger, telemetry
// collector, and exposes the management API and Prometheus metrics endpoint.
//
// Usage:
//
//	hub --config /etc/qplex-porter/hub.yaml
package main

import (
	"context"
	"flag"
	"fmt"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"

	"go.uber.org/zap"
	"gopkg.in/yaml.v3"

	"github.com/qplex/porter/internal/audit"
	"github.com/qplex/porter/internal/auth"
	"github.com/qplex/porter/internal/crypto"
	"github.com/qplex/porter/internal/enclave"
	"github.com/qplex/porter/internal/multiplexer"
	"github.com/qplex/porter/internal/telemetry"
	"github.com/qplex/porter/pkg/types"
)

// HubConfig is loaded from hub.yaml.
type HubConfig struct {
	ListenAddr  string `yaml:"listen_addr"`  // management API listen address
	MetricsAddr string `yaml:"metrics_addr"` // Prometheus metrics address
	AuditLog    string `yaml:"audit_log"`    // path to audit JSONL file
	SeccompProfile string `yaml:"seccomp_profile"` // enclave seccomp JSON
	Ports       []types.PortConfig `yaml:"ports"`
}

func main() {
	cfgPath := flag.String("config", "/etc/qplex-porter/hub.yaml", "path to hub configuration file")
	flag.Parse()

	log, err := zap.NewProduction()
	if err != nil {
		fmt.Fprintf(os.Stderr, "logger init: %v\n", err)
		os.Exit(1)
	}
	defer log.Sync()

	cfg, err := loadConfig(*cfgPath)
	if err != nil {
		log.Fatal("load config", zap.Error(err))
	}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	// --- Enclave -----------------------------------------------------------
	enc := enclave.New(log, cfg.SeccompProfile)
	if err := enclave.VerifyImage(enclave.ImageDigest); err != nil {
		log.Fatal("enclave image verification failed", zap.Error(err))
	}

	// --- Signing keys (generated at startup; in prod: loaded from enclave) -
	dilPub, dilPriv, err := crypto.DilithiumKeyPair()
	if err != nil {
		log.Fatal("keygen dilithium", zap.Error(err))
	}
	ecPub, ecPriv, err := crypto.ECDSAKeyPair()
	if err != nil {
		log.Fatal("keygen ecdsa", zap.Error(err))
	}
	_ = enc

	// --- Audit logger ------------------------------------------------------
	auditPath := cfg.AuditLog
	if auditPath == "" {
		auditPath = "/var/log/qplex-porter/audit.jsonl"
	}
	os.MkdirAll(fmt.Sprintf("%s/..", auditPath), 0700)
	auditLog, err := audit.New(auditPath, dilPriv, ecPriv, dilPub, ecPub, log)
	if err != nil {
		log.Fatal("audit logger init", zap.Error(err))
	}
	defer auditLog.Close()

	auditLog.Log(types.ActionConfigChange, "system", types.DeviceID{}, map[string]string{
		"event": "hub_startup",
	})

	// --- Auth service ------------------------------------------------------
	authSvc := auth.NewService()
	_ = authSvc

	// --- Telemetry ---------------------------------------------------------
	rb := telemetry.NewRingBuffer()
	collector := telemetry.NewCollector(rb, log)
	done := make(chan struct{})
	go collector.DrainLoop(done)
	defer close(done)

	// --- Port multiplexer --------------------------------------------------
	mux := multiplexer.New(log)
	for _, pc := range cfg.Ports {
		if err := mux.AddPort(pc); err != nil {
			log.Fatal("add port", zap.Error(err))
		}
	}
	if err := mux.Start(ctx); err != nil {
		log.Fatal("multiplexer start", zap.Error(err))
	}
	defer mux.Shutdown()

	// --- Metrics server ----------------------------------------------------
	metricsAddr := cfg.MetricsAddr
	if metricsAddr == "" {
		metricsAddr = ":19090"
	}
	metricsMux := http.NewServeMux()
	metricsMux.Handle("/metrics", telemetry.Handler())
	metricsMux.HandleFunc("/healthz", func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		w.Write([]byte("ok"))
	})
	metricsSrv := &http.Server{
		Addr:         metricsAddr,
		Handler:      metricsMux,
		ReadTimeout:  5 * time.Second,
		WriteTimeout: 10 * time.Second,
	}
	go func() {
		log.Info("metrics server starting", zap.String("addr", metricsAddr))
		if err := metricsSrv.ListenAndServe(); err != nil && err != http.ErrServerClosed {
			log.Error("metrics server", zap.Error(err))
		}
	}()

	// --- Management API ----------------------------------------------------
	mgmtAddr := cfg.ListenAddr
	if mgmtAddr == "" {
		mgmtAddr = ":19443"
	}
	mgmtMux := http.NewServeMux()
	mgmtMux.HandleFunc("/api/v1/health", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.Write([]byte(`{"status":"healthy","version":"1.0.0"}`))
	})
	mgmtSrv := &http.Server{
		Addr:         mgmtAddr,
		Handler:      mgmtMux,
		ReadTimeout:  10 * time.Second,
		WriteTimeout: 30 * time.Second,
	}
	go func() {
		log.Info("management API starting", zap.String("addr", mgmtAddr))
		if err := mgmtSrv.ListenAndServe(); err != nil && err != http.ErrServerClosed {
			log.Error("management API", zap.Error(err))
		}
	}()

	log.Info("qplex-porter hub started")

	// --- Graceful shutdown -------------------------------------------------
	sig := make(chan os.Signal, 1)
	signal.Notify(sig, syscall.SIGINT, syscall.SIGTERM)
	<-sig

	log.Info("shutting down")
	shutCtx, shutCancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer shutCancel()
	metricsSrv.Shutdown(shutCtx)
	mgmtSrv.Shutdown(shutCtx)
	auditLog.Log(types.ActionConfigChange, "system", types.DeviceID{}, map[string]string{
		"event": "hub_shutdown",
	})
	log.Info("shutdown complete")
}

func loadConfig(path string) (*HubConfig, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		// Return a safe default config if file is missing (dev mode)
		return defaultConfig(), nil
	}
	var cfg HubConfig
	if err := yaml.Unmarshal(data, &cfg); err != nil {
		return nil, err
	}
	return &cfg, nil
}

func defaultConfig() *HubConfig {
	return &HubConfig{
		ListenAddr:  ":19443",
		MetricsAddr: ":19090",
		AuditLog:    "./audit.jsonl",
	}
}
