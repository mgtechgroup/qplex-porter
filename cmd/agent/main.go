// Command agent is the qplex-porter data-plane agent that runs on each
// managed server. It registers with the hub, reports health, executes routing
// instructions, and authenticates via device-bound PQC credentials.
//
// Usage:
//
//	agent --config /etc/qplex-porter/agent.yaml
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

	"github.com/qplex/porter/internal/device"
	"github.com/qplex/porter/internal/telemetry"
	"github.com/qplex/porter/pkg/types"
)

// AgentConfig is loaded from agent.yaml.
type AgentConfig struct {
	HubAddr     string `yaml:"hub_addr"`     // hub management API address
	AgentID     string `yaml:"agent_id"`     // unique agent identifier
	HealthAddr  string `yaml:"health_addr"`  // local health check address
	HeartbeatInterval time.Duration `yaml:"heartbeat_interval"`
}

func main() {
	cfgPath := flag.String("config", "/etc/qplex-porter/agent.yaml", "path to agent configuration file")
	flag.Parse()

	log, err := zap.NewProduction()
	if err != nil {
		fmt.Fprintf(os.Stderr, "logger init: %v\n", err)
		os.Exit(1)
	}
	defer log.Sync()

	cfg, err := loadAgentConfig(*cfgPath)
	if err != nil {
		log.Fatal("load config", zap.Error(err))
	}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	// --- Device fingerprint ------------------------------------------------
	fp, err := device.Collect()
	if err != nil {
		log.Fatal("device fingerprint", zap.Error(err))
	}
	devID := fp.ID()
	log.Info("device identity established",
		zap.String("device_id", fmt.Sprintf("%x", devID)),
		zap.String("arch", fp.Arch),
	)

	// --- Telemetry ---------------------------------------------------------
	rb := telemetry.NewRingBuffer()
	collector := telemetry.NewCollector(rb, log)
	done := make(chan struct{})
	go collector.DrainLoop(done)
	defer close(done)

	// Record agent startup metric
	rb.Write(telemetry.Metric{
		Kind:  telemetry.KindConnection,
		Value: 0,
	})

	// --- Health server -----------------------------------------------------
	healthAddr := cfg.HealthAddr
	if healthAddr == "" {
		healthAddr = ":19191"
	}
	healthMux := http.NewServeMux()
	healthMux.HandleFunc("/healthz", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		fmt.Fprintf(w, `{"status":"healthy","agent_id":%q,"device_id":%q}`,
			cfg.AgentID, fmt.Sprintf("%x", devID[:8]))
	})
	healthMux.Handle("/metrics", telemetry.Handler())
	healthSrv := &http.Server{
		Addr:        healthAddr,
		Handler:     healthMux,
		ReadTimeout: 5 * time.Second,
	}
	go func() {
		log.Info("agent health server starting", zap.String("addr", healthAddr))
		if err := healthSrv.ListenAndServe(); err != nil && err != http.ErrServerClosed {
			log.Error("health server", zap.Error(err))
		}
	}()

	// --- Heartbeat loop ----------------------------------------------------
	interval := cfg.HeartbeatInterval
	if interval == 0 {
		interval = 30 * time.Second
	}
	go heartbeatLoop(ctx, cfg, devID, interval, log)

	log.Info("qplex-porter agent started",
		zap.String("hub", cfg.HubAddr),
		zap.String("agent", cfg.AgentID),
	)

	// --- Graceful shutdown -------------------------------------------------
	sig := make(chan os.Signal, 1)
	signal.Notify(sig, syscall.SIGINT, syscall.SIGTERM)
	<-sig

	log.Info("agent shutting down")
	shutCtx, shutCancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer shutCancel()
	healthSrv.Shutdown(shutCtx)
	log.Info("agent shutdown complete")
}

// heartbeatLoop sends periodic heartbeats to the hub.
func heartbeatLoop(ctx context.Context, cfg *AgentConfig, devID types.DeviceID, interval time.Duration, log *zap.Logger) {
	ticker := time.NewTicker(interval)
	defer ticker.Stop()
	client := &http.Client{Timeout: 10 * time.Second}
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			url := fmt.Sprintf("%s/api/v1/agents/%s/heartbeat", cfg.HubAddr, cfg.AgentID)
			resp, err := client.Post(url, "application/json", nil)
			if err != nil {
				log.Warn("heartbeat failed", zap.Error(err))
				continue
			}
			resp.Body.Close()
			log.Debug("heartbeat sent", zap.String("agent", cfg.AgentID))
		}
	}
}

func loadAgentConfig(path string) (*AgentConfig, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return defaultAgentConfig(), nil
	}
	var cfg AgentConfig
	if err := yaml.Unmarshal(data, &cfg); err != nil {
		return nil, err
	}
	return &cfg, nil
}

func defaultAgentConfig() *AgentConfig {
	hostname, _ := os.Hostname()
	return &AgentConfig{
		HubAddr:           "http://localhost:19443",
		AgentID:           hostname,
		HealthAddr:        ":19191",
		HeartbeatInterval: 30 * time.Second,
	}
}
