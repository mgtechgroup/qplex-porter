// Package telemetry provides zero-delay, non-blocking metrics collection.
//
// Design guarantees:
//   - Write() is always O(1) and never blocks — if the buffer is full,
//     the metric is silently dropped (routing is NEVER delayed)
//   - A separate goroutine drains the buffer and updates Prometheus counters
//   - Prometheus scrape at /metrics always reads pre-aggregated counters
//
// Implementation uses a buffered channel with a non-blocking send (select +
// default) which is Go's idiomatic, race-free, lock-free drop-on-full pattern.
package telemetry

import (
	"net/http"
	"time"

	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/promauto"
	"github.com/prometheus/client_golang/prometheus/promhttp"
	"go.uber.org/zap"
)

// RingSize is the depth of the metric channel buffer.
const RingSize = 1 << 14 // 16384 slots

// MetricKind identifies what is being measured.
type MetricKind uint8

const (
	KindConnection MetricKind = iota
	KindRouteHit
	KindRouteMiss
	KindAuthSuccess
	KindAuthFailure
	KindBytesSent
	KindBytesRecv
	KindLatencyUS // latency in microseconds
)

// Metric is a single telemetry event.
type Metric struct {
	Kind      MetricKind
	Port      uint16
	ServiceID uint16
	Value     uint64
	TS        int64 // UnixNano — set by Write()
}

// RingBuffer is a non-blocking metric sink backed by a buffered channel.
// Write() uses a select+default to drop metrics when full rather than block.
type RingBuffer struct {
	ch chan Metric
}

// NewRingBuffer allocates a RingBuffer with RingSize capacity.
func NewRingBuffer() *RingBuffer {
	return &RingBuffer{ch: make(chan Metric, RingSize)}
}

// Write enqueues m for async processing. Never blocks. O(1).
// If the buffer is full the metric is dropped — routing always takes priority.
func (rb *RingBuffer) Write(m Metric) {
	m.TS = time.Now().UnixNano()
	select {
	case rb.ch <- m:
	default: // drop — never block the caller
	}
}

// C exposes the underlying channel for the drain goroutine.
func (rb *RingBuffer) C() <-chan Metric { return rb.ch }

// --- Prometheus integration ------------------------------------------------

// Collector aggregates drained metrics into Prometheus counters/histograms.
type Collector struct {
	rb  *RingBuffer
	log *zap.Logger

	connections  prometheus.Counter
	routeHits    *prometheus.CounterVec
	routeMisses  prometheus.Counter
	authSuccess  prometheus.Counter
	authFailures prometheus.Counter
	bytesSent    prometheus.Counter
	bytesRecv    prometheus.Counter
	latency      prometheus.Histogram
}

// NewCollector creates a Collector and registers all Prometheus metrics.
func NewCollector(rb *RingBuffer, log *zap.Logger) *Collector {
	return &Collector{
		rb:  rb,
		log: log,
		connections: promauto.NewCounter(prometheus.CounterOpts{
			Namespace: "qplex", Subsystem: "porter", Name: "connections_total",
			Help: "Total TCP connections accepted.",
		}),
		routeHits: promauto.NewCounterVec(prometheus.CounterOpts{
			Namespace: "qplex", Subsystem: "porter", Name: "route_hits_total",
			Help: "Successful content-aware route matches.",
		}, []string{"service"}),
		routeMisses: promauto.NewCounter(prometheus.CounterOpts{
			Namespace: "qplex", Subsystem: "porter", Name: "route_misses_total",
			Help: "Connections with no matching route.",
		}),
		authSuccess: promauto.NewCounter(prometheus.CounterOpts{
			Namespace: "qplex", Subsystem: "porter", Name: "auth_success_total",
			Help: "Successful authentications.",
		}),
		authFailures: promauto.NewCounter(prometheus.CounterOpts{
			Namespace: "qplex", Subsystem: "porter", Name: "auth_failures_total",
			Help: "Failed authentication attempts.",
		}),
		bytesSent: promauto.NewCounter(prometheus.CounterOpts{
			Namespace: "qplex", Subsystem: "porter", Name: "bytes_sent_total",
			Help: "Total bytes proxied to backend services.",
		}),
		bytesRecv: promauto.NewCounter(prometheus.CounterOpts{
			Namespace: "qplex", Subsystem: "porter", Name: "bytes_received_total",
			Help: "Total bytes received from clients.",
		}),
		latency: promauto.NewHistogram(prometheus.HistogramOpts{
			Namespace: "qplex", Subsystem: "porter", Name: "route_latency_microseconds",
			Help:    "Time from connection accept to first byte proxied (µs).",
			Buckets: []float64{10, 50, 100, 250, 500, 1000, 2500, 5000},
		}),
	}
}

// DrainLoop runs in a background goroutine draining the ring buffer and
// updating Prometheus counters. Exits when done is closed.
func (c *Collector) DrainLoop(done <-chan struct{}) {
	for {
		select {
		case <-done:
			// Drain remaining metrics before exit
			for {
				select {
				case m := <-c.rb.C():
					c.apply(m)
				default:
					return
				}
			}
		case m := <-c.rb.C():
			c.apply(m)
		}
	}
}

// apply updates the appropriate Prometheus metric for m.
func (c *Collector) apply(m Metric) {
	switch m.Kind {
	case KindConnection:
		c.connections.Add(float64(m.Value))
	case KindRouteHit:
		c.routeHits.WithLabelValues("unknown").Add(float64(m.Value))
	case KindRouteMiss:
		c.routeMisses.Add(float64(m.Value))
	case KindAuthSuccess:
		c.authSuccess.Add(float64(m.Value))
	case KindAuthFailure:
		c.authFailures.Add(float64(m.Value))
	case KindBytesSent:
		c.bytesSent.Add(float64(m.Value))
	case KindBytesRecv:
		c.bytesRecv.Add(float64(m.Value))
	case KindLatencyUS:
		c.latency.Observe(float64(m.Value))
	}
}

// Handler returns an http.Handler for the Prometheus /metrics endpoint.
func Handler() http.Handler {
	return promhttp.Handler()
}
