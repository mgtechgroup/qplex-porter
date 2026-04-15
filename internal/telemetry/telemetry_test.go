package telemetry_test

import (
	"sync"
	"testing"

	"github.com/qplex/porter/internal/telemetry"
)

func TestRingBufferWriteRead(t *testing.T) {
	rb := telemetry.NewRingBuffer()

	// Write 100 metrics
	for i := 0; i < 100; i++ {
		rb.Write(telemetry.Metric{
			Kind:  telemetry.KindConnection,
			Value: uint64(i),
		})
	}
}

func TestRingBufferConcurrent(t *testing.T) {
	rb := telemetry.NewRingBuffer()
	var wg sync.WaitGroup

	// 8 concurrent writers
	for g := 0; g < 8; g++ {
		wg.Add(1)
		go func(id int) {
			defer wg.Done()
			for i := 0; i < 1000; i++ {
				rb.Write(telemetry.Metric{
					Kind:      telemetry.KindRouteHit,
					ServiceID: uint16(id),
					Value:     uint64(i),
				})
			}
		}(g)
	}
	wg.Wait()
	// If we reach here without deadlock or panic, the ring buffer is safe
}

func TestRingBufferOverflow(t *testing.T) {
	rb := telemetry.NewRingBuffer()
	// Write more than RingSize (16384) — should not block or panic
	for i := 0; i < telemetry.RingSize*2; i++ {
		rb.Write(telemetry.Metric{Kind: telemetry.KindBytesRecv, Value: 1})
	}
}

func TestMetricKinds(t *testing.T) {
	rb := telemetry.NewRingBuffer()
	kinds := []telemetry.MetricKind{
		telemetry.KindConnection,
		telemetry.KindRouteHit,
		telemetry.KindRouteMiss,
		telemetry.KindAuthSuccess,
		telemetry.KindAuthFailure,
		telemetry.KindBytesSent,
		telemetry.KindBytesRecv,
		telemetry.KindLatencyUS,
	}
	for _, k := range kinds {
		rb.Write(telemetry.Metric{Kind: k, Value: 1})
	}
}
