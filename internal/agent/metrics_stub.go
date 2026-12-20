//go:build !linux

package agent

// metrics_stub.go: the /proc collectors only exist on Linux. On any other
// platform monitor.collect fails loudly instead of inventing numbers —
// presenting fake metrics as real data would be worse than an error.

import "context"

// collectMetrics is the non-Linux stub for the monitor.collect collectors.
// It always returns an error.
func collectMetrics(ctx context.Context) (map[string]any, error) {
	return nil, errMetricsRequiresLinux
}
