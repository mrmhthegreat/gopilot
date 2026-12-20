package ssh

import (
	"strings"
	"testing"

	"github.com/mrmhthegreat/gopilot/internal/server/hosts"
)

func TestBootstrapRefusesUnreachableMasterURL(t *testing.T) {
	b := NewBootstrapperWithConfig("/nonexistent", "https://localhost:8444", "key", "fp", t.TempDir(), "")
	_, err := b.Bootstrap(hosts.SSHBootstrapParams{IP: "203.0.113.10", ServerUUID: "u", Password: "p"})
	if err == nil || !strings.Contains(err.Error(), "GOPILOT_MASTER_PUBLIC_URL") {
		t.Errorf("err = %v, want a hint to set GOPILOT_MASTER_PUBLIC_URL", err)
	}
}
