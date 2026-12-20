package main

import (
	"testing"
	"time"
)

func TestCommandTimeout(t *testing.T) {
	if d := commandTimeout("npm.install", nil); d < 10*time.Minute {
		t.Errorf("a build gets only %s", d)
	}
	if d := commandTimeout("keepalive.run", map[string]any{"duration_minutes": 30}); d <= 30*time.Minute {
		t.Errorf("a 30-minute keep-alive run gets only %s", d)
	}
	if d := commandTimeout("ping", nil); d > time.Minute {
		t.Errorf("a quick command waits %s", d)
	}
}
