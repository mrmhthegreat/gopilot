package vault

// masking_panic_test.go: regression test for the reflect panic in the log
// masking handler. The old maskAny descended into wrapped errors
// (fmt.wrapError has UNEXPORTED fields) and called reflect Value.Interface()
// on them, which panics — and the panic fired inside slog's handler while
// an HTTP request was being logged, killing the connection mid-request
// (discovered by the tests/e2e harness when a bad enrollment token was
// logged).

import (
	"errors"
	"fmt"
	"log/slog"
	"strings"
	"testing"
	"time"
)

func TestMaskAnyDoesNotPanicOnWrappedErrors(t *testing.T) {
	base := errors.New("kaboom")
	wrapped := fmt.Errorf("enrollment: %w", base)
	joined := errors.Join(errors.New("a"), wrapped)
	cases := []any{
		wrapped,
		joined,
		fmt.Errorf("no wrap: %s", "x"),
		&wrapped,
		errors.New("plain"),
		time.Time{}, // struct with unexported fields
		time.Now(),  // same, non-zero
		map[string]any{"err": wrapped, "password": "hunter2"},
		struct {
			Password string
			Inner    error
		}{Password: "hunter2", Inner: wrapped},
	}
	for _, c := range cases {
		// Must not panic.
		_ = maskAny(c)
	}
}

// TestMaskingHandlerSurvivesErrorAttrs proves the full slog handler path
// with an error attribute no longer panics.
func TestMaskingHandlerSurvivesErrorAttrs(t *testing.T) {
	var sb strings.Builder
	inner := slog.NewTextHandler(&sb, nil)
	h := NewMaskingHandler(inner)
	logger := slog.New(h)
	logger.Error("enroll: bad token", "server", "uuid-x", "err", fmt.Errorf("consume: %w", errors.New("expired")))
	if !strings.Contains(sb.String(), "enroll: bad token") {
		t.Fatalf("log line missing, got %q", sb.String())
	}
}

// TestMaskAnyStillMasksSecrets verifies the fix did not weaken masking.
func TestMaskAnyStillMasksSecrets(t *testing.T) {
	type secret struct {
		Token    string `secret:"true"`
		Password string
		Name     string
	}
	got := maskAny(secret{Token: "tok-1", Password: "pw-1", Name: "public"})
	m := got.(map[string]any)
	if m["Token"] != "***" || m["Password"] != "***" {
		t.Errorf("secrets not masked: %v", m)
	}
	if m["Name"] != "public" {
		t.Errorf("non-secret altered: %v", m)
	}
}
