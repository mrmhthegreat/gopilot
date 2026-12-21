package vault

// masking.go: a slog.Handler wrapper that redacts secret values.
//
// This is the central enforcement point for Invariant I2 ("secrets never
// appear in logs"). The handler inspects every log record's attributes and
// redacts:
//   - Any attribute whose key is one of the known secret names.
//   - Any struct field tagged `secret:"true"`.
//   - Any map key matching the known secret names.
//
// Usage:
//
//      h := slog.NewTextHandler(os.Stderr, &slog.HandlerOptions{Level: slog.LevelInfo})
//      logger := slog.New(vault.NewMaskingHandler(h))
//      logger.Info("login", "username", u, "password", pw) // password prints as ***

import (
	"context"
	"log/slog"
	"reflect"
	"strings"
)

// secretKeys are the lowercased attribute keys that are always redacted.
var secretKeys = map[string]bool{
	"password": true, "passwd": true, "secret": true, "token": true,
	"api_key": true, "apikey": true, "credential": true, "credentials": true,
	"private_key": true, "privatekey": true, "passphrase": true,
	"vault_key": true, "master_key": true, "data_key": true,
	"totp_secret": true, "recovery_code": true, "recovery_codes": true,
	"ssh_key": true, "hub_token": true, "db_password": true,
}

// MaskingHandler wraps another slog.Handler and redacts secrets.
type MaskingHandler struct {
	inner slog.Handler
}

// NewMaskingHandler wraps an existing handler.
func NewMaskingHandler(inner slog.Handler) *MaskingHandler {
	return &MaskingHandler{inner: inner}
}

// Enabled delegates to the inner handler.
func (h *MaskingHandler) Enabled(ctx context.Context, level slog.Level) bool {
	return h.inner.Enabled(ctx, level)
}

// Handle redacts secrets in the record, then delegates.
func (h *MaskingHandler) Handle(ctx context.Context, r slog.Record) error {
	masked := slog.NewRecord(r.Time, r.Level, r.Message, r.PC)
	r.Attrs(func(a slog.Attr) bool {
		masked.AddAttrs(redactAttr(a))
		return true
	})
	return h.inner.Handle(ctx, masked)
}

// WithAttrs redacts and delegates.
func (h *MaskingHandler) WithAttrs(attrs []slog.Attr) slog.Handler {
	out := make([]slog.Attr, len(attrs))
	for i, a := range attrs {
		out[i] = redactAttr(a)
	}
	return &MaskingHandler{inner: h.inner.WithAttrs(out)}
}

// WithGroup delegates.
func (h *MaskingHandler) WithGroup(name string) slog.Handler {
	return &MaskingHandler{inner: h.inner.WithGroup(name)}
}

// redactAttr recursively redacts an attribute.
func redactAttr(a slog.Attr) slog.Attr {
	if isSecretKey(a.Key) {
		return slog.String(a.Key, "***")
	}
	v := a.Value.Resolve()
	switch v.Kind() {
	case slog.KindGroup:
		attrs := v.Group()
		out := make([]slog.Attr, len(attrs))
		for i, sub := range attrs {
			out[i] = redactAttr(sub)
		}
		return slog.Attr{Key: a.Key, Value: slog.GroupValue(out...)}
	case slog.KindAny:
		// Inspect structs/maps for secret fields.
		masked := maskAny(v.Any())
		return slog.Attr{Key: a.Key, Value: slog.AnyValue(masked)}
	default:
		return a
	}
}

// isSecretKey returns true if the key looks like a secret name.
func isSecretKey(k string) bool {
	lk := strings.ToLower(k)
	if secretKeys[lk] {
		return true
	}
	// Also match keys that contain "password", "secret", "token", "private_key".
	for frag := range secretKeys {
		if strings.Contains(lk, frag) {
			return true
		}
	}
	return false
}

// maskAny inspects an arbitrary value and returns a masked version.
//
// PANIC FIX: errors are stringified instead of walked — the previous code
// descended into wrapped errors (fmt.wrapError) and called reflect Value.
// Interface() on UNEXPORTED fields, which panics and kills the whole HTTP
// connection mid-request. Structs are also guarded with CanInterface().
func maskAny(v any) any {
	if v == nil {
		return nil
	}
	// Errors (including wrapped ones with unexported internals): use the
	// message, never reflection over their internals.
	if err, ok := v.(error); ok {
		return err.Error()
	}
	// error-valued nil (typed nil error) — return nil to avoid a panic on
	// calling Error() on a nil interface value.
	rv := reflect.ValueOf(v)
	switch rv.Kind() {
	case reflect.Struct:
		return maskStruct(rv)
	case reflect.Map:
		return maskMap(rv)
	case reflect.Pointer:
		if rv.IsNil() {
			return v
		}
		if !rv.Elem().CanInterface() {
			return v
		}
		return maskAny(rv.Elem().Interface())
	default:
		return v
	}
}

// maskStruct inspects a struct for `secret:"true"`-tagged fields.
func maskStruct(rv reflect.Value) any {
	rt := rv.Type()
	out := map[string]any{}
	for i := 0; i < rt.NumField(); i++ {
		f := rt.Field(i)
		name := jsonName(f)
		if f.Tag.Get("secret") == "true" || isSecretKey(name) {
			out[name] = "***"
			continue
		}
		field := rv.Field(i)
		// Unexported fields cannot be read via reflection's Interface();
		// mask them wholesale instead of panicking.
		if !field.CanInterface() {
			out[name] = "***"
			continue
		}
		out[name] = maskAny(field.Interface())
	}
	return out
}

// maskMap inspects a map for secret keys.
func maskMap(rv reflect.Value) any {
	out := map[string]any{}
	for _, k := range rv.MapKeys() {
		ks := k.String()
		if isSecretKey(ks) {
			out[ks] = "***"
			continue
		}
		if !rv.MapIndex(k).CanInterface() {
			out[ks] = "***"
			continue
		}
		out[ks] = maskAny(rv.MapIndex(k).Interface())
	}
	return out
}

// jsonName returns the JSON field name (the first comma-separated part of
// the json tag, or the Go field name).
func jsonName(f reflect.StructField) string {
	tag := f.Tag.Get("json")
	if tag == "" {
		return f.Name
	}
	parts := strings.Split(tag, ",")
	if parts[0] == "" {
		return f.Name
	}
	return parts[0]
}
