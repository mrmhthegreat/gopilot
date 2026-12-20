package notify

import (
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestPostJSON(t *testing.T) {
	var got map[string]string
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		if err := json.Unmarshal(b, &got); err != nil {
			t.Errorf("invalid JSON %q: %v", b, err)
		}
		if r.URL.Path == "/bad" {
			w.WriteHeader(http.StatusForbidden)
		}
	}))
	text := "server \"a\" \x1b \a down" // Go's %q escapes are not valid JSON
	if err := postJSON(ts.URL, map[string]string{"text": text}); err != nil || got["text"] != text {
		t.Errorf("err = %v, text = %q", err, got["text"])
	}
	if postJSON(ts.URL+"/bad", nil) == nil {
		t.Error("an HTTP 403 must be reported")
	}
	ts.Close()
	err := postJSON(ts.URL+"/botSECRET/sendMessage", nil)
	if err == nil || strings.Contains(err.Error(), "SECRET") {
		t.Errorf("the error must exist and must not contain the URL: %v", err)
	}
}
