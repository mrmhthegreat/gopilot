package main

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
)

// fakeMaster mimics the API routes the CLI uses. Session "s1" is expired.
func fakeMaster(t *testing.T) (*httptest.Server, *[]string) {
	t.Helper()
	var log []string
	session := func(w http.ResponseWriter, s string) {
		http.SetCookie(w, &http.Cookie{Name: sessionCookie, Value: s})
		http.SetCookie(w, &http.Cookie{Name: refreshCookie, Value: "r-" + s})
	}
	ts := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		log = append(log, r.Method+" "+r.URL.Path)
		switch r.URL.Path {
		case "/healthz":
			return
		case "/api/auth/login":
			w.WriteHeader(http.StatusAccepted)
			_, _ = w.Write([]byte(`{"challenge_token":"c"}`))
			return
		case "/api/auth/2fa/verify":
			session(w, "s1")
			return
		case "/api/auth/refresh":
			session(w, "s2")
			return
		}
		if r.Header.Get("Authorization") != "Bearer s2" {
			w.WriteHeader(http.StatusUnauthorized)
			_, _ = w.Write([]byte(`{"error":{"code":"unauthorized","message":"expired"}}`))
			return
		}
		switch r.URL.Path {
		case "/api/servers":
			var page []serverInfo
			if r.URL.Query().Get("page") == "1" {
				for i := int64(1); i <= 100; i++ {
					page = append(page, serverInfo{ID: i, Name: "s"})
				}
			} else {
				page = []serverInfo{{ID: 101, Name: "web-01", IP: "203.0.113.10", SSHPort: 2222, SSHUser: "deploy"}, {ID: 102, Name: "5"}}
			}
			_ = json.NewEncoder(w).Encode(page)
		case "/api/servers/101/delete":
			w.WriteHeader(http.StatusBadRequest)
			_, _ = w.Write([]byte(`{"error":{"code":"delete_failed","message":"nope"}}`))
		}
	}))
	t.Cleanup(ts.Close)
	t.Setenv("HOME", t.TempDir())
	t.Setenv(envToken, "")
	t.Setenv(envMasterURL, "")
	return ts, &log
}

func loggedIn(t *testing.T, base string) *client {
	t.Helper()
	c, err := newClient(base)
	if err != nil {
		t.Fatal(err)
	}
	asked := ""
	if err := c.trustCertificate(func(q string) (bool, error) { asked = q; return true, nil }); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(asked, c.pin) || c.pin == "" {
		t.Fatal("the user must see the certificate fingerprint")
	}
	if err := c.login("admin", "pw", func() (string, error) { return "123456", nil }); err != nil {
		t.Fatal(err)
	}
	return c
}

func TestLoginRenewAndFindServer(t *testing.T) {
	ts, log := fakeMaster(t)
	loggedIn(t, ts.URL)
	c, err := newClient("") // everything comes from the saved login
	if err != nil {
		t.Fatal(err)
	}
	srv, err := findServer(c, "web-01") // on page 2, with an expired session
	if err != nil || srv.ID != 101 {
		t.Fatalf("findServer = %+v, %v\n%s", srv, err, *log)
	}
	if got := sshArguments(srv); !reflect.DeepEqual(got, []string{"-p", "2222", "--", "deploy@203.0.113.10"}) {
		t.Errorf("ssh args = %v", got)
	}
	if srv, err := findServer(c, "5"); err != nil || srv.ID != 102 {
		t.Errorf("an exact name must win over an id: %+v, %v", srv, err)
	}
	if _, err := findServer(c, "s"); err == nil {
		t.Error("an ambiguous name must be refused")
	}
	st, err := os.Stat(filepath.Join(os.Getenv("HOME"), ".gopilot", "token"))
	if err != nil || st.Mode().Perm() != 0o600 {
		t.Errorf("token file: %v, %v", st, err)
	}
}

func TestErrorsFailTheCommand(t *testing.T) {
	ts, _ := fakeMaster(t)
	loggedIn(t, ts.URL)
	cmd := rootCmd()
	cmd.SetArgs([]string{"server", "remove", "web-01", "--confirm", "YES"})
	if err := cmd.Execute(); err == nil || !strings.Contains(err.Error(), "nope") {
		t.Errorf("err = %v, want the Master's message", err)
	}
}

func TestSavedSessionIsNotSentToAnotherMaster(t *testing.T) {
	ts, _ := fakeMaster(t)
	loggedIn(t, ts.URL)
	c, err := newClient("https://other.example.com")
	if err != nil {
		t.Fatal(err)
	}
	if c.token != "" || c.refresh != "" || c.pin != "" {
		t.Error("credentials leaked to a different Master")
	}
}

func TestChangedCertificateIsRefused(t *testing.T) {
	ts, _ := fakeMaster(t)
	c := loggedIn(t, ts.URL)
	c.pin = strings.Repeat("0", 64)
	c.setHTTP()
	if _, _, err := c.send(http.MethodGet, "/healthz", nil); err == nil {
		t.Error("a certificate that does not match the pin was accepted")
	}
}
