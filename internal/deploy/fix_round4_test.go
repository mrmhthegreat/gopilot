package deploy

// fix_round4_test.go: regression tests for the v0.1.3 review-round fix —
// systemd Exec prefixes ("+ ! @ - :") in start_command.
//
// systemd gives these characters special meaning at the START of an
// ExecStart line; in particular "+" runs the command with full privileges,
// ignoring User= and every sandbox option the agent's unit hardening writes.
// Before the fix, validateStartCommand accepted any printable single line,
// so a start command like "+/bin/sh -c id" would have been shipped into the
// unit verbatim and the project would have run as root.

import (
	"strings"
	"testing"
)

// TestValidateStartCommand_SystemdExecPrefixes: every special systemd Exec
// prefix must be rejected, in isolation and in front of plausible commands.
func TestValidateStartCommand_SystemdExecPrefixes(t *testing.T) {
	prefixes := []string{"+", "!", "@", "-", ":"}
	commands := []string{
		"/bin/sh -c id",        // exactly what an attacker wants to smuggle
		"npm start",            // a benign-looking remainder
		"/usr/bin/node app.js", // absolute-path remainder
	}
	for _, prefix := range prefixes {
		for _, base := range commands {
			cmd := prefix + base
			if err := validateStartCommand(cmd); err == nil {
				t.Errorf("validateStartCommand(%q) accepted a leading %q — systemd would parse it as a special Exec prefix (\"+\" runs the command with full privileges)", cmd, prefix)
			}
			// The bare prefix alone is rejected too.
			if err := validateStartCommand(prefix); err == nil {
				t.Errorf("validateStartCommand(%q) accepted the bare prefix", prefix)
			}
		}
	}
}

// TestValidateStartCommand_FirstCharRule: the first character must be "/"
// (absolute path) or an ASCII letter (a simple command name that systemd
// resolves via DefaultPATH). Everything else — relative paths, digits,
// whitespace, quotes — is rejected.
func TestValidateStartCommand_FirstCharRule(t *testing.T) {
	cases := []struct {
		cmd string
		ok  bool
	}{
		{"", true}, // empty = use the runtime default
		{"/usr/bin/node /srv/app/dist/server.js", true},
		{"/srv/app/current/venv/bin/python /srv/app/current/app.py", true},
		{"/usr/bin/php /srv/app/current/artisan serve --host=127.0.0.1 --port=8000", true},
		{"node dist/server.js", true},
		{"gunicorn -b 127.0.0.1:8000 app:app", true},
		{"./server.js", false},      // not absolute, not a simple name
		{"7z x archive.zip", false}, // digits are not a command name
		{" npm start", false},       // leading whitespace
		{`"npm" start`, false},      // quoted executable
		{"$0 npm start", false},     // shell expansion
		{"../app/server", false},    // traversal-ish relative path
	}
	for _, c := range cases {
		err := validateStartCommand(c.cmd)
		if c.ok && err != nil {
			t.Errorf("validateStartCommand(%q) = %v, want accepted", c.cmd, err)
		}
		if !c.ok && err == nil {
			t.Errorf("validateStartCommand(%q) accepted, want rejected", c.cmd)
		}
	}
}

// TestCreateRejectsExecPrefix: the rule is enforced at the API boundary
// (CreateRequest.Validate), not only inside the helper.
func TestCreateRejectsExecPrefix(t *testing.T) {
	for _, prefix := range []string{"+", "!", "@", "-", ":"} {
		r := CreateRequest{
			ServerID:     1,
			Name:         "shop",
			DeployMode:   ModeDirectGo,
			Runtime:      RuntimeNode,
			SourceType:   SourceGit,
			SourceURL:    "https://github.com/example/shop.git",
			StartCommand: prefix + "/bin/sh -c id",
		}
		err := r.Validate()
		if err == nil || !strings.Contains(err.Error(), "start_command") {
			t.Errorf("CreateRequest.Validate() with start_command %q = %v, want a start_command error", prefix+"/bin/sh -c id", err)
		}
	}
}
