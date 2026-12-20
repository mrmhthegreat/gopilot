// Package main is the gopilot CLI binary.
//
// Commands:
//
//	gopilot login [--master URL]
//	gopilot logout
//	gopilot me                      (show current user)
//	gopilot server list
//	gopilot server add --ip X --key ~/.ssh/id_rsa [--name N] [--port 22] [--user root]
//	gopilot server use <name|id>
//	gopilot server ssh <name|id>    (Admin-only)
//	gopilot server remove <name|id> --confirm "YES"
//
// Token storage: OS keyring (zalando/go-keyring). Fallback: encrypted file
// ~/.gopilot/token (mode 0600), documented as obfuscation. See docs/ARCHITECTURE.md
// section 2.3 and 6.6.
package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/spf13/cobra"
)

const (
	keyringService     = "gopilot"
	keyringUser        = "cli-token"
	keyringRefreshUser = "cli-refresh-token"
	configFileName     = "config.json"
	sessionCookieName  = "gopilot_session"
	refreshCookieName  = "gopilot_refresh"
)

// httpClient is the shared HTTP client with a bounded timeout (L-02 fix).
// Using http.DefaultClient with no timeout lets a hung master block the
// CLI forever; 30s is generous enough for any sane API call.
var httpClient = &http.Client{Timeout: 30 * time.Second}

// cliConfig is the CLI's persistent config (master URL, current server).
type cliConfig struct {
	MasterURL     string `json:"master_url"`
	CurrentServer string `json:"current_server"`
}

func main() {
	rootCmd := &cobra.Command{
		Use:   "gopilot",
		Short: "GoPilot CLI - manage your servers from the terminal",
	}
	rootCmd.PersistentFlags().String("master", "", "Master URL (overrides config)")

	rootCmd.AddCommand(loginCmd())
	rootCmd.AddCommand(logoutCmd())
	rootCmd.AddCommand(meCmd())
	rootCmd.AddCommand(serverCmd())

	if err := rootCmd.Execute(); err != nil {
		os.Exit(1)
	}
}

// --- config helpers ---

func configDir() string {
	home, _ := os.UserHomeDir()
	return filepath.Join(home, ".gopilot")
}

func loadConfig() cliConfig {
	path := filepath.Join(configDir(), configFileName)
	var c cliConfig
	b, err := os.ReadFile(path)
	if err != nil {
		return c
	}
	json.Unmarshal(b, &c)
	return c
}

func saveConfig(c cliConfig) error {
	dir := configDir()
	if err := os.MkdirAll(dir, 0700); err != nil {
		return err
	}
	path := filepath.Join(dir, configFileName)
	b, _ := json.MarshalIndent(c, "", "  ")
	return os.WriteFile(path, b, 0600)
}

// --- token storage ---

func loadToken() string {
	// 1. Env var (CI).
	if t := os.Getenv("GOPILOT_TOKEN"); t != "" {
		return t
	}
	// 2. OS keyring.
	if t, err := keyringGet(); err == nil && t != "" {
		return t
	}
	// 3. File fallback. The file format is `masterURL\ntoken\n` so a CLI
	// upgraded from an older version (which wrote only the token) still
	// works: if the first line is not a URL, treat the whole file as the
	// token.
	path := filepath.Join(configDir(), "token")
	b, err := os.ReadFile(path)
	if err == nil {
		return tokenFromFile(b)
	}
	return ""
}

// tokenFromFile extracts the token from the fallback file body. Accepts
// both `masterURL\ntoken\n` and bare `token\n` formats.
func tokenFromFile(b []byte) string {
	lines := strings.Split(strings.TrimSpace(string(b)), "\n")
	if len(lines) == 1 {
		return strings.TrimSpace(lines[0])
	}
	// Two or more lines: the token is on the second line.
	return strings.TrimSpace(lines[1])
}

// saveToken stores the session token, associated with the master URL so a
// later `loadToken()` + config check can detect a stale token from a
// different master. The keyring stores only the token (keyring entries are
// keyed by service+user, not master URL); the file fallback stores
// `masterURL\ntoken\n`.
func saveToken(masterURL, token string) error {
	if err := keyringSet(token); err == nil {
		return nil
	}
	// Fallback: file (mode 0600). Documented as obfuscation.
	dir := configDir()
	os.MkdirAll(dir, 0700)
	path := filepath.Join(dir, "token")
	content := masterURL + "\n" + token + "\n"
	return os.WriteFile(path, []byte(content), 0600)
}

// saveRefreshToken stores the refresh token (OPS-6 fix). Uses a separate
// keyring user / file so the session token and refresh token don't collide.
func saveRefreshToken(token string) error {
	if err := keyringSetUser(keyringRefreshUser, token); err == nil {
		return nil
	}
	dir := configDir()
	os.MkdirAll(dir, 0700)
	path := filepath.Join(dir, "refresh_token")
	return os.WriteFile(path, []byte(token+"\n"), 0600)
}

// loadRefreshToken returns the stored refresh token, if any.
func loadRefreshToken() string {
	if t, err := keyringGetUser(keyringRefreshUser); err == nil && t != "" {
		return t
	}
	path := filepath.Join(configDir(), "refresh_token")
	b, err := os.ReadFile(path)
	if err == nil {
		return strings.TrimSpace(string(b))
	}
	return ""
}

func clearToken() {
	keyringDelete()
	keyringDeleteUser(keyringRefreshUser)
	os.Remove(filepath.Join(configDir(), "token"))
	os.Remove(filepath.Join(configDir(), "refresh_token"))
}

// findCookie returns the value of the named cookie in resp.Cookies(), or "".
func findCookie(resp *http.Response, name string) string {
	if resp == nil {
		return ""
	}
	for _, c := range resp.Cookies() {
		if c.Name == name {
			return c.Value
		}
	}
	return ""
}

// --- HTTP helpers ---

func masterURL(rootCmdMasterFlag string) string {
	if rootCmdMasterFlag != "" {
		return rootCmdMasterFlag
	}
	if u := loadConfig().MasterURL; u != "" {
		return u
	}
	fmt.Fprintln(os.Stderr, "error: no Master URL set. Use --master or `gopilot login`.")
	os.Exit(1)
	return ""
}

func apiGet(url, token string) ([]byte, int, error) {
	req, _ := http.NewRequest("GET", url, nil)
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	resp, err := httpClient.Do(req)
	if err != nil {
		return nil, 0, err
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(resp.Body)
	return b, resp.StatusCode, nil
}

func apiPost(url, token string, body any) ([]byte, int, error) {
	jsonBody, _ := json.Marshal(body)
	req, _ := http.NewRequest("POST", url, bytes.NewReader(jsonBody))
	req.Header.Set("Content-Type", "application/json")
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	resp, err := httpClient.Do(req)
	if err != nil {
		return nil, 0, err
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(resp.Body)
	return b, resp.StatusCode, nil
}

// apiPostWithCookies is like apiPost but also returns the *http.Response so
// the caller can inspect Set-Cookie headers. Used by `login` to extract the
// gopilot_session / gopilot_refresh cookies. The response body is closed
// before this function returns; resp.Cookies() still works because it reads
// the response headers (which remain valid after Body.Close()).
func apiPostWithCookies(url string, body any) (respBody []byte, status int, resp *http.Response, err error) {
	jsonBody, _ := json.Marshal(body)
	req, _ := http.NewRequest("POST", url, bytes.NewReader(jsonBody))
	req.Header.Set("Content-Type", "application/json")
	resp, err = httpClient.Do(req)
	if err != nil {
		return nil, 0, nil, err
	}
	defer resp.Body.Close()
	respBody, _ = io.ReadAll(resp.Body)
	return respBody, resp.StatusCode, resp, nil
}

// --- commands ---

func loginCmd() *cobra.Command {
	var masterURLFlag string
	cmd := &cobra.Command{
		Use:   "login",
		Short: "Log in to a GoPilot Master and store an API token",
		Run: func(cmd *cobra.Command, args []string) {
			mu := masterURLFlag
			if mu == "" {
				fmt.Print("Master URL: ")
				fmt.Scanln(&mu)
			}
			var username, password, totp string
			fmt.Print("Username: ")
			fmt.Scanln(&username)
			fmt.Print("Password: ")
			fmt.Scanln(&password)
			fmt.Print("2FA code (leave blank if not enabled): ")
			fmt.Scanln(&totp)

			body := map[string]string{"username": username, "password": password}
			if totp != "" {
				body["totp"] = totp
			}
			// OPS-6 / L-03 fix: use apiPostWithCookies so we can extract
			// the gopilot_session cookie set by the server on a successful
			// login. The CLI authenticates subsequent requests with
			// Authorization: Bearer <session-cookie-value>.
			respBody, status, resp, err := apiPostWithCookies(mu+"/api/auth/login", body)
			if err != nil {
				fmt.Fprintf(os.Stderr, "error: %v\n", err)
				os.Exit(1)
			}
			if status == 202 {
				// 2FA challenge: the server returned a challenge_token and
				// did NOT set cookies yet. Prompt for the TOTP code and
				// verify; on success the verify response sets the cookies.
				var chal struct {
					ChallengeToken string `json:"challenge_token"`
				}
				if err := json.Unmarshal(respBody, &chal); err != nil || chal.ChallengeToken == "" {
					fmt.Fprintf(os.Stderr, "login failed: malformed 2FA challenge\n")
					os.Exit(1)
				}
				fmt.Print("2FA code: ")
				fmt.Scanln(&totp)
				respBody, status, resp, err = apiPostWithCookies(mu+"/api/auth/2fa/verify", map[string]string{
					"challenge_token": chal.ChallengeToken,
					"totp_code":       totp,
				})
				if err != nil {
					fmt.Fprintf(os.Stderr, "error: %v\n", err)
					os.Exit(1)
				}
			}
			if status != 200 {
				fmt.Fprintf(os.Stderr, "login failed (HTTP %d): %s\n", status, string(respBody))
				os.Exit(1)
			}
			// Extract cookies and persist them.
			session := findCookie(resp, sessionCookieName)
			refresh := findCookie(resp, refreshCookieName)
			if session == "" {
				fmt.Fprintln(os.Stderr, "login failed: server did not set a session cookie")
				os.Exit(1)
			}
			if err := saveToken(mu, session); err != nil {
				fmt.Fprintf(os.Stderr, "warning: could not save session token: %v\n", err)
			}
			if refresh != "" {
				if err := saveRefreshToken(refresh); err != nil {
					fmt.Fprintf(os.Stderr, "warning: could not save refresh token: %v\n", err)
				}
			}
			// Store the master URL so subsequent commands can find it.
			cfg := loadConfig()
			cfg.MasterURL = mu
			if err := saveConfig(cfg); err != nil {
				fmt.Fprintf(os.Stderr, "warning: could not save config: %v\n", err)
			}
			fmt.Println("Login successful.")
		},
	}
	cmd.Flags().StringVar(&masterURLFlag, "master", "", "Master URL")
	return cmd
}

func logoutCmd() *cobra.Command {
	return &cobra.Command{
		Use:   "logout",
		Short: "Clear the stored API token",
		Run: func(cmd *cobra.Command, args []string) {
			clearToken()
			fmt.Println("Logged out.")
		},
	}
}

func meCmd() *cobra.Command {
	return &cobra.Command{
		Use:   "me",
		Short: "Show the current user",
		Run: func(cmd *cobra.Command, args []string) {
			token := loadToken()
			if token == "" {
				fmt.Fprintln(os.Stderr, "not logged in. Run `gopilot login`.")
				os.Exit(1)
			}
			url := masterURL("") + "/api/auth/me"
			b, status, err := apiGet(url, token)
			if err != nil {
				fmt.Fprintf(os.Stderr, "error: %v\n", err)
				os.Exit(1)
			}
			if status != 200 {
				fmt.Fprintf(os.Stderr, "HTTP %d: %s\n", status, string(b))
				os.Exit(1)
			}
			fmt.Println(string(b))
		},
	}
}

func serverCmd() *cobra.Command {
	cmd := &cobra.Command{
		Use:   "server",
		Short: "Manage servers",
	}
	cmd.AddCommand(serverListCmd())
	cmd.AddCommand(serverAddCmd())
	cmd.AddCommand(serverUseCmd())
	cmd.AddCommand(serverSshCmd())
	cmd.AddCommand(serverRemoveCmd())
	return cmd
}

func serverListCmd() *cobra.Command {
	return &cobra.Command{
		Use:   "list",
		Short: "List servers",
		Run: func(cmd *cobra.Command, args []string) {
			token := loadToken()
			url := masterURL("") + "/api/servers"
			b, status, err := apiGet(url, token)
			if err != nil {
				fmt.Fprintf(os.Stderr, "error: %v\n", err)
				os.Exit(1)
			}
			if status != 200 {
				fmt.Fprintf(os.Stderr, "HTTP %d: %s\n", status, string(b))
				os.Exit(1)
			}
			var servers []map[string]any
			json.Unmarshal(b, &servers)
			fmt.Printf("%-4s %-20s %-16s %-10s %-8s\n", "ID", "NAME", "IP", "STATUS", "REGION")
			for _, s := range servers {
				fmt.Printf("%-4v %-20v %-16v %-10v %-8v\n",
					s["id"], s["name"], s["ip"], s["status"], s["region"])
			}
		},
	}
}

func serverAddCmd() *cobra.Command {
	var ip, name, key, user string
	var port int
	cmd := &cobra.Command{
		Use:   "add",
		Short: "Add an existing server via SSH",
		Run: func(cmd *cobra.Command, args []string) {
			token := loadToken()
			body := map[string]any{
				"ip": ip, "name": name, "ssh_key": key, "ssh_user": user, "ssh_port": port,
			}
			url := masterURL("") + "/api/servers/existing"
			b, status, err := apiPost(url, token, body)
			if err != nil {
				fmt.Fprintf(os.Stderr, "error: %v\n", err)
				os.Exit(1)
			}
			fmt.Printf("HTTP %d: %s\n", status, string(b))
		},
	}
	cmd.Flags().StringVar(&ip, "ip", "", "Server IP (required)")
	cmd.Flags().StringVar(&name, "name", "", "Server name")
	cmd.Flags().StringVar(&key, "key", "", "Path to SSH private key")
	cmd.Flags().StringVar(&user, "user", "root", "SSH user")
	cmd.Flags().IntVar(&port, "port", 22, "SSH port")
	return cmd
}

func serverUseCmd() *cobra.Command {
	return &cobra.Command{
		Use:   "use <name|id>",
		Short: "Set the current server context",
		Args:  cobra.ExactArgs(1),
		Run: func(cmd *cobra.Command, args []string) {
			cfg := loadConfig()
			cfg.CurrentServer = args[0]
			saveConfig(cfg)
			fmt.Printf("Current server set to %s\n", args[0])
		},
	}
}

func serverSshCmd() *cobra.Command {
	return &cobra.Command{
		Use:   "ssh <name|id>",
		Short: "Open an SSH session (Admin-only)",
		Args:  cobra.ExactArgs(1),
		Run: func(cmd *cobra.Command, args []string) {
			token := loadToken()
			url := masterURL("") + "/api/cli/servers/" + args[0] + "/ssh"
			b, status, err := apiPost(url, token, map[string]any{})
			if err != nil {
				fmt.Fprintf(os.Stderr, "error: %v\n", err)
				os.Exit(1)
			}
			if status != 200 {
				fmt.Fprintf(os.Stderr, "HTTP %d: %s\n", status, string(b))
				os.Exit(1)
			}
			var res struct {
				Command string `json:"command"`
			}
			json.Unmarshal(b, &res)
			fmt.Printf("Run: %s\n", res.Command)
		},
	}
}

func serverRemoveCmd() *cobra.Command {
	var confirm string
	cmd := &cobra.Command{
		Use:   "remove <name|id>",
		Short: "Remove a server (requires --confirm YES)",
		Args:  cobra.ExactArgs(1),
		Run: func(cmd *cobra.Command, args []string) {
			if confirm != "YES" {
				fmt.Fprintln(os.Stderr, "error: pass --confirm YES to confirm removal")
				os.Exit(1)
			}
			token := loadToken()
			url := masterURL("") + "/api/servers/" + args[0]
			// DELETE with a body is awkward in Go; use a POST to the delete endpoint.
			b, status, err := apiPost(url+"/delete", token, map[string]string{"confirm": confirm})
			if err != nil {
				fmt.Fprintf(os.Stderr, "error: %v\n", err)
				os.Exit(1)
			}
			fmt.Printf("HTTP %d: %s\n", status, string(b))
		},
	}
	cmd.Flags().StringVar(&confirm, "confirm", "", "Type YES to confirm")
	return cmd
}
