// Package main is the gopilot CLI binary. See docs/CLI.md.
package main

import (
	"bufio"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"strconv"
	"strings"

	"github.com/spf13/cobra"
	"golang.org/x/term"
)

func main() {
	if err := rootCmd().Execute(); err != nil {
		fmt.Fprintln(os.Stderr, "error:", err)
		os.Exit(1)
	}
}

func rootCmd() *cobra.Command {
	root := &cobra.Command{
		Use:           "gopilot",
		Short:         "GoPilot CLI - manage your servers from the terminal",
		SilenceUsage:  true,
		SilenceErrors: true,
	}
	root.PersistentFlags().String("master", "", "Master URL (overrides GOPILOT_MASTER_URL and the saved one)")
	root.AddCommand(loginCmd(), logoutCmd(), meCmd(), serverCmd())
	return root
}

// clientFor builds an API client from the flags, environment and saved login.
func clientFor(cmd *cobra.Command) (*client, error) {
	flag, err := cmd.Flags().GetString("master")
	if err != nil {
		return nil, err
	}
	c, err := newClient(flag)
	if err != nil {
		return nil, err
	}
	if c.token == "" {
		return nil, errors.New("not logged in: run `gopilot login` or set GOPILOT_TOKEN")
	}
	return c, nil
}

// --- prompts ---

var stdin = bufio.NewReader(os.Stdin)

func prompt(label string) (string, error) {
	fmt.Fprint(os.Stderr, label)
	line, err := stdin.ReadString('\n')
	if err != nil && line == "" {
		return "", fmt.Errorf("read input: %w", err)
	}
	return strings.TrimSpace(line), nil
}

// promptSecret reads a password without showing it.
func promptSecret(label string) (string, error) {
	fd := int(os.Stdin.Fd()) // #nosec G115 -- a file descriptor fits an int
	if !term.IsTerminal(fd) {
		line, err := prompt(label)
		return line, err
	}
	fmt.Fprint(os.Stderr, label)
	b, err := term.ReadPassword(fd)
	fmt.Fprintln(os.Stderr)
	return string(b), err
}

func confirm(label string) (bool, error) {
	answer, err := prompt(label + " Type yes to continue: ")
	return strings.EqualFold(answer, "yes"), err
}

// --- account commands ---

func loginCmd() *cobra.Command {
	return &cobra.Command{
		Use:   "login",
		Short: "Log in to a GoPilot Master",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			flag, err := cmd.Flags().GetString("master")
			if err != nil {
				return err
			}
			if flag == "" && os.Getenv(envMasterURL) == "" {
				if flag, err = prompt("Master URL: "); err != nil {
					return err
				}
			}
			c, err := newClient(flag)
			if err != nil {
				return err
			}
			if err := c.trustCertificate(confirm); err != nil {
				return err
			}
			username, err := prompt("Username: ")
			if err != nil {
				return err
			}
			password, err := promptSecret("Password: ")
			if err != nil {
				return err
			}
			if err := c.login(username, password, func() (string, error) { return prompt("2FA code: ") }); err != nil {
				return err
			}
			fmt.Println("Logged in to", c.base)
			return nil
		},
	}
}

func logoutCmd() *cobra.Command {
	return &cobra.Command{
		Use:   "logout",
		Short: "End the session and delete the saved token",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			if c, err := clientFor(cmd); err == nil {
				c.logout() // best effort: the local token is removed either way
			}
			if err := clearSession(); err != nil {
				return err
			}
			cfg := loadConfig()
			cfg.CertSHA256 = "" // ask again at the next login
			if err := saveConfig(cfg); err != nil {
				return err
			}
			fmt.Println("Logged out.")
			return nil
		},
	}
}

func meCmd() *cobra.Command {
	return &cobra.Command{
		Use:   "me",
		Short: "Show the current user",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			c, err := clientFor(cmd)
			if err != nil {
				return err
			}
			var me json.RawMessage
			if err := c.call(http.MethodGet, "/api/auth/me", nil, &me); err != nil {
				return err
			}
			fmt.Println(string(me))
			return nil
		},
	}
}

// --- server commands ---

type serverInfo struct {
	ID      int64  `json:"id"`
	Name    string `json:"name"`
	IP      string `json:"ip"`
	SSHPort int    `json:"ssh_port"`
	SSHUser string `json:"ssh_user"`
	Status  string `json:"status"`
	Region  string `json:"region"`
}

func serverCmd() *cobra.Command {
	cmd := &cobra.Command{Use: "server", Short: "Manage servers"}
	cmd.AddCommand(serverListCmd(), serverAddCmd(), serverUseCmd(), serverSSHCmd(), serverRemoveCmd())
	return cmd
}

// listServers returns every server, following the API's pages.
func listServers(c *client) ([]serverInfo, error) {
	const perPage = 100
	var all []serverInfo
	for page := 1; ; page++ {
		var batch []serverInfo
		if err := c.call(http.MethodGet, fmt.Sprintf("/api/servers?page=%d&per_page=%d", page, perPage), nil, &batch); err != nil {
			return nil, err
		}
		all = append(all, batch...)
		if len(batch) < perPage {
			return all, nil
		}
	}
}

// findServer resolves a name or numeric id. An exact name wins.
func findServer(c *client, ref string) (*serverInfo, error) {
	servers, err := listServers(c)
	if err != nil {
		return nil, err
	}
	var found *serverInfo
	for i := range servers {
		if servers[i].Name == ref {
			if found != nil {
				return nil, fmt.Errorf("more than one server is named %q: use the id from `gopilot server list`", ref)
			}
			found = &servers[i]
		}
	}
	if found != nil {
		return found, nil
	}
	if id, err := strconv.ParseInt(ref, 10, 64); err == nil {
		for i := range servers {
			if servers[i].ID == id {
				return &servers[i], nil
			}
		}
	}
	return nil, fmt.Errorf("no server named %q", ref)
}

func serverListCmd() *cobra.Command {
	return &cobra.Command{
		Use:   "list",
		Short: "List servers",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			c, err := clientFor(cmd)
			if err != nil {
				return err
			}
			servers, err := listServers(c)
			if err != nil {
				return err
			}
			fmt.Printf("%-4s %-20s %-16s %-10s %-8s\n", "ID", "NAME", "IP", "STATUS", "REGION")
			for _, s := range servers {
				fmt.Printf("%-4d %-20s %-16s %-10s %-8s\n", s.ID, s.Name, s.IP, s.Status, s.Region)
			}
			return nil
		},
	}
}

func serverAddCmd() *cobra.Command {
	var ip, name, key, user string
	var port int
	cmd := &cobra.Command{
		Use:   "add",
		Short: "Add an existing server over SSH and install the Agent",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			c, err := clientFor(cmd)
			if err != nil {
				return err
			}
			if name == "" {
				name = ip
			}
			body := map[string]any{"ip": ip, "name": name, "ssh_user": user, "ssh_port": port}
			if key != "" {
				pem, err := os.ReadFile(key) // #nosec G304 -- the user's own key file
				if err != nil {
					return fmt.Errorf("read SSH key: %w", err)
				}
				body["ssh_key"] = string(pem)
			} else {
				password, err := promptSecret("SSH password for " + user + "@" + ip + ": ")
				if err != nil {
					return err
				}
				body["password"] = password
			}
			var added serverInfo
			err = c.call(http.MethodPost, "/api/servers/existing", body, &added)
			var apiErr *apiError
			if errors.As(err, &apiErr) && apiErr.Code == "host_key_unverified" {
				ok, perr := confirm("The server's SSH host key is " + apiErr.Fingerprint + ".\nCompare it with the key shown on the server itself.")
				if perr != nil {
					return perr
				}
				if !ok {
					return errors.New("host key not confirmed; nothing was installed")
				}
				body["confirm_fingerprint"] = true
				err = c.call(http.MethodPost, "/api/servers/existing", body, &added)
			}
			if err != nil {
				return err
			}
			fmt.Printf("Added %s (id %d). The Agent is enrolling.\n", added.Name, added.ID)
			return nil
		},
	}
	cmd.Flags().StringVar(&ip, "ip", "", "Server IP (required)")
	cmd.Flags().StringVar(&name, "name", "", "Server name (default: the IP)")
	cmd.Flags().StringVar(&key, "key", "", "Path to an SSH private key (asks for a password if omitted)")
	cmd.Flags().StringVar(&user, "user", "root", "SSH user")
	cmd.Flags().IntVar(&port, "port", 22, "SSH port")
	_ = cmd.MarkFlagRequired("ip") // fails only if the flag does not exist
	return cmd
}

func serverUseCmd() *cobra.Command {
	return &cobra.Command{
		Use:   "use <name|id>",
		Short: "Set the default server for `server ssh`",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			c, err := clientFor(cmd)
			if err != nil {
				return err
			}
			srv, err := findServer(c, args[0])
			if err != nil {
				return err
			}
			cfg := loadConfig()
			cfg.CurrentServer = srv.Name
			if err := saveConfig(cfg); err != nil {
				return err
			}
			fmt.Println("Current server:", srv.Name)
			return nil
		},
	}
}

func serverSSHCmd() *cobra.Command {
	return &cobra.Command{
		Use:   "ssh [name|id]",
		Short: "Open an SSH session with your own SSH key",
		Args:  cobra.MaximumNArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			ref := loadConfig().CurrentServer
			if len(args) == 1 {
				ref = args[0]
			}
			if ref == "" {
				return errors.New("name a server, or choose one with `gopilot server use`")
			}
			c, err := clientFor(cmd)
			if err != nil {
				return err
			}
			srv, err := findServer(c, ref)
			if err != nil {
				return err
			}
			sshArgs := sshArguments(srv)
			run := exec.Command("ssh", sshArgs...) // #nosec G204 -- fixed binary; "--" stops option injection
			run.Stdin, run.Stdout, run.Stderr = os.Stdin, os.Stdout, os.Stderr
			return run.Run()
		},
	}
}

func sshArguments(srv *serverInfo) []string {
	port, user := srv.SSHPort, srv.SSHUser
	if port == 0 {
		port = 22
	}
	if user == "" {
		user = "root"
	}
	return []string{"-p", strconv.Itoa(port), "--", user + "@" + srv.IP}
}

func serverRemoveCmd() *cobra.Command {
	var confirmed string
	cmd := &cobra.Command{
		Use:   "remove <name|id>",
		Short: "Remove a server from GoPilot (requires --confirm YES)",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			if confirmed != "YES" {
				return errors.New("pass --confirm YES to remove the server")
			}
			c, err := clientFor(cmd)
			if err != nil {
				return err
			}
			srv, err := findServer(c, args[0])
			if err != nil {
				return err
			}
			path := "/api/servers/" + url.PathEscape(strconv.FormatInt(srv.ID, 10)) + "/delete"
			if err := c.call(http.MethodPost, path, map[string]string{"confirm": confirmed}, nil); err != nil {
				return err
			}
			fmt.Println("Removed", srv.Name)
			return nil
		},
	}
	cmd.Flags().StringVar(&confirmed, "confirm", "", "Type YES to confirm")
	return cmd
}
