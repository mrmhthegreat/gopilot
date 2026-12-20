// seed is the e2e-harness helper: it inserts a server row + a one-time
// agent enrollment token straight into the master's SQLite DB (the normal
// path is the SSH bootstrapper, which a CI runner cannot use), and it can
// wait for the enrolled agent to come online.
//
// Usage:
//
//	go run ./tests/e2e/seed -dsn file:/path/to/gopilot.db -name e2e-server
//	  -> prints {"server_id":N,"token":"...","uuid":"..."} (server row +
//	     enrollment token for the agent)
//
//	go run ./tests/e2e/seed -dsn ... -wait-online -server-id N -timeout 60s
//	  -> exits 0 once servers.status = online, 1 on timeout
package main

import (
	"crypto/rand"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"time"

	_ "modernc.org/sqlite"
)

func main() {
	dsn := flag.String("dsn", "", "SQLite DSN of the master DB")
	name := flag.String("name", "", "server name (create mode)")
	waitOnline := flag.Bool("wait-online", false, "wait until the server row is online")
	serverID := flag.Int64("server-id", 0, "server id (wait mode)")
	timeout := flag.Duration("timeout", 60*time.Second, "wait timeout")
	flag.Parse()

	if *dsn == "" {
		fmt.Fprintln(os.Stderr, "-dsn is required")
		os.Exit(2)
	}
	db, err := sql.Open("sqlite", *dsn)
	if err != nil {
		fmt.Fprintln(os.Stderr, "open:", err)
		os.Exit(1)
	}
	defer db.Close()

	switch {
	case *waitOnline:
		if *serverID <= 0 {
			fmt.Fprintln(os.Stderr, "-server-id is required with -wait-online")
			os.Exit(2)
		}
		deadline := time.Now().Add(*timeout)
		for time.Now().Before(deadline) {
			var status string
			err := db.QueryRow(`SELECT status FROM servers WHERE id = ?`, *serverID).Scan(&status)
			if err == nil && status == "online" {
				fmt.Println(`{"online":true}`)
				return
			}
			time.Sleep(500 * time.Millisecond)
		}
		fmt.Fprintln(os.Stderr, "timeout waiting for the agent to come online")
		os.Exit(1)

	case *name != "":
		// Create the server row + the enrollment token.
		raw := make([]byte, 32)
		if _, err := rand.Read(raw); err != nil {
			fmt.Fprintln(os.Stderr, "rand:", err)
			os.Exit(1)
		}
		token := hex.EncodeToString(raw)
		sum := sha256.Sum256([]byte(token))
		tokenHash := hex.EncodeToString(sum[:])

		var uuid string
		if err := db.QueryRow(`INSERT INTO servers (uuid, name, ip, ssh_port, ssh_user, status, created_at, updated_at)
			VALUES (?, ?, '127.0.0.1', 22, 'root', 'pending', ?, ?) RETURNING uuid`,
			"uuid-e2e-"+hex.EncodeToString(raw[:8]), *name, time.Now(), time.Now(),
		).Scan(&uuid); err != nil {
			fmt.Fprintln(os.Stderr, "insert server:", err)
			os.Exit(1)
		}
		var id int64
		if err := db.QueryRow(`SELECT id FROM servers WHERE uuid = ?`, uuid).Scan(&id); err != nil {
			fmt.Fprintln(os.Stderr, "lookup id:", err)
			os.Exit(1)
		}
		if _, err := db.Exec(`INSERT INTO agent_enrollments (server_id, token_hash, expires_at, used, created_at)
			VALUES (?, ?, ?, 0, ?)`,
			id, tokenHash, time.Now().Add(15*time.Minute), time.Now(),
		); err != nil {
			fmt.Fprintln(os.Stderr, "insert enrollment:", err)
			os.Exit(1)
		}
		out, _ := json.Marshal(map[string]any{
			"server_id": id,
			"token":     token,
			"uuid":      uuid,
		})
		fmt.Println(string(out))

	default:
		fmt.Fprintln(os.Stderr, "use -name <server> or -wait-online -server-id N")
		os.Exit(2)
	}
}
