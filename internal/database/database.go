// Package database implements the database manager .
//
// 1-click install MySQL/PostgreSQL/MongoDB/Redis (bind to localhost or
// internal network), create DB + user limited to that DB, backups.
package database

import (
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"time"
)

const (
	TypeMySQL    = "mysql"
	TypePostgres = "postgres"
	TypeMongo    = "mongodb"
	TypeRedis    = "redis"
)

var ValidTypes = map[string]bool{TypeMySQL: true, TypePostgres: true, TypeMongo: true, TypeRedis: true}

var dbNameRegex = regexp.MustCompile(`^[a-z_][a-z0-9_]{0,62}$`)

// Database is an installed DB server.
type Database struct {
	ID        int64     `json:"id"`
	ServerID  int64     `json:"server_id"`
	Type      string    `json:"type"`
	Version   string    `json:"version,omitempty"`
	Port      int       `json:"port"`
	Bind      string    `json:"bind"`
	Status    string    `json:"status"`
	CreatedAt time.Time `json:"created_at"`
}

// Instance is a per-project database + user.
type Instance struct {
	ID         int64  `json:"id"`
	DatabaseID int64  `json:"database_id"`
	ProjectID  *int64 `json:"project_id,omitempty"`
	Name       string `json:"name"`
	Username   string `json:"username"`
	// Password is the one-time generated DB password returned by the agent
	// on creation (never persisted in the clear; callers should move it to
	// the vault). Empty on list/re-read operations.
	Password  string    `json:"password,omitempty"`
	CreatedAt time.Time `json:"created_at"`
}

type CommandSender interface {
	SendCommand(serverID int64, action string, params map[string]any) (string, error)
}

type Service struct {
	db    *sql.DB
	agent CommandSender
}

func NewService(db *sql.DB, agent CommandSender) *Service {
	return &Service{db: db, agent: agent}
}

// Install installs a DB server on the server via the Agent.
func (s *Service) Install(serverID int64, dbType, version, bind string) (*Database, error) {
	if !ValidTypes[dbType] {
		return nil, fmt.Errorf("invalid db type %q", dbType)
	}
	if bind != "localhost" && bind != "internal" {
		return nil, fmt.Errorf("bind must be localhost or internal")
	}
	port := defaultPort(dbType)
	_, err := s.agent.SendCommand(serverID, "db.install", map[string]any{
		"type": dbType, "version": version, "port": port, "bind": bind,
	})
	if err != nil {
		return nil, fmt.Errorf("db.install: %w", err)
	}
	now := time.Now()
	res, err := s.db.Exec(
		`INSERT INTO databases (server_id, type, version, port, bind, status, created_at) VALUES (?, ?, ?, ?, ?, 'running', ?)`,
		serverID, dbType, version, port, bind, now,
	)
	if err != nil {
		return nil, err
	}
	id, _ := res.LastInsertId()
	return &Database{ID: id, ServerID: serverID, Type: dbType, Version: version, Port: port, Bind: bind, Status: "running", CreatedAt: now}, nil
}

// CreateInstance creates a per-project DB + user. HONESTY FIX: only
// PostgreSQL is implemented — the old code sent "type": "auto" to the
// agent, whose non-postgres branch then fabricated a success ("db created")
// without creating anything. The real engine type is now looked up and
// passed, and anything but PostgreSQL fails here with a clear error.
func (s *Service) CreateInstance(dbID int64, name string, projectID *int64) (*Instance, error) {
	if !dbNameRegex.MatchString(name) {
		return nil, fmt.Errorf("invalid db name %q", name)
	}
	var (
		serverID int64
		dbType   string
	)
	err := s.db.QueryRow(`SELECT server_id, type FROM databases WHERE id = ?`, dbID).Scan(&serverID, &dbType)
	if err != nil {
		return nil, fmt.Errorf("db not found: %w", err)
	}
	if dbType != TypePostgres {
		return nil, fmt.Errorf("db.create is only implemented for PostgreSQL; %q instances cannot be created yet (no fake success)", dbType)
	}
	respJSON, err := s.agent.SendCommand(serverID, "db.create", map[string]any{
		"type": dbType, "name": name, "username": name,
	})
	if err != nil {
		return nil, err
	}
	// The agent returns the generated password once; surface it to the caller
	// (the API layer forwards it to the client so it can be stored in the
	// project vault). Not persisted here.
	var res struct {
		Password string `json:"password"`
	}
	_ = json.Unmarshal([]byte(respJSON), &res)
	now := time.Now()
	res2, err := s.db.Exec(
		`INSERT INTO database_instances (database_id, project_id, name, username, password_vault_id, created_at) VALUES (?, ?, ?, ?, 0, ?)`,
		dbID, projectID, name, name, now,
	)
	if err != nil {
		return nil, err
	}
	id, _ := res2.LastInsertId()
	return &Instance{ID: id, DatabaseID: dbID, ProjectID: projectID, Name: name, Username: name, CreatedAt: now, Password: res.Password}, nil
}

// List returns all DB servers for a server.
func (s *Service) List(serverID int64) ([]Database, error) {
	rows, err := s.db.Query(`SELECT id, server_id, type, version, port, bind, status, created_at FROM databases WHERE server_id = ?`, serverID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Database
	for rows.Next() {
		var d Database
		if err := rows.Scan(&d.ID, &d.ServerID, &d.Type, &d.Version, &d.Port, &d.Bind, &d.Status, &d.CreatedAt); err != nil {
			return nil, err
		}
		out = append(out, d)
	}
	return out, nil
}

// Delete removes a DB SERVER record. HONESTY FIX: the agent's db.drop only
// implements PostgreSQL per-database drops; a whole-server removal is
// deliberately NOT performed (uninstalling packages is an operator job).
// This now returns an explicit error telling the operator exactly that —
// previously the master deleted its bookkeeping row while the agent
// returned "not yet implemented", leaving the UI showing success over a
// database that still existed.
func (s *Service) Delete(id int64, confirm string) error {
	var d Database
	err := s.db.QueryRow(`SELECT id, server_id, type FROM databases WHERE id = ?`, id).Scan(&d.ID, &d.ServerID, &d.Type)
	if errors.Is(err, sql.ErrNoRows) {
		return errors.New("db not found")
	}
	if confirm != d.Type && confirm != "YES" {
		return errors.New("confirmation does not match db type")
	}
	return fmt.Errorf("dropping a DB server is not implemented: remove the packages manually on the server, then re-run with forget=true if you want the record removed (the agent's db.drop only supports dropping individual PostgreSQL databases)")
}

// Forget removes ONLY the master's bookkeeping row for a DB server that the
// operator has already removed by hand. Requires explicit forget=true plus
// the normal confirmation, and is explicit about doing nothing on the server.
func (s *Service) Forget(id int64, confirm, forget string) error {
	if forget != "true" {
		return errors.New("pass forget=true to remove the record without touching the server")
	}
	var d Database
	err := s.db.QueryRow(`SELECT id, server_id, type FROM databases WHERE id = ?`, id).Scan(&d.ID, &d.ServerID, &d.Type)
	if errors.Is(err, sql.ErrNoRows) {
		return errors.New("db not found")
	}
	if confirm != d.Type && confirm != "YES" {
		return errors.New("confirmation does not match db type")
	}
	// Remove the record (instances cascade).
	_, err = s.db.Exec(`DELETE FROM databases WHERE id = ?`, id)
	return err
}

// DeleteInstance drops an individual PostgreSQL database + user via the
// agent (real DROP DATABASE / DROP USER) and removes the instance row on
// success. Non-postgres engines return an explicit not-implemented error.
func (s *Service) DeleteInstance(dbID, instanceID int64, confirm string) error {
	var (
		dbType   string
		serverID int64
		name     string
		username string
	)
	err := s.db.QueryRow(
		`SELECT d.type, d.server_id, i.name, i.username FROM database_instances i JOIN databases d ON d.id = i.database_id WHERE i.id = ? AND i.database_id = ?`,
		instanceID, dbID,
	).Scan(&dbType, &serverID, &name, &username)
	if errors.Is(err, sql.ErrNoRows) {
		return errors.New("instance not found")
	}
	if err != nil {
		return err
	}
	if dbType != TypePostgres {
		return fmt.Errorf("db.drop is only implemented for PostgreSQL; %q instances cannot be dropped yet (no fake success)", dbType)
	}
	if _, err := s.agent.SendCommand(serverID, "db.drop", map[string]any{
		"type": dbType, "name": name, "username": username, "confirm": confirm,
	}); err != nil {
		return err
	}
	_, err = s.db.Exec(`DELETE FROM database_instances WHERE id = ?`, instanceID)
	return err
}

// ListInstances returns the per-project databases of a DB server.
func (s *Service) ListInstances(dbID int64) ([]Instance, error) {
	rows, err := s.db.Query(
		`SELECT id, database_id, project_id, name, username, created_at FROM database_instances WHERE database_id = ? ORDER BY created_at`,
		dbID,
	)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Instance
	for rows.Next() {
		var i Instance
		var pid sql.NullInt64
		if err := rows.Scan(&i.ID, &i.DatabaseID, &pid, &i.Name, &i.Username, &i.CreatedAt); err != nil {
			return nil, err
		}
		if pid.Valid {
			p := pid.Int64
			i.ProjectID = &p
		}
		out = append(out, i)
	}
	return out, nil
}

func defaultPort(t string) int {
	switch t {
	case TypeMySQL:
		return 3306
	case TypePostgres:
		return 5432
	case TypeMongo:
		return 27017
	case TypeRedis:
		return 6379
	}
	return 0
}
