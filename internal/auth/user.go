package auth

// user.go: the User model and DB operations.

import (
	"database/sql"
	"errors"
	"fmt"
	"time"
)

// Role constants.
const (
	RoleAdmin     = "admin"
	RoleDeveloper = "developer"
	RoleViewer    = "viewer"
)

// User is a registered GoPilot user.
type User struct {
	ID           int64
	Username     string
	PasswordHash string
	Role         string
	TOTPEnabled  bool
	CreatedAt    time.Time
}

// CreateUser inserts a new user. Used by registration and user-management.
func (s *Service) CreateUser(username, passwordHash, role string) (*User, error) {
	if role != RoleAdmin && role != RoleDeveloper && role != RoleViewer {
		return nil, fmt.Errorf("invalid role %q", role)
	}
	res, err := s.db.Exec(
		`INSERT INTO users (username, password_hash, password_salt, role, totp_enabled, created_at, updated_at)
		 VALUES (?, ?, '', ?, 0, ?, ?)`,
		username, passwordHash, role, time.Now(), time.Now(),
	)
	if err != nil {
		return nil, fmt.Errorf("create user: %w", err)
	}
	id, _ := res.LastInsertId()
	return &User{ID: id, Username: username, PasswordHash: passwordHash, Role: role, CreatedAt: time.Now()}, nil
}

// GetUserByUsername loads a user by username.
func (s *Service) GetUserByUsername(username string) (*User, error) {
	u := &User{}
	var totp int
	err := s.db.QueryRow(
		`SELECT id, username, password_hash, role, totp_enabled, created_at FROM users WHERE username = ?`,
		username,
	).Scan(&u.ID, &u.Username, &u.PasswordHash, &u.Role, &totp, &u.CreatedAt)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("get user: %w", err)
	}
	u.TOTPEnabled = totp != 0
	return u, nil
}

// GetUserByID loads a user by ID.
func (s *Service) GetUserByID(id int64) (*User, error) {
	u := &User{}
	var totp int
	err := s.db.QueryRow(
		`SELECT id, username, password_hash, role, totp_enabled, created_at FROM users WHERE id = ?`,
		id,
	).Scan(&u.ID, &u.Username, &u.PasswordHash, &u.Role, &totp, &u.CreatedAt)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("get user by id: %w", err)
	}
	u.TOTPEnabled = totp != 0
	return u, nil
}
