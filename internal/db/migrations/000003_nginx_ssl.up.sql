-- 000003_nginx_ssl.up.sql
-- Nginx sites and SSL certificates (M3).
-- See docs/DATA_MODEL.md sections 2.12 and 2.13.

CREATE TABLE sites (
    id            INTEGER PRIMARY KEY AUTOINCREMENT,
    server_id     INTEGER NOT NULL,
    domain        TEXT NOT NULL,
    root          TEXT NOT NULL,
    template      TEXT NOT NULL,
    config_path   TEXT NOT NULL,
    ssl_enabled   INTEGER NOT NULL DEFAULT 0,
    ssl_cert_id   INTEGER,
    status        TEXT NOT NULL DEFAULT 'active',
    created_at    DATETIME,
    updated_at    DATETIME,
    FOREIGN KEY (server_id) REFERENCES servers(id) ON DELETE CASCADE,
    FOREIGN KEY (ssl_cert_id) REFERENCES ssl_certificates(id) ON DELETE SET NULL
);
CREATE INDEX idx_sites_server_id ON sites(server_id);
CREATE INDEX idx_sites_domain ON sites(domain);
CREATE UNIQUE INDEX idx_sites_server_domain ON sites(server_id, domain);

CREATE TABLE ssl_certificates (
    id              INTEGER PRIMARY KEY AUTOINCREMENT,
    server_id       INTEGER NOT NULL,
    domain          TEXT NOT NULL,
    provider        TEXT NOT NULL DEFAULT 'letsencrypt',
    cert_path       TEXT,
    key_path        TEXT,
    chain_path      TEXT,
    expires_at      DATETIME,
    auto_renew      INTEGER NOT NULL DEFAULT 1,
    last_renewed_at DATETIME,
    created_at      DATETIME,
    FOREIGN KEY (server_id) REFERENCES servers(id) ON DELETE CASCADE
);
CREATE INDEX idx_ssl_certs_expires_at ON ssl_certificates(expires_at);
CREATE INDEX idx_ssl_certs_server_domain ON ssl_certificates(server_id, domain);
