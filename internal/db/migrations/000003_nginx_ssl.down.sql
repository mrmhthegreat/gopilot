-- 000003_nginx_ssl.down.sql

DROP INDEX IF EXISTS idx_ssl_certs_server_domain;
DROP INDEX IF EXISTS idx_ssl_certs_expires_at;
DROP TABLE IF EXISTS ssl_certificates;

DROP INDEX IF EXISTS idx_sites_server_domain;
DROP INDEX IF EXISTS idx_sites_domain;
DROP INDEX IF EXISTS idx_sites_server_id;
DROP TABLE IF EXISTS sites;
