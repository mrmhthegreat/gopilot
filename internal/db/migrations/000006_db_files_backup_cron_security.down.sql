-- 000006_db_files_backup_cron_security.down.sql
DROP TABLE IF EXISTS security_settings;
DROP TABLE IF EXISTS cron_jobs;
DROP TABLE IF EXISTS backup_files;
DROP TABLE IF EXISTS backups;
DROP TABLE IF EXISTS database_instances;
DROP TABLE IF EXISTS databases;
