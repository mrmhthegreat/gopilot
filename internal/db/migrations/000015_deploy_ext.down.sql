-- 000015_deploy_ext.down.sql

DROP TABLE deploy_keys;
DROP TABLE project_env;
ALTER TABLE projects DROP COLUMN branch;
ALTER TABLE projects DROP COLUMN start_command;
