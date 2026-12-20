-- 000004_deploy.down.sql

DROP INDEX IF EXISTS idx_deployments_status;
DROP INDEX IF EXISTS idx_deployments_project_id;
DROP TABLE IF EXISTS deployments;

DROP INDEX IF EXISTS idx_projects_server_name;
DROP INDEX IF EXISTS idx_projects_name;
DROP INDEX IF EXISTS idx_projects_server_id;
DROP TABLE IF EXISTS projects;
