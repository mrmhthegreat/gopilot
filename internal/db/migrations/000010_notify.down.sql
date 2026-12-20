-- 000010_notify.down.sql
-- Reverses 000010: drops the email notification queue.

DROP TABLE IF EXISTS email_queue;
