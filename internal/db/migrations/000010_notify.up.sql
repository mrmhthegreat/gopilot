-- 000010_notify.up.sql
-- Email notification queue for the GoPilot notifier (G20).
-- The Service writes rows here for an async worker to drain via SMTP, so a
-- slow / unreachable SMTP server cannot block the deploy pipeline.

CREATE TABLE email_queue (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    recipient   TEXT NOT NULL,
    subject     TEXT NOT NULL,
    body        TEXT NOT NULL,
    status      TEXT NOT NULL DEFAULT 'pending',  -- pending | sent | failed
    attempts    INTEGER NOT NULL DEFAULT 0,
    last_error  TEXT,
    created_at  INTEGER NOT NULL,
    sent_at     INTEGER
);
CREATE INDEX idx_email_queue_status ON email_queue(status);
CREATE INDEX idx_email_queue_created_at ON email_queue(created_at);
