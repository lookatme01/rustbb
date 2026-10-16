-- Optional AI moderation stage. Additive only; does nothing until enabled in settings.
ALTER TABLE automod_actions ADD COLUMN source TEXT NOT NULL DEFAULT 'rules';
ALTER TABLE automod_actions DROP CONSTRAINT automod_actions_status_check;
ALTER TABLE automod_actions ADD CONSTRAINT automod_actions_status_check
    CHECK (status IN ('observed','quarantined','undone','flagged'));
CREATE TABLE automod_ai_queue (
    pid INT PRIMARY KEY REFERENCES posts(pid) ON DELETE CASCADE,
    queued_at BIGINT NOT NULL,
    attempts INT NOT NULL DEFAULT 0
);
CREATE INDEX automod_ai_queue_order ON automod_ai_queue (queued_at, pid);
CREATE TABLE automod_ai_usage (
    day DATE PRIMARY KEY,
    calls INT NOT NULL DEFAULT 0
);
CREATE FUNCTION rbb_automod_ai_enqueue() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    INSERT INTO automod_ai_queue (pid, queued_at) VALUES (NEW.pid, EXTRACT(EPOCH FROM NOW())::bigint)
    ON CONFLICT (pid) DO UPDATE SET queued_at = EXCLUDED.queued_at, attempts = 0;
    RETURN NEW;
END $$;
CREATE TRIGGER automod_ai_post_insert AFTER INSERT ON posts FOR EACH ROW EXECUTE FUNCTION rbb_automod_ai_enqueue();
CREATE TRIGGER automod_ai_post_edit AFTER UPDATE ON posts FOR EACH ROW
WHEN (OLD.subject IS DISTINCT FROM NEW.subject OR OLD.message IS DISTINCT FROM NEW.message)
EXECUTE FUNCTION rbb_automod_ai_enqueue();
INSERT INTO tasks (key, title, description, interval_secs)
VALUES ('automod_ai', 'AI-assisted moderation', 'Classify new and edited posts with the optional decision model; does nothing unless enabled in settings.', 30);
