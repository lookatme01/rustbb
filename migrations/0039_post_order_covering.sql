-- Thread pages skip earlier posts by walking (tid, dateline, pid). Carrying visible and uid in
-- the index lets that walk run as an index-only scan instead of visiting each skipped row.
-- Migrations run in a transaction; on a large board, build posts_tid_dateline_new beforehand
-- with CREATE INDEX CONCURRENTLY and IF NOT EXISTS skips it here.
CREATE INDEX IF NOT EXISTS posts_tid_dateline_new ON posts (tid, dateline, pid) INCLUDE (visible, uid);
DROP INDEX posts_tid_dateline;
ALTER INDEX posts_tid_dateline_new RENAME TO posts_tid_dateline;
