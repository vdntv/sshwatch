-- The collector owns the schema. The API opens the database read-only.
PRAGMA journal_mode=WAL;
PRAGMA synchronous=NORMAL;

-- Journal cursors deduplicate the overlap read after a restart.
CREATE TABLE IF NOT EXISTS events (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    cursor TEXT UNIQUE NOT NULL,
    ts INTEGER NOT NULL,
    source TEXT NOT NULL,
    target TEXT NOT NULL,
    outcome TEXT NOT NULL,
    severity TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS metadata(name TEXT PRIMARY KEY, value INTEGER);

CREATE TABLE IF NOT EXISTS bans(source TEXT, started INTEGER, ended INTEGER, restored INTEGER, PRIMARY KEY(source,started));

CREATE TABLE IF NOT EXISTS reputation(source TEXT PRIMARY KEY, score INTEGER, reports INTEGER, checked INTEGER);

-- Per-source counts allow privacy exclusions to remove past chart entries.
CREATE TABLE IF NOT EXISTS hours (
    hour INTEGER,
    source TEXT,
    severity TEXT,
    n INTEGER,
    PRIMARY KEY (hour, source, severity)
);

CREATE TRIGGER IF NOT EXISTS hour_insert AFTER INSERT ON events BEGIN
    INSERT INTO hours VALUES (NEW.ts / 3600 * 3600, NEW.source, NEW.severity, 1)
    ON CONFLICT(hour,source,severity) DO UPDATE SET n=n+1;
END;

CREATE TRIGGER IF NOT EXISTS hour_delete AFTER DELETE ON events BEGIN
    UPDATE hours SET n = n - 1
    WHERE hour = OLD.ts / 3600 * 3600 AND source = OLD.source AND severity = OLD.severity;
    DELETE FROM hours
    WHERE hour = OLD.ts / 3600 * 3600 AND source = OLD.source AND severity = OLD.severity AND n <= 0;
END;

CREATE TABLE IF NOT EXISTS protected(digest BLOB PRIMARY KEY);

CREATE INDEX IF NOT EXISTS timeline ON events(ts);
CREATE INDEX IF NOT EXISTS history ON events(source,ts);

-- One row holds the heartbeat, active detection settings and resume time.
CREATE TABLE IF NOT EXISTS state (
    id INTEGER PRIMARY KEY,
    heartbeat INTEGER,
    seconds INTEGER,
    high INTEGER,
    critical INTEGER,
    checkpoint TEXT
);

-- These rows describe the reader itself. Do not infer missing log entries from quiet SSH traffic.
CREATE TABLE IF NOT EXISTS reader_minutes (
    minute INTEGER PRIMARY KEY,
    polls INTEGER NOT NULL DEFAULT 0,
    ingested INTEGER NOT NULL DEFAULT 0
);

CREATE TABLE IF NOT EXISTS reader_gaps (
    last_heartbeat INTEGER PRIMARY KEY,
    resumed INTEGER NOT NULL
);
