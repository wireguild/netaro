-- netaro:core
CREATE TABLE IF NOT EXISTS netaro_schema (
    id INTEGER PRIMARY KEY CHECK(id=1), version INTEGER NOT NULL
) STRICT;

CREATE TABLE IF NOT EXISTS documents (
    name TEXT PRIMARY KEY,
    value BLOB NOT NULL
) STRICT;

CREATE TABLE IF NOT EXISTS runtime_state (
    name TEXT PRIMARY KEY,
    value BLOB NOT NULL,
    modified INTEGER NOT NULL
) STRICT;

CREATE TABLE IF NOT EXISTS client_limits (
    client_key TEXT PRIMARY KEY, rule BLOB NOT NULL
) STRICT, WITHOUT ROWID;

CREATE TABLE IF NOT EXISTS panel_revision (
    id INTEGER PRIMARY KEY CHECK(id=1), version INTEGER NOT NULL, split INTEGER NOT NULL
) STRICT;
INSERT OR IGNORE INTO panel_revision VALUES(1,1,0);

CREATE TRIGGER IF NOT EXISTS panel_document_insert AFTER INSERT ON documents
WHEN NEW.name='panel/state' BEGIN
    UPDATE panel_revision SET version=version+1, split=0 WHERE id=1;
    DELETE FROM client_limits;
END;

CREATE TRIGGER IF NOT EXISTS panel_limit_insert AFTER INSERT ON client_limits
WHEN (SELECT split FROM panel_revision WHERE id=1)=1 BEGIN
    UPDATE panel_revision SET version=version+1 WHERE id=1;
END;

CREATE TRIGGER IF NOT EXISTS panel_document_update AFTER UPDATE ON documents
WHEN NEW.name='panel/state' BEGIN
    UPDATE panel_revision SET version=version+1, split=0 WHERE id=1;
    DELETE FROM client_limits;
END;

CREATE TRIGGER IF NOT EXISTS panel_limit_update AFTER UPDATE ON client_limits
WHEN (SELECT split FROM panel_revision WHERE id=1)=1 BEGIN
    UPDATE panel_revision SET version=version+1 WHERE id=1;
END;

CREATE TRIGGER IF NOT EXISTS panel_document_delete AFTER DELETE ON documents
WHEN OLD.name='panel/state' BEGIN
    UPDATE panel_revision SET version=version+1, split=0 WHERE id=1;
    DELETE FROM client_limits;
END;

CREATE TRIGGER IF NOT EXISTS panel_limit_delete AFTER DELETE ON client_limits
WHEN (SELECT split FROM panel_revision WHERE id=1)=1 BEGIN
    UPDATE panel_revision SET version=version+1 WHERE id=1;
END;

-- netaro:settings-update
-- SaveSettings reserves split=2 only inside its transaction. All other
-- document updates, including external imports, still invalidate the rows.
DROP TRIGGER IF EXISTS panel_document_update;
CREATE TRIGGER panel_document_update AFTER UPDATE ON documents
WHEN NEW.name='panel/state' AND (SELECT split FROM panel_revision WHERE id=1)<>2 BEGIN
    UPDATE panel_revision SET version=version+1, split=0 WHERE id=1;
    DELETE FROM client_limits;
END;

-- netaro:cluster
-- Keep the master change token in sync even for external writers.
CREATE TABLE IF NOT EXISTS cluster_master_change (
    id INTEGER PRIMARY KEY CHECK(id=1), token BLOB NOT NULL
) STRICT;
INSERT OR IGNORE INTO cluster_master_change VALUES(1, randomblob(16));

CREATE TRIGGER IF NOT EXISTS cluster_master_insert AFTER INSERT ON documents
WHEN NEW.name = 'cluster/master' BEGIN
    UPDATE cluster_master_change SET token=randomblob(16) WHERE id=1;
END;

CREATE TRIGGER IF NOT EXISTS cluster_master_update AFTER UPDATE ON documents
WHEN NEW.name = 'cluster/master' BEGIN
    UPDATE cluster_master_change SET token=randomblob(16) WHERE id=1;
END;

CREATE TABLE IF NOT EXISTS cluster_operation_archive (
    node TEXT NOT NULL,
    id TEXT NOT NULL,
    revision INTEGER NOT NULL,
    session TEXT NOT NULL,
    request_key TEXT,
    status INTEGER NOT NULL,
    entry BLOB NOT NULL,
    PRIMARY KEY (node, id),
    UNIQUE (node, session, request_key)
) STRICT;

-- Match the partial index predicate in ArchiveFailures.
CREATE INDEX IF NOT EXISTS cluster_operation_failures
    ON cluster_operation_archive (node, revision DESC, id) WHERE status>=400;

CREATE TABLE IF NOT EXISTS cluster_replica (
    cluster TEXT PRIMARY KEY, epoch INTEGER NOT NULL, version INTEGER NOT NULL, ciphertext BLOB NOT NULL
) STRICT;

-- netaro:dns
CREATE TABLE IF NOT EXISTS dns_queries (
    id INTEGER PRIMARY KEY,
    at_ms INTEGER NOT NULL,
    client TEXT NOT NULL,
    domain TEXT NOT NULL,
    type TEXT NOT NULL,
    transport TEXT NOT NULL,
    response TEXT NOT NULL,
    duration_us INTEGER NOT NULL,
    cached INTEGER NOT NULL,
    blocked INTEGER NOT NULL
) STRICT;

-- netaro:exit
CREATE TABLE IF NOT EXISTS exit_metrics (
    exit_id TEXT NOT NULL, tier INTEGER NOT NULL, at_ms INTEGER NOT NULL, observed_ms INTEGER NOT NULL,
    ms4 INTEGER NOT NULL, in4 INTEGER NOT NULL, out4 INTEGER NOT NULL, packets_in4 INTEGER NOT NULL, packets_out4 INTEGER NOT NULL,
    ms6 INTEGER NOT NULL, in6 INTEGER NOT NULL, out6 INTEGER NOT NULL, packets_in6 INTEGER NOT NULL, packets_out6 INTEGER NOT NULL,
    state TEXT NOT NULL, latency_ms REAL, latency_at_ms INTEGER, handshake_at INTEGER, udp_ok INTEGER,
    probe_ok INTEGER, probe_at_ms INTEGER,
    PRIMARY KEY (exit_id, tier, at_ms)
) STRICT, WITHOUT ROWID;

CREATE INDEX IF NOT EXISTS exit_metrics_retention ON exit_metrics (tier, at_ms);

CREATE TABLE IF NOT EXISTS exit_slots (slot INTEGER PRIMARY KEY) STRICT;

-- netaro:exit-slots
WITH RECURSIVE seq(n) AS (
    SELECT 0 UNION ALL SELECT n+1 FROM seq WHERE n < ?
)
INSERT OR IGNORE INTO exit_slots SELECT n FROM seq;

-- netaro:sessions
CREATE TABLE IF NOT EXISTS auth_bound_sessions (
    digest TEXT PRIMARY KEY,
    expires INTEGER NOT NULL,
    public_key BLOB NOT NULL CHECK (length(public_key) = 32),
    client TEXT NOT NULL DEFAULT '{}'
) STRICT;

-- netaro:session-cleanup
-- Remove obsolete unbound sessions. Preserve all bound sessions.
DROP TABLE IF EXISTS auth_sessions;
DELETE FROM documents WHERE name = 'auth/session';

-- netaro:session-client
ALTER TABLE auth_bound_sessions ADD COLUMN client TEXT NOT NULL DEFAULT '{}';

-- netaro:learned-addresses
CREATE TABLE IF NOT EXISTS learned_addresses (
    name TEXT NOT NULL, address TEXT NOT NULL, expires INTEGER NOT NULL,
    PRIMARY KEY(name,address)
) STRICT, WITHOUT ROWID;
CREATE INDEX IF NOT EXISTS learned_expiry ON learned_addresses(name,expires);
CREATE TRIGGER IF NOT EXISTS learned_delete AFTER DELETE ON runtime_state BEGIN
    DELETE FROM learned_addresses WHERE name=OLD.name;
END;
CREATE TRIGGER IF NOT EXISTS learned_replace AFTER UPDATE OF value ON runtime_state BEGIN
    DELETE FROM learned_addresses WHERE name=OLD.name;
END;
