-- Agent-local state uses named slots such as shutdown and routing-month.
CREATE TABLE host_state (
    id TEXT NOT NULL,
    resource BLOB NOT NULL DEFAULT x'' CHECK(length(resource) IN (0,16)),
    body BLOB NOT NULL,
    PRIMARY KEY(id,resource)
) STRICT;

CREATE TABLE clock (
    disputed INTEGER NOT NULL
) STRICT;
INSERT INTO clock(disputed) VALUES(0);

CREATE TABLE receipts (
    id BLOB CHECK(length(id)=16) PRIMARY KEY,
    kind TEXT NOT NULL,
    target ANY CHECK(typeof(target)='text' OR length(target)=16 AND typeof(target)='blob') NOT NULL,
    generation INTEGER NOT NULL,
    result TEXT NOT NULL
) STRICT, WITHOUT ROWID;

CREATE TABLE target (
    id INTEGER PRIMARY KEY CHECK(id=1),
    revision INTEGER NOT NULL,
    applied INTEGER NOT NULL,
    snapshot BLOB NOT NULL,
    checksum BLOB NOT NULL,
    diagnostics TEXT NOT NULL DEFAULT ''
) STRICT;

-- A live generation may still need cleanup after the target has changed.
-- Only owners subject to a global limit participate in monthly totals.
CREATE TABLE target_members (
    id BLOB CHECK(length(id)=16) PRIMARY KEY,
    owner BLOB CHECK(length(owner)=16)
) STRICT, WITHOUT ROWID;
CREATE INDEX target_owners ON target_members(owner) WHERE owner IS NOT NULL;

CREATE TABLE local (
    id BLOB CHECK(length(id)=16) PRIMARY KEY,
    generation INTEGER NOT NULL,
    config BLOB NOT NULL,
    denied INTEGER NOT NULL DEFAULT 1,
    kind TEXT NOT NULL,
    disabled INTEGER NOT NULL,
    key_generation INTEGER NOT NULL,
    kernel_awg INTEGER NOT NULL,
    previous_exit INTEGER NOT NULL
) STRICT;

CREATE TABLE certificates (
    issuer BLOB CHECK(length(issuer)=16) NOT NULL,
    subject ANY CHECK(typeof(subject)='text' OR length(subject)=16 AND typeof(subject)='blob') NOT NULL,
    generation INTEGER NOT NULL,
    der BLOB NOT NULL,
    revoked INTEGER,
    PRIMARY KEY(issuer,subject,generation)
) STRICT;

CREATE TABLE lifecycle (
    id BLOB CHECK(length(id)=16) PRIMARY KEY,
    state BLOB NOT NULL
) STRICT;

-- A counter source is either a UUID or a generation-qualified email.
CREATE TABLE samples (
    id ANY CHECK(typeof(id)='text' OR length(id)=16 AND typeof(id)='blob') PRIMARY KEY,
    rx INTEGER NOT NULL DEFAULT 0,
    tx INTEGER NOT NULL DEFAULT 0,
    observed INTEGER NOT NULL,
    uncertain INTEGER NOT NULL DEFAULT 0,
    owner BLOB CHECK(length(owner)=16) NOT NULL,
    missing INTEGER NOT NULL DEFAULT 0,
    epoch INTEGER NOT NULL DEFAULT 0,
    started TEXT NOT NULL
) STRICT, WITHOUT ROWID;

CREATE TABLE outgoing (
    owner BLOB CHECK(length(owner)=16) NOT NULL,
    month TEXT NOT NULL,
    seq INTEGER NOT NULL DEFAULT 0,
    acked INTEGER NOT NULL DEFAULT 0,
    PRIMARY KEY(owner,month)
) STRICT, WITHOUT ROWID;

CREATE TABLE usage (
    id BLOB CHECK(length(id)=16) NOT NULL,
    owner BLOB CHECK(length(owner)=16) NOT NULL,
    month TEXT NOT NULL,
    rx INTEGER NOT NULL DEFAULT 0,
    tx INTEGER NOT NULL DEFAULT 0,
    PRIMARY KEY(id,month)
) STRICT, WITHOUT ROWID;

CREATE INDEX monthly ON usage(owner,month);

-- Scope identifies the key purpose. The issuer and subject are separate from it.
CREATE TABLE issued (
    id ANY CHECK(typeof(id)='text' OR length(id)=16 AND typeof(id)='blob') NOT NULL,
    scope TEXT NOT NULL,
    issuer BLOB NOT NULL CHECK(length(issuer) IN (0,16)),
    generation INTEGER NOT NULL,
    PRIMARY KEY(id,scope,issuer)
) STRICT, WITHOUT ROWID;

CREATE TABLE secrets (
    id ANY CHECK(typeof(id)='text' OR length(id)=16 AND typeof(id)='blob') NOT NULL,
    scope TEXT NOT NULL,
    issuer BLOB NOT NULL CHECK(length(issuer) IN (0,16)),
    generation INTEGER NOT NULL,
    ciphertext BLOB NOT NULL,
    PRIMARY KEY(id,scope,issuer)
) STRICT;

CREATE TRIGGER record_key BEFORE INSERT ON secrets BEGIN
 SELECT CASE WHEN EXISTS(SELECT 1 FROM issued WHERE id=NEW.id AND scope=NEW.scope AND issuer=NEW.issuer AND generation>=NEW.generation) THEN RAISE(ABORT,'key generation already issued') END;
 INSERT OR REPLACE INTO issued(id,scope,issuer,generation) VALUES(NEW.id,NEW.scope,NEW.issuer,NEW.generation);
END;

CREATE TABLE route_sections (
    hash BLOB PRIMARY KEY CHECK(length(hash)=32),
    body BLOB NOT NULL
) STRICT;
