-- Entity keys are UUIDv7s. Operational targets can also hold a version,
-- a counter source, an address or another non-entity event value.
CREATE TABLE host_state (
    id BLOB CHECK(length(id)=16) PRIMARY KEY,
    body BLOB NOT NULL
) STRICT;

CREATE TABLE jobs (
    id BLOB CHECK(length(id)=16) PRIMARY KEY,
    gateway BLOB CHECK(length(gateway)=16) NOT NULL,
    kind TEXT NOT NULL,
    target ANY CHECK(typeof(target)='text' OR length(target)=16 AND typeof(target)='blob') NOT NULL,
    generation INTEGER NOT NULL,
    result TEXT NOT NULL
) STRICT;

CREATE TABLE exclusions (
    gateway BLOB CHECK(length(gateway)=16) PRIMARY KEY,
    at INTEGER NOT NULL,
    confirmed INTEGER NOT NULL
) STRICT, WITHOUT ROWID;

CREATE TABLE gateways (
    id BLOB CHECK(length(id)=16) PRIMARY KEY,
    token BLOB UNIQUE,
    expires INTEGER NOT NULL,
    peer BLOB UNIQUE,
    epoch INTEGER NOT NULL DEFAULT 1,
    seen INTEGER,
    revision INTEGER NOT NULL DEFAULT 0,
    capabilities BLOB,
    report BLOB
) STRICT;

CREATE TABLE users (
    id BLOB CHECK(length(id)=16) PRIMARY KEY,
    global_limit INTEGER NOT NULL DEFAULT 0,
    disabled INTEGER NOT NULL DEFAULT 0,
    expires INTEGER
) STRICT, WITHOUT ROWID;

CREATE TABLE totals (
    owner BLOB CHECK(length(owner)=16) NOT NULL,
    gateway BLOB CHECK(length(gateway)=16) NOT NULL,
    month TEXT NOT NULL,
    seq INTEGER NOT NULL DEFAULT 0,
    bytes INTEGER NOT NULL DEFAULT 0,
    seen INTEGER NOT NULL DEFAULT 0,
    fault INTEGER NOT NULL DEFAULT 0,
    reading INTEGER NOT NULL,
    PRIMARY KEY(owner,gateway,month)
) STRICT, WITHOUT ROWID;

CREATE TABLE devices (
    id BLOB CHECK(length(id)=16) PRIMARY KEY,
    expires INTEGER,
    owner BLOB CHECK(length(owner)=16) NOT NULL REFERENCES users(id),
    disabled INTEGER NOT NULL DEFAULT 0
) STRICT, WITHOUT ROWID;

CREATE TABLE quotas (
    owner BLOB CHECK(length(owner)=16) REFERENCES users(id),
    gateway BLOB CHECK(length(gateway)=16) REFERENCES gateways(id),
    bytes INTEGER NOT NULL,
    expires INTEGER NOT NULL,
    PRIMARY KEY(owner,gateway)
) STRICT, WITHOUT ROWID;

CREATE TABLE resources (
    id BLOB CHECK(length(id)=16) PRIMARY KEY,
    gateway BLOB CHECK(length(gateway)=16) NOT NULL REFERENCES gateways(id),
    kind TEXT NOT NULL,
    generation INTEGER NOT NULL,
    deleted INTEGER,
    confirmed INTEGER,
    owner BLOB CHECK(length(owner)=16),
    device BLOB CHECK(length(device)=16),
    instance BLOB CHECK(length(instance)=16),
    address TEXT,
    address6 TEXT,
    disabled INTEGER NOT NULL DEFAULT 0,
    proxy_endpoint TEXT,
    config BLOB NOT NULL,
    UNIQUE(gateway,id)
) STRICT;

CREATE TABLE profiles (
    id BLOB CHECK(length(id)=16) PRIMARY KEY REFERENCES resources(id),
    gateway BLOB CHECK(length(gateway)=16) NOT NULL,
    device BLOB CHECK(length(device)=16) NOT NULL REFERENCES devices(id),
    instance BLOB CHECK(length(instance)=16) NOT NULL,
    policy BLOB CHECK(length(policy)=16) NOT NULL,
    FOREIGN KEY(gateway,instance) REFERENCES resources(gateway,id),
    FOREIGN KEY(gateway,policy) REFERENCES resources(gateway,id),
    UNIQUE(device,instance)
) STRICT, WITHOUT ROWID;

CREATE TABLE release_step (
    singleton INTEGER PRIMARY KEY CHECK(singleton=1),
    id BLOB CHECK(length(id)=16) NOT NULL,
    gateway BLOB CHECK(length(gateway)=16) NOT NULL,
    digest TEXT NOT NULL,
    started INTEGER NOT NULL
) STRICT;

CREATE TABLE host_templates (
    id BLOB PRIMARY KEY CHECK(length(id)=16),
    name TEXT NOT NULL UNIQUE,
    revision INTEGER NOT NULL,
    body BLOB NOT NULL
) STRICT, WITHOUT ROWID;

CREATE TABLE route_lists (
    id BLOB CHECK(length(id)=16) PRIMARY KEY,
    source TEXT NOT NULL,
    entries TEXT NOT NULL,
    updated INTEGER NOT NULL,
    failed INTEGER NOT NULL
) STRICT;

CREATE TABLE login_policy (
    id INTEGER PRIMARY KEY CHECK(id=1),
    body BLOB NOT NULL
) STRICT;

CREATE TABLE passkeys (
    id INTEGER PRIMARY KEY CHECK(id=1),
    body BLOB NOT NULL
) STRICT;

CREATE TABLE panel_network (
    id INTEGER PRIMARY KEY CHECK(id=1),
    resolver TEXT NOT NULL,
    tls_name TEXT NOT NULL,
    channel TEXT NOT NULL,
    hours INTEGER NOT NULL,
    checked INTEGER NOT NULL DEFAULT 0,
    latest TEXT NOT NULL DEFAULT '',
    failed INTEGER NOT NULL DEFAULT 0
) STRICT;

CREATE TABLE console_preferences (
    id INTEGER PRIMARY KEY CHECK(id=1),
    revision INTEGER NOT NULL,
    list_hours INTEGER NOT NULL,
    dns_limit INTEGER NOT NULL,
    raw_hours INTEGER NOT NULL,
    exit_history INTEGER NOT NULL
) STRICT;

CREATE TABLE list_providers (
    id INTEGER PRIMARY KEY CHECK(id=1),
    revision INTEGER NOT NULL,
    addresses BLOB NOT NULL
) STRICT;

CREATE TABLE list_history (
    id BLOB CHECK(length(id)=16) NOT NULL,
    updated INTEGER NOT NULL,
    source TEXT NOT NULL,
    entries TEXT NOT NULL,
    PRIMARY KEY(id,updated)
) STRICT;

CREATE TRIGGER forget_list AFTER DELETE ON route_lists BEGIN DELETE FROM list_history WHERE id=OLD.id; END;

CREATE TABLE bot_schedule (
    id INTEGER PRIMARY KEY CHECK(id=1),
    chat TEXT NOT NULL,
    period TEXT NOT NULL,
    due INTEGER NOT NULL,
    status TEXT NOT NULL
) STRICT;

CREATE TABLE bot_settings (
    id INTEGER PRIMARY KEY CHECK(id=1),
    encrypted BLOB NOT NULL
) STRICT;

CREATE TABLE web_dns (
    id INTEGER PRIMARY KEY CHECK(id=1),
    encrypted BLOB NOT NULL
) STRICT;

CREATE TABLE web_auto (
    id INTEGER PRIMARY KEY CHECK(id=1),
    host TEXT NOT NULL,
    method TEXT NOT NULL,
    status TEXT NOT NULL,
    next INTEGER NOT NULL
) STRICT;

CREATE TABLE web_identity (
    id INTEGER PRIMARY KEY CHECK(id=1),
    host TEXT NOT NULL,
    chain BLOB NOT NULL,
    encrypted BLOB NOT NULL
) STRICT;

CREATE TABLE web_address (
    id INTEGER PRIMARY KEY CHECK(id=1),
    address TEXT NOT NULL
) STRICT;

CREATE TABLE admin_password (
    id INTEGER PRIMARY KEY CHECK(id=1),
    digest BLOB NOT NULL
) STRICT;

CREATE TABLE read_tokens (
    name BLOB CHECK(length(name)=16) PRIMARY KEY,
    digest BLOB NOT NULL UNIQUE,
    expires INTEGER NOT NULL
) STRICT, WITHOUT ROWID;

CREATE TABLE operator_tokens (
    name BLOB CHECK(length(name)=16) PRIMARY KEY REFERENCES read_tokens(name) ON DELETE CASCADE,
    gateway BLOB CHECK(length(gateway)=16) NOT NULL REFERENCES gateways(id) ON DELETE CASCADE,
    epoch INTEGER NOT NULL
) STRICT, WITHOUT ROWID;

CREATE TABLE telegram_users (
    uid TEXT PRIMARY KEY,
    owner BLOB CHECK(length(owner)=16) NOT NULL REFERENCES users(id)
) STRICT, WITHOUT ROWID;

CREATE TABLE second_factor (
    id INTEGER PRIMARY KEY CHECK(id=1),
    secret BLOB NOT NULL,
    step INTEGER NOT NULL
) STRICT;

CREATE TABLE inherited_blocks (
    id BLOB CHECK(length(id)=16) PRIMARY KEY REFERENCES resources(id) ON DELETE CASCADE
) STRICT, WITHOUT ROWID;

CREATE TABLE object_names (
    id BLOB CHECK(length(id)=16) PRIMARY KEY,
    label TEXT NOT NULL
) STRICT, WITHOUT ROWID;

CREATE TABLE user_names (
    owner BLOB CHECK(length(owner)=16) PRIMARY KEY REFERENCES users(id) ON DELETE CASCADE,
    name TEXT UNIQUE NOT NULL
) STRICT, WITHOUT ROWID;

CREATE TABLE gateway_names (
    gateway BLOB CHECK(length(gateway)=16) PRIMARY KEY REFERENCES gateways(id) ON DELETE CASCADE,
    name TEXT NOT NULL
) STRICT, WITHOUT ROWID;

CREATE TABLE incidents (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    gateway BLOB CHECK(length(gateway)=16) NOT NULL,
    target BLOB CHECK(length(target)=16) NOT NULL,
    reason TEXT NOT NULL,
    started INTEGER NOT NULL,
    closed INTEGER
) STRICT;
CREATE UNIQUE INDEX incident_open ON incidents(gateway,target) WHERE closed IS NULL;

CREATE INDEX incident_end ON incidents(closed) WHERE closed IS NOT NULL;

CREATE TABLE activity (
    seq INTEGER PRIMARY KEY AUTOINCREMENT,
    at INTEGER NOT NULL,
    gateway BLOB CHECK(length(gateway)=16),
    action TEXT NOT NULL,
    target ANY CHECK(typeof(target)='text' OR length(target)=16 AND typeof(target)='blob') NOT NULL
) STRICT;

CREATE TABLE host_metrics (
    gateway BLOB CHECK(length(gateway)=16) NOT NULL,
    bucket INTEGER NOT NULL,
    observed INTEGER NOT NULL,
    body BLOB NOT NULL,
    sync_us INTEGER NOT NULL,
    release TEXT NOT NULL,
    candidate TEXT NOT NULL,
    PRIMARY KEY(gateway,bucket)
) STRICT;

CREATE TABLE traffic (
    gateway BLOB CHECK(length(gateway)=16) NOT NULL,
    id BLOB CHECK(length(id)=16) NOT NULL,
    bucket INTEGER NOT NULL,
    measured INTEGER NOT NULL,
    generation INTEGER NOT NULL,
    rx INTEGER NOT NULL,
    tx INTEGER NOT NULL,
    -- Keep half-hour checkpoints separate from expiring minute detail.
    checkpoint INTEGER NOT NULL CHECK(checkpoint=(bucket%30=0)),
    PRIMARY KEY(gateway,checkpoint,bucket,id)
) STRICT, WITHOUT ROWID;

CREATE INDEX traffic_history ON traffic(gateway,id,bucket);


CREATE TABLE bot_watch (
    bot INTEGER PRIMARY KEY REFERENCES bot_settings(id) ON DELETE CASCADE,
    body BLOB NOT NULL
) STRICT;

CREATE TABLE bot_limit_receipts (
    uid TEXT REFERENCES telegram_users(uid) ON DELETE CASCADE,
    gateway BLOB CHECK(length(gateway)=16) NOT NULL,
    month TEXT NOT NULL,
    PRIMARY KEY(uid,gateway)
) STRICT, WITHOUT ROWID;

CREATE TABLE list_retention (
    id INTEGER PRIMARY KEY CHECK(id=1),
    versions INTEGER NOT NULL CHECK(versions>=0)
) STRICT;

CREATE TRIGGER archive_list BEFORE UPDATE OF source,entries ON route_lists WHEN OLD.entries<>NEW.entries OR OLD.source<>NEW.source BEGIN
 INSERT INTO list_history(id,source,entries,updated) VALUES(OLD.id,OLD.source,OLD.entries,OLD.updated);
 DELETE FROM list_history WHERE id=OLD.id AND updated NOT IN (
   SELECT updated FROM list_history WHERE id=OLD.id ORDER BY updated DESC
   LIMIT coalesce((SELECT nullif(versions,0) FROM list_retention WHERE id=1),5)
 );
END;
-- Only explicit revocation can release an address. Other disabled
-- profiles keep their address reservation.
CREATE TABLE profile_revocations (
    id BLOB CHECK(length(id)=16) PRIMARY KEY REFERENCES resources(id) ON DELETE CASCADE,
    gateway BLOB CHECK(length(gateway)=16) NOT NULL,
    instance BLOB CHECK(length(instance)=16) NOT NULL,
    released INTEGER
) STRICT, WITHOUT ROWID;

CREATE INDEX revocations_gateway ON profile_revocations(gateway,released);

CREATE TABLE profile_pauses (
    id BLOB CHECK(length(id)=16) PRIMARY KEY REFERENCES profiles(id) ON DELETE CASCADE
) STRICT, WITHOUT ROWID;

CREATE TABLE gateway_features (
    gateway BLOB CHECK(length(gateway)=16) PRIMARY KEY REFERENCES gateways(id) ON DELETE CASCADE,
    epoch INTEGER NOT NULL,
    features TEXT NOT NULL
) STRICT, WITHOUT ROWID;

CREATE TABLE resource_features (
    resource BLOB CHECK(length(resource)=16) NOT NULL REFERENCES resources(id) ON DELETE CASCADE,
    feature TEXT NOT NULL,
    PRIMARY KEY(resource,feature)
) STRICT, WITHOUT ROWID;

CREATE TABLE agent_rollout (
    singleton INTEGER PRIMARY KEY CHECK(singleton=1),
    plan BLOB NOT NULL
) STRICT;
-- Match the expressions in ListOverview so polling never rescans large entries.
CREATE INDEX route_list_overview ON route_lists(id,
    length(CAST(entries AS BLOB)),
    1 + length(entries) - length(replace(entries,char(10),'')),
    entries NOT GLOB ('*[^0-9a-f:./'||char(10)||']*') AND length(entries) - length(replace(entries,'/','')) = 1 + length(entries) - length(replace(entries,char(10),''))
);

CREATE TABLE route_sections (
    hash BLOB PRIMARY KEY CHECK(length(hash)=32),
    body BLOB NOT NULL
) STRICT;

CREATE TABLE local_gateways (
    gateway BLOB CHECK(length(gateway)=16) PRIMARY KEY REFERENCES gateways(id) ON DELETE CASCADE
) STRICT, WITHOUT ROWID;
