CREATE TABLE host_state(id TEXT PRIMARY KEY,body BLOB NOT NULL);

CREATE TABLE clock(disputed INTEGER NOT NULL);
INSERT INTO clock(disputed) VALUES(0);
CREATE TABLE receipts(id TEXT PRIMARY KEY,kind TEXT,target TEXT,generation INTEGER,result TEXT);
CREATE TABLE target(id INTEGER PRIMARY KEY CHECK(id=1), revision INTEGER NOT NULL,applied INTEGER NOT NULL,snapshot BLOB NOT NULL,checksum BLOB NOT NULL,diagnostics TEXT NOT NULL DEFAULT '');
CREATE TABLE local(id TEXT PRIMARY KEY,generation INTEGER NOT NULL,config BLOB NOT NULL,denied INTEGER NOT NULL DEFAULT 1);
CREATE TABLE certificates(issuer TEXT,subject TEXT,generation INTEGER,der BLOB NOT NULL,revoked INTEGER,PRIMARY KEY(issuer,subject,generation));
CREATE TABLE lifecycle(id TEXT PRIMARY KEY,state BLOB NOT NULL);
CREATE TABLE samples(id TEXT PRIMARY KEY,rx INTEGER,tx INTEGER,observed INTEGER,uncertain INTEGER,owner TEXT,missing INTEGER,epoch INTEGER,started TEXT NOT NULL);
CREATE TABLE outgoing(owner TEXT,month TEXT,seq INTEGER,acked INTEGER,PRIMARY KEY(owner,month));
CREATE TABLE usage(id TEXT,owner TEXT,month TEXT,rx INTEGER,tx INTEGER,PRIMARY KEY(id,month));
CREATE INDEX monthly ON usage(owner,month);
CREATE TABLE issued(id TEXT PRIMARY KEY,generation INTEGER NOT NULL);
CREATE TABLE secrets(id TEXT PRIMARY KEY, generation INTEGER NOT NULL, ciphertext BLOB NOT NULL);
CREATE TRIGGER record_key BEFORE INSERT ON secrets BEGIN
 SELECT CASE WHEN EXISTS(SELECT 1 FROM issued WHERE id=NEW.id AND generation>=NEW.generation) THEN RAISE(ABORT,'key generation already issued') END;
 INSERT OR REPLACE INTO issued(id,generation) VALUES(NEW.id,NEW.generation);
END;
