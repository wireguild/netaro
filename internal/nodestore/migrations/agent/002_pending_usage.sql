-- Pre-release databases without authenticated snapshots cannot be upgraded.
SELECT checksum FROM target LIMIT 0;

-- Seed unacknowledged totals only when upgrading a database without a queue.
CREATE TABLE pending_usage (
    owner BLOB CHECK(length(owner)=16) NOT NULL,
    month TEXT NOT NULL,
    PRIMARY KEY(owner,month)
) STRICT, WITHOUT ROWID;
INSERT INTO pending_usage(owner,month)
 SELECT owner,month FROM outgoing o WHERE acked<>coalesce(
 (SELECT CASE WHEN ((sum(rx/1000000000+tx/1000000000)+sum(rx%1000000000+tx%1000000000)/1000000000),(sum(rx%1000000000+tx%1000000000)%1000000000))>(9223372036,854775807) THEN 9223372036854775807 ELSE (sum(rx/1000000000+tx/1000000000)+sum(rx%1000000000+tx%1000000000)/1000000000)*1000000000+(sum(rx%1000000000+tx%1000000000)%1000000000) END FROM usage WHERE owner=o.owner AND month=o.month),0);

CREATE TRIGGER queue_report AFTER INSERT ON outgoing BEGIN
 INSERT INTO pending_usage VALUES(NEW.owner,NEW.month) ON CONFLICT DO NOTHING;
END;

CREATE TRIGGER recheck_report AFTER UPDATE OF acked ON outgoing BEGIN
 INSERT INTO pending_usage VALUES(NEW.owner,NEW.month) ON CONFLICT DO NOTHING;
END;

CREATE TRIGGER queue_sample AFTER INSERT ON usage
 WHEN EXISTS(SELECT 1 FROM outgoing WHERE owner=NEW.owner AND month=NEW.month) BEGIN
 INSERT INTO pending_usage VALUES(NEW.owner,NEW.month) ON CONFLICT DO NOTHING;
END;

CREATE TRIGGER queue_delta AFTER UPDATE OF rx,tx ON usage
 WHEN (NEW.rx<>OLD.rx OR NEW.tx<>OLD.tx) AND EXISTS(SELECT 1 FROM outgoing WHERE owner=NEW.owner AND month=NEW.month) BEGIN
 INSERT INTO pending_usage VALUES(NEW.owner,NEW.month) ON CONFLICT DO NOTHING;
END;
