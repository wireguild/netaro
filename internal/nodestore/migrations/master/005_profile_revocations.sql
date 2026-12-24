-- Only explicit revocation can release an address. Older disabled profiles
-- without a surviving audit entry remain reserved.
CREATE TABLE IF NOT EXISTS profile_revocations(
 id TEXT PRIMARY KEY REFERENCES resources(id) ON DELETE CASCADE,
 gateway TEXT NOT NULL, instance TEXT NOT NULL, released INTEGER
);
CREATE INDEX IF NOT EXISTS revocations_gateway ON profile_revocations(gateway,released);
INSERT OR IGNORE INTO profile_revocations(id,gateway,instance)
 SELECT p.id,p.gateway,p.instance FROM activity a JOIN profiles p ON p.id=a.target AND p.gateway=a.gateway
 JOIN resources r ON r.id=p.id LEFT JOIN inherited_blocks b ON b.id=p.id
 WHERE a.action='revoke' AND b.id IS NULL AND r.deleted IS NULL
 AND json_extract(r.config,'$.Disabled') AND json_extract(r.config,'$.Address')<>'';
