CREATE TABLE IF NOT EXISTS profile_pauses(
 id TEXT PRIMARY KEY REFERENCES profiles(id) ON DELETE CASCADE
);

-- Earlier releases tracked address reclamation only for tunnel profiles.
-- Include explicit proxy revocations in the same archive after confirmation.
INSERT OR IGNORE INTO profile_revocations(id,gateway,instance)
 SELECT p.id,p.gateway,p.instance FROM activity a JOIN profiles p ON p.id=a.target AND p.gateway=a.gateway
 JOIN resources r ON r.id=p.id LEFT JOIN inherited_blocks b ON b.id=p.id
 WHERE a.action='revoke' AND b.id IS NULL AND r.deleted IS NULL
 AND json_extract(r.config,'$.Disabled') AND coalesce(json_extract(r.config,'$.Address'),'')='';
