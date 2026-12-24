-- Existing settings predate negotiation. Only suspension already required an
-- explicit advertisement. Record other requirements as those settings change.
CREATE TABLE IF NOT EXISTS resource_features(
 resource TEXT NOT NULL REFERENCES resources(id) ON DELETE CASCADE,
 feature TEXT NOT NULL,
 PRIMARY KEY(resource,feature)
);
INSERT OR IGNORE INTO resource_features(resource,feature)
 SELECT id,'profile-suspension-v1' FROM resources
 WHERE deleted IS NULL AND kind='profile' AND json_extract(config,'$.Suspended');
