ALTER TABLE panel_network ADD COLUMN github_latest TEXT NOT NULL DEFAULT '';
ALTER TABLE panel_network ADD COLUMN prerelease INTEGER NOT NULL DEFAULT 0;
-- Before release channels were introduced, bare unstable meant a master build.
-- The cached commit and check schedule still refer to the same branch.
UPDATE panel_network SET channel='unstable:master' WHERE channel='unstable';
