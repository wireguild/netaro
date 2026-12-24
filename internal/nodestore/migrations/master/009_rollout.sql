CREATE TABLE IF NOT EXISTS agent_rollout(
 singleton INTEGER PRIMARY KEY CHECK(singleton=1),
 plan TEXT NOT NULL
);
