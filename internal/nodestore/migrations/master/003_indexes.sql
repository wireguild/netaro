CREATE TABLE IF NOT EXISTS local_gateways(gateway TEXT PRIMARY KEY REFERENCES gateways(id) ON DELETE CASCADE);
CREATE INDEX IF NOT EXISTS activity_time ON activity(at);
CREATE INDEX IF NOT EXISTS incident_time ON incidents(coalesce(closed,started) DESC,(-id) DESC);
CREATE INDEX IF NOT EXISTS profiles_gateway_device ON profiles(gateway,device);
CREATE INDEX IF NOT EXISTS devices_owner_id ON devices(owner,id);
CREATE INDEX IF NOT EXISTS jobs_gateway ON jobs(gateway);
CREATE INDEX IF NOT EXISTS jobs_gateway_result ON jobs(gateway,result);
CREATE INDEX IF NOT EXISTS totals_gateway_month ON totals(gateway,month);
