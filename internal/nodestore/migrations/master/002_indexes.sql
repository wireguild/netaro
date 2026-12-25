CREATE INDEX IF NOT EXISTS activity_time ON activity(at);

CREATE INDEX IF NOT EXISTS incident_time ON incidents(coalesce(closed,started) DESC,(-id) DESC);

CREATE INDEX IF NOT EXISTS profiles_gateway_device ON profiles(gateway,device);

CREATE INDEX IF NOT EXISTS devices_owner_id ON devices(owner,id);

CREATE INDEX IF NOT EXISTS jobs_gateway ON jobs(gateway);

CREATE INDEX IF NOT EXISTS jobs_gateway_result ON jobs(gateway,result);

CREATE INDEX IF NOT EXISTS totals_gateway_month ON totals(gateway,month);

CREATE INDEX IF NOT EXISTS profile_owners ON resources(gateway,owner,deleted) WHERE kind='profile';

CREATE INDEX IF NOT EXISTS published_generations ON resources(gateway,id,generation) WHERE deleted IS NULL;

CREATE INDEX IF NOT EXISTS profile_instances ON profiles(gateway,instance);

CREATE INDEX IF NOT EXISTS profile_policies ON profiles(gateway,policy);

CREATE INDEX IF NOT EXISTS active_exits ON resources(gateway,id) WHERE deleted IS NULL AND kind IN ('socks5-exit','wg-exit','awg-exit','warp-exit');
