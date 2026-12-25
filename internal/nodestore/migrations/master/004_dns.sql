ALTER TABLE panel_network ADD COLUMN dns_transport TEXT NOT NULL DEFAULT '';
ALTER TABLE panel_network ADD COLUMN fallback TEXT NOT NULL DEFAULT '';
ALTER TABLE panel_network ADD COLUMN fallback_tls_name TEXT NOT NULL DEFAULT '';
UPDATE panel_network SET dns_transport = CASE WHEN tls_name <> '' THEN 'dot' ELSE 'udp' END WHERE resolver <> '';
