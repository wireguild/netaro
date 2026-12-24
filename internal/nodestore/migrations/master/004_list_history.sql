CREATE TABLE IF NOT EXISTS list_retention(id INTEGER PRIMARY KEY CHECK(id=1), versions INTEGER NOT NULL CHECK(versions>=0));
DROP TRIGGER IF EXISTS archive_list;
CREATE TRIGGER archive_list BEFORE UPDATE OF source,entries ON route_lists WHEN OLD.entries<>NEW.entries OR OLD.source<>NEW.source BEGIN
 INSERT INTO list_history(id,source,entries,updated) VALUES(OLD.id,OLD.source,OLD.entries,OLD.updated);
 DELETE FROM list_history WHERE id=OLD.id AND updated NOT IN (
   SELECT updated FROM list_history WHERE id=OLD.id ORDER BY updated DESC
   LIMIT coalesce((SELECT nullif(versions,0) FROM list_retention WHERE id=1),5)
 );
END;
