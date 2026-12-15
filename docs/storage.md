# SQLite storage

[Migration 001](../internal/store/migrations/001_initial.sql) defines the baseline for new installations and upgrades of unversioned databases. One transaction commits the core schema, its version row in `netaro_schema` and the conversion of existing panel settings. The application rejects unknown schema versions and preserves SQLite's `user_version`, including on older cluster files.

Schema version 2 replaces the document update trigger using the `settings-update` section of the same SQL file. A settings-only write checks the version, sets `split=2`, updates the root document, restores `split=1` and advances the revision once in one transaction. An error rolls back the transaction. External document updates still invalidate the individual rules. Binaries that support only schema version 1 reject upgraded databases.

Cluster, session, DNS and exit history stores apply their sections of the same migration when opened. Each section is idempotent and transactional within its database. There is no cross-file transaction. The session upgrade preserves bound sessions, adds missing client metadata and removes obsolete unbound sessions.

## Embedded migrations

The [runner](../internal/store/migrate.go) embeds the SQL with `go:embed`. No SQL files or migration tool need to be installed alongside the binary. Lines beginning with `-- netaro:` identify sections. The runner passes entire sections to SQLite so that triggers can contain multiple statements. Run upgrades through the application. Executing the file directly would apply unrelated sections and bypass conditional upgrades.

The ordered migration list in `prepareDatabase` assigns version numbers starting at one. Append new core migrations in order and keep published versions stable. Role sections run separately when a store is opened, including on an existing version 1 database. Keep those sections safe to repeat. The Go callbacks handle legacy JSON conversion, conditional column upgrades and parameter binding.

## Repository boundaries

- [store](../internal/store) owns SQLite connections, document and runtime queries, session persistence, cluster snapshots, replicas and the operation archive. Callers can pass a transaction to coordinate writes across repositories.
- [PanelDocuments](../internal/store/panel_documents.go) reads and writes panel documents such as traffic counters and operation records. Standalone installations use paths relative to the data directory. SQLite installations use the same names prefixed with `panel/` in `documents`. Keep operation admission and completion checks in the [journal](../internal/panel/operations). Runtime observations use `runtime_state` separately.
- [data](../internal/data) decodes JSON values in memory. [datafile](../internal/datafile) handles local file access and atomic JSON replacement.
- [PanelRepository](../internal/store/panel.go) reads settings and limits in one snapshot. The settings document lives in `documents`. Each row in `client_limits` holds a client key and one JSON rule, preserving extension fields and number precision. Logical document reads, including backup reads, reconstruct the full settings object.
- [state](../internal/panel/state) validates settings, publishes immutable revisions after commit and builds the client index on demand. For ordinary updates, the callback still receives a detached snapshot. If all rule values match the previous revision including pending edits and unknown fields, the store reuses the immutable limit index and writes only the settings document. A single limit edit checks the expected version and writes one row. Triggers advance the version. After a stale write returns `store.ErrStateChanged`, reload the current state before reapplying the change. A full replacement also replaces the rule set and can include restore work in the same transaction. An imported inline document or incomplete settings may need one full write on the next edit.
- DNS and exit history keep their specialized time-series queries in their respective stores. The file-backed settings format stays unchanged.

## Upgrade and rollback

Stop all processes using the installation and back up the entire data directory, including SQLite sidecar files and keys, before starting the new version. Upgrade every process sharing the same databases together. Older binaries read only inline limits and cannot see rules in the new table. To roll back, stop the new processes and restore the matching pre-upgrade binaries and data directory. This returns the installation to the backup point.
