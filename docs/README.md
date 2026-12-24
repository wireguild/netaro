# Netaro documentation

**English** · [Русский](README.ru.md)

Netaro manages VPN and proxy servers on Linux. The master serves the console and API. Each gateway agent applies its configuration. Both roles use the `netaro` executable.

- [Installation and operations](operations.md) covers startup, gateway configuration, routing, backups and recovery.
- [Protocols and engines](engines.md) lists gateway requirements, inbound servers, exits and profile formats.
- [Telegram notifications](telegram-notifications.md) explains alerts, digests and example messages.
- [Architecture](architecture.md) describes synchronization, revocation, traffic accounting and quotas.
- [Release contents](distribution.md) lists files, checksums and licenses.
- [Tests](../tests/README.md) explains how to prepare fixtures and run checks.
