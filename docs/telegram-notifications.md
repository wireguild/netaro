# Netaro notifications in Telegram

**English** · [Русский](telegram-notifications.ru.md)

Enable the bot and notifications in Telegram settings. Select categories for the backup chat to receive administrator alerts. Bound owners receive personal updates when client access is enabled. The optional private control chat is for the sign-in button. Times use UTC. Names and figures below are illustrative.

## Alerts and recovery

The bot checks for events about once a second. Each incident normally produces one warning and one recovery message. Simultaneous events may share a message. Repeated events and routine changes appear in a digest every 15 minutes. No changes means no digest.

### Sign-in and console protection

Five rejected sign-ins across the console in five minutes or a configured sign-in or API block trigger a warning. Failed attempts alone cannot establish whether anyone gained access.

> ⚠️ Suspicious activity. At least 5 sign-in attempts rejected in 5 minutes. Check the log and active sessions.

Further failures and blocks count toward the digest. After 15 minutes without another event, the bot sends one message.

> 🟢 No new sign-in failures or blocks in 15 minutes.

Successful sign-ins and security changes arrive immediately, even during a wave of failures.

- 🔐 Signed in with a password.
- 🔐 Signed in with a passkey.
- 🛡️ Administrator password changed.
- 🛡️ Two-factor authentication enabled or disabled.
- 🛡️ Passkey added or removed.
- 🛡️ Passkey sign-in enabled or disabled.
- 🛡️ Sign-in requirements changed.

The bot advises ending unfamiliar sessions and changing the password if the action was unexpected. It omits sign-in IP addresses, network logs and unrecognized diagnostic strings.

### Gateways and backups

A previously reachable gateway triggers an alert after more than 10 seconds without contact.

> 🔴 Lost contact with Moscow. Last contact at 13:04:11 UTC. Check the network and agent.

A fresh report confirms recovery.

> 🟢 Moscow reconnected after 2 min 37 sec.

Downtime runs from detection to the contact that confirmed recovery to the master. If the master was offline it cannot determine when connectivity actually returned. Brief repeat outages and recoveries within 15 minutes of the first warning appear in the digest. If the gateway is still offline after a repeat outage at the end of that interval, the bot warns again.

The bot distinguishes archive preparation errors from missing delivery acknowledgments. Check scheduled backup status in the console too. Telegram outages can delay warnings in the same chat.

> ⚠️ 💾 03:00 UTC · Backup delivery unconfirmed. Check the chat before resending.

The next successful delivery clears the warning.

> 🟢 Backup delivery confirmed.

### VPN servers and exits

An error must persist for 30 seconds with fresh reports. Losing gateway contact alone does not trigger an alert for every service. A planned shutdown does not count as recovery.

> 🔴 VPN server · Moscow / WireGuard — port in use. Check port settings.

> 🟢 VPN server · Moscow / WireGuard is running again after 4 min 12 sec.

> 🔴 Exits · Moscow / Amsterdam — connection unconfirmed.

### Certificates

The bot monitors the console's loaded HTTPS certificate and automatic issuance status. It warns once when 72 hours or less remain or issuance fails. The master cannot check a certificate served by an external proxy.

> ⚠️ 🔒 Console certificate expires 2026-12-24 13:00 UTC. Automatic issuance failed. Check issuance settings.

> 🟢 Console certificate valid until 2027-03-24 13:00 UTC.

### Gateway updates

A failed job or 150 seconds without confirmation triggers a warning.

> ⚠️ 📦 Kazan · Update unconfirmed. Check the version and gateway connection.

The agent must confirm the installed build and apply the configuration.

> 🟢 Kazan · Update confirmed · 1.8.1 → 1.8.2

Routine successes appear in the digest with 📦. Versions appear when the agent reports recognizable build numbers. Manually ending the wait appears separately and does not count as success.

## Administrator digest

> 📋 Summary · 13:00–13:15 UTC
>
> 🔐 Console sign-in rejected × 127
>
> 🌐 Moscow gateway · 2 repeat outages · online
>
> 🖥️ VPN server · Moscow / WireGuard — pending → running
>
> 👤 Clients · Moscow / #a14c026b — running → expired
>
> 🔒 Console certificate installed
>
> 💾 Backup delivered

For repeated changes to one resource the bot shows the count and latest state. Certificate events include removal, console address changes and automatic issuance settings. Long lists stop at a line boundary and direct you to the console.

## Monthly report

With the monthly report category enabled, the first digest after a UTC month boundary includes a report. Active clients are unique owners with positive recorded traffic. Event counts cover the bot's observation period. Outages count when detected and durations when resolved.

> 📅 Monthly report · 2026-11 UTC
>
> Traffic — 348.25 GiB
>
> Clients with traffic — 24
>
> Gateway outages — 3
>
> Longest completed outage — 12 min
>
> Rejected sign-ins — 127

## Personal and service messages

- **Limits** are checked on startup and every 15 minutes. Owners receive one warning per limit per month at 90% of a global or gateway limit. The bot waits for uncertain counters to be reconciled. Example — “📊 Global limit · 90.00 of 100.00 GiB used. 10.00 GiB remaining until 2027-01-01 UTC.”
- **Profiles** are compared at startup and every 15 minutes. The first check sets the baseline. Subsequent changes appear under “👤 Your VPN profiles” when the list or final state changes, with entries such as “Moscow / WireGuard / Phone — running”.
- **Commands** `/start` and `/status` show account and profile details. Sign-in may use a one-minute single-use code. `/file` requests file access and `/revoke` requests revocation.
- **Delivery tests** from the console send “Netaro · Test message”.
- **Backups** arrive as `netaro.zip` in the configured chat on demand or on schedule.

The master stores incidents, counters and pending administrator messages in SQLite. Outage durations survive restarts. Changing the bot token, backup chat, language, event selection or client access resets the administrator queue. Limit warning receipts are tracked per binding. Unconfirmed administrator deliveries retry after 5 seconds with exponential backoff up to 5 minutes. New urgent events bypass the delay. A lost acknowledgment can cause duplicate messages.
