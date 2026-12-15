# Server protection

Open **Server → Server protection** on the gateway. New and upgraded gateways keep their existing network policy until an administrator starts a trial. Demo mode only validates the policy.

## Before applying

Keep the provider console available and verify a second administrator login. Check the actual SSH port, the external HTTPS port used by the shared panel and agents, any reverse proxy or certificate renewal ports, and other published services. With Docker, enter the published host port. Use the actual source network seen by the host, including any proxy or NAT. A network rule for the shared HTTPS port also affects agents.

Choosing a preset replaces the draft rules. Basic leaves other inbound connections open. Recommended permits the configured SSH and panel TCP ports. Strict restricts both to the trusted list. Both restrictive presets drop other new connections except ICMP and the current VPN UDP port. Edit the draft before starting the trial. A blank source matches everyone. A source of `trusted` uses the listed IPv4 and IPv6 addresses and networks. Rules use the first match. Select TCP + UDP to match both protocols on one port with one packet counter. Netaro rejects a trial if earlier rules already cover a rule’s protocols, port and source for its entire lifetime. Put specific exceptions before broader rules. Existing sessions can remain connected.

Select IPv4, IPv6 or Both in an inbound rule. An exact destination IP limits the match to that local address. Its family must match the source. A blank destination matches all local addresses in the selected family.

**Routing → Addresses → Access by IP** restricts new connections to the VPN UDP port and the panel TCP port before the automatic VPN allowance and user rules. Turning a switch on removes that restriction. Other rules still apply. Verify the panel port before starting a trial. Blocking the HTTPS port can also affect gateway agents and certificate renewal.

The firewall covers host-local destinations before destination NAT. It does not manage separately routed container IPs or override restrictions imposed by other firewalls. Netaro owns only the inet tables `netaro_host` and `netaro_clients` for this feature. The latter runs in the VPN network namespace. The boot guard restores the confirmed host policy before Docker. The manager refreshes rules when the VPN port or client configuration changes.

## Verify and confirm

Start a 120-second trial. Open the same gateway in a different browser session. Test a new SSH connection and verify that the agents can reconnect. An existing browser session can confirm the trial, so test new connections before confirming. If you select several gateways, Netaro copies the firewall settings and preserves each gateway's client profiles. Each gateway has its own timer. Confirm each gateway separately.

The trial uses a kernel timeout in both namespaces. If the trial expires without confirmation, new connections use the previous chain even if the manager has stopped. A restart loads the last confirmed policy. Time-limited rules keep their original deadline across reloads.

## Isolation and login protection

Client roles are tied to the peer key. With isolation enabled, ordinary clients cannot reach the local addresses, VPN subnets and private ranges covered by the policy. A CIDR exception allows that additional destination. An administrator bypasses the client isolation rules except for the protected metadata destinations. Existing host and Docker restrictions still apply. The administrator role does not create an account or expose a loopback-only panel. Server DNS retains its port 53 interception.

SSH settings show global sshd defaults when available. Match blocks may override them. The ban worker reads up to 4096 recent sshd journal records every ten seconds and tracks up to 256 source addresses. The defaults are five failures in ten minutes and a one-hour SSH ban. Trusted addresses are exempt. Netaro does not edit sshd configuration. Panel sign-ins retain their independent authentication limits. Activity counts cover the current login window.

Changes and SSH ban count updates appear in the event log and use the existing notification settings.

## Emergency recovery for a Compose installation

From the provider console, in the installation directory, stop the manager, reset the local protection policy and start the manager again. This temporarily interrupts management and removes the extra protection. The manager reconciles client isolation on startup.

```sh
sudo docker stop netaro
sudo ./data/bin/netaro cluster reset-protection --data ./data/cluster --node-db ./data/node.sqlite
sudo docker start netaro
```

Check access before applying a replacement policy.

## Security log

Open **Server → Security log**. Filter by SSH bans, firewall, panel access or policy changes. Search for an IP, event text, local date or gateway name. The shared panel combines its own authentication events with events from the selected gateway. Each source retains its latest 512 records independently. Refresh runs every 15 seconds while the tab is visible.

An SSH ban includes the address, configured threshold and deadline. The log records manual releases and expiry separately. Firewall totals show packet count differences sampled about once per minute. Optional host drop logging samples up to two packets per minute per generated drop rule with an initial burst of two. It records the source IP, rule label and destination port when available. Rule labels start at `rule-0`. The host must provide kernel logging and journald. Sampling and counter resets can omit traffic.

## Administration

The port inventory combines local listening sockets and Docker publications. A partial inventory is marked in the panel. Check service dependencies before each trial. Rule counters start again when the tables are replaced.

Custom client permissions separate SSH, panel, other peers, Docker and extra destination networks. Docker access also requires the gateway-wide Docker setting. VPN-only management requires isolation, an enabled peer with both management permissions and an established management connection observed through the VPN during the trial. A second session still confirms the change. The connection counter cannot establish the identity of the browser that confirms. Set the panel IP policy separately on the machine that authenticates administrators.

Panel settings use the direct connection address. A proxy or NAT may make several clients share one address. Check the displayed IP before restricting access. VPN-only panel mode uses the VPN address list. Enroll TOTP before requiring it for password logins. Session lifetime applies to new sessions. Additional login and API limits are independent, held in memory and disabled at zero. Password confirmation is bound to the session and the exact operation for one minute. Saving access settings always requires confirmation.

Templates store common policy settings and gateway assignments. Open a member gateway, load the template and review the targets before applying. Compare the selected template against the live gateway summary. Synchronization starts a separate trial per gateway and preserves local peer permissions. Unreachable gateways require a retry. The backup warning refers to Telegram backups older than seven days or missing timestamps.

Optional escalation doubles the SSH ban for subsequent blocks in the available seven-day history, up to 16 times the base duration and at most seven days. Telegram event selections use the gateway's configured bot. Authentication on a separate master is recorded in its own journal.
