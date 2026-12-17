# Route traffic with subscriptions

A subscription combines remote lists and local entries. A routing rule selects the exit for matching client traffic. The subscription’s download route controls how the router retrieves the lists.

## Gateway IP addresses

Open **VPN server → Interface → Configure addresses** or **Routing → Addresses → Configure addresses**. Select the local addresses available for outbound traffic, then choose the primary IPv4 and IPv6 addresses. For IPv6, **System route** uses the operating system route. **Follow the primary route** preserves the previous behavior, including blocking IPv6 if the primary route only supports IPv4. A specific exit binding takes priority.

Choose addresses for client profiles and select the default endpoint. Export updated profiles for existing devices. These settings do not issue certificates or assign an IPv6 address inside a remote tunnel. For inbound restrictions, use **Access by IP** and [confirm the trial](protection.md).

## Create a rule

1. Select the gateway that should apply the rule.
2. Open **Routing → Catalog**. Select a category or **Custom subscription**.
3. Save the subscription. When its first download succeeds, check the entries.
4. Select **Add rule**, choose the subscription and exit, then save the rule.
5. Check that the selected gateway has applied the rule.

Domain matches take precedence over address matches. If you exclude a domain, an IP rule can still match the server address. Shared hosting can cause a single address rule to affect several services.

Routing presets prepend rules and preserve existing ones. Download missing lists before previewing a preset. Netaro rejects a list already used by a global rule but does not detect overlap between lists.

## Configure exits

- **WireGuard** requires a client `.conf` with an IPv4 tunnel address, one `[Peer]` and its `Endpoint`.
- **Cloudflare WARP** registers a device after you accept the [Cloudflare terms](https://www.cloudflare.com/application/terms/). Removing the exit deletes only the local profile. If registration fails, you can import a WireGuard profile.
- **SOCKS5** supports CONNECT and UDP ASSOCIATE with optional username and password authentication.

To enable IPv6 for existing clients, export and import their profiles again. Direct IPv6 routing requires IPv6 connectivity on the server. For chained IPv6 routing, add an IPv6 address to `Address` in the AmneziaWG or WireGuard exit profile. Add `::/0` to `AllowedIPs`. The exit profile must also include an IPv4 address.

## Client DNS and container access

When you enable server DNS, clients can keep their existing profiles. Netaro intercepts plain DNS requests on port 53 and blocks client access to TCP and UDP port 853. If you manually selected a Private DNS provider on Android, select **Automatic**. Applications that use DNS over HTTPS follow the client route.

By default, VPN clients cannot access internal Docker networks. Published ports and AmneziaDNS remain available. To let clients reach services at internal container addresses, enable VPN client access to the server’s Docker containers on the **Server** tab.

## Write a custom source

Replace the example URLs with HTTPS URLs for your lists. This example downloads two feeds directly every six hours, adds one network and excludes one domain.

```text
hours 6
via direct
domains https://example.org/domains.txt
cidr https://example.org/networks.txt
192.0.2.0/24
exclude:static.example.org
```

Use one directive per line. Include at least one remote feed. The parser skips blank lines and lines that start with `#`. Use each of `hours` and `via` at most once.

- `domains` reads domain names. Use `full:` for an exact name, `keyword:` for a substring and `regexp:` for a Go regular expression.
- `cidr` reads IP addresses and prefixes. `cloud` reads Google Cloud network JSON.
- `geosite:tag` and `geoip:tag` select categories from DAT files. Only GeoSite accepts an attribute, as in `geosite:google@ads`.
- `clash` reads a YAML `payload` array. Quote wildcard entries. Both `'*.example.org'` and `'.example.org'` match subdomains only. Use `'+.example.org'` to include `example.org` itself.
- `srs` reads supported sing-box binary destination rules.

Set `hours` to an integer from 1 through 720 to override the gateway schedule. Use `via direct` for direct downloads or `via <exit-id>` to select an exit. Keep passwords and keys out of URLs.

The list downloader checks the destination when it connects and rejects redirects from HTTPS to HTTP. For a list on a private network, use the IP address directly in the URL. Redirects must keep the original scheme, address and port. The downloader connects directly or through a configured Netaro exit and ignores system HTTP proxy settings.

## Recover from a failed refresh

The node checks the schedule once a minute. After a failure, it retries in 15 minutes. An hour of persistent failures triggers a server event.

If a download fails or yields no entries, the last working version remains active. A valid smaller result can replace it. Open **Routing → Sources** to inspect errors and restore one of up to three previous versions. A restore keeps the source URL and schedule. The next successful refresh can replace the restored entries.

## Size limits

Set these variables in the [Compose environment](../build/compose.yml) for the node.

- `NETARO_FEED_MAX_MIB=128` limits each subscription file. The same limit applies to decompressed SRS data.
- `NETARO_FEED_CACHE_MIB=160` sets the feed cache budget. Parsing and indexes require additional memory.
- `NETARO_FEED_MAX_ENTRIES=0` disables the entry cap. A positive value limits unique entries after exclusions.
- `NETARO_LIST_MAX_MIB=64` limits a file in a legacy list.

The [subscription parser](../internal/router/routelist/subscription.go) defines the accepted syntax. The [refresh worker](../internal/panel/list_refresh.go) schedules downloads and reports failures.
