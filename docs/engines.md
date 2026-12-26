# Protocols and engines

**English** · [Русский](engines.ru.md)

The [protocol catalog](../internal/domain/catalog.go) defines the transport, engine and profile formats for each protocol. A gateway can run multiple instances of the same or different protocols. A device needs a separate profile for each instance.

## Inbound servers

- **WireGuard** uses the Linux kernel module and `wg`. Each instance needs an interface, server key, UDP port and address pools. Docker is optional for a WireGuard-only gateway.
- **AmneziaWG** supports 1.5, 2.0 and 3.1. Create a separate instance for each version. The Go engine runs in a container with access to `/dev/net/tun`. All three versions support the [kernel module](operations.md#choosing-an-amneziawg-engine).
- **OpenVPN** uses TCP or UDP. Select the transport when creating the instance. The server interface takes the first address of the subnet.
- **IKEv2** uses strongSwan, requires Linux XFRM and occupies UDP ports 500 and 4500.
- **VLESS Reality** and **Shadowsocks** use Xray-core. The agent derives a loopback TCP API port from each instance ID (20000–29999). Keep that port free. Set the SNI and Reality destination for VLESS. Shadowsocks uses `2022-blake3-aes-256-gcm`. See [Xray setup](operations.md#xray-inbounds).

## Exits

Choose WireGuard, AmneziaWG, SOCKS5 or WARP. SOCKS5 and WARP require a sing-box container and access to `/dev/net/tun`. SOCKS5 supports connections with or without a username and password. Transfer AmneziaWG parameters to the external server manually. See [exit settings](operations.md#other-inbounds-and-exits).

## Images

All gateways need `ip` and `nft`. Container engines need Docker. The agent checks `/dev/net/tun` for containerized AWG, OpenVPN, IKEv2, SOCKS5 and WARP. Xray skips this device check. IKEv2 also requires `xfrm_interface`.

The agent accepts Linux amd64 and arm64 image IDs from the [release packages](../build/engines.sh), [main registry](../internal/domain/release.go) and [AmneziaWG registry](../internal/domain/awg_release.go). Depending on Docker storage, the local ID identifies the OCI index or image configuration. The agent checks container ownership, image and process state.

## Client formats

- WireGuard and AmneziaWG use a `.conf` file or a QR code containing the configuration. Under AmneziaVPN, download a `.vpn` file, display a QR code or copy the `vpn://` link to import the profile into the app.
- OpenVPN uses an `.ovpn` file.
- IKEv2 uses a `swanctl.zip` archive. Extract it before use.
- VLESS Reality and Shadowsocks support Xray JSON, a URI or a QR code containing the URI. For AmneziaVPN, choose JSON. Its scanner may not recognize `vless://` or `ss://` links, and `ss://` import depends on how the Shadowsocks 2022 credentials are encoded.

A one-time link serves the default profile file (`.conf`, `.ovpn`, `.zip` or `.json`). To share a `.vpn` file, download it separately from the panel.

Profiles contain secrets. Share them only with the device owner. Import support depends on the client and platform.
