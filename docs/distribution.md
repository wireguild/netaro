# Netaro release contents

**English** · [Русский](distribution.ru.md)

The [release workflow](../.github/workflows/release.yml) publishes `install.sh`, Linux amd64 and arm64 binaries, `netaro.tar.gz` and checksums. The archive includes Netaro source, documentation, tests, build recipes and both executables under `netaro/build/release-bin/`.

For a systemd installation, use either the full archive or `netaro-install-linux-ARCH.tar.gz` for the host architecture (`amd64` or `arm64`). For an update from a local file with `netaro update`, use the full archive and its checksum. Only the full archive includes `scripts/apply-update.sh`.

The installer saves `/opt/netaro/install.sh` with mode `0755` and creates the `/usr/local/bin/netaro-setup` symlink if the path is free. Updates replace the script alongside the binary and create the link if missing. Rollback restores the previous script. Uninstall removes the link only if it points to `/opt/netaro/install.sh`.

The installer copies `update.sh`, `engines.sh` and `uninstall.sh` from `netaro/scripts/` to `/opt/netaro/scripts/`. The CLI runs these files through Bash. The binary contains no embedded maintenance scripts.

Download files and checksums from the same release. In the download directory, run the first command for the archive or the second for both standalone binaries.

```bash
sha256sum -c netaro.tar.gz.sha256
sha256sum -c netaro-binaries.sha256
```

The `netaro/build/release-bin/` directory includes four engine archives per architecture, their checksums and image IDs. The [build script](../build/engines.sh) extracts the IDs from the archives. The agent embeds the IDs for its target architecture at build time.

Netaro code uses the [MIT license](../LICENSE). Third-party components have their own licenses. When distributing images, match versions, sources and notices to the build recipes for [AmneziaWG](../build/awg.Dockerfile), [Xray](../tests/phase0/Dockerfile), [OpenVPN and strongSwan](../tests/pki.Dockerfile) and [sing-box](../tests/egress.Dockerfile).
