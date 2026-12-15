# Netaro manages AmneziaWG clients, servers and chained routes.
# Build amneziawg-go and awg (AWG 3.1) from Amnezia sources and hev-socks5-tunnel for SOCKS5 exits.
# Copy lego from the official image.
#
# Tags can move. Pin third-party sources by commit and images by SHA-256 digest.
# A mismatch stops the build.
# Update the version label (*_REF) and commit (*_SHA) together.
# Keep the AmneziaWG versions in sync with build/awg.Dockerfile.

ARG AWG_GO_REF=v3.1.20261116
ARG AWG_GO_SHA=08fe3d33bbb116be09a6183d02609311b8b0c9e8
ARG AWG_TOOLS_REF=v3.1.20260812
ARG AWG_TOOLS_SHA=ee0f0a9aa34ff0a0da4b3433b9512781cfe02843
ARG LEGO_IMAGE=goacme/lego:v5.7.0@sha256:9fe6151508c0e1ddc51a6d3e474353520f4b008782bf0c6d31676da72e6d4766
# Keep 2.19.3 because 2.20.0 reduces SOCKS5 throughput when rate limiting is active.
ARG HEV_REF=2.19.3
ARG HEV_SHA=c5584feca8f6df70ee53eb2879e034b849a3d15a
ARG NETARO_BINARY_STAGE=netaro

FROM ${LEGO_IMAGE} AS lego

FROM golang:1.27.5-alpine@sha256:116c17d8c68fa18fe4d06e6701246279c4640780f2b45d91282fa33b3bc8e3b1 AS awg-go
ARG AWG_GO_SHA
RUN apk add --no-cache git
WORKDIR /src
RUN git init -q . && git remote add origin https://github.com/amnezia-vpn/amneziawg-go \
 && git fetch -q --depth 1 origin "${AWG_GO_SHA}" && git checkout -q FETCH_HEAD \
 && test "$(git rev-parse HEAD)" = "${AWG_GO_SHA}"
# Upstream prints a kernel-support claim without probing for a usable module.
# Netaro deliberately selects userspace; report that choice without claiming
# that the host provides a compatible kernel engine.
RUN awk '\
      $0 == "\twarning()" { \
        print "\tfmt.Fprintln(os.Stderr, \"Using userspace AmneziaWG (amneziawg-go).\")"; \
        patched++; next; \
      } \
      { print } \
      END { exit patched != 1 }' main.go > /tmp/netaro-awg-main.go \
 && cat /tmp/netaro-awg-main.go > main.go \
 && CGO_ENABLED=0 go build -trimpath -ldflags "-s -w" -o /out/amneziawg-go .

FROM alpine:3.24@sha256:f59abe656b692d901e184be3445e084786602108599d2a51d229c0f5a48c71bf AS awg-tools
ARG AWG_TOOLS_SHA
RUN apk add --no-cache git build-base linux-headers
# Link awg statically so the host can use the same binary in host mode.
WORKDIR /src
RUN git init -q . && git remote add origin https://github.com/amnezia-vpn/amneziawg-tools \
 && git fetch -q --depth 1 origin "${AWG_TOOLS_SHA}" && git checkout -q FETCH_HEAD \
 && test "$(git rev-parse HEAD)" = "${AWG_TOOLS_SHA}" \
 && make -C /src/src -j"$(nproc)" LDFLAGS=-static \
 && install -D -m 0755 /src/src/wg /out/awg \
 && awk '{ print } \
      index($0, "add_if() {") == 1 { \
        print "\tif [[ -r \"${CONFIG_FILE%.conf}.netaro-engine\" ]] && [[ $(<\"${CONFIG_FILE%.conf}.netaro-engine\") == go ]]; then"; \
        print "\t\tcmd \"${WG_QUICK_USERSPACE_IMPLEMENTATION:-amneziawg-go}\" \"$INTERFACE\""; \
        print "\t\treturn"; \
        print "\tfi"; \
        patched++; \
      } \
      END { exit patched != 1 }' /src/src/wg-quick/linux.bash > /tmp/awg-quick \
 && install -D -m 0755 /tmp/awg-quick /out/awg-quick

# hev-socks5-tunnel (MIT) connects a TUN device to a SOCKS5 proxy.
# The pinned hev commit also pins its Git submodules.
# Give the overflow detector a 64 KiB signal stack. Since 1.2.6 (Alpine 3.24), musl checks
# sysconf(_SC_MINSIGSTKSZ), about 13 KiB on Intel AMX CPUs (4th-generation Xeon and later).
# With SIGSTKSZ (8 KiB), sigaltstack failed and hev silently exited with code 254, preventing SOCKS5 startup.
FROM alpine:3.24@sha256:f59abe656b692d901e184be3445e084786602108599d2a51d229c0f5a48c71bf AS hev
ARG HEV_SHA
ARG HEV_SIGSTACK=third-part/hev-task-system/src/lib/misc/hev-task-stack-detector.c
RUN apk add --no-cache git make gcc musl-dev linux-headers
WORKDIR /src
RUN git init -q . && git remote add origin https://github.com/heiher/hev-socks5-tunnel \
 && git fetch -q --depth 1 origin "${HEV_SHA}" && git checkout -q FETCH_HEAD \
 && test "$(git rev-parse HEAD)" = "${HEV_SHA}" \
 && git submodule -q update --init --recursive --depth 1 \
 && awk '{ \
        tail = $0; line = ""; \
        while ((pos = index(tail, "SIGSTKSZ")) != 0) { \
          line = line substr(tail, 1, pos - 1) "(64 * 1024)"; \
          tail = substr(tail, pos + length("SIGSTKSZ")); \
        } \
        line = line tail; \
        if (index(line, "(64 * 1024)")) patched++; \
        print line; \
      } \
      END { exit patched != 2 }' "/src/${HEV_SIGSTACK}" > /tmp/hev-stack.c \
 && cat /tmp/hev-stack.c > "/src/${HEV_SIGSTACK}" \
 && make -C /src -j"$(nproc)" ENABLE_STATIC=1 \
 && install -D -m 0755 /src/bin/hev-socks5-tunnel /out/hev-socks5-tunnel

FROM --platform=$BUILDPLATFORM node:24-alpine@sha256:c20202e30389495313c0525dea9595a486ff2b09dda6bdf40bf95706e2498a54 AS frontend
WORKDIR /src/frontend
RUN corepack enable pnpm
COPY frontend/package.json frontend/pnpm-lock.yaml frontend/pnpm-workspace.yaml ./
RUN pnpm install --frozen-lockfile
COPY frontend ./
RUN pnpm run build

FROM --platform=$BUILDPLATFORM golang:1.27.5-alpine@sha256:116c17d8c68fa18fe4d06e6701246279c4640780f2b45d91282fa33b3bc8e3b1 AS netaro
WORKDIR /src
COPY go.mod go.sum ./
COPY cmd ./cmd
COPY internal ./internal
COPY --from=frontend /src/internal/web/ui/static/console ./internal/web/ui/static/console
COPY build/ ./build/
ARG VERSION
ARG TARGETARCH
RUN if [ -z "$VERSION" ] && [ -f build/VERSION ]; then VERSION=$(cat build/VERSION); fi \
 && case "$VERSION" in *[!a-zA-Z0-9._+-]*) exit 1 ;; esac \
 && CGO_ENABLED=0 GOARCH="$TARGETARCH" go build -trimpath -ldflags "-s -w -X github.com/wireguild/netaro/internal/panel.buildVersionOverride=$VERSION" -o /out/netaro ./cmd/netaro

FROM scratch AS binary
COPY --from=netaro /out/netaro /netaro

FROM scratch AS release-binary
ARG TARGETARCH
COPY --chmod=0755 build/release-bin/netaro-linux-${TARGETARCH} /out/netaro

FROM ${NETARO_BINARY_STAGE} AS runtime-binary

FROM alpine:3.24@sha256:f59abe656b692d901e184be3445e084786602108599d2a51d229c0f5a48c71bf AS master
RUN apk add --no-cache ca-certificates && test -s /etc/ssl/certs/ca-certificates.crt
COPY --from=lego /lego /usr/bin/lego
COPY --from=runtime-binary /out/netaro /usr/bin/netaro
COPY LICENSE /usr/share/licenses/netaro/LICENSE
ENTRYPOINT ["netaro"]

FROM alpine:3.24@sha256:f59abe656b692d901e184be3445e084786602108599d2a51d229c0f5a48c71bf AS manager
LABEL org.opencontainers.image.title="Netaro"
RUN apk add --no-cache iproute2 iproute2-tc nftables util-linux-misc procps-ng ca-certificates openssl bash curl wireguard-tools-wg wireguard-go \
    && test -s /etc/ssl/certs/ca-certificates.crt
COPY --from=awg-go /out/amneziawg-go /usr/bin/amneziawg-go
COPY --from=awg-tools /out/awg /usr/bin/awg
COPY --from=awg-tools /out/awg-quick /usr/bin/awg-quick
COPY --from=lego /lego /usr/bin/lego
COPY --from=hev /out/hev-socks5-tunnel /usr/bin/hev-socks5-tunnel
COPY --from=runtime-binary /out/netaro /usr/bin/netaro
COPY LICENSE /usr/share/licenses/netaro/LICENSE
WORKDIR /opt/netaro
VOLUME ["/data"]
STOPSIGNAL SIGTERM
HEALTHCHECK --interval=30s --timeout=5s --start-period=120s CMD ["netaro", "cluster", "vpn-port", "--data", "/data/cluster", "--node-db", "/data/node.sqlite"]
CMD ["netaro", "cluster", "vpn", "--data", "/data/cluster", "--node-db", "/data/node.sqlite"]
