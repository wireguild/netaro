# The managed AmneziaWG server loads its configuration from the node database.
# Keep the amneziawg-go and awg versions in sync with the panel image.

ARG AWG_GO_REF=v3.1.20261116
ARG AWG_GO_SHA=08fe3d33bbb116be09a6183d02609311b8b0c9e8
ARG AWG_TOOLS_REF=v3.1.20260812
ARG AWG_TOOLS_SHA=ee0f0a9aa34ff0a0da4b3433b9512781cfe02843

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

FROM alpine:3.24@sha256:f59abe656b692d901e184be3445e084786602108599d2a51d229c0f5a48c71bf
LABEL org.opencontainers.image.source="https://github.com/wireguild/netaro"
# awg-quick uses iproute2 for links and routes. start.sh uses iptables for client NAT.
# nftables applies rules before the panel starts. kmod loads the kernel module from the mounted /lib/modules.
RUN apk add --no-cache bash dumb-init iproute2 iptables nftables kmod ca-certificates \
    && test -s /etc/ssl/certs/ca-certificates.crt
COPY --from=awg-go /out/amneziawg-go /usr/bin/amneziawg-go
COPY --from=awg-tools /out/awg /usr/bin/awg
COPY --from=awg-tools /out/awg-quick /usr/bin/awg-quick
COPY build/awg/start.sh /opt/amnezia/start.sh
RUN chmod a+x /opt/amnezia/start.sh

HEALTHCHECK --interval=5s --timeout=2s --retries=3 CMD ["sh", "-ec", "test -f /run/amneziawg-ready && awg show awg0 listen-port >/dev/null"]
ENTRYPOINT [ "dumb-init", "/opt/amnezia/start.sh" ]
CMD [ "" ]
