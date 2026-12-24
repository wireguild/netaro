ARG AWG_GO_SHA=08fe3d33bbb116be09a6183d02609311b8b0c9e8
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
 && install -D -m 0755 /src/src/wg /out/awg

FROM alpine:3.24@sha256:f59abe656b692d901e184be3445e084786602108599d2a51d229c0f5a48c71bf
LABEL org.opencontainers.image.source="https://github.com/wireguild/netaro"
# The agent configures the interface with awg. Test clients also use bash and ip.
RUN apk add --no-cache bash iproute2
COPY --from=awg-go /out/amneziawg-go /usr/bin/amneziawg-go
COPY --from=awg-tools /out/awg /usr/bin/awg
ENTRYPOINT ["amneziawg-go"]
