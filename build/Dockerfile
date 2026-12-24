ARG NETARO_BINARY_STAGE=netaro
FROM --platform=$BUILDPLATFORM node:24-alpine@sha256:c20202e30389495313c0525dea9595a486ff2b09dda6bdf40bf95706e2498a54 AS frontend
WORKDIR /src/frontend
RUN corepack enable pnpm
COPY frontend/package.json frontend/pnpm-lock.yaml frontend/pnpm-workspace.yaml ./
RUN pnpm install --frozen-lockfile
COPY frontend ./
RUN pnpm run build

FROM --platform=$BUILDPLATFORM golang:1.27.5-alpine@sha256:116c17d8c68fa18fe4d06e6701246279c4640780f2b45d91282fa33b3bc8e3b1 AS netaro
WORKDIR /src
# Dockerfile.dockerignore selects the product sources and optional vendored modules.
COPY . ./
COPY --from=frontend /src/frontend/dist ./frontend/dist
ARG VERSION
ARG ENGINE_PINS
ARG TARGETARCH
RUN if [ -z "$VERSION" ] && [ -f build/VERSION ]; then VERSION=$(cat build/VERSION); fi \
 && case "$VERSION" in *[!a-zA-Z0-9._+-]*) exit 1 ;; esac \
 && CGO_ENABLED=0 GOARCH="$TARGETARCH" go build -trimpath -ldflags "-s -w -X github.com/wireguild/netaro/internal/buildinfo.buildVersionOverride=$VERSION -X github.com/wireguild/netaro/internal/domain.enginePins=$ENGINE_PINS" -o /out/netaro ./cmd/netaro

FROM scratch AS binary
COPY --from=netaro /out/netaro /netaro

FROM scratch AS release-binary
ARG TARGETARCH
COPY --chmod=0755 build/release-bin/netaro-linux-${TARGETARCH} /out/netaro

FROM ${NETARO_BINARY_STAGE} AS runtime-binary
FROM alpine:3.24@sha256:f59abe656b692d901e184be3445e084786602108599d2a51d229c0f5a48c71bf AS master
RUN test -s /etc/ssl/certs/ca-certificates.crt && mkdir /data && chown 10001:10001 /data
COPY --from=runtime-binary /out/netaro /usr/bin/netaro
COPY LICENSE /usr/share/licenses/netaro/LICENSE
USER 10001:10001
ENTRYPOINT ["netaro"]
CMD ["master", "/data/master", "[::]:443"]
