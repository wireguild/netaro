FROM ghcr.io/xtls/xray-core@sha256:9812e382e229e9ed63fd179bf1a4e3fe244c12ff3ae4fd8128745d79c87575ab AS xray
FROM alpine:3.24@sha256:f59abe656b692d901e184be3445e084786602108599d2a51d229c0f5a48c71bf
RUN apk add --no-cache bash socat iproute2 wireguard-tools nftables iptables openssl jq coreutils
COPY --from=xray /usr/local/bin/xray /usr/local/bin/xray
RUN xray version
