ARG PKI_IMAGE=netaro-pki
FROM ${PKI_IMAGE}
RUN apk add --no-cache linux-virt kmod cpio gzip
