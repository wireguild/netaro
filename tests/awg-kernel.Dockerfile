FROM netaro-xfrm-vm AS builder
RUN apk add --no-cache linux-virt linux-virt-dev build-base perl elfutils-dev openssl-dev
COPY src /src
RUN make -C /src -j4 KERNELRELEASE="$(ls /lib/modules | grep -- -virt$ | sort -V | tail -1)" && strip -g /src/amneziawg.ko
FROM netaro-xfrm-vm
RUN apk add --no-cache linux-virt
COPY --from=builder /src/amneziawg.ko /amneziawg.ko
RUN k=$(ls /lib/modules | grep -- -virt$ | sort -V | tail -1) && mkdir -p /lib/modules/$k/extra && mv /amneziawg.ko /lib/modules/$k/extra/ && depmod "$k"
RUN apk add --no-cache docker-cli docker-engine
