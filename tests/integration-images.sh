#!/usr/bin/env bash
# Sourced by integration.sh. The installer and the release linker input have
# independent checksums. Never derive an allowlist from the local Docker store.
source tests/fixture-pins.sh

verify_installer() {
    local expected
    case "$1" in
        arm64) expected=9529e70cae7ecfca16569ffb265f7874c1aecd08774b3223b2de88c1bf894886 ;;
        amd64) expected=1c1c6647b51e78787bebdb82eeb41db4799203d7928d330b4856b8e85245227f ;;
        *) echo "Unsupported installer architecture: $1" >&2; return 1 ;;
    esac
    printf '%s  %s\n' "$expected" "$2" | sha256sum -c -
}

prepare_release_images() {
    local arch=$1 dir=$2 archive assets engine key tag info
    archive=netaro-install-linux-$arch.tar.gz
    assets=$dir/netaro/build/release-bin
    curl -q -fsSL --proto '=https' --retry 3 --max-time 300 \
        "https://github.com/wireguild/netaro/releases/download/v1.0.0-rc.12/$archive" -o "$dir/$archive"
    verify_installer "$arch" "$dir/$archive"
    tar -xzf "$dir/$archive" -C "$dir" netaro/build/release-bin
    (cd "$assets" && sha256sum -c ./*-"$arch".sha256)
    export NETARO_FIXTURE_DIR="$dir"
    awk -v arch="$arch" '$1 != arch {exit 1} {print $2 "=" $3}' \
        "$assets"/{awg,xray,pki,egress}-"$arch".ids | paste -sd, - >"$dir/pins-$arch"
    load_fixture_pins

    for engine in awg xray pki egress; do
        tag=netaro-engine:$engine-$arch
        # The release archive carries this tag. Never replace an unrelated image.
        if ! docker image inspect "$tag" >/dev/null 2>&1; then
            docker load -i "$assets/$engine-$arch.tar.gz"
        fi
        info=$(docker image inspect --format '{{.Id}} {{.Os}}/{{.Architecture}}' "$tag")
        [[ ${info#* } == "linux/$arch" ]] || { echo "Wrong platform: $tag $info" >&2; return 1; }
        key=NETARO_${engine^^}_IMAGE
        if [[ $engine == egress ]]; then key=NETARO_EXIT_IMAGE; fi
        check_fixture_id "$key" "${info%% *}"
        echo "Verified $tag $info"
    done
    export NETARO_FIXTURE_AWG=netaro-engine:awg-$arch NETARO_FIXTURE_PHASE=netaro-engine:xray-$arch
    export NETARO_FIXTURE_PKI=netaro-engine:pki-$arch NETARO_FIXTURE_EGRESS=netaro-engine:egress-$arch
}

prepare_integration_images() {
    local arch=$1 dir=$2 prefix=$3 emulator
    [[ $arch == "$(go env GOARCH)" ]] || { echo "Docker and Go test architectures must match" >&2; return 1; }
    if [[ ${NETARO_TEST_LOCAL_BUILDS:-} != yes ]]; then
        prepare_release_images "$arch" "$dir"
    fi
    # nginx:1.31.4-alpine3.24, shared index for amd64 and arm64.
    export NETARO_FIXTURE_NGINX=nginx@sha256:db35bfc6b2951e7f8a72db5db120288c127ffaeeb4a6d4b95a26fead017d5913
    if ! docker image inspect "$NETARO_FIXTURE_NGINX" >/dev/null 2>&1; then
        docker pull --platform "linux/$arch" "$NETARO_FIXTURE_NGINX"
    fi
    export NETARO_FIXTURE_VM=$prefix-vm
    docker build --platform "linux/$arch" --build-arg "PKI_IMAGE=${NETARO_FIXTURE_PKI:-netaro-pki}" \
        -t "$NETARO_FIXTURE_VM" - <tests/xfrm.Dockerfile
    if [[ $arch == arm64 ]]; then emulator=qemu-system-aarch64; else emulator=qemu-system-x86_64; fi
    if [[ -z ${NETARO_QEMU_IMAGE:-} ]] && ! (command -v "$emulator" && command -v qemu-img) >/dev/null; then
        export NETARO_QEMU_IMAGE=$prefix-qemu
        docker build -t "$NETARO_QEMU_IMAGE" - <tests/qemu.Dockerfile
    fi
}
