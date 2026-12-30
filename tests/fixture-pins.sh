#!/usr/bin/env bash
# Sourced by the host-side integration tests. Only accept the exact linker
# input shipped in the official installer, never pins derived from local tags.
load_fixture_pins() {
    fixture_flags=(-tags nofrontend)
    fixture_pins=
    local arch file expected actual
    if [[ ${NETARO_TEST_LOCAL_BUILDS:-} == yes ]]; then return; fi
    arch=$(go env GOARCH)
    file=${NETARO_FIXTURE_DIR:-artifacts/v1.0.0-rc.12}/pins-$arch
    if [[ -z ${NETARO_FIXTURE_DIR:-} && ! -e $file ]]; then return; fi
    case "$arch" in
        arm64) expected=a5a68ee645742ce2299f48edde946d0ba53dc2f0106a09e79d6cc99921ccc7ef ;;
        amd64) expected=c1b7e07010e5ee015080d2b6a83f8c727f24cf771fd4a5c97fc339d42e9beea8 ;;
        *) echo "Unsupported fixture architecture: $arch" >&2; return 1 ;;
    esac
    fixture_pins=$(<"$file")
    actual=$(printf '%s\n' "$fixture_pins" | sha256sum)
    if [[ ${actual%% *} != "$expected" ]]; then
        echo "Invalid v1.0.0-rc.12 release manifest: $file" >&2
        return 1
    fi
    echo "Verified v1.0.0-rc.12 release manifest for $arch"
    fixture_flags+=(-ldflags "-X github.com/wireguild/netaro/internal/domain.enginePins=$fixture_pins")
}

check_fixture_id() {
    if [[ -n $fixture_pins && ( ! $2 =~ ^sha256:[0-9a-f]{64}$ || ,$fixture_pins, != *",$1=$2,"* ) ]]; then
        echo "$1=$2 does not match the v1.0.0-rc.12 release manifest" >&2
        return 1
    fi
}

fixture_go_test() {
    go test "${fixture_flags[@]}" "$@"
}
