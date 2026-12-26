#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/.."
work=$(mktemp -d "${TMPDIR:-/tmp}/netaro.XXXXXXXXXX")
trap 'rm -rf -- "$work"' EXIT
export OUTPUT=$work
config=$(printf '%064d' 1)
index=$(printf '%064d' 2)
mkdir -p "$work/blobs/sha256"
for format in docker oci; do
  files=()
  path=$config.json
  if [[ $format == oci ]]; then
    path=blobs/sha256/$config
    printf '{"manifests":[{"digest":"sha256:%s"}]}' "$index" >"$work/index.json"
    files+=(index.json)
  fi
  printf '[{"Config":"%s"}]' "$path" >"$work/manifest.json"
  echo '{"os":"linux","architecture":"amd64"}' >"$work/$path"
  for name in awg xray pki egress; do
    tar -czf "$work/$name-amd64.tar.gz" -C "$work" manifest.json "$path" "${files[@]}"
  done
  bash build/engines.sh amd64 --pins-only
  grep -Fxq "amd64 NETARO_EXIT_IMAGE sha256:$config" "$work/egress-amd64.ids"
  if [[ $format == oci ]]; then
    grep -Fxq "amd64 NETARO_AWG_IMAGE sha256:$index" "$work/awg-amd64.ids"
  fi
done
# Supply every archive so only the architecture mismatch can reject this set.
for name in awg xray pki egress; do
  cp "$work/$name-amd64.tar.gz" "$work/$name-arm64.tar.gz"
done
if bash build/engines.sh arm64 --pins-only; then exit 1; fi
