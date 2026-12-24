#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/.."
arch=${1:?expected amd64 or arm64}
[[ $arch == amd64 || $arch == arm64 ]]
out=${OUTPUT:-build/release-bin}
mkdir -p "$out"
if [[ ${2:-} != --pins-only ]]; then
  build=(docker build --platform "linux/$arch" --provenance=false)
  "${build[@]}" -t "netaro-engine:awg-$arch" -f build/awg.Dockerfile .
  "${build[@]}" -t "netaro-engine:xray-$arch" - < tests/phase0/Dockerfile
  for n in pki egress; do
    sed "s/^FROM netaro-phase0$/FROM netaro-engine:xray-$arch/" "tests/$n.Dockerfile" |
      "${build[@]}" -t "netaro-engine:$n-$arch" -
  done
fi
for n in awg xray pki egress; do
  tag=$n-$arch
  if [[ ${2:-} != --pins-only ]]; then
    docker save "netaro-engine:$tag" | gzip -n > "$out/$tag.tar.gz"
    (cd "$out"; sha256sum "$tag.tar.gz" > "$tag.sha256")
  fi
  python3 - "$out/$tag.tar.gz" "$n" "$arch" <<'PY' > "$out/$tag.ids"
import json, sys, tarfile
path, name, arch = sys.argv[1:]
with tarfile.open(path) as archive:
    entry, = json.load(archive.extractfile("manifest.json"))
    config = entry["Config"]
    image = json.load(archive.extractfile(config))
    if (image["os"], image["architecture"]) != ("linux", arch):
        raise ValueError("unexpected platform")
    ids = ["sha256:" + config.split("/")[-1].removesuffix(".json")]
    if "index.json" in archive.getnames():
        ids.extend(m["digest"] for m in json.load(archive.extractfile("index.json"))["manifests"])
    key = "EXIT" if name == "egress" else name.upper()
    for digest in ids:
        print(arch, "NETARO_" + key + "_IMAGE", digest)
PY
done
awk -v arch="$arch" '$1 != arch {exit 1} {print $2 "=" $3}' \
  "$out"/{awg,xray,pki,egress}-"$arch".ids | paste -sd, - > "$out/pins-$arch"
