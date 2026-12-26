#!/usr/bin/env bash
# shellcheck disable=SC2016
set -euo pipefail
cd "$(dirname "$0")/.."
export FIXTURE
FIXTURE=$(mktemp -d "${TMPDIR:-/tmp}/netaro.XXXXXXXXXX")
trap 'rm -rf -- "$FIXTURE"' EXIT
sed -e 's|^base=/opt/netaro$|base=$FIXTURE/netaro|' \
    -e 's|^export PATH=.*|export PATH=$FIXTURE/bin:$PATH|' \
    -e 's|^\[\[ $EUID .*|:|' scripts/engines.sh >"$FIXTURE/engines"
cd "$FIXTURE"
grep -Fxq 'base=$FIXTURE/netaro' engines
mkdir -p netaro/gateway/agent bin
touch netaro/gateway/agent/identity
old=sha256:$(printf '%064d' 1)
new=sha256:$(printf '%064d' 2)
tag=xray-amd64
echo "$old" >"netaro-engine:$tag"
echo "netaro-engine:$tag $old" >netaro/gateway/engine-images
printf 'OTHER=keep\nNETARO_XRAY_IMAGE=%s\n' "$old" >netaro/gateway/environment
echo "$new" >candidate
echo "$new" >"$tag.tar.gz"
sha256sum "$tag.tar.gz" | cut -d" " -f1 >digest
cat >bin/stub <<'STUB'
#!/usr/bin/env bash
set -eu
cd "$FIXTURE"
case ${0##*/} in
  uname) echo x86_64 ;;
  sleep|flock) exit 0 ;;
  timeout) shift; exec "$@" ;;
  systemctl)
    if [[ $1 == restart && -f fail ]]; then rm fail; exit 1; fi ;;
  curl) cp "$(basename "${!#}")" "${10}" ;;
  docker)
    case $1 in
      image)
        if [[ $2 == rm ]]; then rm "$3"
        elif [[ $4 == *Labels* ]]; then if [[ -f updated ]]; then cat digest; else echo none; fi
        elif [[ $4 == *Architecture* ]]; then echo linux/amd64
        else cat "${!#}"; fi ;;
      ps) echo netaro-test ;;
      inspect)
        if [[ $3 == *Running* ]]; then
          echo "$(cat netaro-engine:xray-amd64) true"
        else cat netaro-engine:xray-amd64; fi ;;
      build)
        while [[ $1 != --iidfile ]]; do shift; done
        cp candidate "$2" ;;
      tag) echo "$2" >"$3" ;;
      run) [[ ! -e incompatible ]] ;;
      *) exit 1 ;;
    esac ;;
esac
STUB
chmod +x bin/stub
for cmd in uname flock sleep timeout systemctl docker curl; do ln -s stub "bin/$cmd"; done
cat >netaro/gateway/netaro <<'STUB'
#!/usr/bin/env bash
if [[ $1 == engine-source ]]; then
  echo "2.0.0 $(cat "$FIXTURE/digest") https://github.com/test/xray-amd64.tar.gz"
  exit
fi
[[ $1 == check-engines && $2 == NETARO_XRAY_IMAGE && -n $NETARO_XRAY_IMAGE ]]
STUB
chmod +x netaro/gateway/netaro
verify() {
  grep -Fxq "NETARO_XRAY_IMAGE=$1" netaro/gateway/environment
  grep -Fxq OTHER=keep netaro/gateway/environment
  grep -Fxq "netaro-engine:$tag $1" netaro/gateway/engine-images
  grep -Fxq "$1" "netaro-engine:$tag"
}
reject() {
  if bash engines update xray; then exit 1; fi
  verify "$old"
  [[ ! -e netaro/engine-pins && ! -e netaro/engine-previous ]]
}
bash engines check
grep -Fxq 2.0.0 netaro/available-xray
verify "$old"
echo invalid >>"$tag.tar.gz"
reject
echo "$new" >"$tag.tar.gz"
touch incompatible
reject
rm incompatible
touch fail
reject
[[ ! -e fail ]]
bash engines update
verify "$new"
grep -Fxq "NETARO_XRAY_IMAGE=$new" netaro/engine-pins
grep -Fxq "$old" "netaro-previous:$tag"
touch updated fail
bash engines update xray
[[ -e fail ]]
rm fail
verify "$new"
bash engines rollback xray
verify "$old"
grep -Fxq "$new" "netaro-previous:$tag"
echo 'Gateway engine tests passed'
