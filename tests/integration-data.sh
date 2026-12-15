#!/usr/bin/env bash
# Populate a project-local cache. Only publish files that match the pinned bytes.
set -euo pipefail

cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.."
cache=$PWD/.cache/integration
arch=${1:?expected the Linux image architecture}
mkdir -p "$cache/feeds"
stage=$(mktemp -d "$cache/.download.XXXXXXXX")
trap 'rm -rf -- "$stage"' EXIT

matches() {
  local sum
  sum=$(shasum -a 256 < "$1") || return 1
  [[ ${sum%% *} == "$2" ]]
}

fetch() {
  local name=$1 sha=$2 url=$3 file="$cache/$1" tmp="$stage/${1##*/}"
  if [[ -f $file && ! -L $file ]] && matches "$file" "$sha"; then
    printf 'Verified %s\n' "$name"
    return
  fi
  printf 'Downloading %s\n' "$name"
  curl --proto '=https' --proto-redir '=https' -fsSL --retry 3 --connect-timeout 15 --max-time 300 "$url" -o "$tmp"
  if ! matches "$tmp" "$sha"; then
    printf 'SHA-256 mismatch for %s (expected %s)\n' "$name" "$sha" >&2
    exit 1
  fi
  mv -f "$tmp" "$file"
}

runet=https://github.com/runetfreedom/russia-v2ray-rules-dat/releases/download/202612141954
fetch feeds/netaro-geosite.dat 4bc8b06c0e57bac9970e33d687a1a82539e6ad0b44155c960bcba874c244cd9f "$runet/geosite.dat"
fetch feeds/netaro-geoip.dat 5b61d5a98d7971f9300bab2d5bd0541dc509f8683ca7cd7dd6e6191c9dbafd29 "$runet/geoip.dat"
fetch feeds/netaro-youtube.srs f83d78439f04b59796f51e16183be70b4e3af1bc8e38991791d90ac8940d0dfd \
  https://raw.githubusercontent.com/SagerNet/sing-geosite/29e228229b5fa1a076f5bb02105788a294b3ddbb/geosite-youtube.srs
fetch feeds/netaro-catalog-geoip-ru.srs 77bc1d9328af24e5e79cac3e0c6e6964695a7049c4d65e4beea858f0845595eb \
  https://raw.githubusercontent.com/SagerNet/sing-geoip/c948ee42f8a031c96bda72b172dc97a9906083d5/geoip-ru.srs
fetch feeds/netaro-catalog-v2ray-rules-dat-geoip.dat 51f2d65dc6427334235b09e1477963c087241d25f0c16bbf9da744d1f4b51013 \
  https://github.com/Loyalsoldier/v2ray-rules-dat/releases/download/202612132204/geoip.dat
fetch feeds/netaro-catalog-Iran-v2ray-rules-geoip.dat 48a9c468e339b343fb9718780756ad3775dac07ca19600cb42c9cef91f4b3947 \
  https://github.com/Chocolate4U/Iran-v2ray-rules/releases/download/202612131928/geoip.dat
fetch feeds/netaro-catalog-raw.githubusercontent.com-blackbook.txt 03a7386cec7590352eef72a0cc64c2c87339a5ab1701b4f419e33684e6d40b74 \
  https://raw.githubusercontent.com/stamparm/blackbook/58ca48c8e28c3bbbd36dc7f492cde21e1b578429/blackbook.txt
# The providers serve rolling files. Use versioned copies of both feeds.
fetch feeds/netaro-catalog-.-phishing_army_blocklist.txt 854651e6c76d7998c7355801dc30b6c5c01a29af17fcd23c81b8795e30a358af \
  https://raw.githubusercontent.com/AdguardTeam/HostlistsRegistry/cb08342d1ccfdd1da586ae23f602d0e598f7f9c6/assets/filter_18.txt
fetch feeds/netaro-catalog-.-cloud.json a3033f6a03a00e3210c4b7f06da83e4a7c1082780d7087a4f8a3306072f5506b \
  https://raw.githubusercontent.com/kubernetes/registry.k8s.io/1a26f98969f2cf653e9d9b9979f0f7dbc1700197/pkg/net/cloudcidrs/internal/ranges2go/data/gcp-cloud.json

# Ubuntu Noble minimal cloud images, release-20261211/SHA256SUMS.
case "$arch" in
  arm64) sha=7796da5675bf13d2a9b7308b51b655433c4d405b5740994c75bab60ecb72b200 ;;
  amd64) sha=998917f30f02a11770923b651ee0b8526b54096b375981b4b3d1fbf232e59b60 ;;
  *) printf 'Unsupported guest architecture: %s\n' "$arch" >&2; exit 1 ;;
esac
fetch "ubuntu-$arch.img" "$sha" \
  "https://cloud-images.ubuntu.com/minimal/releases/noble/release-20261211/ubuntu-24.04-minimal-cloudimg-$arch.img"
