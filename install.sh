#!/usr/bin/env bash

# Install or manage a Netaro router.
set -uo pipefail

REPO="${AWGR_REPO:-}"
BRANCH="${AWGR_BRANCH:-}"
INSTALL_DIR="${AWGR_DIR:-/opt/netaro}"

curl() { command curl ${AWGR_FROM:+--interface "$AWGR_FROM"} "$@"; }

usage() {
  printf '%s\n' 'Install a panel with its own gateway by default. Use --join on a new server to accept an invitation.'
  printf '%s\n' 'Usage: install.sh [--join | --promote | --demote | --info | --restart | --update | --uninstall | --install-kernel]'
}

fail() { printf '%s\n' "$*" >&2; exit 1; }

ensure_ca_certificates() {
  local bundle=/etc/ssl/certs/ca-certificates.crt
  [ -s "$bundle" ] && return 0
  command -v apt-get >/dev/null || fail 'Install ca-certificates before installing Netaro.'
  apt-get -o DPkg::Lock::Timeout=300 update || fail 'Could not refresh the package index for ca-certificates.'
  DEBIAN_FRONTEND=noninteractive apt-get -o DPkg::Lock::Timeout=300 install -y --no-install-recommends ca-certificates ||
    fail 'Could not install ca-certificates.'
  if [ ! -s "$bundle" ]; then
    update-ca-certificates || fail 'Could not update the system CA certificates.'
    [ -s "$bundle" ] || fail "Could not create $bundle."
  fi
}

is_sha256() {
  local LC_ALL=C
  [[ ${#1} = 64 && "$1" != *[!0-9a-f]* ]]
}

valid_repo() {
  local LC_ALL=C owner="${1%%/*}" repo="${1#*/}"
  [[ "$1" = */* && -n "$owner" && -n "$repo" && "$owner" != *[!A-Za-z0-9._-]* && "$repo" != *[!A-Za-z0-9._-]* ]]
}

config_name() {
  local LC_ALL=C blank=$' \t'
  REPLY="${1%"${1##*[!"$blank"]}"}"
  [[ "$REPLY" = [A-Za-z_]* && "$REPLY" != *[!A-Za-z_0-9]* ]]
}

config_trim() {
  local blanks=$' \t\r'
  REPLY="${1#"${1%%[!"$blanks"]*}"}"
  REPLY="${REPLY%"${REPLY##*[!"$blanks"]}"}"
}

config_value() {
  local original="$1" raw tail char
  config_trim "$original"
  raw="$REPLY"
  case "$raw" in
    \#*) if [[ "$raw" != "$original" ]]; then REPLY=; return 0; fi ;;
    \'*)
      raw="${raw:1}"
      [[ "$raw" = *"'"* ]] || return 1
      tail="${raw#*\'}"
      raw="${raw%%\'*}"
      config_trim "$tail"
      [[ -z "$REPLY" || "$REPLY" = '#'* ]] || return 1
      REPLY="$raw"
      return 0 ;;
    \"*)
      REPLY=
      raw="${raw:1}"
      local quoted=
      while [[ -n "$raw" ]]; do
        char="${raw:0:1}"; raw="${raw:1}"
        case "$char" in
          \")
            config_trim "$raw"
            [[ -z "$REPLY" || "$REPLY" = '#'* ]] || return 1
            REPLY="$quoted"
            return 0 ;;
          \\)
            char="${raw:0:1}"; raw="${raw:1}"
            [[ "$char" = '"' || "$char" = '\' ]] || return 1 ;;
        esac
        quoted+="$char"
      done
      return 1 ;;
  esac
  local inline=$'[ \t]#'
  config_trim "${raw%%$inline*}"
}

config_get() (
  local wanted="$1" line key value="" number=0 REPLY
  [[ -f "$CONFIG_FILE" ]] || return 0
  while IFS= read -r line || [[ -n "$line" ]]; do
    number=$((number+1))
    config_trim "$line"
    line="$REPLY"
    [[ -z "$line" || "$line" = '#'* ]] && continue
    if [[ "$line" != *=* ]] || ! config_name "${line%%=*}"; then
      printf '%s:%s: expected a configuration assignment\n' "$CONFIG_FILE" "$number" >&2
      return 1
    fi
    key="$REPLY"
    if ! config_value "${line#*=}"; then
      printf '%s:%s: invalid value for %s\n' "$CONFIG_FILE" "$number" "$key" >&2
      return 1
    fi
    if [[ "$key" = "$wanted" ]]; then value="$REPLY"; fi
  done < "$CONFIG_FILE"
  printf '%s' "$value"
)

check_installer_archive() {
  local root="$1" files="$2" file
  for file in install.sh installer/cluster.sh installer/kernel.sh build/compose.yml netaro.conf.example; do
    grep -Fxq "$root/$file" <<<"$files" || return 1
  done
}

# Use checksummed releases on the default branch and source archives for explicit branches.
fetch_code() {
  local arch tmp url sum_url ok=0 code sum assets api_url api_sum_url module root files urls=()
  local accept="Accept: application/octet-stream"
  tmp="$(mktemp -d)" || return 1
  if [ -z "${AWGR_SRC_URL:-}" ] && [ "$BRANCH" = master ] && [ "${AWGR_CHANNEL:-stable}" = stable ]; then
    url="https://github.com/$REPO/releases/latest/download/netaro.tar.gz"
    sum_url="$url.sha256"
    code=$(curl -sSL --retry 3 --max-time 300 -w '%{http_code}' -o "$tmp/src.tgz" "$url" 2>/dev/null) || true
    if [ "$code" != 200 ] && [ "$code" != 404 ]; then
      echo "github.com did not serve the release (HTTP ${code:-000}), trying api.github.com …" >&2
      assets=$(curl -fsSL --retry 2 --max-time 30 "https://api.github.com/repos/$REPO/releases/latest" 2>/dev/null \
        | jq -r '.assets[]? | select(.name == "netaro.tar.gz" or .name == "netaro.tar.gz.sha256")
          | select(.url | type == "string")
          | select(.url | split("/releases/assets/") | length > 1 and (last | length > 0 and (explode | all(. >= 48 and . <= 57))))
          | [.name, .url] | @tsv') || true
      api_url=$(printf '%s\n' "$assets" | awk '$1 == "netaro.tar.gz" { print $2; exit }')
      api_sum_url=$(printf '%s\n' "$assets" | awk '$1 == "netaro.tar.gz.sha256" { print $2; exit }')
      # only 200 counts: a 404 here must not be taken for "no release yet" and install the branch
      if [ -n "$api_url" ] && [ -n "$api_sum_url" ] && [ "$(curl -sSL --retry 3 --max-time 300 -H "$accept" \
           -w '%{http_code}' -o "$tmp/src.tgz" "$api_url" 2>/dev/null)" = 200 ]; then
        code=200; sum_url="$api_sum_url"
      fi
    fi
    if [ "$code" = 200 ]; then
      sum=$(curl -fsSL --retry 3 --max-time 60 -H "$accept" "$sum_url" 2>/dev/null | awk '{print $1; exit}')
      if [ -z "$sum" ] || ! echo "$sum  $tmp/src.tgz" | sha256sum -c - >/dev/null 2>&1 \
         || ! tar -tzf "$tmp/src.tgz" >/dev/null 2>&1; then
        rm -rf "$tmp"; echo "The release archive failed its checksum check. Try again later." >&2; return 1
      fi
      ok=1
    else
      rm -rf "$tmp"; echo "Could not download the latest release (HTTP ${code:-000}). Try again later." >&2; return 1
    fi
  fi
  if [ "$ok" != 1 ]; then
    if [ -n "${AWGR_SRC_URL:-}" ]; then urls=("$AWGR_SRC_URL")
    else urls=("https://codeload.github.com/$REPO/tar.gz/refs/heads/$BRANCH"); fi
    for url in "${urls[@]}"; do
      if curl -fsSL --retry 3 --max-time 300 "$url" -o "$tmp/src.tgz" 2>/dev/null \
         && tar -tzf "$tmp/src.tgz" >/dev/null 2>&1; then
        case "$url" in
          "https://github.com/${REPO:-wireguild/netaro}/releases/download/"*/netaro.tar.gz|https://github.com/wireguild/netaro/releases/download/*/netaro.tar.gz)
            sum=$(curl -fsSL --retry 3 --max-time 60 "$url.sha256" 2>/dev/null | awk '{print $1; exit}')
            if ! is_sha256 "$sum" || ! echo "$sum  $tmp/src.tgz" | sha256sum -c - >/dev/null 2>&1; then
              rm -rf "$tmp"; echo "The rollback archive failed its checksum check." >&2; return 1
            fi ;;
        esac
        ok=1; break
      fi
    done
  fi
  if [ "$ok" != 1 ]; then
    rm -rf "$tmp"; echo "Could not download ${urls[*]:-https://github.com/$REPO}" >&2; return 1
  fi
  files=$(tar -tzf "$tmp/src.tgz")
  module=$(awk -F/ 'NF == 2 && $2 == "go.mod" { file = $0; count++ } END { if (count == 1) print file }' <<<"$files")
  if [ -z "$module" ] || ! tar -xOzf "$tmp/src.tgz" "$module" 2>/dev/null | grep -Fx 'module github.com/wireguild/netaro' >/dev/null; then
    rm -rf "$tmp"; echo "The downloaded archive is not a Netaro release." >&2; return 1
  fi
  root="${module%/go.mod}"
  if ! check_installer_archive "$root" "$files"; then
    rm -rf "$tmp"; echo "The Netaro release archive is incomplete." >&2; return 1
  fi
  if [[ ${AWGR_CHANNEL:-} == stable ]]; then
    for arch in amd64 arm64; do
      if ! grep -Fxq "$root/build/release-bin/netaro-linux-$arch" <<<"$files"; then
        rm -rf "$tmp"; echo "Stable requires prebuilt Linux binaries." >&2; return 1
      fi
    done
  fi
  # Older rollback archives may use awg-server/data.
  mkdir -p "$1" &&
    tar -xzf "$tmp/src.tgz" --strip-components=1 -C "$1" \
      --exclude="$root/netaro.conf" --exclude="$root/netaro.conf.bak" \
      --exclude="$root/data" --exclude="$root/backup" \
      --exclude="$root/build/awg/data" --exclude="$root/awg-server/data"
  local rc=$? revision
  # Git archives include the exact commit in the global PAX header. Release
  # packages already carry a tag, which takes precedence over that commit.
  if [ "$rc" = 0 ] && ! grep -Fxq "$root/build/VERSION" <<<"$files"; then
    revision=$(gzip -dc "$tmp/src.tgz" | head -c 1024 | LC_ALL=C grep -aoE 'comment=([0-9a-f]{64}|[0-9a-f]{40})$' || true)
    if [[ $revision =~ ^comment=([0-9a-f]{64}|[0-9a-f]{40})$ ]]; then
      printf '%s\n' "${BASH_REMATCH[1]}" >"$tmp/VERSION" && mv -f "$tmp/VERSION" "$1/build/VERSION" || rc=1
    fi
  fi
  rm -rf "$tmp"; return $rc
}

run_release_update() (
  local target="$1"
  shift
  local staging release_stage="" release_path candidate file
  local replacing=0
  local -a added=() new_dirs=()
  staging=$(mktemp -d) || return 1
  copy_release_tree() {
    local source="$1" destination="$2" entry path
    for entry in "$source"/*; do
      path="$destination/${entry##*/}"
      if [ -d "$entry" ] && [ ! -L "$entry" ] && [ -d "$path" ] && [ ! -L "$path" ]; then
        # Leave existing directory ownership and permissions in place.
        copy_release_tree "$entry" "$path" || return 1
      else
        cp -a -- "$entry" "$destination/" || return 1
      fi
    done
  }
  cleanup_release_update() {
    local status="$1" dir
    trap '' TERM INT
    if [ "$status" != 0 ] && [ "$replacing" = 1 ]; then
      if { [ ! -d "$candidate" ] && ! mv -- "$release_path" "$candidate"; } ||
         { [ -d "$release_stage/previous" ] && ! mv -- "$release_stage/previous" "$release_path"; }; then
        echo "Could not restore the previous Netaro build source; check $release_stage." >&2
        return
      fi
      if ! { rm -f -- "${added[@]}" && copy_release_tree "$staging/previous" .; }; then
        echo "Could not restore the previous Netaro release files; the backup is in $staging/previous." >&2
        return
      fi
      for dir in "${new_dirs[@]}"; do
        # Leave a directory alone if another process populated it.
        rmdir -- "$dir" 2>/dev/null || true
      done
    fi
    if [ -n "$release_stage" ]; then rm -rf -- "$release_stage"; fi
    rm -rf -- "$staging"
  }
  trap 'cleanup_release_update "$?"' EXIT
  trap 'exit 143' TERM
  trap 'exit 130' INT
  cd "$target" || return 1
  mkdir -p data "$staging/previous" || return 1
  release_stage=$(mktemp -d "$PWD/data/.netaro-update.XXXXXXXX") || return 1
  release_path="$PWD/data/.netaro-release"
  candidate="$release_stage/candidate"
  mkdir "$candidate" || return 1
  fetch_code "$candidate" || return 1
  [ -f "$candidate/install.sh" ] || return 1
  (
    cd "$candidate" &&
      find . -depth \( -type f -o -type l -o -type d \) -print0
  ) >"$staging/files" || return 1
  while IFS= read -r -d '' file; do
    if [ -d "$candidate/$file" ] && [ ! -L "$candidate/$file" ]; then
      if [ ! -e "$file" ] && [ ! -L "$file" ]; then
        new_dirs+=("$file")
      elif [ ! -d "$file" ] || [ -L "$file" ]; then
        return 1
      fi
      continue
    fi
    if [ -e "$file" ] || [ -L "$file" ]; then
      [ ! -d "$file" ] || return 1
      mkdir -p "$staging/previous/${file%/*}" &&
        cp -a -- "$file" "$staging/previous/$file" || return 1
    else
      added+=("$file")
    fi
  done <"$staging/files"

  trap '' HUP
  shopt -s dotglob nullglob
  replacing=1
  copy_release_tree "$candidate" . || return 1
  if [ -e "$release_path" ] || [ -L "$release_path" ]; then
    [ -d "$release_path" ] && [ ! -L "$release_path" ] &&
      mv -- "$release_path" "$release_stage/previous" || return 1
  fi
  # Keep a clean copy for subsequent local builds and role transitions.
  mv -- "$candidate" "$release_path" || return 1
  NETARO_STAGED_UPDATE=1 bash ./install.sh --update </dev/null
)

lock_installer() {
  local lock=/run/netaro-install.lock
  # The bootstrap and the staged release installer share this open descriptor.
  if ! [[ "${NETARO_INSTALL_FD:-}" =~ ^[0-9]+$ && "/proc/self/fd/${NETARO_INSTALL_FD:-}" -ef "$lock" ]]; then
    exec {NETARO_INSTALL_FD}>>"$lock" || return 1
    export NETARO_INSTALL_FD
  fi
  flock -n "$NETARO_INSTALL_FD"
}

# Parse the complete bootstrap before executing it from a pipe.
{
  case "${1:-}" in
    --help|-h) [ "$#" = 1 ] || { usage >&2; exit 2; }; usage; exit 0 ;;
    "")
      [ "$#" = 0 ] || { usage >&2; exit 2; }
      [ -z "${NETARO_ROLE:-}" ] || fail 'NETARO_ROLE is obsolete. Run install.sh to create a panel or install.sh --join to accept an invitation.'
      action=router ;;
    --share|--join|--promote|--demote|--info|--restart|--update|--uninstall|--install-kernel)
      [ "$#" = 1 ] || { usage >&2; exit 2; }
      action="$1" ;;
    *) usage >&2; exit 2 ;;
  esac
  [ "$(uname -s)" = Linux ] || fail 'Netaro installation requires Linux.'
  [ "$(id -u)" = 0 ] || fail 'Run the Netaro installer as root.'
  lock_installer || fail 'Could not acquire the Netaro installer lock.'

  _src="${BASH_SOURCE[0]:-}"
  _here=
  if [ -n "$_src" ] && [ -f "$_src" ]; then _here="$(cd "$(dirname "$_src")" && pwd)"; fi
  _target="${_here:-$INSTALL_DIR}"
  _repo=
  if [ -r "$_target/netaro.conf" ]; then
    _repo="$(CONFIG_FILE="$_target/netaro.conf" config_get AWGR_REPO)" || exit 1
    _branch="$(CONFIG_FILE="$_target/netaro.conf" config_get AWGR_BRANCH)" || exit 1
    REPO="${REPO:-$_repo}"
    BRANCH="${BRANCH:-$_branch}"
  fi
  if [ -z "$REPO${AWGR_SRC_URL:-}" ] && [ -z "$_src" ]; then REPO=wireguild/netaro; fi
  if [ -z "$REPO" ] && [[ ${AWGR_SRC_URL:-} =~ ^https://github.com/([A-Za-z0-9._-]+/[A-Za-z0-9._-]+)/releases/download/[^/]+/netaro\.tar\.gz$ ]]; then
    REPO="${BASH_REMATCH[1]}"
  fi
  BRANCH="${BRANCH:-master}"
  case ${AWGR_CHANNEL:-} in
    stable|unstable) BRANCH=master ;;
    "") if [[ $BRANCH == master && -z ${AWGR_SRC_URL:-} && -n $REPO ]]; then export AWGR_CHANNEL=stable; fi ;;
    *) fail 'AWGR_CHANNEL must be stable or unstable.' ;;
  esac
  if [ -n "$REPO" ]; then valid_repo "$REPO" || fail 'AWGR_REPO must be a GitHub owner/repository.'; fi

  if [ "$action" = --update ] && [ ! -f "$_target/data/cluster/cluster.sqlite" ]; then
    fail 'Netaro has not been installed.'
  fi
  case "$action" in
    router|--update|--share|--join|--promote|--demote) ensure_ca_certificates ;;
  esac
  if [ "$action" = --update ] && [ -n "${REPO}${AWGR_SRC_URL:-}" ] && [ "${NETARO_STAGED_UPDATE:-}" != 1 ] ||
      [ ! -f "$_target/build/compose.yml" ] || [ ! -f "$_target/installer/cluster.sh" ]; then
    [ -n "${REPO}${AWGR_SRC_URL:-}" ] || fail 'Use a complete Netaro checkout or specify AWGR_REPO.'
    for tool in curl tar jq; do
      type -P "$tool" >/dev/null || fail "Install $tool before downloading Netaro."
    done
    export AWGR_REPO="$REPO" AWGR_BRANCH="$BRANCH"
    if [ "$action" = --update ]; then
      run_release_update "$_target"
      exit $?
    fi
    fetch_code "$_target" || exit 1
  fi
  if [ "$action" = --install-kernel ]; then
    exec bash "$_target/installer/kernel.sh"
  fi
  # Only seed a missing source. An explicit configuration takes precedence
  # over the download location of a one-off update.
  export NETARO_SEED_REPO="" NETARO_SEED_BRANCH="$BRANCH"
  if [[ -z $_repo && -n $REPO ]]; then
    export NETARO_SEED_REPO="$REPO"
  fi
  exec bash "$_target/installer/cluster.sh" "$action"
}
