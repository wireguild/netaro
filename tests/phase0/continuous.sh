#!/usr/bin/env bash
# Keep the same TCP connection for the entire restart of another instance.
set -euo pipefail
name=$1
host=$2
port=$3
expected=$4
exec 3<>"/dev/tcp/$host/$port"
for i in {1..600}; do
    echo "$i" >&3
    read -r -t 10 response <&3
    [[ $response == "$expected $i" ]]
    if [[ $i == 1 ]]; then touch "/tmp/$name-live"; fi
    if [[ -e /tmp/$name-stop ]]; then
        echo "$name continuous PASS $i"
        exit 0
    fi
    sleep .05
done
exit 1
