#!/usr/bin/env bash
while IFS= read -r message; do
    printf '%s %s\n' "$SOCAT_PEERADDR" "$message"
done
