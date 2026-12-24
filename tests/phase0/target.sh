#!/usr/bin/env bash
set -euo pipefail
umask 077
openssl req -x509 -newkey rsa:2048 -nodes -subj /CN=lab.test -addext subjectAltName=DNS:lab.test \
    -keyout /tmp/key -out /tmp/cert 2>/tmp/keygen
cp /tmp/key /tmp/cert /tls/
socat UDP4-RECVFROM:9900,reuseaddr,fork EXEC:"bash /lab/echo.sh" &
socat UDP4-RECVFROM:53,reuseaddr,fork EXEC:"bash /lab/dns.sh" &
socat TCP6-LISTEN:9900,ipv6only=1,reuseaddr,fork EXEC:"bash /lab/echo.sh" &
exec socat TCP4-LISTEN:9900,reuseaddr,fork EXEC:"bash /lab/echo.sh"
