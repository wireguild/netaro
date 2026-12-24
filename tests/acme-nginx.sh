#!/usr/bin/env bash
# Use a private test tree and an isolated container with a loopback listener.
set -euo pipefail
tmp=$(mktemp -d)
trap 'rm -rf -- "$tmp"' EXIT
export NETARO_ACME_HOST=panel.example.org
export NETARO_NGINX_INCLUDE_DIR=$tmp/conf NETARO_ACME_WEBROOT=$tmp/challenges
mkdir "$tmp/conf" "$tmp/challenges" "$tmp/bin"
chmod 0755 "$tmp"
cat > "$tmp/nginx.conf" <<END
events {}
http { server { listen 127.0.0.1:8080; server_name panel.example.org; include $tmp/conf/*.conf; } }
END
cat > "$tmp/bin/nginx" <<'END'
#!/usr/bin/env bash
docker exec "$ACME_CONTAINER" nginx -c "$ACME_CONFIG" "$@"
END
chmod 0755 "$tmp/bin/nginx"
export PATH="$tmp/bin:$PATH" ACME_CONFIG=$tmp/nginx.conf
ACME_CONTAINER=$(docker run --rm --network none -d -v "$tmp:$tmp:ro" --entrypoint nginx "${NGINX_IMAGE:-nginx:1.31.4-alpine3.24}" -c "$ACME_CONFIG" -g 'daemon off;')
export ACME_CONTAINER
trap 'docker stop "$ACME_CONTAINER" >/dev/null; rm -rf -- "$tmp"' EXIT
build/acme-nginx.sh "$NETARO_ACME_HOST"
build/acme-helper.sh present http-01 "$NETARO_ACME_HOST" token proof
fetch(){ docker exec "$ACME_CONTAINER" wget -qO- http://127.0.0.1:8080/.well-known/acme-challenge/token; }
for i in {1..30}; do
  if [[ $(fetch) == proof ]]; then break; fi
  sleep .1
done
test "$(fetch)" = proof
build/acme-helper.sh cleanup http-01 "$NETARO_ACME_HOST" token proof
if fetch 2>/dev/null; then exit 1; fi
echo 'Nginx HTTP-01 PASS'
