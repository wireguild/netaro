# Develop the Netaro panel

The panel uses Vite, React and shadcn/ui with preset `b3Dq1M4qbQ`.

The application lives in `src/`. Find Radix Mira components in `src/components/ui`, hooks in `src/hooks` and styles in `src/styles`. Run pnpm commands from `frontend`.

## Development

Use Node.js 22.18+ (22.x) or 24.11+ and pnpm 12.29.0. If you use Corepack, run `corepack enable pnpm` to enable the version pinned in `package.json`. Start the Go service before starting Vite. To use an isolated demo, run `./bin/netaro demo` from the repository root. Add `--traffic` to display simulated traffic.

```sh
pnpm install --frozen-lockfile
NETARO_API_ORIGIN=http://127.0.0.1:8080 pnpm run dev
```

Vite proxies requests to the Go service, loads its browser session modules and uses the reported dashboard mode. Set `NETARO_PANEL_BASE_PATH` for a custom prefix.

The loopback demo supports HTTP. For a remote HTTPS panel, serve Vite over HTTPS too because browser request signatures include the URL scheme. The browser must trust the Vite certificate, which must cover `localhost`. If a local CA issued the master certificate, set `NODE_EXTRA_CA_CERTS` to the CA certificate path.

```sh
NETARO_API_ORIGIN=https://localhost:8443 \
NETARO_DEV_TLS_CERT_FILE=/path/to/localhost.pem \
NETARO_DEV_TLS_KEY_FILE=/path/to/localhost-key.pem \
NODE_EXTRA_CA_CERTS=/path/to/local-ca.pem \
pnpm run dev
```

Open `https://localhost:5173/`.

## Embed the panel in Go

`pnpm run build` writes directly to `../internal/web/ui/static/console`. Alternatively, run `go generate ./internal/web/ui` from the repository root. The next Go build embeds the compiled panel. Docker builds the panel in a separate stage.

The embedded panel uses the Go service’s current path prefix and signs requests with the browser session. The master handles cluster management and session settings. It forwards requests for the selected gateway under `/nodes/{id}/api/v1/`.

```sh
pnpm run lint
pnpm run build
pnpm test
```

`pnpm run lint` runs TypeScript 7 and ESLint. ESLint and translation tests parse TypeScript and JSX with Babel.

## End-to-end tests

Start Chromium with its DevTools port open and run a local Go service with `DRY_RUN=1`. Use a separate data directory because the test writes records. Add one VPN client to the test gateway to exercise the client list and cursor restoration. Then run the command from the repository root.

```sh
NETARO_CONSOLE_URL=http://localhost:15173/ \
NETARO_CHROME_URL=http://127.0.0.1:19279/ \
NETARO_PANEL_PASSWORD=netaro-demo \
node tests/console_browser.mjs
```

To test a master with a connected test gateway, set `NETARO_CONSOLE_CLUSTER=1` and specify the Vite HTTPS URL in `NETARO_CONSOLE_URL`. On a standalone gateway, enable TOTP, WebAuthn and backup restoration tests with `NETARO_CONSOLE_TEST_TOTP=1`, `NETARO_CONSOLE_TEST_PASSKEY=1` and `NETARO_CONSOLE_TEST_BACKUP=1`, respectively. The WebAuthn test uses `localhost` and a virtual Chromium authenticator.
