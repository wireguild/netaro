# Netaro console

**English** · [Русский](README.ru.md)

The master serves the embedded React console at `/`. The sidebar, responsive navigation, themes, connection map, table and editor components use the original Netaro design system. The browser entry point is `src/main.tsx`. It mounts the root component from `src/App.tsx`. See `src/master.ts` for the data model and change requests, and `src/master-pages.tsx` for the views.

Use the Node.js and pnpm versions in package.json. Run `make build` from the repository root to install locked dependencies, type-check the frontend, compile it with Vite and embed the output into the Go executable. Restart the master after rebuilding. Docker builds perform the same steps in a dedicated stage.

Go embeds the console from `frontend/dist/` by default. For a manual build from the repository root, run `make frontend` followed by `go build ./cmd/netaro`. Plain `go test ./...` also requires the built console. Compilation fails if the bundle is missing.

Use `go build -tags nofrontend ./cmd/netaro` to omit the panel. Run `make test` or `go test -tags nofrontend ./...` to test without Node.js. The tag excludes the panel even when `dist/` exists. In this mode, `/login` and authenticated requests to `/` return HTTP 503. Unauthenticated requests to `/` return HTTP 401.

Run `make test-ui` for frontend and Go panel tests. Run the [browser acceptance test](../tests/README.md) to check provisioning in an isolated environment.

The browser signs in at `/login` with a password and optional TOTP or uses a registered passkey. The session cookie is bound to an Ed25519 key held in IndexedDB. Use `panelRequest` from `src/browser-session.ts` for every authenticated request, including downloads. The master verifies the DPoP proof and rejects repeated request IDs. The console reads `GET /console/state`, which includes accounts, capabilities, reports and permitted export formats. It posts forms to `/change` and JSON to `/api`. Gateway changes include a gateway ID and revision. Profile downloads use `/export`. Private keys and profile bodies do not belong in status responses.
