import { readFileSync } from "node:fs"
import { resolve } from "node:path"
import tailwindcss from "@tailwindcss/vite"
import react from "@vitejs/plugin-react"
import { defineConfig, loadEnv } from "vite"

// https://vite.dev/config/
export default defineConfig(({ command, isPreview, mode }) => {
  const env = loadEnv(mode, process.cwd(), "NETARO_")
  const target = env.NETARO_API_ORIGIN || "http://127.0.0.1:8080"
  const base = env.NETARO_PANEL_BASE_PATH?.replace(/\/$/, "") || ""
  if (base && !/^\/[a-zA-Z0-9_/-]+$/.test(base))
    throw new Error("Invalid NETARO_PANEL_BASE_PATH")
  const configuredWorkspace =
    env.NETARO_WORKSPACE === "cluster" ? "cluster" : "node"
  const dev = command === "serve" && !isPreview
  const certFile = dev ? env.NETARO_DEV_TLS_CERT_FILE : undefined
  const keyFile = dev ? env.NETARO_DEV_TLS_KEY_FILE : undefined
  if (Boolean(certFile) !== Boolean(keyFile))
    throw new Error(
      "Set NETARO_DEV_TLS_CERT_FILE and NETARO_DEV_TLS_KEY_FILE together"
    )
  if (
    dev &&
    configuredWorkspace === "cluster" &&
    !certFile &&
    !["localhost", "127.0.0.1", "[::1]"].includes(new URL(target).hostname)
  )
    throw new Error(
      "Cluster development requires HTTPS. Set NETARO_DEV_TLS_CERT_FILE and NETARO_DEV_TLS_KEY_FILE"
    )
  if (dev && (certFile ? "https:" : "http:") !== new URL(target).protocol)
    throw new Error(
      "Vite and NETARO_API_ORIGIN must use the same HTTP or HTTPS scheme"
    )
  const https =
    certFile && keyFile
      ? { cert: readFileSync(certFile), key: readFileSync(keyFile) }
      : undefined
  const scripts = [
    "js/browser-session.js",
    "js/view-stream.js",
    "js/passkeys.js",
    "js/console-session.js",
    "i18n/ru.js",
  ]
  const paths = [base + "/api", base + "/static", "/s/", "/nodes/"]
  if (base.startsWith("/nodes/")) paths.push("/api")
  paths.push("/profiles/")
  return {
    base: "./",
    build: {
      assetsInlineLimit: 0,
      rolldownOptions:
        mode === "share" || mode === "profiles"
          ? {}
          : {
              output: {
                codeSplitting: {
                  groups: [
                    {
                      name: "radix-ui",
                      test: /[/]node_modules[/](@radix-ui|radix-ui)[/]/,
                    },
                    {
                      name: "react",
                      test: /[/]node_modules[/](react|react-dom|scheduler)[/]/,
                    },
                  ],
                },
              },
            },
    },
    server: {
      https,
      proxy: Object.fromEntries(paths.map((path) => [path, { target }])),
    },
    plugins: [
      react(),
      tailwindcss(),
      {
        name: "netaro-dev",
        apply: "serve",
        async transformIndexHtml(html) {
          let workspace = configuredWorkspace
          if (!env.NETARO_WORKSPACE && !base) {
            const response = await fetch(target, {
              signal: AbortSignal.timeout(3000),
              redirect: "error",
            })
            if (!response.ok) throw new Error("Cannot load Netaro dashboard")
            workspace = (await response.text()).includes(
              'name="netaro-workspace" content="cluster"'
            )
              ? "cluster"
              : "node"
          }
          return html
            .replace(
              'name="netaro-base" content=""',
              `name="netaro-base" content="${base}"`
            )
            .replace(
              'name="netaro-workspace" content="node"',
              `name="netaro-workspace" content="${workspace}"`
            )
            .replace(
              'name="netaro-assets" content=""',
              `name="netaro-assets" content="${base}/static/"`
            )
            .replace(
              "<!-- netaro browser scripts -->",
              scripts
                .map(
                  (file) =>
                    `<script defer src="${base}/static/${file}"></script>`
                )
                .join("")
            )
        },
      },
    ],
    resolve: {
      alias: {
        "@": resolve(import.meta.dirname, "./src"),
      },
    },
  }
})
