import { build } from "vite"
import { resolve } from "node:path"
import { writeFile } from "node:fs/promises"
import { pathToFileURL } from "node:url"

const outDir = resolve(import.meta.dirname, "../internal/web/ui/static/console")
await build({ build: { outDir, emptyOutDir: true } })

// Keep the unauthenticated entry independent of all admin chunks.
await build({
  mode: "share",
  publicDir: false,
  build: {
    outDir: resolve(outDir, "public"),
    emptyOutDir: true,
    cssCodeSplit: false,
    rolldownOptions: {
      input: "src/share.tsx",
      output: { entryFileNames: "share.js", assetFileNames: "[name][extname]" },
    },
  },
})

// Render shadcn on the build host. The server only fills in escaped profile
// names and links, so the resulting downloads work without client JavaScript.
const ssrDir = resolve("node_modules/.tmp/profiles")
await build({
  mode: "profiles",
  publicDir: false,
  build: {
    ssr: "src/profiles.tsx",
    outDir: ssrDir,
    emptyOutDir: true,
    rolldownOptions: { output: { entryFileNames: "profiles.mjs" } },
  },
})
const { markup } = await import(pathToFileURL(resolve(ssrDir, "profiles.mjs")))
await writeFile(resolve(outDir, "profiles.html"), markup)
