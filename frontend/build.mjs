import { mkdir, readFile, readdir, writeFile } from "node:fs/promises"
import { gzipSync } from "node:zlib"
import { build } from "vite"

await build()

// Keep encoded copies outside the public asset namespace. Only the embedded
// server negotiates these files, never HTML or authenticated responses.
await mkdir("dist/gzip/assets", { recursive: true })
for (const name of await readdir("dist/assets")) {
  if (!/\.(js|css)$/.test(name)) continue
  const body = await readFile("dist/assets/" + name)
  if (body.length >= 1024)
    await writeFile("dist/gzip/assets/" + name, gzipSync(body))
}
