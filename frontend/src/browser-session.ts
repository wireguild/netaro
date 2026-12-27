import { panelPath } from "./panel-path"

class Unavailable extends Error {}
const algorithm = "Ed25519"
type BrowserKey = { privateKey: CryptoKey; jwk: JsonWebKey }
let keyPromise: Promise<BrowserKey> | undefined
function base64(bytes: Uint8Array) {
  return btoa(String.fromCharCode(...bytes))
    .replace(/\+/g, "-")
    .replace(/\//g, "_")
    .replace(/=+$/, "")
}

async function withKeys(
  mode: IDBTransactionMode,
  operation: (
    store: IDBObjectStore,
    saved?: CryptoKeyPair
  ) => CryptoKeyPair | undefined
) {
  const db = await new Promise<IDBDatabase>((resolve, reject) => {
    const request = indexedDB.open("netaro-browser-session", 1)
    request.onupgradeneeded = () => request.result.createObjectStore("keys")
    request.onsuccess = () => resolve(request.result)
    request.onerror = () => reject(request.error)
    request.onblocked = () =>
      reject(new Error("Browser key database is blocked"))
  })
  try {
    return await new Promise<CryptoKeyPair | undefined>((resolve, reject) => {
      const tx = db.transaction("keys", mode)
      const store = tx.objectStore("keys")
      const request = store.get("admin")
      let key: CryptoKeyPair | undefined
      request.onsuccess = () => {
        key = operation(store, request.result)
      }
      tx.oncomplete = () => resolve(key)
      tx.onabort = () => reject(tx.error)
    })
  } finally {
    db.close()
  }
}

async function loadKey() {
  try {
    let key = await withKeys("readonly", (_, saved) => saved)
    if (!key) {
      const generated = await crypto.subtle.generateKey(algorithm, false, [
        "sign",
        "verify",
      ])
      // Concurrent tabs all keep the key that was committed first.
      key = await withKeys("readwrite", (store, saved) => {
        if (saved) return saved
        store.add(generated, "admin")
        return generated
      })
    }
    if (!key) throw new Error("Missing browser key")
    const { kty, crv, x } = await crypto.subtle.exportKey("jwk", key.publicKey)
    if (!kty || !crv || !x) throw new Error("Incomplete browser public key")
    return { privateKey: key.privateKey, jwk: { kty, crv, x } }
  } catch (error) {
    keyPromise = undefined
    throw new Unavailable("Browser key storage is unavailable", {
      cause: error,
    })
  }
}

function ready() {
  keyPromise ||= loadKey()
  return keyPromise
}

async function sign(
  key: BrowserKey,
  url: URL,
  method: string,
  challenge: string
) {
  const encode = (value: unknown) =>
    base64(new TextEncoder().encode(JSON.stringify(value)))
  const header = encode({ typ: "dpop+jwt", alg: algorithm, jwk: key.jwk })
  const claims = encode({
    htm: method,
    htu: url.origin + url.pathname,
    netaro_query: url.search.slice(1),
    jti: base64(crypto.getRandomValues(new Uint8Array(16))),
    iat: Math.floor(Date.now() / 1000),
    nonce: challenge,
  })
  const input = header + "." + claims
  const signature = await crypto.subtle.sign(
    algorithm,
    key.privateKey,
    new TextEncoder().encode(input)
  )
  return input + "." + base64(new Uint8Array(signature))
}

const nonces = new Map<string, string>()

// Retry only a nonce challenge issued before the handler consumed the operation.
export async function panelRequest(path: string, init: RequestInit = {}) {
  const url = new URL(path, location.origin)
  if (url.origin !== location.origin) throw new Error("Unexpected panel origin")
  const scope = url.pathname === "/login" ? "login" : "session"
  url.pathname = panelPath(url.pathname)
  const key = await ready()
  const method = (init.method ?? "GET").toUpperCase()
  const headers = new Headers(init.headers)
  for (let attempt = 0; ; attempt++) {
    headers.set("DPoP", await sign(key, url, method, nonces.get(scope) ?? ""))
    const response = await fetch(url, {
      ...init,
      method,
      headers,
      credentials: "same-origin",
      mode: "same-origin",
      redirect: "error",
      cache: "no-store",
    })
    const challenge = response.headers.get("DPoP-Nonce")
    if (attempt || response.status !== 401 || !challenge) return response
    nonces.set(scope, challenge)
    await response.body?.cancel()
  }
}

async function currentSession(signal?: AbortSignal): Promise<string> {
  const timeout = AbortSignal.timeout(15_000)
  const res = await panelRequest("/console/security", {
    signal: signal ? AbortSignal.any([signal, timeout]) : timeout,
  })
  if (!res.ok) return ""
  const data: { Sessions: { Current: boolean; ID: string }[] } =
    await res.json()
  return data.Sessions.find((session) => session.Current)?.ID ?? ""
}

window.netaroSession = {
  Unavailable,
  request: panelRequest,
  checkSession: async () => Boolean(await currentSession()),
  operationScope: currentSession,
}
