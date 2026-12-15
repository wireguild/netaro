"use strict";

const browserSession = (() => {
  class Unavailable extends Error {}
  const algorithm = "Ed25519";
  const nonces = { login: null, session: null };
  const probes = { login: null, session: null };
  const liveRequests = new AbortController();
  let pendingWrites = 0;
  let keyPromise;

  function base64(bytes) {
    return btoa(String.fromCharCode(...bytes)).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
  }

  async function withKeys(mode, operation) {
    const db = await new Promise((resolve, reject) => {
      const request = indexedDB.open("netaro-browser-session", 1);
      request.onupgradeneeded = () => request.result.createObjectStore("keys");
      request.onsuccess = () => resolve(request.result);
      request.onerror = () => reject(request.error);
      request.onblocked = () => reject(new Error("Browser key database is blocked"));
    });
    try {
      return await new Promise((resolve, reject) => {
        const tx = db.transaction("keys", mode);
        const store = tx.objectStore("keys");
        const request = store.get("admin");
        let key;
        request.onsuccess = () => { key = operation(store, request.result); };
        tx.oncomplete = () => resolve(key);
        tx.onabort = () => reject(tx.error);
      });
    } finally {
      db.close();
    }
  }

  async function loadKey() {
    try {
      let key = await withKeys("readonly", (_, saved) => saved);
      if (!key) {
        const generated = await crypto.subtle.generateKey(algorithm, false, ["sign", "verify"]);
        // Concurrent tabs all keep the key that was committed first.
        key = await withKeys("readwrite", (store, saved) => {
          if (saved) return saved;
          store.add(generated, "admin");
          return generated;
        });
      }
      const { kty, crv, x } = await crypto.subtle.exportKey("jwk", key.publicKey);
      return { privateKey: key.privateKey, jwk: { kty, crv, x } };
    } catch (error) {
      keyPromise = undefined;
      throw new Unavailable("Browser key storage is unavailable", { cause: error });
    }
  }

  function ready() {
    keyPromise ||= loadKey();
    return keyPromise;
  }

  async function sign(key, url, method, challenge) {
    const encode = value => base64(new TextEncoder().encode(JSON.stringify(value)));
    const header = encode({ typ: "dpop+jwt", alg: algorithm, jwk: key.jwk });
    const claims = encode({
      htm: method,
      htu: url.origin + url.pathname,
      netaro_query: url.search.slice(1),
      jti: base64(crypto.getRandomValues(new Uint8Array(16))),
      iat: Math.floor(Date.now() / 1000),
      nonce: challenge,
    });
    const input = header + "." + claims;
    const signature = await crypto.subtle.sign(algorithm, key.privateKey, new TextEncoder().encode(input));
    return input + "." + base64(new Uint8Array(signature));
  }

  function rememberNonce(response, scope) {
    const value = response.headers.get("DPoP-Nonce");
    if (!value) return false;
    const ttl = Number(response.headers.get("Netaro-DPoP-Nonce-TTL")) || 60;
    nonces[scope] = { value, expires: Date.now() + ttl * 1000 };
    return true;
  }

  let operationScope = "";

  async function probeSession(key, scope) {
    const base = panelBase.replace(/\/nodes\/[^/]+$/, "");
    const url = new URL(base + "/api/v1/session" + (scope === "login" ? "?scope=login" : ""), location.origin);
    const controller = new AbortController();
    const cancel = () => controller.abort(liveRequests.signal.reason);
    const timer = setTimeout(() => controller.abort(), 10_000);
    liveRequests.signal.addEventListener("abort", cancel, { once: true });
    if (liveRequests.signal.aborted) cancel();
    try {
      let challenge = "";
      for (let attempt = 0; attempt < 2; attempt++) {
        const proof = await sign(key, url, "GET", challenge);
        const response = await fetch(url, {
          headers: { Accept: "application/json", DPoP: proof },
          credentials: "same-origin", mode: "same-origin", cache: "no-store", signal: controller.signal,
        });
        if (!response.ok) throw new Error("Session check failed");
        const offered = rememberNonce(response, scope);
        const state = await response.json();
        if (scope === "login") return offered;
        if (state.authenticated === true) {
          operationScope = response.headers.get("Netaro-Operation-Scope") || "";
          return true;
        }
        if (!offered) {
          nonces[scope] = null;
          return false;
        }
        challenge = nonces[scope].value;
      }
      nonces[scope] = null;
      return false;
    } finally {
      clearTimeout(timer);
      liveRequests.signal.removeEventListener("abort", cancel);
    }
  }

  function ensureNonce(key, scope) {
    if (probes[scope]) return probes[scope];
    if (nonces[scope]?.expires > Date.now() + 5_000) return true;
    probes[scope] = probeSession(key, scope).finally(() => { probes[scope] = null; });
    return probes[scope];
  }

  async function checkSession() {
    return ensureNonce(await ready(), "session");
  }

  function releaseOnBodyEnd(response, cleanup) {
    const reader = response.body.getReader();
    const body = new ReadableStream({
      async pull(stream) {
        try {
          const { value, done } = await reader.read();
          if (done) {
            cleanup();
            stream.close();
          } else {
            stream.enqueue(value);
          }
        } catch (error) {
          cleanup();
          stream.error(error);
        }
      },
      cancel(reason) {
        cleanup();
        return reader.cancel(reason);
      },
    });
    return new Response(body, response);
  }

  async function request(path, options = {}, login = false, confirmed = false) {
    liveRequests.signal.throwIfAborted();
    const method = options.method || "GET";
    const writes = !["GET","HEAD","OPTIONS"].includes(method.toUpperCase());
    const caller = options.signal;
    let cleanup;
    let signal = liveRequests.signal;
    if (caller && AbortSignal.any) {
      signal = AbortSignal.any([caller,signal]);
    } else if (caller) {
      const combined = new AbortController();
      const abort = () => combined.abort(caller.aborted ? caller.reason : liveRequests.signal.reason);
      signal = combined.signal;
      if (caller.aborted) abort();
      else {
        caller.addEventListener("abort",abort,{once:true});
        liveRequests.signal.addEventListener("abort",abort,{once:true});
        cleanup = () => {
          caller.removeEventListener("abort",abort);
          liveRequests.signal.removeEventListener("abort",abort);
        };
      }
    }
    if (writes) pendingWrites++;
    try {
      const response = await send(path, { ...options, signal }, login, confirmed, method);
      if (!cleanup || !response.body) return response;
      const tracked = releaseOnBodyEnd(response, cleanup);
      cleanup = null;
      return tracked;
    } finally {
      cleanup?.();
      if (writes) pendingWrites--;
    }
  }

  async function send(path, options, login, confirmed, method) {
    const url = new URL(path, location.origin);
    if (url.origin !== location.origin) throw new TypeError("Admin request must target the current origin");
    const key = await ready();
    const scope = login ? "login" : "session";
    const headers = new Headers(options.headers);
    const { signal } = options;
    signal.throwIfAborted();
    const authorized = await ensureNonce(key, scope);
    signal.throwIfAborted();
    if (!authorized) {
      return new Response('{"code":"auth"}', {
        status: 401, headers: { "Content-Type": "application/problem+json" },
      });
    }
    for (let attempt = 0; ; attempt++) {
      headers.set("DPoP", await sign(key, url, method, nonces[scope]?.value || ""));
      signal.throwIfAborted();
      const { confirmPasskey, ...transport } = options;
      const response = await fetch(url, { ...transport, signal, headers, mode: "same-origin", credentials: "same-origin", cache: "no-store" });
      if (!confirmed && response.status === 428 && response.headers.get("X-Netaro-WebAuthn") === "required") {
        signal.throwIfAborted();
        signal.throwIfAborted();
        const assertion = await passkeyAssertion(await response.json(), confirmPasskey);
        headers.set("X-Netaro-WebAuthn", assertion);
        return request(path, { ...options, headers }, login, true);
      }
      if (response.status !== 401) return response;
      if (attempt === 1 || !rememberNonce(response, scope)) {
        nonces[scope] = null;
        return response;
      }
      await response.body?.cancel();
    }
  }

  return { ready, checkSession, request, Unavailable, operationScope: async () => await checkSession() ? operationScope : "",
    pendingWrites: () => pendingWrites, disconnect: () => liveRequests.abort() };
})();
