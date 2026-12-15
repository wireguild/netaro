"use strict";

async function readViewStream(body, signal, receive, { events = ["state"], heartbeat = () => {} } = {}) {
  const reader = body.getReader();
  const decoder = new TextDecoder();
  const limit = 64 * 1024 * 1024;
  const lineEnd = /\r\n|[\r\n]/g;
  let buffer = "", scanned = 0, event = "", id = "", parts = [], size = 0;
  const cancel = () => { void reader.cancel().catch(() => {}); };
  signal.addEventListener("abort", cancel, { once: true });
  try {
    while (!signal.aborted) {
      const { value, done } = await reader.read();
      if (signal.aborted) return;
      buffer += decoder.decode(value, { stream: !done });
      if (done && buffer.endsWith("\r")) buffer += "\n";
      if (buffer.length > limit) throw new Error("View stream frame too large");
      let consumed = 0;
      lineEnd.lastIndex = scanned;
      for (let match; (match = lineEnd.exec(buffer));) {
        // A CR at the end of a chunk can be the first half of CRLF.
        if (match[0] === "\r" && lineEnd.lastIndex === buffer.length) break;
        const line = buffer.slice(consumed, match.index);
        consumed = lineEnd.lastIndex;
        if (!line) {
          const type = event || "message";
          if (parts.length && events.includes(type)) receive(JSON.parse(parts.join("\n")), type, id);
          event = "";
          parts = [];
          size = 0;
        } else if (line.startsWith(":")) {
          heartbeat();
        } else {
          const colon = line.indexOf(":");
          const field = colon < 0 ? line : line.slice(0, colon);
          const value = colon < 0 ? "" : line.slice(colon + 1).replace(/^ /, "");
          if (field === "id" && !value.includes("\0")) {
            id = value;
          } else if (field === "event") {
            event = value;
          } else if (field === "data") {
            size += line.length;
            if (size > limit) throw new Error("View stream frame too large");
            parts.push(value);
          }
        }
        if (signal.aborted) return;
      }
      buffer = buffer.slice(consumed);
      scanned = buffer.length - (buffer.endsWith("\r") ? 1 : 0);
      if (done) return;
    }
  } finally {
    signal.removeEventListener("abort", cancel);
    cancel();
    reader.releaseLock();
  }
}

// A successful GET stays useful until the stream delivers its first complete frame.
function watchJSONResource(url, {
  load, receive, onError = () => {}, active = () => true, interval = 3_000,
  request = (path, options) => browserSession.request(path, options),
  unauthorized = () => {}, accepts = value => Boolean(value && typeof value === "object"),
  initialPoll = true, events,
}) {
  const snapshotTimeoutMs = 10_000;
  const streamConnectTimeoutMs = 14_000;
  const streamIdleTimeoutMs = 20_000;
  const initialReconnectDelayMs = 1_000;
  const maxReconnectDelayMs = 30_000;
  const maxReconnectExponent = 5;
  let closed = false, ready = false, channel, fallback, timer, reconnect, failures = 0;
  let stopReconnecting = false;
  const close = () => {
    closed = true;
    clearTimeout(timer);
    clearTimeout(reconnect);
    channel?.abort();
    fallback?.abort();
  };
  const enabled = () => {
    if (!closed && !active()) close();
    return !closed;
  };
  const poll = async () => {
    clearTimeout(timer);
    timer = null;
    if (!enabled() || fallback || ready) return;
    const controller = fallback = new AbortController();
    let timedOut = false;
    const timeout = setTimeout(() => {
      timedOut = true;
      controller.abort();
    }, snapshotTimeoutMs);
    try {
      const result = await load(controller.signal);
      if (enabled() && !ready && !controller.signal.aborted) {
        if (!accepts(result)) throw new Error("Invalid resource snapshot");
        receive(result);
      }
    } catch (error) {
      if (enabled() && !ready && (!controller.signal.aborted || timedOut)) onError(error);
    } finally {
      clearTimeout(timeout);
      if (fallback === controller) fallback = null;
      if (enabled() && !ready) timer = setTimeout(poll, interval);
    }
  };
  const connect = async () => {
    if (!enabled()) return;
    const controller = channel = new AbortController();
    let watchdog, retryAfter = 0;
    const deadline = ms => {
      clearTimeout(watchdog);
      watchdog = setTimeout(() => controller.abort(), ms);
    };
    try {
      deadline(streamConnectTimeoutMs);
      const response = await request(typeof url === "function" ? url() : url, {
        headers: { Accept: "text/event-stream" }, signal: controller.signal, cache: "no-store",
      });
      if (!enabled() || controller.signal.aborted) { await response.body?.cancel(); return; }
      if (response.status === 401) {
        void response.body?.cancel().catch(() => {});
        close();
        unauthorized();
        return;
      }
      if (response.status === 204) stopReconnecting = true;
      const retry = response.headers?.get("Retry-After");
      if (retry) retryAfter = Number(retry) * 1000 || Date.parse(retry) - Date.now() || 0;
      if (!response.ok || !response.body ||
          !/^text\/event-stream(?:\s*;|$)/i.test(response.headers.get("Content-Type") || "")) {
        await response.body?.cancel();
        return;
      }
      await readViewStream(response.body, controller.signal, (value, event, id) => {
        if (!enabled()) return;
        if (!accepts(value) || (!ready && value.same)) return;
        if (receive(value, event, id) === false) {
          controller.abort();
          return;
        }
        if (!enabled()) return;
        deadline(streamIdleTimeoutMs);
        if (!ready) {
          ready = true;
          failures = 0;
          clearTimeout(timer);
          timer = null;
          fallback?.abort();
        }
      }, { events, heartbeat: () => { if (ready) deadline(streamIdleTimeoutMs); } });
    } catch {
      // The GET fallback reports failures while the stream reconnects.
    } finally {
      clearTimeout(watchdog);
      controller.abort();
      channel = null;
      if (enabled()) {
        if (ready || !initialPoll && !fallback && !timer) {
          ready = false;
          void poll();
        }
        if (!stopReconnecting) {
          const delay = Math.min(maxReconnectDelayMs, initialReconnectDelayMs * 2 ** Math.min(failures++, maxReconnectExponent));
          reconnect = setTimeout(connect, Math.max(retryAfter, delay * (0.8 + Math.random() * 0.4)));
        }
      }
    }
  };
  // Defer both starts so a synchronous mock or callback can close the returned watcher.
  queueMicrotask(() => { if (initialPoll) void poll(); void connect(); });
  return { close, poll };
}

function mergeMapFields(base, patch) {
  const entries = new Map(Object.entries(base || {}));
  for (const [key, value] of Object.entries(patch || {})) {
    if (value === null) entries.delete(key);
    else if (typeof value === "object" && !Array.isArray(value)) {
      entries.set(key, mergeMapFields(entries.get(key), value));
    } else entries.set(key, value);
  }
  return Object.fromEntries(entries);
}

function watchWorkspaceMap(endpoint, {
  render, onError = () => {}, active = () => true, interval = 3_000,
  unauthorized = () => {}, request = (path, options) => browserSession.request(path, options),
}) {
  let watcher, bootstrap, retryTimer, revision, cursor, updatesTag, updatesPath, disconnected = false;
  let streamBase, streamCursor;
  let lastSignature, fenced, month;
  const disabled = () => document.hidden || !active();
  let topology = new Map(), stats = {};

  function publish() {
    disconnected = false;
    render({
      routers: [...topology.values()].map(router => ({ ...router, ...stats[router.id] })),
      topologyRevision: revision, month, fenced, mapContract: true, now: Date.now() / 1000,
    });
  }

  function failed(error) {
    disconnected = true;
    onError(error);
  }

  function apply(frame, event, id) {
    if (frame.notModified) {
      if (disconnected) publish();
      return true;
    }
    const nextCursor = event ? id : frame.cursor;
    let patch = frame.patch;
    if ((event === "sync" || event === "reset") && streamBase !== revision) {
      // The GET fallback advanced topology while this connection was opening.
      // A sync for that same topology still carries valid measurements.
      if (frame.reset || frame.topologyRevision !== revision) return false;
      patch = null;
    }
    if (event === "sync" && cursor && streamCursor !== cursor && nextCursor !== cursor) return false;
    if (frame.reset || frame.topologyRevision !== revision && patch?.fromRevision !== revision) {
      restart();
      return false;
    }
    const duplicate = nextCursor && cursor === nextCursor;
    if (frame.fromCursor && frame.fromCursor !== cursor && !duplicate) {
      if (!event) cursor = updatesTag = updatesPath = null;
      return false;
    }
    if (patch) {
      if (patch.fromRevision !== revision || !Array.isArray(patch.upsert ?? []) || !Array.isArray(patch.remove ?? [])) {
        restart();
        return false;
      }
      const next = new Map(topology);
      for (const id of patch.remove || []) next.delete(id);
      for (const router of patch.upsert || []) next.set(router.id, router);
      topology = next;
      fenced = patch.fenced;
      revision = frame.topologyRevision;
      updatesTag = updatesPath = null;
    }
    cursor = nextCursor || null;
    if (event) updatesTag = updatesPath = null;
    if (!duplicate) {
      if (frame.month !== undefined || !frame.fromCursor) month = frame.month;
      if (frame.fromCursor) {
        stats = mergeMapFields(stats, frame.stats);
        for (const removed of patch?.remove || []) delete stats[removed];
      } else stats = frame.stats || {};
    }
    const signature = JSON.stringify([revision, month, stats]);
    if (signature !== lastSignature || disconnected) {
      lastSignature = signature;
      publish();
    }
    return true;
  }

  function stopRequests() {
    clearTimeout(retryTimer);
    bootstrap?.abort();
    bootstrap = null;
    watcher?.close();
    watcher = null;
  }

  function restart() {
    stopRequests();
    revision = cursor = updatesTag = updatesPath = null;
    lastSignature = null;
    queueMicrotask(subscribe);
  }

  function live() {
    const path = suffix => endpoint + suffix + "?since=" + encodeURIComponent(revision);
    watcher = watchJSONResource(() => path("/stream"), {
      interval, initialPoll: false, events: ["sync", "update", "reset"], active: () => !disabled(),
      accepts: data => typeof data?.topologyRevision === "string" || data?.notModified === true,
      unauthorized, onError: failed,
      request: async (url, options) => {
        streamBase = revision;
        streamCursor = cursor;
        if (cursor) options.headers["Last-Event-ID"] = cursor;
        const response = await request(url, options);
        if (!options.signal.aborted && response.status === 403) unauthorized();
        return response;
      },
      load: async signal => {
        const requested = path("/updates") + (cursor ? "&after=" + encodeURIComponent(cursor) : "");
        const headers = requested === updatesPath && updatesTag ? { "If-None-Match": updatesTag } : {};
        const response = await request(requested, { headers, signal });
        if (signal.aborted) return;
        if (response.status === 401 || response.status === 403) { unauthorized(); return; }
        if (response.status === 304) return { notModified: true };
        if (!response.ok) throw new Error("Cluster map updates unavailable");
        const data = await response.json();
        if (!signal.aborted) {
          updatesPath = requested;
          updatesTag = response.headers?.get("ETag");
        }
        return data;
      },
      receive: apply,
    });
  }

  async function subscribe() {
    const bootstrapTimeoutMs = 10_000;
    const bootstrapRetryDelayMs = 3_000;
    clearTimeout(retryTimer);
    if (disabled() || watcher || bootstrap) return;
    if (revision) {
      publish();
      live();
      return;
    }
    const pending = bootstrap = new AbortController();
    const timeout = setTimeout(() => pending.abort(), bootstrapTimeoutMs);
    try {
      const response = await request(endpoint, { signal: pending.signal });
      if (bootstrap !== pending || pending.signal.aborted) return;
      if (response.status === 401 || response.status === 403) { unauthorized(); return; }
      if (!response.ok) throw new Error("Cluster map unavailable");
      const data = await response.json();
      if (bootstrap !== pending || pending.signal.aborted) return;
      if (typeof data?.topologyRevision !== "string" || !Array.isArray(data.routers)) throw new Error("Invalid cluster map");
      topology = new Map(data.routers.map(router => [router.id, router]));
      stats = {};
      revision = data.topologyRevision;
      fenced = data.fenced;
      publish();
      live();
    } catch (error) {
      if (bootstrap === pending && !pending.signal.aborted && !disabled()) {
        failed(error);
        retryTimer = setTimeout(subscribe, bootstrapRetryDelayMs);
      }
    } finally {
      clearTimeout(timeout);
      if (bootstrap === pending) {
        bootstrap = null;
        if (pending.signal.aborted && !disabled() && !revision) {
          failed(pending.signal.reason);
          retryTimer = setTimeout(subscribe, bootstrapRetryDelayMs);
        }
      }
    }
  }

  return {
    open: subscribe,
    pause: stopRequests,
    poll: () => watcher ? watcher.poll() : subscribe(),
  };
}
