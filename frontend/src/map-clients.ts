import { useEffect, useState } from "react"
import {
  ApiError,
  message,
  num,
  request,
  rows,
  str,
  type RecordData,
} from "./api"
import { tr } from "./locale"

type Catalog = { items: RecordData[]; simulated: boolean }

// /clients pins the sort order in the cursor. Only publish a complete snapshot:
// combining fresh pages with a previous order could hide or duplicate clients.
async function readCatalog(
  base: string,
  search: string,
  signal: AbortSignal
): Promise<Catalog> {
  const params = new URLSearchParams({ q: search, limit: "100" })
  const items = new Map<string, RecordData>()
  const cursors = new Set<string>()
  let count: number | undefined
  let simulated = false
  const incomplete = () =>
    new Error(tr("Не удалось загрузить весь список клиентов."))
  for (;;) {
    signal.throwIfAborted()
    const page = await request("clients?" + params, base, {
      signal: AbortSignal.any([signal, AbortSignal.timeout(15_000)]),
    })
    count ??= num(page.count)
    simulated ||= page.simulated === true
    if (
      count === undefined ||
      count !== page.count ||
      !Array.isArray(page.items)
    )
      throw incomplete()
    for (const client of rows(page.items)) {
      const id = str(client.id)
      if (!id || items.has(id)) throw incomplete()
      items.set(id, client)
    }
    const next = str(page.nextCursor)
    if (!next) {
      if (items.size !== count) throw incomplete()
      return { items: [...items.values()], simulated }
    }
    if (!page.items.length || items.size >= count || cursors.has(next))
      throw incomplete()
    cursors.add(next)
    params.set("cursor", next)
  }
}

type Snapshot = {
  scope: string
  key: string
  data?: Catalog
  error?: string
}

export function useMapClients(
  base: string,
  routerId: string,
  clientCount: number | undefined,
  query: string,
  revision: number
) {
  const [attempt, setAttempt] = useState(0)
  const [state, setState] = useState<Snapshot>()
  const search = query.trim()
  const scope = JSON.stringify([base, routerId, search])
  const enabled = !!routerId && clientCount !== 0
  const key = JSON.stringify([scope, revision, clientCount, attempt])
  useEffect(() => {
    if (!enabled) return
    const controller = new AbortController()
    const { signal } = controller
    let timer: number
    function schedule() {
      timer = window.setTimeout(() => {
        if (signal.aborted) return
        if (document.hidden) schedule()
        else void refresh()
      }, 30_000)
    }
    async function refresh(restarted = false): Promise<void> {
      try {
        const data = await readCatalog(base, search, signal)
        if (!signal.aborted) setState({ scope, key, data })
      } catch (error) {
        if (signal.aborted) return
        const expired =
          error instanceof ApiError && error.code === "err.cursor_expired"
        if (expired && !restarted) return refresh(true)
        setState((previous) => ({
          key,
          scope,
          data: previous?.scope === scope ? previous.data : undefined,
          error: expired
            ? tr("Не удалось загрузить весь список клиентов.")
            : message(error),
        }))
      }
      if (!signal.aborted) schedule()
    }
    if (search) timer = window.setTimeout(() => void refresh(), 160)
    else void refresh()
    return () => {
      controller.abort()
      window.clearTimeout(timer)
    }
  }, [enabled, scope, key, base, search])
  return {
    data: enabled && state?.scope === scope ? state.data : undefined,
    pending: enabled && state?.key !== key,
    error: enabled && state?.key === key ? state.error : undefined,
    retry: () => setAttempt((previous) => previous + 1),
  }
}
