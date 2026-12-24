import { historyHourEnd } from "./traffic-history"
import { useEffect, useRef, useState } from "react"
import {
  ApiError,
  message,
  request,
  type OperationRequest,
  type RecordData,
} from "./api"

export function useResource(
  path: string | null,
  base: string,
  revision: number | string = 0,
  interval = 0,
  options?: { operationRequest?: OperationRequest; search?: string }
) {
  const { operationRequest, search } = options ?? {}
  const lastSearch = useRef<{
    base: string
    text: string
    started: number
  } | null>(null)
  const requestKey = operationRequest?.key
  const scope = operationRequest?.scope
  const resourceKey =
    base + ":" + path + ":" + (requestKey ?? "") + ":" + (scope ?? "")
  const key = resourceKey + ":" + revision
  const [state, setState] = useState<{
    key: string
    resourceKey?: string
    data?: RecordData
    error?: string
    errorCode?: string
  }>({ key: "" })

  useEffect(() => {
    if (!path) {
      lastSearch.current = null
      return
    }
    const controller = new AbortController()
    let timer: number
    async function read(resource: string) {
      try {
        const data = await request(resource, base, {
          operationRequest: requestKey
            ? { key: requestKey, scope: scope ?? "" }
            : undefined,
          signal: AbortSignal.any([
            controller.signal,
            AbortSignal.timeout(15_000),
          ]),
        })
        if (!controller.signal.aborted) setState({ key, resourceKey, data })
      } catch (error) {
        if (!controller.signal.aborted)
          setState((previous) => ({
            key,
            resourceKey,
            data:
              previous.resourceKey === resourceKey ? previous.data : undefined,
            error: message(error),
            errorCode: error instanceof ApiError ? error.code : undefined,
          }))
      }
      if (!controller.signal.aborted && interval) schedule(resource)
    }
    function schedule(resource: string) {
      timer = window.setTimeout(() => {
        if (controller.signal.aborted) return
        if (document.visibilityState === "visible") void read(resource)
        else schedule(resource)
      }, interval)
    }
    // Keep the first character, clearing, and explicit filters immediate.
    // Coalesce only rapid text changes. A new key still invalidates stale
    // results immediately and cleanup cancels both scheduled and active reads.
    const previous = lastSearch.current
    const delay =
      search && previous?.base === base && previous.text !== search
        ? 160 - (performance.now() - previous.started)
        : 0
    const start = () => {
      lastSearch.current = search
        ? { base, text: search, started: performance.now() }
        : null
      void read(path)
    }
    if (delay > 0) timer = window.setTimeout(start, delay)
    else start()
    return () => {
      controller.abort()
      window.clearTimeout(timer)
    }
  }, [path, base, key, resourceKey, interval, requestKey, scope, search])
  return state.key === key
    ? { ...state, pending: false }
    : {
        key,
        data: state.resourceKey === resourceKey ? state.data : undefined,
        error: undefined,
        errorCode: undefined,
        pending: path !== null,
      }
}

export function useHistoryHour() {
  const [anchor, setAnchor] = useState(() => Date.now())
  const [selected, setHour] = useState("")
  useEffect(() => {
    // Recompute on minute boundaries, to expire stale selections.
    let timer: number
    function schedule() {
      timer = window.setTimeout(
        () => {
          setAnchor(Date.now())
          schedule()
        },
        60000 - (Date.now() % 60000)
      )
    }
    schedule()
    return () => clearTimeout(timer)
  }, [])
  const end = selected ? historyHourEnd(anchor, Number(selected)) : undefined
  return { anchor, hour: end === undefined ? "" : selected, setHour, end }
}
