import { isRouteLists } from "./routing-default"
import { featureError } from "./master"
import { listError } from "./list-error"
import { useState, useEffect } from "react"
import { panelRequest } from "./browser-session"
import { tr } from "./locale"

const failed = () => tr("Не удалось выполнить операцию")

export function useMonitor<T>(
  url: string | null,
  revision = 0,
  keepOnError = false
) {
  const [state, set] = useState<{
    url: string
    revision: number
    receivedAt?: number
    data?: T
    error?: string
  }>()
  useEffect(() => {
    if (url === null) return
    const controller = new AbortController()
    const signal = controller.signal
    let timer: number
    const poll = async () => {
      try {
        const response = await panelRequest(url, {
          signal: AbortSignal.any([signal, AbortSignal.timeout(20000)]),
          cache: "no-store",
        })
        if (!response.ok) throw Error(failed())
        const data: T = await response.json()
        if (!signal.aborted)
          set({
            url,
            revision,
            data,
            receivedAt: Math.floor(Date.now() / 1000),
          })
      } catch {
        if (!signal.aborted)
          set((previous) => ({
            url,
            revision,
            error: failed(),
            ...(keepOnError &&
            previous?.url === url &&
            previous.revision === revision
              ? { data: previous.data }
              : {}),
          }))
      }
      if (!signal.aborted) timer = window.setTimeout(poll, 10000)
    }
    void poll()
    return () => {
      controller.abort()
      clearTimeout(timer)
    }
  }, [url, revision, keepOnError])
  return state?.url === url && state.revision === revision
    ? state
    : { data: undefined, error: undefined, receivedAt: undefined }
}
export function useRouteLists(revision = 0, url = "/console/lists?summary") {
  const { data, error } = useMonitor<unknown>(url, revision)
  if (data === undefined || isRouteLists(data)) return { data, error }
  return {
    data: undefined,
    error: tr("Сервер вернул ответ в неожиданном формате."),
  }
}

export async function post(
  path: string,
  fields: Record<string, string>,
  signal?: AbortSignal
) {
  const res = await panelRequest("/console/" + path, {
    method: "POST",
    body: new URLSearchParams(fields),
    ...(signal && { signal }),
    redirect: "error",
  })
  if (path === "maintenance" && fields.action === "host-policy") {
    if (res.status === 400)
      throw Error(
        tr(
          "Мастер отклонил правила защиты. Проверьте порты, адреса, интервалы и порядок правил."
        )
      )
    if (res.status === 409)
      throw Error(
        tr(
          "Шлюз недоступен или его настройки изменились. Обновите данные и повторите попытку."
        )
      )
    if (res.status === 503)
      throw Error(tr("Мастер не смог поставить задание в очередь."))
  }
  if (res.status === 409 && path === "backup" && fields.delivery)
    throw Error(
      tr(
        "Нет полного комплекта копий. Проверьте ревизии и NETARO_SHARE_BACKUP на шлюзах."
      )
    )
  if (
    !res.ok &&
    path === "lists" &&
    ["save", "restore", "remove"].includes(fields.action ?? "")
  )
    throw Error(await listError(res))
  if (!res.ok) throw Error(featureError(res) || failed())
  return res
}
