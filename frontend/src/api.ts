import { isRecord } from "./json-values.ts"
import { requestOptions } from "./passkey-options.ts"
import { utcMillis } from "./utc.ts"
import { tr, locale, serverText, hourCycle } from "./locale.ts"
export type RecordData = Record<string, unknown>
export type RequestOptions = {
  method?: string
  data?: unknown
  revision?: string
  login?: boolean
  signal?: AbortSignal
  parseJSON?: (text: string) => unknown
  waitForOperation?: boolean
  operationRequest?: OperationRequest
}

export type OperationRequest = { key: string; scope: string }

declare global {
  interface Window {
    netaroTranslate?: (key: string, values?: RecordData) => string
    netaroSession?: {
      Unavailable?: new (message?: string) => Error
      checkSession: () => Promise<boolean>
      operationScope: (signal?: AbortSignal) => Promise<string>
      request: (
        path: string,
        init?: RequestInit,
        login?: boolean
      ) => Promise<Response>
    }
  }
}

export const panelBase =
  document.querySelector<HTMLMetaElement>('meta[name="netaro-base"]')
    ?.content ?? ""
export const workspace =
  document.querySelector<HTMLMetaElement>('meta[name="netaro-workspace"]')
    ?.content ?? "node"
export const clusterMode = workspace === "cluster"
export const sessionBase = panelBase.replace(/\/nodes\/[^/]+$/, "")

export const object = (value: unknown): RecordData =>
  isRecord(value) ? value : {}
export const rows = (value: unknown): RecordData[] =>
  Array.isArray(value) ? value.map(object) : []
export const str = (value: unknown, fallback = "") =>
  typeof value === "string" ? value : fallback
export const num = (value: unknown) =>
  typeof value === "number" && Number.isFinite(value) ? value : undefined
export const segment = (id: unknown) => encodeURIComponent(str(id))
const nodePathPrefix = sessionBase + "/nodes/"
export const nodeBasePath = (id: unknown) => nodePathPrefix + segment(id)
export const isNodeBase = (base: string) => base.startsWith(nodePathPrefix)

// RFC 9110 §8.3.1. Compare the full type/subtype without parameters.
export function mediaType(response: Response) {
  return response.headers
    .get("Content-Type")
    ?.split(";", 1)[0]
    ?.replace(/[ \t]+$/, "")
    .toLowerCase()
}

export class ApiError extends Error {
  status: number
  code: string
  field: string
  operationId: string

  constructor(status: number, result: RecordData) {
    const code = str(result.code)
    const messages: Record<string, string> = {
      auth: tr("Сессия истекла. Войдите снова."),
      "err.cursor_expired": tr("Список изменился. Откройте первую страницу."),
      "err.revision_conflict": tr(
        "Настройки изменились на сервере. Закройте форму и откройте её заново, чтобы увидеть актуальные значения."
      ),
      "err.bad_outbound": tr("Выберите доступный выход для этого маршрута."),
      "passkeys.origin": tr(
        "Для ключей доступа откройте панель по имени хоста. На локальном стенде используйте localhost."
      ),
      "err.internal": tr("Сервер не смог выполнить запрос."),
      "err.bad_value": tr("Проверьте значение указанного поля."),
      "err.not_found": tr("Объект не найден."),
      "err.vpn_unavailable": tr("VPN-сервер недоступен."),
      "tg.test_token_rejected": tr(
        "Telegram отклонил токен бота. Проверьте его в настройках."
      ),
      "tg.test_chat_rejected": tr(
        "Telegram отклонил сообщение. Проверьте Chat ID и доступ бота к чату."
      ),
      "tg.test_rate_limited": tr(
        "Telegram ограничил частоту отправки. Повторите позже."
      ),
      "tg.test_rejected": tr("Telegram отклонил тестовое сообщение."),
      "tg.test_unconfirmed": tr(
        "Шлюз не получил подтверждение. Проверьте чат и выбранный выход перед повторной отправкой."
      ),
      "tls.acme_not_configured": tr(
        "Автоматический выпуск HTTPS-сертификата недоступен при текущей конфигурации."
      ),
      "tls.acme_failed": tr(
        "ACME не подтвердил выпуск сертификата. Подробности указаны в состоянии HTTPS."
      ),
      "operation.probe_unavailable": tr("Выход сейчас недоступен."),
      "operation.probe_failed": tr(
        "Шлюз не смог подтвердить доступность выхода."
      ),
      "operation.busy": tr("Эта операция уже выполняется."),
      "operation.scope_changed": tr(
        "Ключ операции относится к предыдущему подключению. Проверьте журнал операций."
      ),
      "operation.tracking_lost": tr(
        "Подтверждение от узла потеряно. Проверьте состояние в списке операций."
      ),
    }
    const detail = str(result.detail)
    super(
      messages[code] ||
        serverText(code, object(result.params)) ||
        detail ||
        (code
          ? tr("Ошибка сервера ({0})", code)
          : tr("Запрос завершился ошибкой HTTP {0}", status))
    )
    this.status = status
    this.code = code
    this.field = str(rows(result.fieldErrors)[0]?.field ?? result.field)
    this.operationId = str(
      result.operationId || object(result.params).operationId
    )
  }
}

export function translate(key: string, values: RecordData = {}) {
  return serverText(key, values) || key
}

export function message(error: unknown) {
  return error instanceof Error
    ? error.message
    : tr("Не удалось завершить действие.")
}

function unreadableBody(error: unknown) {
  if (
    error instanceof DOMException &&
    (error.name === "AbortError" || error.name === "TimeoutError")
  )
    throw error
  return undefined
}

async function parse(
  response: Response,
  parseJSON?: RequestOptions["parseJSON"]
) {
  const payload: unknown = await (
    parseJSON && response.ok ? response.text().then(parseJSON) : response.json()
  ).catch(unreadableBody)
  const result = object(payload)
  if (!response.ok) {
    if (response.status === 401)
      window.dispatchEvent(new Event("netaro-session-expired"))
    throw new ApiError(response.status, result)
  }
  if (response.status !== 204 && (!payload || result !== payload))
    throw new Error(tr("Сервер вернул ответ в неожиданном формате."))
  return result
}

function connectionError(error: unknown, write: boolean) {
  const action = write
    ? tr("Обновите данные и проверьте, выполнилось ли действие.")
    : tr("Повторите запрос.")
  if (error instanceof DOMException && error.name === "TimeoutError")
    return new Error(tr("Сервер не ответил вовремя. {0}", action), {
      cause: error,
    })
  if (error instanceof TypeError)
    return new Error(tr("Не удалось связаться с сервером. {0}", action), {
      cause: error,
    })
  return error
}

function waitForPoll(signal?: AbortSignal) {
  return new Promise<void>((resolve, reject) => {
    signal?.throwIfAborted()
    const timer = window.setTimeout(() => {
      signal?.removeEventListener("abort", cancel)
      resolve()
    }, 900)
    function cancel() {
      window.clearTimeout(timer)
      reject(signal?.reason)
    }
    signal?.addEventListener("abort", cancel, { once: true })
  })
}

export async function request(
  path: string,
  base = panelBase,
  options: RequestOptions = {}
): Promise<RecordData> {
  options.signal?.throwIfAborted()
  const headers = new Headers({ Accept: "application/json" })
  if (options.data !== undefined)
    headers.set("Content-Type", "application/json")
  if (options.revision) headers.set("If-Match", options.revision)
  const transport = window.netaroSession
  if (!transport)
    throw new Error(tr("Не удалось загрузить защищённое соединение с Netaro."))
  const write = Boolean(options.method && options.method !== "GET")
  const nodeCommand =
    isNodeBase(base) &&
    !path.startsWith("system/security/") &&
    !path.startsWith("system/tls/")
  const backgroundCommand =
    path === "routing/policy/configuration" ||
    /^(?:(?:server\/(?:restarts|engine\/installations))|(?:system\/(?:updates|restores|tls\/renewals|notifications\/telegram\/backups))|(?:exits\/[^/]+\/probes)|(?:routing\/lists\/[^/]+\/refreshes))$/.test(
      path
    )
  if (options.operationRequest) {
    const { key, scope } = options.operationRequest
    headers.set("Idempotency-Key", key)
    if (scope) headers.set("Netaro-Operation-Scope", scope)
  } else if (write && !options.login && (nodeCommand || backgroundCommand)) {
    const scope = await transport
      .operationScope(options.signal)
      .catch((error) => {
        throw connectionError(error, false)
      })
    options.signal?.throwIfAborted()
    if (scope) headers.set("Netaro-Operation-Scope", scope)
    headers.set("Idempotency-Key", uuidV7())
  }
  const timeout = AbortSignal.timeout(write ? 120_000 : 15_000)
  const init: RequestInit = {
    method: options.method ?? "GET",
    headers,
    ...(options.data !== undefined && { body: JSON.stringify(options.data) }),
    signal: options.signal
      ? AbortSignal.any([options.signal, timeout])
      : timeout,
  }
  const targetPath = `${base}/api/v1/${path}`
  let response: Response
  try {
    response = await transport.request(targetPath, init, options.login)
  } catch (error) {
    if (
      !(error instanceof TypeError) ||
      init.signal?.aborted ||
      !headers.has("Idempotency-Key")
    )
      throw connectionError(error, write && !options.login)
    response = await transport.request(targetPath, init).catch((reason) => {
      throw connectionError(reason, true)
    })
  }
  if (options.login && !response.ok) {
    const result = object(await response.json().catch(unreadableBody))
    throw new ApiError(response.status, {
      ...result,
      detail:
        response.status === 401
          ? tr("Проверьте пароль и код подтверждения.")
          : result.detail,
      code: result.code === "auth" ? "" : result.code,
    })
  }
  let result = await parse(response, options.parseJSON)
  const location = response.headers.get("Location")
  if (
    response.status === 202 &&
    location &&
    options.waitForOperation !== false
  ) {
    const target = new URL(location, window.location.origin)
    if (target.origin !== window.location.origin)
      throw new Error(tr("Сервер вернул недопустимый адрес операции."))
    for (let attempt = 0; attempt < 30; attempt++) {
      await waitForPoll(options.signal)
      options.signal?.throwIfAborted()
      const timeout = AbortSignal.timeout(10_000)
      result = await parse(
        await transport
          .request(target.pathname + target.search, {
            signal: options.signal
              ? AbortSignal.any([options.signal, timeout])
              : timeout,
          })
          .catch((error) => {
            throw connectionError(error, true)
          }),
        options.parseJSON
      )
      if (result.state === "succeeded")
        return {
          ...object(result.result),
          revision: "",
          operationId: str(result.operationId),
        }
      if (
        result.state === "failed" ||
        (result.state === "unknown" && result.recovering !== true)
      )
        throw new ApiError(409, result)
    }
    throw new Error(
      tr("Узел ещё выполняет операцию. Проверьте её в журнале операций.")
    )
  }
  return {
    ...result,
    revision: response.headers.get("ETag") ?? str(result.revision),
    ...(response.headers.get("X-Netaro-Stale") === "1"
      ? { nodeStale: true }
      : {}),
  }
}

export async function passkeySignIn() {
  const options = await request("passkeys/login/options", sessionBase, {
    method: "POST",
    data: {},
    login: true,
  })
  if (!globalThis.PublicKeyCredential?.parseRequestOptionsFromJSON)
    throw new Error(tr("Браузер не поддерживает вход с ключом доступа."))
  const publicKey = requestOptions(object(options.options ?? options).publicKey)
  const credential = await navigator.credentials.get({ publicKey })
  if (!(credential instanceof PublicKeyCredential))
    throw new Error(tr("Вход с ключом доступа отменён."))
  await request("passkeys/login/verify", sessionBase, {
    method: "POST",
    data: { id: options.id, credential: credential.toJSON() },
    login: true,
  })
}

// A table refresh formats two counters per client. The locale is fixed
// and there are only two precisions, regardless of the number of clients.
const bytePrecision = new Intl.NumberFormat(locale, {
  maximumFractionDigits: 0,
})
const scaledPrecision = new Intl.NumberFormat(locale, {
  maximumFractionDigits: 1,
})

export function bytes(value: unknown, suffix = "") {
  const amount = num(value)
  if (amount === undefined) return "—"
  if (amount === 0) return tr("0 B") + suffix
  const units = [tr("B"), tr("KiB"), tr("MiB"), tr("GiB"), tr("TiB"), tr("PiB")]
  const unit = Math.min(
    units.length - 1,
    Math.max(0, Math.floor(Math.log(Math.abs(amount)) / Math.log(1024)))
  )
  return (
    (unit === 0 ? bytePrecision : scaledPrecision).format(
      amount / 1024 ** unit
    ) +
    " " +
    units[unit] +
    suffix
  )
}

export function dateTime(value: unknown) {
  const seconds = num(value)
  const date =
    seconds === undefined
      ? new Date(utcMillis(str(value)))
      : new Date(seconds < 1e12 ? seconds * 1000 : seconds)
  return Number.isNaN(date.getTime()) || date.getTime() <= 0
    ? "—"
    : new Intl.DateTimeFormat(locale, {
        timeZone: "UTC",
        day: "numeric",
        month: "short",
        hourCycle,
        hour: "2-digit",
        minute: "2-digit",
      }).format(date)
}

export function download(name: string, content: BlobPart, type = "text/plain") {
  const url = URL.createObjectURL(new Blob([content], { type }))
  const link = document.createElement("a")
  link.download = name
  link.href = url
  link.click()
  window.setTimeout(() => URL.revokeObjectURL(url), 1000)
}

// RFC 9562 §5.7. Request and draft IDs never serve as credentials.
export function uuidV7() {
  const bytes = crypto.getRandomValues(new Uint8Array(16))
  let time = Date.now()
  for (let i = 5; i >= 0; i--) {
    bytes[i] = time % 256
    time = Math.floor(time / 256)
  }
  const view = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength)
  bytes[6] = (view.getUint8(6) & 15) | 112
  bytes[8] = (view.getUint8(8) & 63) | 128
  const hex = Array.from(bytes, (b) => b.toString(16).padStart(2, "0")).join("")
  return [
    hex.slice(0, 8),
    hex.slice(8, 12),
    hex.slice(12, 16),
    hex.slice(16, 20),
    hex.slice(20),
  ].join("-")
}
