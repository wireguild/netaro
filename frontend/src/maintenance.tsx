import { uuidV7 } from "./api"
import { ReleaseVersion } from "./release-version"
import { releaseStep, versionNumber } from "./update-version"
import { parseBackupJSON } from "./backup-json"
import { tr } from "./locale"
import { useEffect, useRef, useState } from "react"
import { toast } from "sonner"
import { Spinner } from "@/components/ui/spinner"
import { Button } from "@/components/ui/button"
import {
  Accordion,
  AccordionContent,
  AccordionItem,
  AccordionTrigger,
} from "@/components/ui/accordion"
import { History } from "lucide-react"
import {
  ApiError,
  clusterMode,
  dateTime,
  download,
  message,
  num,
  object,
  request,
  rows,
  str,
  translate,
  type OperationRequest,
  type RecordData,
} from "./api"
import { useResource } from "./hooks"
import { routingListContents } from "./routing-tools"
import { ListStatus } from "./routing-catalog"
import {
  asyncAction,
  OperationLink,
  TechnicalOutput,
  write,
  type PageTools,
} from "./page-tools"
import { Details, FactGrid, Loading, Notice, Status } from "./ui"

function backupDate() {
  return new Date().toISOString().slice(0, 10)
}

export function exportBackup(tools: PageTools) {
  return () =>
    tools.show({
      title: tr("Скачать резервную копию"),
      action: tr("Скачать"),
      description: tr(
        "Файл содержит параметры подключения и ключи. Для зашифрованной копии задайте пароль от 8 символов."
      ),
      fields: [
        {
          key: "password",
          label: tr("Пароль для шифрования"),
          help: tr("Без пароля ключи и настройки сохранятся в открытом виде."),
          type: "password",
          optional: true,
        },
        {
          key: "repeat",
          label: tr("Повторите пароль"),
          type: "password",
          optional: true,
        },
      ],
      submit: async (values) => {
        const password = str(values.password)
        if (password !== str(values.repeat))
          throw new Error(tr("Введённые пароли различаются."))
        if (password && [...password].length < 8)
          throw new Error(tr("Пароль должен содержать минимум 8 символов."))
        const name = "netaro-backup-" + backupDate()
        if (password) {
          const response = await request("system/backup/exports", tools.base, {
            method: "POST",
            data: { password },
          })
          const data = str(response.data)
          if (!data) throw new Error(tr("Сервер не вернул зашифрованный файл."))
          download(
            name + ".json.enc",
            Uint8Array.from(atob(data), (character) => character.charCodeAt(0)),
            "application/octet-stream"
          )
        } else {
          const backup = await request("system/backup", tools.base, {
            parseJSON: parseBackupJSON,
          })
          delete backup.revision
          download(
            name + ".json",
            JSON.stringify(backup, null, 2),
            "application/json"
          )
        }
        toast.success(tr("Скачивание резервной копии началось"))
      },
    })
}

const backupRequestLimit = 64 * 1024 * 1024

function checkBackupRequest(payload: unknown) {
  if (new Blob([JSON.stringify(payload)]).size > backupRequestLimit) {
    throw new Error(
      tr(
        "Копия слишком большая для отправки на шлюз. Запрос должен занимать не более 64 MiB."
      )
    )
  }
}

function importBackup(
  tools: PageTools,
  targetKind: string,
  prepare: PrepareMaintenance
) {
  return () =>
    tools.show({
      title: tr("Открыть резервную копию"),
      action: tr("Проверить файл"),
      fields: [
        {
          key: "file",
          label: tr("Файл резервной копии"),
          help: tr(
            "Выберите файл Netaro .json или .enc. Для зашифрованной копии ограничение файла составляет около 48 MiB."
          ),
          type: "file",
          required: true,
          accept: ".json,.enc,application/json",
        },
        {
          key: "password",
          label: tr("Пароль зашифрованной копии"),
          type: "password",
          optional: true,
        },
      ],
      submit: async ({ file, password }) => {
        if (!(file instanceof File) || !file.size)
          throw new Error(tr("Выберите файл резервной копии."))
        if (file.size >= 64 * 1024 * 1024)
          throw new Error(tr("Файл резервной копии слишком большой."))
        const encrypted = (await file.slice(0, 8).text()) === "NetaroE1"
        let backup: RecordData
        if (encrypted) {
          if (!password)
            throw new Error(tr("Введите пароль от этой резервной копии."))
          if (4 * Math.ceil(file.size / 3) >= backupRequestLimit) {
            throw new Error(
              tr("Зашифрованная копия слишком большая для отправки на шлюз.")
            )
          }
          const payload = new Uint8Array(await file.arrayBuffer())
          let binary = ""
          for (let offset = 0; offset < payload.length; offset += 32768) {
            binary += String.fromCharCode(
              ...payload.subarray(offset, offset + 32768)
            )
          }
          const data = btoa(binary)
          checkBackupRequest({ data, password })
          backup = object(
            (
              await request("system/backup/decryptions", tools.base, {
                parseJSON: parseBackupJSON,
                method: "POST",
                data: { data, password },
              })
            ).backup
          )
        } else {
          try {
            backup = object(parseBackupJSON(await file.text()))
          } catch {
            throw new Error(tr("Файл не содержит резервную копию Netaro."))
          }
        }
        if (backup.format !== "netaro-backup")
          throw new Error(tr("Файл не содержит резервную копию Netaro."))
        const includesServer =
          Boolean(targetKind) &&
          object(backup.server).kind === targetKind &&
          Boolean(object(backup.server).files)
        const state = object(backup.state)
        tools.show({
          title: tr("Выберите данные для восстановления"),
          description: tr(
            "До применения шлюз проверит копию и покажет, какие данные заменит. Имя панели, адреса шлюза и настройки HTTPS сохранятся."
          ),
          content: (
            <Details
              entries={[
                [tr("Файл"), file.name],
                [tr("Дата"), dateTime(backup.created)],
                [tr("Источник"), str(backup.host, "—")],
                [tr("Выходы"), rows(state.upstreams).length],
                [tr("Списки"), rows(state.lists).length],
              ]}
            />
          ),
          fields: includesServer
            ? [
                {
                  key: "server",
                  label: tr("Восстановить VPN-интерфейс и клиентов"),
                  type: "checkbox",
                },
              ]
            : [],
          action: tr("Проверить на шлюзе"),
          cancelWhileSubmitting: true,
          submit: async (values, signal) => {
            const payload = { backup, server: values.server === true }
            checkBackupRequest(payload)
            const preview = await request(
              "system/backup/previews",
              tools.base,
              {
                method: "POST",
                data: payload,
                signal,
              }
            )
            signal.throwIfAborted()
            tools.show({
              title: tr("Проверка резервной копии"),
              description: tr(
                "Шлюз проверил формат и совместимость копии. Ниже показано количество записей до и после восстановления."
              ),
              content: (
                <Details
                  entries={[
                    [
                      tr("Выходы"),
                      `${num(preview.exitsBefore)} → ${num(preview.exitsAfter)}`,
                    ],
                    [
                      tr("Списки"),
                      `${num(preview.listsBefore)} → ${num(preview.listsAfter)}`,
                    ],
                    [
                      tr("Правила"),
                      `${num(preview.rulesBefore)} → ${num(preview.rulesAfter)}`,
                    ],
                    ...(payload.server
                      ? [
                          [
                            tr("VPN-клиенты"),
                            `${num(preview.peersBefore)} → ${num(preview.peersAfter)}`,
                          ] satisfies [string, string],
                        ]
                      : []),
                  ]}
                />
              ),
              action: tr("Восстановить"),
              danger: true,
              submit: prepare(undefined, () => payload),
            })
          },
        })
      },
    })
}

export function certificateSource(source: unknown) {
  switch (source) {
    case "letsencrypt":
      return "Let’s Encrypt"
    case "custom":
      return tr("Свой сертификат")
    case "selfsigned":
      return tr("Самоподписанный")
    case "off":
      return tr("HTTPS выключен")
    default:
      return str(source) || "—"
  }
}

function OperationLog({ log }: { log: unknown }) {
  if (!Array.isArray(log) || !log.length) return null
  return (
    <Accordion type="single" collapsible>
      <AccordionItem value="log">
        <AccordionTrigger>{tr("Журнал выполнения")}</AccordionTrigger>
        <AccordionContent className="pb-2">
          <TechnicalOutput>{log.join("\n")}</TechnicalOutput>
        </AccordionContent>
      </AccordionItem>
    </Accordion>
  )
}

function OperationState({ value }: { value: unknown }) {
  return (
    <span role="status">
      <Status operation value={value === "done" ? "succeeded" : value} />
    </span>
  )
}

function CertificateStatus({
  tools,
  operationId,
}: {
  tools: PageTools
  operationId?: string
}) {
  const certificate = useResource(
    "system/tls/configuration",
    tools.base,
    0,
    2500
  )
  const receipt = useResource(
    operationId ? "operations/" + operationId : null,
    tools.base,
    0,
    2500
  )
  const state = certificate.data ?? {}
  const operation = receipt.data ?? {}
  const error =
    certificate.error ||
    receipt.error ||
    str(state.error) ||
    (operation.state === "failed" || operation.state === "unknown"
      ? new ApiError(409, operation).message
      : "")
  const source = str(state.active)
  return (
    <>
      {!certificate.data && !error ? (
        <Loading />
      ) : (
        <Details
          entries={[
            [tr("Адрес сертификата"), str(state.host, "—")],
            [tr("Действует до"), dateTime(state.expires)],
            [tr("Активный источник"), certificateSource(source)],
            [
              tr("Состояние"),
              operationId ? (
                <OperationState value={operation.state ?? "queued"} />
              ) : state.busy === true ? (
                tr("Выполняется проверка ACME")
              ) : state.available === true ? (
                tr("Сертификат действует")
              ) : (
                tr("Сертификат ещё недоступен")
              ),
            ],
          ]}
        />
      )}
      {error && <Notice error={error} />}
      {!clusterMode && <OperationLink tools={tools} id={operationId} />}
    </>
  )
}

function renewCertificate(
  tools: PageTools,
  configured: RecordData,
  submit: () => Promise<void>
) {
  return () => {
    const active =
      configured.active === "letsencrypt" && configured.available === true
    const action = active
      ? tr("Обновить сертификат")
      : tr("Запросить сертификат")
    tools.show({
      title: action + " HTTPS?",
      description: tr(
        "Netaro проверит указанный адрес через ACME и покажет итог выпуска."
      ),
      action,
      submit,
    })
  }
}

export function manageTLS(tools: PageTools) {
  return asyncAction(async () => {
    const path = "system/tls/configuration"
    const state = await request(path, tools.base)
    const host = str(state.domain) || str(state.host)
    const ipOnly =
      clusterMode && (host.includes(":") || /^([0-9]+\.){3}[0-9]+$/.test(host))
    tools.show({
      title: tr("Сертификат HTTPS"),
      description: ipOnly
        ? tr(
            "Для HTTP-01 нужен входящий TCP-порт 80, для TLS-ALPN-01 — публичный HTTPS-порт 443."
          )
        : tr("Настройте сертификат для адреса административной панели."),
      content: (
        <Details
          entries={[
            [tr("Домен или IP"), host],
            [tr("Действует до"), dateTime(state.expires)],
            [tr("Активный источник"), certificateSource(state.active)],
          ]}
        />
      ),
      values: {
        ...state,
        domain: host,
        source: str(state.source, "letsencrypt"),
        challenge: str(state.challenge, "http"),
        cf_token: "",
      },
      fields: [
        ...(clusterMode
          ? []
          : [
              {
                key: "domain",
                section: tr("Сертификат"),
                label: tr("Домен или IP"),
                required: true,
              },
            ]),
        {
          key: "source",
          section: tr("Сертификат"),
          label: tr("Источник сертификата"),
          type: "select",
          options: [
            { value: "letsencrypt", label: "Let’s Encrypt" },
            { value: "custom", label: tr("Свой сертификат") },
          ],
        },
        {
          key: "challenge",
          section: "Let’s Encrypt",
          label: tr("Способ проверки Let’s Encrypt"),
          type: "select",
          visibleWhen: (values) => values.source !== "custom",
          options: [
            { value: "http", label: "HTTP-01 (80)" },
            ...(!clusterMode || ipOnly
              ? [
                  {
                    value: "tls-alpn-01",
                    label: tr("TLS-ALPN-01 (443, для IP)"),
                  },
                ]
              : []),
            ...(!ipOnly
              ? [{ value: "cloudflare", label: tr("DNS через Cloudflare") }]
              : []),
          ],
        },
        {
          key: "cf_token",
          section: "Let’s Encrypt",
          label: tr("Токен Cloudflare"),
          type: "password",
          optional: true,
          visibleWhen: (values) =>
            values.source !== "custom" && values.challenge === "cloudflare",
          help: state.has_cf_token ? tr("Токен уже настроен.") : undefined,
        },
        {
          key: "cert",
          section: tr("Свой сертификат"),
          label: tr("Сертификат PEM или путь на сервере"),
          type: "textarea",
          optional: true,
        },
        {
          key: "key",
          section: tr("Свой сертификат"),
          label: tr("Закрытый ключ PEM или путь на сервере"),
          type: "textarea",
          optional: true,
        },
      ],
      submit: async ({
        source,
        domain = host,
        challenge = "http",
        cf_token,
        cert,
        key,
      }) => {
        const data =
          source === "custom"
            ? { source, domain, cert, key }
            : { source, domain, challenge, cf_token }
        const result = await request(path, tools.base, { method: "PUT", data })
        const showStatus = (saved: RecordData) => {
          tools.refresh()
          if (source !== "custom" && object(saved.tls).acme_enabled === true) {
            tools.show({
              title: tr("Состояние HTTPS-сертификата"),
              content: <CertificateStatus tools={tools} />,
            })
          } else {
            toast.success(tr("Настройки HTTPS сохранены"))
          }
        }
        const confirmation = object(result.confirm)
        if (confirmation.$t) {
          tools.show({
            title: tr("Сохранить настройки HTTPS?"),
            description: translate(
              str(confirmation.$t),
              object(confirmation.p)
            ),
            action: tr("Сохранить"),
            submit: async () => {
              const saved = await request(path, tools.base, {
                method: "PUT",
                data: { ...data, force: true },
              })
              showStatus(saved)
            },
          })
          return
        }
        showStatus(result)
      },
    })
  })
}

const updateStatusPath = "system/updates/status"

function UpdateStatus({
  tools,
  initial,
  operationId,
  previousStarted,
}: {
  tools: PageTools
  initial: RecordData
  operationId?: string
  previousStarted?: number
}) {
  const status = useResource(updateStatusPath, tools.base, 0, 2500)
  const receipt = useResource(
    operationId ? "operations/" + operationId : null,
    tools.base,
    0,
    2500
  )
  const job = status.data ?? initial
  const operation = receipt.data ?? {}
  const state =
    str(operation.state) || (operationId ? "queued" : str(job.state))
  const currentJob =
    !operationId ||
    previousStarted === undefined ||
    job.started !== previousStarted
  const failure =
    state === "failed" || state === "unknown"
      ? new ApiError(409, operation).message
      : ""
  return (
    <>
      <div className="space-y-3 border-y py-3">
        <div className="flex items-center justify-between gap-3">
          <span className="text-sm font-medium">{tr("Состояние")}</span>
          <OperationState value={state} />
        </div>
        <FactGrid
          entries={[
            [
              tr("Установленная версия"),
              <code>{versionNumber(str(job.current, "—"))}</code>,
            ],
            [
              tr("Целевая версия"),
              <code>{versionNumber(str(job.to, "—"))}</code>,
            ],
          ]}
        />
      </div>
      {(state === "queued" || state === "running") && (
        <p className="text-sm text-muted-foreground">
          {tr(
            "Шлюз может временно отключиться при перезапуске. Состояние обновится после подключения."
          )}
        </p>
      )}
      {(status.error || receipt.error || failure) && (
        <Notice error={status.error || receipt.error || failure} />
      )}
      {currentJob && <OperationLog log={job.log} />}
    </>
  )
}

function checkUpdates(tools: PageTools, submit: PrepareMaintenance) {
  return asyncAction(async () => {
    const job = await request(updateStatusPath, tools.base)
    if (job.state === "running") {
      showMaintenanceProgress(
        tools,
        "system/updates",
        undefined,
        undefined,
        job
      )
      return
    }
    const status = await request("system/updates/checks", tools.base, {
      method: "POST",
    })
    const release = str(status.release_url) || str(status.revision)
    const latest = str(status.latest) || str(status.revision)
    const available =
      !status.error &&
      releaseStep(
        str(status.current) || job.current,
        latest,
        status.available === true || status.newer === true,
        status.channel ?? job.channel
      ) === "install"
    tools.show({
      title: tr("Обновления Netaro"),
      description: available
        ? tr("Установка может потребовать перезапуска шлюза.")
        : tr("Состояние обновлений шлюза."),
      content: (
        <>
          <Details
            entries={[
              [
                tr("Установлено"),
                <ReleaseVersion
                  tag={str(status.current) || str(job.current)}
                />,
              ],
              [
                tr("Доступная версия"),
                available ? <ReleaseVersion tag={latest} /> : "—",
              ],
              [
                tr("Последняя установка"),
                job.state === "idle" ? (
                  "—"
                ) : (
                  <Status
                    value={job.state === "done" ? "succeeded" : job.state}
                  />
                ),
              ],
            ]}
          />
          {num(status.retry_after) !== undefined && (
            <p className="text-sm text-muted-foreground">
              {tr(
                "Повторная проверка через {0} с.",
                String(status.retry_after)
              )}
            </p>
          )}
          {str(status.error) && <Notice error={str(status.error)} />}
          {status.configured === false && (
            <Notice
              error={
                status.channel
                  ? tr(
                      "Выберите и сохраните канал обновлений в настройках шлюза."
                    )
                  : tr(
                      "Укажите репозиторий GitHub в AWGR_REPO на шлюзе, чтобы проверять обновления."
                    )
              }
            />
          )}
          <OperationLog log={job.log} />
        </>
      ),
      action: tr("Установить обновление"),
      ...(available
        ? {
            submit: submit(
              num(job.started) ?? 0,
              release ? () => ({ release }) : undefined
            ),
          }
        : {}),
    })
  })
}

type MaintenanceKind =
  | "system/tls/renewals"
  | "system/updates"
  | "system/restores"
  | "server/restarts"
  | "server/engine/installations"
  | `routing/lists/${string}/refreshes`

type PrepareMaintenance = (
  previousStarted?: number,
  body?: (values: RecordData) => RecordData
) => (values?: RecordData) => Promise<void>
type MaintenanceIntent = OperationRequest & {
  created: number
  operationId?: string
  state?: string
  previousStarted?: number
  payloadHash?: string
  release?: string
}

const retryWindow = 23 * 60 * 60 * 1000

function loadMaintenanceIntent(
  storageKey: string
): MaintenanceIntent | undefined {
  try {
    const saved = object(
      JSON.parse(sessionStorage.getItem(storageKey) ?? "null")
    )
    const key = str(saved.key)
    const created = num(saved.created) ?? 0
    const operationId = str(saved.operationId)
    if (!key || (!operationId && Date.now() - created >= retryWindow)) return
    const previousStarted = num(saved.previousStarted)
    return {
      key,
      created,
      operationId,
      scope: str(saved.scope),
      state: str(saved.state),
      ...(previousStarted !== undefined && { previousStarted }),
      payloadHash: str(saved.payloadHash),
      release: str(saved.release),
    }
  } catch {
    return
  }
}

function saveMaintenanceIntent(storageKey: string, value?: MaintenanceIntent) {
  try {
    if (value) sessionStorage.setItem(storageKey, JSON.stringify(value))
    else sessionStorage.removeItem(storageKey)
  } catch {
    /* The operations journal is available when browser storage is disabled. */
  }
}

function maintenanceRunning(operation?: RecordData) {
  return (
    operation?.state === "queued" ||
    operation?.state === "running" ||
    operation?.recovering === true
  )
}

function CommandStatus({
  tools,
  operationId,
  list,
  initial,
}: {
  tools: PageTools
  operationId?: string
  list?: RecordData
  initial: RecordData
}) {
  const receipt = useResource(
    operationId ? "operations/" + operationId : null,
    tools.base,
    0,
    2500
  )
  const operation = receipt.data ?? initial
  const state = operation.state ?? "queued"
  const error =
    receipt.error ||
    (state === "failed" || state === "unknown"
      ? new ApiError(409, operation).message
      : "")
  const result = object(operation.result)
  return (
    <>
      <Details
        entries={[
          [tr("Состояние"), <OperationState value={state} />],
          ...(result.updated
            ? [
                [tr("Обновлён"), dateTime(result.updated)] satisfies [
                  string,
                  string,
                ],
              ]
            : []),
        ]}
      />
      {error && <Notice error={error} />}
      <div className="flex flex-wrap items-center gap-2">
        {list && state === "succeeded" && (
          <Button variant="outline" onClick={routingListContents(tools, list)}>
            {tr("Показать содержимое")}
          </Button>
        )}
        <OperationLink tools={tools} id={operationId} />
      </div>
    </>
  )
}

const commandTitles: Partial<Record<MaintenanceKind, string>> = {
  "system/tls/renewals": tr("Выпуск HTTPS-сертификата"),
  "system/updates": tr("Установка обновления Netaro"),
  "system/restores": tr("Восстановление резервной копии"),
  "server/restarts": tr("Перезапуск VPN-сервера"),
}

function showMaintenanceProgress(
  tools: PageTools,
  kind: MaintenanceKind,
  operationId?: string,
  previousStarted?: number,
  job: RecordData = {},
  list?: RecordData
) {
  const update = kind === "system/updates"
  tools.show({
    title: commandTitles[kind] ?? tr("Обновление списка"),
    wide: update,
    description: str(list?.name),
    footerActions:
      update && operationId ? (
        <OperationLink tools={tools} id={operationId} />
      ) : undefined,
    content:
      kind === "system/tls/renewals" ? (
        <CertificateStatus
          tools={tools}
          {...(operationId !== undefined && { operationId })}
        />
      ) : update ? (
        <UpdateStatus
          tools={tools}
          initial={job}
          {...(operationId !== undefined && { operationId })}
          {...(previousStarted !== undefined && { previousStarted })}
        />
      ) : (
        <CommandStatus
          tools={tools}
          {...(operationId !== undefined && { operationId })}
          {...(list !== undefined && { list })}
          initial={job}
        />
      ),
  })
}

async function backupPayloadHash(body: RecordData) {
  const digest = await crypto.subtle.digest(
    "SHA-256",
    new TextEncoder().encode(JSON.stringify(body))
  )
  return Array.from(new Uint8Array(digest), (byte) =>
    byte.toString(16).padStart(2, "0")
  ).join("")
}

function useMaintenanceCommand(
  tools: PageTools,
  kind: MaintenanceKind,
  history?: ReturnType<typeof useResource>
) {
  const storageKey = `netaro.console.maintenance:${tools.base}:${kind}`
  const [intent, setIntent] = useState(() => loadMaintenanceIntent(storageKey))
  const localHistory = useResource(
    history ? null : "operations",
    tools.base,
    tools.revision,
    3000
  )
  const receipt = useResource(
    intent
      ? intent.operationId
        ? "operations/" + intent.operationId
        : kind
      : null,
    tools.base,
    0,
    2500,
    { ...(intent && !intent.operationId ? { operationRequest: intent } : {}) }
  )
  const matching = rows((history ?? localHistory).data?.items).filter(
    (row) => row.kind === kind
  )
  const active = matching.find(maintenanceRunning)
  const tracked =
    receipt.data ??
    (intent?.operationId
      ? (matching.find((row) => row.operationId === intent.operationId) ?? {
          operationId: intent.operationId,
          state: intent.state || "queued",
        })
      : undefined)
  const operation =
    active && active.operationId !== tracked?.operationId
      ? active
      : (tracked ?? matching[0])
  const operationId = str(operation?.operationId)
  const awaitingReceipt = Boolean(intent && !tracked)
  const recoveredId = str(receipt.data?.operationId)
  const recoveredState = str(receipt.data?.state)
  const refreshed = useRef(
    intent?.state === "succeeded" ? intent.operationId : ""
  )

  useEffect(() => {
    if (intent && recoveredId) {
      saveMaintenanceIntent(storageKey, {
        ...intent,
        operationId: recoveredId,
        state: recoveredState,
      })
    }
  }, [intent, recoveredId, recoveredState, storageKey])

  useEffect(() => {
    if (
      recoveredId &&
      recoveredState === "succeeded" &&
      refreshed.current !== recoveredId
    ) {
      refreshed.current = recoveredId
      tools.refresh()
    }
  }, [recoveredId, recoveredState, tools])

  function remember(value?: MaintenanceIntent) {
    saveMaintenanceIntent(storageKey, value)
    setIntent(value)
  }

  async function send(attempt: MaintenanceIntent, data?: RecordData) {
    const scope = await window.netaroSession?.operationScope()
    if (
      !scope ||
      scope !== attempt.scope ||
      Date.now() - attempt.created >= retryWindow
    ) {
      throw new ApiError(409, { code: "operation.scope_changed" })
    }
    remember(attempt)
    let result: RecordData
    try {
      result = await request(kind, tools.base, {
        method: "POST",
        data,
        waitForOperation: false,
        operationRequest: attempt,
      })
    } catch (reason) {
      if (
        reason instanceof ApiError &&
        reason.code === "operation.busy" &&
        reason.operationId
      ) {
        result = { operationId: reason.operationId, state: "running" }
      } else {
        if (
          reason instanceof ApiError &&
          [400, 405, 412, 422].includes(reason.status)
        )
          remember()
        throw reason
      }
    }
    const id = str(result.operationId)
    if (!id)
      throw new Error(
        tr("Подтверждение запуска не получено. Проверьте состояние операции.")
      )
    remember({ ...attempt, operationId: id, state: str(result.state) })
    if (
      kind === "server/engine/installations" ||
      kind.startsWith("routing/lists/")
    )
      return
    showMaintenanceProgress(
      tools,
      kind,
      id,
      attempt.previousStarted,
      kind === "system/updates" || kind === "system/tls/renewals"
        ? undefined
        : result
    )
  }

  const backup = kind === "system/restores"
  const missingReceipt = receipt.errorCode === "err.not_found"
  const reselectBackup = backup && awaitingReceipt && missingReceipt && !active

  const submit: PrepareMaintenance = (previousStarted, buildBody) => {
    let attempt = reselectBackup ? intent : undefined
    return async (values = {}) => {
      const body = buildBody?.(values)
      const payloadHash = body ? await backupPayloadHash(body) : undefined
      if (attempt?.payloadHash && attempt.payloadHash !== payloadHash) {
        throw new Error(
          tr(
            "Для повторной отправки выберите ту же копию и тот же объём восстановления."
          )
        )
      }
      if (!attempt) {
        const scope = await window.netaroSession?.operationScope()
        if (!scope)
          throw new Error(tr("Не удалось подтвердить подключение к панели."))
        attempt = {
          scope,
          key: uuidV7(),
          created: Date.now(),
          ...(previousStarted !== undefined && { previousStarted }),
          ...(payloadHash !== undefined && { payloadHash }),
          ...(kind === "system/updates" ? { release: str(body?.release) } : {}),
        }
      }
      await send(attempt, body)
    }
  }

  return {
    active,
    operation,
    operationId,
    awaitingReceipt,
    intent,
    receipt,
    missingReceipt,
    reselectBackup,
    submit,
    send,
    previousStarted:
      operationId === tracked?.operationId
        ? intent?.previousStarted
        : undefined,
    historyError: (history ?? localHistory).error,
  }
}

export function useKernelInstallation(tools: PageTools) {
  const kind = "server/engine/installations"
  const command = useMaintenanceCommand(tools, kind)
  const job = useResource(kind, tools.base, tools.revision, 2500)
  return { ...command, job }
}

export function MaintenanceActions({
  tools,
  kind,
  tls,
  targetKind,
  list,
  history,
  allowStart = true,
}: {
  tools: PageTools
  kind: Exclude<MaintenanceKind, "server/engine/installations">
  tls?: RecordData
  targetKind?: string
  list?: RecordData
  history?: ReturnType<typeof useResource>
  allowStart?: boolean
}) {
  const [retrying, setRetrying] = useState(false)
  const {
    active,
    operation,
    operationId,
    awaitingReceipt,
    intent,
    receipt,
    missingReceipt,
    reselectBackup,
    submit,
    send,
    previousStarted,
  } = useMaintenanceCommand(tools, kind, history)
  const backup = kind === "system/restores"
  const busy =
    awaitingReceipt || maintenanceRunning(operation) || tls?.busy === true
  const certificate = kind === "system/tls/renewals"
  const certificateActive =
    tls?.active === "letsencrypt" && tls.available === true
  const canIssue =
    tls?.acme_enabled === true ||
    (tls?.acme_enabled === undefined &&
      tls?.mode === "letsencrypt" &&
      tls.source !== "custom")
  const startLabel = certificate
    ? certificateActive
      ? tr("Обновить сертификат")
      : tr("Запросить сертификат")
    : kind === "system/updates"
      ? tr("Проверить обновления")
      : backup
        ? tr("Восстановить из файла")
        : kind === "server/restarts"
          ? tr("Перезапустить")
          : tr("Обновить список")

  function open() {
    switch (kind) {
      case "system/tls/renewals":
        renewCertificate(tools, tls ?? {}, submit())()
        break
      case "system/updates":
        checkUpdates(tools, submit)()
        break
      case "system/restores":
        importBackup(tools, targetKind ?? "", submit)()
        break
      case "server/restarts":
        tools.show({
          title: tr("Перезапустить VPN-сервер?"),
          danger: true,
          description: tr(
            "Подключения к этому шлюзу могут кратковременно прерваться."
          ),
          action: tr("Перезапустить"),
          submit: submit(),
        })
        break
      default:
        setRetrying(true)
        void submit()()
          .catch((error) => toast.error(message(error)))
          .finally(() => setRetrying(false))
    }
  }

  function openProgress() {
    showMaintenanceProgress(
      tools,
      kind,
      operationId || undefined,
      previousStarted,
      kind === "system/updates" || kind === "system/tls/renewals"
        ? undefined
        : operation,
      list
    )
  }

  function retry() {
    if (!intent) return
    setRetrying(true)
    void send(intent, intent.release ? { release: intent.release } : undefined)
      .catch((error) => toast.error(message(error)))
      .finally(() => setRetrying(false))
  }

  if (list) {
    const loading = busy || list.busy === true || retrying
    const canRetry = awaitingReceipt && missingReceipt && !active
    if (loading) {
      if (canRetry) {
        return (
          <Button
            size="sm"
            variant="outline"
            disabled={retrying}
            onClick={retry}
          >
            {retrying && <Spinner aria-hidden="true" />}
            {tr("Повторить отправку")}
          </Button>
        )
      }

      const label =
        operation?.state === "queued" && list.busy !== true
          ? tr("В очереди")
          : tr("Обновляется…")
      const indicator = (
        <>
          <Spinner aria-hidden="true" />
          {label}
        </>
      )
      return operationId ? (
        <Button
          size="sm"
          variant="ghost"
          className="bg-primary/8 text-primary"
          onClick={openProgress}
          aria-label={label + " " + tr("Состояние операции")}
          title={tr("Состояние операции")}
        >
          {indicator}
        </Button>
      ) : (
        <span
          role="status"
          className="inline-flex h-6 items-center gap-1.5 px-2 text-primary [&>svg]:size-3"
        >
          {indicator}
        </span>
      )
    }

    return (
      <>
        {Boolean(list.error || list.stale) && <ListStatus row={list} />}
        {allowStart && (
          <Button size="sm" variant="outline" onClick={open}>
            {startLabel}
          </Button>
        )}
        {operationId && (
          <Button
            size="icon-sm"
            variant="ghost"
            onClick={openProgress}
            aria-label={tr("Состояние операции")}
            title={tr("Состояние операции")}
          >
            <History aria-hidden="true" />
          </Button>
        )}
      </>
    )
  }

  return (
    <>
      {(operation || awaitingReceipt || tls?.busy === true) && (
        <OperationState
          value={
            operation?.state ??
            (awaitingReceipt
              ? missingReceipt
                ? "unknown"
                : "pending"
              : "running")
          }
        />
      )}
      {(operationId || tls?.busy === true) && (
        <Button variant="outline" onClick={openProgress}>
          {tr("Состояние операции")}
        </Button>
      )}
      {operationId && receipt.error && !awaitingReceipt && (
        <span className="text-sm text-muted-foreground">
          {tr("Показано последнее известное состояние.")}
        </span>
      )}
      {awaitingReceipt && !active && (
        <span className="text-sm text-muted-foreground">
          {missingReceipt
            ? backup
              ? tr(
                  "Запуск пока не подтверждён. Выберите ту же копию для повтора."
                )
              : tr("Запуск пока не подтверждён.")
            : receipt.error || tr("Проверяем подтверждение запуска…")}
        </span>
      )}
      {!backup && intent && awaitingReceipt && missingReceipt && !active && (
        <Button variant="outline" disabled={retrying} onClick={retry}>
          {retrying && <Spinner aria-hidden="true" />}
          {tr("Повторить отправку")}
        </Button>
      )}
      {allowStart && (!busy || reselectBackup) && (
        <Button
          variant="outline"
          disabled={retrying || (certificate && !canIssue)}
          onClick={open}
        >
          {retrying && <Spinner aria-hidden="true" />}
          {startLabel}
        </Button>
      )}
    </>
  )
}

export function telegramActions(tools: PageTools, telegram: RecordData) {
  const chat = String(telegram.chat_id ?? "").trim()
  if (telegram.has_token !== true || !chat) return null
  const revision = str(telegram.backup_revision)
  const test = () =>
    tools.show({
      title: tr("Тестовое сообщение в Telegram"),
      action: tr("Отправить сообщение"),
      content: <Details entries={[[tr("ID чата"), chat]]} />,
      submit: async () => {
        const result = await request(
          "system/notifications/telegram/tests",
          tools.base,
          { method: "POST", data: {} }
        )
        if (result.ok !== true)
          throw new Error(tr("Telegram не подтвердил отправку сообщения."))
        tools.refresh()
        tools.show({
          title: tr("Тестовое сообщение отправлено"),
          content: (
            <Details
              entries={[
                [tr("ID чата"), str(result.chat_id, chat)],
                ...(typeof result.message_id === "number"
                  ? [
                      [
                        tr("Номер сообщения"),
                        String(result.message_id),
                      ] satisfies [string, string],
                    ]
                  : []),
              ]}
            />
          ),
        })
      },
    })
  return (
    <>
      <Button variant="outline" onClick={test}>
        {tr("Тестовое сообщение")}
      </Button>
      {revision && telegram.has_backup_pw === true && (
        <Button
          variant="outline"
          onClick={() =>
            tools.show({
              title: tr("Отправить резервную копию в Telegram?"),
              description: tr(
                "Netaro зашифрует резервную копию сохранённым паролем и отправит её в настроенный чат."
              ),
              action: tr("Отправить копию"),
              submit: async () => {
                await write(
                  tools,
                  "system/notifications/telegram/backups",
                  "POST",
                  { revision },
                  undefined,
                  tr("Копия отправлена")
                )
              },
            })
          }
        >
          {tr("Отправить копию")}
        </Button>
      )}
    </>
  )
}
