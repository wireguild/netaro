import { useState } from "react"
import {
  Boxes,
  ChevronRight,
  Download,
  Ellipsis,
  Play,
  RefreshCw,
  Square,
} from "lucide-react"
import { StatusBadge } from "@/components/status-badge"
import { Button } from "@/components/ui/button"
import { Card, CardTitle } from "@/components/ui/card"
import {
  DropdownMenu,
  DropdownMenuContent,
  DropdownMenuItem,
  DropdownMenuTrigger,
} from "@/components/ui/dropdown-menu"
import { utcMillis } from "./utc"
import { dateTime } from "./api"
import { panelRequest } from "./browser-session"
import {
  awgEngines,
  containerEvent,
  engineImage,
  lastModuleEvent,
  launchState,
  moduleProgress,
  runningEngine,
  type EngineRequest,
  type ImageGroup,
} from "./engine-status"
import { tr } from "./locale"
import {
  hasFeature,
  changeDialog,
  protocolNames,
  type Gateway,
  type Item,
} from "./master"
import { post } from "./monitor-api"
import { Status, type DialogSpec } from "./ui"

import amnezia from "./brands/awg.png"
import wireguard from "./brands/wg.png"
import xray from "./brands/xray.svg"
import openvpn from "./brands/ovpn.ico"
import strongswan from "./brands/swan.png"
import sing from "./brands/sing.svg"

type Props = {
  g: Gateway
  show: (spec: DialogSpec) => void
  refresh: (mode?: "silent") => void
}
type Engine = ImageGroup | "wg"
const catalog = [
  ["awg", "AmneziaWG", amnezia],
  ["xray", "Xray", xray],
  ["pki", "OpenVPN / IKEv2", openvpn],
  ["egress", "sing-box", sing],
  ["wg", "WireGuard", wireguard],
] as const

const operations = {
  check: tr("Проверить"),
  update: tr("Обновить движок"),
  rollback: tr("Откатить движок"),
}
const stages = new Map([
  ["amneziawg-dkms", tr("Проверка пакетов APT")],
  ["packages", tr("Установка пакетов AmneziaWG")],
  ["dependencies", tr("Установка зависимостей")],
  ["download", tr("Загрузка исходников")],
  ["verify", tr("Проверка модуля и утилиты awg")],
  ["reboot", tr("Версии модуля на диске и в памяти различаются")],
  ["sources", tr("Подготовка исходников")],
  ["build", tr("Проверка и сборка исходников")],
  ["modprobe", tr("Загрузка модуля")],
  ["ready", tr("Установка завершена")],
  ["failed", tr("Установка не удалась")],
])

function lastOperation(status?: string) {
  if (!status || status === "ready") return ""
  const event = containerEvent(status)
  if (!event) return status
  const { action, group, at, result } = event
  const label =
    group === "all"
      ? tr("Все установленные")
      : catalog.find(([id]) => id === group)?.[1]
  const operation =
    action === "check"
      ? tr("Проверка контейнеров")
      : action === "update"
        ? tr("Обновление контейнеров")
        : action === "rollback"
          ? tr("Откат контейнеров")
          : tr("Список")
  const outcome =
    result === "OK"
      ? tr("Успешно")
      : result === "running"
        ? tr("Выполняется…")
        : result === "failed, previous settings retained"
          ? tr("Ошибка. Сохранены прежние настройки.")
          : result === "rollback failed"
            ? tr("Не удалось восстановить прежние настройки.")
            : tr("Ошибка") + " · " + result
  return [operation, label, outcome, dateTime(at) + " UTC"].join(" · ")
}

type Host = NonNullable<Gateway["Summary"]>["Host"]
function moduleLabel(host: Host, kernelAvailable: boolean) {
  const event = lastModuleEvent(host?.AWGLog)
  return event?.stage === "failed"
    ? tr("Повторить установку")
    : kernelAvailable || host?.AWGVersion
      ? tr("Обновить модуль")
      : tr("Установить")
}

const launchLabels = {
  queued: tr("В очереди"),
  starting: tr("Шлюз принял команду. Ожидаем первый этап."),
  failed: tr(
    "Шлюз не подтвердил запуск. Проверьте службу и повторите попытку."
  ),
  unconfirmed: tr(
    "Шлюз не сообщил о ходе операции. Обновите состояние перед повторным запуском."
  ),
}

const failureHints = new Map([
  ["amneziawg-dkms", tr("Проверьте доступность пакетов AmneziaWG в APT.")],
  [
    "sources",
    tr("Проверьте доступность зависимостей и заголовков текущего ядра в APT."),
  ],
  ["packages", tr("Проверьте доступность пакетов AmneziaWG в APT.")],
  [
    "dependencies",
    tr("Проверьте доступность зависимостей и заголовков текущего ядра в APT."),
  ],
  ["download", tr("Проверьте доступ шлюза к codeload.github.com.")],
  [
    "build",
    tr("Проверьте контрольные суммы исходников, DKMS и заголовки ядра."),
  ],
  [
    "modprobe",
    tr("Проверьте совместимость модуля с ядром и подпись для Secure Boot."),
  ],
  [
    "verify",
    tr(
      "Проверьте, что modinfo находит amneziawg и команда awg show interfaces выполняется."
    ),
  ],
])

function ModuleProgress({
  progress,
  stale,
}: {
  progress: NonNullable<ReturnType<typeof moduleProgress>>
  stale: boolean
}) {
  const { events, last, delayed, busy } = progress
  const failed = last.stage === "failed"
  const previous = events.at(-2)?.stage
  const hint = failed
    ? failureHints.get(previous ?? "")
    : last.stage === "reboot"
      ? tr("Для загрузки новой версии запланируйте перезагрузку шлюза.")
      : delayed
        ? tr("Нет новых этапов более 15 минут. Завершение не подтверждено.")
        : last.stage === "ready"
          ? tr("Движок можно переключить для каждого сервера ниже.")
          : ""
  return (
    <div
      className="mb-4 grid gap-2 rounded-md border p-3 text-xs"
      role="status"
    >
      <div className="flex flex-wrap items-center justify-between gap-2">
        <StatusBadge
          tone={
            failed
              ? "bad"
              : stale
                ? "neutral"
                : delayed || last.stage === "reboot"
                  ? "warn"
                  : busy
                    ? "busy"
                    : "good"
          }
        >
          {stages.get(last.stage) ?? last.stage}
        </StatusBadge>
        <span className="text-muted-foreground">{dateTime(last.at)} UTC</span>
      </div>
      {events.length > 1 && (
        <details open={busy || failed || delayed}>
          <summary className="cursor-pointer text-muted-foreground">
            {tr("Этапы установки")}
          </summary>
          <ol className="mt-2 grid gap-1 text-muted-foreground">
            {events.slice(0, -1).map(({ stage, at }, i) => (
              <li
                key={i}
                className={
                  failed && i === events.length - 2 ? "text-destructive" : ""
                }
              >
                <time className="mr-2 font-mono" dateTime={at}>
                  {at.slice(11, 19)}
                </time>
                {stages.get(stage) ?? stage}
              </li>
            ))}
          </ol>
        </details>
      )}
      {hint && <p>{hint}</p>}
    </div>
  )
}

export function EngineCatalog({ g, show, refresh }: Props) {
  const [selected, select] = useState<Engine>("awg")
  const host = g.Summary?.Host
  const caps = g.Capabilities
  const synced = !g.Stale && g.Revision === g.Report.Applied
  const counts = { kernel: 0, awg: 0, wg: 0 }
  for (const item of g.Items) {
    const mode = runningEngine(item, g.States[item.ID])
    if (mode) counts[mode]++
  }
  const [requests, setRequests] = useState<{
    module?: EngineRequest
    containers?: EngineRequest
  }>({})
  const moduleJob = g.Jobs.find((j) => j.Kind === "install-awg")
  const engineJob = g.Jobs.find((j) => j.Kind === "manage-engines")
  const launch = launchState(moduleJob, host?.AWGLog, g.Seen, requests.module)
  const containers = launchState(
    engineJob,
    host?.EngineStatus,
    g.Seen,
    requests.containers
  )
  const progress = launch
    ? undefined
    : moduleProgress(host?.AWGLog, g.Seen, host?.Uptime)
  const wg = caps.find((c) => c.Engine === "wireguard")
  const engines = awgEngines(caps)
  const versions = (kind: "kernel" | "go") =>
    engines
      .filter((e) => e[kind])
      .map((e) => e.kind.slice(3))
      .join(" · ")
  const compatible = { awg: versions("go"), kernel: versions("kernel") }
  const subtitle = {
    awg: engines
      .filter((e) => e.kernel || e.go)
      .map((e) => e.kind.slice(3))
      .join(" · "),
    xray: "VLESS / Shadowsocks",
    pki: "OpenVPN / strongSwan",
    egress: "SOCKS5 / WARP",
    wg: tr("Ядро Linux"),
  }
  const images = {
    awg: engineImage(caps, "awg"),
    xray: engineImage(caps, "xray"),
    pki: engineImage(caps, "pki"),
    egress: engineImage(caps, "egress"),
    wg: undefined,
  }
  const items = catalog.filter(
    ([id]) => id === "awg" || (id === "wg" ? wg || host?.WGVersion : images[id])
  )
  const [id, name] = items.find(([key]) => key === selected) ?? catalog[0]
  const awg = id === "awg"
  const modes = synced
    ? [counts.kernel && tr("Модуль ядра"), counts.awg && "AmneziaWG Go"]
        .filter(Boolean)
        .join(" + ")
    : ""
  const image = images[id]
  const repo = host?.EngineAvailable?.[id]
  const version = id === "wg" ? host?.WGVersion : image?.Version
  const available = awg
    ? !!compatible.awg
    : id === "wg"
      ? !!wg && !wg.Unavailable
      : !!image && !image.Unavailable
  const compare = !!(available && image && version && repo)
  const installLabel =
    launch === "failed"
      ? tr("Повторить установку")
      : moduleLabel(host, !!compatible.kernel)
  const canManage = !!host?.EngineStatus && Object.values(images).some(Boolean)
  const moduleBusy =
    launch === "queued" || launch === "starting" || progress?.busy
  const event = containerEvent(host?.EngineStatus)
  const containerBusy =
    containers === "queued" ||
    containers === "starting" ||
    (!containers &&
      event?.result === "running" &&
      g.Seen - utcMillis(event.at) / 1000 < 1800)
  const checking =
    progress?.last.stage === "ready" &&
    !compatible.kernel &&
    g.Seen - utcMillis(progress.last.at) / 1000 < 45
  const locked = !synced || moduleBusy || containerBusy
  const note = g.Stale
    ? tr("Показано последнее известное состояние.")
    : !synced
      ? tr("Шлюз применяет изменения.")
      : containers
        ? launchLabels[containers]
        : event &&
            (event.group === "all" ||
              event.group === id ||
              containerBusy ||
              requests.containers)
          ? lastOperation(host?.EngineStatus)
          : ""
  const facts = [
    [tr("Активных серверов"), synced && id === "wg" && String(counts.wg)],
    [tr("Режим WireGuard"), id === "wg" && tr("Ядро Linux")],
    [
      id === "wg" ? tr("Загруженная версия") : tr("Установлено"),
      version || tr("Версия недоступна"),
    ],
    [tr("Версия в репозитории"), image && (repo || "—")],
    [
      tr("ID образа"),
      image && <code title={image.Build}>{image.Build.slice(7, 19)}</code>,
    ],
    [tr("Утилиты"), id === "wg" && wg?.Build?.split(" - ")[0]],
    [tr("Совместимость"), awg && !g.Stale && compatible.awg],
  ] as const
  function maintenance(
    engine: ImageGroup | "all" | "kernel",
    operation: keyof typeof operations = "update"
  ) {
    const module = engine === "kernel"
    const title = module ? installLabel : operations[operation]
    const target =
      engine === "all"
        ? tr("Все установленные")
        : module
          ? tr("Модуль AmneziaWG")
          : awg
            ? "AmneziaWG Go"
            : name
    show({
      title: [title, target, g.Name].filter(Boolean).join(" · "),
      fields: [],
      danger: operation !== "check",
      description: module
        ? tr(
            "Шлюз установит пакеты из APT или соберёт AmneziaWG через DKMS из исходников с проверкой SHA-256. Для обновления загруженного модуля может потребоваться перезагрузка."
          )
        : operation === "check"
          ? ""
          : tr("Агент перезапустится. Возможен краткий перерыв связи."),
      action: module ? title : tr("Подтвердить"),
      submit: async (_, signal) => {
        await post(
          "maintenance",
          {
            ...(module
              ? { action: "install-awg" }
              : { action: "manage-engines", engine, operation }),
            gateway: g.ID,
            id: g.ID,
            revision: String(g.Revision),
          },
          signal
        )
        setRequests((prev) => ({
          ...prev,
          [module ? "module" : "containers"]: {
            previousJob: (module ? moduleJob : engineJob)?.ID,
            previousStatus: module ? host?.AWGLog : host?.EngineStatus,
            seen: g.Seen,
          },
        }))
        refresh()
      },
    })
  }
  return (
    <Card className="@container gap-3 px-4 text-[13px]" data-engine-catalog="">
      <div className="flex flex-wrap items-center justify-between gap-2">
        <div className="min-w-0">
          <CardTitle className="flex items-center gap-2 text-[15px]">
            <Boxes size={16} />
            <h2>{tr("Движки шлюза")}</h2>
          </CardTitle>
          {note && (
            <p
              role="status"
              className="mt-1 text-xs wrap-anywhere text-muted-foreground"
            >
              {note}
            </p>
          )}
        </div>
        {canManage && (
          <div className="flex items-center gap-2">
            <Button
              variant="outline"
              disabled={locked}
              onClick={() => maintenance("all", "check")}
            >
              <RefreshCw />
              {tr("Проверить контейнеры")}
            </Button>
            <DropdownMenu>
              <DropdownMenuTrigger asChild>
                <Button
                  disabled={locked}
                  variant="ghost"
                  size="icon"
                  aria-label={tr("Действия: {0}", tr("Все установленные"))}
                >
                  <Ellipsis />
                </Button>
              </DropdownMenuTrigger>
              <DropdownMenuContent align="end" className="w-auto">
                <DropdownMenuItem
                  disabled={locked}
                  onSelect={() => maintenance("all", "update")}
                >
                  {tr("Обновить все контейнеры")}
                </DropdownMenuItem>
                <DropdownMenuItem
                  disabled={locked}
                  onSelect={() => maintenance("all", "rollback")}
                >
                  {tr("Откатить все контейнеры")}
                </DropdownMenuItem>
              </DropdownMenuContent>
            </DropdownMenu>
          </div>
        )}
      </div>
      <div className="grid border-t @min-[620px]:grid-cols-[max(210px,28%)_minmax(0,1fr)]">
        <div
          role="group"
          aria-label={tr("Движки шлюза")}
          className="grid grid-cols-1 content-start gap-1 py-2 @min-[380px]:grid-cols-2 @min-[620px]:grid-cols-1 @min-[620px]:border-r @min-[620px]:pt-3 @min-[620px]:pr-3.5"
        >
          {items.map(([key, title, icon]) => {
            const cap = images[key]
            const other = host?.EngineAvailable?.[key]
            const differs =
              !g.Stale && cap?.Version && other && cap.Version !== other
            return (
              <button
                type="button"
                key={key}
                aria-pressed={key === id}
                onClick={() => select(key)}
                className="flex min-h-11 cursor-pointer items-center gap-2 rounded-md p-2 text-left wrap-anywhere hover:bg-muted focus-visible:ring-2 focus-visible:ring-ring focus-visible:outline-none aria-pressed:bg-muted aria-pressed:shadow-[inset_3px_0_var(--primary)] @min-[620px]:p-[9px]"
              >
                <span className="relative flex size-7 shrink-0 items-center justify-center">
                  <img
                    alt=""
                    src={icon}
                    className={
                      key === "xray"
                        ? "size-7 rounded-md bg-white p-1"
                        : key === "pki"
                          ? "mr-1 mb-1 size-6"
                          : "size-7 object-contain"
                    }
                  />
                  {key === "pki" && (
                    <img
                      alt=""
                      src={strongswan}
                      className="absolute -right-1 -bottom-1 size-4 rounded-full bg-white"
                    />
                  )}
                </span>
                <span className="min-w-0 grow">
                  <span className="font-medium">{title}</span>
                  {synced && key === "wg" && counts[key] > 0 && (
                    <span className="block text-xs font-medium text-success">
                      {tr("Серверов в работе · {0}", counts[key])}
                    </span>
                  )}
                  {key === "awg" && modes && (
                    <span className="block text-xs font-medium text-success">
                      {modes}
                    </span>
                  )}
                  {key === "awg" && moduleBusy && !g.Stale && (
                    <span className="block text-xs text-info">
                      {tr("Установка…")}
                    </span>
                  )}
                  {subtitle[key] && !(key === "awg" && (g.Stale || modes)) && (
                    <span className="block text-xs text-muted-foreground @max-[620px]:hidden">
                      {subtitle[key]}
                    </span>
                  )}
                </span>
                {differs ? (
                  <Download
                    size={15}
                    aria-label={tr("Версии различаются")}
                    className="shrink-0 text-warning"
                  />
                ) : (
                  <ChevronRight
                    size={14}
                    className="shrink-0 @max-[620px]:hidden"
                  />
                )}
              </button>
            )
          })}
        </div>
        <div className="min-w-0 border-t pt-4 @min-[620px]:border-0 @min-[620px]:pl-6">
          {awg && (
            <div className="flex flex-wrap items-center justify-between gap-2">
              <h3 className="text-lg font-semibold">{name}</h3>
              {modes && (
                <StatusBadge tone="good">
                  {tr("Активный режим · {0}", modes)}
                </StatusBadge>
              )}
            </div>
          )}
          {awg && (
            <section data-awg-kernel="" className="my-4 border-y py-4">
              <div className="flex flex-wrap items-center justify-between gap-2">
                <h4 className="font-semibold">{tr("Модуль ядра")}</h4>
                {g.Stale ? (
                  <StatusBadge tone="neutral">{tr("Нет данных")}</StatusBadge>
                ) : checking || moduleBusy ? (
                  <StatusBadge tone="busy">
                    {checking ? tr("Проверка совместимости") : tr("Установка…")}
                  </StatusBadge>
                ) : compatible.kernel ? (
                  <StatusBadge tone="good">
                    {counts.kernel && synced
                      ? tr("Серверов в работе · {0}", counts.kernel)
                      : tr("Доступен")}
                  </StatusBadge>
                ) : (
                  <StatusBadge tone="neutral">{tr("Недоступен")}</StatusBadge>
                )}
              </div>
              <dl className="my-3 grid grid-cols-[minmax(110px,35%)_1fr] gap-2 @min-[440px]:grid-cols-[max(112px,30%)_1fr]">
                {host?.AWGVersion && (
                  <>
                    <dt className="text-xs text-muted-foreground">
                      {tr("Загруженная версия")}
                    </dt>
                    <dd>{host.AWGVersion}</dd>
                  </>
                )}
                {!g.Stale && compatible.kernel && (
                  <>
                    <dt className="text-xs text-muted-foreground">
                      {tr("Совместимость")}
                    </dt>
                    <dd>{compatible.kernel}</dd>
                  </>
                )}
              </dl>
              {launch && (
                <div role="status" className="mb-3">
                  <StatusBadge
                    tone={
                      g.Stale
                        ? "neutral"
                        : launch === "failed"
                          ? "bad"
                          : launch === "queued"
                            ? "queued"
                            : launch === "starting"
                              ? "busy"
                              : "warn"
                    }
                  >
                    {launchLabels[launch]}
                  </StatusBadge>
                </div>
              )}
              {progress && (
                <ModuleProgress progress={progress} stale={g.Stale} />
              )}
              {host?.AWGInstaller ? (
                <Button
                  variant={compatible.kernel ? "outline" : "default"}
                  disabled={locked || checking}
                  onClick={() => maintenance("kernel")}
                >
                  <Download />
                  {moduleBusy ? tr("Установка…") : installLabel}
                </Button>
              ) : (
                !g.Stale && (
                  <p className="text-xs text-muted-foreground">
                    {tr(
                      "Установка из панели доступна на шлюзах с сервисом netaro-awg и APT."
                    )}
                  </p>
                )
              )}
            </section>
          )}
          <div className="flex flex-wrap items-center justify-between gap-2">
            {awg ? (
              <h4 className="font-semibold">AmneziaWG Go</h4>
            ) : (
              <h3 className="text-lg font-semibold">{name}</h3>
            )}
            {g.Stale ? (
              <StatusBadge tone="neutral">{tr("Нет данных")}</StatusBadge>
            ) : awg && synced && counts.awg > 0 ? (
              <StatusBadge tone="good">
                {tr("Серверов в работе · {0}", counts.awg)}
              </StatusBadge>
            ) : !available ? (
              <StatusBadge tone="neutral">{tr("Недоступен")}</StatusBadge>
            ) : compare && version !== repo ? (
              <StatusBadge tone="warn">{tr("Версии различаются")}</StatusBadge>
            ) : (
              <StatusBadge tone="good">
                {compare ? tr("Актуально") : tr("Доступен")}
              </StatusBadge>
            )}
          </div>
          <dl className="my-3.5 grid gap-2">
            {facts.map(([label, value]) =>
              value ? (
                <div
                  key={label}
                  className="grid grid-cols-[minmax(110px,35%)_1fr] gap-2 @min-[440px]:grid-cols-[max(112px,30%)_1fr]"
                >
                  <dt className="text-xs text-muted-foreground">{label}</dt>
                  <dd className="wrap-anywhere">{value}</dd>
                </div>
              ) : null
            )}
          </dl>
          {id === "wg" && !g.Stale && (
            <p className="text-xs text-muted-foreground">
              {available
                ? tr(
                    "WireGuard работает в ядре Linux. Утилита wg управляет настройками туннелей."
                  )
                : tr(
                    "Шлюз не подтвердил поддержку WireGuard в ядре или наличие утилиты wg."
                  )}
            </p>
          )}
          {id !== "wg" && image && canManage && (
            <div className="flex flex-wrap gap-2">
              <Button
                variant="outline"
                disabled={locked}
                onClick={() => maintenance(id, "check")}
              >
                {tr("Проверить")}
              </Button>
              <Button
                variant={compare && version !== repo ? "default" : "outline"}
                disabled={locked}
                onClick={() => maintenance(id, "update")}
              >
                {tr("Обновить")}
              </Button>
              <Button
                variant="ghost"
                disabled={locked}
                onClick={() => maintenance(id, "rollback")}
              >
                {tr("Откатить")}
              </Button>
            </div>
          )}
          {awg && (
            <AWGServers g={g} show={show} refresh={refresh} engines={engines} />
          )}
        </div>
      </div>
    </Card>
  )
}

function AWGServers({
  g,
  show,
  refresh,
  engines,
}: Props & { engines: ReturnType<typeof awgEngines> }) {
  const synced = g.Revision === g.Report.Applied
  const servers = g.Items.filter((s) => engines.some((e) => e.kind === s.Kind))
  const [request, setRequest] = useState<{
    id: string
    revision: number
    failed?: boolean
  }>()
  const pending = request && !request.failed && g.Revision === request.revision
  async function switchEngine(server: Item) {
    const change = { id: server.ID, revision: g.Revision }
    setRequest(change)
    try {
      const response = await panelRequest("/api", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          Gateway: g.ID,
          Revision: g.Revision,
          Action: "awg-engine",
          Resource: { ID: server.ID, KernelAWG: !server.KernelAWG },
        }),
      })
      if (!response.ok) throw Error()
    } catch {
      setRequest({ ...change, failed: true })
      refresh("silent")
      return
    }
    refresh()
  }
  return (
    <div className="mt-5 border-t pt-4">
      <h4 className="font-medium">{tr("Серверы AmneziaWG")}</h4>
      {!servers.length && (
        <p className="mt-3 text-xs text-muted-foreground">
          {tr("Для выбора движка добавьте сервер AmneziaWG.")}
        </p>
      )}
      <div className="divide-y">
        {servers.map((server) => {
          const engine = engines.find((e) => e.kind === server.Kind)
          if (!engine) return null
          const active = synced && runningEngine(server, g.States[server.ID])
          const target = server.KernelAWG ? "AmneziaWG Go" : tr("Модуль ядра")
          const switchLabel = server.KernelAWG
            ? tr("Переключить на {0}", target)
            : tr("Переключить на модуль ядра")
          const canStart = server.KernelAWG ? engine.kernel : engine.go
          const canSwitch = server.KernelAWG ? engine.go : engine.kernel
          const reported = g.States[server.ID]
          const failed =
            reported?.Generation === server.Generation && !!reported.Problem
          const requested = request?.id === server.ID
          const applying =
            requested && !request.failed && g.Revision === request.revision + 1
          const switching =
            !g.Stale &&
            ((requested && pending) || (applying && !synced && !failed))
          const rejected =
            requested && request.failed && request.revision === g.Revision
          const mode = server.KernelAWG ? tr("Модуль ядра") : "AmneziaWG Go"
          const state = g.Stale
            ? "stale"
            : switching
              ? "pending"
              : failed
                ? "error"
                : !synced
                  ? "pending"
                  : server.Disabled
                    ? "stopped"
                    : reported?.State || "enabled"
          const reason = g.Stale
            ? ""
            : switching
              ? tr("Переключение движка…")
              : failed && reported.Problem === "awg-engine-restore-failed"
                ? tr(
                    "Не удалось запустить ни один движок. Проверьте состояние шлюза."
                  )
                : active && server.AWGRolledBack
                  ? tr(
                      "Не удалось запустить {0}. Автоматически восстановлен {1}.",
                      target,
                      mode
                    )
                  : rejected || (applying && failed)
                    ? tr(
                        "Не удалось сменить движок. Проверьте состояние сервера и шлюза."
                      )
                    : !synced
                      ? ""
                      : server.Kind === "awg3.1" &&
                          !engine.kernel &&
                          !server.KernelAWG &&
                          engines.some((e) => e.kernel)
                        ? tr(
                            "Шлюз не подтвердил поддержку AWG 3.1 в модуле ядра. Проверьте версии модуля, утилиты awg и агента."
                          )
                        : !canSwitch
                          ? tr(
                              "{0} недоступен для {1}.",
                              target,
                              protocolNames[server.Kind]
                            )
                          : server.Disabled
                            ? tr(
                                "После переключения сервер останется остановленным."
                              )
                            : tr(
                                "Сервер перезапустится. Связь кратковременно прервётся."
                              )
          return (
            <div
              key={server.ID}
              className="flex flex-wrap items-center gap-3 py-3 last:pb-0"
            >
              <div className="flex min-w-0 flex-wrap items-center gap-2">
                <strong className="text-[15px] wrap-anywhere">
                  {g.Names?.[server.ID] || server.ID}
                </strong>
                <Status value={state} />
              </div>
              <div className="min-w-0 flex-1 basis-56">
                <span className="font-medium">
                  {protocolNames[server.Kind]}
                  {!switching &&
                    " · " +
                      (active
                        ? tr("Активный режим · {0}", mode)
                        : tr("Выбран режим · {0}", mode))}
                </span>
                {reason && (
                  <p
                    role="status"
                    className={
                      failed || rejected
                        ? "text-xs text-destructive"
                        : "text-xs text-muted-foreground"
                    }
                  >
                    {reason}
                  </p>
                )}
              </div>
              {!g.Stale && (synced || failed) && (
                <div className="flex flex-wrap items-center gap-2">
                  {canSwitch && (
                    <Button
                      className="h-auto whitespace-normal"
                      disabled={
                        pending ||
                        switching ||
                        !hasFeature(g, "awg-engine-switch-v1")
                      }
                      title={
                        !hasFeature(g, "awg-engine-switch-v1")
                          ? tr("Требуется обновление агента")
                          : undefined
                      }
                      onClick={() => void switchEngine(server)}
                    >
                      {switchLabel}
                    </Button>
                  )}
                  {(server.Disabled ? canStart : canSwitch) && (
                    <Button
                      variant="outline"
                      disabled={pending || switching}
                      onClick={() =>
                        show({
                          ...changeDialog(
                            g,
                            refresh,
                            server.Disabled
                              ? tr("Запустить")
                              : tr("Остановить"),
                            server.Disabled ? "start" : "stop",
                            [],
                            { id: server.ID },
                            !server.Disabled
                          ),
                          description: g.Names?.[server.ID] || server.ID,
                        })
                      }
                    >
                      {server.Disabled ? <Play /> : <Square />}
                      {server.Disabled ? tr("Запустить") : tr("Остановить")}
                    </Button>
                  )}
                </div>
              )}
            </div>
          )
        })}
      </div>
    </div>
  )
}
