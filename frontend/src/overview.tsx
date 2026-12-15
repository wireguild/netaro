import { gatewayUsage } from "./resource-usage"
import { Hint } from "@/components/ui/hint"
import { useTheme } from "next-themes"
import { alternativeThemes } from "./themes"
import { Telemetry } from "./telemetry"
import { ToggleGroup, ToggleGroupItem } from "@/components/ui/toggle-group"
import { tr } from "./locale"
import { useEffect, useCallback, useMemo, useState } from "react"
import {
  ArrowDown,
  ArrowUp,
  ArrowRight,
  Globe2,
  Laptop,
  Network,
  Server,
} from "lucide-react"
import { Badge } from "@/components/ui/badge"
import { Button } from "@/components/ui/button"
import { Skeleton } from "@/components/ui/skeleton"
import { ConnectionMap, connected, type MapPoint } from "./map-connections"
import { useMapClients } from "./map-clients"
import { OverviewConnection, OverviewHistory } from "./overview-notifications"
import { gatewayStatus, recentIncidents } from "./overview-status"
import {
  Card,
  CardAction,
  CardContent,
  CardDescription,
  CardFooter,
  CardHeader,
  CardTitle,
} from "@/components/ui/card"
import {
  ApiError,
  message,
  request,
  segment,
  clusterMode,
  bytes,
  num,
  object,
  rows,
  str,
  type RecordData,
} from "./api"
import { useResource } from "./hooks"
import { Blank, Details, Loading, Notice, SearchBox, Status } from "./ui"

type Watcher = { open: () => void; pause: () => void }
declare global {
  interface Window {
    netaroWatchMap?: (
      path: string,
      options: {
        render: (snapshot: RecordData) => void
        onError: () => void
        unauthorized: () => void
      }
    ) => Watcher
  }
}

export function useTopology(base: string, revision: number) {
  const key = base + ":" + revision
  const [result, setResult] = useState<{
    key: string
    data?: RecordData
    error?: string
  }>({ key: "" })
  useEffect(() => {
    if (!window.netaroWatchMap) {
      const job = window.setTimeout(
        () =>
          setResult({
            key,
            error: tr("Не удалось подключиться к карте сети."),
          }),
        0
      )
      return () => window.clearTimeout(job)
    }
    const watcher = window.netaroWatchMap(base + "/api/v1/map", {
      render: (data) => setResult({ key, data }),
      onError: () =>
        setResult((previous) => ({
          key,
          data: previous.key.startsWith(base + ":") ? previous.data : undefined,
          error: tr("Соединение с картой прервалось. Повторное подключение…"),
        })),
      unauthorized: () =>
        window.dispatchEvent(new Event("netaro-session-expired")),
    })
    const syncVisibility = () => {
      if (document.hidden) watcher.pause()
      else watcher.open()
    }
    document.addEventListener("visibilitychange", syncVisibility)
    syncVisibility()
    return () => {
      watcher.pause()
      document.removeEventListener("visibilitychange", syncVisibility)
    }
  }, [base, key])
  return result.key === key
    ? { ...result, pending: false }
    : {
        key,
        data: result.key.startsWith(base + ":") ? result.data : undefined,
        pending: true,
      }
}

export function topologyRouters(snapshot?: RecordData) {
  const state = snapshot ?? {}
  return rows(state.routers)
}

const protocolName: Record<string, string> = {
  awg: "AmneziaWG",
  wg: "WireGuard",
  wireguard: "WireGuard",
  socks5: "SOCKS5",
  direct: tr("Прямой выход"),
}
export function protocol(value: unknown) {
  const name = str(value)
  return protocolName[name] ?? (name || "—")
}

function compactClientCount(count: number | undefined) {
  if (count === undefined) return "—"
  return count > 100 ? "99+" : count
}

function GatewayMetrics({ row }: { row: RecordData }) {
  const connected = ["online", "running", "up", "ok"].includes(
    gatewayStatus(row)
  )
  const { cpu, memory } = gatewayUsage(row)
  const rates = object(object(row.runtime).clients)
  return (
    <span className="flex flex-wrap items-center gap-x-3 gap-y-1 font-mono text-xs text-foreground [&>span]:flex [&>span]:items-center [&>span]:gap-1">
      <span>
        <ArrowDown className="text-foreground" />
        <span className="sr-only">{tr("Приём")} </span>
        {bytes(connected ? rates.rxBps : undefined, tr("/с"))}
      </span>
      <span>
        <ArrowUp className="text-chart-2" />
        <span className="sr-only">{tr("Передача")} </span>
        {bytes(connected ? rates.txBps : undefined, tr("/с"))}
      </span>
      <span>CPU {cpu}</span>
      <span>RAM {memory}</span>
    </span>
  )
}

function GatewayStrip({
  routers,
  selected,
  select,
}: {
  routers: RecordData[]
  selected: string
  select: (id: string) => void
}) {
  const single = routers.length === 1 ? routers[0] : undefined
  const online = routers.filter(
    (row) => row.online === true && !row.stale
  ).length
  const totalClients = routers.reduce(
    (sum, row) => sum + (num(object(row.shape).clientCount) ?? 0),
    0
  )
  const totalExits = routers.reduce(
    (sum, row) => sum + rows(object(row.shape).exits).length,
    0
  )
  const volumes = routers.map((row) =>
    num(row.monthBytes ?? object(row.runtime).monthBytes)
  )
  const complete = volumes.every((value) => value !== undefined)
  const simulated = routers.some(
    (row) => object(row.runtime).simulated === true
  )
  const { resolvedTheme } = useTheme()
  const instruments =
    resolvedTheme && Object.hasOwn(alternativeThemes, resolvedTheme)
  const volume = complete
    ? bytes(volumes.reduce<number>((sum, value) => sum + (value ?? 0), 0))
    : tr("Нет полных данных")
  const status = (
    <strong className="flex items-center gap-1.5 font-semibold text-foreground">
      <Server className="text-primary" />
      {single ? (
        <Status value={gatewayStatus(single)} />
      ) : (
        <>
          {tr("На связи")} {online} {tr("из")} {routers.length}
        </>
      )}
    </strong>
  )
  return (
    <Card
      role="region"
      className="min-w-0 gap-0 py-0 tabular-nums [&_svg]:size-4 [&_svg]:shrink-0"
      aria-label={tr("Сводка по шлюзам")}
    >
      {instruments ? (
        <Telemetry
          router={single}
          clients={totalClients}
          exits={totalExits}
          volume={volume}
          simulated={complete && simulated}
        >
          {status}
        </Telemetry>
      ) : (
        <div className="grid grid-cols-[auto_1fr_1fr] items-center gap-x-3 gap-y-2 px-3 py-3 text-xs text-muted-foreground not-last:border-b sm:flex sm:flex-wrap sm:gap-x-6 sm:px-4 sm:py-3 [&_b]:ms-1 [&_b]:font-semibold [&_b]:text-foreground">
          {status}
          <span>
            {tr("Клиенты")} <b>{totalClients}</b>
          </span>
          <span>
            {tr("Выходы")} <b>{totalExits}</b>
          </span>
          <span className="max-sm:col-span-3 max-sm:border-t max-sm:pt-2">
            {tr("За месяц")} <b>{volume}</b>
            {complete && simulated && tr(" · Демотрафик")}
          </span>
          {single && (
            <span className="col-span-3">
              <GatewayMetrics row={single} />
            </span>
          )}
        </div>
      )}
      {!single && (
        <ToggleGroup
          type="single"
          spacing={0}
          value={selected}
          onValueChange={(value) => {
            if (value) select(value)
          }}
          aria-label={tr("Выберите шлюз")}
          className="max-h-44 w-full flex-wrap items-stretch overflow-auto sm:max-h-56"
        >
          {routers.map((row) => {
            const stats = object(row.runtime)
            const shape = object(row.shape)
            const connected = row.online === true && !row.stale
            const name = str(row.name) || str(row.id)
            const onlineCount = stats.clientsObserved
              ? (num(stats.clientsOnline) ?? 0)
              : undefined
            const totalCount = num(shape.clientCount)
            const exactCounts = `${tr("Клиентов в сети")} ${onlineCount ?? "—"} / ${totalCount ?? "—"}`
            return (
              <Hint
                key={str(row.id)}
                text={connected ? name + " · " + exactCounts : name}
              >
                <ToggleGroupItem
                  value={str(row.id)}
                  className="h-auto min-w-0 flex-auto basis-full flex-col items-stretch gap-1 border-e border-b py-2 text-left whitespace-normal data-[state=on]:bg-accent data-[state=on]:shadow-[inset_0_-3px_var(--primary)] sm:basis-52 sm:py-3"
                >
                  <span className="flex items-center justify-between gap-1.5 text-sm">
                    <span className="flex min-w-0 items-center gap-1">
                      <strong className="truncate font-semibold">{name}</strong>
                      {stats.demo === true && (
                        <Badge variant="outline">{tr("Деморежим")}</Badge>
                      )}
                    </span>
                    {connected ? (
                      <span className="flex shrink-0 items-center gap-1.5 text-xs whitespace-nowrap text-foreground">
                        <Laptop aria-hidden="true" />
                        <span className="sr-only">{exactCounts}</span>
                        <span aria-hidden="true">
                          {compactClientCount(onlineCount)} /{" "}
                          {compactClientCount(totalCount)}
                        </span>
                      </span>
                    ) : (
                      <Status
                        value={
                          row.stale
                            ? "stale"
                            : row.online === false
                              ? "offline"
                              : ""
                        }
                      />
                    )}
                  </span>
                  <GatewayMetrics row={row} />
                </ToggleGroupItem>
              </Hint>
            )
          })}
        </ToggleGroup>
      )}
    </Card>
  )
}

type OverviewProps = {
  topology: ReturnType<typeof useTopology>
  nodeBase: string
  selectedNode: string
  revision: number
  chooseNode: (id: string) => void
  go: (page: string, id?: string) => void
  refresh: () => void
}

function ExternalAddress({ base, id }: { base: string; id: string }) {
  const [pending, setPending] = useState(false)
  const [ip, setIP] = useState("")
  const [note, setNote] = useState("")
  async function check() {
    setPending(true)
    setIP("")
    setNote("")
    try {
      const result = await request("exits/" + segment(id) + "/probes", base, {
        method: "POST",
      })
      if (result.ok === false || !str(result.ip))
        throw new ApiError(409, {
          ...result,
          code: str(result.code) || "operation.probe_failed",
        })
      setIP(str(result.ip))
      if (result.simulated === true)
        setNote(tr("Проверка выполнена в деморежиме."))
    } catch (error) {
      setNote(message(error))
    } finally {
      setPending(false)
    }
  }
  return (
    <div className="flex min-w-0 flex-col items-end gap-1" aria-live="polite">
      {ip && <code className="wrap-anywhere">{ip}</code>}
      {note && (
        <span className="text-xs wrap-anywhere text-muted-foreground">
          {note}
        </span>
      )}
      <Button
        variant="link"
        size="sm"
        className="h-auto p-0"
        disabled={pending}
        onClick={() => void check()}
      >
        {pending ? tr("Проверяем…") : tr("Проверить IP")}
      </Button>
    </div>
  )
}

export function Overview({
  topology,
  nodeBase,
  selectedNode,
  revision,
  chooseNode,
  go,
  refresh,
}: OverviewProps) {
  const { resolvedTheme } = useTheme()
  const synapse = Object.hasOwn(alternativeThemes, resolvedTheme ?? "")
  const mapStale = Boolean(topology.error || topology.pending)
  const routers = topologyRouters(topology.data).map((row) =>
    mapStale ? { ...row, stale: true } : row
  )
  const router = routers.find((node) => node.id === selectedNode) ?? routers[0]
  const shape = object(router?.shape)
  const runtime = object(router?.runtime)
  const { cpu, memory } = gatewayUsage(router)
  const exits = rows(shape.exits)
  const isReady = Boolean(topology.data)
  const routerId = str(router?.id)
  const [choice, setChoice] = useState<{
    router: string
    group: MapPoint["group"]
    id: string
  }>()
  const pick = useCallback(
    (group: MapPoint["group"], id: string) => {
      setChoice({ router: selectedNode, group, id })
    },
    [selectedNode]
  )
  const [search, setSearch] = useState("")
  const catalog = useMapClients(
    nodeBase,
    routerId,
    num(shape.clientCount),
    search,
    revision
  )
  const events = useResource(
    router ? "events?period=day" : null,
    nodeBase,
    revision,
    30_000
  )
  const incidents = recentIncidents(rows(events.data?.items))
  const clientsStale = mapStale || Boolean(catalog.error)
  const clients = useMemo(
    () =>
      (catalog.data?.items ?? []).map((client): MapPoint => ({
        id: str(client.id),
        label: str(client.name) || str(client.ip),
        detail: str(client.ip),
        group: "client",
        status: clientsStale ? "stale" : str(client.status),
        data: client,
      })),
    [catalog.data, clientsStale]
  )
  const gateway: MapPoint | undefined = router
    ? {
        id: routerId,
        label: str(router.name) || tr("Шлюз"),
        detail: str(shape.interface, "AmneziaWG"),
        group: "router",
        status: gatewayStatus(router),
        data: router,
      }
    : undefined
  const exitPoints = [
    ...(shape.direct
      ? [{ id: "direct", name: tr("Интернет"), kind: "direct", enabled: true }]
      : []),
    ...exits,
  ].map((exit): MapPoint => {
    const sample = object(
      exit.id === "direct"
        ? runtime.direct
        : object(runtime.exits)[str(exit.id)]
    )
    return {
      id: str(exit.id),
      label: str(exit.name) || str(exit.id),
      detail: protocol(exit.kind),
      group: "exit",
      status:
        exit.enabled === false
          ? "disabled"
          : mapStale
            ? "stale"
            : str(sample.status),
      data: { ...exit, ...sample },
    }
  })
  const connectedClients = useMemo(
    () => clients.filter(connected).length,
    [clients]
  )
  const active =
    (choice?.router === selectedNode && choice.group !== "router"
      ? (choice.group === "client" ? clients : exitPoints).find(
          (point) => point.id === choice.id
        )
      : undefined) ?? gateway
  return (
    <>
      <OverviewConnection
        mapError={topology.error}
        eventsError={events.error}
        clientsError={catalog.error}
        lastUpdate={num(topology.data?.now)}
        serverError={Boolean(
          router &&
          !mapStale &&
          ["down", "error"].includes(gatewayStatus(router))
        )}
        openServer={() => go("server")}
        retry={refresh}
      />
      {!isReady && !topology.error && (
        <Skeleton
          aria-hidden
          className={
            clusterMode
              ? "h-29 shrink-0 rounded-xl motion-reduce:animate-none sm:h-27"
              : "h-25 shrink-0 rounded-xl motion-reduce:animate-none sm:h-11"
          }
        />
      )}
      {routers.length > 0 && (
        <GatewayStrip
          routers={routers}
          selected={selectedNode}
          select={(id) => {
            chooseNode(id)
            setSearch("")
          }}
        />
      )}
      <Card className="@container/topology min-w-0 grow gap-0 overflow-hidden pb-0">
        <CardHeader className="pb-4 max-sm:flex max-sm:flex-col">
          <CardTitle className="flex min-w-0 items-center gap-2 wrap-anywhere">
            {synapse && gateway ? (
              <span className="synapse-title">
                {tr("Подключения")}{" "}
                <span aria-hidden="true" lang="ja">
                  // 神経接続
                </span>
                <Hint text={tr("В сети из показанных на карте")}>
                  <span>
                    · {connectedClients + exitPoints.filter(connected).length}/
                    {clients.length + exitPoints.length}
                  </span>
                </Hint>
              </span>
            ) : (
              <>
                <Network className="size-4 shrink-0 text-primary" />{" "}
                {str(router?.name) || tr("Топология сети")}
              </>
            )}
          </CardTitle>
          <CardDescription>
            {synapse && router && str(router.name) && str(router.name) + " · "}
            {router?.stale
              ? tr("Устаревшие данные")
              : router?.online === false
                ? tr("Нет связи")
                : tr("Карта шлюза")}
            {(runtime.simulated === true || catalog.data?.simulated === true) &&
              tr(" · Демотрафик")}
          </CardDescription>
          <CardAction className="flex flex-wrap items-center gap-2 max-sm:mt-2 max-sm:w-full">
            <SearchBox
              value={search}
              onChange={setSearch}
              placeholder={tr("Клиент или IP")}
              maxLength={120}
            />
          </CardAction>
        </CardHeader>
        {topology.data?.fenced === true && (
          <CardContent className="pb-4">
            <Notice
              error={tr(
                "Мастер кластера ограничен. Запись настроек может быть недоступна."
              )}
            />
          </CardContent>
        )}
        {active && gateway ? (
          <div className="grid min-w-0 grow border-t @min-[800px]/topology:grid-cols-[minmax(0,1fr)_14rem] @min-[950px]/topology:grid-cols-[minmax(0,1fr)_16rem]">
            <ConnectionMap
              synapse={synapse}
              key={routerId}
              clients={clients}
              exits={exitPoints}
              router={gateway}
              selected={active}
              pick={pick}
            />
            <aside
              data-map-inspector
              className="flex min-w-0 grid-cols-[minmax(0,2fr)_minmax(0,3fr)] flex-col gap-2 gap-x-6 border-t p-4 @min-[520px]/topology:@max-[800px]/topology:grid @min-[800px]/topology:border-s @min-[800px]/topology:border-t-0"
              aria-label={tr("Детали объекта")}
            >
              <div className="flex items-center justify-between gap-2">
                <div className="grid size-9 place-items-center rounded-lg bg-accent text-accent-foreground [&>svg]:size-5">
                  {active.group === "router" ? (
                    <Server />
                  ) : active.group === "client" ? (
                    <Laptop />
                  ) : (
                    <Globe2 />
                  )}
                </div>
                <Status value={active.status} />
              </div>
              <p className="text-xs text-muted-foreground">
                {active.group === "router"
                  ? tr("VPN-шлюз")
                  : active.group === "client"
                    ? tr("VPN-клиент")
                    : tr("Выход в Интернет")}
              </p>
              <h3
                className="text-base font-semibold wrap-anywhere"
                aria-live="polite"
              >
                {active.label}
              </h3>
              <div className="col-start-2 row-span-4 row-start-1 @min-[520px]/topology:@max-[800px]/topology:self-center">
                <Details
                  entries={
                    active.group === "router"
                      ? [
                          [
                            tr("Интерфейс"),
                            <code>{str(shape.interface) || "—"}</code>,
                          ],
                          [
                            tr("Адрес"),
                            <code>{str(shape.address) || "—"}</code>,
                          ],
                          [
                            tr("Клиенты в сети"),
                            runtime.clientsObserved === true
                              ? `${num(runtime.clientsOnline) ?? 0} / ${num(shape.clientCount) ?? 0}`
                              : "—",
                          ],
                          [tr("Нагрузка CPU"), cpu],
                          [tr("Использование ОЗУ"), memory],
                        ]
                      : active.group === "client"
                        ? [
                            [tr("VPN-адрес"), <code>{active.detail}</code>],
                            [tr("Протокол"), "AmneziaWG"],
                            [
                              tr("Выход"),
                              active.data.effectiveId === "direct"
                                ? tr("Напрямую")
                                : str(
                                    exits.find(
                                      (exit) =>
                                        exit.id === active.data.effectiveId
                                    )?.name
                                  ) || "—",
                            ],
                          ]
                        : [
                            [tr("Протокол"), active.detail],
                            ...[
                              [tr("Конечная точка"), str(active.data.address)],
                              [
                                tr("VPN-адрес") + " · IPv4",
                                str(active.data.tunnelIPv4),
                              ],
                              [
                                tr("VPN-адрес") + " · IPv6",
                                str(active.data.tunnelIPv6),
                              ],
                            ]
                              .filter(([, value]) => value)
                              .map(
                                ([label, value]): [string, React.ReactNode] => [
                                  label,
                                  <code className="wrap-anywhere">
                                    {value}
                                  </code>,
                                ]
                              ),
                            [
                              tr("Внешний адрес"),
                              active.status === "online" &&
                              !router?.stale &&
                              (!clusterMode || routerId === selectedNode) ? (
                                <ExternalAddress
                                  key={JSON.stringify([
                                    nodeBase,
                                    active.id,
                                    active.data.address,
                                    active.data.tunnelIPv4,
                                    active.data.tunnelIPv6,
                                  ])}
                                  base={nodeBase}
                                  id={active.id}
                                />
                              ) : (
                                "—"
                              ),
                            ],
                            [
                              tr("Задержка"),
                              num(active.data.latencyMs) === undefined
                                ? "—"
                                : tr(
                                    "{0} мс",
                                    Math.round(num(active.data.latencyMs)!)
                                  ),
                            ],
                            [
                              tr("Входящий"),
                              bytes(active.data.rxBps, tr("/с")),
                            ],
                            [
                              tr("Исходящий"),
                              bytes(active.data.txBps, tr("/с")),
                            ],
                          ]
                  }
                />
              </div>
              <Button
                className="mt-auto justify-between"
                variant="outline"
                onClick={() =>
                  go(
                    active.group === "router"
                      ? "server"
                      : active.group === "client"
                        ? "clients"
                        : active.id === "direct"
                          ? "traffic"
                          : "exits",
                    active.group === "router" ? undefined : active.id
                  )
                }
              >
                {active.group === "router"
                  ? tr("Настройки сервера")
                  : active.group === "client"
                    ? tr("Карточка клиента")
                    : active.id === "direct"
                      ? tr("История трафика")
                      : tr("Карточка выхода")}{" "}
                <ArrowRight data-icon="inline-end" />
              </Button>
            </aside>
          </div>
        ) : isReady ? (
          <Blank
            title={tr("Шлюзы ещё не подключены")}
            description={tr(
              "Добавьте узел, чтобы увидеть его подключения на карте."
            )}
          />
        ) : (
          <Loading />
        )}
        {active && (
          <CardFooter className="flex-wrap justify-between gap-2 border-t py-2">
            <Button variant="ghost" size="sm" onClick={() => go("clients")}>
              {tr("Все клиенты")} <ArrowRight data-icon="inline-end" />
            </Button>
            <span className="text-xs text-muted-foreground" role="status">
              {catalog.pending
                ? tr("Загрузка клиентов…")
                : !catalog.error && search.trim()
                  ? clients.length
                    ? tr(
                        "Клиентов на карте: {0} из {1}",
                        clients.length,
                        num(shape.clientCount) ?? clients.length
                      )
                    : tr("Клиенты не найдены")
                  : null}
            </span>
            <Button variant="ghost" size="sm" onClick={() => go("exits")}>
              {tr("Все выходы")} <ArrowRight data-icon="inline-end" />
            </Button>
          </CardFooter>
        )}
      </Card>
      <OverviewHistory events={incidents} go={go} />
    </>
  )
}
