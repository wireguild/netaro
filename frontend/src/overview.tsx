import { routingPolicies } from "./routing-default"
import { gatewayUsage } from "./resource-usage"
import { Hint } from "@/components/ui/hint"
import { useTheme } from "next-themes"
import { alternativeThemes } from "./themes"
import { Telemetry } from "./telemetry"
import { ToggleGroup, ToggleGroupItem } from "@/components/ui/toggle-group"
import { tr } from "./locale"
import { useCallback, useMemo, useState } from "react"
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
import { section, protocolNames, type Gateway } from "./master"
import { OverviewConnection, OverviewHistory } from "./overview-notifications"
import { gatewayStatus, recentIncidents } from "./overview-status"
import {
  Card,
  CardAction,
  CardDescription,
  CardFooter,
  CardHeader,
  CardTitle,
} from "@/components/ui/card"
import {
  clusterMode,
  bytes,
  num,
  object,
  rows,
  str,
  type RecordData,
} from "./api"

import { Blank, Details, Loading, SearchBox, Status } from "./ui"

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
        {bytes(connected ? rates.rxBps : undefined, tr("/s"))}
      </span>
      <span>
        <ArrowUp className="text-chart-2" />
        <span className="sr-only">{tr("Передача")} </span>
        {bytes(connected ? rates.txBps : undefined, tr("/s"))}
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
          {...(single !== undefined && { router: single })}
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
            {tr("Профили")} <b>{totalClients}</b>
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

function networkNode(g: Gateway) {
  const host = g.Summary?.Host
  const servers = g.Items.filter((i) => section(i.Kind) === "server")
  const clients = g.Items.filter(
    (i) => i.Kind === "profile" && g.Released?.[i.ID] !== true
  )
  const exits = g.Items.filter((i) => section(i.Kind) === "exits")
  const status = (id: string) =>
    g.Stale ? "stale" : (g.States[id]?.State ?? "pending")
  const owners = new Map(g.Accounts.map((a) => [a.User, a.Name]))
  const services = new Map(
    servers.map((i) => [i.ID, protocolNames[i.Kind] ?? i.Kind])
  )
  return {
    id: g.ID,
    name: g.Name || g.ID,
    stale: g.Stale,
    online: !g.Stale,
    monthBytes: g.Summary?.MonthBytes ?? undefined,
    shape: {
      interface: [...new Set(services.values())].join(", ") || "—",
      address: servers
        .map((i) => i.Address || i.Endpoint)
        .filter(Boolean)
        .join(", "),
      clientCount: clients.length,
      direct: g.Items.some((i) => i.Kind === "policy" && i.Direct),
      exits: exits.map((i) => ({
        id: i.ID,
        name: g.Names?.[i.ID] || i.ID,
        kind: protocolNames[i.Kind] ?? i.Kind,
        enabled: !i.Disabled,
        address: i.Endpoint,
        tunnelIPv4: i.Address,
        tunnelIPv6: i.Address6,
      })),
    },
    runtime: {
      cpu: host?.CPU,
      memory: host?.Total ? (100 * host.Used) / host.Total : undefined,
      clients: g.Rates,
      clientsObserved: !g.Stale && clients.every((i) => !!g.States[i.ID]),
      clientsOnline: clients.filter((i) => status(i.ID) === "running").length,
      exits: Object.fromEntries(
        exits.map((i) => [i.ID, { status: status(i.ID) }])
      ),
    },
    profiles: clients.map((i) => ({
      id: i.ID,
      name: g.Names?.[i.ID] || i.ID,
      ip: i.Address,
      ip6: i.Address6,
      owner: owners.get(String(i.Owner)) || i.Owner,
      device: g.Names?.[String(i.Device)] || i.Device,
      protocol: services.get(i.Instance),
      status: status(i.ID),
    })),
  }
}
export function Overview({
  list,
  g,
  go,
  switchGateway: chooseNode,
  refresh,
}: {
  list: Gateway[]
  g: Gateway
  go: (page: string, id?: string) => void
  switchGateway: (id: string) => void
  refresh: () => void
}) {
  const selectedNode = g.ID
  const routers: RecordData[] = useMemo(() => list.map(networkNode), [list])
  const mapStale = g.Stale
  const { resolvedTheme } = useTheme()
  const synapse = Object.hasOwn(alternativeThemes, resolvedTheme ?? "")
  const router = routers.find((node) => node.id === selectedNode) ?? routers[0]
  const shape = object(router?.shape)
  const runtime = object(router?.runtime)
  const { cpu, memory } = gatewayUsage(router)
  const exits = rows(shape.exits)
  const isReady = true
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
  const { only } = routingPolicies(g.Items)
  const incidents = recentIncidents(
    Object.values(g.States)
      .filter((s) => s.Problem)
      .map((s) => ({
        id: s.ID,
        t: g.Seen,
        level: "error",
        msg:
          (s.ID === only?.ID ? tr("Маршрутизация") : g.Names?.[s.ID] || s.ID) +
          " · " +
          s.Problem,
      }))
  )
  const clientsStale = mapStale
  const clients = useMemo(
    () =>
      rows(router?.profiles)
        .filter((c) =>
          [c.name, c.ip, c.ip6, c.owner, c.device]
            .join(" ")
            .toLowerCase()
            .includes(search.trim().toLowerCase())
        )
        .map((client): MapPoint => ({
          id: str(client.id),
          label: str(client.name) || str(client.ip),
          detail: str(client.ip),
          group: "client",
          status: clientsStale ? "stale" : str(client.status),
          data: client,
        })),
    [router, search, clientsStale]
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
  const latency = num(active?.data.latencyMs)
  return (
    <>
      <OverviewConnection
        lastUpdate={g.Seen}
        serverError={Boolean(
          router &&
          !mapStale &&
          ["down", "error"].includes(gatewayStatus(router))
        )}
        openServer={() => go("server")}
        retry={refresh}
      />
      {!isReady && (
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
            {runtime.simulated === true && tr(" · Демотрафик")}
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
                            [tr("Протокол"), str(active.data.protocol) || "—"],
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
                            ...(
                              [
                                [
                                  tr("Конечная точка"),
                                  str(active.data.address),
                                ],
                                [
                                  tr("VPN-адрес") + " · IPv4",
                                  str(active.data.tunnelIPv4),
                                ],
                                [
                                  tr("VPN-адрес") + " · IPv6",
                                  str(active.data.tunnelIPv6),
                                ],
                              ] as const
                            )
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
                              tr("Задержка"),
                              latency === undefined
                                ? "—"
                                : tr("{0} ms", Math.round(latency)),
                            ],
                            [
                              tr("Входящий"),
                              bytes(active.data.rxBps, tr("/s")),
                            ],
                            [
                              tr("Исходящий"),
                              bytes(active.data.txBps, tr("/s")),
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
                        ? "profiles"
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
                    ? tr("Карточка профиля")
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
            <Button variant="ghost" size="sm" onClick={() => go("profiles")}>
              {tr("Все профили")} <ArrowRight data-icon="inline-end" />
            </Button>
            <span className="text-xs text-muted-foreground" role="status">
              {search.trim()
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
