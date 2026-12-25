import { useListValue } from "./list-memory"
import { ArrowRight, Check } from "lucide-react"
import { Button } from "@/components/ui/button"
import { Picker, PickerOption } from "@/components/ui/picker"
import { ResourcePage } from "./resource-page"
import { Card, CardContent } from "@/components/ui/card"
import { bytes, dateTime, type RecordData } from "./api"
import { tr } from "./locale"
import {
  changeDialog,
  compatibilityState,
  gatewayItems,
  serverEndpoint,
  resourceState,
  type Item,
  syncStatus,
  type Gateway,
} from "./master"
import { rename } from "./master-monitor"
import { Address } from "./page-tools"
import {
  DataTable,
  FactGrid,
  SearchBox,
  Status,
  TableText,
  type DialogSpec,
  type RowAction,
} from "./ui"

const sections = [
  ["server", tr("Серверы")],
  ["profiles", tr("Профили")],
  ["exits", tr("Выходы")],
] as const

function gatewayRow(g: Gateway) {
  const servers = gatewayItems(g, "server")
  return {
    gateway: g,
    name: g.Name || g.ID,
    servers,
    counts: {
      server: servers.length,
      profiles: gatewayItems(g, "profiles").length,
      exits: gatewayItems(g, "exits").length,
    },
    status: g.Stale ? "stale" : "online",
    update: compatibilityState(g).missing.length > 0,
    traffic: bytes(g.Summary?.MonthBytes ?? undefined),
  }
}

type Row = ReturnType<typeof gatewayRow>

export default function GatewayTable({
  list,
  current,
  show,
  refresh,
  selected,
  select,
  navigate,
}: {
  list: Gateway[]
  current: string
  show: (spec: DialogSpec) => void
  refresh: () => void
  selected: string
  select: (id: string) => void
  navigate: (gateway: Gateway, destination: string, key?: string) => void
}) {
  const [query, search] = useListValue("nodes/query", "")
  const [status, filter] = useListValue("nodes/status", "")

  const rows = list.map(gatewayRow)
  const detail = rows.find((row) => row.gateway.ID === selected)
  const term = query.trim().toLowerCase()
  const matching = rows.filter(
    ({ gateway: g, name, servers, status: state }) =>
      (!status || state === status) &&
      (!term ||
        [
          name,
          g.ID,
          g.Summary?.ServerIP,
          g.Summary?.Host?.Release,
          ...servers.flatMap((i) => [
            g.Names?.[i.ID],
            i.ID,
            serverEndpoint(i),
            i.Address,
            i.Address6,
          ]),
        ].some((value) =>
          String(value ?? "")
            .toLowerCase()
            .includes(term)
        ))
  )
  function actions(g: Gateway): RowAction[] {
    return [
      { label: tr("Переименовать шлюз"), act: () => show(rename(g, refresh)) },
      {
        label: tr("Исключить шлюз"),
        danger: true,
        act: () =>
          show(
            changeDialog(
              g,
              () => {
                if (selected === g.ID) select("")
                refresh()
              },
              tr("Исключить шлюз без подтверждения остановки"),
              "exclude",
              [],
              { id: g.ID },
              true
            )
          ),
      },
    ]
  }
  function link(
    row: Row,
    [page, label]: (typeof sections)[number],
    full = false
  ) {
    return (
      <Button
        key={page}
        size="sm"
        variant="link"
        className={full ? "px-0 font-semibold" : "px-0 tabular-nums"}
        aria-label={[label, row.name, row.counts[page]].join(" · ")}
        onClick={() => navigate(row.gateway, page)}
      >
        {full && label} {row.counts[page]} <ArrowRight data-icon="inline-end" />
      </Button>
    )
  }
  if (detail) {
    const node = detail.gateway
    const ip = node.Summary?.ServerIP
    return (
      <ResourcePage
        name={detail.name}
        status={detail.status}
        backLabel={tr("Шлюзы")}
        back={() => select("")}
        settings={() => navigate(node, "settings")}
        actions={actions(node)}
      >
        <Card>
          <CardContent className="grid gap-4">
            {ip && (
              <div className="text-sm">
                <div className="text-xs text-muted-foreground">
                  {tr("IP-адрес")}
                </div>
                <Address value={ip} />
              </div>
            )}
            <FactGrid
              entries={[
                [
                  tr("Последний отчёт"),
                  node.Seen ? dateTime(node.Seen) + " UTC" : "—",
                ],
                [tr("Версия"), node.Summary?.Host?.Release || "—"],
                [tr("Конфигурация"), syncStatus(node)],
                [tr("Трафик за месяц"), detail.traffic],
                [tr("Профили"), link(detail, sections[1])],
              ]}
            />
          </CardContent>
        </Card>
        {[sections[0], sections[2]].map((section) => {
          const [page] = section
          const resources = gatewayItems(node, page)
          return (
            <div key={page} className="grid min-w-0 grid-cols-1 gap-2">
              <div className="justify-self-start">
                {link(detail, section, true)}
              </div>
              {!!resources.length && (
                <DataTable
                  hideSinglePage
                  entries={resources}
                  rowKey={(row) => String(row.ID)}
                  columns={[
                    {
                      label: tr("Название"),
                      render: (row) => {
                        const item = row as Item
                        return (
                          <Button
                            variant="link"
                            data-row-primary=""
                            data-access-key={item.ID}
                            className="h-auto max-w-full px-0 wrap-anywhere whitespace-normal"
                            onClick={() =>
                              navigate(
                                node,
                                page,
                                page === "server"
                                  ? "network/" + item.ID
                                  : item.ID
                              )
                            }
                          >
                            {node.Names?.[item.ID] || item.ID}
                          </Button>
                        )
                      },
                    },
                    {
                      label: tr("Адрес"),
                      render: (row) => {
                        const item = row as Item
                        const values = [
                          page === "server"
                            ? serverEndpoint(item)
                            : item.Endpoint,
                          item.Address,
                          item.Address6,
                        ].filter((v) => v && v !== "—")
                        return values.length ? (
                          <div className="grid whitespace-normal">
                            {values.map((v, index) => (
                              <Address key={index} value={String(v)} />
                            ))}
                          </div>
                        ) : (
                          "—"
                        )
                      },
                    },
                    {
                      label: tr("Состояние"),
                      render: (row) => (
                        <Status value={resourceState(node, row as Item)} />
                      ),
                    },
                  ]}
                />
              )}
            </div>
          )
        })}
      </ResourcePage>
    )
  }
  const filtered = !!(query || status)
  return (
    <>
      <DataTable
        hideSinglePage
        memoryKey="nodes"
        entries={matching}
        rowKey={(row) => (row as Row).gateway.ID}
        actionName={(row) => (row as Row).name}
        actions={(row) => {
          const { gateway: g } = row as Row
          return [
            { label: tr("Обзор"), act: () => select(g.ID) },
            ...actions(g),
          ]
        }}
        results={{ total: list.length, filtered }}
        pageKey={JSON.stringify([query, status])}
        empty={filtered ? tr("Ничего не найдено") : tr("Нет шлюзов")}
        emptyHint={
          filtered ? tr("Измените запрос или сбросьте фильтры.") : undefined
        }
        toolbar={
          (list.length > 1 || filtered) && (
            <>
              <SearchBox
                placeholder={tr("Поиск шлюза")}
                value={query}
                onChange={search}
              />
              <Picker
                aria-label={tr("Состояние")}
                value={status}
                onValueChange={filter}
              >
                <PickerOption value="">{tr("Все состояния")}</PickerOption>
                <PickerOption value="online">{tr("В сети")}</PickerOption>
                <PickerOption value="stale">{tr("Устарел")}</PickerOption>
              </Picker>
              {filtered && (
                <Button
                  variant="ghost"
                  size="sm"
                  onClick={() => {
                    search("")
                    filter("")
                  }}
                >
                  {tr("Сбросить фильтры")}
                </Button>
              )}
            </>
          )
        }
        columns={[
          {
            label: tr("Шлюз"),
            render: (row) => {
              const { gateway: g, name } = row as Row
              return (
                <Button
                  variant="link"
                  data-row-primary=""
                  data-access-key={g.ID}
                  className="h-auto max-w-full flex-col items-start gap-0 px-0 text-start whitespace-normal"
                  onClick={() => select(g.ID)}
                >
                  <span className="flex items-center gap-1">
                    <TableText value={name} fitColumn />
                    {list.length > 1 && current === g.ID && (
                      <Check
                        className="size-4 shrink-0"
                        aria-label={tr("Выбран")}
                      />
                    )}
                  </span>
                  {g.Summary?.ServerIP && (
                    <code className="text-xs font-normal wrap-anywhere text-muted-foreground">
                      {g.Summary.ServerIP}
                    </code>
                  )}
                </Button>
              )
            },
          },
          {
            label: tr("Состояние"),
            render: (row) => {
              const { gateway: g, status, update } = row as Row
              return (
                <div className="grid justify-items-start gap-1 text-xs whitespace-normal text-muted-foreground">
                  <Status value={status} />
                  {!!g.Seen && (
                    <time dateTime={new Date(g.Seen * 1000).toISOString()}>
                      {dateTime(g.Seen)} UTC
                    </time>
                  )}
                  {update && <span>{tr("Требуется обновление агента")}</span>}
                </div>
              )
            },
          },
          ...sections.map((section) => ({
            label: section[1],
            render: (row: RecordData) => link(row as Row, section),
          })),
          {
            label: tr("Трафик за месяц"),
            className: "hidden lg:table-cell",
            render: (row) => (
              <span className="tabular-nums">{(row as Row).traffic}</span>
            ),
          },
        ]}
      />
    </>
  )
}
