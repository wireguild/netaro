import { useState } from "react"
import { ArrowRight, Check } from "lucide-react"
import { Button } from "@/components/ui/button"
import { Picker, PickerOption } from "@/components/ui/picker"
import {
  Sheet,
  SheetContent,
  SheetHeader,
  SheetTitle,
  SheetDescription,
} from "@/components/ui/sheet"
import { bytes, dateTime, type RecordData } from "./api"
import { tr } from "./locale"
import {
  changeDialog,
  compatibilityState,
  gatewayItems,
  serverEndpoint,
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
  navigate,
}: {
  list: Gateway[]
  current: string
  show: (spec: DialogSpec) => void
  refresh: () => void
  navigate: (gateway: Gateway, destination: string) => void
}) {
  const [query, search] = useState("")
  const [status, filter] = useState("")
  const [selected, select] = useState("")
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
              refresh,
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
        variant={full ? "outline" : "link"}
        className={full ? "justify-between" : "px-0 tabular-nums"}
        aria-label={[label, row.name, row.counts[page]].join(" · ")}
        onClick={() => navigate(row.gateway, page)}
      >
        {full && label} {row.counts[page]} <ArrowRight data-icon="inline-end" />
      </Button>
    )
  }
  const filtered = !!(query || status)
  return (
    <>
      <DataTable
        hideSinglePage
        entries={matching}
        rowKey={(row) => (row as Row).gateway.ID}
        actionName={(row) => (row as Row).name}
        actions={(row) => {
          const { gateway: g } = row as Row
          return [
            { label: tr("Последний отчёт"), act: () => select(g.ID) },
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
      {detail && (
        <Sheet
          open
          onOpenChange={(open) => {
            if (!open) select("")
          }}
        >
          <SheetContent className="overflow-y-auto data-[side=right]:w-full data-[side=right]:sm:max-w-md">
            <SheetHeader className="pe-12 pb-0">
              <SheetTitle className="wrap-anywhere">{detail.name}</SheetTitle>
              <SheetDescription>{tr("Последний отчёт")}</SheetDescription>
            </SheetHeader>
            <div className="space-y-4 px-6">
              {detail.gateway.Summary?.ServerIP && (
                <Address value={detail.gateway.Summary.ServerIP} />
              )}
              <FactGrid
                entries={[
                  [tr("Состояние"), <Status value={detail.status} />],
                  [
                    tr("Последний отчёт"),
                    detail.gateway.Seen
                      ? dateTime(detail.gateway.Seen) + " UTC"
                      : "—",
                  ],
                  [tr("Версия"), detail.gateway.Summary?.Host?.Release || "—"],
                  [tr("Конфигурация"), syncStatus(detail.gateway)],
                  [tr("Трафик за месяц"), detail.traffic],
                ]}
              />
              <div className="grid gap-2">
                {sections.map((section) => link(detail, section, true))}
              </div>
              {detail.servers.length > 0 && (
                <div className="divide-y border-t">
                  {detail.servers.map((i) => (
                    <div key={i.ID} className="py-2 text-sm wrap-anywhere">
                      <strong>{detail.gateway.Names?.[i.ID] || i.ID}</strong>
                      {[serverEndpoint(i), i.Address, i.Address6]
                        .filter((v) => v && v !== "—")
                        .map((value) => (
                          <Address key={String(value)} value={String(value)} />
                        ))}
                    </div>
                  ))}
                </div>
              )}
            </div>
            <div className="grid gap-2 border-t p-6">
              <Button onClick={() => navigate(detail.gateway, "settings")}>
                {tr("Настройки шлюза")}
              </Button>
              {actions(detail.gateway).map((a) => (
                <Button
                  key={a.label}
                  variant="outline"
                  className={a.danger ? "text-destructive" : undefined}
                  onClick={() => {
                    select("")
                    a.act()
                  }}
                >
                  {a.label}
                </Button>
              ))}
            </div>
          </SheetContent>
        </Sheet>
      )}
    </>
  )
}
