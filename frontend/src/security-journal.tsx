import {
  Item,
  ItemGroup,
  ItemContent,
  ItemTitle,
  ItemDescription,
} from "@/components/ui/item"
import { useState } from "react"
import { Shield, RefreshCw } from "lucide-react"
import { Button } from "@/components/ui/button"
import { Picker, PickerOption } from "@/components/ui/picker"
import {
  Card,
  CardContent,
  CardHeader,
  CardTitle,
  CardDescription,
} from "@/components/ui/card"
import { clusterMode, rows, str, sessionBase, type RecordData } from "./api"
import { useResource } from "./hooks"
import { locale, tr } from "./locale"
import { Blank, Loading, Notice, SearchBox } from "./ui"
import type { PageTools } from "./page-tools"

import { labels } from "./security-kinds"
const groups = [
  tr("Все события защиты"),
  tr("Блокировки SSH"),
  tr("Межсетевой экран"),
  tr("Доступ к панели"),
  tr("Изменения защиты"),
]
function category(kind: string) {
  if (kind.startsWith("ssh_")) return 1
  if (kind === "firewall_ip" || kind.endsWith("_drop")) return 2
  if (
    [
      "preview",
      "confirm",
      "rollback",
      "trial_expired",
      "reset",
      "journal_error",
      "journal_ready",
    ].includes(kind)
  )
    return 4
  return 3
}
function details(e: RecordData) {
  const parts = [
    str(e.ip),
    str(e.rule),
    e.port ? tr("Порт") + " " + e.port : "",
  ]
  if (e.window && e.count)
    parts.push(tr("Порог — {0} ошибок за {1} с", e.count, e.window))
  else if (e.count) parts.push(tr("Пакетов — {0}", e.count))
  if (e.until)
    parts.push(
      tr("Срок до {0}", new Date(Number(e.until) * 1000).toLocaleString(locale))
    )
  if (e.viaMaster) parts.push(tr("Через общую панель"))
  return parts.filter(Boolean).join(" · ")
}
export function SecurityJournal({
  tools,
  sshOnly = false,
}: {
  tools: PageTools
  sshOnly?: boolean
}) {
  const gateway = useResource(
    "server/protection/events",
    tools.base,
    tools.revision,
    15000
  )
  const master = useResource(
    clusterMode ? "system/security/events" : null,
    sessionBase,
    tools.revision,
    15000
  )
  const [query, search] = useState("")
  const [group, select] = useState(sshOnly ? 1 : 0)
  const [limit, show] = useState(25)
  const items = [
    ...rows(gateway.data?.items).map((e) => ({ e, source: tools.gatewayName })),
    ...rows(master.data?.items).map((e) => ({ e, source: tr("Общая панель") })),
  ].sort((a, b) => Number(b.e.at) - Number(a.e.at))
  const visible = items.filter(({ e, source }) => {
    const k = str(e.kind)
    if (group && category(k) !== group) return false
    return (
      !query.trim() ||
      [
        source,
        labels[k],
        details(e),
        new Date(Number(e.at)).toLocaleString(locale),
      ]
        .join(" ")
        .toLowerCase()
        .includes(query.trim().toLowerCase())
    )
  })
  return (
    <Card>
      <CardHeader>
        <CardTitle className="flex items-center gap-2">
          <Shield size={18} />
          {tr("Журнал безопасности")}
          <Button
            variant="ghost"
            className="ml-auto"
            onClick={tools.refresh}
            aria-label={tr("Обновить данные")}
          >
            <RefreshCw />
          </Button>
        </CardTitle>
        <CardDescription>
          {tr(
            "Последние {0} событий каждого источника. Отброшенные пакеты суммируются раз в минуту.",
            gateway.data?.limit ?? master.data?.limit ?? 512
          )}
        </CardDescription>
      </CardHeader>
      <CardContent className="grid gap-3">
        <div className="flex flex-wrap items-center gap-2">
          <SearchBox
            placeholder={tr("Поиск по IP или событию")}
            value={query}
            onChange={(value) => {
              search(value)
              show(25)
            }}
          />
          <Picker
            className="max-sm:w-full"
            aria-label={tr("Все события защиты")}
            value={group}
            onValueChange={(nextValue) => {
              select(Number(nextValue))
              show(25)
            }}
          >
            {groups.map((label, i) => (
              <PickerOption key={label} value={i}>
                {label}
              </PickerOption>
            ))}
          </Picker>
        </div>
        {gateway.error && (
          <Notice
            error={tools.gatewayName + " · " + gateway.error}
            retry={tools.refresh}
          />
        )}
        {master.error && (
          <Notice
            error={tr("Общая панель") + " · " + master.error}
            retry={tools.refresh}
          />
        )}
        {((!gateway.data && !gateway.error) ||
          (clusterMode && !master.data && !master.error)) && <Loading />}
        {!visible.length && gateway.data && (
          <Blank title={tr("Подходящих событий нет")} />
        )}
        <ItemGroup className="gap-0 not-empty:border-t">
          {visible.slice(0, limit).map(({ e, source }) => {
            const k = str(e.kind)
            return (
              <Item
                role="listitem"
                size="xs"
                key={source + ":" + str(e.id)}
                className="grid gap-1 rounded-none px-0 wrap-anywhere not-last:border-b-border sm:grid-cols-[13rem_minmax(0,1fr)]"
              >
                <ItemContent className="min-w-0 text-muted-foreground">
                  <time className="tabular-nums">
                    {new Date(Number(e.at)).toLocaleString(locale)}
                  </time>
                  <div className="text-xs break-all">{source}</div>
                </ItemContent>
                <ItemContent className="min-w-0">
                  <ItemTitle
                    className={
                      "line-clamp-none max-w-full " +
                      ([
                        "ssh_ban",
                        "ssh_extended",
                        "login_limit",
                        "journal_error",
                        "code_failed",
                        "login_failed",
                      ].includes(k)
                        ? "text-destructive"
                        : "")
                    }
                  >
                    {labels[k] ?? k}
                  </ItemTitle>
                  <ItemDescription className="line-clamp-none">
                    {details(e)}
                  </ItemDescription>
                </ItemContent>
              </Item>
            )
          })}
        </ItemGroup>
        {visible.length > limit && (
          <Button variant="outline" onClick={() => show(limit + 25)}>
            {tr("Показать ещё")} · {visible.length - limit}
          </Button>
        )}
      </CardContent>
    </Card>
  )
}
