import {
  Item,
  ItemGroup,
  ItemContent,
  ItemTitle,
  ItemDescription,
} from "@/components/ui/item"
import {
  Accordion,
  AccordionItem,
  AccordionTrigger,
  AccordionContent,
} from "@/components/ui/accordion"
import { ToggleGroup, ToggleGroupItem } from "@/components/ui/toggle-group"
import { Field, FieldLabel, FieldSet, FieldLegend } from "@/components/ui/field"
import { Checkbox } from "@/components/ui/checkbox"
import { useEffect, useState } from "react"
import { toast } from "sonner"
import { Button } from "@/components/ui/button"
import {
  CheckCircle2,
  Download,
  History,
  ListFilter,
  Network,
  Plus,
  RefreshCw,
  Settings2,
  Workflow,
} from "lucide-react"
import {
  Card,
  CardHeader,
  CardTitle,
  CardDescription,
} from "@/components/ui/card"
import { Picker, PickerOption } from "@/components/ui/picker"
import { Blank, Notice, SearchBox } from "./ui"
import { useResource } from "./hooks"
import {
  catalogSubscriptionMatches,
  subscriptionFingerprint,
} from "./catalog-source"
import { StatusBadge } from "@/components/status-badge"
import {
  dateTime,
  object,
  rows,
  str,
  nodeBasePath,
  segment,
  request,
  translate,
  message,
  type RecordData,
} from "./api"
import { tr } from "./locale"
import {
  asyncAction,
  write,
  type PageTools,
  type CreateContinuation,
} from "./page-tools"
import { ruleEditor, routeChoices } from "./routing-tools"

const sourcePath = "routing/list-sources/configuration"
const site = (tag: string) => "geosite:" + tag + " @runetSite"
const ip = (tag: string) => "geoip:" + tag + " @runetIP"
function resolveSources(source: string, addresses: RecordData) {
  return source.replace(/ @([a-zA-Z]+)$/gm, (_, key: string) => {
    const url = str(addresses[key])
    if (!url) throw Error(tr("Проверьте состояние источников"))
    return " " + url
  })
}
const listsPath = "routing/lists"
const policyPath = "routing/policy/configuration"
const categories: [string, [string, ...string[]][]][] = [
  [
    tr("Россия"),
    [
      [tr("Заблокированные ресурсы"), site("ru-blocked"), ip("ru-blocked")],
      [
        tr("Российские сети и домены"),
        ip("ru"),
        site("ru-available-only-inside"),
        "ru",
        "su",
        "рф",
      ],
      [tr("Белый список мобильных сетей"), ip("ru-whitelist")],
      [tr("Сервисы внутри России"), site("ru-available-only-inside")],
      [tr("Заблокированные домены"), site("ru-blocked")],
      [tr("Заблокированные IP"), ip("ru-blocked")],
    ],
  ],
  [
    tr("Сервисы"),
    [
      "YouTube",
      "Telegram",
      "Discord",
      "Instagram",
      "WhatsApp",
      "TikTok",
      "OpenAI",
      "Netflix",
      "Spotify",
      "Steam",
      "Google",
      "Apple",
      "Microsoft",
      "GitHub",
      "Facebook",
      "Twitter",
    ].map((name) => [
      name,
      site(name.toLowerCase()),
      ...(["Telegram", "Netflix", "Facebook", "Twitter"].includes(name)
        ? [ip(name.toLowerCase())]
        : []),
    ]),
  ],
  [
    tr("Фильтрация"),
    [
      [tr("Реклама"), site("category-ads-all")],
      [tr("Контент для взрослых"), site("category-porn")],
      [tr("Реклама и телеметрия"), site("category-ads-and-telemetry")],
      [tr("Вредоносные сайты"), "domains @blackbook"],
      [tr("Фишинг"), "domains @phishing"],
    ],
  ],
  [
    tr("Инфраструктура"),
    [
      ["Cloudflare", site("cloudflare"), ip("cloudflare")],
      ["Amazon AWS", site("aws")],
      ["Microsoft Azure", site("azure")],
      ["Google Cloud", "full:cloud.google.com", "cloud @cloud"],
      ["CDN", site("category-cdn-!cn"), site("category-cdn-cn")],
      [tr("Частные сети"), "geoip:private @loyalIP"],
      ["Loyalsoldier · CN", "geoip:cn @loyalIP"],
      ["Iran · IR", "geoip:ir @iranIP"],
    ],
  ],
]
export const items = categories.flatMap(([group, entries]) =>
  entries.map(([name, ...lines]) => ({ name, source: lines.join("\n"), group }))
)
type CatalogItem = (typeof items)[number] & { sourceFingerprint?: string }
export function scenarioItems(mode: number, catalog: CatalogItem[] = items) {
  if (mode < 2) {
    const item = catalog[mode]
    return item && [item]
  }
  if (mode !== 2) return []
  const plan: CatalogItem[] = []
  for (const name of ["YouTube", "Telegram", "OpenAI"]) {
    const item = catalog.find((entry) => entry.name === name)
    if (!item) return
    plan.push(item)
  }
  return plan
}

const config = (id: unknown) => listsPath + "/" + segment(id) + "/configuration"
const nodeBase = (node: RecordData) => nodeBasePath(node.id)
const matches = (
  list: RecordData,
  item: CatalogItem,
  addresses: RecordData = {}
) =>
  catalogSubscriptionMatches(
    list,
    item.source,
    addresses,
    item.sourceFingerprint
  )
const subscription = (item: CatalogItem) => ({
  kind: "subscription",
  source: item.source,
  name: item.name,
})

export function subscriptionEditor(
  tools: PageTools,
  exits: RecordData[],
  item?: CatalogItem,
  row?: RecordData,
  flow?: CreateContinuation
) {
  return asyncAction(async () => {
    const current = row ? await request(config(row.id), tools.base) : {}
    const configured = item
      ? resolveSources(
          item.source,
          object((await request(sourcePath, tools.base)).addresses)
        )
      : str(current.source)
    const lines = configured.split("\n")
    tools.show({
      title: item?.name || tr("Подписка"),
      ...(!item && !row
        ? {
            description: tr(
              "Подписка появится в разделе «Маршрутизация → Списки». Её новые адреса появятся в группе «Пользовательские списки» среди источников."
            ),
          }
        : {}),
      wide: true,
      values: {
        name: current.name ?? item?.name,
        source: lines
          .filter((v) => !v.startsWith("via ") && !v.startsWith("hours "))
          .join("\n"),
        via: lines.find((v) => v.startsWith("via "))?.slice(4) || "auto",
        hours: lines.find((v) => v.startsWith("hours "))?.slice(6),
      },
      fields: [
        { key: "name", label: tr("Название"), required: true },
        {
          key: "source",
          label: tr("Источники и исключения"),
          type: "textarea",
          required: true,
          placeholder: "geosite:youtube https://…/geosite.dat",
          help: tr(
            "Каждая строка — формат и HTTPS-ссылка. Форматы geosite:тег, geoip:тег, srs, clash, domains, cidr. Дополнения и исключения пишите отдельно, например example.org или exclude:ads.example.org."
          ),
        },
        {
          key: "hours",
          label: tr("Интервал обновления подписки, h"),
          type: "number",
          min: 1,
          optional: true,
          placeholder: tr("Общий интервал автообновления"),
          help: tr(
            "Время между проверками обновлений. Пустое поле — общий интервал для списков. 24 часа — раз в сутки."
          ),
        },
        {
          key: "via",
          label: tr("Загружать через"),
          type: "select",
          options: [
            { value: "auto", label: tr("Автоматически") },
            ...routeChoices(exits)
              .filter((x) => x.value !== "block")
              .map((option) =>
                option.value === "direct"
                  ? { ...option, label: tr("Интернет шлюза") }
                  : option
              ),
          ],
          help: tr(
            "Этот выбор определяет путь загрузки файлов подписки. «Интернет шлюза» не использует настроенные выходы."
          ),
        },
        ...(!flow && tools.routers.length > 1
          ? [
              {
                key: "nodes",
                type: "multiple" as const,
                label: row
                  ? tr("Обновить подписку и на других узлах")
                  : tr("Также добавить на узлы"),
                options: tools.routers
                  .filter((x) => nodeBase(x) !== tools.base)
                  .map((x) => ({
                    value: str(x.id),
                    label: str(x.name, str(x.id)),
                  })),
              },
            ]
          : []),
      ],
      ...(flow?.onCancel !== undefined && { onCancel: flow?.onCancel }),
      submit: async (v) => {
        const source = [
          str(v.source).trim(),
          v.hours ? "hours " + v.hours : "",
          v.via !== "auto" ? "via " + v.via : "",
        ]
          .filter(Boolean)
          .join("\n")
        const data = { name: v.name, kind: "subscription", source }
        const nodes = Array.isArray(v.nodes) ? v.nodes : []
        if (nodes.length && !["auto", "direct"].includes(str(v.via)))
          throw Error(
            tr(
              "Для нескольких узлов выберите автоматическую или прямую загрузку."
            )
          )
        const targets = [tools.base, ...nodes.map((id) => nodeBasePath(id))]
        const changes = []
        for (const base of new Set(targets)) {
          let targetData = data
          if (item && str(v.source).trim() === configured) {
            const resolved = resolveSources(
              item.source,
              object((await request(sourcePath, base)).addresses)
            )
            if (base === tools.base && resolved !== configured)
              throw Error(tr("Проверьте состояние источников"))
            targetData = {
              ...data,
              source: resolved + source.slice(configured.length),
            }
          }
          if (base === tools.base && row) {
            changes.push({
              base,
              path: config(row.id),
              revision: str(current.revision),
            })
            continue
          }
          const existing = rows((await request(listsPath, base)).items).filter(
            (l) => l.name === v.name || (row && l.name === current.name)
          )
          if (existing.length === 0) {
            changes.push({
              base,
              path: listsPath,
              revision: "",
              data: targetData,
            })
            continue
          }
          if (
            nodes.length &&
            existing.length === 1 &&
            existing[0]?.kind === "subscription"
          ) {
            const path = config(existing[0].id)
            const other = await request(path, base)
            if (other.source === targetData.source && other.name === v.name)
              continue
            if (
              row &&
              other.source === current.source &&
              other.name === current.name
            ) {
              changes.push({ base, path, revision: str(other.revision) })
              continue
            }
          }
          throw Error(tr("Список уже существует") + " · " + base)
        }
        for (const { base, path, revision, data: payload } of changes) {
          const saved = await request(path, base, {
            method: revision ? "PATCH" : "POST",
            data: payload ?? data,
            revision,
          })
          flow?.onCreated({ ...data, id: saved.id })
        }
        tools.refresh()
        toast.success(tr("Список сохранён"))
      },
    })
  })
}

export function SubscriptionToolbar({
  schedule,
  query,
  onChange,
  placeholder,
  create,
}: {
  query: string
  schedule?: React.ReactNode
  onChange: (value: string) => void
  placeholder: string
  create: () => void
}) {
  return (
    <div className="flex flex-col gap-3 sm:flex-row sm:items-center sm:justify-between">
      <SearchBox placeholder={placeholder} value={query} onChange={onChange} />
      <div className="flex flex-wrap gap-2">
        {schedule}
        <Button onClick={create}>
          <Plus data-icon="inline-start" />
          {tr("Своя подписка")}
        </Button>
      </div>
    </div>
  )
}

export function RoutingCatalog({
  tools,
  view,
  lists,
  flow,
}: {
  tools: PageTools
  view: RecordData
  lists: RecordData[]
  flow?: CreateContinuation
}) {
  const exits = rows(view.upstreams)
  const sources = useResource(sourcePath, tools.base, tools.revision)
  const addresses = object(sources.data?.addresses)
  const identityKey = JSON.stringify(addresses)
  const [identities, setIdentities] = useState<{
    key: string
    hashes: Record<string, string>
    error?: string
  }>()
  useEffect(() => {
    if (!sources.data) return
    let cancelled = false
    void Promise.all(
      items.map(
        async (item) =>
          [
            item.source,
            await subscriptionFingerprint(item.source, addresses),
          ] as const
      )
    )
      .then((entries) => {
        if (!cancelled)
          setIdentities({
            key: identityKey,
            hashes: Object.fromEntries(entries),
          })
      })
      .catch((error) => {
        if (!cancelled)
          setIdentities({ key: identityKey, hashes: {}, error: message(error) })
      })
    return () => {
      cancelled = true
    }
  }, [sources.data, addresses, identityKey])
  const hashes = identities?.key === identityKey ? identities.hashes : {}
  const catalog: CatalogItem[] = items.map((item) => ({
    ...item,
    ...(hashes[item.source] !== undefined && {
      sourceFingerprint: hashes[item.source],
    }),
  }))
  const identityReady = Boolean(
    sources.data && catalog.every((item) => item.sourceFingerprint)
  )
  return (
    <CatalogGrid
      catalog={catalog}
      identityReady={identityReady}
      create={subscriptionEditor(tools, exits, undefined, undefined, flow)}
      action={(item) => {
        const active = lists.find((l) => matches(l, item, addresses))
        const click =
          active && flow
            ? () => flow.onCreated(active)
            : active
              ? active.count && !active.pending_source
                ? ruleEditor(tools, { initialList: active })
                : () => tools.go("routing", "sources")
              : subscriptionEditor(tools, exits, item, undefined, flow)

        const label = active
          ? flow
            ? tr("Выбрать")
            : active.count && !active.pending_source
              ? tr("Добавить правило")
              : tr("Источники")
          : tr("Добавить")
        return { active: !!active, click, label }
      }}
    >
      {sources.error && <Notice error={sources.error} retry={tools.refresh} />}
      {identities?.error && (
        <Notice error={identities.error} retry={tools.refresh} />
      )}
      {!flow && identityReady && (
        <Scenarios
          tools={tools}
          view={view}
          lists={lists}
          addresses={addresses}
          catalog={catalog}
        />
      )}
    </CatalogGrid>
  )
}

export function CatalogGrid({
  catalog = items,
  identityReady = true,
  create,
  action,
  children,
}: {
  catalog?: CatalogItem[]
  identityReady?: boolean
  create: () => void
  action: (item: CatalogItem) => {
    active: boolean
    click: () => void
    label: string
  }
  children?: React.ReactNode
}) {
  const [query, setQuery] = useState("")
  const [group, setGroup] = useState("")
  const filtered = catalog.filter(
    (x) =>
      (!group || group === x.group) &&
      (x.name + " " + x.source + (x.name === "OpenAI" ? " ChatGPT" : ""))
        .toLowerCase()
        .includes(query.trim().toLowerCase())
  )
  return (
    <Card className="@container min-w-0 gap-0 py-0">
      <div className="flex flex-col gap-3 border-b p-3 sm:p-4">
        <SubscriptionToolbar
          query={query}
          onChange={setQuery}
          placeholder={tr("Поиск сервиса")}
          create={create}
        />
        <ToggleGroup
          type="single"
          aria-label={tr("Категория")}
          className="max-w-full flex-wrap"
          spacing={1}
          value={group || "all"}
          onValueChange={(value) => {
            if (value) setGroup(value === "all" ? "" : value)
          }}
        >
          <ToggleGroupItem value="all">{tr("Все")}</ToggleGroupItem>
          {categories.map(([label]) => (
            <ToggleGroupItem key={label} value={label}>
              {label}
            </ToggleGroupItem>
          ))}
        </ToggleGroup>
      </div>
      {children}
      {!filtered.length && (
        <Blank
          title={tr("Списки не найдены")}
          description={tr("Измените запрос или очистите поиск.")}
        />
      )}
      <ItemGroup className="grid gap-px bg-border @3xl:grid-cols-2">
        {filtered.map((item) => {
          const { active, click, label } = action(item)
          const labels = item.source
            .split("\n")
            .filter((x) => x.includes(" @"))
            .map((x) => x.split(" ")[0])
          return (
            <Item
              role="listitem"
              key={item.name}
              className="min-w-0 flex-nowrap rounded-none bg-card"
            >
              <ItemContent className="min-w-0">
                <ItemTitle className="line-clamp-none max-w-full wrap-anywhere">
                  <span className="flex items-start gap-1.5">
                    {active && (
                      <span
                        className="mt-px shrink-0 text-success"
                        title={tr("Подписка добавлена")}
                      >
                        <CheckCircle2 className="size-3.5" aria-hidden="true" />
                        <span className="sr-only">
                          {tr("Подписка добавлена")}
                        </span>
                      </span>
                    )}
                    <span className="min-w-0">{item.name}</span>
                  </span>
                </ItemTitle>
                <ItemDescription className="line-clamp-none font-mono wrap-anywhere">
                  {labels.join(" · ")}
                </ItemDescription>
              </ItemContent>
              <Button
                disabled={!identityReady}
                variant="outline"
                className="h-auto min-h-7 max-w-[43%] whitespace-normal"
                onClick={click}
              >
                {label}{" "}
              </Button>
            </Item>
          )
        })}
      </ItemGroup>
    </Card>
  )
}

function Scenarios({
  tools,
  view,
  lists,
  addresses,
  catalog,
}: {
  tools: PageTools
  view: RecordData
  lists: RecordData[]
  addresses: RecordData
  catalog: CatalogItem[]
}) {
  const choices = routeChoices(rows(view.upstreams), object(view.addrs))
  const [nodes, setNodes] = useState<string[]>([])
  const [mode, setMode] = useState(0)
  const [out, setOut] = useState<Record<string, string>>({})
  const plans = [
    tr("Только заблокированные ресурсы"),
    tr("Через выход, кроме России"),
    tr("По сервисам"),
  ]
  const title = plans[mode]
  const plan = scenarioItems(mode, catalog)
  if (!title || !plan) return null
  const missing = plan.filter(
    (x) => !lists.some((l) => matches(l, x, addresses))
  )
  const pick = (key: string) => out[key] || choices[2]?.value || ""
  const ready = plan.every((x) =>
    lists.some(
      (l) =>
        matches(l, x, addresses) &&
        Number(l.count) > 0 &&
        !l.error &&
        !l.busy &&
        !l.pending_source
    )
  )
  const destinations =
    mode === 1 ? [tr("Остальной трафик")] : plan.map((x) => x.name)
  const preview = asyncAction(async () => {
    const targets = [
      { base: tools.base, name: tools.gatewayName },
      ...tools.routers
        .filter((x) => nodes.includes(str(x.id)) && nodeBase(x) !== tools.base)
        .map((x) => ({ base: nodeBase(x), name: str(x.name, str(x.id)) })),
    ]
    const drafts: {
      base: string
      selected: { id: string; revision: string }[]
      revision: string
      data: RecordData
      conflicts: RecordData[]
      preview: React.ReactNode
    }[] = []
    let loading = false
    for (const target of targets) {
      const { base, name } = target
      const available = rows((await request(listsPath, base)).items)
      const selected = []
      const addresses = object((await request(sourcePath, base)).addresses)
      for (const entry of plan) {
        const item = {
          ...entry,
          source: resolveSources(entry.source, addresses),
          sourceFingerprint: await subscriptionFingerprint(
            entry.source,
            addresses
          ),
        }
        const list = available.find((l) => matches(l, item))
        if (!list) {
          if (!missing.length && targets.length === 1)
            throw Error(tr("Проверьте состояние источников"))
          await request(listsPath, base, {
            method: "POST",
            data: subscription(item),
          })
          loading = true
          continue
        }
        if (list.error)
          throw Error(
            name +
              " · " +
              item.name +
              " · " +
              tr("Проверьте состояние источников")
          )
        if (!list.count || list.pending_source || list.busy) {
          loading = true
          continue
        }
        const definition = await request(config(list.id), base)
        if (!matches(definition, item))
          throw Error(
            tr("Источник отличается от каталога") +
              " · " +
              item.name +
              " · " +
              name
          )
        selected.push({
          item,
          id: str(list.id),
          revision: str(definition.revision),
        })
      }
      if (loading) continue
      const current = await request(policyPath, base)
      const policy = object(current.policy),
        rules = rows(policy.rules)
      const remote =
        base === tools.base ? view : await request("views/routing", base)
      const options = routeChoices(rows(remote.upstreams), object(remote.addrs))
      const mapExit = (id: string) => {
        if (base === tools.base || id === "direct" || id === "block") return id
        const label = choices.find((c) => c.value === id)?.label
        const found = options.filter(
          (c) =>
            c.label === label && c.value !== "block" && c.value !== "direct"
        )
        if (found.length !== 1 || !found[0])
          throw Error(
            name + " · " + tr("Не удалось сопоставить выход") + " · " + label
          )
        return found[0].value
      }
      const additions = selected.map(({ item, id }) => ({
        comment: item.name,
        enabled: true,
        lists: [id],
        outbound: mode === 1 ? "direct" : mapExit(pick(item.name)),
      }))
      const conflicts = rules.filter((r) =>
        additions.some(
          (a) => Array.isArray(r.lists) && r.lists.includes(a.lists[0])
        )
      )
      const fallback =
        mode === 0
          ? "direct"
          : mode === 1
            ? mapExit(pick(tr("Остальной трафик")))
            : str(policy.default, "direct")
      const label = (v: unknown) =>
        options.find((c) => c.value === v)?.label || str(v)
      drafts.push({
        base,
        selected,
        revision: str(current.revision),
        data: {
          rules: [...additions, ...rules],
          ...(mode < 2 ? { default: fallback } : {}),
        },
        conflicts,
        preview: (
          <div key={base} className="flex flex-col gap-2 text-sm">
            <strong>{name}</strong>
            {additions.map((a) => (
              <p key={a.comment}>
                {a.comment} → {label(a.outbound)}
              </p>
            ))}
            <p>
              {tr("Существующие правила")} · {rules.length}
            </p>
            <p>
              {tr("Остальной трафик")} → {label(fallback)}
            </p>
            {conflicts.length > 0 && (
              <p className="text-destructive">
                {tr("Списки уже используются в правилах")} ·{" "}
                {conflicts.map((r) => str(r.comment) || str(r.id)).join(", ")}
              </p>
            )}
          </div>
        ),
      })
    }
    if (loading) {
      tools.refresh()
      toast.success(tr("Загрузка запущена"))
      return
    }
    tools.show({
      title,
      description: tr(
        "Новые правила займут первые позиции. Совпадения по доменам имеют приоритет над IP."
      ),
      content: (
        <div className="flex flex-col gap-4">
          {drafts.map((d) => d.preview)}
        </div>
      ),
      action: tr("Применить"),
      ...(!drafts.some((d) => d.conflicts.length) && {
        submit: async () => {
          for (const draft of drafts) {
            for (const list of draft.selected) {
              if (
                (await request(config(list.id), draft.base)).revision !==
                list.revision
              )
                throw Error(tr("Проверьте состояние источников"))
            }
            await write(
              { ...tools, base: draft.base },
              policyPath,
              "PATCH",
              draft.data,
              draft.revision
            )
          }
        },
      }),
    })
  })
  return (
    <Accordion
      type="single"
      collapsible
      className="rounded-none border-x-0 border-t-0"
    >
      <AccordionItem value="scenarios">
        <AccordionTrigger>
          <span className="flex items-center gap-2">
            <Workflow className="size-4" />
            {tr("Готовые сценарии")}
          </span>
        </AccordionTrigger>
        <AccordionContent>
          <div className="grid min-w-0 gap-3">
            <Picker
              aria-label={tr("Готовые сценарии")}
              className="w-full"
              value={mode}
              onValueChange={(nextValue) => setMode(Number(nextValue))}
            >
              {plans.map((name, i) => (
                <PickerOption key={i} value={i}>
                  {name}
                </PickerOption>
              ))}
            </Picker>
            {tools.routers.length > 1 && (
              <FieldSet>
                <FieldLegend>{tr("Также добавить на узлы")}</FieldLegend>
                {tools.routers
                  .filter((n) => nodeBase(n) !== tools.base)
                  .map((n) => (
                    <FieldLabel key={str(n.id)}>
                      <Checkbox
                        checked={nodes.includes(str(n.id))}
                        onCheckedChange={(value) =>
                          setNodes(
                            value === true
                              ? [...nodes, str(n.id)]
                              : nodes.filter((id) => id !== n.id)
                          )
                        }
                      />
                      {str(n.name, str(n.id))}
                    </FieldLabel>
                  ))}
                <p className="text-muted-foreground">
                  {tr(
                    "Выходы сопоставляются по названию. Списки загружаются до применения правил. Узлы обновляются по очереди."
                  )}
                </p>
              </FieldSet>
            )}
            {destinations.map((key, index) => (
              <Field
                key={key}
                className="grid min-w-0 items-center gap-2 sm:grid-cols-2"
              >
                <FieldLabel htmlFor={"destination-" + index}>{key}</FieldLabel>
                <Picker
                  id={"destination-" + index}
                  className="w-full"
                  value={pick(key)}
                  onValueChange={(nextValue) =>
                    setOut({ ...out, [key]: nextValue })
                  }
                >
                  <PickerOption disabled value="">
                    {tr("Выход")}
                  </PickerOption>
                  {choices.map((x) => (
                    <PickerOption key={x.value} value={x.value}>
                      {x.label}
                    </PickerOption>
                  ))}
                </Picker>
              </Field>
            ))}
            <div className="flex flex-wrap items-center justify-between gap-3 border-t pt-3">
              <span className="min-w-0 wrap-anywhere text-muted-foreground">
                {missing.map((x) => x.name).join(", ")}
              </span>
              <Button
                className="h-auto min-h-8 max-w-full whitespace-normal"
                disabled={
                  !missing.length &&
                  (!ready || destinations.some((k) => !pick(k)))
                }
                onClick={preview}
              >
                {missing.length
                  ? tr("Загрузить списки")
                  : ready
                    ? tr("Предпросмотр")
                    : tr("Проверьте состояние источников")}
              </Button>
            </div>
          </div>
        </AccordionContent>
      </AccordionItem>
    </Accordion>
  )
}

export function ListStatus({ row }: { row: RecordData }) {
  if (row.busy) return <StatusBadge tone="busy">{tr("Загрузка")}</StatusBadge>
  if (row.error) {
    const error = object(row.error)
    return (
      <p className="wrap-anywhere whitespace-normal text-destructive">
        {translate(str(error.$t), object(error.p))}
      </p>
    )
  }
  return (
    <StatusBadge tone={row.stale ? "warn" : "good"}>
      {row.stale ? tr("Требуется обновление") : tr("Актуально")}
    </StatusBadge>
  )
}

export function Sources({
  tools,
  lists,
  view,
}: {
  tools: PageTools
  lists: RecordData[]
  view: RecordData
}) {
  const [report, setReport] = useState<string[]>([])
  const remote = lists.filter((x) => x.refreshable)
  const refresh = asyncAction(async () => {
    const results = await Promise.allSettled(
      remote.map((row) =>
        request(listsPath + "/" + segment(row.id) + "/refreshes", tools.base, {
          method: "POST",
          waitForOperation: false,
        })
      )
    )
    tools.refresh()
    if (results.some((r) => r.status === "rejected"))
      throw Error(tr("Не все обновления запущены"))
    toast.success(tr("Загрузка запущена"))
  })
  const inspect = asyncAction(async () => {
    setReport(
      await Promise.all(
        tools.routers.map(async (node) => {
          const name = str(node.name, str(node.id))
          try {
            const all = rows((await request(listsPath, nodeBase(node))).items)
            const issues = new Set(
              all.filter((x) => x.stale || x.error).map((x) => str(x.name))
            )
            for (const list of remote) {
              if (list.kind !== "subscription") continue
              const equivalent = all.find(
                (x) => x.kind === list.kind && x.name === list.name
              )
              if (!equivalent || equivalent.version !== list.version)
                issues.add(str(list.name))
            }
            return name + " · " + ([...issues].join(", ") || tr("Актуально"))
          } catch {
            return name + " · " + tr("Недоступен")
          }
        })
      )
    )
  })
  return (
    <Card className="min-w-0 gap-0 pb-0">
      <CardHeader className="flex flex-wrap items-center justify-between gap-3 border-b">
        <div className="grid min-w-0 flex-1 basis-64 gap-1">
          <CardTitle className="flex items-center gap-2">
            <Download className="size-4 text-muted-foreground" />
            <h2>{tr("Обновление списков")}</h2>
          </CardTitle>
          <CardDescription>
            {tr(
              "Проверяйте загрузку списков и возвращайтесь к предыдущим версиям."
            )}
          </CardDescription>
        </div>
        <div className="flex flex-wrap gap-2">
          <Button
            variant="outline"
            onClick={() => tools.go("settings", "list-sources")}
          >
            <Settings2 data-icon="inline-start" />
            {tr("Адреса загрузки")}
          </Button>
          {tools.routers.length > 1 && (
            <Button variant="outline" onClick={inspect}>
              <Network data-icon="inline-start" />
              {tr("Проверить узлы")}
            </Button>
          )}
          {remote.length > 0 && (
            <Button onClick={refresh}>
              <RefreshCw data-icon="inline-start" />
              {tr("Обновить все")}
            </Button>
          )}
          <Button
            variant={remote.length ? "outline" : "default"}
            onClick={subscriptionEditor(tools, rows(view.upstreams))}
          >
            <Plus data-icon="inline-start" />
            {tr("Своя подписка")}
          </Button>
        </div>
      </CardHeader>
      {report.length > 0 && (
        <div
          role="status"
          className="flex flex-col gap-1 border-b bg-muted/40 px-4 py-3 wrap-anywhere"
        >
          {report.map((line, i) => (
            <p key={i}>{line}</p>
          ))}
        </div>
      )}
      {!remote.length && (
        <div className="flex flex-col items-center pb-8 [&>div]:pb-4">
          <Blank
            title={tr("Нет списков с автообновлением")}
            description={tr(
              "Выберите список из каталога или добавьте подписку по ссылке."
            )}
          />
          <Button
            variant="outline"
            onClick={() => tools.go("routing", "catalog")}
          >
            <ListFilter data-icon="inline-start" />
            {tr("Из каталога")}
          </Button>
        </div>
      )}
      <ItemGroup className="gap-0">
        {remote.map((row) => (
          <Item
            role="listitem"
            className="rounded-none not-last:border-b-border"
            key={str(row.id)}
          >
            <ItemContent className="min-w-0 basis-64 wrap-anywhere">
              <div className="flex flex-wrap items-center gap-2">
                <ItemTitle className="line-clamp-none">
                  {str(row.name) || str(row.id)}
                </ItemTitle>
                <ListStatus row={row} />
              </div>
              <ItemDescription className="line-clamp-none">
                {str(row.provider)} ·{" "}
                {typeof row.interval === "number" ? row.interval : "—"}{" "}
                {tr("ч")} · {dateTime(row.checked)}
              </ItemDescription>
            </ItemContent>
            {rows(row.history).length > 0 && (
              <Button
                size="sm"
                variant="outline"
                onClick={asyncAction(async () => {
                  const current = await request(config(row.id), tools.base)
                  const options = rows(row.history).map((h) => ({
                    value: str(h.version),
                    label:
                      dateTime(h.updated) +
                      " · " +
                      h.count +
                      " · " +
                      str(h.version).slice(0, 8),
                  }))
                  if (!options[0]) return
                  tools.show({
                    title: tr("История версий"),
                    description: str(row.name),
                    values: { restore: options[0].value },
                    fields: [
                      {
                        key: "restore",
                        label: tr("Версия"),
                        type: "select",
                        options,
                        required: true,
                      },
                    ],
                    action: tr("Восстановить"),
                    submit: async (data) => {
                      await write(
                        tools,
                        config(row.id),
                        "PATCH",
                        data,
                        str(current.revision)
                      )
                    },
                  })
                })}
              >
                <History data-icon="inline-start" />
                {tr("История версий")}
              </Button>
            )}
            {row.kind === "subscription" && (
              <Button
                size="sm"
                variant="outline"
                onClick={subscriptionEditor(
                  tools,
                  rows(view.upstreams),
                  undefined,
                  row
                )}
              >
                {tr("Настроить")}
              </Button>
            )}
          </Item>
        ))}
      </ItemGroup>
    </Card>
  )
}
