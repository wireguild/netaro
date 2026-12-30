import { amneziaDNS } from "./dns-presets"
import { isRecord } from "./json-values"
import { uuidV7 } from "./api"
import { ruleSets, type RuleSet } from "./routing-default"
import { listError } from "./list-error"
import { routingDefault, routingPolicies } from "./routing-default"
import { toast } from "sonner"
import { panelRequest } from "./browser-session"
import { ListSourcesView } from "./list-sources-settings"
import { useEffect, useState } from "react"
import { Plus, Download, ListFilter, Settings2 } from "lucide-react"
import { Button } from "@/components/ui/button"
import {
  Card,
  CardHeader,
  CardTitle,
  CardDescription,
  CardContent,
  CardAction,
} from "@/components/ui/card"
import { tr, fullTimestamp, locale, hourCycle } from "./locale"
import { post, useMonitor, useRouteLists } from "./monitor-api"
import { HistorySettings } from "./master-monitor"
import { featureError, section, resourceName, type Gateway } from "./master"
import {
  Blank,
  SearchBox,
  DataTable,
  Loading,
  Notice,
  type DialogSpec,
  type FormField,
} from "./ui"

import {
  Accordion,
  AccordionItem,
  AccordionTrigger,
  AccordionContent,
} from "@/components/ui/accordion"
import { Workflow, History } from "lucide-react"
import { CatalogGrid, scenarioItems } from "./routing-catalog"

function policyBody(g: Gateway, Resource: object) {
  const body = JSON.stringify({
    Gateway: g.ID,
    Revision: g.Revision,
    Action: "policy",
    Resource,
  })
  if (new Blob([body]).size > 4 * 1024 * 1024)
    throw Error(
      tr("Размер настроек маршрутизации превышает 4 MiB. Уточните поиск.")
    )
  return body
}
async function readEntries(row: Entry, signal?: AbortSignal) {
  const query = new URLSearchParams({
    entries: row.ID,
    updated: String(row.Updated),
  })
  const timeout = AbortSignal.timeout(20_000)
  const response = await panelRequest("/console/lists?" + query, {
    signal: signal ? AbortSignal.any([signal, timeout]) : timeout,
  })
  if (!response.ok) throw Error()
  const entries: unknown = await response.json()
  if (typeof entries !== "string" || !entries) throw Error()
  return entries
}

function Entries({ row, apply }: { row: Entry; apply?: (r: Entry) => void }) {
  const [entries, setEntries] = useState(row.Entries)
  const [error, fail] = useState(false)
  const [query, search] = useState("")
  useEffect(() => {
    if (row.Entries) return
    const controller = new AbortController()
    readEntries(row, controller.signal)
      .then((text) => {
        if (!controller.signal.aborted) setEntries(text)
      })
      .catch(() => {
        if (!controller.signal.aborted) fail(true)
      })
    return () => controller.abort()
  }, [row])
  if (error)
    return (
      <Notice error={tr("Список изменён или удалён. Обновите страницу.")} />
    )
  if (!entries) return <Loading />
  const lines = entries.split("\n").filter((x) => x.includes(query.trim()))
  return (
    <div className="grid gap-2">
      <SearchBox placeholder={tr("Поиск")} value={query} onChange={search} />
      <p>{tr("Всего: {0}", lines.length)}</p>
      <pre className="max-h-64 overflow-auto text-xs">
        {lines.slice(0, 1000).join("\n")}
      </pre>
      {lines.length > 1000 && (
        <p>
          {tr(
            "Показаны первые 1000 записей. Кнопка добавит все найденные записи."
          )}
        </p>
      )}
      {apply && (
        <Button
          disabled={!lines.length}
          onClick={() =>
            apply({
              ...row,
              Entries: lines.join("\n"),
              Count: 0,
              Filter: query.trim(),
            })
          }
        >
          {tr("Добавить правила")}
        </Button>
      )}
    </div>
  )
}
function Versions({
  row,
  restore,
}: {
  row: Entry
  restore: (old: Entry) => void
}) {
  const { data, error } = useRouteLists(
    0,
    "/console/lists?history=" + encodeURIComponent(row.ID)
  )
  if (!data) return error ? <Notice error={error} /> : <Loading />
  return data.length ? (
    <div className="grid gap-3">
      {data.map((old) => (
        <details key={old.Updated}>
          <summary>
            {fullTimestamp(old.Updated * 1000)} ·{" "}
            {old.Entries.split("\n").length}
          </summary>
          <p className="break-all">{old.Source}</p>
          <pre className="max-h-44 overflow-auto">{old.Entries}</pre>
          <Button onClick={() => restore(old)}>{tr("Восстановить")}</Button>
        </details>
      ))}
    </div>
  ) : (
    <Blank title={tr("Нет данных")} />
  )
}
function Scenarios({
  gateways,
  data,
  show,
  refresh,
  feeds,
}: {
  gateways: Gateway[]
  data: Entry[]
  show: Props["show"]
  refresh: Props["refresh"]
  feeds: Record<string, string>
}) {
  const plans = [
    tr("Только заблокированные ресурсы"),
    tr("Через выход, кроме России"),
    tr("По сервисам"),
    tr("Применить правила страны"),
    tr("Копировать настройки маршрутизации между шлюзами"),
  ]
  const targets = gateways.flatMap((g) => {
    const { policies, multiple } = routingPolicies(g.Items)
    const gateway = g.Name || g.ID
    return policies.map((p) => ({
      g,
      p,
      multiple,
      key: g.ID + "/" + p.ID,
      label: multiple ? gateway + " · " + (g.Names?.[p.ID] || p.ID) : gateway,
    }))
  })
  const multiplePolicies = targets.some((t) => t.multiple)
  const targetOptions = targets.map(({ key, label }) => ({ value: key, label }))
  if (new Set(targets.map((t) => t.g.ID)).size < 2) plans.pop()
  const exits = Array.from(
    new Set(
      gateways.flatMap((g) =>
        g.Items.filter((i) => section(i.Kind) === "exits").map((i) => i.ID)
      )
    )
  )
  const options = (ids: string[]) =>
    ids.map((value) => ({
      value,
      label:
        value === "direct"
          ? tr("Прямой выход")
          : value === "deny"
            ? tr("Блокировать")
            : gateways.find((g) => g.Names?.[value])?.Names?.[value] || value,
    }))
  function configure(mode: number) {
    const title = plans[mode]
    const plan = scenarioItems(mode)
    if (!title || !plan) return
    const selected = data.filter((row) =>
      plan.some((item) => catalogSource(item.source, feeds) === row.Source)
    )
    show({
      title,
      description: tr(
        "Динамические шаблоны применяются к ответам DNS для клиентов VPN. Для разовой проверки по списку имён выключите этот режим."
      ),
      fields: [
        {
          key: "targets",
          visibleWhen: () => targets.length > 1,
          label: multiplePolicies ? tr("Политика") : tr("Шлюзы"),
          type: "multiple",
          options: targetOptions,
        },
        {
          key: "country",
          label: tr("Страна"),
          type: "select",
          options: options(["ru", "cn", "ir"]),
          visibleWhen: () => mode === 3,
        },
        {
          key: "from",
          label: multiplePolicies
            ? tr("Исходная политика")
            : tr("Исходный шлюз"),
          type: "select",
          options: targetOptions,
          visibleWhen: () => mode === 4,
        },
        {
          key: "lists",
          visibleWhen: () => mode < 3,
          label: tr("Списки"),
          type: "multiple",
          options: data.map((r) => ({ value: r.ID, label: r.Name || r.ID })),
        },
        {
          key: "exit",
          visibleWhen: () => mode < 3,
          label: tr("Выход"),
          type: "select",
          required: true,
          options: options([...exits, "deny", "direct"]),
        },
        ...(mode === 2
          ? data.map((r, i): FormField => ({
              key: "exit" + i,
              label: r.Name || r.ID,
              type: "select",
              options: options([...exits, "deny", "direct"]),
              visibleWhen: (v) =>
                Array.isArray(v.lists) && v.lists.includes(r.ID),
            }))
          : []),
        ...data.flatMap((r, i): FormField[] =>
          (r.Count ?? 0) > 1000
            ? [
                {
                  key: "filter" + i,
                  label: (r.Name || r.ID) + " · " + tr("Поиск"),
                  visibleWhen: (v) =>
                    Array.isArray(v.lists) && v.lists.includes(r.ID),
                },
              ]
            : []
        ),
        {
          key: "dynamic",
          type: "switch",
          label: tr("Динамические шаблоны DNS"),
          visibleWhen: () => mode !== 4,
        },
        {
          key: "names",
          type: "textarea",
          label: tr("Домены"),
          visibleWhen: (v) => mode !== 4 && !v.dynamic,
        },
        {
          key: "address",
          label: tr("Проверить изменение маршрута для IP"),
          help: tr(
            "Для каждого активного профиля. Нужен свежий отчёт с ответами DNS."
          ),
        },
      ],
      values: {
        dynamic: true,
        country: "ru",
        from: targets[0]?.key,
        lists: mode >= 3 ? [] : selected.map((r) => r.ID),
      },
      action: tr("Проверить"),
      submit: async (v, signal) => {
        const chosen =
          targets.length === 1
            ? targets
            : targets.filter(
                (t) => Array.isArray(v.targets) && v.targets.includes(t.key)
              )
        const lists = data.filter(
          (r) => Array.isArray(v.lists) && v.lists.includes(r.ID)
        )
        if (
          !chosen.length ||
          (mode < 3 && !lists.length) ||
          new Set(chosen.map((t) => t.g.ID)).size !== chosen.length
        )
          throw Error(
            multiplePolicies
              ? tr("Выберите списки и одну политику на каждом шлюзе.")
              : tr("Проверьте выбор шлюзов и списков.")
          )
        const mapped = new Map<string, string>()
        const names = [
          ...new Set([
            ...String(v.names ?? "").split("\n"),
            ...chosen.flatMap((t) =>
              Object.keys(t.p.Domains ?? {}).filter((n) => !n.includes(":"))
            ),
          ]),
        ]
          .filter(Boolean)
          .join("\n")
        const countries = new Map([
          ["ru", ["77.88.8.8", "77.88.8.1"]],
          ["cn", ["223.5.5.5", "223.6.6.6"]],
          ["ir", ["178.22.122.100", "185.51.200.2"]],
        ])
        const preset = mode === 3 ? countries.get(String(v.country)) : undefined
        if (preset) {
          const result = await post(
            "lists",
            {
              action: "country",
              country: String(v.country),
              entries: names,
              dynamic: v.dynamic ? "yes" : "",
            },
            signal
          )
          const entries: unknown = await result.json()
          if (typeof entries !== "string")
            throw Error(tr("Сервер вернул ответ в неожиданном формате."))
          for (const line of entries.trim().split("\n"))
            mapped.set(line, "direct")
        }
        const source =
          mode === 4 ? targets.find((t) => t.key === v.from) : undefined
        if (
          mode === 4 &&
          (!source || chosen.some((t) => t.g.ID === source.g.ID))
        )
          throw Error(tr("Выберите другой шлюз"))
        const linked = lists.map((row) => ({
          row,
          exit:
            mode === 1
              ? "direct"
              : String(v["exit" + data.indexOf(row)] || v.exit),
          filter: String(v["filter" + data.indexOf(row)] ?? "").trim(),
        }))
        const drafts = chosen.map(({ g, p, key, label }) => {
          const template = source?.p ?? p
          const domains = { ...template.Domains }
          const old = template.Rules ?? []
          const rules = old.filter(
            (r) => mode >= 2 || !["0.0.0.0/0", "::/0"].includes(r.Destination)
          )
          const sets = { ...ruleSets(template) }
          const additions = []
          for (const { row, exit, filter } of linked) {
            const destination = "@" + uuidV7()
            sets[destination] = listSet(row, filter, !v.dynamic, names)
            additions.push({ Destination: destination, Exit: exit })
          }
          const existing = new Map(rules.map((r) => [r.Destination, r.Exit]))
          for (const [Destination, Exit] of mapped) {
            if (existing.has(Destination) && existing.get(Destination) !== Exit)
              throw Error(tr("Для назначения уже задан другой выход."))
            if (
              (!Destination.includes("/") ||
                Destination.startsWith("regexp:")) &&
              !Object.hasOwn(domains, Destination)
            ) {
              if (!p.DNS && !preset)
                throw Error(tr("Укажите DNS для клиентов."))
              domains[Destination] = []
            }
            if (!existing.has(Destination))
              additions.push({ Destination, Exit })
          }
          if (mode < 2)
            for (const Destination of ["0.0.0.0/0", "::/0"])
              rules.push({
                Destination,
                Exit: mode === 0 ? "direct" : String(v.exit),
              })
          const Rules = [...additions, ...rules]
          if (
            Rules.some(
              (r) =>
                !["deny", "direct"].includes(r.Exit) &&
                !g.Items.some(
                  (i) => i.ID === r.Exit && section(i.Kind) === "exits"
                ) &&
                !Object.hasOwn(template.Groups ?? {}, r.Exit)
            )
          )
            throw Error(tr("Проверьте адрес и состояние шлюза."))
          const fallback = mode < 2 ? routingDefault(template) : undefined
          const Resource = {
            ...template,
            ...(fallback && fallback.members.length
              ? {
                  Groups: fallback.groups,
                  BalanceFallbacks: fallback.ordinaryFallbacks,
                  DefaultBalance: "",
                  Balance: fallback.Balance,
                }
              : {}),
            ID: p.ID,
            Disabled: p.Disabled,
            Generation: p.Generation,
            // Country presets supply plain DNS addresses without TLS identities.
            ...(preset && p.DNS !== amneziaDNS && !p.DNSHTTPS && !p.DNSTLS
              ? {
                  DNS: p.DNS || preset[0],
                  DNSFallback:
                    !p.DNS || p.DNS === preset[0] ? preset[1] : preset[0],
                }
              : {}),
            Domains: domains,
            RuleSets: sets,
            Rules,
          }
          const body = policyBody(g, Resource)
          return { g, key, label, Resource, body }
        })
        const impact = new Map<string, string>()
        if (v.address)
          for (const d of drafts) {
            const res = await post(
              "lists",
              {
                action: "impact",
                draft: d.body,
                address: String(v.address),
              },
              signal
            )
            const rows: unknown = await res.json()
            if (
              !Array.isArray(rows) ||
              !rows.every(
                (
                  r: unknown
                ): r is { Profile: string; Before: string; After: string } =>
                  isRecord(r) &&
                  typeof r.Profile === "string" &&
                  typeof r.Before === "string" &&
                  typeof r.After === "string"
              )
            )
              throw Error(tr("Сервер вернул ответ в неожиданном формате."))
            impact.set(
              d.key,
              String(v.address) +
                "\n" +
                rows
                  .map((r) => r.Profile + " · " + r.Before + " → " + r.After)
                  .join("\n") +
                "\n"
            )
          }
        const preview = (
          <pre className="max-h-72 overflow-auto text-xs">
            {drafts
              .map(
                (d) =>
                  d.label +
                  "\n" +
                  (impact.get(d.key) ?? "") +
                  (preset || source
                    ? JSON.stringify(d.Resource, null, 2)
                    : d.Resource.Rules.map(
                        (r) =>
                          (d.Resource.RuleSets[r.Destination]?.Lists?.map(
                            (l) => l.Name
                          ).join(", ") || r.Destination) +
                          " → " +
                          r.Exit
                      ).join("\n"))
              )
              .join("\n\n")}
          </pre>
        )
        return {
          content: preview,
          footerActions: (
            <Button
              onClick={() =>
                show({
                  title: tr("Добавить правила"),
                  content: preview,
                  action: tr("Применить"),
                  submit: async (_fields, signal) => {
                    const results = []
                    for (const { label, body } of drafts) {
                      try {
                        const res = await panelRequest("/api", {
                          signal,
                          method: "POST",
                          headers: {
                            "Content-Type": "application/json",
                          },
                          body,
                        })
                        results.push(
                          label +
                            " · " +
                            (res.ok
                              ? tr("Применено")
                              : featureError(res) || (await listError(res)))
                        )
                      } catch {
                        results.push(
                          label + " · " + tr("Не удалось выполнить операцию")
                        )
                      }
                    }
                    refresh("silent")
                    return { content: <pre>{results.join("\n")}</pre> }
                  },
                })
              }
            >
              {tr("Добавить правила")}
            </Button>
          ),
        }
      },
    })
  }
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
          <div className="flex flex-wrap gap-2">
            {plans.map((name, i) => (
              <Button variant="outline" key={name} onClick={() => configure(i)}>
                {name}
              </Button>
            ))}
          </div>
        </AccordionContent>
      </AccordionItem>
    </Accordion>
  )
}
function catalogSource(spec: string, feeds: Record<string, string>) {
  return spec
    .split("\n")
    .map((line) => {
      const [kind = "", key] = line.split(" @")
      if (!key)
        return kind.startsWith("full:")
          ? kind
          : "domain:" + (kind === "рф" ? "xn--p1ai" : kind)
      return feeds[key] + (kind === "domains" ? "" : "#" + kind)
    })
    .join("\n")
}
function listSet(
  row: Entry,
  filter = "",
  staticMode = false,
  names = ""
): RuleSet {
  return {
    Targets: [],
    Lists: [
      {
        ID: row.ID,
        Name: row.Name || row.ID,
        Updated: row.Updated,
        Count: row.Count || row.Entries.split("\n").length,
        ...(filter && { Filter: filter }),
        ...(staticMode && { Static: true, Names: names }),
      },
    ],
  }
}
type Entry = {
  Static?: boolean
  Names?: string
  Name?: string
  Filter?: string
  NetworksOnly?: boolean
  Count?: number
  ID: string
  Source: string
  Entries: string
  Updated: number
  Failed: boolean
}
type Props = {
  gateways?: Gateway[]
  go: (page: string, id?: string) => void
  g?: Gateway
  show: (spec: DialogSpec) => void
  refresh: (mode?: "silent") => void
  tab: string
}
export function Lists({ gateways = [], go, g, show, refresh, tab }: Props) {
  const [query, setQuery] = useState("")
  const [revision, update] = useState(0)
  const [updating, mark] = useState(new Set<string>())
  async function refreshSource(row: Entry) {
    if (updating.has(row.ID)) return
    mark((prev) => new Set(prev).add(row.ID))
    try {
      await post("lists", {
        action: "save",
        id: row.ID,
        source: row.Source,
        updated: String(row.Updated ?? 0),
      })
      update((x) => x + 1)
      toast.success(tr("Список обновлён"))
    } catch (error) {
      toast.error(
        tr("Не удалось обновить список. Сохранена предыдущая версия."),
        { description: error instanceof Error ? error.message : undefined }
      )
    } finally {
      mark((prev) => {
        const next = new Set(prev)
        next.delete(row.ID)
        return next
      })
    }
  }
  const { data, error } = useRouteLists(revision)
  const providers = useMonitor<{
    Revision: number
    Defaults: Record<string, string>
    Addresses: Record<string, string>
  }>("/console/lists?providers", revision)
  if (providers.error) return <Notice error={providers.error} />
  if (!providers.data) return <Loading />
  const { Addresses: feeds, Defaults, Revision } = providers.data
  if (!data) return error ? <Notice error={error} /> : <Loading />
  const sources =
    tab === "list-sources" || tab === "sources" || tab === "catalog"
  const edit = async (
    title: string,
    row?: Entry,
    op = "save",
    quick = false,
    preset?: string
  ) => {
    if (row && !quick && !row.Source && !row.Entries) {
      try {
        row = { ...row, Entries: await readEntries(row) }
      } catch {
        toast.error(tr("Список изменён или удалён. Обновите страницу."))
        return
      }
    }
    const composite =
      !!preset || row?.Source.includes("\n") || row?.Source.endsWith("#cloud")
    const template = row?.Source.match(/^(country|asn):([^\n]+)$/)
    const [url, spec = ""] = template
      ? [template[2], template[1]]
      : (row?.Source.split("#") ?? [""])
    const [format = "text", category = ""] = spec.split(":")
    const fields: FormField[] = !quick
      ? [
          ...(!row ? [resourceName] : []),
          ...(composite
            ? [
                {
                  key: "source",
                  label: tr("Источники списков"),
                  required: true,
                  type: "textarea" as const,
                },
              ]
            : sources || row?.Source
              ? [
                  {
                    key: "source",
                    label: tr("Адрес HTTPS, код страны или номер ASN"),
                    placeholder: "https://… / de / 13335",
                    required: true,
                  },
                  {
                    key: "format",
                    type: "select" as const,
                    label: tr("Формат"),
                    options: [
                      "Text",
                      "GeoIP",
                      "GeoSite",
                      "SRS",
                      "Country",
                      "ASN",
                    ].map((label) => ({
                      label,
                      value: label.toLowerCase(),
                    })),
                  },
                  {
                    key: "category",
                    label: tr("Категория GeoIP или GeoSite"),
                    placeholder: "DE / google@cn",
                    visibleWhen: (v: import("./api").RecordData) =>
                      v.format === "geoip" || v.format === "geosite",
                  },
                ]
              : [
                  {
                    key: "entries",
                    label: tr("Домены и сети по одному в строке"),
                    type: "textarea" as const,
                    required: true,
                  },
                ]),
        ]
      : []
    show({
      title: row?.Name ? title + " · " + row.Name : title,
      description:
        sources || row?.Source
          ? tr(
              "Шаблоны domain:, subdomain:, regexp:, keyword: и suffix: могут действовать динамически."
            )
          : row?.Name || row?.ID || "",
      fields: fields,
      values: {
        name: preset !== undefined ? title : undefined,
        source: composite ? (preset ?? row?.Source) : url,
        format: format || "text",
        category,
        entries: row?.Entries,
      },
      danger: op === "remove",
      cancelWhileSubmitting: op === "save",
      action: op === "remove" ? tr("Удалить") : tr("Сохранить"),
      submit: async (v, signal) => {
        let source = String(v.source ?? "").trim()
        if (!quick && !composite && source) {
          if (source.includes("#"))
            throw Error(tr("Проверьте адрес и состояние шлюза."))
          if (v.format === "country" || v.format === "asn")
            source =
              v.format + ":" + source.toLowerCase().replace(/^as(?=\d)/, "")
          if (v.format === "srs") source += "#srs"
          if (v.format === "geoip" || v.format === "geosite") {
            if (!String(v.category ?? "").trim())
              throw Error(tr("Укажите категорию."))
            source += "#" + v.format + ":" + String(v.category).trim()
          }
        }
        await post(
          "lists",
          {
            action: op,
            id: row?.ID ?? "",
            name: row ? "" : String(v.name),
            source: quick ? (row?.Source ?? "") : source,
            entries: String(v.entries ?? ""),
            updated: String(row?.Updated ?? 0),
          },
          signal
        )
        update((x) => x + 1)
      },
    })
  }
  const { policies, only, multiple } = routingPolicies(g?.Items ?? [])
  const open = (row: Entry, applyAfter = false) => {
    if (applyAfter && row.Entries) {
      apply(row)
      return
    }
    show({
      title: row.Name || row.ID,
      content: (
        <Entries
          key={row.ID + ":" + row.Updated}
          row={row}
          {...(g && policies.length ? { apply: apply } : {})}
        />
      ),
    })
  }
  const apply = (row: Entry, reviewed = false) => {
    if (!g) return
    if (row.Count && row.Count > 1000 && !reviewed) {
      open(row)
      return
    }
    if (!reviewed && !row.NetworksOnly) {
      const names = Array.from(
        new Set(
          policies.flatMap((p) =>
            Object.keys(p.Domains ?? {}).filter((n) => !n.includes(":"))
          )
        )
      )
      show({
        title: tr("Раскрыть шаблоны"),
        description: tr(
          "Динамические шаблоны применяются к ответам DNS для клиентов VPN. Для разовой проверки по списку имён выключите этот режим."
        ),
        fields: [
          {
            key: "dynamic",
            type: "switch",
            label: tr("Динамические шаблоны DNS"),
          },
          {
            key: "names",
            type: "textarea",
            label: tr("Домены"),
            visibleWhen: (v) => !v.dynamic,
          },
        ],
        values: { dynamic: true, names: names.join("\n") },
        action: tr("Проверить"),
        submit: async (v, signal) => {
          const response = await post(
            "lists",
            {
              action: "expand",
              id: row.ID,
              updated: String(row.Updated),
              entries: v.dynamic ? "" : String(v.names ?? ""),
              dynamic: v.dynamic ? "yes" : "",
              filter: row.Filter ?? "",
            },
            signal
          )
          const Entries = await response.text()
          return {
            content: (
              <>
                <pre className="max-h-44 overflow-auto text-xs">
                  {Entries.split("\n", 1000).join("\n")}
                </pre>
                {Entries.split("\n", 1001).length > 1000 && (
                  <p>
                    {tr(
                      "Показаны первые 1000 записей. Кнопка добавит все найденные записи."
                    )}
                  </p>
                )}
              </>
            ),
            footerActions: (
              <Button
                onClick={() =>
                  apply(
                    {
                      ...row,
                      Entries,
                      Static: !v.dynamic,
                      Names: String(v.names ?? ""),
                    },
                    true
                  )
                }
              >
                {tr("Добавить правила")}
              </Button>
            ),
          }
        },
      })
      return
    }
    const options = (ids: string[]) =>
      ids.map((value) => ({
        value,
        label:
          value === "direct"
            ? tr("Прямой выход")
            : value === "deny"
              ? tr("Блокировать")
              : gateways.find((g) => g.Names?.[value])?.Names?.[value] || value,
      }))
    show({
      title: tr("Добавить правила"),
      description: tr(
        "Новые правила будут первыми. Изменения списка не меняют опубликованные правила."
      ),
      content: (
        <pre className="max-h-44 overflow-auto text-xs">
          {row.Entries.split("\n", 1000).join("\n")}
        </pre>
      ),
      fields: [
        {
          key: "policy",
          visibleWhen: () => multiple,
          type: "select",
          label: tr("Политика"),
          required: true,
          options: options(policies.map((p) => p.ID)),
        },
        {
          key: "exit",
          type: "select",
          label: tr("Выход"),
          required: true,
          options: options([
            "deny",
            "direct",
            ...g.Items.filter((i) => section(i.Kind) === "exits").map(
              (i) => i.ID
            ),
          ]),
        },
      ],
      action: tr("Применить"),
      submit: async (v, signal) => {
        const p = only ?? policies.find((i) => i.ID === v.policy)
        if (!p) throw Error(tr("Проверьте адрес и состояние шлюза."))
        const rules = p.Rules ?? []
        if (
          !p.DNS &&
          row.Entries.split("\n").some(
            (s) => !s.includes("/") || s.startsWith("regexp:")
          )
        )
          throw Error(tr("Укажите DNS для клиентов."))
        const Destination = "@" + uuidV7()
        const sets = {
          ...ruleSets(p),
          [Destination]: listSet(row, row.Filter, row.Static, row.Names),
        }
        const response = await panelRequest("/api", {
          method: "POST",
          headers: {
            "Content-Type": "application/json",
          },
          signal,
          body: policyBody(g, {
            ...p,
            RuleSets: sets,
            Rules: [{ Destination, Exit: v.exit }, ...rules],
          }),
        })
        if (!response.ok)
          throw Error(featureError(response) || (await listError(response)))
        refresh()
      },
    })
  }
  if (tab === "catalog")
    return (
      <CatalogGrid
        create={() => edit(tr("Своя подписка"))}
        action={(item) => {
          const source = catalogSource(item.source, feeds)
          const row = data.find((x) => x.Source === source)
          return {
            active: !!row,
            label: row ? tr("Добавить правило") : tr("Добавить"),
            click: () =>
              row
                ? open(row, true)
                : edit(item.name, undefined, "save", false, source),
          }
        }}
      >
        <Scenarios
          gateways={gateways}
          feeds={feeds}
          data={data}
          show={show}
          refresh={refresh}
        />
      </CatalogGrid>
    )
  const catalog = () => go("routing", "catalog")
  const render = (row: Entry) => (
    <div
      key={row.ID}
      className="flex flex-wrap items-center justify-between gap-2 py-3"
    >
      <div className="min-w-0">
        <strong>{row.Name || row.ID}</strong> ·{" "}
        {row.Count ?? row.Entries.split("\n").length}
        <p className="text-sm break-all text-muted-foreground">
          {row.Source} · {fullTimestamp(row.Updated * 1000)}
        </p>
        {row.Failed && (
          <Notice
            error={tr(
              "Не удалось обновить список. Сохранена предыдущая версия."
            )}
          />
        )}
      </div>
      <div className="flex flex-wrap gap-2">
        <Button size="sm" variant="outline" onClick={() => open(row)}>
          {tr("Состав списка")}
        </Button>
        <Button
          variant="outline"
          size="sm"
          onClick={() =>
            show({
              title: tr("История версий"),
              content: (
                <Versions
                  row={row}
                  restore={(old) =>
                    show({
                      title: tr("Восстановить") + " · " + (row.Name || row.ID),
                      content: (
                        <pre className="max-h-44 overflow-auto">
                          {old.Entries}
                        </pre>
                      ),
                      fields: [],
                      action: tr("Восстановить"),
                      submit: async (_v, signal) => {
                        await post(
                          "lists",
                          {
                            action: "restore",
                            id: row.ID,
                            updated: String(row.Updated),
                            version: String(old.Updated),
                          },
                          signal
                        )
                        update((x) => x + 1)
                      },
                    })
                  }
                />
              ),
            })
          }
        >
          <History />
          {tr("История версий")}
        </Button>
        {row.Source && (
          <Button
            size="sm"
            variant="outline"
            disabled={updating.has(row.ID)}
            onClick={() => void refreshSource(row)}
          >
            {updating.has(row.ID) ? tr("Обновление…") : tr("Обновить список")}
          </Button>
        )}
        <Button
          size="sm"
          variant="outline"
          onClick={() =>
            edit(
              row.Source ? tr("Изменить подписку") : tr("Изменить список"),
              row
            )
          }
        >
          {row.Source ? tr("Изменить подписку") : tr("Изменить список")}
        </Button>
        <Button
          size="sm"
          variant="outline"
          onClick={() => edit(tr("Удалить"), row, "remove", true)}
        >
          {tr("Удалить")}
        </Button>
        {policies.length > 0 && (
          <Button size="sm" onClick={() => open(row, true)}>
            {tr("Добавить правила")}
          </Button>
        )}
      </div>
    </div>
  )
  const search = query.trim().toLowerCase()
  if (!sources)
    return (
      <DataTable
        results={{ total: data.length, filtered: !!search }}
        entries={data.filter((r) =>
          (r.Name || r.ID).toLowerCase().includes(search)
        )}
        pageKey={query}
        rowKey={(r) => String(r.ID)}
        columns={[
          {
            label: tr("Списки"),
            className: "whitespace-normal",
            render,
          },
        ]}
        empty={search ? tr("Списки не найдены") : tr("Списки ещё не созданы")}
        emptyHint={
          search
            ? tr("Измените запрос или очистите поиск.")
            : tr(
                "Объедините домены или сети в список, чтобы использовать его в правилах."
              )
        }
        toolbar={
          <>
            <SearchBox
              placeholder={tr("Название списка")}
              value={query}
              onChange={setQuery}
            />
            <div className="grid w-full grid-cols-2 items-center gap-2 max-sm:*:h-auto max-sm:*:min-h-9 max-sm:*:whitespace-normal max-sm:*:data-[variant=default]:order-first max-sm:*:data-[variant=default]:col-span-2 sm:ms-auto sm:flex sm:w-auto sm:flex-wrap">
              <Button variant="outline" onClick={catalog}>
                {tr("Из каталога")}
              </Button>
              <Button onClick={() => edit(tr("Добавить список"))}>
                <Plus data-icon="inline-start" />
                {tr("Добавить список")}
              </Button>
              <Button
                variant="outline"
                onClick={() => go("routing", "sources")}
              >
                {tr("Автообновление")}
              </Button>
            </div>
          </>
        }
      />
    )
  const remote = data.filter((row) => row.Source)
  if (tab === "list-sources") {
    const labels: Record<string, string> = {
      country: "IPverse · Geo IP",
      countryBackup: "IPverse · Country IP",
      country4: "IPdeny · IPv4",
      country6: "IPdeny · IPv6",
      asn: "IPverse · ASN",
      asnBackup: "RIPEstat · ASN",
      runetSite: "Runet Freedom · GeoSite",
      runetIP: "Runet Freedom · GeoIP",
      loyalIP: "Loyalsoldier · GeoIP",
      iranIP: "Iran v2ray · GeoIP",
      blackbook: "Blackbook",
      phishing: "Phishing Army",
      cloud: "Google Cloud",
    }
    const entries = Object.entries(feeds).map(([key, url]) => ({
      key,
      url,
      default: Defaults[key],
      label: labels[key] ?? key,
      format: key.startsWith("country")
        ? "country"
        : key.startsWith("asn")
          ? "asn"
          : key.endsWith("IP")
            ? "geoip"
            : key === "runetSite"
              ? "geosite"
              : key === "cloud"
                ? "cloud"
                : "domains",
      lists: remote
        .filter((r) =>
          r.Source.split("\n").some(
            (s) =>
              s.split("#")[0] === url ||
              (s.startsWith("country:") && key.startsWith("country")) ||
              (s.startsWith("asn:") && key.startsWith("asn"))
          )
        )
        .map((r) => r.ID),
    }))
    const custom = remote
      .filter((r) => !entries.some((e) => e.lists.includes(r.ID)))
      .map((r) => ({
        key: r.ID,
        label: r.Name || r.ID,
        format: "custom",
        urls: r.Source.split("\n"),
      }))
    return (
      <ListSourcesView
        schedule={<HistorySettings show={show} scope="lists" />}
        entries={[...entries, ...custom]}
        query={query}
        setQuery={setQuery}
        create={() => edit(tr("Своя подписка"))}
        editList={(row) =>
          edit(
            tr("Изменить подписку"),
            remote.find((r) => r.ID === row.key)
          )
        }
        edit={(row, reset) => {
          const key = String(row.key)
          show({
            title:
              (reset ? tr("Вернуть исходный адрес") : tr("Изменить адрес")) +
              " · " +
              row.label,
            description: reset
              ? (Defaults[key] ?? "")
              : tr("Укажите прямую HTTPS-ссылку на файл в том же формате."),
            content: (
              <p className="wrap-anywhere">
                {key.startsWith("country")
                  ? "{cc}"
                  : key.startsWith("asn")
                    ? "{asn}"
                    : ""}{" "}
                {Array.isArray(row.lists) && row.lists.join(", ")}
              </p>
            ),
            fields: reset
              ? []
              : [
                  {
                    key: "url",
                    label: tr("Адрес загрузки"),
                    type: "textarea",
                    required: true,
                  },
                ],
            values: { url: feeds[key] },
            action: reset ? tr("Восстановить") : tr("Сохранить"),
            submit: async (v, signal) => {
              await post(
                "lists",
                {
                  action: "providers",
                  updated: String(Revision),
                  addresses: JSON.stringify({
                    ...feeds,
                    [key]: reset ? Defaults[key] : String(v.url).trim(),
                  }),
                },
                signal
              )
              update((x) => x + 1)
            },
          })
        }}
      />
    )
  }
  return (
    <Card className="min-w-0 gap-0 pb-0">
      <CardHeader className="flex flex-wrap items-center justify-between gap-3 border-b">
        <div className="grid min-w-0 flex-1 basis-64 gap-1">
          <CardTitle className="flex items-center gap-2">
            <Download className="size-4 text-muted-foreground" />
            <h2>
              {tab === "sources"
                ? tr("Обновление списков")
                : tr("Адреса загрузки")}
            </h2>
          </CardTitle>
          <CardDescription>
            {tr(
              "Проверяйте загрузку списков и возвращайтесь к предыдущим версиям."
            )}
          </CardDescription>
        </div>
        <div className="flex flex-wrap gap-2">
          {tab === "sources" && (
            <Button
              variant="outline"
              onClick={() => go("settings", "list-sources")}
            >
              <Settings2 data-icon="inline-start" />
              {tr("Адреса загрузки")}
            </Button>
          )}
          <Button onClick={() => edit(tr("Своя подписка"))}>
            <Plus data-icon="inline-start" />
            {tr("Своя подписка")}
          </Button>
        </div>
      </CardHeader>
      {remote.length ? (
        <CardContent className="divide-y">{remote.map(render)}</CardContent>
      ) : (
        <div className="flex flex-col items-center pb-8 [&>div]:pb-4">
          <Blank
            title={tr("Нет списков с автообновлением")}
            description={tr(
              "Выберите список из каталога или добавьте подписку по ссылке."
            )}
          />
          <Button variant="outline" onClick={catalog}>
            <ListFilter data-icon="inline-start" />
            {tr("Из каталога")}
          </Button>
        </div>
      )}
    </Card>
  )
}

export function Protection({
  gateways,
  show,
  refresh,
}: {
  gateways: Gateway[]
  show: Props["show"]
  refresh: (mode?: "silent") => void
}) {
  const [now, setNow] = useState(Date.now)
  useEffect(() => {
    const timer = setInterval(() => setNow(Date.now()), 1000)
    return () => clearInterval(timer)
  }, [])
  const { data, error } = useRouteLists()
  if (!data) return error ? <Notice error={error} /> : <Loading />
  const templates = data.filter(
    (row) =>
      row.NetworksOnly ||
      (!!row.Entries &&
        row.Entries.split("\n").every((e) => /^[0-9a-f:.]+\/\d+$/.test(e)))
  )
  const targets = gateways.flatMap((g) =>
    g.Items.filter((i) => section(i.Kind) === "server").map((i) => ({ g, i }))
  )
  function deploy(row?: Entry, trial = false) {
    show({
      title: row?.ID ?? tr("Снять блокировку"),
      wide: true,
      description: trial
        ? tr(
            "Дополнительная блокировка на 120 секунд. Без подтверждения шлюз автоматически снимет её."
          )
        : tr(
            "Заменяет список заблокированных сетей выбранных VPN-серверов. Каждый шлюз применяет изменения отдельно."
          ),
      content: row && <Entries key={row.ID + ":" + row.Updated} row={row} />,
      fields: [
        {
          key: "targets",
          type: "multiple",
          label: tr("Серверы"),
          options: targets.map(({ g, i }) => ({
            value: i.ID,
            label: (g.Name || tr("Шлюз")) + " · " + (g.Names?.[i.ID] || i.ID),
          })),
        },
      ],
      danger: true,
      action: tr("Применить"),
      submit: async (v, signal) => {
        const selected = targets.filter(
          ({ i }) => Array.isArray(v.targets) && v.targets.includes(i.ID)
        )
        if (!selected.length) throw Error(tr("Выберите сервер."))
        const results: string[] = []
        for (const g of gateways) {
          const ids = selected.filter((t) => t.g === g).map((t) => t.i.ID)
          if (!ids.length) continue
          try {
            await post(
              "protection",
              {
                gateway: g.ID,
                revision: String(g.Revision),
                targets: ids.join(" "),
                action: trial ? "trial" : row ? "install" : "remove",
                list: row?.ID ?? "",
                updated: String(row?.Updated ?? 0),
              },
              signal
            )
            results.push(
              (g.Name || g.ID) + " · " + tr("Мастер принял изменение")
            )
          } catch {
            results.push(
              (g.Name || g.ID) + " · " + tr("Не удалось выполнить операцию")
            )
            break
          }
        }
        refresh("silent")
        return {
          content: (
            <div>
              {results.map((v) => (
                <p key={v}>{v}</p>
              ))}
            </div>
          ),
        }
      },
    })
  }
  return (
    <Card>
      <CardHeader>
        <CardTitle>{tr("Защита сервера")}</CardTitle>
        <CardDescription>
          {tr(
            "Создайте список сетей CIDR. Фильтр блокирует входящие подключения к портам VPN."
          )}
        </CardDescription>
        <CardAction>
          <Button
            variant="outline"
            disabled={
              !targets.some(
                ({ i }) => Array.isArray(i.DenySources) && i.DenySources.length
              )
            }
            onClick={() => deploy()}
          >
            {tr("Снять блокировку")}
          </Button>
        </CardAction>
      </CardHeader>
      <CardContent className="divide-y">
        {templates.map((row) => (
          <div
            className="flex items-center justify-between gap-2 py-2"
            key={row.ID}
          >
            <strong>{row.Name || row.ID}</strong>
            <Button
              variant="outline"
              disabled={!targets.length}
              onClick={() => deploy(row, true)}
            >
              {tr("Применить с автооткатом")}
            </Button>
            <Button
              variant="outline"
              disabled={!targets.length}
              onClick={() => deploy(row)}
            >
              {tr("Применить шаблон")}
            </Button>
          </div>
        ))}
        {targets.map(({ g, i }) => (
          <div className="py-2 text-sm wrap-anywhere" key={i.ID}>
            {g.Name || tr("Шлюз")} · {g.Names?.[i.ID] || i.ID} ·{" "}
            {g.Stale
              ? "—"
              : (g.States[i.ID]?.Applied ?? 0) + " / " + i.Generation}
            {Array.isArray(i.TrialSources) &&
              Number(i.TrialUntil) > now / 1000 && (
                <div className="flex flex-wrap items-center gap-2">
                  <span>
                    {tr("До")}{" "}
                    {new Date(Number(i.TrialUntil) * 1000).toLocaleTimeString(
                      locale,
                      { timeZone: "UTC", hourCycle }
                    )}{" "}
                    · {i.TrialSources.join(", ")}
                  </span>
                  {["confirm", "rollback"].map((action) => {
                    const label =
                      action === "confirm" ? tr("Подтвердить") : tr("Откатить")
                    return (
                      <Button
                        key={action}
                        size="sm"
                        disabled={
                          action === "confirm" &&
                          (g.Stale || g.States[i.ID]?.Applied !== i.Generation)
                        }
                        onClick={() =>
                          show({
                            title: label,
                            description: i.ID,
                            fields: [],
                            action: label,
                            submit: async (_v, signal) => {
                              await post(
                                "protection",
                                {
                                  action,
                                  targets: i.ID,
                                  gateway: g.ID,
                                  revision: String(g.Revision),
                                },
                                signal
                              )
                              refresh()
                            },
                          })
                        }
                      >
                        {label}
                      </Button>
                    )
                  })}
                </div>
              )}
            <p className="text-muted-foreground">
              {Array.isArray(i.DenySources) ? i.DenySources.join(", ") : "—"}
            </p>
          </div>
        ))}
      </CardContent>
    </Card>
  )
}
