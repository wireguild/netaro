import { reorderRuleIds } from "./routing-order"
import { ValidatedForm } from "./validated-form"
import { useState } from "react"
import { Input } from "@/components/ui/input"
import { Tabs, TabsList, TabsTrigger, TabsContent } from "@/components/ui/tabs"
import { tr, locale } from "./locale"
import { Button } from "@/components/ui/button"
import {
  bytes,
  num,
  object,
  request,
  rows,
  segment,
  str,
  type RecordData,
} from "./api"
import { useResource } from "./hooks"
import {
  asyncAction,
  Resource,
  CopyButton,
  write,
  type CreateContinuation,
  type PageTools,
} from "./page-tools"
import { DataTable, type DialogSpec, type FormField } from "./ui"

const rulePath = "routing/policy/configuration"
const direct = { value: "direct", label: tr("Напрямую") }
const block = { value: "block", label: tr("Блокировать") }
const toOption = (row: RecordData) => ({
  value: str(row.id),
  label: str(row.name) || str(row.id),
})
const strings = (value: unknown) =>
  Array.isArray(value)
    ? (value.filter((entry) => typeof entry === "string") as string[])
    : []
const words = (value: unknown) =>
  str(value)
    .split(/[\s,]+/)
    .filter(Boolean)

export function routeChoices(exits: RecordData[], addresses?: RecordData) {
  return [
    direct,
    block,
    ...exits.map(toOption),
    ...rows(addresses?.out)
      .filter((row) => str(row.ip))
      .map((row) => ({
        value: str(row.ip),
        label: tr("Напрямую через {0}", str(row.ip)),
      })),
  ]
}

export const optionalLimit = (key: string, label: string): FormField => ({
  key,
  label,
  type: "number",
  min: 0,
  step: "any",
  empty: null,
  help: tr("Пустое поле снимает ограничение."),
})

function ensureChoice(
  options: { value: string; label: string }[],
  value: string
) {
  return options.some((option) => option.value === value)
    ? options
    : [...options, { value, label: value }]
}

function clientExitChoices(view: RecordData, selected: string) {
  return ensureChoice(
    [
      { value: "inherit", label: tr("По политике шлюза") },
      ...routeChoices(rows(view.upstreams), object(view.addrs)),
    ],
    selected
  )
}

export function assignClientExit(tools: PageTools, client: RecordData) {
  return asyncAction(async () => {
    const path = `clients/${segment(client.id)}/configuration`
    const [configuration, view] = await Promise.all([
      request(path, tools.base),
      request("views/routing", tools.base),
    ])
    const selected = str(object(configuration.policy).outbound, "inherit")
    tools.show({
      title: tr("Назначить выход"),
      description: str(client.name) || str(client.ip),
      values: { outbound: selected },
      fields: [
        {
          key: "outbound",
          label: tr("Выход по умолчанию"),
          type: "select",
          options: clientExitChoices(view, selected),
          help: tr(
            "Правила для конкретных адресов и доменов могут выбрать другой выход."
          ),
        },
      ],
      submit: async ({ outbound }) => {
        if (outbound === selected) return
        await write(
          tools,
          path,
          "PATCH",
          { policy: { outbound } },
          str(configuration.revision),
          tr("Выход по умолчанию сохранён")
        )
      },
    })
  })
}

type RuleEditorOptions = {
  initialList?: RecordData
  ruleId?: string
  clientId?: string
  createList?: (continuation: CreateContinuation) => void
  createExit?: (continuation: CreateContinuation) => void
}

export function ruleEditor(
  tools: PageTools,
  {
    ruleId,
    clientId,
    createList,
    createExit,
    initialList,
  }: RuleEditorOptions = {}
) {
  return asyncAction(async () => {
    const path = clientId
      ? `clients/${segment(clientId)}/configuration`
      : rulePath
    const [current, view] = await Promise.all([
      request(path, tools.base),
      request("views/routing", tools.base),
    ])
    const policy = object(current.policy)
    const lists = rows(view.lists)
    const exits = rows(view.upstreams)
    const rules = rows(policy.rules)
    const rule = rules.find((row) => row.id === ruleId)
    if (ruleId && !rule)
      throw new Error(tr("Правило было удалено. Обновите список."))
    if (!lists.length && !createList) {
      tools.show({
        title: tr("Нужен список назначений"),
        content: (
          <Button onClick={() => tools.go("routing", "lists")}>
            {tr("Открыть списки")}
          </Button>
        ),
      })
      return
    }
    const initialLists = initialList
      ? [str(initialList.id)]
      : strings(rule?.lists)
    const initialValues = {
      ...rule,
      comment: rule?.comment ?? initialList?.name,
      lists:
        initialLists.length || createList ? initialLists : [str(lists[0].id)],
      enabled: rule?.enabled !== false,
      outbound: str(rule?.outbound, "direct"),
      balance_fb: str(rule?.balance_fb, "block"),
      quota_action: str(rule?.quota_action, "notify"),
      quota_gb:
        num(rule?.quota) === undefined ? "" : num(rule?.quota)! / 1024 ** 3,
      dns: strings(rule?.dns).join(", "),
    }
    function showRule(draft: RecordData) {
      const choices = routeChoices(exits, object(view.addrs))
      const addList = createList
        ? {
            label: tr("Создать список"),
            open: (values: RecordData) =>
              createList({
                onCancel: () => showRule({ ...draft, ...values }),
                onCreated: (list) => {
                  lists.push(list)
                  showRule({
                    ...draft,
                    ...values,
                    lists: [...strings(values.lists), str(list.id)],
                  })
                },
              }),
          }
        : undefined
      const addExit = createExit
        ? {
            label: tr("Создать выход"),
            open: (values: RecordData) =>
              createExit({
                onCancel: () => showRule({ ...draft, ...values }),
                onCreated: (exit) => {
                  exits.push(exit)
                  showRule({ ...draft, ...values, outbound: exit.id })
                },
              }),
          }
        : undefined
      const availableExits = exits.filter((exit) => exit.enabled !== false)
      const showBalance = availableExits.length >= 2
      const balanceMembers = strings(draft.balance)
      const listOptions = lists.map((list) => ({
        value: str(list.id),
        label: str(list.name) || str(list.first) || tr("Список без названия"),
      }))
      tools.show({
        title: rule ? tr("Изменить правило") : tr("Добавить правило"),
        values: draft,
        collapsibleSections: {
          [tr("Настройки DNS")]: Boolean(str(draft.dns).trim()),
          [tr("Балансировка")]: balanceMembers.length > 0,
          [tr("Квоты и скорость")]: ["quota_gb", "rate_down", "rate_up"].some(
            (key) => (num(draft[key]) ?? 0) > 0
          ),
        },
        fields: [
          {
            key: "comment",
            label: tr("Название правила"),
          },
          {
            key: "enabled",
            label: tr("Включено"),
            type: "switch",
          },
          {
            key: "lists",
            label: tr("Списки назначений"),
            type: "multiple",
            options: listOptions,
            relatedAction: addList,
            help: lists.length
              ? tr("Домены и IP-сети используются в отдельных правилах.")
              : tr("Создайте список, чтобы указать назначения для правила."),
          },
          {
            key: "outbound",
            label: tr("Выход"),
            type: "select",
            options: ensureChoice(choices, str(draft.outbound, "direct")),
            relatedAction: addExit,
          },
          {
            key: "dns",
            section: tr("Настройки DNS"),
            label: tr("DNS для правила доменов"),
            help: tr("Адреса через запятую. Работает для доменных списков."),
          },
          ...(showBalance
            ? ([
                {
                  key: "balance",
                  section: tr("Балансировка"),
                  label: tr("Выходы для балансировки"),
                  type: "multiple",
                  options: exits
                    .filter(
                      (exit) =>
                        exit.enabled !== false ||
                        balanceMembers.includes(str(exit.id))
                    )
                    .map(toOption),
                  help: tr(
                    "При выбранных выходах шлюз распределяет клиентов между ними."
                  ),
                },
                {
                  key: "balance_fb",
                  section: tr("Балансировка"),
                  label: tr("Резерв при балансировке"),
                  type: "select",
                  options: ensureChoice(
                    choices,
                    str(draft.balance_fb, "block")
                  ),
                },
              ] satisfies FormField[])
            : []),
          {
            ...optionalLimit("quota_gb", tr("Квота за месяц, ГиБ")),
            section: tr("Квоты и скорость"),
          },
          {
            key: "quota_action",
            section: tr("Квоты и скорость"),
            label: tr("Действие при исчерпании квоты"),
            type: "select",
            options: ensureChoice(
              [{ value: "notify", label: tr("Уведомить") }, ...choices],
              str(draft.quota_action, "notify")
            ),
          },
          {
            ...optionalLimit("rate_down", tr("Приём, Мбит/с")),
            section: tr("Квоты и скорость"),
          },
          {
            ...optionalLimit("rate_up", tr("Передача, Мбит/с")),
            section: tr("Квоты и скорость"),
          },
        ],
        submit: async (values) => {
          if (!strings(values.lists).length)
            throw new Error(tr("Выберите список назначений."))
          const selectedMembers = strings(
            values.balance ?? draft.balance ?? rule?.balance
          )
          const balance = [
            ...strings(rule?.balance).filter((member) =>
              selectedMembers.includes(member)
            ),
            ...selectedMembers.filter(
              (member) => !strings(rule?.balance).includes(member)
            ),
          ]
          const edited = { ...rule, ...values, dns: words(values.dns), balance }
          const next = rule
            ? rules.map((item) => (item.id === rule.id ? edited : item))
            : [...rules, edited]
          await write(
            tools,
            path,
            "PATCH",
            clientId
              ? { policy: { rules_mode: "custom", rules: next } }
              : { rules: next },
            str(current.revision),
            rule ? tr("Правило сохранено") : tr("Правило создано")
          )
        },
      })
    }
    showRule(initialValues)
  })
}

export function clientRouting(tools: PageTools, client: RecordData) {
  const id = str(client.id)
  return asyncAction(async () => {
    const path = `clients/${segment(id)}`
    const [configuration, view] = await Promise.all([
      request(path + "/configuration", tools.base),
      request("views/routing", tools.base),
    ])
    const policy = object(configuration.policy)
    const own = policy.rules_mode === "custom"
    const active = rows(
      own
        ? policy.rules
        : policy.rules_mode === "none"
          ? []
          : object(view.routing).rules
    )
    const selected = str(policy.outbound, "inherit")
    const options = clientExitChoices(view, selected)
    function removeRule(rule: RecordData) {
      tools.show({
        title: tr("Удалить правило клиента?"),
        description: str(rule.comment),
        danger: true,
        action: tr("Удалить"),
        submit: async () => {
          const current = await request(path + "/configuration", tools.base)
          const rules = rows(object(current.policy).rules).filter(
            (row) => row.id !== rule.id
          )
          await write(
            tools,
            path + "/configuration",
            "PATCH",
            { policy: { rules } },
            str(current.revision)
          )
        },
      })
    }
    const spec: DialogSpec = {
      title: tr("Маршрутизация клиента"),
      description: str(client.name) || str(client.ip),
      values: {
        outbound: selected,
        rules_mode: str(policy.rules_mode, "inherit"),
      },
      fields: [
        {
          key: "outbound",
          label: tr("Выход по умолчанию"),
          type: "select",
          options,
        },
        {
          key: "rules_mode",
          label: tr("Правила"),
          type: "select",
          help:
            !own && !rows(policy.rules).length
              ? tr(
                  "При первом переходе на собственные правила Netaro скопирует текущие правила шлюза."
                )
              : tr("Новый набор правил вступит в силу после сохранения."),
          options: [
            { value: "inherit", label: tr("Общие правила шлюза") },
            { value: "custom", label: tr("Собственные правила") },
            { value: "none", label: tr("Без правил") },
          ],
        },
      ],
      content: (
        <div className="grid gap-2">
          {own && (
            <Button
              variant="outline"
              onClick={ruleEditor(tools, { clientId: id })}
            >
              {tr("Добавить правило клиента")}
            </Button>
          )}
          <RuleUsage
            base={tools.base}
            path={path + "/rule-traffic"}
            rules={active}
            choices={options}
            onEdit={
              own
                ? (rule) =>
                    ruleEditor(tools, { ruleId: str(rule.id), clientId: id })()
                : undefined
            }
            onRemove={own ? removeRule : undefined}
            onReorder={own && active.length > 1 ? moveRule : undefined}
          />
        </div>
      ),
      submit: async (values) => {
        const settings = { ...values }
        if (
          !own &&
          values.rules_mode === "custom" &&
          !rows(policy.rules).length
        )
          settings.rules = rows(object(view.routing).rules).map((rule) => {
            const clone = { ...rule }
            delete clone.id
            return clone
          })
        await write(
          tools,
          path + "/configuration",
          "PATCH",
          { policy: settings },
          str(configuration.revision)
        )
      },
    }
    async function moveRule(source: string, target: string) {
      const current = await request(path + "/configuration", tools.base)
      const rules = rows(object(current.policy).rules)
      const order = rules.map((row) => str(row.id))
      const next = reorderRuleIds(order, source, target)
      if (
        !next ||
        JSON.stringify(order) !==
          JSON.stringify(active.map((row) => str(row.id)))
      )
        throw new Error(tr("Порядок правил изменился. Обновите данные."))
      const byId = new Map(rules.map((row) => [str(row.id), row]))
      await write(
        tools,
        path + "/configuration",
        "PATCH",
        { policy: { rules: next.map((id) => byId.get(id)) } },
        str(current.revision)
      )
      clientRouting(tools, client)()
    }
    tools.show(spec)
  })
}

function RuleUsage({
  base,
  path,
  rules,
  choices,
  onEdit,
  onRemove,
  onReorder,
}: {
  base: string
  path: string
  rules: RecordData[]
  choices: ReturnType<typeof routeChoices>
  onEdit?: (row: RecordData) => void
  onRemove?: (row: RecordData) => void
  onReorder?: (source: string, target: string) => Promise<void>
}) {
  const usage = useResource(path, base, 0, 15_000)
  return (
    <Resource source={usage}>
      {(data) => {
        const traffic = object(data.rules)
        const outbound = object(data.assign)
        return (
          <DataTable
            onReorder={onReorder}
            inspect={!onEdit}
            entries={rules}
            empty={tr("Правил нет")}
            columns={[
              {
                label: tr("Правило"),
                render: (row) => {
                  const title = (
                    <span className="block min-w-20 wrap-anywhere whitespace-normal">
                      {str(row.comment) || tr("Без названия")}
                      {row.enabled === false && (
                        <span className="block text-xs text-muted-foreground">
                          {tr("Отключено")}
                        </span>
                      )}
                    </span>
                  )
                  return onEdit ? (
                    <Button
                      type="button"
                      data-row-primary=""
                      variant="link"
                      className="h-auto p-0 text-start whitespace-normal"
                      onClick={() => onEdit(row)}
                    >
                      {title}
                    </Button>
                  ) : (
                    title
                  )
                },
              },
              {
                label: tr("Выход"),
                render: (row) => {
                  const value = str(outbound[str(row.id)] ?? row.outbound, "—")
                  return (
                    <span className="block min-w-20 wrap-anywhere whitespace-normal">
                      {choices.find((choice) => choice.value === value)
                        ?.label ?? value}
                    </span>
                  )
                },
              },
              {
                label: tr("Трафик за месяц"),
                render: (row) => {
                  const rate = traffic[str(row.id)]
                  if (!Array.isArray(rate)) return "—"
                  return bytes((num(rate[0]) ?? 0) + (num(rate[1]) ?? 0))
                },
              },
            ]}
            actions={
              onEdit && onRemove
                ? (row) => [
                    { label: tr("Изменить"), act: () => onEdit(row) },
                    {
                      label: tr("Удалить"),
                      act: () => onRemove(row),
                      danger: true,
                    },
                  ]
                : undefined
            }
          />
        )
      }}
    </Resource>
  )
}

export function ruleTraffic(tools: PageTools, row: RecordData) {
  return asyncAction(async () => {
    const result = await request(
      "routing/rules/" + segment(row.id) + "/destinations",
      tools.base
    )
    tools.show({
      title: tr("Трафик по правилу"),
      description: tr(
        "До пяти клиентов с наибольшим объёмом трафика по правилу за текущий месяц."
      ),
      content: (
        <DataTable
          inspect
          entries={rows(result.top)}
          rowKey={(entry) => str(entry.pk)}
          empty={tr("Трафик ещё не зарегистрирован")}
          emptyHint={tr(
            "Здесь появятся клиенты и объём данных, когда их соединения пройдут через это правило."
          )}
          columns={[
            { label: tr("Клиент"), render: (entry) => str(entry.name) },
            { label: tr("Получено"), render: (entry) => bytes(entry.rx) },
            { label: tr("Передано"), render: (entry) => bytes(entry.tx) },
          ]}
        />
      ),
    })
  })
}

function ListContents({
  base,
  path,
  initial,
  source,
}: {
  base: string
  path: string
  initial: RecordData
  source: string
}) {
  const [query, setQuery] = useState("")
  const [pristine, setPristine] = useState(true)
  const mixed = Boolean(initial.count && initial.domainCount)
  const groups = [
    {
      id: "all",
      label: mixed
        ? tr("Все")
        : initial.domainCount
          ? tr("Домены")
          : tr("IP и CIDR"),
    },
  ]
  if (mixed)
    groups.push(
      { id: "ip", label: "IP" },
      { id: "domains", label: tr("Домены") }
    )
  return (
    <Tabs
      defaultValue="all"
      onValueChange={() => setPristine(false)}
      className="h-[min(64dvh,36rem)] min-h-64 shrink! gap-3"
    >
      <TabsList
        aria-label={tr("Содержимое списка")}
        className="max-w-full justify-start overflow-x-auto"
      >
        {groups.map((group) => (
          <TabsTrigger key={group.id} value={group.id}>
            {group.label}
          </TabsTrigger>
        ))}
        {source && <TabsTrigger value="sources">{tr("Источники")}</TabsTrigger>}
      </TabsList>
      {groups.map((group) => (
        <TabsContent
          key={group.id}
          value={group.id}
          className="min-h-0 data-active:flex"
        >
          <ListEntries
            base={base}
            path={path}
            kind={group.id}
            initial={pristine ? initial : undefined}
            query={query}
            onQuery={setQuery}
            onNavigate={() => setPristine(false)}
          />
        </TabsContent>
      ))}
      {source && (
        <TabsContent value="sources" className="min-h-0 overflow-y-auto">
          <CopyButton value={source} />
          <pre className="mt-3 rounded-md border bg-background/40 p-3 text-[13px] wrap-anywhere whitespace-pre-wrap">
            {source}
          </pre>
        </TabsContent>
      )}
    </Tabs>
  )
}

function ListEntries({
  query,
  onQuery,
  onNavigate,
  base,
  path,
  kind,
  initial,
}: {
  base: string
  path: string
  kind: string
  initial?: RecordData
  query: string
  onQuery: (value: string) => void
  onNavigate: () => void
}) {
  const [page, changePage] = useState(1)
  function setPage(next: number) {
    if (next !== page) {
      onNavigate()
      changePage(next)
    }
  }
  const [revision, retry] = useState(0)
  const term = query.trim()
  const first = Boolean(initial && kind === "all" && !term && page === 1)
  const params = new URLSearchParams({ kind, page: String(page), q: term })
  const result = useResource(
    first ? null : path + "?" + params,
    base,
    revision,
    0,
    { search: term }
  )
  const data = first ? initial : result.data
  const entries = strings(data?.items)
  const count = num(data?.matched) ?? 0
  const size = num(data?.pageSize) ?? 1
  const pages = Math.max(1, Math.ceil(count / size))
  const start = (page - 1) * size
  const fmt = (n: number) => n.toLocaleString(locale)
  return (
    <div className="flex min-h-0 flex-1 flex-col gap-2">
      <div className="grid grid-cols-[minmax(0,1fr)_auto] items-center gap-2">
        <Input
          type="search"
          className="max-sm:col-span-2"
          aria-label={tr("Поиск по записям")}
          placeholder={tr("Поиск по записям")}
          value={query}
          onChange={(event) => {
            onNavigate()
            onQuery(event.target.value)
            changePage(1)
          }}
        />
        {entries.length > 0 && (
          <CopyButton
            value={entries.join("\n")}
            label={tr("Копировать страницу")}
          />
        )}
        <div
          role="status"
          className="text-muted-foreground tabular-nums max-sm:row-start-2 sm:col-span-2"
        >
          {data &&
            (entries.length
              ? tr(
                  "{0}–{1} из {2}",
                  fmt(start + 1),
                  fmt(start + entries.length),
                  fmt(count)
                )
              : tr("Всего: {0}", fmt(count)))}
        </div>
      </div>
      <Resource
        source={first ? { ...result, data: initial } : result}
        retry={() => retry(revision + 1)}
      >
        {() => (
          <>
            <div
              key={result.key}
              className="min-h-16 flex-1 overflow-y-auto overscroll-contain rounded-md border bg-background/40"
            >
              {entries.length ? (
                <ul className="grid grid-cols-1 gap-px bg-border sm:grid-cols-2">
                  {entries.map((entry, i) => (
                    <li
                      key={i}
                      className="flex min-w-0 items-baseline gap-3 bg-card px-3 py-1.5 hover:bg-accent"
                    >
                      <span
                        aria-hidden
                        className="w-12 shrink-0 text-right text-xs text-muted-foreground tabular-nums select-none"
                      >
                        {start + i + 1}
                      </span>
                      <code className="min-w-0 text-[13px] wrap-anywhere select-all">
                        {entry}
                      </code>
                    </li>
                  ))}
                </ul>
              ) : (
                <p className="p-5 text-center text-muted-foreground">
                  {page > pages
                    ? tr("Список изменился. Откройте первую страницу.")
                    : term
                      ? tr("Ничего не найдено. Измените запрос.")
                      : tr("Список пуст")}
                </p>
              )}
            </div>
            {(pages > 1 || page > 1) && (
              <div className="flex flex-wrap items-center justify-between gap-1">
                <Button
                  size="sm"
                  variant="outline"
                  disabled={page === 1}
                  onClick={() => setPage(page - 1)}
                >
                  {tr("Назад")}
                </Button>
                <ValidatedForm
                  key={page}
                  className="flex flex-wrap items-center justify-center gap-1 tabular-nums [&_[role=alert]]:basis-full"
                  onSubmit={(event) => {
                    event.preventDefault()
                    setPage(
                      Number(new FormData(event.currentTarget).get("page"))
                    )
                  }}
                >
                  <Input
                    name="page"
                    type="number"
                    aria-label={tr("Страница")}
                    min={1}
                    max={pages}
                    required
                    defaultValue={page}
                    className="w-20"
                    onBlur={(event) => {
                      if (event.target.validity.valid)
                        setPage(event.target.valueAsNumber)
                      else event.target.value = String(page)
                    }}
                  />
                  / {fmt(pages)}
                </ValidatedForm>
                <Button
                  size="sm"
                  variant="outline"
                  disabled={page >= pages}
                  onClick={() => setPage(page + 1)}
                >
                  {tr("Далее")}
                </Button>
              </div>
            )}
          </>
        )}
      </Resource>
    </div>
  )
}

export function routingListContents(tools: PageTools, list: RecordData) {
  return asyncAction(async () => {
    const path = `routing/lists/${segment(list.id)}/`
    const [initial, config] = await Promise.all([
      request(path + "networks?kind=all&page=1", tools.base),
      list.kind === "subscription" ||
      (list.kind === "domains" && list.refreshable)
        ? request(path + "configuration", tools.base)
        : undefined,
    ])
    const total = (num(initial.count) ?? 0) + (num(initial.domainCount) ?? 0)
    const source = str(config?.source)
    tools.show({
      title: str(list.name) || tr("Содержимое списка"),
      wide: true,
      description: tr("Всего: {0}", total.toLocaleString(locale)),
      content: (
        <ListContents
          base={tools.base}
          path={path + "networks"}
          initial={initial}
          source={source}
        />
      ),
    })
  })
}

export function routingListSchedule(tools: PageTools, hours: unknown) {
  return () =>
    tools.show({
      title: tr("Автообновление списков"),
      values: { list_update_hours: hours ?? 24 },
      fields: [
        {
          key: "list_update_hours",
          label: tr("Интервал, часов"),
          type: "number",
          min: 1,
          max: 720,
          required: true,
          help: tr("Допустимый интервал от 1 до 720 часов."),
        },
      ],
      submit: async (values) => {
        await write(tools, "routing/lists/preferences", "PATCH", values)
      },
    })
}

export function countryPreset(tools: PageTools, presets: unknown) {
  const regions = new Intl.DisplayNames([locale], { type: "region" })
  const options = Object.keys(object(presets))
    .filter((code) => /^[a-z]{2}$/i.test(code))
    .map((code) => ({
      value: code,
      label: regions.of(code.toUpperCase()) ?? code.toUpperCase(),
    }))
    .sort((left, right) => left.label.localeCompare(right.label, locale))
  return () =>
    tools.show({
      title: tr("Применить правила страны"),
      description: tr(
        "Netaro добавит или обновит списки и правила и включит резервный DNS по выбранному пресету."
      ),
      values: { countryCode: options[0]?.value ?? "" },
      fields: [
        options.length
          ? {
              key: "countryCode",
              label: tr("Страна"),
              type: "select",
              required: true,
              options,
            }
          : {
              key: "countryCode",
              label: tr("Двухбуквенный код страны"),
              required: true,
            },
      ],
      action: tr("Применить"),
      submit: async (values) => {
        await write(tools, "routing/country-preset-applications", "POST", {
          countryCode: str(values.countryCode).toUpperCase(),
          apply: true,
        })
      },
    })
}

export function addressAssignments(
  tools: PageTools,
  address: string,
  view: RecordData,
  outgoing: boolean
) {
  return asyncAction(async () => {
    if (!address) return
    if (!outgoing) {
      const current = await request("views/routing", tools.base)
      const clients = rows(current.clients)
      const main = str(object(current.hosts).default)
      const selected = clients
        .filter((row) => (str(row.host) || main) === address)
        .map((row) => str(row.id) || peerId(row.public_key))
      const catalog = clients.map((row) => ({
        value: str(row.id) || peerId(row.public_key),
        label:
          [str(row.name), str(row.ip)].filter(Boolean).join(" · ") ||
          str(row.id),
      }))
      tools.show({
        title: tr("Входящий адрес клиентов"),
        description: address,
        fields: [
          {
            key: "clients",
            label: tr("Клиенты"),
            type: "multiple",
            options: catalog,
          },
        ],
        values: { clients: selected },
        submit: async (values) => {
          await write(tools, "server/addresses/inbound-assignments", "PATCH", {
            host: address,
            clients: values.clients,
          })
        },
      })
      return
    }
    const state = await request("server/addresses/usage", tools.base)
    const addr =
      address === str(object(object(view.addrs).system).ip) ? "system" : address
    const direct = rows(state.direct)
    const exits = rows(state.exits)
    tools.show({
      title: tr("Назначение исходящего адреса"),
      description: address,
      fields: [
        {
          key: "direct",
          label: tr("Прямые маршруты"),
          type: "multiple",
          options: direct.map((row) => ({
            value: str(row.key),
            label: str(row.label) || str(row.key),
          })),
        },
        {
          key: "exits",
          label: tr("Подключения выходов"),
          type: "multiple",
          options: exits.map(toOption),
        },
      ],
      values: {
        direct: direct.filter((row) => row.addr === addr).map((row) => row.key),
        exits: exits.filter((row) => row.addr === addr).map((row) => row.id),
      },
      submit: async (values) => {
        await write(tools, "server/addresses/outbound-assignments", "PATCH", {
          addr,
          ...values,
        })
      },
    })
  })
}

function peerId(publicKey: unknown) {
  return str(publicKey)
    .replaceAll("+", "-")
    .replaceAll("/", "_")
    .replace(/=+$/, "")
}

export function clientMasking(tools: PageTools, client: RecordData) {
  return asyncAction(async () => {
    const path = `clients/${segment(client.id)}/configuration`
    const [configuration, templates] = await Promise.all([
      request(path, tools.base),
      request("server/obfuscation/presets", tools.base),
    ])
    const cps = object(configuration.cps)
    const preset = str(cps.preset, "server")
    const values = object(cps.values ?? templates.server)
    tools.show({
      title: tr("Маскировка клиента"),
      description: tr(
        "После изменения заново импортируйте профиль подключения."
      ),
      values: { preset, ...values },
      fields: [
        {
          key: "preset",
          label: tr("Шаблон"),
          type: "select",
          options: ensureChoice(
            [
              { value: "server", label: tr("Как на сервере") },
              ...rows(templates.presets).map(toOption),
              { value: "custom", label: tr("Свои параметры") },
            ],
            preset
          ),
        },
        ...Array.from({ length: 5 }, (_, index): FormField => ({
          key: "I" + (index + 1),
          label: "I" + (index + 1),
          help:
            index === 0
              ? tr("Поля I1–I5 используются только в режиме «Свои параметры».")
              : undefined,
        })),
      ],
      submit: async ({ preset, ...values }) => {
        await write(
          tools,
          path,
          "PATCH",
          {
            obfuscation: preset === "custom" ? { preset, values } : { preset },
          },
          str(configuration.revision)
        )
      },
    })
  })
}
