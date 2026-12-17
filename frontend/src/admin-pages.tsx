import { AccessPanel } from "./access-panel"
import { Templates } from "./protection-templates"
import {
  clusterSections,
  gatewaySections,
  settingsTitle,
} from "./settings-sections"
import { memoryUsage, usagePercent } from "./resource-usage"
import { EnginePanel } from "./engine-panel"
import { SecurityJournal } from "./security-journal"
import { Protection, TemplatePolicyEditor } from "./protection"
import { ListSourcesSettings } from "./list-sources-settings"
import { routingSections } from "./routing-sections"
import { reorderRuleIds } from "./routing-order"
import { alternativeThemes } from "./themes"
import { useTheme } from "next-themes"
import { sessionDevice } from "./session-device"
import { Picker, PickerOption } from "@/components/ui/picker"
import { StatusBadge } from "@/components/status-badge"
import { locale, tr, hourCycle, clockKey } from "./locale"
import { LanguagePicker } from "./language-picker"
import { useRef, useState, type ReactNode } from "react"
import { toast } from "sonner"
import {
  Activity,
  ArrowDownLeft,
  ArrowUpRight,
  ArrowRight,
  Dices,
  Monitor,
  Smartphone,
  Tablet,
  Settings,
  Clock,
  ExternalLink,
  Bell,
  DatabaseBackup,
  Fingerprint,
  Globe2,
  KeyRound,
  ListFilter,
  Network,
  Plus,
  Server,
  Settings2,
  Shield,
  Users,
} from "lucide-react"
import { Input } from "@/components/ui/input"
import { Checkbox } from "@/components/ui/checkbox"
import { Switch } from "@/components/ui/switch"
import {
  Select,
  SelectContent,
  SelectItem,
  SelectTrigger,
  SelectValue,
} from "@/components/ui/select"
import { Button } from "@/components/ui/button"
import {
  Card,
  CardAction,
  CardContent,
  CardDescription,
  CardHeader,
  CardTitle,
} from "@/components/ui/card"
import {
  Item,
  ItemActions,
  ItemContent,
  ItemDescription,
  ItemGroup,
  ItemMedia,
  ItemSeparator,
  ItemTitle,
} from "@/components/ui/item"
import { Badge } from "@/components/ui/badge"
import {
  clusterMode,
  bytes,
  message,
  dateTime,
  num,
  object,
  request,
  rows,
  segment,
  nodeBasePath,
  sessionBase,
  str,
  translate,
  type RecordData,
} from "./api"
import {
  detectTelegram,
  serverMasking,
  systemDiagnostics,
  telegramEditor,
  telegramStatus,
  webChallenge,
} from "./service-tools"
import { StagedUpdate } from "./staged-update"
import { ProfileQR } from "./panel-assets"
import { useResource } from "./hooks"
import {
  certificateSource,
  exportBackup,
  manageTLS,
  MaintenanceActions,
  telegramActions,
} from "./maintenance"
import {
  asyncAction,
  askDelete,
  CopyButton,
  Disclosure,
  TechnicalOutput,
  type CreateContinuation,
  nameField,
  PageSections,
  Resource,
  write,
  type PageTools,
} from "./page-tools"
import {
  addressAssignments,
  clientRouting,
  countryPreset,
  routeChoices,
  ruleEditor,
  ruleTraffic,
  routingListContents,
  routingListSchedule,
} from "./routing-tools"
import {
  clientProfile,
  configureExit,
  outboundLabel,
  RouteTrace,
  verifyRouting,
} from "./network-pages"
import {
  Blank,
  EditorDialog,
  type DialogSpec,
  DataTable,
  Details,
  FactGrid,
  Loading,
  Notice,
  Pager,
  SearchBox,
  SettingHint,
  Status,
  TableText,
  type FormField,
} from "./ui"

function SectionCard({
  stickyActions,
  icon: Icon,
  title,
  description,
  children,
  action,
}: {
  stickyActions?: boolean
  icon: typeof Settings2
  title: string
  description?: string
  children?: ReactNode
  action?: ReactNode
}) {
  return (
    <Card
      className={
        stickyActions ? "min-w-0 gap-4 overflow-clip" : "min-w-0 gap-4"
      }
    >
      <CardHeader className="flex flex-wrap items-center justify-between gap-3">
        <div className="grid min-w-0 flex-1 basis-44 gap-1">
          <CardTitle className="flex min-w-0 items-center gap-2 text-base font-semibold">
            <Icon
              className="size-4 shrink-0 text-muted-foreground"
              aria-hidden="true"
            />
            <h2 className="min-w-0 wrap-anywhere">{title}</h2>
          </CardTitle>
          {description && <CardDescription>{description}</CardDescription>}
        </div>
        {action && (
          <CardAction className="max-w-full self-center">{action}</CardAction>
        )}
      </CardHeader>
      {children && (
        <CardContent className="flex min-w-0 flex-col gap-3">
          {children}
        </CardContent>
      )}
    </Card>
  )
}

function Preferences() {
  const { theme, setTheme } = useTheme()
  return (
    <SectionCard
      icon={Settings}
      title={tr("Настройки интерфейса")}
      description={tr("Выбор сохраняется в этом браузере.")}
    >
      <ItemGroup className="gap-0">
        <SettingRow title={tr("Язык интерфейса")}>
          <LanguagePicker />
        </SettingRow>
        <ItemSeparator />
        <SettingRow title={tr("Тема")}>
          <Picker
            aria-label={tr("Тема")}
            value={theme ?? "system"}
            onValueChange={setTheme}
          >
            <PickerOption value="system">{tr("Как в системе")}</PickerOption>
            <PickerOption value="light">{tr("Светлая тема")}</PickerOption>
            <PickerOption value="dark">{tr("Тёмная тема")}</PickerOption>
            {Object.entries(alternativeThemes).map(([id, label]) => (
              <PickerOption key={id} value={id}>
                {label}
              </PickerOption>
            ))}
          </Picker>
        </SettingRow>
        <ItemSeparator />
        <SettingRow
          title={tr("Формат времени")}
          description={Intl.DateTimeFormat().resolvedOptions().timeZone}
        >
          <Picker
            aria-label={tr("Формат времени")}
            value={hourCycle ?? "auto"}
            onValueChange={(next) => {
              try {
                if (next === "auto") localStorage.removeItem(clockKey)
                else localStorage.setItem(clockKey, next)
                window.location.reload()
              } catch {
                toast.error(tr("Не удалось сохранить формат времени."))
              }
            }}
          >
            <PickerOption value="auto">
              {tr("По языку интерфейса")}
            </PickerOption>
            <PickerOption value="h23">{tr("24 часа · 14:30")}</PickerOption>
            <PickerOption value="h12">{tr("12 часов · 2:30 PM")}</PickerOption>
          </Picker>
        </SettingRow>
      </ItemGroup>
    </SectionCard>
  )
}

function SettingRow({
  title,
  description,
  children,
}: {
  title: ReactNode
  description?: ReactNode
  children: ReactNode
}) {
  return (
    <Item role="listitem" size="sm" className="items-center gap-x-6 px-0">
      <ItemContent className="min-w-0 basis-60">
        <ItemTitle className="block text-sm font-medium whitespace-normal">
          {title}
        </ItemTitle>
        {description && (
          <ItemDescription className="line-clamp-none">
            {description}
          </ItemDescription>
        )}
      </ItemContent>
      <ItemActions className="max-w-full flex-wrap">{children}</ItemActions>
    </Item>
  )
}

import { RoutingCatalog, Sources, subscriptionEditor } from "./routing-catalog"
const routingPath = "routing/policy/configuration"
function listEditor(
  tools: PageTools,
  row?: RecordData,
  continuation?: CreateContinuation
) {
  return asyncAction(async () => {
    const path = row
      ? `routing/lists/${segment(row.id)}/configuration`
      : "routing/lists"
    const values = row ? await request(path, tools.base) : { kind: "manual" }
    tools.show({
      title: row ? tr("Настроить список") : tr("Добавить список"),
      description: continuation
        ? tr("Сохранённый список будет выбран в черновике правила.")
        : undefined,
      values,
      onCancel: continuation?.onCancel,
      fields: [
        nameField,
        {
          key: "kind",
          label: tr("Тип"),
          type: "select",
          options: [
            { value: "manual", label: tr("IP и CIDR") },
            { value: "domains", label: tr("Домены") },
            { value: "url", label: tr("URL списка") },
            { value: "country", label: tr("Страна") },
            { value: "asn", label: tr("Автономная система (ASN)") },
          ].filter((option) => !row || option.value === row.kind),
        },
        {
          key: "source",
          label: tr("Содержимое или источник"),
          type: "textarea",
          required: true,
          help: tr("Для ручного списка укажите одну запись на строку."),
        },
      ],
      submit: async (data) => {
        const saved = await write(
          tools,
          path,
          row ? "PATCH" : "POST",
          data,
          str(object(values).revision),
          row ? tr("Список сохранён") : tr("Список создан")
        )
        continuation?.onCreated({ ...data, id: saved.id })
      },
    })
  })
}

const routingActions =
  "grid w-full grid-cols-2 items-center gap-2 max-sm:*:h-auto max-sm:*:min-h-9 max-sm:*:whitespace-normal max-sm:*:data-[variant=default]:order-first max-sm:*:data-[variant=default]:col-span-2 sm:ms-auto sm:flex sm:w-auto sm:flex-wrap"

export function RoutingPage(tools: PageTools) {
  const [filters, setFilters] = useState<Record<string, string>>({})
  const [draft, setDraft] = useState<{
    spec: DialogSpec
    key: number
    id?: string
  }>()
  const inlineTools = (id?: string) => ({
    ...tools,
    show: (spec: DialogSpec) =>
      setDraft((prev) => ({ spec, id, key: (prev?.key ?? 0) + 1 })),
  })
  const [pendingRule, setPendingRule] = useState<string>()
  const routingWrite = useRef(false)
  const [rulePreview, setRulePreview] = useState<{
    base: string
    revision: string
    id: string
    enabled: boolean
  }>()
  const scope =
    tools.id === "lists" || tools.id === "clients" ? tools.id : "rules"
  const query = filters[scope] ?? ""
  const search = query.trim().toLocaleLowerCase(locale)
  const matches = (...values: unknown[]) =>
    !search ||
    values.some((value) =>
      str(value).toLocaleLowerCase(locale).includes(search)
    )
  const searchBox = (placeholder: string) => (
    <SearchBox
      value={query}
      onChange={(value) => setFilters((prev) => ({ ...prev, [scope]: value }))}
      placeholder={placeholder}
    />
  )
  const view = useResource("views/routing", tools.base, tools.revision)
  const list = useResource(
    ["catalog", "sources", "lists"].includes(tools.id) ? "routing/lists" : null,
    tools.base,
    tools.revision,
    5000
  )
  const listOperations = useResource(
    tools.id === "lists" ? "operations" : null,
    tools.base,
    tools.revision,
    3000
  )
  const previewExits = routeChoices(
    rows(view.data?.upstreams),
    object(view.data?.addrs)
  )
  const ruleResources = {
    createList: (flow: CreateContinuation) =>
      tools.show({
        title: tr("Добавить список"),
        wide: true,
        onCancel: flow.onCancel,
        content: (
          <>
            <Button
              variant="outline"
              onClick={listEditor(tools, undefined, flow)}
            >
              {tr("Создать вручную")}
            </Button>
            <RoutingCatalog
              tools={tools}
              view={view.data ?? {}}
              lists={rows(view.data?.lists)}
              flow={flow}
            />
          </>
        ),
      }),
    createExit: (flow: CreateContinuation) =>
      configureExit(tools, undefined, flow)(),
  }
  return (
    <RoutingSections tools={tools}>
      {(tab) =>
        tab === "trace" ? (
          <RouteTrace tools={tools} />
        ) : tab === "catalog" || tab === "sources" ? (
          <Resource source={list} retry={tools.refresh}>
            {(data) =>
              tab === "catalog" ? (
                <RoutingCatalog
                  tools={tools}
                  view={view.data ?? {}}
                  lists={rows(data.items)}
                />
              ) : (
                <Sources
                  tools={tools}
                  view={view.data ?? {}}
                  lists={rows(data.items)}
                />
              )
            }
          </Resource>
        ) : tab === "lists" ? (
          <Resource source={list} retry={tools.refresh}>
            {(data) => (
              <DataTable
                results={{
                  total: rows(data.items).length,
                  filtered: !!query.trim(),
                }}
                entries={rows(data.items).filter((row) =>
                  matches(row.name, row.id)
                )}
                pageKey={query}
                empty={
                  search ? tr("Списки не найдены") : tr("Списки ещё не созданы")
                }
                emptyHint={
                  search
                    ? tr("Измените запрос или очистите поиск.")
                    : tr(
                        "Объедините домены или сети в список, чтобы использовать его в правилах."
                      )
                }
                toolbar={
                  <>
                    {searchBox(tr("Название списка"))}
                    <div className={routingActions}>
                      <Button
                        variant="outline"
                        onClick={() => tools.go("routing", "catalog")}
                      >
                        {tr("Из каталога")}
                      </Button>
                      <Button onClick={listEditor(tools)}>
                        <Plus data-icon="inline-start" />{" "}
                        {tr("Добавить список")}
                      </Button>
                      {view.data && (
                        <Button
                          variant="outline"
                          onClick={routingListSchedule(
                            tools,
                            object(view.data.settings).list_update_hours
                          )}
                        >
                          {tr("Автообновление")}
                        </Button>
                      )}
                    </div>
                  </>
                }
                columns={[
                  {
                    label: tr("Список"),
                    render: (row) => (
                      <Button
                        data-row-primary=""
                        variant="ghost"
                        size="sm"
                        className="h-auto justify-start text-start whitespace-normal"
                        onClick={routingListContents(tools, row)}
                      >
                        <ListFilter data-icon="inline-start" />
                        <TableText value={str(row.name, str(row.id))} />
                      </Button>
                    ),
                  },
                  {
                    label: tr("Тип"),
                    render: (row) =>
                      ({
                        manual: tr("IP и CIDR"),
                        domains: tr("Домены"),
                        url: "URL",
                        country: tr("Страна"),
                        asn: "ASN",
                        subscription: tr("Подписка"),
                      })[str(row.kind)] ?? str(row.kind),
                  },
                  {
                    label: tr("Записей"),
                    render: (row) => num(row.count) ?? "—",
                  },
                  {
                    label: tr("Обновлён"),
                    render: (row) => (
                      <div className="flex flex-wrap items-center gap-2">
                        <span className="whitespace-nowrap">
                          {dateTime(row.updated ?? row.updated_at)}
                        </span>
                        <MaintenanceActions
                          key={tools.base + ":" + str(row.id)}
                          tools={tools}
                          kind={`routing/lists/${segment(row.id)}/refreshes`}
                          list={row}
                          history={listOperations}
                        />
                      </div>
                    ),
                  },
                ]}
                actions={(row) => [
                  {
                    label: tr("Содержимое"),
                    act: routingListContents(tools, row),
                  },
                  ...(row.refreshable === true
                    ? [
                        {
                          label: tr("Что изменится при обновлении"),
                          act: () =>
                            tools.show({
                              title: tr("Предпросмотр обновления списка"),
                              action: tr("Проверить"),
                              cancelWhileSubmitting: true,
                              fields: [
                                {
                                  key: "destination",
                                  label: tr("IP или домен"),
                                  optional: true,
                                  type: "text",
                                  help: tr(
                                    "Проверка использует общую политику шлюза. Домен проверяется без DNS."
                                  ),
                                },
                              ],
                              submit: async ({ destination }, signal) => {
                                const preview = await request(
                                  `routing/lists/${segment(row.id)}/preview`,
                                  tools.base,
                                  {
                                    method: "POST",
                                    signal,
                                    data: { destination: str(destination) },
                                  }
                                )
                                signal.throwIfAborted()
                                const references = Array.isArray(
                                  preview.references
                                )
                                  ? preview.references.map((reference) => {
                                      const value = str(reference)
                                      return value.startsWith("Routing · ")
                                        ? tr("Правила шлюза") +
                                            " · " +
                                            value.slice("Routing · ".length)
                                        : value
                                    })
                                  : []
                                tools.show({
                                  title: tr("Изменения списка маршрутизации"),
                                  description: str(row.name),
                                  content: (
                                    <Details
                                      entries={[
                                        [
                                          tr("Добавлено"),
                                          num(preview.added) ?? 0,
                                        ],
                                        [
                                          tr("Удалено"),
                                          num(preview.removed) ?? 0,
                                        ],
                                        [
                                          tr("Где используется") +
                                            (num(preview.referenceCount) !==
                                            undefined
                                              ? ` (${num(preview.referenceCount)})`
                                              : ""),
                                          references.join(", ") || "—",
                                        ],
                                        ...(destination
                                          ? [
                                              [
                                                tr("Маршрут до и после"),
                                                preview.routeBefore !==
                                                undefined
                                                  ? `${outboundLabel(preview.routeBefore, previewExits)} → ${outboundLabel(preview.routeAfter, previewExits)}`
                                                  : tr("Нет замера"),
                                              ] as [string, string],
                                            ]
                                          : []),
                                      ]}
                                    />
                                  ),
                                })
                              },
                            }),
                        },
                      ]
                    : []),
                  {
                    label: tr("Редактировать"),
                    act:
                      row.kind === "subscription"
                        ? subscriptionEditor(
                            tools,
                            rows(view.data?.upstreams),
                            undefined,
                            row
                          )
                        : listEditor(tools, row),
                  },
                  {
                    label: tr("Удалить"),
                    danger: true,
                    act: () =>
                      askDelete(
                        tools,
                        str(row.name),
                        `routing/lists/${segment(row.id)}/configuration`,
                        tr("Удалить список?")
                      ),
                  },
                ]}
              />
            )}
          </Resource>
        ) : (
          <Resource source={view} retry={tools.refresh}>
            {(data) => {
              const policy = object(data.routing)
              const lists = rows(data.lists)
              const exits = rows(data.upstreams)
              const rules = rows(policy.rules)
              const addresses = object(data.addrs)
              if (tab === "clients")
                return (
                  <DataTable
                    toolbar={searchBox(tr("Клиент или VPN-адрес"))}
                    pageKey={query}
                    results={{
                      total: rows(data.clients).length,
                      filtered: !!search,
                    }}
                    entries={rows(data.clients)
                      .filter((row) => matches(row.name, row.ip))
                      .map((row) => ({
                        ...row,
                        id:
                          str(row.id) ||
                          str(row.public_key)
                            .replaceAll("+", "-")
                            .replaceAll("/", "_")
                            .replace(/=+$/, ""),
                      }))}
                    empty={
                      search
                        ? tr("Клиенты не найдены")
                        : tr("На шлюзе пока нет клиентов")
                    }
                    emptyHint={
                      search
                        ? tr("Измените запрос или очистите поиск.")
                        : tr("Добавьте устройство в разделе «Клиенты».")
                    }
                    columns={[
                      {
                        label: tr("Клиент"),
                        render: (row) => (
                          <Button
                            data-row-primary=""
                            variant="link"
                            className="h-auto p-0 text-start whitespace-normal"
                            onClick={clientRouting(tools, row)}
                          >
                            <TableText value={str(row.name) || str(row.ip)} />
                          </Button>
                        ),
                      },
                      {
                        label: tr("VPN-адрес"),
                        render: (row) => <code>{str(row.ip)}</code>,
                      },
                      {
                        label: tr("Правила"),
                        render: (row) =>
                          ({
                            custom: tr("Собственные"),
                            none: tr("Без правил"),
                            inherit: tr("Общие"),
                          })[str(object(row.policy).rules_mode, "inherit")],
                      },
                    ]}
                  />
                )
              if (tab === "addresses")
                return (
                  <>
                    <SectionCard
                      icon={Globe2}
                      title={tr("IP-адреса")}
                      action={
                        <Button
                          variant="outline"
                          onClick={serverEditor(tools, "addresses")}
                        >
                          {tr("Настроить адреса")}
                        </Button>
                      }
                    >
                      <div className="flex flex-wrap items-center gap-2">
                        {stringList(addresses.detected).map((ip) => (
                          <code
                            key={ip}
                            className="rounded-md bg-muted px-2 py-1 wrap-anywhere"
                          >
                            {ip.includes(":") ? "IPv6" : "IPv4"} · {ip}
                          </code>
                        ))}
                        <Button
                          variant="outline"
                          className="ms-auto"
                          onClick={addressAccess(tools)}
                        >
                          {tr("Доступ по IP")}
                        </Button>
                      </div>
                      <FactGrid
                        entries={[
                          [
                            tr("Основной IPv6"),
                            outboundAddress(
                              addresses.main6,
                              tr("Как для основного маршрута")
                            ),
                          ],
                          [
                            tr("Основной IPv4"),
                            outboundAddress(
                              addresses.main,
                              tr("Системный маршрут")
                            ),
                          ],
                          [
                            tr("Системный адрес"),
                            <code>
                              {str(object(addresses.system).ip, "—")}
                            </code>,
                          ],
                        ]}
                      />
                    </SectionCard>
                    <DataTable
                      entries={[
                        ...(str(object(addresses.system).ip) &&
                        !rows(addresses.out).some(
                          (row) => row.ip === object(addresses.system).ip
                        )
                          ? [
                              {
                                ip: str(object(addresses.system).ip),
                                direction: "outbound",
                              },
                            ]
                          : []),
                        ...rows(addresses.in).map((row) => ({
                          ...row,
                          direction: "inbound",
                        })),
                        ...rows(addresses.out).map((row) => ({
                          ...row,
                          direction: "outbound",
                        })),
                      ]}
                      rowKey={(row) =>
                        str(row.direction) +
                        ":" +
                        str(row.host ?? row.addr ?? row.ip ?? row.name)
                      }
                      empty={tr("Дополнительные адреса не заданы")}
                      columns={[
                        {
                          label: tr("Адрес"),
                          className: "whitespace-normal",
                          render: (row) => (
                            <div className="flex flex-col gap-1">
                              <Button
                                type="button"
                                data-row-primary=""
                                className="h-auto justify-start p-0"
                                variant="link"
                                onClick={addressAssignments(
                                  tools,
                                  str(row.host ?? row.addr ?? row.ip),
                                  data,
                                  row.direction === "outbound"
                                )}
                              >
                                <code>
                                  {str(row.host ?? row.addr ?? row.ip, "—")}
                                </code>
                              </Button>
                              <span className="text-xs text-muted-foreground sm:hidden">
                                {row.direction === "outbound"
                                  ? tr("Исходящий")
                                  : tr("Входящий")}
                              </span>
                            </div>
                          ),
                        },
                        {
                          label: tr("Направление"),
                          className: "hidden sm:table-cell",
                          render: (row) =>
                            row.direction === "outbound"
                              ? tr("Исходящий")
                              : tr("Входящий"),
                        },
                        {
                          label: tr("Состояние"),
                          render: (row) => (
                            <Status value={row.state ?? row.status} />
                          ),
                        },
                      ]}
                      actions={(row) => [
                        {
                          label: tr("Назначения"),
                          act: addressAssignments(
                            tools,
                            str(row.host ?? row.addr ?? row.ip),
                            data,
                            row.direction === "outbound"
                          ),
                        },
                      ]}
                    />
                  </>
                )
              const listsById = new Map(
                lists.map((item) => [str(item.id), item])
              )
              const destinations = (row: RecordData) => {
                if (Array.isArray(row.lists) && row.lists.length)
                  return row.lists.map((id) => {
                    const list = listsById.get(String(id))
                    return list
                      ? str(list.name) ||
                          str(list.first) ||
                          tr("Список без названия")
                      : tr("Список недоступен")
                  })
                const inline = str(row.domains) || str(row.cidr)
                return inline ? [inline] : []
              }
              const choices = routeChoices(exits, addresses)
              const exitNames = new Map(
                choices.map((option) => [option.value, option.label])
              )
              const outbound = (row: RecordData) => {
                const id = str(row.outbound ?? row.to)
                return exitNames.get(id) ?? (id || "—")
              }
              const numbered: RecordData[] = rules.map((row, index) => ({
                ...row,
                name:
                  str(row.comment) ||
                  str(row.name) ||
                  destinations(row)[0] ||
                  tr("Без названия"),
                priority: index + 1,
              }))
              const defaultRule = { id: "_default", name: tr("По умолчанию") }
              const fallback = str(policy.default, "direct")
              const balance = object(policy.balance)
              const enabledExits = exits.filter(
                (exit) => exit.enabled !== false
              )
              const excludedExits = new Set(
                Array.isArray(balance.skip) ? balance.skip.map(String) : []
              )
              const selectedExitCount = enabledExits.filter(
                (exit) => !excludedExits.has(str(exit.id))
              ).length
              const balancing = balance.on === true
              const defaultChoices = [
                ...choices,
                ...(!exitNames.has(fallback)
                  ? [{ value: fallback, label: fallback }]
                  : []),
              ]
              const totals = object(object(data.rule_traffic).rules)[
                defaultRule.id
              ]
              const ruleChangesLocked =
                Boolean(draft) || Boolean(pendingRule) || view.pending
              async function withRoutingWrite(
                id: string,
                operation: () => Promise<void>
              ) {
                if (routingWrite.current || view.pending) return
                routingWrite.current = true
                setPendingRule(id)
                try {
                  await operation()
                } finally {
                  routingWrite.current = false
                  setPendingRule(undefined)
                }
              }
              async function saveRoutingRow(
                id: string,
                patch: (current: RecordData) => RecordData
              ) {
                try {
                  await withRoutingWrite(id, async () => {
                    const state = await request(routingPath, tools.base)
                    await write(
                      tools,
                      routingPath,
                      "PATCH",
                      patch(object(state.policy ?? state)),
                      str(state.revision)
                    )
                  })
                } catch (error) {
                  toast.error(message(error))
                }
              }
              const ruleEnabled = (row: RecordData) =>
                rulePreview?.base === tools.base &&
                rulePreview.id === row.id &&
                (pendingRule === row.id ||
                  rulePreview.revision === data.routing_revision)
                  ? rulePreview.enabled
                  : row.enabled !== false
              async function toggleRule(id: string, enabled: boolean) {
                try {
                  await withRoutingWrite(id, async () => {
                    const revision = str(data.routing_revision)
                    if (!revision)
                      throw new Error(
                        tr("Порядок правил изменился. Обновите данные.")
                      )
                    setRulePreview({ base: tools.base, revision, id, enabled })
                    await write(
                      tools,
                      routingPath,
                      "PATCH",
                      { ruleState: { id, enabled } },
                      revision
                    )
                  })
                } catch (error) {
                  setRulePreview(undefined)
                  toast.error(message(error))
                  tools.refresh()
                }
              }
              const defaultPicker = (
                <Select
                  value={fallback}
                  disabled={ruleChangesLocked}
                  onValueChange={(value) =>
                    void saveRoutingRow(defaultRule.id, () => ({
                      default: value,
                    }))
                  }
                >
                  <SelectTrigger
                    aria-label={tr("Выход по умолчанию")}
                    className="max-w-48 min-w-0 lg:min-w-32"
                  >
                    <SelectValue />
                  </SelectTrigger>
                  <SelectContent position="popper" align="start">
                    {defaultChoices.map((choice) => (
                      <SelectItem key={choice.value} value={choice.value}>
                        {choice.label}
                      </SelectItem>
                    ))}
                  </SelectContent>
                </Select>
              )
              async function reorderRules(source: string, target: string) {
                await withRoutingWrite("_order", async () => {
                  const state = await request(routingPath, tools.base)
                  const current = rows(object(state.policy ?? state).rules).map(
                    (rule) => str(rule.id)
                  )
                  const next = reorderRuleIds(current, source, target)
                  if (
                    !next ||
                    JSON.stringify(current) !==
                      JSON.stringify(rules.map((rule) => str(rule.id)))
                  )
                    throw new Error(
                      tr("Порядок правил изменился. Обновите данные.")
                    )
                  await write(
                    tools,
                    routingPath,
                    "PATCH",
                    { ruleOrder: next },
                    str(state.revision)
                  )
                })
              }
              return (
                <>
                  <SectionCard
                    icon={Network}
                    title={tr("Политика шлюза")}
                    description={tr("Правила проверяются сверху вниз.")}
                  >
                    <div className="grid gap-4 sm:grid-cols-2">
                      <div className="grid content-start gap-1">
                        <div className="flex min-w-0 items-center gap-1 text-sm font-medium">
                          <Switch
                            label={tr("Строгая маршрутизация")}
                            checked={policy.strict === true}
                            disabled={ruleChangesLocked}
                            onChange={(event) => {
                              const checked = event.currentTarget.checked
                              void saveRoutingRow("_strict", () => ({
                                strict: checked,
                              }))
                            }}
                          />
                          <SettingHint
                            label={tr("Строгая маршрутизация")}
                            text={tr(
                              "Блокирует IPv4- и IPv6-трафик, если есть доменные правила, а обработчик доменов недоступен."
                            )}
                          />
                        </div>
                      </div>
                      <div className="grid content-start gap-1">
                        <div className="flex min-w-0 items-center gap-1 text-sm font-medium">
                          <Switch
                            label={tr("Балансировать клиентов по выходам")}
                            checked={balancing}
                            disabled={
                              ruleChangesLocked ||
                              (!balancing && selectedExitCount < 2)
                            }
                            onChange={(event) => {
                              const checked = event.currentTarget.checked
                              void saveRoutingRow("_balance", (current) => {
                                const currentBalance = object(current.balance)
                                const skip = Array.isArray(currentBalance.skip)
                                  ? currentBalance.skip
                                  : []
                                if (
                                  checked &&
                                  enabledExits.filter(
                                    (exit) => !skip.includes(str(exit.id))
                                  ).length < 2
                                )
                                  throw new Error(
                                    tr(
                                      "Выберите минимум два включённых выхода для балансировки."
                                    )
                                  )
                                return {
                                  balance: {
                                    ...currentBalance,
                                    on: checked,
                                  },
                                }
                              })
                            }}
                          />
                          <SettingHint
                            label={tr("Балансировать клиентов по выходам")}
                            text={
                              enabledExits.length < 2
                                ? tr(
                                    "Для балансировки добавьте и включите минимум два выхода."
                                  )
                                : selectedExitCount < 2
                                  ? tr(
                                      "Выберите минимум два включённых выхода для балансировки."
                                    )
                                  : tr(
                                      "Клиенты распределяются между выбранными выходами."
                                    )
                            }
                          />
                        </div>
                        {enabledExits.length >= 2 && (
                          <fieldset className="mt-2 grid gap-2 ps-[3.25rem]">
                            <legend className="mb-1 text-xs font-medium">
                              {tr("Выходы в балансировке")}
                            </legend>
                            {enabledExits.map((exit) => {
                              const id = str(exit.id)
                              return (
                                <label
                                  key={id}
                                  className="flex min-w-0 items-center gap-2 text-xs"
                                >
                                  <Checkbox
                                    checked={!excludedExits.has(id)}
                                    disabled={
                                      ruleChangesLocked ||
                                      (balancing &&
                                        selectedExitCount <= 2 &&
                                        !excludedExits.has(id))
                                    }
                                    onCheckedChange={(checked) =>
                                      void saveRoutingRow(
                                        "_balance",
                                        (current) => {
                                          const currentBalance = object(
                                            current.balance
                                          )
                                          const skip = new Set(
                                            Array.isArray(currentBalance.skip)
                                              ? currentBalance.skip.map(String)
                                              : []
                                          )
                                          if (checked) skip.delete(id)
                                          else skip.add(id)
                                          if (
                                            currentBalance.on === true &&
                                            enabledExits.filter(
                                              (exit) => !skip.has(str(exit.id))
                                            ).length < 2
                                          )
                                            throw new Error(
                                              tr(
                                                "Выберите минимум два включённых выхода для балансировки."
                                              )
                                            )
                                          return {
                                            balance: {
                                              ...currentBalance,
                                              skip: [...skip],
                                            },
                                          }
                                        }
                                      )
                                    }
                                  />
                                  <span className="min-w-0 wrap-anywhere">
                                    {str(exit.name, id)}
                                  </span>
                                </label>
                              )
                            })}
                          </fieldset>
                        )}
                      </div>
                    </div>
                  </SectionCard>
                  <DataTable
                    results={{ total: numbered.length, filtered: !!search }}
                    entries={
                      !search
                        ? numbered
                        : numbered.filter((row) =>
                            matches(
                              row.comment,
                              row.name,
                              destinations(row).join(" "),
                              outbound(row)
                            )
                          )
                    }
                    inlineEditor={
                      draft && {
                        id: draft.id,
                        content: (
                          <EditorDialog
                            inline
                            key={draft.key}
                            spec={draft.spec}
                            close={() => setDraft(undefined)}
                          />
                        ),
                      }
                    }
                    endRow={defaultRule}
                    rowClassName={(row) =>
                      !ruleEnabled(row)
                        ? "bg-muted/30 [&>td:not(:last-child):not(:has(input[role=switch]))]:opacity-70"
                        : undefined
                    }
                    pageKey={query}
                    onReorder={
                      !search && rules.length > 1 ? reorderRules : undefined
                    }
                    reorderDisabled={ruleChangesLocked}
                    toolbar={
                      <>
                        {searchBox(tr("Правило, список или выход"))}
                        {search && rules.length > 1 && (
                          <span className="text-xs text-muted-foreground">
                            {tr("Очистите поиск, чтобы менять порядок правил.")}
                          </span>
                        )}
                        <div className={routingActions}>
                          <Button
                            disabled={ruleChangesLocked}
                            onClick={ruleEditor(inlineTools(), ruleResources)}
                          >
                            <Plus data-icon="inline-start" />{" "}
                            {tr("Добавить правило")}
                          </Button>
                          <Button
                            variant="outline"
                            onClick={verifyRouting(tools)}
                          >
                            {tr("Проверить маршрут")}
                          </Button>
                          <Button
                            variant="outline"
                            disabled={ruleChangesLocked}
                            onClick={countryPreset(tools, data.country_presets)}
                          >
                            {tr("Правила страны")}
                          </Button>
                        </div>
                      </>
                    }
                    empty={
                      search
                        ? tr("Правила не найдены")
                        : tr("Нет правил маршрутизации")
                    }
                    emptyHint={
                      search
                        ? tr("Измените запрос или очистите поиск.")
                        : tr(
                            "Добавьте правило для отдельных назначений или проверьте маршрут по умолчанию."
                          )
                    }
                    columns={[
                      {
                        label: "#",
                        className: "w-10 min-w-10 text-center tabular-nums",
                        render: (row) => (
                          <span className="text-muted-foreground">
                            {row === defaultRule ? (
                              <span aria-hidden="true">∗</span>
                            ) : (
                              String(row.priority)
                            )}
                          </span>
                        ),
                      },
                      {
                        label: tr("Правило"),
                        className: "w-full py-3.5",
                        render: (row) => {
                          if (row === defaultRule)
                            return (
                              <div className="grid justify-items-start gap-1">
                                <span className="font-semibold">
                                  {defaultRule.name}
                                </span>
                                <span className="text-xs text-muted-foreground">
                                  {tr("Если ни одно правило не подошло")}
                                </span>
                                {Array.isArray(totals) && (
                                  <span className="text-xs text-muted-foreground tabular-nums">
                                    {tr("За месяц")} ↓ {bytes(totals[1])} ↑{" "}
                                    {bytes(totals[0])}
                                  </span>
                                )}
                              </div>
                            )
                          const match = destinations(row)
                          const detail = match
                            .filter(
                              (label, index) => index > 0 || label !== row.name
                            )
                            .join(" · ")
                          return (
                            <div className="grid min-w-0 justify-items-start gap-1">
                              <Button
                                data-row-primary=""
                                variant="link"
                                className="h-auto max-w-full min-w-0 p-0 text-start text-sm font-semibold whitespace-normal"
                                disabled={ruleChangesLocked}
                                onClick={ruleEditor(inlineTools(str(row.id)), {
                                  ...ruleResources,
                                  ruleId: str(row.id),
                                })}
                              >
                                <TableText value={str(row.name)} fitColumn />
                              </Button>
                              {detail && (
                                <span className="max-w-full min-w-0 text-xs text-muted-foreground">
                                  <TableText value={detail} fitColumn />
                                </span>
                              )}
                            </div>
                          )
                        },
                      },
                      {
                        label: tr("Выход"),
                        className: "min-w-24 lg:min-w-36",
                        render: (row) =>
                          row === defaultRule ? (
                            defaultPicker
                          ) : (
                            <TableText value={outbound(row)} />
                          ),
                      },
                      {
                        label: tr("Состояние"),
                        className: "w-24 min-w-24 text-center",
                        render: (row) =>
                          row === defaultRule ? (
                            <span className="text-muted-foreground">—</span>
                          ) : (
                            <Switch
                              aria-label={tr(
                                "Активность правила «{0}»",
                                str(row.name)
                              )}
                              checked={ruleEnabled(row)}
                              disabled={ruleChangesLocked}
                              aria-busy={pendingRule === row.id || undefined}
                              onChange={(event) =>
                                void toggleRule(
                                  str(row.id),
                                  event.currentTarget.checked
                                )
                              }
                            />
                          ),
                      },
                    ]}
                    actions={(row) => [
                      {
                        label: tr("Редактировать"),
                        disabled: ruleChangesLocked,
                        act: ruleEditor(inlineTools(str(row.id)), {
                          ...ruleResources,
                          ruleId: str(row.id),
                        }),
                      },
                      {
                        label: tr("Проверить маршрут"),
                        act: verifyRouting(tools, row),
                      },
                      {
                        label: tr("Трафик по правилу"),
                        act: ruleTraffic(tools, row),
                      },
                      {
                        label: tr("Удалить"),
                        disabled: ruleChangesLocked,
                        danger: true,
                        act: () =>
                          tools.show({
                            title: tr("Удалить правило?"),
                            description: str(row.comment ?? row.name),
                            action: tr("Удалить"),
                            danger: true,
                            submit: async () => {
                              const state = await request(
                                routingPath,
                                tools.base
                              )
                              const next = rows(
                                object(state.policy ?? state).rules
                              ).filter((item) => item.id !== row.id)
                              await write(
                                tools,
                                routingPath,
                                "PATCH",
                                { rules: next },
                                str(state.revision),
                                tr("Правило удалено")
                              )
                            },
                          }),
                      },
                    ]}
                  />
                </>
              )
            }}
          </Resource>
        )
      }
    </RoutingSections>
  )
}

function RoutingSections({
  tools,
  children: renderSection,
}: {
  tools: PageTools
  children: (tab: string) => React.ReactNode
}) {
  const listTabs = routingSections.filter(([id]) =>
    ["lists", "catalog", "sources"].includes(id)
  )
  const inLists = listTabs.some(([id]) => id === tools.id)
  return (
    <PageSections
      tools={inLists ? { ...tools, id: "lists" } : tools}
      page="routing"
      label={tr("Маршрутизация")}
      sections={routingSections.filter(
        ([id]) => id !== "catalog" && id !== "sources"
      )}
    >
      {(tab) =>
        tab === "lists" ? (
          <>
            <div className="flex flex-wrap gap-1">
              {listTabs.map(([id, title]) => (
                <Button
                  key={id}
                  size="sm"
                  variant={tools.id === id ? "secondary" : "ghost"}
                  aria-pressed={tools.id === id}
                  onClick={() => tools.go("routing", id)}
                >
                  {title}
                </Button>
              ))}
            </div>
            {renderSection(tools.id)}
          </>
        ) : (
          renderSection(tab)
        )
      }
    </PageSections>
  )
}

function stringList(value: unknown): string[] {
  return Array.isArray(value)
    ? value.filter((item): item is string => typeof item === "string")
    : str(value)
        .split(/[\s,]+/)
        .filter(Boolean)
}

function addressAccess(tools: PageTools) {
  return asyncAction(async () => {
    const path = "server/protection"
    const state = await request(path, tools.base)
    if (state.nodeStale) throw new Error(tr("Проверьте состояние шлюза"))
    if (state.trial) {
      tools.go("server", "protection")
      return
    }
    const policy = object(state.policy)
    const ips = [
      ...new Set([
        ...stringList(state.detected),
        ...stringList(policy.DenyVPN),
        ...stringList(policy.DenyPanel),
      ]),
    ]
    const fields: FormField[] = []
    const values: RecordData = {}
    const services = ["DenyVPN", "DenyPanel"] as const
    for (const [i, ip] of ips.entries()) {
      for (const service of services) {
        const key = service + i
        fields.push({
          key,
          section: ip,
          label:
            service === "DenyVPN"
              ? "VPN · UDP " + state.port
              : tr("Панель") + " · TCP " + policy.PanelPort,
          type: "switch",
          disabled: service === "DenyPanel" && !policy.PanelPort,
        })
        values[key] = !stringList(policy[service]).includes(ip)
      }
    }
    tools.show({
      title: tr("Доступ по IP"),
      description: tr(
        "Отключите ненужные входы. Остальные правила защиты остаются в силе. Применение включит защиту на 120 секунд. Подтвердите изменения из другой сессии."
      ),
      fields,
      values,
      action: tr("Применить на 120 секунд"),
      submit: async (form) => {
        const next: RecordData = { ...policy, Enabled: true }
        for (const service of services) {
          next[service] = ips.filter((_, i) => form[service + i] === false)
        }
        if (
          services.every(
            (key) =>
              JSON.stringify(next[key]) ===
              JSON.stringify(stringList(policy[key]))
          )
        )
          return
        await request(path, tools.base, {
          method: "POST",
          data: {
            Action: "preview",
            Revision: state.revision,
            Token: state.token,
            Policy: next,
          },
        })
        tools.go("server", "protection")
      },
    })
  })
}

function serverEditor(
  tools: PageTools,
  section: "network" | "addresses" | "dns" = "network"
) {
  return asyncAction(async () => {
    const state = await request("server/configuration", tools.base)
    const data = object(state.configuration ?? state)
    const settings = {
      ...object(data.settings),
      ...object(data.server),
      ...data,
    }
    const detected = stringList(object(settings.addrs).detected)
    const sources = [
      ...new Set([...detected, ...stringList(settings.out_hosts)]),
    ]
    const choices = (ips: string[]) =>
      ips.map((value) => ({ value, label: value }))
    const primary = (ipv6: boolean) => [
      {
        value: "",
        label: ipv6
          ? tr("Как для основного маршрута")
          : tr("Системный маршрут"),
      },
      ...(ipv6 ? [{ value: "system", label: tr("Системный маршрут") }] : []),
      ...choices(
        sources.filter(
          (ip) =>
            ip.includes(":") === ipv6 ||
            ip === settings[ipv6 ? "out_main6" : "out_main"]
        )
      ),
    ]
    const fields: Record<string, FormField[]> = {
      network: [
        {
          key: "address",
          label: tr("Адрес интерфейса (CIDR)"),
          optional: true,
        },
        {
          key: "port",
          label: tr("Порт UDP"),
          type: "number",
          min: 1,
          max: 65535,
          optional: true,
        },
        { key: "public_host", label: tr("Публичный хост") },
        { key: "client_host", label: tr("Адрес для клиентских профилей") },
        { key: "client_keepalive", label: tr("Интервал keepalive, с") },
        {
          key: "allow_docker_clients",
          label: tr("Разрешить доступ к контейнерам"),
          type: "switch",
        },
        { key: "link_rx_mbps", label: tr("Канал приёма, Мбит/с") },
        { key: "link_tx_mbps", label: tr("Канал передачи, Мбит/с") },
        {
          key: "client_mtu",
          label: tr("MTU клиента"),
          type: "number",
          min: 576,
          max: 9000,
          optional: true,
        },
      ],
      addresses: [
        {
          key: "out_main",
          label: tr("Основной IPv4"),
          type: "select",
          options: primary(false),
        },
        {
          key: "out_main6",
          label: tr("Основной IPv6"),
          type: "select",
          options: primary(true),
        },
        {
          key: "client_host",
          label: tr("Адрес для клиентских профилей"),
          type: "select",
          options: [
            { value: "", label: tr("Публичный хост") },
            ...choices([
              ...new Set(
                [
                  ...detected,
                  ...stringList(settings.extra_hosts),
                  str(settings.client_host),
                ].filter(Boolean)
              ),
            ]),
          ],
        },
        ...(["out_hosts", "extra_hosts"] as const).flatMap(
          (key): FormField[] =>
            detected.length
              ? [
                  {
                    key: "detected_" + key,
                    type: "multiple",
                    label:
                      key === "out_hosts"
                        ? tr("Исходящие адреса")
                        : tr("Адреса для профилей"),
                    options: choices(detected),
                  },
                ]
              : []
        ),
        { key: "own_src", label: tr("Адрес системных запросов") },
        {
          key: "out_hosts",
          label: tr("Другие исходящие адреса"),
          type: "textarea",
        },
        {
          key: "extra_hosts",
          label: tr("Дополнительные входящие адреса"),
          type: "textarea",
        },
      ],
      dns: [
        {
          key: "client_dns",
          label: tr("DNS для клиентов"),
          help: tr("Разделяйте адреса пробелами или запятыми."),
        },
        {
          key: "panel_dns_enc",
          label: tr("Режим DNS"),
          type: "select",
          options: [
            { value: "doh", label: "DNS over HTTPS" },
            { value: "dot", label: "DNS over TLS" },
          ],
        },
        {
          key: "fallback_dns",
          label: tr("Резервные DNS-серверы"),
          type: "textarea",
        },
        {
          key: "dns_history_limit",
          label: tr("Максимум записей"),
          help: tr("При уменьшении лимита самые старые записи удаляются."),
          type: "number",
          min: 1,
          max: Number.MAX_SAFE_INTEGER,
          required: true,
        },
      ],
    }
    if (section === "network" && settings.subnet_locked === true) {
      fields.network = fields.network.filter((field) => field.key !== "address")
    }
    const values = Object.fromEntries(
      fields[section].map((field) => {
        if (section === "addresses" && field.key.startsWith("detected_"))
          return [
            field.key,
            stringList(settings[field.key.slice(9)]).filter((ip) =>
              detected.includes(ip)
            ),
          ]
        if (
          section === "addresses" &&
          ["out_hosts", "extra_hosts"].includes(field.key)
        )
          return [
            field.key,
            stringList(settings[field.key])
              .filter((ip) => !detected.includes(ip))
              .join("\n"),
          ]
        const value =
          field.key === "out_main" && settings[field.key] === "system"
            ? ""
            : settings[field.key]
        if (field.type === "switch") return [field.key, value === true]
        if (field.type === "number")
          return [field.key, value == null || value === "" ? "" : Number(value)]
        if (Array.isArray(value))
          return [
            field.key,
            value.join(field.type === "textarea" ? "\n" : ", "),
          ]
        return [
          field.key,
          value == null ? (field.options?.[0]?.value ?? "") : String(value),
        ]
      })
    )
    tools.show({
      stackedFields: section === "dns",
      title:
        section === "addresses"
          ? tr("Адреса шлюза")
          : section === "dns"
            ? tr("Расширенные настройки DNS")
            : tr("Настройки VPN-сервера"),
      description:
        section === "network" && settings.subnet_locked === true
          ? tr("Изменение подсети на этом шлюзе недоступно.")
          : undefined,
      fields: fields[section].map((field) => ({
        ...field,
        section:
          section === "network"
            ? ["port", "address", "public_host"].includes(field.key)
              ? tr("Подключение")
              : field.key.startsWith("link_")
                ? tr("Пропускная способность")
                : tr("Клиенты")
            : section === "dns"
              ? field.key.startsWith("dns_history_")
                ? tr("История DNS")
                : field.key.startsWith("fallback")
                  ? tr("Резервный DNS")
                  : tr("Основной DNS")
              : undefined,
      })),
      values,
      submit: async (submitted) => {
        if (section === "addresses") {
          for (const key of ["out_hosts", "extra_hosts"]) {
            const selected = stringList(submitted["detected_" + key])
            delete submitted["detected_" + key]
            const merged = [
              ...new Set([...selected, ...stringList(submitted[key])]),
            ]
            const previous = stringList(settings[key])
            if (
              previous.length === merged.length &&
              previous.every((ip) => merged.includes(ip))
            )
              delete submitted[key]
            else submitted[key] = merged
          }
          for (const key of ["out_main", "out_main6"]) {
            const ip = str(submitted[key])
            if (
              ip &&
              ip !== "system" &&
              !stringList(submitted.out_hosts ?? settings.out_hosts).includes(
                ip
              )
            )
              throw new Error(
                tr(
                  "Добавьте {0} в исходящие адреса или смените основной адрес.",
                  ip
                )
              )
          }
        }
        const changes = Object.fromEntries(
          Object.entries(submitted).filter(
            ([key, value]) => (value ?? "") !== (values[key] ?? "")
          )
        )
        if (!Object.keys(changes).length) {
          toast.info(tr("Нет изменений"))
          return
        }
        const revision = str(state.revision)
        const result = await request("server/configuration", tools.base, {
          method: "PATCH",
          data: { ...changes, confirm: false },
          revision,
        })
        if (Boolean(result.confirm) || result.need_confirm === true) {
          const impact = object(result.confirm)
          const changesByType = (
            [
              ["moved", tr("Перейдут на новый исходящий адрес")],
              ["removed", tr("Потеряют текущий исходящий адрес")],
              ["clients", tr("Потребуется обновить VPN-профиль")],
            ] as const
          ).flatMap(([key, label]) => {
            const values = Array.isArray(impact[key])
              ? impact[key].map(String)
              : []
            const remaining =
              (num(impact[key + "_n"]) ?? values.length) - values.length
            return values.length
              ? [
                  [
                    label,
                    values.join(", ") +
                      (remaining > 0 ? tr(" и ещё {0}", remaining) : ""),
                  ] as [string, string],
                ]
              : []
          })
          tools.show({
            title: tr("Применить изменения адресов?"),
            description: tr(
              "Проверьте, какие подключения затронет смена адресов."
            ),
            content: changesByType.length ? (
              <Details entries={changesByType} />
            ) : undefined,
            action: tr("Применить"),
            submit: async () => {
              await write(
                tools,
                "server/configuration",
                "PATCH",
                { ...changes, confirm: true },
                revision
              )
            },
          })
          return
        }
        tools.refresh()
        toast.success(tr("Настройки шлюза сохранены"))
      },
    })
  })
}

function simpleAction(
  tools: PageTools,
  title: string,
  path: string,
  method: string,
  fields?: FormField[],
  values?: RecordData,
  description?: string,
  feedback?: { action: string; success: string }
) {
  return () =>
    tools.show({
      title,
      action: feedback?.action ?? (fields ? tr("Сохранить") : tr("Выполнить")),
      description,
      fields,
      values,
      submit: async (data) => {
        await write(
          tools,
          path,
          method,
          fields ? data : undefined,
          undefined,
          feedback?.success
        )
      },
    })
}

const dnsCount = new Intl.NumberFormat(locale)
const dnsMilliseconds = new Intl.NumberFormat(locale, {
  maximumFractionDigits: 2,
})
const dnsTime = new Intl.DateTimeFormat(locale, {
  day: "numeric",
  month: "short",
  hourCycle,
  hour: "2-digit",
  minute: "2-digit",
  second: "2-digit",
})

function dnsDuration(value: unknown) {
  const ms = (num(value) ?? 0) / 1000
  return tr(
    "{0} мс",
    ms > 0 && ms < 0.01 ? "<0.01" : dnsMilliseconds.format(ms)
  )
}

function DNSHistory({
  tools,
  status,
}: {
  tools: PageTools
  status: RecordData
}) {
  const [search, setSearch] = useState("")
  const [cursors, setCursors] = useState<number[]>([])
  const before = cursors.at(-1)
  const query = new URLSearchParams()
  if (search.trim()) query.set("q", search.trim())
  if (before) query.set("before", String(before))
  const path = "server/dns/history" + (query.size ? "?" + query : "")
  const history = useResource(
    path,
    tools.base,
    tools.revision,
    before ? 0 : 10_000,
    {
      search: search.trim(),
    }
  )
  const liveEntries = [
    [tr("DNS-запросы"), status.queries],
    [tr("Из кэша"), status.cached],
    [tr("Заблокировано"), status.refused],
    [tr("Ошибки DNS-прокси"), status.errors],
  ] as const

  return (
    <>
      {num(status.queries) !== undefined && (
        <SectionCard
          icon={Activity}
          title={tr("Статистика DNS")}
          description={tr("С начала работы DNS-прокси.")}
        >
          <FactGrid
            entries={liveEntries.map(([label, count]) => [
              label,
              dnsCount.format(num(count) ?? 0),
            ])}
          />
        </SectionCard>
      )}
      <SectionCard
        icon={Clock}
        title={tr("История DNS")}
        description={
          history.data &&
          tr(
            "Хранятся последние {0} запросов к DNS-прокси на этом шлюзе.",
            dnsCount.format(num(history.data.capacity) ?? 0)
          )
        }
      >
        <div className="flex flex-wrap items-center gap-2">
          <SearchBox
            value={search}
            onChange={(value) => {
              setSearch(value)
              setCursors([])
            }}
            placeholder={tr("Поиск по домену или IP клиента")}
            maxLength={255}
          />
        </div>
        <Resource source={history} retry={tools.refresh}>
          {(data) => {
            const stats = object(data.stats)
            const total = num(stats.total) ?? 0
            const next = num(data.next_before)
            return (
              <>
                {data.enabled !== true && (
                  <p className="text-sm text-muted-foreground">
                    {tr(
                      "Запись отключена. Включите её в настройках DNS. Сохранённые запросы остаются доступны."
                    )}
                  </p>
                )}
                {data.enabled === true && status.state !== "on" && (
                  <p className="text-sm text-muted-foreground">
                    {tr("Запись начнётся, когда заработает DNS через Netaro.")}
                  </p>
                )}
                {total > 0 && (
                  <FactGrid
                    entries={[
                      [tr("В журнале"), dnsCount.format(total)],
                      [tr("Из кэша"), dnsCount.format(num(stats.cached) ?? 0)],
                      [
                        tr("Заблокировано"),
                        dnsCount.format(num(stats.blocked) ?? 0),
                      ],
                      ["NXDOMAIN", dnsCount.format(num(stats.nxdomain) ?? 0)],
                      [tr("Ошибки"), dnsCount.format(num(stats.failures) ?? 0)],
                      [tr("Среднее время ответа"), dnsDuration(stats.mean_us)],
                    ]}
                  />
                )}
                <DataTable
                  entries={rows(data.items)}
                  rowKey={(row) => String(row.id)}
                  empty={
                    search.trim()
                      ? tr("Запросы не найдены")
                      : tr("История запросов пока пуста")
                  }
                  columns={[
                    {
                      label: tr("Время"),
                      render: (row) => dnsTime.format(num(row.at_ms) ?? 0),
                    },
                    {
                      label: tr("Домен"),
                      className: "whitespace-normal",
                      render: (row) => (
                        <code className="wrap-anywhere">{str(row.domain)}</code>
                      ),
                    },
                    {
                      label: tr("Клиент"),
                      render: (row) => <code>{str(row.client)}</code>,
                    },
                    {
                      label: tr("Тип"),
                      render: (row) =>
                        `${str(row.type)} · ${str(row.transport)}`,
                    },
                    {
                      label: tr("Ответ DNS"),
                      render: (row) => (
                        <div className="flex flex-wrap items-center gap-1">
                          <code>{str(row.response)}</code>
                          {row.blocked === true && (
                            <Badge variant="outline">
                              {tr("Заблокировано")}
                            </Badge>
                          )}
                          {row.cached === true && (
                            <Badge variant="outline">{tr("Из кэша")}</Badge>
                          )}
                        </div>
                      ),
                    },
                    {
                      label: tr("Задержка"),
                      render: (row) => dnsDuration(row.duration_us),
                    },
                  ]}
                  footer={
                    before || next ? (
                      <Pager
                        count={undefined}
                        previous={
                          before
                            ? () => setCursors((pages) => pages.slice(0, -1))
                            : undefined
                        }
                        next={
                          next
                            ? () => setCursors((pages) => [...pages, next])
                            : undefined
                        }
                      />
                    ) : undefined
                  }
                />
              </>
            )
          }}
        </Resource>
      </SectionCard>
    </>
  )
}

function DNSSettings({
  tools,
  server,
  pending,
  hasDomainRules,
}: {
  tools: PageTools
  server: RecordData
  pending: boolean
  hasDomainRules: boolean
}) {
  const [saving, setSaving] = useState<string>()
  const revision = str(server.revision)
  const canLimitInterception = server.panel_dns === true && hasDomainRules
  const interceptionHelp = canLimitInterception
    ? tr(
        "В разделе «Маршрутизация → Правила» можно, например, назначить отдельный выход для YouTube. Если включить ограничение, после обучения шлюз проверяет имя сайта только для IPv4- и IPv6-адресов, которые узнал через DNS Netaro. Для остальных адресов действуют IP-правила и маршрут по умолчанию."
      )
    : server.panel_dns === true
      ? tr("Включите хотя бы одно правило маршрутизации со списком доменов.")
      : hasDomainRules
        ? tr(
            "Включите «DNS через Netaro», чтобы шлюз мог узнавать IP-адреса сайтов."
          )
        : tr(
            "Включите «DNS через Netaro» и хотя бы одно правило маршрутизации со списком доменов."
          )
  const controls = [
    ["panel_dns", tr("DNS через Netaro")],
    ["fallback_dns_on", tr("Использовать резервный DNS")],
    ["dom_filter", tr("Ограничить перехват по DNS")],
    ["dns_history_enabled", tr("Записывать историю DNS")],
  ] as const

  async function save(key: (typeof controls)[number][0], checked: boolean) {
    if (saving || pending || !revision) return
    setSaving(key)
    try {
      await write(
        tools,
        "server/configuration",
        "PATCH",
        { [key]: checked },
        revision
      )
    } catch (error) {
      toast.error(message(error))
      tools.refresh()
    } finally {
      setSaving(undefined)
    }
  }

  return (
    <SectionCard
      icon={Globe2}
      title={tr("DNS для клиентов")}
      description={tr("Резолверы, которые получают VPN-клиенты.")}
      action={
        <Button variant="outline" onClick={serverEditor(tools, "dns")}>
          {tr("Расширенные настройки DNS")}
        </Button>
      }
    >
      <FactGrid
        entries={[
          [
            tr("DNS-серверы"),
            Array.isArray(server.client_dns)
              ? server.client_dns.join(", ") || "—"
              : str(server.client_dns, "—"),
          ],
        ]}
      />
      <div className="grid gap-x-6 gap-y-2 border-t pt-3 sm:grid-cols-2">
        {controls.map(([key, label]) => {
          const limitsInterception = key === "dom_filter"
          const unavailable = limitsInterception && !canLimitInterception
          return (
            <div key={key} className="flex min-w-0 items-center gap-1">
              <Switch
                label={label}
                checked={server[key] === true && !unavailable}
                disabled={
                  Boolean(saving) || pending || !revision || unavailable
                }
                aria-busy={saving === key || undefined}
                onChange={(event) =>
                  void save(key, event.currentTarget.checked)
                }
              />
              {limitsInterception && (
                <SettingHint label={label} text={interceptionHelp} />
              )}
            </div>
          )
        })}
      </div>
    </SectionCard>
  )
}

function ExitHealthSettings({
  tools,
  configuration,
}: {
  tools: PageTools
  configuration: RecordData
}) {
  const revision = str(configuration.revision)
  const defaults = object(configuration.exit_health_defaults)
  const interval = num(configuration.exit_check_interval) || 0
  const threshold = num(configuration.exit_failure_threshold) || 0
  const defaultInterval = num(defaults.exit_check_interval) || 60
  const defaultThreshold = num(defaults.exit_failure_threshold)
  const title = tr("Проверка доступности выходов")
  const intervalLabel = tr("Интервал проверок, с")
  const thresholdLabel = tr("Ошибок подряд до переключения")
  const thresholdFallback = defaultThreshold
    ? String(defaultThreshold)
    : tr("3 для туннелей, 2 для SOCKS5")

  function edit() {
    tools.show({
      title,
      description: tr(
        "Настройки действуют на выбранном шлюзе. Пустое поле возвращает значение из конфигурации шлюза."
      ),
      action: tr("Сохранить"),
      fields: [
        {
          key: "exit_check_interval",
          label: intervalLabel,
          type: "number",
          min: 1,
          max: 9_223_372_036,
          step: 1,
          empty: 0,
          placeholder: String(defaultInterval),
        },
        {
          key: "exit_failure_threshold",
          label: thresholdLabel,
          type: "number",
          min: 1,
          max: Number.MAX_SAFE_INTEGER,
          step: 1,
          empty: 0,
          placeholder: thresholdFallback,
        },
      ],
      values: {
        exit_check_interval: interval || "",
        exit_failure_threshold: threshold || "",
      },
      submit: async (values) => {
        await write(tools, "server/configuration", "PATCH", values, revision)
      },
    })
  }

  return (
    <SectionCard
      icon={Activity}
      title={title}
      action={
        <Button
          variant="outline"
          disabled={!revision || configuration.nodeStale === true}
          onClick={edit}
        >
          {tr("Настроить проверки")}
        </Button>
      }
    >
      <FactGrid
        entries={[
          [intervalLabel, interval || defaultInterval],
          [thresholdLabel, threshold || thresholdFallback],
        ]}
      />
    </SectionCard>
  )
}

function outboundAddress(value: unknown, fallback: string) {
  const source = str(value)
  if (!source) return fallback
  if (source === "system") return tr("Системный маршрут")
  return <code>{source}</code>
}

function AddressFact({
  label,
  value,
  copy,
}: {
  label: string
  value: ReactNode
  copy?: string
}) {
  return (
    <div className="grid min-w-0 gap-1">
      <dt className="text-xs text-muted-foreground">{label}</dt>
      <dd className="flex min-w-0 flex-wrap items-center gap-x-3 gap-y-1 text-sm font-medium">
        <span className="min-w-0 wrap-anywhere">{value}</span>
        {copy && <CopyButton className="h-6" value={copy} />}
      </dd>
    </div>
  )
}

function ServerInterface({
  tools,
  server,
  data,
}: {
  tools: PageTools
  server: RecordData
  data: RecordData
}) {
  const configured = server.exists === true
  const target = object(data.target)
  const port = num(server.port) ?? str(server.port)
  const version = str(server.version)
  const protocol = version
    ? `AmneziaWG ${version}`
    : str(server.protocol) || "AmneziaWG"
  const keepalive =
    str(server.client_keepalive).trim() || str(server.keepalive_auto)
  const publicHost = str(server.public_host)
  const host = str(server.client_host) || publicHost
  const endpoint =
    configured && host && port
      ? `${host.includes(":") && !host.startsWith("[") ? "[" + host + "]" : host}:${port}`
      : ""
  const detected = stringList(object(server.addrs).detected)

  return (
    <>
      <Card className="min-w-0 gap-4">
        <CardHeader className="flex flex-wrap items-center gap-3">
          <div className="flex size-10 shrink-0 items-center justify-center rounded-lg bg-muted">
            <Server className="size-5" aria-hidden="true" />
          </div>
          <div className="grid min-w-0 flex-1 gap-1">
            <div className="flex flex-wrap items-center gap-2">
              <h2 className="font-mono text-base font-semibold wrap-anywhere">
                {str(server.iface ?? target.iface) || tr("VPN-сервер")}
              </h2>
              <Status value={data.phase ?? target.phase} />
            </div>
            <CardDescription>
              {server.can_init === true
                ? tr("Для запуска задайте подсеть и порт.")
                : protocol}
            </CardDescription>
          </div>
          {configured && (
            <Button onClick={serverEditor(tools)}>
              <Settings2 data-icon="inline-start" />
              {tr("Настроить")}
            </Button>
          )}
          {server.can_init === true && (
            <Button
              onClick={simpleAction(
                tools,
                tr("Инициализировать сервер"),
                "server/initializations",
                "POST",
                [
                  {
                    key: "subnet",
                    label: tr("Подсеть (CIDR)"),
                    required: true,
                  },
                  {
                    key: "port",
                    label: tr("Порт UDP"),
                    type: "number",
                    min: 1,
                    max: 65535,
                    required: true,
                  },
                ],
                { subnet: "10.8.0.0/24", port: 51820 }
              )}
            >
              {tr("Инициализировать")}
            </Button>
          )}
        </CardHeader>
        <CardContent className="grid min-w-0 gap-4">
          {configured && (
            <div className="rounded-lg bg-muted/50 p-3">
              <FactGrid
                entries={[
                  [
                    tr("Подсеть"),
                    <code>{str(server.subnet ?? server.address) || "—"}</code>,
                  ],
                  [tr("Порт UDP"), <code>{port || "—"}</code>],
                  [
                    tr("MTU клиента"),
                    <code>{num(server.client_mtu) ?? "—"}</code>,
                  ],
                  [
                    "Keepalive",
                    /^(off|0)$/i.test(keepalive)
                      ? tr("Выключено")
                      : keepalive
                        ? tr("{0} с", keepalive)
                        : "—",
                  ],
                ]}
              />
            </div>
          )}
          <div className="flex flex-wrap items-center gap-2 max-sm:*:w-full">
            {configured && (
              <>
                <Button variant="outline" onClick={serverMasking(tools)}>
                  {tr("Параметры AmneziaWG")}
                </Button>
                <Button variant="outline" onClick={serverMasking(tools, true)}>
                  <Dices data-icon="inline-start" />
                  {tr("Сгенерировать параметры")}
                </Button>
              </>
            )}
            <div className="flex min-w-0 flex-wrap items-center gap-2 max-sm:*:w-full sm:ms-auto">
              <MaintenanceActions
                key={tools.base}
                tools={tools}
                kind="server/restarts"
                allowStart={configured}
              />
            </div>
          </div>
        </CardContent>
      </Card>
      <SectionCard
        icon={Network}
        title={tr("Входящие и исходящие адреса")}
        action={
          <Button variant="outline" onClick={serverEditor(tools, "addresses")}>
            {tr("Настроить адреса")}
          </Button>
        }
      >
        <div className="grid min-w-0 gap-4 md:grid-cols-2 md:gap-6">
          <div className="grid min-w-0 content-start gap-3">
            <h3 className="flex items-center gap-2 text-sm font-medium">
              <ArrowDownLeft
                className="size-4 text-sky-600 dark:text-sky-400"
                aria-hidden="true"
              />
              {tr("Входящие подключения")}
            </h3>
            <dl className="grid min-w-0 gap-3">
              <AddressFact
                label={tr("Публичный хост")}
                value={<code>{publicHost || "—"}</code>}
              />
              <AddressFact
                label={tr("Адрес для клиентских профилей")}
                value={<code>{endpoint || "—"}</code>}
                copy={endpoint}
              />
            </dl>
          </div>
          <div className="grid min-w-0 content-start gap-3 border-t pt-4 md:border-s md:border-t-0 md:ps-6 md:pt-0">
            <h3 className="flex items-center gap-2 text-sm font-medium">
              <ArrowUpRight
                className="size-4 text-emerald-600 dark:text-emerald-400"
                aria-hidden="true"
              />
              {tr("Исходящие адреса")}
            </h3>
            <dl className="grid min-w-0 gap-3">
              <AddressFact
                label={tr("Основной IPv4")}
                value={outboundAddress(
                  server.out_main,
                  tr("Системный маршрут")
                )}
              />
              <AddressFact
                label={tr("Основной IPv6")}
                value={outboundAddress(
                  server.out_main6,
                  tr("Как для основного маршрута")
                )}
              />
            </dl>
          </div>
        </div>
        <div className="flex flex-wrap items-center justify-between gap-3 border-t pt-3">
          {detected.length > 0 && (
            <div className="flex min-w-0 flex-wrap items-center gap-2">
              <span className="text-xs text-muted-foreground">
                {tr("Адреса сервера")}
              </span>
              {detected.map((ip) => (
                <code
                  key={ip}
                  className="min-w-0 rounded-md bg-muted px-2 py-1 text-xs wrap-anywhere"
                >
                  {ip}
                </code>
              ))}
            </div>
          )}
          <Button
            variant="link"
            className="px-0"
            onClick={() => tools.go("routing", "addresses")}
          >
            {tr("Назначения адресов")}
            <ArrowRight data-icon="inline-end" />
          </Button>
        </div>
      </SectionCard>
    </>
  )
}

export function ServerPage(tools: PageTools) {
  const sshJournal = tools.id === "security-log-ssh"
  const resource = useResource(
    "views/server",
    tools.base,
    tools.revision,
    20_000
  )
  const configuration = useResource(
    "server/configuration",
    tools.base,
    tools.revision
  )
  return (
    <Resource source={resource} retry={tools.refresh}>
      {(data) => {
        if (tools.id !== "engine" && !configuration.data) {
          return configuration.error ? (
            <Notice error={configuration.error} retry={tools.refresh} />
          ) : (
            <Loading />
          )
        }
        const server = configuration.data ?? {}
        const shaping = object(object(data.settings).shaping)
        const engine = object(data.awg_engine)
        const system = object(data.system)
        const memory = memoryUsage(system.mem)
        const configured = server.exists === true
        return (
          <>
            {configuration.error && (
              <Notice error={configuration.error} retry={tools.refresh} />
            )}
            {engine.notice === "lost" &&
              engine.server === "go" &&
              object(engine.module).loaded === false && (
                <Notice
                  error={tr(
                    "Модуль ядра AmneziaWG недоступен. VPN автоматически запустился на AmneziaWG Go."
                  )}
                />
              )}
            {engine.notice === "disabled" && engine.server === "go" && (
              <Notice
                error={tr(
                  "VPN не запустился на модуле ядра. Шлюз автоматически переключился на AmneziaWG Go."
                )}
              />
            )}
            <PageSections
              tools={sshJournal ? { ...tools, id: "security-log" } : tools}
              page="server"
              label={tr("Настройки VPN-сервера")}
              sections={[
                ["network", tr("Интерфейс")],
                ["dns", "DNS"],
                ["engine", tr("Движок и ресурсы")],
                ["protection", tr("Защита сервера")],
                ["security-log", tr("Журнал безопасности")],
              ]}
            >
              {(section) =>
                section === "security-log" ? (
                  <SecurityJournal
                    key={tools.base + tools.id}
                    tools={tools}
                    sshOnly={sshJournal}
                  />
                ) : section === "protection" ? (
                  <Protection key={tools.base} tools={tools} />
                ) : section === "dns" ? (
                  <>
                    <DNSSettings
                      key={tools.base}
                      tools={tools}
                      server={server}
                      pending={configuration.pending}
                      hasDomainRules={data.has_domain_rules === true}
                    />
                    <DNSHistory
                      key={tools.base}
                      tools={tools}
                      status={object(data.server_dns)}
                    />
                  </>
                ) : section === "engine" ? (
                  <>
                    <EnginePanel
                      key={tools.base}
                      tools={tools}
                      engine={engine}
                      configured={configured}
                      stale={!!resource.error || data.nodeStale === true}
                    />
                    {configured &&
                      typeof server.exit_check_interval === "number" &&
                      typeof server.exit_failure_threshold === "number" && (
                        <ExitHealthSettings
                          key={tools.base}
                          tools={tools}
                          configuration={server}
                        />
                      )}
                    <SectionCard
                      icon={Activity}
                      title={tr("Ресурсы")}
                      description={tr("Состояние выбранного шлюза")}
                      action={
                        <Button
                          variant="outline"
                          onClick={simpleAction(
                            tools,
                            tr("Ограничение скорости"),
                            "server/shaping",
                            "PATCH",
                            [
                              {
                                key: "up",
                                label: tr("Передача, Мбит/с"),
                                help: tr("Пустое поле снимает ограничение."),
                              },
                              { key: "down", label: tr("Приём, Мбит/с") },
                            ],
                            shaping,
                            undefined,
                            {
                              action: tr("Сохранить"),
                              success: tr("Лимиты скорости сохранены"),
                            }
                          )}
                        >
                          {tr("Лимиты скорости")}
                        </Button>
                      }
                    >
                      <FactGrid
                        entries={[
                          [tr("Процессор"), usagePercent(system.cpu)],
                          [
                            tr("Память"),
                            memory
                              ? `${bytes(memory.used)} / ${bytes(memory.total)} (${memory.percent})`
                              : "—",
                          ],
                          [
                            tr("Ограничение приёма"),
                            num(shaping.down)
                              ? tr("{0} Мбит/с", shaping.down)
                              : tr("Без ограничения"),
                          ],
                          [
                            tr("Ограничение передачи"),
                            num(shaping.up)
                              ? tr("{0} Мбит/с", shaping.up)
                              : tr("Без ограничения"),
                          ],
                        ]}
                      />
                    </SectionCard>
                  </>
                ) : (
                  <ServerInterface tools={tools} server={server} data={data} />
                )
              }
            </PageSections>
          </>
        )
      }}
    </Resource>
  )
}

function profileState(profile: RecordData) {
  if (profile.status === "revoked") return tr("Шлюз подтвердил отзыв")
  if (profile.status === "revocation_failed") return tr("Отзыв не подтверждён")
  if (profile.status === "replacing") return tr("Ожидает перевыпуска")
  if (profile.revoked === true) return tr("Отзыв запрошен")
  if (profile.status === "failed") return tr("Не удалось выпустить")
  if (profile.ready === false) return tr("Создаётся")
  return ""
}

function DeviceProfileStatus({
  tools,
  profile,
  prefix,
  device,
}: {
  tools: PageTools
  profile: RecordData
  prefix: string
  device: RecordData
}) {
  const id = str(profile.clientId)
  const replaceClientId = id || str(profile.replaceClientId)
  const base = nodeBasePath(profile.node)
  const name = str(profile.name ?? profile.node)
  const client = useResource(
    id ? "clients/" + segment(id) : null,
    base,
    tools.revision,
    8_000
  )
  const label = profileState(profile) || tr("Готов")
  return (
    <div className="space-y-2 border-b pb-3 last:border-0">
      <Details
        entries={[
          [tr("Шлюз"), name],
          [tr("Состояние"), label],
          ...(id
            ? [
                [
                  tr("Последнее рукопожатие"),
                  dateTime(object(client.data?.live).handshake),
                ] as [string, string],
              ]
            : []),
          ...(num(client.data?.observedAt) &&
          client.data?.nodeStale !== true &&
          !client.error
            ? [
                [tr("Снимок шлюза"), dateTime(client.data?.observedAt)] as [
                  string,
                  string,
                ],
              ]
            : []),
          ...(client.data?.nodeStale === true || client.error
            ? [
                [tr("Данные шлюза"), tr("Живые данные недоступны")] as [
                  string,
                  string,
                ],
              ]
            : []),
        ]}
      />
      {replaceClientId && (
        <div className="flex flex-wrap gap-2">
          {id && (
            <Button
              size="sm"
              variant="outline"
              onClick={clientProfile(
                { ...tools, base, gatewayName: name },
                { id, name: device.name }
              )}
            >
              {tr("Конфигурация и QR")}
            </Button>
          )}
          <Button
            size="sm"
            variant="outline"
            onClick={() =>
              tools.show({
                title: tr("Перевыпустить VPN-профиль?"),
                description: tr(
                  "Шлюз сначала отзовёт прежний ключ, затем выдаст новый профиль."
                ),
                action: tr("Перевыпустить"),
                danger: true,
                submit: async () => {
                  await write(
                    tools,
                    prefix + "/profile-grants",
                    "POST",
                    {
                      device: device.id,
                      node: profile.node,
                      replaceClientId,
                    },
                    undefined,
                    tr("Перевыпуск запрошен")
                  )
                },
              })
            }
          >
            {tr("Перевыпустить")}
          </Button>
        </div>
      )}
    </div>
  )
}

function DeviceProfiles({
  tools,
  prefix,
  device,
}: {
  tools: PageTools
  prefix: string
  device: RecordData
}) {
  const resource = useResource(prefix, tools.base, tools.revision, 3000)
  const current = rows(resource.data?.devices).find(
    (row) => row.id === device.id
  )
  const profiles = rows((current ?? device).profiles)
  return (
    <>
      {resource.error && <Notice error={resource.error} />}
      {profiles.length ? (
        <div className="space-y-3">
          {profiles.map((profile) => (
            <DeviceProfileStatus
              key={str(profile.node)}
              tools={tools}
              profile={profile}
              prefix={prefix}
              device={current ?? device}
            />
          ))}
        </div>
      ) : (
        <p>{tr("У этого устройства пока нет VPN-профилей.")}</p>
      )}
    </>
  )
}

function shareDeviceProfiles(
  tools: PageTools,
  path: string,
  device: RecordData
) {
  return () =>
    tools.show({
      title: tr("Выпустить ссылку на профили?"),
      description: tr("Устройство: {0}", str(device.name)),
      content: (
        <div className="flex flex-col gap-3 text-sm">
          <p>
            {tr(
              "Ссылка откроет страницу с готовыми VPN-профилями этого устройства по шлюзам."
            )}
          </p>
          <p className="text-muted-foreground">
            {tr(
              "В течение 24 часов любой, у кого есть ссылка, сможет скачать файлы без входа. Истечение срока ссылки не отзывает скачанные профили."
            )}
          </p>
        </div>
      ),
      action: tr("Выпустить ссылку"),
      submit: async () => {
        const result = await write(
          tools,
          path + "/profile-links",
          "POST",
          { device: device.id },
          undefined,
          tr("Ссылка выпущена")
        )
        const url = str(result.url)
        tools.show({
          title: tr("Ссылка на профили"),
          description: tr("Устройство: {0}", str(device.name)),
          content: (
            <div className="flex min-w-0 flex-col gap-3 text-sm">
              <div className="flex items-center gap-2">
                <Clock
                  className="size-4 text-muted-foreground"
                  aria-hidden="true"
                />
                {tr("Действует до")}{" "}
                <time
                  className="font-medium tabular-nums"
                  dateTime={str(result.expiresAt)}
                >
                  {dateTime(result.expiresAt)}
                </time>
              </div>
              <Input
                readOnly
                value={url}
                aria-label={tr("Ссылка на профили")}
                className="font-mono text-xs md:text-xs"
                onFocus={(event) => event.currentTarget.select()}
              />
              <p className="text-muted-foreground">
                {tr(
                  "Любой, у кого есть ссылка, может скачать профили без входа. Отправьте её только владельцу устройства."
                )}
              </p>
            </div>
          ),
          footerActions: (
            <>
              <Button asChild variant="outline">
                <a href={url} target="_blank" rel="noopener noreferrer">
                  <ExternalLink data-icon="inline-start" />
                  {tr("Открыть")}
                </a>
              </Button>
              <CopyButton primary value={url} label={tr("Копировать ссылку")} />
            </>
          ),
        })
      },
    })
}

function ProfileGrantResult({
  base,
  operation,
  share,
  retry,
}: {
  base: string
  operation: string
  share: () => void
  retry: () => void
}) {
  const result = useResource("operations/" + segment(operation), base, 0, 2_000)
  return (
    <Resource source={result}>
      {(data) => (
        <>
          <Details
            entries={[
              [tr("Состояние"), <Status operation value={data.state} />],
            ]}
          />
          {data.state === "succeeded" ? (
            <Button className="self-start" onClick={share}>
              {tr("Выпустить ссылку")}
            </Button>
          ) : data.state === "failed" || data.state === "unknown" ? (
            <>
              <Notice
                error={
                  data.code
                    ? translate(str(data.code), object(data.params))
                    : tr("Выпуск профиля не подтверждён.")
                }
              />
              <Button className="self-start" variant="outline" onClick={retry}>
                {tr("Повторить выпуск")}
              </Button>
            </>
          ) : (
            <p className="text-sm text-muted-foreground">
              {tr(
                "Шлюз готовит профиль. Ссылка станет доступна после выпуска."
              )}
            </p>
          )}
        </>
      )}
    </Resource>
  )
}

function grantDeviceProfile(
  tools: PageTools,
  path: string,
  device: RecordData,
  selected?: string
) {
  return () => {
    const gateways = tools.routers.map((node) => ({
      value: str(node.id),
      label: str(node.name, str(node.id)),
    }))
    tools.show({
      title: tr("Выдать VPN-профиль"),
      description: str(device.name),
      values: {
        node: selected ?? (gateways.length === 1 ? gateways[0].value : ""),
      },
      fields: [
        {
          key: "node",
          label: tr("Шлюз"),
          required: true,
          type: "select",
          options: [{ value: "", label: tr("Выберите шлюз") }, ...gateways],
        },
      ],
      submit: async (values) => {
        const result = await write(
          tools,
          path + "/profile-grants",
          "POST",
          { ...values, device: device.id },
          undefined,
          tr("Выпуск профиля запрошен")
        )
        const operation = str(result.operationId)
        const node = str(values.node)
        if (operation) {
          tools.show({
            title: tr("Выпуск VPN-профиля"),
            description: [
              str(device.name),
              gateways.find((item) => item.value === node)?.label,
            ]
              .filter(Boolean)
              .join(" · "),
            content: (
              <ProfileGrantResult
                base={nodeBasePath(node)}
                operation={operation}
                share={shareDeviceProfiles(tools, path, device)}
                retry={grantDeviceProfile(tools, path, device, node)}
              />
            ),
          })
        }
      },
    })
  }
}

function userProfileCount(row: RecordData) {
  return (
    num(row.profileCount) ??
    rows(row.devices).reduce(
      (count, device) =>
        count +
        rows(device.profiles).filter((profile) => profile.revoked !== true)
          .length,
      0
    )
  )
}

export function UsersPage(tools: PageTools) {
  const [query, setQuery] = useState("")
  const root = { ...tools, base: sessionBase }
  const users = useResource(
    "cluster/users" + (tools.id ? "/" + segment(tools.id) : ""),
    sessionBase,
    tools.revision,
    tools.id ? 8_000 : 0
  )
  return (
    <Resource source={users} retry={tools.refresh}>
      {(data) => {
        if (!tools.id)
          return (
            <DataTable
              results={{
                total: rows(data.items).length,
                filtered: !!query.trim(),
              }}
              entries={rows(data.items).filter((row) =>
                str(row.name).toLowerCase().includes(query.trim().toLowerCase())
              )}
              pageKey={query}
              toolbar={
                <SearchBox
                  value={query}
                  onChange={setQuery}
                  placeholder={tr("Поиск пользователя")}
                />
              }
              emptyHint={
                query.trim()
                  ? tr("Измените запрос или очистите поиск.")
                  : tr(
                      "Добавьте пользователя, затем укажите его устройства и выдайте им VPN-профили."
                    )
              }
              empty={
                query.trim()
                  ? tr("Пользователи не найдены")
                  : tr("Пользователи ещё не добавлены")
              }
              columns={[
                {
                  label: tr("Пользователь"),
                  render: (row) => (
                    <Button
                      data-row-primary=""
                      variant="ghost"
                      size="sm"
                      className="h-auto justify-start px-0 text-start whitespace-normal"
                      onClick={() => tools.go("users", str(row.id))}
                    >
                      <span className="flex min-w-0 flex-col gap-0.5">
                        <TableText value={str(row.name)} />
                        <span className="text-xs text-muted-foreground sm:hidden">
                          {tr("Устройств:")}{" "}
                          {num(row.deviceCount) ?? rows(row.devices).length}{" "}
                          {tr("· профилей:")} {userProfileCount(row)}
                        </span>
                      </span>
                    </Button>
                  ),
                },
                {
                  label: tr("Устройства"),
                  className: "hidden sm:table-cell",
                  render: (row) =>
                    num(row.deviceCount) ?? rows(row.devices).length,
                },
                {
                  label: tr("VPN-профили"),
                  className: "hidden sm:table-cell",
                  render: userProfileCount,
                },
              ]}
            />
          )
        const prefix = "cluster/users/" + segment(tools.id)
        return (
          <>
            <Button
              className="self-start"
              variant="ghost"
              onClick={() => tools.go("users")}
            >
              {tr("← Все пользователи")}
            </Button>
            <SectionCard
              icon={Users}
              title={str(data.name)}
              description={tr(
                "Устройств: {0} · VPN-профилей: {1}",
                rows(data.devices).length,
                userProfileCount(data)
              )}
              action={
                <Button
                  onClick={() =>
                    tools.show({
                      title: tr("Добавить устройство"),
                      description: tr("Владелец: {0}", str(data.name)),
                      fields: [
                        { ...nameField, label: tr("Название устройства") },
                      ],
                      action: tr("Добавить устройство"),
                      submit: async (values) => {
                        const created = await write(
                          root,
                          prefix + "/devices",
                          "POST",
                          values,
                          undefined,
                          tr("Устройство добавлено")
                        )
                        if (created.id && tools.routers.length) {
                          grantDeviceProfile(root, prefix, {
                            id: created.id,
                            name: values.name,
                          })()
                        }
                      },
                    })
                  }
                >
                  <Plus data-icon="inline-start" /> {tr("Добавить устройство")}
                </Button>
              }
            />
            {!tools.routers.length && tools.ready && (
              <div className="flex flex-wrap items-center gap-2">
                <span className="text-sm text-muted-foreground">
                  {tr("Для выдачи профиля подключите шлюз.")}
                </span>
                <Button variant="outline" onClick={() => tools.go("nodes")}>
                  {tr("Открыть шлюзы")}
                </Button>
              </div>
            )}
            <DataTable
              entries={rows(data.devices)}
              empty={tr("Нет зарегистрированных устройств")}
              emptyHint={tr(
                "Добавьте устройство, чтобы назначить ему профиль шлюза."
              )}
              columns={[
                {
                  label: tr("Устройство"),
                  render: (device) => (
                    <div className="flex min-w-0 flex-col items-start gap-1">
                      <Button
                        type="button"
                        variant="link"
                        data-row-primary=""
                        className="h-auto p-0 text-start whitespace-normal"
                        onClick={() =>
                          tools.show({
                            title: str(device.name),
                            description: tr("VPN-профили"),
                            content: (
                              <DeviceProfiles
                                tools={root}
                                prefix={prefix}
                                device={device}
                              />
                            ),
                          })
                        }
                      >
                        <TableText value={str(device.name)} />
                      </Button>
                      <div className="flex flex-wrap items-center gap-2">
                        <Button
                          variant="outline"
                          size="sm"
                          disabled={!tools.routers.length}
                          onClick={grantDeviceProfile(root, prefix, device)}
                        >
                          {tr("Выдать профиль")}
                        </Button>
                        {rows(device.profiles).some(
                          (profile) => profile.revoked !== true
                        ) && (
                          <Button
                            variant="ghost"
                            size="sm"
                            onClick={shareDeviceProfiles(root, prefix, device)}
                          >
                            {tr("Выпустить ссылку")}
                          </Button>
                        )}
                      </div>
                    </div>
                  ),
                },
                {
                  label: tr("VPN-профили"),
                  render: (row) => (
                    <div className="flex flex-wrap gap-1">
                      {rows(row.profiles).length
                        ? rows(row.profiles).map((profile) => (
                            <Badge
                              key={str(profile.node)}
                              variant="outline"
                              className="h-auto min-w-0 wrap-anywhere whitespace-normal"
                            >
                              {str(profile.name ?? profile.node)}
                              {profileState(profile) &&
                                " · " + profileState(profile)}
                            </Badge>
                          ))
                        : "—"}
                    </div>
                  ),
                },
              ]}
              actions={(device) => [
                ...rows(device.profiles)
                  .filter(
                    (profile) =>
                      profile.revoked !== true ||
                      profile.status === "revocation_failed"
                  )
                  .map((profile) => ({
                    label:
                      tr("Отозвать · ") + str(profile.name ?? profile.node),
                    danger: true,
                    act: () =>
                      tools.show({
                        title: tr("Отозвать VPN-профиль?"),
                        description: tr(
                          "Устройство «{0}» · шлюз «{1}».",
                          str(device.name),
                          str(profile.name ?? profile.node)
                        ),
                        danger: true,
                        action: tr("Отозвать"),
                        submit: async () => {
                          await write(
                            root,
                            prefix + "/profile-revocations",
                            "POST",
                            { device: device.id, node: profile.node },
                            undefined,
                            tr("Отзыв профиля запрошен")
                          )
                        },
                      }),
                  })),
              ]}
            />
            {rows(data.devices).some((device) =>
              rows(device.profiles).some((profile) => profile.revoked !== true)
            ) && (
              <Button
                variant="destructive"
                className="self-start"
                onClick={() =>
                  tools.show({
                    title: tr("Отозвать все VPN-профили пользователя?"),
                    description: tr(
                      "Пользователь «{0}» потеряет доступ со всех устройств.",
                      str(data.name)
                    ),
                    danger: true,
                    action: tr("Отозвать"),
                    submit: async () => {
                      await write(
                        root,
                        prefix + "/profile-revocations",
                        "POST",
                        {},
                        undefined,
                        tr("Отзыв профилей запрошен")
                      )
                    },
                  })
                }
              >
                {tr("Отозвать все профили")}
              </Button>
            )}
            <Button
              className="self-start"
              variant="destructive"
              onClick={() =>
                tools.show({
                  title: tr("Удалить пользователя?"),
                  description: tr(
                    "Пользователь «{0}» исчезнет из панели. Ссылки на устройства перестанут работать сразу. Шлюзы отзовут VPN-профили при следующей синхронизации. Данные и история трафика сохранятся.",
                    str(data.name)
                  ),
                  danger: true,
                  action: tr("Удалить"),
                  submit: async () => {
                    await write(
                      root,
                      prefix,
                      "DELETE",
                      undefined,
                      undefined,
                      tr("Пользователь удалён. Отзыв доступа запрошен.")
                    )
                    tools.go("users")
                  },
                })
              }
            >
              {tr("Удалить пользователя")}
            </Button>
          </>
        )
      }}
    </Resource>
  )
}

export function createUser(tools: PageTools) {
  return () =>
    tools.show({
      title: tr("Добавить пользователя"),
      description: tr(
        "После создания пользователя можно добавить его устройства и выдать им VPN-профили."
      ),
      fields: [{ ...nameField, label: tr("Имя") }],
      action: tr("Добавить"),
      submit: async (values) => {
        const result = await write(
          { ...tools, base: sessionBase },
          "cluster/users",
          "POST",
          values,
          undefined,
          tr("Пользователь добавлен")
        )
        tools.go("users", str(result.id))
      },
    })
}

function MonitoringTokens({ tools }: { tools: PageTools }) {
  const [issuing, setIssuing] = useState(false)
  const [secret, setSecret] = useState("")
  const tokens = useResource(
    "cluster/monitoring-tokens",
    sessionBase,
    tools.revision
  )
  return (
    <SectionCard
      icon={KeyRound}
      title={tr("Токены мониторинга")}
      description={tr("Только чтение статуса и месячного трафика всех шлюзов.")}
      action={
        !issuing &&
        !secret && (
          <Button onClick={() => setIssuing(true)}>
            <Plus data-icon="inline-start" />
            {tr("Выпустить токен")}
          </Button>
        )
      }
    >
      <div className="flex flex-wrap items-center gap-x-4 gap-y-2 border-b pb-4 text-sm">
        <code className="break-all">GET /api/v1/monitoring/nodes</code>
        <a
          className="text-muted-foreground underline underline-offset-4 hover:text-foreground"
          href="/api/v1/openapi.json"
          target="_blank"
          rel="noreferrer"
        >
          OpenAPI ↗
        </a>
      </div>
      {issuing && (
        <EditorDialog
          inline
          close={() => setIssuing(false)}
          spec={{
            title: tr("Выпустить токен мониторинга"),
            action: tr("Выпустить"),
            fields: [
              nameField,
              {
                key: "days",
                label: tr("Срок в днях"),
                type: "number",
                min: 1,
                max: 90,
                required: true,
              },
            ],
            values: { days: 30 },
            submit: async (values) => {
              const created = await request(
                "cluster/monitoring-tokens",
                sessionBase,
                {
                  method: "POST",
                  data: { name: str(values.name), days: num(values.days) },
                }
              )

              setSecret(str(created.token))
              tools.refresh()
            },
          }}
        />
      )}
      {secret && (
        <div className="grid gap-3 rounded-lg border p-4 text-sm" role="status">
          <strong>{tr("Токен мониторинга выпущен")}</strong>
          <p>{tr("Скопируйте токен сейчас. Он показывается один раз.")}</p>
          <Input
            className="font-mono"
            aria-label={tr("Токен мониторинга выпущен")}
            readOnly
            value={secret}
            onFocus={(event) => event.target.select()}
          />
          <div className="flex flex-wrap gap-2">
            <CopyButton value={secret} label={tr("Копировать токен")} />
            <Button variant="outline" onClick={() => setSecret("")}>
              {tr("Закрыть")}
            </Button>
          </div>
        </div>
      )}
      <Resource source={tokens} retry={tools.refresh}>
        {(data) =>
          rows(data.items).length ? (
            <ItemGroup className="gap-0 divide-y">
              {rows(data.items).map((token) => (
                <SettingRow
                  key={str(token.id)}
                  title={str(token.name)}
                  description={
                    <>
                      {tr("Истекает")} · {dateTime(token.expiresAt)}
                    </>
                  }
                >
                  <Button
                    size="sm"
                    variant="outline"
                    onClick={() =>
                      tools.show({
                        title: tr("Отозвать токен мониторинга?"),
                        description: str(token.name),
                        action: tr("Отозвать"),
                        danger: true,
                        submit: async () => {
                          await request(
                            "cluster/monitoring-tokens/" + segment(token.id),
                            sessionBase,
                            { method: "DELETE" }
                          )
                          tools.refresh()
                        },
                      })
                    }
                  >
                    {tr("Отозвать")}
                  </Button>
                </SettingRow>
              ))}
            </ItemGroup>
          ) : (
            !issuing &&
            !secret && (
              <p className="py-4 text-center text-sm text-muted-foreground">
                {tr("Токенов пока нет")}
              </p>
            )
          )
        }
      </Resource>
    </SectionCard>
  )
}

export function UserSettingsPage(tools: PageTools) {
  const root = { ...tools, base: sessionBase }
  const sessions = useResource("sessions", sessionBase, tools.revision)
  const passkeys = useResource("passkeys", sessionBase, tools.revision)
  const security = useResource(
    "system/security/status",
    sessionBase,
    tools.revision
  )
  const otherSessions = rows(sessions.data?.items).filter(
    (row) => row.current === false
  ).length
  const canRegister =
    typeof globalThis.PublicKeyCredential?.parseCreationOptionsFromJSON ===
    "function"
  const register = () =>
    tools.show({
      title: tr("Добавить ключ доступа"),
      fields: [
        nameField,
        ...(passkeys.data?.mode === "off"
          ? [
              {
                key: "password",
                label: tr("Текущий пароль"),
                autoComplete: "current-password" as const,
                type: "password" as const,
                required: true,
              },
              ...(security.data?.totp === true
                ? [{ key: "code", label: tr("Код TOTP"), required: true }]
                : []),
            ]
          : []),
      ],
      action: tr("Зарегистрировать"),
      submit: async (values) => {
        if (!globalThis.PublicKeyCredential?.parseCreationOptionsFromJSON)
          throw new Error(
            tr("Браузер не поддерживает регистрацию ключей доступа.")
          )
        const challenge = await request(
          "passkeys/register/options",
          sessionBase,
          { method: "POST", data: values }
        )
        const publicKey = PublicKeyCredential.parseCreationOptionsFromJSON(
          object(challenge.options)
            .publicKey as PublicKeyCredentialCreationOptionsJSON
        )
        const credential = (await navigator.credentials.create({
          publicKey,
        })) as PublicKeyCredential | null
        if (!credential) throw new Error(tr("Регистрация ключа отменена."))
        await write(
          root,
          "passkeys/register/verify",
          "POST",
          { id: challenge.id, credential: credential.toJSON() },
          undefined,
          tr("Ключ зарегистрирован")
        )
      },
    })
  const changePasskeyPolicy = (mode: "off" | "optional" | "required") =>
    tools.show({
      title:
        mode === "off"
          ? tr("Выключить WebAuthn?")
          : tr("Изменить способ входа?"),
      description:
        mode === "off"
          ? tr("Сохранённые ключи будут удалены. Активные сессии завершатся.")
          : tr("Активные сессии завершатся."),
      action: mode === "off" ? tr("Выключить") : tr("Подтвердить"),
      danger: true,
      submit: async () => {
        await write(root, "passkeys/policy", "PUT", { mode })
        window.location.reload()
      },
    })
  return (
    <PageSections
      tools={tools}
      page="account"
      label={tr("Настройки пользователя")}
      sections={[
        ["preferences", tr("Предпочтения")],
        ["access", tr("Безопасность")],
        ["sessions", tr("Сессии")],
      ]}
    >
      {(section) =>
        section === "preferences" ? (
          <Preferences />
        ) : section === "sessions" ? (
          <SectionCard
            icon={Monitor}
            title={tr("Активные сессии")}
            action={
              otherSessions > 0 && (
                <Button
                  variant="outline"
                  onClick={() =>
                    tools.show({
                      title: tr("Завершить другие сессии?"),
                      description: tr(
                        "Сессий для завершения: {0}. Текущий браузер останется авторизованным.",
                        otherSessions
                      ),
                      danger: true,
                      action: tr("Завершить"),
                      submit: async () => {
                        await write(
                          root,
                          "sessions",
                          "DELETE",
                          undefined,
                          undefined,
                          tr("Другие сессии завершены")
                        )
                      },
                    })
                  }
                >
                  {tr("Завершить другие сессии")}
                </Button>
              )
            }
          >
            <Resource source={sessions} retry={tools.refresh}>
              {(data) => (
                <ItemGroup>
                  {!rows(data.items).length && (
                    <Blank title={tr("Нет активных сессий")} />
                  )}
                  {rows(data.items).map((row) => {
                    const agent = str(row.userAgent)
                    const { browser, os, kind } = sessionDevice(agent)
                    const Icon =
                      kind === "phone"
                        ? Smartphone
                        : kind === "tablet"
                          ? Tablet
                          : kind === "desktop"
                            ? Monitor
                            : Globe2
                    const device =
                      kind === "phone"
                        ? tr("Телефон")
                        : kind === "tablet"
                          ? tr("Планшет")
                          : kind === "desktop"
                            ? tr("Компьютер")
                            : ""
                    return (
                      <Item key={str(row.id)} role="listitem" variant="outline">
                        <ItemMedia variant="icon">
                          <Icon />
                        </ItemMedia>
                        <ItemContent className="min-w-0 basis-48">
                          <ItemTitle className="flex-wrap text-sm">
                            {[browser || tr("Браузер неизвестен"), os]
                              .filter(Boolean)
                              .join(" · ")}
                            {row.current === true && (
                              <StatusBadge tone="good">
                                {tr("Текущая")}
                              </StatusBadge>
                            )}
                          </ItemTitle>
                          {device && (
                            <ItemDescription>{device}</ItemDescription>
                          )}
                        </ItemContent>
                        <div className="min-w-0 flex-auto basis-80">
                          <FactGrid
                            entries={[
                              [
                                tr("IP-адрес"),
                                <code>{str(row.ip) || "—"}</code>,
                              ],
                              [
                                tr("Вход"),
                                dateTime(row.issuedAt ?? row.createdAt),
                              ],
                              [tr("Истекает"), dateTime(row.expiresAt)],
                            ]}
                          />
                        </div>
                        <ItemActions>
                          <Button
                            variant="outline"
                            onClick={() =>
                              tools.show({
                                title: row.current
                                  ? tr("Выйти из панели в этом браузере?")
                                  : tr("Завершить сессию?"),
                                description: tr(
                                  "{0} · вход {1}",
                                  str(row.ip) || tr("Браузер"),
                                  dateTime(row.issuedAt ?? row.createdAt)
                                ),
                                danger: true,
                                action: tr("Завершить"),
                                submit: async () => {
                                  await write(
                                    root,
                                    row.current
                                      ? "session"
                                      : "sessions/" + segment(row.id),
                                    "DELETE",
                                    undefined,
                                    undefined,
                                    tr("Сессия завершена")
                                  )
                                  if (row.current) window.location.reload()
                                },
                              })
                            }
                          >
                            {row.current ? tr("Выйти") : tr("Завершить сессию")}
                          </Button>
                        </ItemActions>
                        {agent && (
                          <div className="w-full min-w-0">
                            <Disclosure label={tr("Данные браузера")}>
                              <TechnicalOutput>{agent}</TechnicalOutput>
                            </Disclosure>
                          </div>
                        )}
                      </Item>
                    )
                  })}
                </ItemGroup>
              )}
            </Resource>
          </SectionCard>
        ) : (
          <SectionCard icon={Shield} title={tr("Способы входа")}>
            <ItemGroup className="gap-0">
              <Resource source={security} retry={tools.refresh}>
                {(auth) => (
                  <>
                    <SettingRow
                      title={tr("Пароль")}
                      description={tr(
                        "После смены пароля другие сессии завершатся."
                      )}
                    >
                      <Button
                        variant="outline"
                        onClick={simpleAction(
                          root,
                          tr("Изменить пароль"),
                          "system/security/password",
                          "POST",
                          [
                            {
                              key: "current",
                              label: tr("Текущий пароль"),
                              autoComplete: "current-password",
                              type: "password",
                              required: true,
                            },
                            {
                              key: "new",
                              label: tr("Новый пароль"),
                              autoComplete: "new-password",
                              help: tr(
                                "От 10 до 128 символов. Выберите пароль, отличный от текущего."
                              ),
                              type: "password",
                              required: true,
                            },
                            {
                              key: "confirmPassword",
                              label: tr("Повторите новый пароль"),
                              type: "password",
                              autoComplete: "new-password",
                              confirm: "new",
                              required: true,
                            },
                            ...(auth.totp === true
                              ? [
                                  {
                                    key: "code",
                                    label: tr("Код TOTP"),
                                    optional: true,
                                  },
                                ]
                              : []),
                          ],
                          undefined,
                          tr("После смены пароля другие сессии завершатся.")
                        )}
                      >
                        {tr("Изменить пароль")}
                      </Button>
                    </SettingRow>
                    <ItemSeparator />
                    <SettingRow
                      title={tr("Двухфакторная аутентификация")}
                      description={tr("Одноразовые коды из приложения (TOTP).")}
                    >
                      <StatusBadge
                        tone={auth.totp === true ? "good" : "neutral"}
                      >
                        {auth.totp === true ? tr("Включена") : tr("Выключена")}
                      </StatusBadge>
                      {auth.totp === true ? (
                        <Button
                          variant="outline"
                          onClick={simpleAction(
                            root,
                            tr("Отключить TOTP"),
                            "system/security/totp",
                            "DELETE",
                            [
                              {
                                key: "code",
                                label: tr("Код из приложения"),
                                required: true,
                              },
                            ]
                          )}
                        >
                          {tr("Отключить TOTP")}
                        </Button>
                      ) : (
                        <Button
                          variant="outline"
                          onClick={asyncAction(async () => {
                            const result = await request(
                              "system/security/totp/enrollments",
                              sessionBase,
                              { method: "POST" }
                            )
                            tools.show({
                              title: tr("Подключить TOTP"),
                              description: tr(
                                "Добавьте секрет в приложение-аутентификатор и введите текущий код."
                              ),
                              content: (
                                <div className="flex min-w-0 flex-col items-start gap-3 wrap-anywhere">
                                  <TechnicalOutput>
                                    {str(result.secret)}
                                  </TechnicalOutput>
                                  <CopyButton value={str(result.secret)} />
                                  <ProfileQR value={str(result.uri)} />
                                </div>
                              ),
                              fields: [
                                {
                                  key: "code",
                                  label: tr("Код из приложения"),
                                  required: true,
                                },
                                {
                                  key: "password",
                                  label: tr("Текущий пароль"),
                                  autoComplete: "current-password",
                                  type: "password",
                                  required: true,
                                },
                              ],
                              submit: async (values) => {
                                await write(
                                  root,
                                  "system/security/totp",
                                  "PUT",
                                  values
                                )
                              },
                            })
                          })}
                        >
                          {tr("Подключить TOTP")}
                        </Button>
                      )}
                    </SettingRow>
                  </>
                )}
              </Resource>
              <ItemSeparator />
              <Resource source={passkeys} retry={tools.refresh}>
                {(data) => {
                  const keys = rows(data.keys)
                  return (
                    <>
                      <SettingRow
                        title={tr("Ключи доступа")}
                        description={
                          !canRegister
                            ? tr(
                                "Для регистрации ключа нужен браузер с поддержкой WebAuthn."
                              )
                            : data.mode === "off"
                              ? tr("Вход с поддержкой WebAuthn")
                              : data.mode === "required"
                                ? tr("Только ключ доступа")
                                : tr("Пароль или ключ доступа")
                        }
                      >
                        <StatusBadge
                          tone={data.mode === "off" ? "neutral" : "good"}
                        >
                          {data.mode === "off"
                            ? tr("Выключены")
                            : tr("Включены")}
                        </StatusBadge>
                        <Button
                          variant="outline"
                          onClick={register}
                          disabled={!canRegister || !security.data}
                        >
                          <Fingerprint data-icon="inline-start" />
                          {tr("Добавить ключ")}
                        </Button>
                      </SettingRow>
                      {keys.map((row) => (
                        <Item key={str(row.id)} variant="outline" size="sm">
                          <ItemMedia variant="icon">
                            <KeyRound />
                          </ItemMedia>
                          <ItemContent>
                            <ItemTitle className="line-clamp-none block wrap-anywhere">
                              {str(row.name)}
                            </ItemTitle>
                            <ItemDescription>
                              {tr("Добавлен")} {dateTime(row.added)} ·{" "}
                              {dateTime(row.used) === "—"
                                ? tr("Ещё не использован")
                                : tr("Вход ") + dateTime(row.used)}
                            </ItemDescription>
                          </ItemContent>
                          {keys.length > 1 && (
                            <ItemActions>
                              <Button
                                variant="ghost"
                                size="sm"
                                onClick={() =>
                                  tools.show({
                                    title: tr("Удалить ключ доступа?"),
                                    description: str(row.name),
                                    action: tr("Удалить"),
                                    danger: true,
                                    submit: async () => {
                                      await write(
                                        root,
                                        "passkeys/" + segment(row.id),
                                        "DELETE"
                                      )
                                      window.location.reload()
                                    },
                                  })
                                }
                              >
                                {tr("Удалить")}
                              </Button>
                            </ItemActions>
                          )}
                        </Item>
                      ))}
                      {data.mode !== "off" && (
                        <div className="flex flex-wrap items-center gap-2">
                          <Button
                            variant="outline"
                            disabled={
                              data.mode === "optional" && data.verified !== true
                            }
                            onClick={() =>
                              changePasskeyPolicy(
                                data.mode === "required"
                                  ? "optional"
                                  : "required"
                              )
                            }
                          >
                            {data.mode === "required"
                              ? tr("Разрешить вход по паролю")
                              : tr("Требовать ключ при входе")}
                          </Button>
                          <Button
                            variant="outline"
                            onClick={() => changePasskeyPolicy("off")}
                          >
                            {tr("Выключить WebAuthn")}
                          </Button>
                          {data.mode === "optional" &&
                            data.verified !== true && (
                              <small>
                                {tr(
                                  "Войдите с ключом, чтобы включить обязательный вход с ключом."
                                )}
                              </small>
                            )}
                        </div>
                      )}
                    </>
                  )
                }}
              </Resource>
            </ItemGroup>
          </SectionCard>
        )
      }
    </PageSections>
  )
}

function CertificateSettings({
  tools,
  tls,
}: {
  tools: PageTools
  tls: RecordData
}) {
  const canIssue =
    tls.acme_enabled === true ||
    (tls.acme_enabled === undefined &&
      tls.mode === "letsencrypt" &&
      tls.source !== "custom")
  const checkHTTP =
    canIssue &&
    str(tls.challenge, "http") === "http" &&
    tls.source !== "cloudflare"
  return (
    <SectionCard icon={Shield} title="HTTPS">
      <FactGrid
        entries={[
          [
            tr("Домен или IP"),
            <code>{str(tls.host) || str(tls.domain) || "—"}</code>,
          ],
          [tr("Активный сертификат"), certificateSource(tls.active)],
          [tr("Действует до"), dateTime(tls.expires)],
        ]}
      />
      {str(tls.error) && <Notice error={str(tls.error)} />}
      <ItemGroup className="gap-0">
        <SettingRow
          title={tr("Сертификат панели")}
          description={tr("Выберите источник сертификата и способ проверки.")}
        >
          <Button onClick={manageTLS(tools)}>{tr("Сертификат HTTPS")}</Button>
        </SettingRow>
        <ItemSeparator className="my-1" />
        <SettingRow
          title={tr("Выпуск сертификата ACME")}
          description={
            canIssue
              ? tr("Запросите сертификат для текущего адреса панели.")
              : tls.source === "custom"
                ? tr(
                    "Для выпуска выберите Let’s Encrypt в настройках сертификата."
                  )
                : tr("Автоматический выпуск сертификата выключен.")
          }
        >
          <MaintenanceActions
            key={tools.base}
            tools={tools}
            kind="system/tls/renewals"
            tls={tls}
          />
        </SettingRow>
        {(checkHTTP || Boolean(tls.web)) && (
          <>
            <ItemSeparator className="my-1" />
            <SettingRow
              title={tr("HTTP-проверка Let’s Encrypt")}
              description={tr(
                "Веб-сервер должен отдавать проверочный файл на пути /.well-known/acme-challenge/."
              )}
            >
              {checkHTTP && (
                <Button variant="outline" onClick={webChallenge(tools)}>
                  {tr("Настроить HTTP-проверку")}
                </Button>
              )}
              {Boolean(tls.web) && (
                <Button
                  variant="outline"
                  onClick={simpleAction(
                    tools,
                    tr("Убрать настройки HTTP-проверки?"),
                    "system/tls/web",
                    "DELETE",
                    undefined,
                    undefined,
                    undefined,
                    {
                      action: tr("Убрать настройки"),
                      success: tr("Настройки HTTP-проверки удалены"),
                    }
                  )}
                >
                  {tr("Убрать HTTP-проверку")}
                </Button>
              )}
            </SettingRow>
          </>
        )}
      </ItemGroup>
    </SectionCard>
  )
}

function PanelSecurity({ tools }: { tools: PageTools }) {
  return (
    <SectionCard
      icon={Shield}
      title={tr("Правила входа в панель и API")}
      description={tr(
        "Считаются ошибки пароля и кода при входе и подтверждении действий в панели. IP-адрес или подсеть временно блокируется при достижении лимита ошибок."
      )}
    >
      <h3 className="font-medium">{tr("Вход в панель")}</h3>
      <AccessPanel revision={tools.revision} />
    </SectionCard>
  )
}

export function ClusterSettingsPage(tools: PageTools) {
  const certificate = useResource(
    tools.id === "tls" ? "system/tls/configuration" : null,
    sessionBase,
    tools.revision
  )
  const address = useResource(
    clusterSections.slice(1).some(([id]) => id === tools.id)
      ? null
      : "cluster/public-url",
    sessionBase,
    tools.revision
  )
  return (
    <PageSections
      tools={tools}
      page="cluster"
      label={tr("Настройки кластера")}
      sections={clusterSections}
    >
      {(section) =>
        section === "security" ? (
          <PanelSecurity tools={tools} />
        ) : section === "security-log" ? (
          <SecurityJournal tools={tools} panel />
        ) : section === "templates" ? (
          <SectionCard stickyActions icon={Shield} title={tr("Шаблоны защиты")}>
            <Templates tools={tools} policyEditor={TemplatePolicyEditor} />
          </SectionCard>
        ) : section === "maintenance" ? (
          <SectionCard icon={Activity} title={tr("Поэтапное обновление")}>
            <StagedUpdate tools={tools} />
          </SectionCard>
        ) : section === "tls" ? (
          <Resource source={certificate} retry={tools.refresh}>
            {(tls) => <CertificateSettings tools={tools} tls={tls} />}
          </Resource>
        ) : section === "api" ? (
          <MonitoringTokens tools={tools} />
        ) : (
          <Resource source={address} retry={tools.refresh}>
            {(panel) => {
              const editPublicURL = (url: string) =>
                tools.show({
                  title: tr("Публичный адрес Netaro"),
                  description: tr(
                    "Адрес для ссылок на профили и приглашений шлюзов. Сертификат должен покрывать этот домен или IP."
                  ),
                  values: { url },
                  fields: [
                    {
                      key: "url",
                      label: tr("Публичный адрес Netaro"),
                      placeholder: str(panel.publicURL),
                      help: tr(
                        "Укажите HTTPS-адрес без пути, например https://[2001:db8::1]:8443. Очистите поле, чтобы вернуть автоматический выбор."
                      ),
                    },
                  ],
                  submit: async ({ url }) => {
                    await request("cluster/public-url", sessionBase, {
                      method: "PUT",
                      data: { url: str(url).trim() },
                    })
                    tools.refresh()
                    toast.success(tr("Публичный адрес сохранён"))
                  },
                })

              return (
                <SectionCard
                  icon={Globe2}
                  title={tr("Публичный адрес Netaro")}
                  description={tr(
                    "Адрес для ссылок на профили и приглашений шлюзов. Сертификат должен покрывать этот домен или IP."
                  )}
                  action={
                    <Button
                      variant="outline"
                      onClick={() => editPublicURL(str(panel.publicOverride))}
                    >
                      {tr("Изменить адрес")}
                    </Button>
                  }
                >
                  <code className="wrap-anywhere">{str(panel.publicURL)}</code>
                </SectionCard>
              )
            }}
          </Resource>
        )
      }
    </PageSections>
  )
}

export function SettingsPage(tools: PageTools) {
  const source = useResource("views/system", tools.base, tools.revision)
  return (
    <Resource source={source} retry={tools.refresh}>
      {(data) => {
        const preferences = object(data.settings)
        const version = object(data.version)
        const telegram = object(preferences.telegram)
        const panel = object(data.panel)
        const tls = object(panel.tls)
        const bot = object(data.tg_bot)
        const botUsername = str(bot.username)
        return (
          <PageSections
            tools={tools}
            page="settings"
            label={settingsTitle}
            sections={gatewaySections}
          >
            {(section) =>
              section === "security" ? (
                <PanelSecurity tools={tools} />
              ) : section === "list-sources" ? (
                <ListSourcesSettings
                  tools={tools}
                  editList={(row) => listEditor(tools, row)()}
                />
              ) : section === "backup" ? (
                <SectionCard
                  icon={DatabaseBackup}
                  title={tr("Резервные копии")}
                >
                  <ItemGroup className="gap-0">
                    <SettingRow
                      title={tr("Экспорт конфигурации")}
                      description={tr(
                        "Скачайте настройки шлюза и VPN-профили. Копию можно зашифровать паролем."
                      )}
                    >
                      <Button onClick={exportBackup(tools)}>
                        {tr("Скачать копию")}
                      </Button>
                    </SettingRow>
                    <ItemSeparator className="my-1" />
                    <SettingRow
                      title={tr("Восстановление конфигурации")}
                      description={tr(
                        "Выберите файл и проверьте его содержимое перед применением на этом шлюзе."
                      )}
                    >
                      <MaintenanceActions
                        key={tools.base}
                        tools={tools}
                        kind="system/restores"
                        targetKind={str(object(data.target).kind)}
                      />
                    </SettingRow>
                  </ItemGroup>
                </SectionCard>
              ) : section === "notifications" ? (
                <SectionCard
                  icon={Bell}
                  title="Telegram"
                  description={tr(
                    "Оповещения, управление и резервное копирование"
                  )}
                >
                  <FactGrid
                    entries={[
                      [
                        tr("Оповещения"),
                        telegram.enabled === true
                          ? tr("Включены")
                          : tr("Выключены"),
                      ],
                      [
                        tr("Панель в Telegram"),
                        telegram.control === true
                          ? tr("Включено")
                          : tr("Выключено"),
                      ],
                      [
                        tr("Расписание копий"),
                        {
                          daily: tr("Ежедневно"),
                          weekly: tr("Еженедельно"),
                          off: tr("Выключено"),
                        }[str(telegram.backup, "off")] ?? "—",
                      ],
                    ]}
                  />
                  {telegramStatus(
                    telegram,
                    bot,
                    object(data.tg_path),
                    data.notify_error
                  )}
                  <div className="flex flex-wrap items-center gap-2">
                    <Button
                      onClick={telegramEditor(
                        tools,
                        telegram,
                        rows(data.upstreams)
                      )}
                    >
                      {tr("Настроить Telegram")}
                    </Button>
                    <Button
                      variant="outline"
                      onClick={detectTelegram(
                        tools,
                        telegram,
                        rows(data.upstreams)
                      )}
                    >
                      {tr("Найти чат")}
                    </Button>
                    {clusterMode && (
                      <Button
                        variant="outline"
                        onClick={() => tools.go("cluster")}
                      >
                        {tr("Публичный адрес Netaro")}
                      </Button>
                    )}
                    {/^[a-zA-Z0-9_]{5,32}$/.test(botUsername) && (
                      <Button asChild variant="outline">
                        <a
                          href={`https://t.me/${botUsername}`}
                          target="_blank"
                          rel="noopener noreferrer"
                        >
                          {tr("Открыть бота в Telegram")}
                        </a>
                      </Button>
                    )}
                    {telegramActions(tools, telegram)}
                  </div>
                </SectionCard>
              ) : section === "tls" ? (
                <CertificateSettings tools={tools} tls={tls} />
              ) : section === "diagnostics" ? (
                <SectionCard
                  icon={Activity}
                  title={
                    clusterMode ? tr("Обслуживание шлюза") : tr("Обслуживание")
                  }
                >
                  <ItemGroup className="gap-0">
                    <SettingRow
                      title={tr("Состояние служб")}
                      description={tr(
                        "Проверьте маршрутизацию, сетевые интерфейсы и системные ошибки."
                      )}
                    >
                      <Button
                        variant="outline"
                        onClick={systemDiagnostics(tools)}
                      >
                        {tr("Диагностика")}
                      </Button>
                    </SettingRow>
                    <ItemSeparator className="my-1" />
                    <SettingRow
                      title={tr("Применение маршрутных правил")}
                      description={tr(
                        "Синхронизируйте действующие правила на шлюзе с сохранённой конфигурацией."
                      )}
                    >
                      <Button
                        variant="outline"
                        onClick={simpleAction(
                          tools,
                          tr("Применить правила заново?"),
                          "system/reconciliations",
                          "POST",
                          undefined,
                          undefined,
                          tr(
                            "Netaro повторно применит текущие правила маршрутизации."
                          ),
                          {
                            action: tr("Применить правила"),
                            success: tr(
                              "Запрошено повторное применение правил"
                            ),
                          }
                        )}
                      >
                        {tr("Применить правила")}
                      </Button>
                    </SettingRow>
                    <ItemSeparator className="my-1" />
                    {Boolean(version.channel) && (
                      <>
                        <SettingRow
                          title={tr("Канал обновлений")}
                          description={
                            (version.channel === "unstable"
                              ? tr("Unstable · сборка из master на сервере")
                              : tr(
                                  "Stable · готовые бинарники из релизов GitHub"
                                )) +
                            " · " +
                            tr(
                              "Проверка каждые {0} ч",
                              String(version.interval_hours ?? 24)
                            )
                          }
                        >
                          <Button
                            variant="outline"
                            onClick={simpleAction(
                              tools,
                              tr("Канал обновлений"),
                              "system/updates/channel",
                              "PUT",
                              [
                                {
                                  key: "channel",
                                  label: tr("Канал обновлений"),
                                  type: "select",
                                  options: [
                                    {
                                      value: "stable",
                                      label: tr(
                                        "Stable · готовые бинарники из релизов GitHub"
                                      ),
                                    },
                                    {
                                      value: "unstable",
                                      label: tr(
                                        "Unstable · сборка из master на сервере"
                                      ),
                                    },
                                  ],
                                  help: tr(
                                    "После смены канала нажмите «Проверить обновления». Установку нужно подтвердить отдельно."
                                  ),
                                },
                                {
                                  key: "interval_hours",
                                  type: "number",
                                  min: 24,
                                  max: 2562047,
                                  label: tr("Интервал автопроверки, ч"),
                                  help: tr(
                                    "Минимум 24 часа. Ручная проверка — раз в минуту на шлюз."
                                  ),
                                },
                              ],
                              {
                                channel: str(version.channel),
                                interval_hours:
                                  num(version.interval_hours) ?? 24,
                              },
                              version.configured === false
                                ? tr(
                                    "При сохранении подключится репозиторий wireguild/netaro."
                                  )
                                : undefined
                            )}
                          >
                            {tr("Изменить")}
                          </Button>
                        </SettingRow>
                        <ItemSeparator className="my-1" />
                      </>
                    )}
                    <SettingRow
                      title={tr("Обновления Netaro")}
                      description={tr(
                        "Установленная версия — {0}.",
                        str(version.current ?? version.version, "—")
                      )}
                    >
                      <MaintenanceActions
                        key={tools.base}
                        tools={tools}
                        kind="system/updates"
                      />
                    </SettingRow>
                  </ItemGroup>
                </SectionCard>
              ) : (
                <SectionCard
                  icon={Settings2}
                  title={
                    clusterMode
                      ? tr("Основные параметры шлюза")
                      : tr("Основные параметры")
                  }
                  action={
                    <Button
                      variant="outline"
                      onClick={simpleAction(
                        tools,
                        clusterMode
                          ? tr("Основные параметры шлюза")
                          : tr("Основные параметры"),
                        "system/preferences",
                        "PATCH",
                        [
                          { key: "panel_name", label: tr("Имя панели") },
                          {
                            key: "on_stop",
                            label: tr("При остановке Netaro"),
                            type: "select",
                            options: [
                              { value: "keep", label: tr("Сохранять правила") },
                              {
                                value: "restore",
                                label: tr("Восстанавливать системные правила"),
                              },
                            ],
                          },
                          {
                            key: "exit_history_enabled",
                            label: tr("Собирать историю выходов"),
                            type: "switch",
                          },
                          {
                            key: "exit_history_raw_hours",
                            label: tr("Хранение подробной истории, ч"),
                            type: "number",
                            min: 1,
                            max: 720,
                            help: tr("От 1 до 720 часов."),
                            optional: true,
                          },
                        ],
                        preferences
                      )}
                    >
                      {tr("Изменить")}
                    </Button>
                  }
                >
                  <Details
                    entries={[
                      [
                        tr("Имя панели"),
                        str(preferences.panel_name) || "Netaro",
                      ],
                      [
                        tr("История выходов"),
                        preferences.exit_history_enabled === false
                          ? tr("Выключена")
                          : tr("Включена"),
                      ],
                      [
                        tr("Подробная история"),
                        preferences.exit_history_enabled === false
                          ? tr("Не собирается")
                          : num(preferences.exit_history_raw_hours)
                            ? tr("{0} ч", preferences.exit_history_raw_hours)
                            : "—",
                      ],
                      [
                        tr("При остановке Netaro"),
                        preferences.on_stop === "restore"
                          ? tr("Восстановить системные правила")
                          : tr("Сохранить правила"),
                      ],
                      [
                        tr("Версия"),
                        str(version.current ?? version.version, "—"),
                      ],
                    ]}
                  />
                  <div className="flex flex-wrap items-center gap-2">
                    <Button
                      variant="outline"
                      onClick={() => tools.go("traffic")}
                    >
                      {tr("Открыть трафик")}
                    </Button>
                    <Button
                      variant="outline"
                      onClick={() => tools.go("events", "operations")}
                    >
                      {tr("Журнал операций")}
                    </Button>
                  </div>
                </SectionCard>
              )
            }
          </PageSections>
        )
      }}
    </Resource>
  )
}

export function NoGateway({ go }: { go: () => void }) {
  return (
    <Card className="min-w-0">
      <Blank
        title={tr("Нет выбранного шлюза")}
        description={tr("Подключите шлюз, чтобы управлять его настройками.")}
      />
      <CardContent className="text-center">
        <Button variant="outline" onClick={go}>
          {tr("Открыть шлюзы")}
        </Button>
      </CardContent>
    </Card>
  )
}
