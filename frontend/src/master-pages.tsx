import { QRLoading } from "./feedback"
import { keepaliveValue } from "./awg-options"
import type { ResourceAction } from "./exit-summary"
import { Obfuscation, obfuscationDialog, withServerAWG } from "./obfuscation"
import { lazyView } from "./lazy-view"
import {
  routingDefault,
  routingPolicies,
  exitReferences,
  ruleName,
  ruleSets,
} from "./routing-default"
import { toast } from "sonner"
import { panelRequest } from "./browser-session"
import { Tabs, TabsList, TabsTrigger, TabsContent } from "@/components/ui/tabs"
import { Picker, PickerOption } from "@/components/ui/picker"
import { JournalView } from "./security-journal"
import { ItemGroup, ItemSeparator } from "@/components/ui/item"
import { routingSections } from "./routing-sections"
import {
  ArrowLeft,
  Copy,
  Download,
  ListFilter,
  Loader2,
  QrCode,
  X,
} from "lucide-react"
import { Address, PageSections } from "./page-tools"
import { Overview } from "./overview"
import {
  SectionCard,
  SettingRow,
  PanelSecurity,
  Preferences,
  RoutingSections,
} from "./admin-pages"
import { clusterSections, gatewaySections } from "./settings-sections"
import { post, useMonitor } from "./monitor-api"
import { downloadDialog, downloadSigned } from "./master-monitor"
import { Input } from "@/components/ui/input"
import {
  HostHistory,
  HistorySettings,
  TrafficHistory,
  Accounting,
  DiagnosticsButton,
  maintenanceDialog,
  History,
  diagnosticReport,
  networkDialog,
  UpdatePlan,
  Enrollment,
  Certificate,
  BrowserSettings,
  BackupSettings,
  GatewayName,
  type AuditRow,
} from "./master-monitor"
import { tr, fullTimestamp } from "./locale"
import { isStringList } from "./json-values"
import { useListValue, useStoredListValue } from "./list-memory"
import { Suspense, useState, type ReactNode } from "react"

import {
  SlidersHorizontal,
  Settings2,
  Shield,
  Activity,
  ArrowDown,
  ArrowUp,
  ArrowRight,
  Globe2,
  Laptop,
  ChevronDown,
  type LucideIcon,
  Plus,
  Server,
  Users,
} from "lucide-react"
import { resourceState as state } from "./master"
import { Connection, ResourcePage } from "./resource-page"

import { Checkbox } from "@/components/ui/checkbox"
import { Button } from "@/components/ui/button"
import { Card, CardHeader, CardTitle, CardContent } from "@/components/ui/card"
import {
  DropdownMenu,
  DropdownMenuTrigger,
  DropdownMenuContent,
  DropdownMenuItem,
  DropdownMenuGroup,
  DropdownMenuSub,
  DropdownMenuSubContent,
  DropdownMenuSubTrigger,
  DropdownMenuSeparator,
} from "@/components/ui/dropdown-menu"

import {
  Blank,
  Loading,
  Details,
  DataTable,
  TableText,
  FactGrid,
  SearchBox,
  Status,
  Notice,
  type DialogSpec,
  type RowAction,
  type Column,
} from "./ui"
import { bytes, dateTime, type RecordData } from "./api"

import {
  section,
  gatewayItems,
  syncStatus,
  serverEndpoint,
  creationFields,
  exitCheck,
  resourceName,
  changeDialog,
  compatibilityState,
  featureError,
  incompatibleGateways,
  supportsSuspension,
  routeLabel,
  ruleExitLabel,
  editFields,
  protocolNames,
  type Gateway,
  type Status as ResourceStatus,
  type Item,
} from "./master"

import {
  type AccessUpdate,
  compareAccessNames,
  affectedGroups,
  hiddenSelectionCount,
  occupied,
  restrictionReason,
  profileReasons,
  profileView,
  isDirectoryPage,
  relatedProfiles,
} from "./access-model"
const Security = lazyView(async () => ({
  default: (await import("./master-security")).Security,
}))
const ProfileQR = lazyView(
  async () => ({
    default: (await import("./master-security")).ProfileQR,
  }),
  <QRLoading />
)
const GatewayTable = lazyView(() => import("./gateway-table"))
const ExitSummary = lazyView(() => import("./exit-summary"))
const Compatibility = lazyView(async () => ({
  default: (await import("./compatibility")).Compatibility,
}))
const AccessDirectory = lazyView(() => import("./access-directory"))
const GatewaySettings = lazyView(() => import("./gateway-settings"))
const HostProtection = lazyView(async () => ({
  default: (await import("./host-protection")).HostProtection,
}))
const HostTemplates = lazyView(async () => ({
  default: (await import("./host-protection")).HostTemplates,
}))
const Lists = lazyView(async () => ({
  default: (await import("./master-lists")).Lists,
}))
const Protection = lazyView(async () => ({
  default: (await import("./master-lists")).Protection,
}))
const Integrations = lazyView(() => import("./master-integrations"))

type Props = {
  disconnected?: boolean
  g: Gateway
  list: Gateway[]
  page: string
  directoryRow?: string
  id: string
  title: string
  icon: LucideIcon
  go: (page: string, id?: string) => void
  switchGateway: (id: string, destination?: string, key?: string) => void
  show: (spec: DialogSpec) => void
  refresh: (mode?: "silent") => void
}
const time = (n: number) => (n ? fullTimestamp(n * 1000) : "—")
function probeResult(value: string) {
  const [prefix, micros, ip] = value.split("/")
  if (prefix !== "probe") return value
  return [ip, (Number(micros) / 1000).toFixed(2) + " " + tr("ms")]
    .filter(Boolean)
    .join(" · ")
}
export function ResourceDetails({
  g,
  item: r,
  standalone = false,
  go,
}: {
  g: Gateway
  item: Item
  standalone?: boolean
  go?: Props["go"]
}) {
  const account =
    r.Kind === "profile"
      ? g.Accounts.find((a) => a.Device === r.Device)
      : undefined
  const profileServer = account && g.Items.find((i) => i.ID === r.Instance)
  const reasons = account
    ? profileReasons({
        gateway: g,
        item: r,
        account,
        ...(profileServer && { server: profileServer }),
      })
    : []
  const link = (page: string, id: string, name: string) =>
    go ? (
      <Button
        variant="link"
        className="h-auto max-w-full px-0 wrap-anywhere whitespace-normal"
        data-access-key={page + "/" + id}
        onClick={() => go(page, id)}
      >
        {name}
      </Button>
    ) : (
      name
    )
  const route = routingDefault(r)
  const sets = ruleSets(r)
  const status = g.States[r.ID]
  const profile = r.Kind === "profile"
  const received = profile ? status?.TX : status?.RX
  const sent = profile ? status?.RX : status?.TX
  const facts: [string, ReactNode][] = [
    [tr("Тип"), protocolNames[r.Kind] ?? r.Kind],
  ]
  if (!standalone) facts.push([tr("Состояние"), <Status value={state(g, r)} />])
  if (g.Released?.[r.ID] !== true)
    facts.push([
      tr("Применено"),
      (status?.Applied ?? "—") + " / " + r.Generation,
    ])
  if (
    r.Kind === "wireguard" ||
    (r.Kind.startsWith("awg") && r.Kind !== "awg-exit")
  ) {
    facts.push(
      ["MTU", String(r.ClientMTU || "—")],
      ["PersistentKeepalive", keepaliveValue(r) || "—"]
    )
  }
  if (r.Owner)
    facts.push(
      [
        tr("Пользователь"),
        link(
          "users",
          r.Owner,
          g.Accounts.find((a) => a.User === r.Owner)?.Name || r.Owner
        ),
      ],
      [
        tr("Устройство"),
        link("devices", r.Device, g.Names?.[r.Device] || r.Device),
      ],
      [tr("Сервер"), g.Names?.[r.Instance] || r.Instance]
    )
  if (profile && r.Address && !g.Released?.[r.ID])
    facts.push([tr("Доступ к админке"), r.PanelAccess ? tr("Да") : tr("Нет")])
  if (account && g.Stale)
    facts.push([tr("Последний отчёт"), time(g.Seen) + (g.Seen ? " UTC" : "")])
  if (account && r.Expires && !g.Released?.[r.ID])
    facts.push([
      tr("Доступ до {0}", time(Number(r.Expires)) + " UTC"),
      [
        account.Expires === r.Expires ? tr("Срок пользователя") : "",
        account.DeviceExpires === r.Expires ? tr("Срок устройства") : "",
        account.Until === r.Expires ? tr("На шлюзе") + " · " + g.Name : "",
      ]
        .filter(Boolean)
        .join(" · "),
    ])
  if (r.Owner && routingPolicies(g.Items).multiple)
    facts.push([tr("Политика"), g.Names?.[r.Policy] || r.Policy])
  const probe = g.Jobs.find(
    (j) =>
      j.Kind === "probe" && j.Target === r.ID && j.Generation === r.Generation
  )
  if (probe)
    facts.push([
      r.Kind === "profile" ? tr("Задержка") : tr("Внешний IP и время HTTPS"),
      probeResult(String(probe.Result)),
    ])
  const server = section(r.Kind) === "server"
  const addresses: [string, string][] = []
  function appendAddress(label: string, value: string) {
    if (standalone) addresses.push([label, value])
    else facts.push([label, server ? <Address value={value} /> : value])
  }
  if (server && r.Endpoint)
    appendAddress(tr("Внешний адрес"), serverEndpoint(r))
  else {
    if (r.Endpoint) appendAddress(tr("Адрес"), r.Endpoint)
    if (r.Port) facts.push([tr("Порт"), r.Port])
  }
  if (r.Address) appendAddress("IPv4", r.Address)
  if (r.Address6) appendAddress("IPv6", String(r.Address6))
  if (r.Kind === "policy")
    facts.push(
      [tr("Выход по умолчанию"), routeLabel(g, route.mode)],
      ["DNS", String(r.DNS || "—")],
      [tr("Отдача клиента, KiB/s"), String(r.RateKB || "∞")],
      [tr("Приём клиента, KiB/s"), String(r.DownloadKB || "∞")]
    )
  if (standalone)
    return (
      <>
        <Connection facts={facts} addresses={addresses} />
        <Card>
          <CardContent>
            <FactGrid
              entries={[
                [
                  profile ? tr("Принято клиентом") : tr("Принято"),
                  bytes(received),
                ],
                [
                  profile ? tr("Передано клиентом") : tr("Передано"),
                  bytes(sent),
                ],
              ]}
            />
          </CardContent>
        </Card>
        <Obfuscation g={g} item={r} />
      </>
    )
  if (status)
    facts.push(
      [profile ? tr("Принято клиентом") : tr("Принято"), bytes(received)],
      [profile ? tr("Передано клиентом") : tr("Передано"), bytes(sent)]
    )
  return (
    <>
      {reasons.length > 0 && <p className="text-sm">{reasons.join(" · ")}</p>}
      <FactGrid entries={facts} />
      <Obfuscation g={g} item={r} />
      {route.rules.map((rule, i) => (
        <div className="flex items-center gap-2 text-sm wrap-anywhere" key={i}>
          {ruleName(sets[rule.Destination], rule.Destination)}
          <ArrowRight className="size-4 shrink-0" />
          {ruleExitLabel(g, route, rule.Exit)}
        </div>
      ))}
      {status?.Problem && <Notice error={status.Problem} />}
    </>
  )
}
function shareProfile(gateway: string, id: string): DialogSpec {
  return {
    title: tr("Одноразовая ссылка"),
    description: tr(
      "Ссылка на профиль {0} действует пять минут. Передавайте её только владельцу.",
      id
    ),
    action: tr("Создать"),
    fields: [],
    submit: async (_v, signal) => {
      const path: string = await (
        await post("share", { gateway, id }, signal)
      ).json()
      return {
        content: (
          <Input
            aria-label={tr("Одноразовая ссылка")}
            value={new URL(path, location.origin).href}
            readOnly
            onFocus={(e) => e.target.select()}
          />
        ),
      }
    },
  }
}

function Downloads({
  compact,
  g,
  item: r,
  show,
}: {
  compact?: boolean
  g: Gateway
  item: Item
  show: Props["show"]
}) {
  const [copying, setCopying] = useState(false)
  const formats = g.Downloads[r.ID]
  if (!formats?.length) return null

  function request(format: string) {
    return {
      method: "POST",
      body: new URLSearchParams({ gateway: g.ID, id: r.ID, format }),
    }
  }

  async function vpnLink() {
    const response = await panelRequest("/export", request("vpn"))
    if (!response.ok) throw Error()
    const link = (await response.text()).trim()
    if (!/^vpn:\/\/[^\s]+$/.test(link)) throw Error()
    return link
  }

  async function copyLink() {
    setCopying(true)
    try {
      // Start the clipboard write during the click, before the export resolves.
      if (typeof ClipboardItem !== "undefined" && navigator.clipboard?.write) {
        const data = vpnLink().then(
          (link) => new Blob([link], { type: "text/plain" })
        )
        await navigator.clipboard.write([
          new ClipboardItem({ "text/plain": data }),
        ])
      } else {
        await navigator.clipboard.writeText(await vpnLink())
      }
      toast.success(tr("Скопировано"))
    } catch {
      toast.error(tr("Не удалось скопировать ссылку"))
    } finally {
      setCopying(false)
    }
  }

  const standard = formats.filter((f) => f.ID !== "vpn" && f.ID !== "vpn-qr")
  const amnezia = formats.filter((f) => f.ID === "vpn" || f.ID === "vpn-qr")

  function openQR(format: string) {
    show({
      title: g.Names?.[r.ID] || r.ID,
      wide: true,
      content: (
        <Suspense fallback={<QRLoading />}>
          <ProfileQR gateway={g.ID} id={r.ID} format={format} />
        </Suspense>
      ),
    })
  }

  const copyLabel = (
    <>
      {copying ? <Loader2 className="animate-spin" /> : <Copy />}
      {tr("Копировать ссылку")} vpn://
    </>
  )
  const canCopy = amnezia.some((f) => f.ID === "vpn")
  const isQR = (id: string) => id === "qr" || id === "vpn-qr"

  if (compact && amnezia.length) {
    return (
      <DropdownMenu>
        <DropdownMenuTrigger asChild>
          <Button size="sm" variant="outline">
            <Download />
            {tr("Скачать")}
            <ChevronDown />
          </Button>
        </DropdownMenuTrigger>
        <DropdownMenuContent align="end" className="w-auto">
          {formats.map((f) => (
            <DropdownMenuItem
              key={f.ID}
              onSelect={() => {
                if (isQR(f.ID)) openQR(f.ID)
                else void downloadSigned("/export", request(f.ID))
              }}
            >
              {isQR(f.ID) ? <QrCode /> : <Download />}
              {f.Label}
            </DropdownMenuItem>
          ))}
          {canCopy && (
            <>
              <DropdownMenuSeparator />
              <DropdownMenuItem disabled={copying} onSelect={copyLink}>
                {copyLabel}
              </DropdownMenuItem>
            </>
          )}
        </DropdownMenuContent>
      </DropdownMenu>
    )
  }

  function actions(group: typeof standard) {
    return (
      <div className="grid auto-cols-fr grid-flow-col gap-1.5">
        {group.map((f) => {
          const qr = isQR(f.ID)
          return (
            <Button
              key={f.ID}
              type={qr ? "button" : "submit"}
              variant="outline"
              name="format"
              value={f.ID}
              aria-label={qr ? f.Label : tr("Скачать") + " " + f.Label}
              onClick={qr ? () => openQR(f.ID) : undefined}
            >
              {qr ? <QrCode /> : <Download />}
              {qr ? "QR" : f.ID === "vpn" ? ".vpn" : f.Label}
            </Button>
          )
        })}
      </div>
    )
  }

  return (
    <form
      className="grid gap-3"
      method="post"
      action="/export"
      onSubmit={(event) => {
        event.preventDefault()
        if (!(event.nativeEvent instanceof SubmitEvent)) return
        const submitter = event.nativeEvent.submitter
        if (submitter instanceof HTMLButtonElement)
          void downloadSigned("/export", request(submitter.value))
      }}
    >
      {standard.length > 0 && (
        <fieldset className="min-w-0">
          {amnezia.length > 0 && (
            <legend className="mb-1.5 text-xs font-medium text-muted-foreground">
              {tr("Конфигурация")}
            </legend>
          )}
          {actions(standard)}
        </fieldset>
      )}
      {amnezia.length > 0 && (
        <fieldset className="min-w-0">
          <legend className="mb-1.5 text-xs font-medium text-muted-foreground">
            AmneziaVPN
          </legend>
          {actions(amnezia)}
          {canCopy && (
            <Button
              className="mt-1.5 w-full"
              type="button"
              variant="secondary"
              disabled={copying}
              onClick={copyLink}
            >
              {copyLabel}
            </Button>
          )}
        </fieldset>
      )}
    </form>
  )
}
function restrictionColumns(
  g: Gateway
): [string, (s: ResourceStatus) => ReactNode][] {
  if (!g.Report.Status?.some((s) => s.Blocked)) return []
  return [
    [
      tr("Причина ограничения"),
      (s) => (s.Blocked ? restrictionReason(s.Blocked, g.Name) : "—"),
    ],
  ]
}

function Table<T extends RecordData>({
  searchName,
  rows,
  columns,
  actions,
  empty,
  emptyHint,
  identity,
  query = "",
  memoryKey,
  extra,
  searchFilter,
  resetFilters,
  compact = false,
  alwaysSearch = false,
  count = true,
  placeholder,
}: {
  searchName?: (r: T) => string | undefined
  rows: T[]
  columns: [string, (r: T) => ReactNode, string?][]
  actions?: (r: T) => RowAction[]
  empty: string
  emptyHint?: string
  identity: (r: T) => string
  query?: string
  memoryKey?: string
  extra?: ReactNode | ((rows: T[]) => ReactNode)
  resetFilters?: () => void
  searchFilter?: ReactNode
  compact?: boolean
  alwaysSearch?: boolean
  count?: boolean
  placeholder?: string
}) {
  const [search, setSearch] = useListValue(
    memoryKey && memoryKey + "/query",
    query
  )
  const filtered = rows.filter(
    (r) =>
      !search ||
      [searchName?.(r), ...Object.values(r)].some(
        (v) =>
          typeof v === "string" &&
          v.toLowerCase().includes(search.toLowerCase())
      )
  )
  return (
    <DataTable<T>
      {...(searchName ? { actionName: searchName } : {})}
      hideSinglePage={compact}
      entries={filtered}
      columns={columns.map(([label, render, className]): Column<T> => ({
        ...(className !== undefined && { className }),
        label,
        render,
      }))}
      {...(actions ? { actions } : {})}
      rowKey={identity}
      toolbar={
        alwaysSearch ||
        !!resetFilters ||
        (compact ? rows.length > 1 || !!search : rows.length > 0) ? (
          <>
            {searchFilter ? (
              <SearchBox
                {...(placeholder !== undefined && { placeholder })}
                value={search}
                onChange={setSearch}
                filter={searchFilter}
                maxLength={160}
              />
            ) : (
              <div className="flex w-full min-w-0 gap-2 sm:w-auto">
                <SearchBox
                  {...(placeholder !== undefined && { placeholder })}
                  value={search}
                  onChange={setSearch}
                />
              </div>
            )}
            {typeof extra === "function" ? extra(filtered) : extra}
            {resetFilters && (
              <Button
                size="sm"
                variant="ghost"
                onClick={() => {
                  setSearch("")
                  resetFilters()
                }}
              >
                <X data-icon="inline-start" />
                {tr("Сбросить фильтры")}
              </Button>
            )}
          </>
        ) : undefined
      }
      empty={search ? tr("Ничего не найдено") : empty}
      emptyHint={
        search ? tr("Измените запрос или очистите поиск.") : (emptyHint ?? "")
      }
      {...(count
        ? { results: { total: rows.length, filtered: !!search } }
        : {})}
      {...(memoryKey !== undefined && { memoryKey })}
      pageKey={search}
    />
  )
}

function InterfaceTable({
  g,
  rows,
  actions,
  add,
  go,
  exits,
}: Pick<Props, "g" | "go"> & {
  rows: Item[]
  actions: (item: Item) => ResourceAction[]
  add: ReactNode
  exits?: {
    query: string
    filter: ReactNode
    reset?: () => void
    total: number
  }
}) {
  const open = (id: string) =>
    exits ? go("exits", id) : go("server", "network/" + id)
  const name = (item: Item) => g.Names?.[item.ID] || item.ID
  const protocol = (item: Item) => protocolNames[item.Kind] ?? item.Kind
  const endpoint = (item: Item) =>
    exits ? item.Endpoint || "—" : serverEndpoint(item)
  return (
    <>
      <div className="flex flex-wrap items-center justify-between gap-2">
        {exits ? (
          exits.filter
        ) : (
          <Button variant="outline" onClick={() => go("server", "protection")}>
            <Shield />
            {tr("Доступ по IP")}
          </Button>
        )}
        {add}
      </div>
      <Table<Item>
        compact
        rows={rows}
        identity={(r) => r.ID}
        searchName={(r) => [name(r), protocol(r), endpoint(r)].join(" ")}
        placeholder={exits ? tr("Поиск выхода") : tr("Поиск сервера")}
        memoryKey={
          exits ? "exits/" + g.ID + "/" + exits.query : "server/" + g.ID
        }
        {...(exits?.query !== undefined && { query: exits?.query })}
        alwaysSearch={!!exits && exits.total > 1}
        {...(exits?.reset !== undefined && { resetFilters: exits?.reset })}
        empty={
          exits
            ? exits.reset
              ? tr("Выходы не найдены")
              : tr("Нет настроенных выходов")
            : tr("Ничего не найдено")
        }
        {...(exits
          ? {
              emptyHint: exits.reset
                ? tr("Измените запрос или сбросьте фильтры.")
                : tr(
                    "Добавьте WireGuard, Cloudflare WARP, AmneziaWG или SOCKS5."
                  ),
            }
          : {})}
        actions={actions}
        columns={[
          [
            exits ? tr("Выход") : tr("Сервер"),
            (r) => (
              <Button
                variant="link"
                data-row-primary=""
                data-access-key={r.ID}
                onClick={() => open(r.ID)}
                className="h-auto max-w-full flex-col items-start gap-0 px-0 text-start whitespace-normal"
              >
                <TableText value={name(r)} />
                <span className="text-xs font-normal text-muted-foreground">
                  {protocol(r)}
                </span>
              </Button>
            ),
          ],
          [
            tr("Состояние"),
            (r) => {
              const problem = diagnostic(g, r)
              return (
                <div className="grid justify-items-start gap-1">
                  <Status value={state(g, r)} />
                  {problem && (
                    <span className="max-w-xs text-xs wrap-anywhere whitespace-normal text-muted-foreground">
                      {problem}
                    </span>
                  )}
                </div>
              )
            },
          ],
          [
            exits ? tr("Адрес сервера") : tr("Внешний адрес"),
            (r) => (
              <code className="wrap-anywhere whitespace-normal">
                {endpoint(r)}
              </code>
            ),
          ],
          [
            tr("IP интерфейса"),
            (r) => (
              <div className="grid wrap-anywhere whitespace-normal">
                {r.Address && <code>{r.Address}</code>}
                {!!r.Address6 && <code>{String(r.Address6)}</code>}
                {!r.Address && !r.Address6 && String(r.DNS || "—")}
              </div>
            ),
          ],
        ]}
      />
    </>
  )
}
function diagnostic(g: Gateway, r: Item) {
  const status = g.States[r.ID]
  const problem =
    status?.Problem === "waiting for exit profile"
      ? tr("Ожидаем конфигурацию от мастера")
      : status?.Problem || status?.Blocked
  const update = r.PreviousExit
    ? r.Disabled
      ? tr("Проверка при запуске")
      : tr("Проверяем новый конфиг")
    : r.ExitRolledBack
      ? tr("Новый конфиг не прошёл проверку. Возвращён прежний.")
      : ""
  return [update, problem].filter(Boolean).join(" ")
}

function InterfacePage({
  g,
  item,
  commands,
  exit,
  back,
}: {
  g: Gateway
  item: Item
  commands: ResourceAction[]
  exit: boolean
  back: () => void
}) {
  const [editing, setEditing] = useState(false)
  const name = g.Names?.[item.ID] || item.ID
  const available = commands.map((command) => ({
    ...command,
    disabled: command.disabled || (exit && g.Stale),
  }))
  const configure = available.filter(
    (a) => a.role === "edit" || a.role === "awg"
  )
  const operations = available.filter(
    (a) =>
      !configure.includes(a) &&
      !(exit && (a.role === "probe" || a.role === "start"))
  )
  const problem = diagnostic(g, item)
  return (
    <ResourcePage
      name={name}
      status={state(g, item)}
      backLabel={editing ? name : exit ? tr("Выходы") : tr("VPN-сервер")}
      back={editing ? () => setEditing(false) : back}
      {...(!editing && (configure.length || !exit)
        ? { settings: () => setEditing(true) }
        : {})}
      actions={operations}
    >
      {problem && <Notice error={problem} />}
      {editing ? (
        <Card>
          <CardHeader>
            <CardTitle>{tr("Настройки")}</CardTitle>
          </CardHeader>
          <CardContent className="grid gap-3 text-sm">
            <div className="min-w-0">
              <div className="text-xs text-muted-foreground">
                {exit ? tr("Адрес сервера") : tr("Адрес подключения клиентов")}
              </div>
              <Address
                value={exit ? item.Endpoint || "—" : serverEndpoint(item)}
              />
            </div>
            {!exit && !item.Disabled && (
              <p className="text-muted-foreground">
                {tr("Для изменения параметров остановите сервер.")}
              </p>
            )}
            {configure.map((a) => (
              <div
                key={a.label}
                className="flex flex-wrap items-center justify-between gap-2 border-t pt-3"
              >
                <span>{a.label}</span>
                <Button
                  aria-label={
                    a.role === "awg"
                      ? tr("Изменить параметры обфускации")
                      : a.label
                  }
                  variant="outline"
                  disabled={a.disabled}
                  onClick={a.act}
                >
                  {tr("Изменить")}
                </Button>
              </div>
            ))}
          </CardContent>
        </Card>
      ) : exit ? (
        <Suspense fallback={<Loading />}>
          <ExitSummary g={g} item={item} actions={available} />
        </Suspense>
      ) : (
        <ResourceDetails g={g} item={item} standalone />
      )}
    </ResourcePage>
  )
}

const accountTabs = [
  ["preferences", tr("Предпочтения")],
  ["access", tr("Безопасность")],
  ["sessions", tr("Сессии")],
] as const
const clusterTabs = [
  ...clusterSections,
  ["history", tr("Хранение истории")],
] as const
const settingsTabs = [
  ...gatewaySections,
  ["compatibility", tr("Совместимость")],
] as const
const serverTabs = [
  ["network", tr("Интерфейсы")],
  ["dns", "DNS"],
  ["engine", tr("Движки шлюза")],
  ["protection", tr("Защита сервера")],
  ["security-log", tr("Журнал безопасности")],
] as const
const eventTabs = [
  ["events", tr("События")],
  ["operations", tr("Операции")],
] as const
const nav = (tabs: readonly (readonly [string, string])[]) =>
  tabs.slice(1).map(([id, name]) => ({ id, name }))
export const subpages = {
  settings: nav(settingsTabs),
  cluster: nav(clusterTabs),
  events: nav(eventTabs),
  routing: nav(routingSections),
  server: nav(serverTabs),
}
function ResourceSections({
  page,
  id,
  go,
  title,
  children,
}: Pick<Props, "page" | "id" | "go" | "title"> & {
  children: (tab: string) => ReactNode
}) {
  return page === "routing" ? (
    <RoutingSections tools={{ id, go }}>{children}</RoutingSections>
  ) : (
    <PageSections
      tools={{ id, go }}
      page={page}
      label={title}
      sections={serverTabs}
    >
      {children}
    </PageSections>
  )
}
function eventLevel(r: AuditRow) {
  if (r.Closed) return "info"
  if (r.Started && r.Action !== "access-blocked") return "error"
  return r.Started || r.Action === "admin.denied" ? "warn" : "info"
}
function incidentReason(r: AuditRow) {
  if (r.Action === "access-blocked") return tr("Блокировка")
  if (r.Action === "missing") return tr("Объект не найден.")
  return tr("Ошибка применения")
}
function ActivityLog({
  show,
  security = false,
  g,
  refresh,
}: {
  show?: Props["show"]
  security?: boolean
  g?: Gateway
  refresh?: () => void
}) {
  const [revision, update] = useState(0)
  const [period, setPeriod] = useState("")
  const [level, setLevel] = useState("")
  const [category, setCategory] = useState("")
  const { data, error, receivedAt } = useMonitor<AuditRow[]>(
    g ? null : "/console/events",
    revision
  )
  if (security) {
    const kinds: Record<string, string> = {
      login: "panel_login",
      denied: "auth_denied",
      access: "access_changed",
    }
    const items = g
      ? (g.Summary?.Firewall?.Events ?? []).map((e, i) => ({
          id: String(i),
          at: e.At * 1000,
          kind: e.Kind,
          ip: e.IP,
          until: e.Until,
        }))
      : data
          ?.filter((r) => r.Action.startsWith("admin."))
          .map((r) => ({
            id: String(r.Seq),
            at: r.At * 1000,
            kind: kinds[r.Action.slice(6)] ?? r.Action.slice(6),
            ip: r.Target,
            rule: r.Action,
          }))
    return (
      <JournalView
        panel={!g}
        source={g?.Name || g?.ID || tr("Общая панель")}
        refresh={() => {
          if (g) refresh?.()
          else update((x) => x + 1)
        }}
        journal={{
          ...(items ? { data: { items, limit: 512 } } : {}),
          ...(error !== undefined && { error }),
        }}
      />
    )
  }
  if (error) return <Notice error={error} />
  return (
    <>
      <h2 className="sr-only">
        {security ? tr("Журнал безопасности") : tr("Изменения кластера")}
      </h2>
      <Table
        rows={(data ?? []).filter(
          (r) =>
            (!level || eventLevel(r) === level) &&
            (!category ||
              (category === "admin"
                ? r.Action.startsWith("admin.")
                : !!r.Gateway)) &&
            (!period ||
              r.At >= (receivedAt ?? 0) - (period === "day" ? 86400 : 604800))
        )}
        identity={(r) => String(r.Seq)}
        alwaysSearch
        placeholder={tr("Поиск по сообщению")}
        {...(level || period || category
          ? {
              resetFilters: () => {
                setCategory("")
                setLevel("")
                setPeriod("")
              },
            }
          : {})}
        searchFilter={
          <Picker
            aria-label={tr("События")}
            triggerValue={
              <ListFilter className={category ? "text-primary" : ""} />
            }
            className="size-6 justify-center border-none bg-transparent p-0 shadow-none [&>svg:last-child]:hidden"
            value={category}
            onValueChange={setCategory}
          >
            <PickerOption value="">{tr("Все события")}</PickerOption>
            <PickerOption value="admin">{tr("Доступ к панели")}</PickerOption>
            <PickerOption value="gateway">{tr("Шлюзы")}</PickerOption>
          </Picker>
        }
        extra={
          <>
            <Picker
              aria-label={tr("Уровень события")}
              value={level}
              onValueChange={setLevel}
            >
              <PickerOption value="">{tr("Все уровни")}</PickerOption>
              <PickerOption value="info">{tr("Информация")}</PickerOption>
              <PickerOption value="warn">{tr("Внимание")}</PickerOption>
              <PickerOption value="error">{tr("Ошибки")}</PickerOption>
            </Picker>
            <Picker
              aria-label={tr("Период журнала")}
              value={period}
              onValueChange={setPeriod}
            >
              <PickerOption value="">{tr("За всё время")}</PickerOption>
              <PickerOption value="day">{tr("За сутки")}</PickerOption>
              <PickerOption value="week">{tr("За неделю")}</PickerOption>
            </Picker>
          </>
        }
        empty={tr("Событий пока нет")}
        columns={[
          [
            tr("Время"),
            (r) => <code>{dateTime(r.At)}</code>,
            "hidden md:table-cell",
          ],
          [
            tr("Событие"),
            (r) => (
              <Button
                data-row-primary=""
                variant="link"
                className="h-auto p-0 text-start whitespace-normal"
                onClick={() =>
                  show?.({
                    title: r.Started ? tr("История инцидента") : tr("Событие"),
                    description: dateTime(r.At),
                    content: (
                      <Details
                        entries={[
                          [tr("Операция"), r.Action],
                          [tr("Шлюз"), r.Gateway || "—"],
                          [tr("Объект"), r.Label || r.Target || "—"],
                          ...(r.Label
                            ? [["ID", r.Target] satisfies [string, string]]
                            : []),
                          ...(r.Started
                            ? ([
                                [tr("Причина"), incidentReason(r)],
                                [tr("Начало"), time(r.Started)],
                                [tr("Завершение"), time(r.Closed)],
                                ["ID", String(-r.Seq)],
                              ] satisfies [string, string][])
                            : []),
                        ]}
                      />
                    ),
                  })
                }
              >
                <span className="max-w-prose wrap-anywhere whitespace-normal">
                  {r.Started
                    ? incidentReason(r) +
                      " · " +
                      (r.Closed ? tr("Инцидент закрыт") : tr("Открыт"))
                    : r.Action}
                </span>
              </Button>
            ),
          ],
          [
            tr("Источник"),
            (r) => (
              <TableText value={r.Label || r.Target || r.Gateway || "—"} />
            ),
            "hidden lg:table-cell",
          ],
          [tr("Уровень"), (r) => <Status value={eventLevel(r)} />],
        ]}
      />
    </>
  )
}
export function pageActions({
  g,
  show,
  refresh,
  go,
}: Pick<Props, "g" | "show" | "refresh" | "go">) {
  const create = (kind: string, label: string, values: RecordData = {}) => {
    const fields = creationFields(g, kind)
    const created = (id: string) => {
      if (kind === "profile") go("profiles", id)
      else go(kind === "user" ? "users" : "devices", id)
    }
    if (kind === "user") {
      show({
        ...changeDialog(g, refresh, label, "user", fields, {}, false, created),
        description: tr(
          "После создания пользователя можно добавить его устройства и выдать им VPN-профили."
        ),
        action: tr("Добавить"),
      })
      return
    }
    if (
      g.Capabilities.some((c) => c.Engine === kind) &&
      section(kind) === "server"
    ) {
      const peers = g.Items.filter((i) => section(i.Kind) === "server")
      const port = kind.startsWith("openvpn")
        ? 1194
        : kind === "vless"
          ? 443
          : kind === "shadowsocks"
            ? 8388
            : 51820
      const defaults: RecordData = { kind, ...values }
      if (kind !== "ikev2") {
        if (peers.some((i) => i.Port === port)) defaults.autoport = true
        else defaults.port = port
      }
      const firstEndpoint = peers[0]?.Endpoint
      const sharedIP =
        firstEndpoint && peers.every((i) => i.Endpoint === firstEndpoint)
          ? firstEndpoint
          : ""
      defaults.endpoint ??= sharedIP || g.Summary?.ServerIP || ""
      if (fields.some((field) => field.key === "address"))
        defaults.address ??= g.Summary?.TunnelIPv4 ?? ""
      if (fields.some((field) => field.key === "address6"))
        defaults.address6 ??= g.Summary?.TunnelIPv6 ?? ""
      show(
        withServerAWG(kind, {
          ...changeDialog(
            g,
            refresh,
            tr("Добавить сервер") + " · " + label,
            "create",
            fields,
            defaults
          ),
          description: tr(
            "Укажите IP, доступный клиентам. Проверьте, что порт открыт на шлюзе."
          ),
        })
      )
      return
    }
    const missing = fields.find(
      (f) => f.type === "select" && !f.options?.length
    )
    if (missing) {
      switch (missing.key) {
        case "owner":
          go("users")
          toast.info(tr("Сначала добавьте или включите пользователя."))
          break
        case "instance":
          go("server")
          toast.info(tr("Чтобы выдать первый профиль, добавьте VPN-сервер."))
          break
        default:
          toast.info(
            tr("Сначала добавьте объект для поля «{0}».", missing.label)
          )
      }
      return
    }
    if (kind === "profile") {
      show({
        ...changeDialog(
          g,
          refresh,
          label,
          "create",
          fields,
          {
            kind,
            instance: fields.find((f) => f.key === "instance")?.options?.[0]
              ?.value,
            owner: "+",
            device: "+",
            ...values,
          },
          false,
          created
        ),
        summary: (v) => {
          const owner = g.Accounts.find((a) => a.User === v.owner)
          const device =
            owner &&
            g.Accounts.find(
              (a) => a.Device && a.User === owner.User && a.Device === v.device
            )
          const name = String(v.name ?? "").trim() || "…"
          const record = (key: string) =>
            tr("Создать «{0}»", String(v[key] ?? "").trim() || name)
          return (
            <div className="space-y-1 text-sm" aria-live="polite">
              <p>
                {g.Name} · {g.Names?.[String(v.instance)] || String(v.instance)}
              </p>
              <p>
                {tr("Пользователь")} ·{" "}
                {owner ? owner.Name || owner.User : record("username")}
              </p>
              <p>
                {tr("Устройство")} ·{" "}
                {device
                  ? g.Names?.[device.Device] || device.Device
                  : record("devicename")}
              </p>
              <p>
                {tr("Профиль")} · {name}
              </p>
            </div>
          )
        },
        alternative: (v) => {
          const p = occupied(g, v)
          if (!p) return
          return {
            message: g.Revoking?.[p.ID]
              ? tr("Ожидает отзыва")
              : tr(
                  "Для этого устройства уже есть профиль на выбранном сервере."
                ),
            label: tr("Открыть профиль") + " · " + (g.Names?.[p.ID] || p.ID),
            open: () => go("profiles", p.ID),
          }
        },
        description:
          g.Name +
          " · " +
          tr(
            "Выберите существующие записи или создайте новые. Если оставить имена пустыми, они совпадут с именем профиля."
          ),
        action: tr("Выдать профиль"),
      })
      return
    }
    show(
      changeDialog(
        g,
        refresh,
        label,
        ["user", "device"].includes(kind) ? kind : "create",
        fields,
        { kind, ...values },
        false,
        kind === "device" ? created : undefined
      )
    )
  }
  const networkActions = [
    {
      page: "nodes",
      label: tr("Пригласить шлюз"),
      icon: Server,
      act: () => show(downloadDialog(false, refresh)),
    },
    {
      page: "users",
      label: tr("Добавить пользователя"),
      icon: Users,
      act: () => create("user", tr("Добавить пользователя")),
    },
  ]
  const gatewayActions = [
    {
      page: "profiles",
      label: tr("Выдать профиль"),
      icon: Laptop,
      act: () => create("profile", tr("Выдать профиль")),
    },
    {
      page: "exits",
      label: tr("Добавить выход"),
      icon: Globe2,
      act: () => go("exits", "+"),
    },
  ]
  return { create, networkActions, gatewayActions }
}
function exitImport(
  g: Gateway,
  refresh: () => void,
  kind: string,
  id?: string,
  requireIPv6 = false
): DialogSpec {
  const socks = kind === "socks5-exit"
  const awg = kind === "awg-exit"
  const protocol = protocolNames[kind] ?? kind
  return {
    title:
      requireIPv6 && id
        ? tr("Настроить IPv6") + " · " + (g.Names?.[id] || protocol)
        : protocol,
    description: requireIPv6
      ? tr(
          "Загрузите профиль провайдера с адресами IPv4 и IPv6 в поле Address. Новый профиль заменит текущий для всех клиентов этого выхода. Правила сохранятся."
        )
      : socks
        ? tr("Загрузите файл .txt или вставьте адрес SOCKS5.")
        : kind !== "awg-exit"
          ? tr("Загрузите клиентский файл .conf или вставьте его содержимое.")
          : tr(
              "Загрузите файл .conf, вставьте его содержимое или ключ vpn:// из AmneziaVPN."
            ),
    fields: [
      ...(id ? [] : [resourceName]),
      {
        key: "config_file",
        type: "file",
        accept: awg
          ? ".conf,.txt,.vpn,text/plain"
          : socks
            ? ".txt,.conf,text/plain"
            : ".conf,.txt,text/plain",
        label: tr("Файл {0}", protocol),
      },
      {
        key: "config",
        type: "textarea",
        optional: true,
        label: awg
          ? tr("Или вставьте ключ vpn:// или текст конфигурации")
          : tr("Или вставьте текст конфигурации"),
        placeholder: socks
          ? "socks5://user:password@proxy.example.com:1080"
          : awg
            ? "vpn://…"
            : "[Interface]\nPrivateKey = …\nAddress = …\n\n[Peer]\nPublicKey = …",
        help: socks
          ? tr("Поддерживаются хост:порт и socks5://логин:пароль@хост:порт.")
          : tr(
              "Для IPv6 нужен адрес в поле Address. Одного ::/0 в AllowedIPs недостаточно."
            ),
      },
      ...(id ? [] : [exitCheck]),
    ],
    action: requireIPv6 ? tr("Заменить конфигурацию") : tr("Добавить выход"),
    submit: async (v, signal) => {
      const file = v.config_file
      let config = String(v.config ?? "")
      if (file instanceof File && file.name) {
        if (config.trim())
          throw Error(
            tr("Выберите файл или оставьте текст. Используйте один источник.")
          )
        if (file.size > 65536)
          throw Error(tr("Максимальный размер конфигурации — 64 КиБ."))
        config = await file.text()
      }
      if (!config.trim())
        throw Error(tr("Вставьте или загрузите конфигурацию."))
      if (new TextEncoder().encode(config).length > 65536)
        throw Error(tr("Максимальный размер конфигурации — 64 КиБ."))
      const response = await panelRequest("/console/maintenance", {
        method: "POST",
        signal,
        redirect: "error",
        body: new URLSearchParams({
          action: id
            ? "replace-exit-profile"
            : kind === "awg-exit"
              ? "import-awg"
              : "import-exit",
          kind,
          gateway: g.ID,
          revision: String(g.Revision),
          ...(id ? { id } : { name: String(v.name) }),
          config,
          ...(requireIPv6
            ? { requireipv6: "1" }
            : { checkurl: String(v.checkurl ?? "") }),
        }),
      })
      const unsupported = featureError(response)
      if (unsupported) throw Error(unsupported)
      if (response.headers.has("X-Invalid-Check-URL"))
        throw Error(tr("Проверьте адрес проверки выхода."))
      if (response.headers.has("X-Missing-IPv6"))
        throw Error(
          tr(
            "В профиле нет IPv6-адреса. Запросите у провайдера профиль с IPv4 и IPv6."
          )
        )
      if (response.status === 400 && awg && config.trim().startsWith("vpn://"))
        throw Error(
          tr(
            "Проверьте ключ vpn://. Нужен экспорт AmneziaVPN с клиентским профилем AWG."
          )
        )
      const line = response.headers.get("X-Config-Line")
      if (line)
        throw Error(
          tr("Проверьте строку {0} конфигурации {1}.", line, protocol)
        )
      if (response.status === 400 && socks)
        throw Error(tr("Проверьте адрес SOCKS5, порт и данные для входа."))
      if (response.status === 400)
        throw Error(
          tr(
            "Проверьте Address, PrivateKey и секцию [Peer] с PublicKey, Endpoint и AllowedIPs."
          )
        )
      if (response.status === 422)
        throw Error(tr("Не удалось определить IP сервера. Проверьте Endpoint."))
      if (response.status === 409)
        throw Error(
          tr(
            "Проверьте связь со шлюзом, доступность движка и конфликты адресов или портов."
          )
        )
      if (response.status !== 204)
        throw Error(
          tr(
            "Не удалось импортировать конфигурацию. Проверьте состояние шлюза."
          )
        )
      refresh()
    },
  }
}
function editExitDialog(g: Gateway, refresh: () => void, r: Item): DialogSpec {
  const manual = changeDialog(
    g,
    refresh,
    tr("Настроить выход"),
    "edit-exit",
    creationFields(g, r.Kind).filter((f) => f.key !== "name"),
    {
      id: r.ID,
      kind: r.Kind,
      address: r.Address,
      address6: r.Address6,
      port: r.Port,
      endpoint: r.Endpoint,
      public: r.PublicKey,
      assigned: r.AssignedIP,
      assigned6: r.AssignedIP6,
      reserved: r.Reserved,
      checkurl: r.CheckURL,
      checkseconds: r.CheckSeconds,
      failurethreshold: r.FailureThreshold,
    }
  )
  const replacement = exitImport(g, refresh, r.Kind, r.ID)
  const { collapsibleSections: _sections, ...base } = manual
  return {
    ...base,
    fields: [
      {
        key: "replace_config",
        type: "switch",
        label: tr("Заменить конфигурацию"),
        help: tr(
          "Загрузите файл или вставьте текст. Если при запуске проверка связи не пройдёт, шлюз вернёт прежний конфиг. Правила сохранятся."
        ),
      },
      exitCheck,
      ...(replacement.fields ?? []).map((field) => ({
        ...field,
        visibleWhen: (values: RecordData) => !!values.replace_config,
      })),
      ...(manual.fields ?? [])
        .filter((field) => field.key !== "checkurl")
        .map(({ section: _section, ...field }) => ({
          ...field,
          visibleWhen: (values: RecordData) =>
            !values.replace_config && (field.visibleWhen?.(values) ?? true),
        })),
    ],
    submit: async ({ replace_config, ...values }, signal) => {
      const dialog = replace_config ? replacement : manual
      return dialog.submit?.(values, signal)
    },
  }
}
function warpRegistration(g: Gateway, refresh: () => void): DialogSpec {
  const advanced = tr("Расширенные параметры")
  const names = new Set(
    Object.values(g.Names ?? {}).map((n) => n.toLowerCase())
  )
  let name = "warp"
  for (let i = 2; names.has(name); i++) name = `warp-${i}`
  const address = g.Summary?.TunnelIPv4 ?? ""
  return {
    values: { name, address },
    collapsibleSections: { [advanced]: !address },
    title: tr("Зарегистрировать WARP"),
    description: tr(
      "Мастер зарегистрирует устройство в Cloudflare и передаст ключ выбранному шлюзу. Проверьте импорт в журнале заданий."
    ),
    fields: [
      ...creationFields(g, "warp-exit")
        .filter((f) =>
          ["name", "address", "address6", "port", "checkurl"].includes(f.key)
        )
        .map((f) =>
          f.key === "name"
            ? f
            : {
                ...f,
                section: advanced,
                ...(f.key === "port" && {
                  required: false,
                  placeholder: tr("Автоматически"),
                }),
              }
        ),
      {
        key: "terms",
        type: "checkbox",
        required: true,
        label: tr("Принимаю условия использования Cloudflare WARP"),
        help: (
          <a
            href="https://www.cloudflare.com/application/terms/"
            target="_blank"
            rel="noreferrer"
            className="underline"
          >
            {tr("Условия использования")}
          </a>
        ),
      },
    ],
    action: tr("Зарегистрировать WARP"),
    submit: async (v, signal) => {
      const response = await panelRequest("/console/maintenance", {
        method: "POST",
        signal,
        redirect: "error",
        body: new URLSearchParams({
          action: "register-warp",
          gateway: g.ID,
          revision: String(g.Revision),
          name: String(v.name),
          address: String(v.address),
          address6: String(v.address6 ?? ""),
          port: String(v.port ?? ""),
          checkurl: String(v.checkurl ?? ""),
          terms: v.terms ? "yes" : "no",
        }),
      })
      const unsupported = featureError(response)
      if (unsupported) throw Error(unsupported)
      if (response.headers.has("X-Invalid-Check-URL"))
        throw Error(tr("Проверьте адрес проверки выхода."))
      if (response.status === 503 || response.status === 502)
        throw Error(tr("Проверьте регистрацию в Cloudflare перед повтором."))
      if (response.status !== 204)
        throw Error(tr("Проверьте адрес и состояние шлюза."))
      refresh()
    },
  }
}
export function MasterPages(props: Props) {
  const { page, title, icon: Icon, show, refresh, go, id } = props
  const gatewayDetail =
    page === "nodes" ? props.list.find((node) => node.ID === id) : undefined
  const g = gatewayDetail ?? props.g
  const { multiple: multiplePolicies, only } = routingPolicies(g.Items)
  const resourceLabel = (id: string) =>
    id === only?.ID ? tr("Маршрутизация") : g.Names?.[id] || id
  const compatibility = compatibilityState(g)
  const { allGateways, archive, archived } = profileView(
    g,
    page,
    id,
    props.list.length
  )
  const gatewayProfiles = page === "profiles" && !allGateways
  const currentItems = gatewayItems(g, page)
  const items = archive ? archived : currentItems
  const capabilities = g.Capabilities.filter((c) => section(c.Engine) === page)
  const { create, networkActions, gatewayActions } = pageActions(props)
  const [progress, setProgress] = useState<AccessUpdate>()
  function action(
    label: string,
    op: string,
    target: string,
    values: RecordData = {},
    danger = false,
    node = g
  ): RowAction {
    return {
      label,
      danger,
      act: () => {
        const incompatible = incompatibleGateways(props.list, node, op, target)
        if (incompatible.length) {
          show({
            title: tr("Требуется обновление агента"),
            description: tr(
              "Чтобы временно отключить доступ с сохранением IP и ключей, обновите агенты на следующих шлюзах и дождитесь синхронизации. Доступ не изменён."
            ),
            content: (
              <ul className="list-disc space-y-1 pl-5 wrap-anywhere">
                {incompatible.map((node) => (
                  <li key={node.ID}>{node.Name || node.ID}</li>
                ))}
              </ul>
            ),
          })
          return
        }
        const initial: RecordData = { id: target }
        const scope =
          op.endsWith("-user") || op.endsWith("-device") || op === "global"
        if (scope)
          initial.accessRevisions = Object.fromEntries(
            props.list.map((gateway) => [gateway.ID, gateway.Revision])
          )
        for (const [k, v] of Object.entries(values))
          initial[k.toLowerCase()] = v
        if (op === "listener" && values.ClientKeepaliveMax)
          initial.clientkeepalive = keepaliveValue(values)
        const fields =
          op === "assign-policy"
            ? creationFields(g, "profile").filter((f) => f.key === "policy")
            : (editFields(String(values.Kind))[op] ?? [])
        let update: AccessUpdate | undefined
        const completed = () => {
          if (update) setProgress(update)
          if (
            op === "delete" &&
            (page === "server" ? props.directoryRow : id) === target
          )
            go(page, gatewayProfiles ? "archive" : "")
          refresh()
        }
        const spec = changeDialog(
          node,
          completed,
          label,
          op,
          fields,
          initial,
          danger
        )
        if (
          op === "delete" &&
          page === "server" &&
          g.Items.some(
            (i) =>
              i.Kind === "profile" &&
              i.Instance === target &&
              g.Released?.[i.ID] !== true
          )
        ) {
          show({
            title: label,
            description: tr(
              "Сначала отзовите профили этого сервера и дождитесь их переноса в архив."
            ),
          })
          return
        }
        if (op === "limit") spec.description += " · " + node.Name
        if (scope) {
          const device = op.endsWith("-device")
          const a = g.Accounts.find((a) =>
            device ? a.Device === target : a.User === target
          )
          const subject =
            [a?.Name || a?.User, device ? g.Names?.[target] || target : ""]
              .filter(Boolean)
              .join(" · ") || target
          spec.description = op.startsWith("disable-")
            ? tr(
                "Доступ для «{0}» будет приостановлен. IP и ключи профилей сохранятся.",
                subject
              )
            : subject
          const groups = relatedProfiles(props.list, target, device)
          if (a && (op.startsWith("disable-") || op.startsWith("enable-"))) {
            update = {
              owner: a.User,
              subject,
              source: node.ID,
              revision: node.Revision + 1,
              disabled: op.startsWith("disable-"),
              groups: affectedGroups(groups, device, op.startsWith("disable-")),
            }
          }
          const related = groups.flatMap((group) => group.profiles)
          if (related.length)
            spec.content = (
              <div className="space-y-2 wrap-anywhere">
                <p>
                  {tr("Связанные профили")} · {related.length}
                </p>
                {update && (
                  <p>
                    {update.disabled
                      ? tr("Будут отключены")
                      : tr("Будут включены")}{" "}
                    ·{" "}
                    {update.groups.reduce(
                      (sum, row) => sum + row.profiles.length,
                      0
                    )}
                  </p>
                )}
                {groups.some(
                  ({ gateway }) => gateway.Stale && !gateway.AwaitingRevision
                ) && (
                  <p>
                    {tr(
                      "До подтверждения недоступным шлюзом прежний доступ может сохраняться."
                    )}
                  </p>
                )}
                <ul className="space-y-1">
                  {groups.map(({ gateway, profiles }) => (
                    <li key={gateway.ID}>
                      {gateway.Name} ·{" "}
                      {profiles
                        .map((p) => {
                          const name = gateway.Names?.[p.ID] || p.ID
                          const status = gateway.Paused?.[p.ID]
                            ? tr("Профиль на паузе")
                            : p.Disabled
                              ? tr("Отключён")
                              : ""
                          return status ? name + " (" + status + ")" : name
                        })
                        .join(", ")}{" "}
                      {gateway.Stale && (
                        <Status
                          value={gateway.AwaitingRevision ? "pending" : "stale"}
                        />
                      )}
                    </li>
                  ))}
                </ul>
                <p className="text-muted-foreground">
                  {tr(
                    "Изменения вступят в силу после подтверждения шлюзами. Отдельные паузы сохранятся."
                  )}
                </p>
              </div>
            )
        }
        if (op === "rotate")
          spec.description = tr(
            "Для «{0}» будут выпущены новые ключи. Скачайте конфигурацию заново.",
            resourceLabel(target)
          )
        if (op === "disable-profile")
          spec.description = tr(
            "Доступ к «{0}» будет приостановлен. IP и ключи сохранятся. После включения можно использовать прежнюю конфигурацию.",
            (node.Names?.[target] || target) + " · " + node.Name
          )
        if (op === "enable-profile")
          spec.description = tr(
            "Пауза профиля «{0}» будет снята. Другие ограничения останутся в силе.",
            (node.Names?.[target] || target) + " · " + node.Name
          )
        if (op === "revoke")
          spec.description = tr(
            "Восстановить «{0}» будет нельзя. После подтверждения шлюзом профиль перейдёт в архив, а его адреса освободятся.",
            resourceLabel(target)
          )
        if (op === "delete" && gatewayProfiles)
          spec.description = tr(
            "Удалить «{0}» из архива? Отменить удаление нельзя.",
            resourceLabel(target)
          )
        show(
          op === "listener"
            ? withServerAWG(String(values.Kind), spec, values)
            : spec
        )
      },
    }
  }
  const [probes, setProbes] = useState(new Set<string>())
  const probeAction = (r: Item) => {
    if (
      !r.Disabled &&
      (r.Kind.endsWith("-exit") || (r.Kind === "profile" && r.Address))
    ) {
      const label = r.Kind.endsWith("-exit")
        ? tr("Проверить внешний IP")
        : tr("Измерить задержку")
      if (r.Kind === "profile")
        return {
          label: probes.has(r.ID) ? tr("Проверяется…") : label,
          disabled: probes.has(r.ID) || g.Stale,
          act: async () => {
            if (probes.has(r.ID) || g.Stale) return
            setProbes((previous) => new Set(previous).add(r.ID))
            try {
              const request = changeDialog(g, refresh, label, "probe", [], {
                id: r.ID,
              })
              await request.submit?.({}, new AbortController().signal)
            } catch {
              toast.error(tr("Не удалось запустить проверку задержки."))
            } finally {
              setProbes((previous) => {
                const next = new Set(previous)
                next.delete(r.ID)
                return next
              })
            }
          },
        }
      return {
        label,
        act: () =>
          show({
            ...changeDialog(g, refresh, label, "probe", [], { id: r.ID }),
            description: r.Kind.endsWith("-exit")
              ? tr(
                  "Шлюз выполнит HTTPS-запрос через выход к 1.1.1.1 (Cloudflare). Результат появится в карточке и журнале операций."
                )
              : tr(
                  "Шлюз отправит ICMP-запрос клиенту. Результат появится в карточке и журнале операций."
                ),
          }),
      }
    }
  }
  type DetailAction = ResourceAction & { share?: boolean }
  const resourceActions = (r: Item): DetailAction[] => {
    const result: DetailAction[] = []
    if (gatewayProfiles && g.Released?.[r.ID] === true)
      return [action(tr("Удалить профиль"), "delete", r.ID, {}, true)]
    const retry =
      !gatewayProfiles ||
      !!g.States[r.ID]?.Problem ||
      g.States[r.ID]?.State === "error"
    if (gatewayProfiles && g.Revoking?.[r.ID] === true)
      return retry ? [action(tr("Повторить применение"), "retry", r.ID)] : []
    const probe = probeAction(r)
    if (probe) result.push({ ...probe, role: "probe" })
    if (r.Kind.startsWith("awg"))
      result.push({
        role: "awg",
        label: tr("Параметры обфускации"),
        act: () => show(obfuscationDialog(g, r, refresh)),
      })
    if (page === "exits") {
      const affected: Item[] = []
      const excluded = new Set<string>([r.ID])
      for (const item of g.Items) {
        if (item.Kind !== "policy") continue
        const refs = exitReferences(item, r.ID)
        if (refs.used) affected.push(item)
        for (const id of refs.excluded) excluded.add(id)
      }
      const alternatives = g.Items.filter(
        (i) => !excluded.has(i.ID) && !i.Disabled && section(i.Kind) === "exits"
      )
      result.push(
        r.Disabled
          ? { ...action(tr("Запустить"), "start", r.ID), role: "start" }
          : action(tr("Остановить"), "stop", r.ID, {}, true)
      )
      result.push({
        role: "edit",
        label: tr("Настроить выход"),
        act: () => show(editExitDialog(g, refresh, r)),
      })
      if (alternatives.length && affected.length) {
        const title = multiplePolicies
          ? tr("Заменить выход в политиках")
          : tr("Заменить выход")
        result.push({
          label: title,
          act: () =>
            show({
              ...changeDialog(
                g,
                refresh,
                title,
                "replace-exit",
                [
                  {
                    key: "target",
                    type: "select",
                    label: tr("Выход"),
                    required: true,
                    options: alternatives.map((i) => ({
                      value: i.ID,
                      label: g.Names?.[i.ID] || i.ID,
                    })),
                  },
                ],
                { id: r.ID },
                true
              ),
              description: [r, ...(multiplePolicies ? affected : [])]
                .map((i) => g.Names?.[i.ID] || i.ID)
                .join(" · "),
            }),
        })
      }
    }
    if (r.Kind === "warp-exit" && !r.ImportedProfile)
      result.push({
        label: tr("Импорт ключа WARP"),
        act: () => show(maintenanceDialog(g, true, r.ID)),
      })
    if (page === "server") {
      result.push(
        r.Disabled
          ? action(tr("Запустить"), "start", r.ID)
          : {
              ...action(tr("Остановить"), "stop", r.ID, {}, true),
              disabled: g.Stale,
            }
      )
      if (!r.Disabled)
        result.push(
          action(tr("Перезапустить сервер"), "restart", r.ID, {}, true)
        )
      if (r.Kind !== "ikev2" && !r.LocalPort && !r.Disabled)
        result.push({
          ...action(tr("Изменить порт"), "port", r.ID, r),
          role: "edit",
        })
      if (r.Disabled) {
        result.push({
          role: "edit",
          ...action(tr("Настроить подключения"), "listener", r.ID, r),
          disabled: g.Stale,
        })
        if (!["vless", "shadowsocks"].includes(r.Kind))
          result.push({
            ...action(tr("Настроить IPv6"), "ipv6", r.ID, r),
            role: "edit",
          })
      }
    }
    if (gatewayProfiles && !r.Disabled && multiplePolicies)
      result.push(
        action(tr("Сменить политику"), "assign-policy", r.ID, {
          Policy: r.Policy,
        })
      )
    if (gatewayProfiles) {
      if (!r.Disabled)
        result.push(
          action(tr("Отключить профиль"), "disable-profile", r.ID),
          action(tr("Перевыпустить профиль"), "rotate", r.ID, {}, true)
        )
      else if (g.Paused?.[r.ID] === true)
        result.push({
          ...action(tr("Включить профиль"), "enable-profile", r.ID),
          disabled: g.Accounts.some(
            (a) => a.Device === r.Device && (a.Disabled || a.DeviceDisabled)
          ),
        })
    }
    if (gatewayProfiles && g.Downloads[r.ID])
      result.push({
        share: true,
        label: tr("Одноразовая ссылка"),
        act: () => show(shareProfile(g.ID, r.ID)),
      })
    if (retry) result.push(action(tr("Повторить применение"), "retry", r.ID))
    if (gatewayProfiles) {
      result.push(action(tr("Отозвать профиль"), "revoke", r.ID, {}, true))
      return result
    }
    result.push(
      action(
        page === "server" ? tr("Удалить сервер") : tr("Удалить выход"),
        "delete",
        r.ID,
        {},
        true
      )
    )
    return result
  }
  const detail =
    page === "profiles" &&
    id !== "archive" &&
    (items.find((i) => i.ID === id) ?? archived.find((i) => i.ID === id))
  const detailActions = detail ? resourceActions(detail) : []
  const actionButtons = (actions: DetailAction[]) =>
    actions.map((a) => (
      <Button
        key={a.label}
        variant={a.danger ? "destructive" : "outline"}
        disabled={a.disabled}
        onClick={a.act}
      >
        {a.label}
      </Button>
    ))
  const shareActions = detailActions.filter((a) => a.share)
  const controls = detailActions.filter((a) => !a.share && !a.danger)
  const destructive = detailActions.filter((a) => a.danger)
  const selectedExit =
    page === "exits" ? items.find((r) => r.ID === id) : undefined
  const available = capabilities.filter((c) => !c.Unavailable)
  const awgUnavailable =
    page === "exits" &&
    capabilities.some((c) => c.Engine === "awg-exit" && c.Unavailable)
  const addMenu = page === "server" || page === "exits"
  const directoryPage = isDirectoryPage(page, id, props.list.length)
  const canAddDevice = g.Accounts.some((a) => !a.Disabled)
  const selectedOwner =
    id && (page === "users" || page === "devices")
      ? g.Accounts.find(
          (a) => !a.Disabled && (page === "users" ? a.User : a.Device) === id
        )?.User
      : undefined

  const addControls = (
    <>
      {" "}
      {addMenu && (
        <DropdownMenu key={id} defaultOpen={page === "exits" && id === "+"}>
          <DropdownMenuTrigger asChild>
            <Button disabled={!available.length && !awgUnavailable}>
              <Plus />
              {page === "server" ? tr("Добавить сервер") : tr("Добавить выход")}
            </Button>
          </DropdownMenuTrigger>
          <DropdownMenuContent align="end">
            <DropdownMenuGroup>
              {awgUnavailable && (
                <DropdownMenuItem disabled>
                  AmneziaWG · {tr("Недоступен")}
                </DropdownMenuItem>
              )}
              {[
                ...new Set(
                  available.map(({ Engine }) =>
                    Engine.startsWith("awg") && page === "server"
                      ? "AmneziaWG"
                      : Engine.startsWith("openvpn-")
                        ? "OpenVPN"
                        : Engine
                  )
                ),
              ].map((group) => {
                const options = available.filter(({ Engine }) =>
                  group === "AmneziaWG"
                    ? Engine.startsWith("awg")
                    : group === "OpenVPN"
                      ? Engine.startsWith("openvpn-")
                      : Engine === group
                )
                const menuItems = options.map(({ Engine }) => (
                  <DropdownMenuItem
                    key={Engine}
                    onSelect={() =>
                      page === "exits"
                        ? show(exitImport(g, refresh, Engine))
                        : create(Engine, protocolNames[Engine] ?? Engine)
                    }
                  >
                    {Engine === "warp-exit"
                      ? tr("Использовать существующий профиль")
                      : (protocolNames[Engine] ?? Engine)}
                  </DropdownMenuItem>
                ))
                if (group !== "warp-exit" && options.length === 1)
                  return menuItems
                return (
                  <DropdownMenuSub key={group}>
                    <DropdownMenuSubTrigger>
                      {protocolNames[group] ?? group}
                    </DropdownMenuSubTrigger>
                    <DropdownMenuSubContent>
                      {group === "warp-exit" && (
                        <DropdownMenuItem
                          onSelect={() => show(warpRegistration(g, refresh))}
                        >
                          {tr("Зарегистрировать WARP")}
                        </DropdownMenuItem>
                      )}
                      {menuItems}
                    </DropdownMenuSubContent>
                  </DropdownMenuSub>
                )
              })}
            </DropdownMenuGroup>
          </DropdownMenuContent>
        </DropdownMenu>
      )}
    </>
  )
  const listKey =
    gatewayProfiles || page === "exits" ? page + "/" + g.ID : undefined
  const [filter, setFilter] = useListValue(listKey && listKey + "/filter", "")
  const [sortName, setSortName] = useListValue(
    listKey && listKey + "/sort",
    "ip"
  )
  const [checked, select] = useStoredListValue<string[]>(
    listKey && listKey + "/selection",
    [],
    isStringList
  )
  const serverKinds = new Map(
    g.Items.filter((i) => section(i.Kind) === "server").map((i) => [
      i.ID,
      i.Kind,
    ])
  )
  const owners = new Map(
    gatewayProfiles ? g.Accounts.map((a) => [a.User, a.Name || a.User]) : []
  )
  const ownerName = (r: Item) => owners.get(r.Owner) || r.Owner
  const deviceName = (r: Item) => g.Names?.[r.Device] || r.Device
  const selectable = gatewayProfiles || page === "exits"
  const selected = items.filter(
    (r) => gatewayProfiles && !r.Disabled && checked.includes(r.ID)
  )
  const filtered =
    selectable && !archive
      ? items.filter((r) => !filter || state(g, r) === filter)
      : items
  if (gatewayProfiles)
    filtered.sort((a, b) => {
      const traffic = (id: string) =>
        (g.States[id]?.RX ?? 0) + (g.States[id]?.TX ?? 0)
      if (sortName === "traffic") return traffic(b.ID) - traffic(a.ID)
      return compareAccessNames(
        sortName === "name" ? g.Names?.[a.ID] || a.ID : a.Address || "",
        sortName === "name" ? g.Names?.[b.ID] || b.ID : b.Address || ""
      )
    })
  const assign = (warning: string) =>
    show({
      title: tr("Сменить политику"),
      values: {
        policy: selected.every((r) => r.Policy === selected[0]?.Policy)
          ? selected[0]?.Policy
          : undefined,
      },
      description: [
        warning,
        selected.map((r) => g.Names?.[r.ID] || r.ID).join(", "),
      ]
        .filter(Boolean)
        .join(" · "),
      fields: [
        ...creationFields(g, "profile").filter((f) => f.key === "policy"),
      ],
      action: tr("Применить"),
      submit: async (v, signal) => {
        const [first, ...Batch] = selected.map((r) => ({
          Action: "assign-policy",
          Resource: { ID: r.ID, Policy: v.policy },
        }))
        const res = await panelRequest("/api", {
          method: "POST",
          signal,
          headers: {
            "Content-Type": "application/json",
          },
          body: JSON.stringify({
            Gateway: g.ID,
            Revision: g.Revision,
            ...first,
            Batch,
          }),
        })
        if (!res.ok)
          throw Error(
            featureError(res) || tr("Проверьте адрес и состояние шлюза.")
          )
        select([])
        refresh()
      },
    })
  const toolbar = (matching: Item[]) => {
    const hidden = hiddenSelectionCount(selected, matching)
    const warning = hidden
      ? tr("Скрыто фильтрами, но будет изменено: {0}", hidden)
      : ""
    return archive ? null : selectable ? (
      <>
        {multiplePolicies && selected.length > 0 && (
          <>
            {warning && (
              <span role="status" className="text-sm">
                {warning}
              </span>
            )}
            <Button variant="outline" onClick={() => assign(warning)}>
              {tr("Сменить политику")} ({selected.length})
            </Button>
          </>
        )}
        <DropdownMenu>
          <DropdownMenuTrigger asChild>
            <Button variant="outline">
              {gatewayProfiles && (
                <SlidersHorizontal data-icon="inline-start" />
              )}
              {filter ? (
                <Status value={filter} />
              ) : gatewayProfiles ? (
                tr("Фильтры")
              ) : (
                tr("Все состояния")
              )}
            </Button>
          </DropdownMenuTrigger>
          <DropdownMenuContent align="start">
            <DropdownMenuGroup>
              <DropdownMenuItem onSelect={() => setFilter("")}>
                {tr("Все состояния")}
              </DropdownMenuItem>
              {[
                ...new Set([
                  "running",
                  "stopped",
                  "pending",
                  "error",
                  "stale",
                  ...items.map((r) => state(g, r)),
                ]),
              ].map((value) => (
                <DropdownMenuItem key={value} onSelect={() => setFilter(value)}>
                  <Status value={value} />
                </DropdownMenuItem>
              ))}
            </DropdownMenuGroup>
          </DropdownMenuContent>
        </DropdownMenu>
        {gatewayProfiles && (
          <Picker
            aria-label={tr("Сортировка профилей")}
            className="max-w-full"
            value={sortName}
            onValueChange={setSortName}
          >
            <PickerOption value="ip">{tr("По IP")}</PickerOption>
            <PickerOption value="name">{tr("По имени")}</PickerOption>
            <PickerOption value="traffic">{tr("По трафику")}</PickerOption>
          </Picker>
        )}
      </>
    ) : (
      addControls
    )
  }
  const resourceTable = gatewayProfiles && (
    <Table<Item>
      key={String(archive)}
      count={false}
      rows={filtered}
      {...(filter ? { resetFilters: () => setFilter("") } : {})}
      searchName={(r) =>
        [
          g.Names?.[r.ID],
          ownerName(r),
          deviceName(r),
          g.Name,
          serverKinds.get(r.Instance),
          g.Names?.[r.Instance],
          r.Address,
          r.Address6,
        ].join(" ")
      }
      extra={toolbar}
      memoryKey={listKey + (archive ? "/archive" : "/current")}
      alwaysSearch
      placeholder={tr("Имя, устройство или IP")}
      identity={(r) => r.ID}
      empty={
        archive
          ? tr("Архив пуст")
          : filter
            ? tr("Профили не найдены")
            : tr("Нет профилей")
      }
      emptyHint={
        archive
          ? tr("Здесь появятся профили после подтверждения отзыва шлюзом.")
          : filter
            ? tr("Измените запрос или сбросьте фильтры.")
            : tr(
                "Выберите пользователя и устройство или создайте их при выдаче профиля."
              )
      }
      actions={resourceActions}
      columns={[
        ...(gatewayProfiles && !archive && multiplePolicies
          ? [
              [
                "",
                (r: Item) => (
                  <Checkbox
                    aria-label={tr("Выбрать {0}", g.Names?.[r.ID] || r.ID)}
                    checked={checked.includes(r.ID)}
                    disabled={
                      r.Disabled ||
                      (!checked.includes(r.ID) && selected.length >= 30)
                    }
                    onCheckedChange={(v) =>
                      select((prev) =>
                        v === true
                          ? [...prev, r.ID]
                          : prev.filter((x) => x !== r.ID)
                      )
                    }
                  />
                ),
              ] satisfies [string, (r: Item) => ReactNode],
            ]
          : []),
        [
          tr("Имя"),
          (r) => (
            <>
              <Button
                variant="link"
                className="h-auto max-w-full px-0 text-start wrap-anywhere whitespace-normal"
                data-access-key={r.ID}
                data-row-primary=""
                onClick={() => go(page, r.ID)}
              >
                {g.Names?.[r.ID] || r.ID}
              </Button>
              {gatewayProfiles && r.Address && (
                <div className="font-mono text-xs text-muted-foreground">
                  {r.Address}
                </div>
              )}
            </>
          ),
        ],
        [
          tr("Тип"),
          (r) => {
            const kind = gatewayProfiles ? serverKinds.get(r.Instance) : r.Kind
            return kind ? (protocolNames[kind] ?? kind) : "—"
          },
        ],
        [tr("Состояние"), (r) => <Status value={state(g, r)} />],
        [
          tr("Пользователь и устройство"),
          (r) => (
            <div className="wrap-anywhere">
              {ownerName(r)}
              <div className="text-xs text-muted-foreground">
                {deviceName(r)}
              </div>
            </div>
          ),
        ],
        [tr("Сервер"), (r) => g.Names?.[r.Instance] || r.Instance || "—"],
        [
          archive ? tr("ID профиля") : tr("Скачать"),
          (r) =>
            archive ? (
              <span className="font-mono text-xs wrap-anywhere">{r.ID}</span>
            ) : g.Downloads[r.ID] ? (
              <Downloads compact g={g} item={r} show={show} />
            ) : (
              "—"
            ),
        ],
      ]}
    />
  )
  const directoryView = (
    <AccessDirectory
      {...(progress !== undefined && { progress })}
      {...props}
      id={allGateways ? props.directoryRow || "" : id}
      action={action}
      create={create}
      state={state}
      downloads={(gateway, item) => (
        <Downloads compact g={gateway} item={item} show={show} />
      )}
    />
  )
  const needsServer = page === "profiles" && !serverKinds.size
  const emptyProfiles = gatewayProfiles && !archive && !currentItems.length
  const profileTab = allGateways ? "all" : archive ? "archive" : "current"
  const showProfileTabs =
    props.list.length > 1 || archived.length > 0 || archive
  const issueProfile = (
    <Button onClick={() => create("profile", tr("Выдать профиль"))}>
      <Plus />
      {tr("Выдать профиль")}
    </Button>
  )
  const selectedInterface =
    selectedExit ??
    (page === "server" && id === "network"
      ? items.find((i) => i.ID === props.directoryRow)
      : undefined)
  const viewing = !!selectedInterface || !!gatewayDetail
  return (
    <>
      {!viewing && (
        <div
          className={
            detail
              ? "sr-only"
              : "mb-4 flex min-w-0 flex-wrap items-center justify-between gap-2"
          }
        >
          <div className="flex min-w-0 flex-wrap items-center gap-2">
            <h1
              id="page-title"
              className="flex items-center gap-2 font-heading text-lg font-semibold tracking-tight lg:text-xl"
            >
              <Icon aria-hidden="true" className="size-5 shrink-0" />
              {page === "overview" ? tr("Обзор сети") : title}
            </h1>
            {(page === "server" || page === "exits") && (
              <>
                <span className="text-sm wrap-anywhere text-muted-foreground">
                  {g.Name || g.ID}
                </span>
                <Status value={g.Stale ? "stale" : "online"} />
              </>
            )}
          </div>
          {page === "overview" && (
            <DropdownMenu>
              <DropdownMenuTrigger asChild>
                <Button>
                  <Plus data-icon="inline-start" />
                  {tr("Добавить")} <ChevronDown data-icon="inline-end" />
                </Button>
              </DropdownMenuTrigger>
              <DropdownMenuContent align="end" className="w-max max-w-[90vw]">
                {networkActions.length > 0 && (
                  <DropdownMenuGroup>
                    {networkActions.map((action) => (
                      <DropdownMenuItem key={action.page} onClick={action.act}>
                        <action.icon />
                        {action.label}
                      </DropdownMenuItem>
                    ))}
                  </DropdownMenuGroup>
                )}
                {networkActions.length > 0 && gatewayActions.length > 0 && (
                  <DropdownMenuSeparator />
                )}
                {gatewayActions.length > 0 && (
                  <DropdownMenuGroup>
                    {gatewayActions.map((action) => (
                      <DropdownMenuItem key={action.page} onClick={action.act}>
                        <action.icon />
                        {action.label}
                        {props.list.length > 1 && (
                          <span className="ms-auto max-w-36 truncate text-xs text-muted-foreground">
                            {g.Name || g.ID}
                          </span>
                        )}
                      </DropdownMenuItem>
                    ))}
                  </DropdownMenuGroup>
                )}
              </DropdownMenuContent>
            </DropdownMenu>
          )}
          {!detail && (
            <div
              className={
                page === "overview"
                  ? "contents"
                  : directoryPage && (allGateways ? props.directoryRow : id)
                    ? "hidden flex-wrap items-center gap-2 lg:flex"
                    : "flex flex-wrap items-center gap-2"
              }
            >
              {page === "nodes" && (
                <Button onClick={() => show(downloadDialog(false, refresh))}>
                  <Plus data-icon="inline-start" />
                  {tr("Пригласить шлюз")}
                </Button>
              )}
              {(page === "users" || page === "devices") && (
                <>
                  {canAddDevice && (
                    <Button
                      variant="outline"
                      onClick={() =>
                        create(
                          "device",
                          tr("Добавить устройство"),
                          selectedOwner ? { owner: selectedOwner } : {}
                        )
                      }
                    >
                      {tr("Добавить устройство")}
                    </Button>
                  )}
                  <Button
                    onClick={() => create("user", tr("Добавить пользователя"))}
                  >
                    <Plus />
                    {tr("Добавить пользователя")}
                  </Button>
                </>
              )}
              {page === "profiles" &&
                !archive &&
                !emptyProfiles &&
                issueProfile}
            </div>
          )}
        </div>
      )}
      <div className="flex min-w-0 grow flex-col gap-4">
        {(compatibility.blocked.length > 0 ||
          (compatibility.missing.length > 0 &&
            (page === "overview" || page === "nodes"))) &&
        !(page === "settings" && id === "compatibility") ? (
          <div className="flex flex-wrap items-center justify-between gap-2 rounded-lg border p-3 text-sm">
            <span className="min-w-0 flex-1 basis-52">
              {compatibility.blocked.length
                ? tr("Отправка настроек приостановлена")
                : tr("Часть функций недоступна")}{" "}
              · {g.Name}
            </span>
            <Button
              size="sm"
              variant="outline"
              onClick={() =>
                gatewayDetail
                  ? props.switchGateway(g.ID, "settings", "compatibility")
                  : go("settings", "compatibility")
              }
            >
              {tr("Совместимость")}
            </Button>
          </div>
        ) : (
          !supportsSuspension(g) &&
          (gatewayProfiles || page === "overview" || page === "nodes") && (
            <Notice
              error={
                g.Items.some((item) => item.Suspended)
                  ? tr(
                      "Обновите агент на шлюзе «{0}». Мастер не отправляет настройки, пока агент не подтвердит поддержку временного отключения. На шлюзе могут действовать прежние правила доступа.",
                      g.Name
                    )
                  : tr(
                      "Для временного отключения с сохранением IP и ключей обновите агент на шлюзе «{0}» и дождитесь синхронизации.",
                      g.Name
                    )
              }
            />
          )
        )}
        {g.Stale && !props.disconnected && (
          <Notice
            error={tr("Отчёт устарел или шлюз ещё применяет изменения.")}
          />
        )}
        {page === "overview" && <Overview {...props} />}
        {page === "nodes" && (
          <>
            <Suspense fallback={<Loading />}>
              <GatewayTable
                list={props.list}
                current={g.ID}
                show={show}
                refresh={refresh}
                selected={id}
                select={(key) => go("nodes", key)}
                navigate={(gateway, destination, key) =>
                  props.switchGateway(gateway.ID, destination, key)
                }
              />
            </Suspense>
            {!gatewayDetail && <Enrollment show={show} pendingOnly />}
          </>
        )}
        {directoryPage && !allGateways && directoryView}
        {["profiles", "server", "routing", "exits"].includes(page) &&
          (selectedInterface ? (
            <InterfacePage
              key={selectedInterface.ID}
              g={g}
              item={selectedInterface}
              commands={resourceActions(selectedInterface)}
              exit={page === "exits"}
              back={() => go(page)}
            />
          ) : detail ? (
            <>
              <Button
                variant="ghost"
                size="sm"
                className="self-start"
                onClick={() =>
                  go(page, g.Released?.[detail.ID] === true ? "archive" : "")
                }
              >
                <ArrowLeft />
                {g.Released?.[detail.ID] === true ? tr("Архив") : title}
              </Button>
              <div className="grid min-w-0 items-start gap-4 xl:grid-cols-[minmax(0,1fr)_16rem]">
                <div className="flex min-w-0 flex-col gap-4">
                  <Card className="min-w-0">
                    <CardHeader className="flex flex-wrap items-start justify-between gap-3">
                      <CardTitle>{g.Names?.[detail.ID] || detail.ID}</CardTitle>
                    </CardHeader>
                    <CardContent className="space-y-3">
                      <ResourceDetails g={g} item={detail} go={go} />
                    </CardContent>
                  </Card>
                  {page === "profiles" && (
                    <History key={detail.ID} g={g} initial={detail.ID} />
                  )}
                </div>
                <div className="flex min-w-0 flex-col gap-4">
                  {(shareActions.length > 0 ||
                    (gatewayProfiles &&
                      !detail.Disabled &&
                      !!g.Downloads[detail.ID]?.length)) && (
                    <Card>
                      <CardContent className="flex flex-col gap-3">
                        {gatewayProfiles && !detail.Disabled && (
                          <Downloads g={g} item={detail} show={show} />
                        )}
                        {actionButtons(shareActions)}
                      </CardContent>
                    </Card>
                  )}
                  {[controls, destructive].map((group, index) =>
                    group.length > 0 ? (
                      <Card key={index}>
                        <CardContent className="flex flex-col gap-2">
                          {actionButtons(group)}
                        </CardContent>
                      </Card>
                    ) : null
                  )}
                </div>
              </div>
            </>
          ) : page === "routing" || page === "server" ? (
            <ResourceSections page={page} id={id} go={go} title={title}>
              {(tab) => {
                const settings = () => (
                  <GatewaySettings
                    configureIPv6={(item) =>
                      show(
                        item.ImportedAWG ||
                          (item.ImportedProfile && item.Kind !== "socks5-exit")
                          ? exitImport(g, refresh, item.Kind, item.ID, true)
                          : editExitDialog(g, refresh, item)
                      )
                    }
                    stop={(i) =>
                      action(tr("Остановить"), "stop", i.ID, {}, true).act()
                    }
                    g={g}
                    tab={tab}
                    refresh={refresh}
                    go={go}
                    show={show}
                    editListener={(i) =>
                      action(
                        tr("Настроить подключения"),
                        "listener",
                        i.ID,
                        i
                      ).act()
                    }
                  />
                )
                if (tab === "engine") return settings()
                if (tab === "security-log")
                  return (
                    <ActivityLog
                      security
                      g={g}
                      refresh={() => refresh("silent")}
                    />
                  )
                if (["sources", "catalog", "lists"].includes(tab))
                  return (
                    <Lists
                      gateways={props.list}
                      go={go}
                      tab={tab}
                      g={g}
                      show={show}
                      refresh={refresh}
                    />
                  )
                if (tab === "clients")
                  return (
                    <Table<Item>
                      rows={gatewayItems(g, "profiles")}
                      searchName={(i) => g.Names?.[i.ID]}
                      alwaysSearch
                      placeholder={tr("Имя или VPN-адрес")}
                      identity={(i) => i.ID}
                      empty={tr("Нет профилей")}
                      emptyHint={tr("Выдайте профиль в разделе «Профили».")}
                      columns={[
                        [tr("Профиль"), (i) => g.Names?.[i.ID] || i.ID],
                        ...(multiplePolicies
                          ? [
                              [
                                tr("Политика"),
                                (i: Item) => g.Names?.[i.Policy] || i.Policy,
                              ] satisfies [string, (i: Item) => ReactNode],
                            ]
                          : []),
                      ]}
                      {...(multiplePolicies
                        ? {
                            actions: (i) =>
                              i.Disabled
                                ? []
                                : [
                                    action(
                                      tr("Сменить политику"),
                                      "assign-policy",
                                      i.ID,
                                      { Policy: i.Policy }
                                    ),
                                  ],
                          }
                        : {})}
                    />
                  )
                if (tab === "protection")
                  return (
                    <>
                      <HostProtection
                        g={g}
                        show={show}
                        refresh={refresh}
                        log={() => go("server", "security-log")}
                      />
                    </>
                  )
                if (page === "routing" || tab !== "network") return settings()
                return !items.length ? (
                  <div className="flex flex-col items-center gap-3 rounded-lg border bg-card px-5 py-10 text-center">
                    <h2 className="font-heading font-semibold">
                      {tr("Добавьте первый VPN-сервер")}
                    </h2>
                    <p className="max-w-md text-sm text-muted-foreground">
                      {available.length
                        ? tr(
                            "Выберите протокол и укажите публичный IP. После запуска сервера можно выдать клиентам профили."
                          )
                        : tr("Шлюз ещё не сообщил о доступных протоколах.")}
                    </p>
                    {available.length > 0 && addControls}
                  </div>
                ) : (
                  <InterfaceTable
                    key={g.ID}
                    g={g}
                    rows={items}
                    go={go}
                    actions={resourceActions}
                    add={addControls}
                  />
                )
              }}
            </ResourceSections>
          ) : page === "exits" ? (
            <InterfaceTable
              key={id === "+" ? "" : id}
              g={g}
              go={go}
              actions={resourceActions}
              add={addControls}
              rows={filtered}
              exits={{
                query: id === "+" ? "" : id,
                total: items.length,
                filter: toolbar(filtered),
                ...(filter ? { reset: () => setFilter("") } : {}),
              }}
            />
          ) : null)}
        {page === "profiles" && (
          <div hidden={!!detail}>
            <Tabs
              value={profileTab}
              onValueChange={(value) =>
                go("profiles", value === "current" ? "" : value)
              }
              className="min-w-0 gap-4"
            >
              {showProfileTabs && (
                <TabsList aria-label={tr("Профили")} className="max-sm:w-full">
                  <TabsTrigger value="current" className="px-3">
                    {tr("На шлюзе")}
                    <span className="text-muted-foreground tabular-nums">
                      {currentItems.length}
                    </span>
                  </TabsTrigger>
                  {props.list.length > 1 && (
                    <TabsTrigger value="all">{tr("Все шлюзы")}</TabsTrigger>
                  )}
                  <TabsTrigger value="archive" className="px-3">
                    {tr("Архив")}
                    <span className="text-muted-foreground tabular-nums">
                      {archived.length}
                    </span>
                  </TabsTrigger>
                </TabsList>
              )}
              <TabsContent className="min-w-0 text-sm" value={profileTab}>
                {allGateways ? (
                  directoryView
                ) : emptyProfiles ? (
                  <Card>
                    <Blank
                      title={tr("Нет профилей")}
                      description={
                        needsServer
                          ? tr(
                              "Чтобы выдать первый профиль, добавьте VPN-сервер."
                            )
                          : tr(
                              "Выберите пользователя и устройство или создайте их при выдаче профиля."
                            )
                      }
                    >
                      {needsServer ? (
                        <Button onClick={() => go("server")}>
                          <Plus />
                          {tr("Добавить сервер")}
                        </Button>
                      ) : (
                        issueProfile
                      )}
                    </Blank>
                  </Card>
                ) : (
                  resourceTable
                )}
              </TabsContent>
            </Tabs>
          </div>
        )}
        {page === "resources" && <HostHistory g={g} />}
        {page === "traffic" && (
          <TrafficHistory
            g={g}
            probe={probeAction}
            openHistory={() => go("cluster", "history")}
          />
        )}
        {page === "traffic" && <Accounting g={g} show={show} />}
        {page === "traffic" && (
          <Table
            rows={g.Report.Status ?? []}
            identity={(s) => s.ID}
            empty={tr("Нет измерений")}
            columns={[
              [tr("Ресурс"), (s) => resourceLabel(s.ID)],
              [tr("Граница учёта"), (s) => String(s.Boundary || "—")],
              [
                tr("Принято"),
                (s) => (
                  <span className="flex items-center gap-1">
                    <ArrowDown className="size-3" />
                    {bytes(s.RX)}
                  </span>
                ),
              ],
              [
                tr("Передано"),
                (s) => (
                  <span className="flex items-center gap-1">
                    <ArrowUp className="size-3" />
                    {bytes(s.TX)}
                  </span>
                ),
              ],
              ...restrictionColumns(g),
            ]}
          />
        )}
        {page === "events" && (
          <PageSections
            tools={{ id, go }}
            page="events"
            label={title}
            sections={eventTabs}
          >
            {(tab) =>
              tab === "operations" ? (
                <Table
                  rows={g.Jobs}
                  identity={(j) => String(j.ID)}
                  empty={tr("Нет заданий")}
                  columns={[
                    ["ID", (j) => String(j.ID)],
                    [tr("Операция"), (j) => String(j.Kind)],
                    [
                      tr("Объект"),
                      (j) =>
                        j.Target === g.ID
                          ? g.Name
                          : resourceLabel(String(j.Target)),
                    ],
                    [tr("Результат"), (j) => probeResult(String(j.Result))],
                  ]}
                />
              ) : (
                <ActivityLog show={show} />
              )
            }
          </PageSections>
        )}
        {["settings", "account", "cluster"].includes(page) && (
          <MasterSettings
            switchGateway={props.switchGateway}
            list={props.list}
            page={page}
            id={id}
            go={go}
            title={title}
            g={g}
            refresh={refresh}
            show={show}
          />
        )}
      </div>
    </>
  )
}

export function MasterSettings({
  switchGateway,
  list = [],
  page,
  g,
  id,
  go,
  title,
  refresh,
  show,
}: Pick<Props, "page" | "id" | "go" | "title" | "refresh" | "show"> & {
  g?: Gateway
  switchGateway?: (id: string) => void
  list?: Gateway[]
}) {
  const [creatingBackup, setCreatingBackup] = useState(false)
  const users = new Map(g?.Accounts.map((a) => [a.User, a.Name || a.User]))
  return (
    <PageSections
      tools={{ id, go }}
      page={page}
      label={title}
      sections={
        page === "cluster"
          ? clusterTabs
          : page === "account"
            ? accountTabs
            : settingsTabs
      }
    >
      {(tab) =>
        tab === "compatibility" ? (
          g ? (
            <Compatibility g={g} show={show} />
          ) : (
            <Notice error={tr("Подключите первый шлюз")} />
          )
        ) : tab === "templates" ? (
          <div className="grid gap-4">
            <SectionCard
              stickyActions
              icon={Shield}
              title={tr("Шаблоны защиты")}
            >
              <HostTemplates
                open={(id) => {
                  switchGateway?.(id)
                  go("server", "protection")
                }}
                gateways={list}
                show={show}
                refresh={refresh}
              />
            </SectionCard>
            <Protection gateways={list} show={show} refresh={refresh} />
            {g ? (
              <Button
                className="justify-self-start"
                variant="outline"
                onClick={() => go("routing", "lists")}
              >
                {tr("Управлять списками сетей")}
              </Button>
            ) : (
              <Lists go={go} tab="lists" show={show} refresh={refresh} />
            )}
          </div>
        ) : tab === "preferences" ? (
          <Preferences />
        ) : tab === "access" || tab === "sessions" ? (
          <Suspense fallback={<Loading />}>
            <Security mode={tab} show={show} />
          </Suspense>
        ) : tab === "security" ? (
          <PanelSecurity tools={{ show, refresh }} />
        ) : tab === "security-log" ? (
          <ActivityLog security />
        ) : tab === "tls" ? (
          <>
            <BrowserSettings show={show} />
            <Certificate />
          </>
        ) : tab === "api" || tab === "notifications" ? (
          <Integrations
            go={go}
            section={tab}
            gateways={list}
            users={users}
            show={show}
          />
        ) : tab === "list-sources" ? (
          <>
            <Lists
              gateways={list}
              go={go}
              tab="list-sources"
              {...(g !== undefined && { g })}
              show={show}
              refresh={refresh}
            />
          </>
        ) : tab === "backup" ? (
          <>
            <BackupSettings show={show} />
            <Integrations
              go={go}
              section="backup"
              gateways={list}
              users={users}
              show={show}
            />
            {g && (
              <Card>
                <CardHeader>
                  <CardTitle>{g.Name || g.ID}</CardTitle>
                </CardHeader>
                <CardContent className="flex flex-wrap gap-2">
                  <Button
                    variant="outline"
                    disabled={creatingBackup || g.Stale}
                    onClick={async () => {
                      const spec = changeDialog(
                        g,
                        refresh,
                        tr("Создать копию шлюза"),
                        "backup",
                        [],
                        { id: g.ID }
                      )
                      setCreatingBackup(true)
                      try {
                        await spec.submit?.({}, new AbortController().signal)
                      } catch {
                        toast.error(
                          tr("Не удалось запустить резервное копирование.")
                        )
                      } finally {
                        setCreatingBackup(false)
                      }
                    }}
                  >
                    {tr("Создать копию шлюза")}
                  </Button>
                  <Button
                    variant="outline"
                    onClick={() => go("events", "operations")}
                  >
                    {tr("Журнал заданий")}
                  </Button>
                </CardContent>
              </Card>
            )}
          </>
        ) : tab === "history" ? (
          <HistorySettings show={show} scope="history" />
        ) : tab === "maintenance" ? (
          <div className="grid gap-4">
            <SectionCard
              icon={Activity}
              title={
                list.length > 1
                  ? tr("Поэтапное обновление")
                  : tr("Версии мастера и шлюзов")
              }
            >
              <UpdatePlan list={list} show={show} refresh={refresh} />
            </SectionCard>
            <HistorySettings show={show} scope="updates" />
            <Button
              className="justify-self-start"
              variant="outline"
              onClick={() => go("settings", "backup")}
            >
              {tr("Копирование и восстановление")}
            </Button>
          </div>
        ) : tab === "diagnostics" ? (
          !g ? (
            <Enrollment show={show} />
          ) : (
            <>
              <SectionCard icon={Activity} title={tr("Обслуживание шлюза")}>
                <ItemGroup className="gap-0">
                  <SettingRow
                    title={tr("Состояние служб")}
                    description={tr(
                      "Проверьте маршрутизацию, сетевые интерфейсы и системные ошибки."
                    )}
                  >
                    <DiagnosticsButton g={g} show={show} />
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
                      disabled={g.Stale}
                      onClick={() => show(networkDialog(g))}
                    >
                      {tr("Применить правила")}
                    </Button>
                  </SettingRow>
                  <ItemSeparator className="my-1" />
                  <SettingRow
                    title={tr("Диагностический отчёт")}
                    description={g.Summary?.Host?.Release ?? "—"}
                  >
                    <Button
                      variant="outline"
                      onClick={() => diagnosticReport(g)}
                    >
                      {tr("Скачать отчёт")}
                    </Button>
                  </SettingRow>
                </ItemGroup>
              </SectionCard>
              <SectionCard icon={Server} title={tr("Обслуживание агента")}>
                <ItemGroup className="gap-0">
                  <SettingRow
                    title={tr("При остановке агента")}
                    description={
                      g.Report.RestoreOnStop
                        ? tr("Остановить VPN и выходы")
                        : tr("Сохранить работающие подключения")
                    }
                  >
                    <Button
                      variant="outline"
                      disabled={g.Stale}
                      onClick={() =>
                        show({
                          title: tr("При остановке агента"),
                          description: g.Report.RestoreOnStop
                            ? tr("Остановить VPN и выходы")
                            : tr("Сохранить работающие подключения"),
                          values: { restore: !!g.Report.RestoreOnStop },
                          fields: [
                            {
                              key: "restore",
                              type: "switch",
                              label: tr("Остановить VPN и выходы"),
                            },
                          ],
                          action: tr("Сохранить"),
                          submit: async (v, signal) => {
                            await post(
                              "maintenance",
                              {
                                gateway: g.ID,
                                id: g.ID,
                                revision: String(g.Revision),
                                action: v.restore
                                  ? "restore-on-stop"
                                  : "keep-on-stop",
                              },
                              signal
                            )
                          },
                        })
                      }
                    >
                      {tr("Настроить остановку")}
                    </Button>
                  </SettingRow>
                  <ItemSeparator />
                  <SettingRow title={tr("Архив системного журнала")}>
                    <Button
                      variant="outline"
                      disabled={g.Stale}
                      onClick={() => show(networkDialog(g, true))}
                    >
                      {tr("Скачать архив")}
                    </Button>
                  </SettingRow>
                  {gatewayItems(g, "profiles").length > 0 && (
                    <>
                      <ItemSeparator />
                      <SettingRow title={tr("Сверить счётчики агента")}>
                        <Button
                          variant="outline"
                          disabled={g.Stale}
                          onClick={() => show(maintenanceDialog(g, false))}
                        >
                          {tr("Ввести показания")}
                        </Button>
                      </SettingRow>
                    </>
                  )}
                </ItemGroup>
              </SectionCard>
            </>
          )
        ) : page === "cluster" ? (
          <>
            <BrowserSettings show={show} addressOnly />
            <HistorySettings show={show} scope="network" />
          </>
        ) : g ? (
          <SectionCard icon={Settings2} title={tr("Основные параметры шлюза")}>
            <Details
              entries={[
                [
                  tr("Имя шлюза"),
                  <GatewayName key={g.ID} g={g} refresh={refresh} />,
                ],
                [tr("Версия"), g.Summary?.Host?.Release || "—"],
                [tr("Конфигурация"), syncStatus(g)],
                [tr("Профили"), gatewayItems(g, "profiles").length],
                [tr("Выходы"), gatewayItems(g, "exits").length],
              ]}
            />
            <div className="flex flex-wrap items-center gap-2">
              <Button variant="outline" onClick={() => go("traffic")}>
                {tr("Открыть трафик")}
              </Button>
              <Button
                variant="outline"
                onClick={() => go("events", "operations")}
              >
                {tr("Журнал операций")}
              </Button>
            </div>
          </SectionCard>
        ) : (
          <Enrollment show={show} />
        )
      }
    </PageSections>
  )
}
