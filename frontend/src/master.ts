import {
  validRoutingFields,
  type RoutingFields,
  routingPolicies,
  type routingDefault,
} from "./routing-default"
import { utcInput, utcSeconds } from "./utc"
import { panelPath } from "./panel-path"
import { object, uuidV7, type RecordData } from "./api"
import { policyError } from "./list-error"
import { panelRequest } from "./browser-session"
import { tr } from "./locale"
import type { FormField, DialogSpec } from "./ui"

export type Item = RecordData &
  RoutingFields & {
    PanelAccess?: boolean
    ID: string
    Kind: string
    Disabled: boolean
    Address: string
    Endpoint: string
    Port: number
    Instance: string
    Device: string
    Owner: string
    Policy: string
    Domains?: Record<string, string[] | null> | null
    Generation: number
  }
export function serverEndpoint({ Endpoint, Port }: Item) {
  const host = Endpoint?.includes(":") ? "[" + Endpoint + "]" : Endpoint
  return [host, Port].filter(Boolean).join(":") || "—"
}

export type Account = RecordData & {
  Name?: string
  User: string
  Device: string
  Disabled: boolean
  PanelAccess?: boolean
  DeviceDisabled: boolean
  Global: number
  Quota: number
  Until: number
  Expires: number
  DeviceExpires: number
}
export type Status = RecordData & {
  ID: string
  State: string
  Problem: string
  Blocked: string
  RX: number
  TX: number
  Applied: number
  Generation: number
}
export type VPNListener = {
  ID: string
  Kind: string
  Transport: "tcp" | "udp"
  Port: number
  Address: string
}
export type Gateway = RecordData & {
  Local?: boolean
  AgentFeatures?: string
  MasterVersion?: string
  FeatureCatalog?: string[]
  RequiredFeatures?: string[]
  UsedFeatures?: string[]
  AwaitingRevision?: boolean
  Inherited?: Record<string, boolean>
  ExactDeviceExpiry?: Record<string, string>
  ExactExpiry?: Record<string, string>
  ExactUntil?: Record<string, string>
  ExactGlobal?: Record<string, string>
  ExactQuota?: Record<string, string>
  Paused?: Record<string, boolean>
  Revoking?: Record<string, boolean>
  Released?: Record<string, boolean>
  Names?: Record<string, string>
  Summary?: {
    ServerIP?: string
    TunnelIPv4?: string
    TunnelIPv6?: string
    LocalPanelPort?: number
    VPNListeners?: VPNListener[]
    Firewall?: import("./host-protection").Firewall
    MonthBytes: number | null
    Host?: {
      Uptime?: number
      AWGVersion?: string
      WGVersion?: string
      EngineAvailable?: Record<string, string>
      EngineStatus?: string
      AWGInstaller?: boolean
      AWGLog?: string
      Release?: string
      Candidate?: string
      CPU: number | null
      Total: number
      Used: number
    } | null
  }
  Rates?: { rxBps: number; txBps: number }
  Name: string
  CustomName?: string
  ID: string
  Revision: number
  Now?: number
  Seen: number
  Stale: boolean
  Accounts: Account[]
  Items: Item[]
  Jobs: RecordData[]
  Report: {
    RestoreOnStop?: boolean
    Destinations?: {
      Profile: string
      Address: string
      Up: number
      Down: number
    }[]
    DNSCache?: {
      Used: number
      Capacity: number
      PerPolicy: number
      Rejected: number
    }
    RuleUsage?: Record<string, number>
    RuleTraffic?: { Profile: string; Rule: number; Up: number; Down: number }[]
    DNSHistory?: {
      Policy: string
      Name: string
      Resolver: string
      Client?: string
      Profile?: string
      Addresses: string[] | null
      At: number
    }[]
    Applied: number
    Status: Status[] | null
  }
  Capabilities: (RecordData & {
    Engine: string
    Build: string
    Version?: string
    Unavailable: string
    Features: string[]
  })[]
  States: Record<string, Status>
  Downloads: Record<string, { ID: string; Label: string }[]>
}

export async function readGateways(signal: AbortSignal): Promise<Gateway[]> {
  const response = await panelRequest("/console/state", {
    signal,
    cache: "no-store",
    headers: { "Netaro-Directory": "shared", "Netaro-Compact": "1" },
  })
  if (response.status === 401) location.replace(panelPath("/login"))
  if (!response.ok)
    throw new Error(
      tr("Не удалось получить данные мастера. HTTP") + " " + response.status
    )
  const snapshot: unknown = await response.json()
  validateDirectory(snapshot)
  return expandDirectory(snapshot)
}

type DirectoryRow = Gateway & {
  DownloadKinds?: Record<string, string>
  FormatsByKind?: Gateway["Downloads"]
  SharedDirectory?: boolean
  Quotas?: Record<string, { Quota: number; Until: number }>
}

// Go encodes nil slices as null. Reject broken identities and collections
// before committing any part of a snapshot to the workspace.
function validateDirectory(value: unknown): asserts value is DirectoryRow[] {
  const ids = new Set<string>()
  const string = (field: unknown) => typeof field === "string"
  const optionalText = (field: unknown) => field == null || string(field)
  const strings = (items: unknown) =>
    items == null || (Array.isArray(items) && items.every(string))
  const records = (items: unknown, valid?: (row: RecordData) => boolean) =>
    items == null ||
    (Array.isArray(items) &&
      items.every((item) => {
        const row = object(item)
        return row === item && (!valid || valid(row))
      }))
  const identified = (row: RecordData) => typeof row.ID === "string" && !!row.ID
  const dictionary = (items: unknown, valid: (entry: unknown) => boolean) =>
    items == null ||
    (object(items) === items && Object.values(items).every(valid))
  const traffic = (row: RecordData) =>
    string(row.Profile) && Number.isFinite(row.Up) && Number.isFinite(row.Down)
  const formats = (items: unknown) =>
    records(items, (format) => identified(format) && string(format.Label))
  const invalid = () =>
    new Error(tr("Сервер вернул ответ в неожиданном формате."))
  if (!Array.isArray(value)) throw invalid()
  for (const raw of value) {
    const row = object(raw)
    const report = object(row.Report)
    if (
      typeof row.ID !== "string" ||
      !row.ID ||
      ids.has(row.ID) ||
      !Number.isSafeInteger(row.Revision) ||
      !optionalText(row.Name) ||
      !optionalText(row.AgentFeatures) ||
      !strings(row.FeatureCatalog) ||
      !strings(row.RequiredFeatures) ||
      !strings(row.UsedFeatures) ||
      !dictionary(row.Names, string) ||
      !dictionary(row.Downloads, formats) ||
      !dictionary(row.DownloadKinds, string) ||
      !dictionary(row.FormatsByKind, formats) ||
      (row.SharedDirectory != null &&
        (typeof row.SharedDirectory !== "boolean" ||
          (row.SharedDirectory && !ids.size))) ||
      report !== row.Report ||
      !records(report.Status, identified) ||
      !dictionary(row.States, (entry) => identified(object(entry))) ||
      !records(
        report.DNSHistory,
        (entry) =>
          string(entry.Policy) &&
          string(entry.Name) &&
          string(entry.Resolver) &&
          optionalText(entry.Client) &&
          optionalText(entry.Profile) &&
          strings(entry.Addresses) &&
          Number.isFinite(entry.At)
      ) ||
      !records(
        report.RuleTraffic,
        (entry) => traffic(entry) && Number.isInteger(entry.Rule)
      ) ||
      !records(
        report.Destinations,
        (entry) => traffic(entry) && string(entry.Address)
      ) ||
      !dictionary(report.RuleUsage, Number.isFinite) ||
      !records(
        row.Accounts,
        (account) =>
          typeof account.User === "string" &&
          !!account.User &&
          optionalText(account.Name) &&
          optionalText(account.Device)
      ) ||
      !records(
        row.Items,
        (item) =>
          identified(item) &&
          typeof item.Kind === "string" &&
          !!item.Kind &&
          dictionary(item.Domains, strings) &&
          validRoutingFields(item)
      ) ||
      !records(row.Jobs) ||
      !records(
        row.Capabilities,
        (cap) =>
          typeof cap.Engine === "string" &&
          !!cap.Engine &&
          optionalText(cap.Build) &&
          strings(cap.Features)
      )
    )
      throw invalid()
    ids.add(row.ID)
  }
}

export function expandDirectory(data: DirectoryRow[]) {
  const first = data[0]
  if (!first) return []
  const devices: Record<string, string> = {}
  if (data.length > 1)
    for (const a of first.Accounts ?? []) {
      const name = first.Names?.[a.Device]
      if (a.Device && name) devices[a.Device] = name
    }
  return data.map((g, index) => {
    const expanded: Gateway = {
      ...g,
      CustomName: g.Name || "",
      Name:
        g.Name ||
        (data.length === 1 ? tr("Шлюз") : tr("Шлюз") + " " + String(index + 1)),
      ...(g.SharedDirectory && { Names: { ...devices, ...g.Names } }),
      Accounts: g.SharedDirectory
        ? (first.Accounts ?? []).map((a) => {
            const limits = g.Quotas?.[a.User]
            if (!limits && !a.Quota && !a.Until) return a
            return {
              ...a,
              Quota: limits?.Quota ?? 0,
              Until: limits?.Until ?? 0,
            }
          })
        : (g.Accounts ?? []),
      Items: g.Items ?? [],
      Jobs: g.Jobs ?? [],
      Capabilities: g.Capabilities ?? [],
      States:
        g.States ??
        Object.fromEntries((g.Report?.Status ?? []).map((s) => [s.ID, s])),
      Downloads:
        g.Downloads ??
        Object.fromEntries(
          Object.entries(g.DownloadKinds ?? {}).flatMap(([id, kind]) => {
            const formats = g.FormatsByKind?.[kind]
            return formats ? [[id, formats] as const] : []
          })
        ),
    }
    if (g.SharedDirectory) {
      for (const field of [
        "ExactDeviceExpiry",
        "ExactExpiry",
        "ExactGlobal",
      ] as const) {
        const value = first[field]
        if (value === undefined) delete expanded[field]
        else expanded[field] = value
      }
    }
    return expanded
  })
}

export const protocolNames: Record<string, string> = {
  wireguard: "WireGuard",
  "awg1.5": "AmneziaWG 1.5",
  "awg2.0": "AmneziaWG 2.0",
  "awg3.1": "AmneziaWG 3.1",
  ikev2: "IKEv2",
  "openvpn-tcp": "OpenVPN TCP",
  "openvpn-udp": "OpenVPN UDP",
  vless: "VLESS Reality",
  shadowsocks: "Shadowsocks",
  "awg-exit": "AmneziaWG",
  "wg-exit": "WireGuard",
  "warp-exit": "WARP",
  "socks5-exit": "SOCKS5",
  profile: tr("Профиль"),
  policy: tr("Политика"),
}
export function ruleExitLabel(
  g: Gateway,
  route: ReturnType<typeof routingDefault>,
  exit: string
) {
  const pool = route.ruleBalance(exit)
  if (pool)
    return (
      tr("Балансировка") +
      " · " +
      pool.members.map((id) => g.Names?.[id] || id).join(", ")
    )
  if (exit === "direct" || exit === "deny") return routeLabel(g, exit)
  return g.Names?.[exit] || exit
}
export function routeLabel(g: Gateway, mode: string) {
  switch (mode) {
    case "direct":
      return tr("Напрямую")
    case "deny":
      return tr("Блокировать")
    case "balance":
      return tr("Балансировка")
    case "custom":
      return tr("По правилам")
    default:
      return g.Names?.[mode.slice(5)] || mode.slice(5)
  }
}
export const gatewayItems = (g: Gateway, page: string) =>
  g.Items.filter((i) => section(i.Kind) === page && g.Released?.[i.ID] !== true)
export function syncStatus(g: Gateway) {
  if (!g.Revision) return tr("Конфигурация пока не создана")
  return g.Report.Applied === g.Revision
    ? tr("Применено")
    : tr("Ожидает применения")
}

export function section(kind: string) {
  if (kind.endsWith("-exit")) return "exits"
  if (kind === "profile") return "profiles"
  if (kind === "policy") return "routing"
  return "server"
}
const field = (
  key: string,
  label: string,
  extra: Partial<FormField> = {}
): FormField => ({ key, label, ...extra })
const number = (key: string, label: string, extra: Partial<FormField> = {}) =>
  field(key, label, { type: "number", min: 0, ...extra })
const json = (key: string, label: string) =>
  field(key, label, { type: "json", optional: true })
const toggle = (key: string, label: string) =>
  field(key, label, { type: "switch" })
const address6 = field("address6", tr("IPv6 туннеля /64"))
const port = number("port", tr("Порт"), { min: 1, max: 65535 })
const advanced = tr("Расширенные параметры")
export const dnsParameters = [
  field("dnstlsname", tr("Имя сервера TLS"), {
    placeholder: "dns.example.org",
    visibleWhen: (v) => v.transport === "dot" || v.transport === "doh",
  }),
  field("dnsfallbacktlsname", tr("Имя резервного сервера TLS"), {
    visibleWhen: (v) =>
      (v.transport === "dot" || v.transport === "doh") &&
      !!(v.fallback ?? v.dnsfallback),
  }),
  number("dnsttl", tr("Кэш DNS, s"), { min: 5, max: 60, placeholder: "60" }),
  number("dnstimeout", tr("Таймаут DNS, ms"), {
    min: 100,
    max: 1000,
    placeholder: "1000",
  }),
]
const group = (section: string, fields: FormField[]) =>
  fields.map((f) => ({ ...f, section }))
export function clientTunnelFields(kind: string) {
  return [
    number("clientmtu", "MTU", {
      min: 1280,
      max: 1500,
      parameterRole: "client",
      placeholder: "1376",
      help: tr(
        "1280–1500 байт. Пустое поле оставляет MTU на усмотрение клиента."
      ),
    }),
    kind === "awg3.1"
      ? field("clientkeepalive", "PersistentKeepalive", {
          parameterRole: "client",
          placeholder: "25-35",
          help: tr(
            "Секунды или диапазон, например 25-35. Пустое поле исключает параметр из профиля."
          ),
        })
      : number("clientkeepalive", "PersistentKeepalive", {
          parameterRole: "client",
          max: 65535,
          placeholder: "0",
        }),
  ]
}
function listener(kind: string) {
  const fields = [
    field("endpoint", tr("Публичный IP"), {
      required: true,
    }),
  ]
  if (kind === "awg1.5" || kind === "awg2.0" || kind === "awg3.1")
    fields.push(toggle("kernelawg", tr("Модуль ядра")))
  if (kind !== "ikev2") {
    fields.push(
      { ...port, visibleWhen: (v) => !v.autoport, required: true },
      toggle("autoport", tr("Подобрать порт автоматически")),
      field("listen", tr("Локальный IP"), { placeholder: tr("Все адреса") })
    )
    if (kind.startsWith("awg") || kind === "wireguard")
      fields.push(
        number("localport", tr("Внутренний порт UDP"), { min: 1, max: 65535 })
      )
  }
  if (kind === "wireguard" || kind.startsWith("awg")) {
    fields.push(...clientTunnelFields(kind))
  }
  if (kind === "vless")
    fields.push(json("fallbacks", tr("Резервные назначения · JSON")))
  return fields
}
export const exitCheck = field("checkurl", tr("Адрес проверки при замене"), {
  placeholder: "https://example.com/health",
  help: tr(
    "Укажите HTTP или HTTPS без логина и параметров. Успех — ответ 2xx. Оставьте пустым для автоматической проверки."
  ),
})
export const resourceName = field("name", tr("Имя"), {
  required: true,
  resourceName: true,
})
const panelAccess = field("panelaccess", tr("Доступ к админке"), {
  type: "checkbox",
  help: tr(
    "Разрешить доступ через все текущие и будущие VPN-профили пользователя на всех шлюзах. Для входа нужна авторизация."
  ),
})
function profileConnectionFields(g: Gateway) {
  const select = (key: string, label: string, ids: string[]) =>
    field(key, label, {
      type: "select",
      options: ids.map((value) => ({
        value,
        label: g.Names?.[value] || value,
      })),
      required: true,
    })
  const { policies, multiple } = routingPolicies(g.Items)
  const servers = g.Items.filter((i) => section(i.Kind) === "server")
  const selectedServer = (v: RecordData) =>
    servers.find((s) => s.ID === (v.instance ?? servers[0]?.ID))
  const needsIP = (v: RecordData) =>
    !["vless", "shadowsocks"].includes(selectedServer(v)?.Kind ?? "")
  return group(tr("Подключение"), [
    field("instance", tr("Сервер"), {
      type: "select",
      required: true,
      options: servers.map((s) => ({
        value: s.ID,
        label:
          (g.Names?.[s.ID] || s.ID) + " · " + (protocolNames[s.Kind] ?? s.Kind),
      })),
    }),
    ...(!multiple
      ? []
      : [
          select(
            "policy",
            tr("Политика"),
            policies.map((i) => i.ID)
          ),
        ]),
    field("address", tr("IPv4 клиента"), {
      optional: true,
      placeholder: tr("Автоматически"),
      help: tr(
        "Оставьте поле пустым для автоматического выбора или укажите свободный адрес из подсети сервера."
      ),
      visibleWhen: needsIP,
    }),
    field("address6", tr("IPv6 клиента"), {
      optional: true,
      placeholder: tr("Автоматически"),
      visibleWhen: (v) => needsIP(v) && Boolean(selectedServer(v)?.Address6),
    }),
  ])
}

export function newUserDialog(
  g: Gateway,
  refresh: () => void,
  title: string,
  created: (page: "users" | "profiles", id: string) => void
): DialogSpec {
  const connection = profileConnectionFields(g)
  const instance = connection.find((f) => f.key === "instance")?.options?.[0]
    ?.value
  const user = changeDialog(
    g,
    refresh,
    title,
    "user",
    [{ ...resourceName, label: tr("Имя пользователя") }],
    {},
    false,
    (id) => created("users", id)
  )
  user.action = tr("Добавить")
  if (!instance)
    return {
      ...user,
      description:
        g.Name +
        " · " +
        tr(
          "На шлюзе нет VPN-сервера. Сейчас можно добавить только пользователя."
        ),
    }
  const profile = changeDialog(
    g,
    refresh,
    title,
    "create",
    [],
    { kind: "profile" },
    false,
    (id) => created("profiles", id)
  )
  const optionalName = (key: string, label: string) =>
    field(key, label, {
      optional: true,
      resourceName: true,
      section: tr("Подключение"),
      placeholder: tr("Как у пользователя"),
      visibleWhen: (v) => !!v.issue,
    })
  return {
    ...user,
    description: g.Name,
    values: { issue: true, instance },
    fields: [
      ...user.fields!,
      field("issue", tr("Добавить устройство и выдать профиль"), {
        section: tr("Подключение"),
        type: "checkbox",
      }),
      optionalName("devicename", tr("Имя устройства")),
      optionalName("profilename", tr("Имя профиля")),
      ...connection.map((f) => ({
        ...f,
        visibleWhen: (v: RecordData) =>
          !!v.issue && (!f.visibleWhen || f.visibleWhen(v)),
      })),
    ],
    submit: ({ issue, name, devicename, profilename, ...settings }, signal) =>
      issue
        ? profile.submit!(
            {
              ...settings,
              owner: "+",
              username: name,
              device: "+",
              devicename: devicename || name,
              name: profilename || name,
            },
            signal
          )
        : user.submit!({ name }, signal),
  }
}

export function creationFields(g: Gateway, kind: string): FormField[] {
  const fields = [resourceName]
  const tunnel = kind !== "vless" && kind !== "shadowsocks"
  if (kind === "device")
    return [
      ...fields,
      field("owner", tr("Пользователь"), {
        type: "select",
        required: true,
        options: [
          ...new Map(
            g.Accounts.filter((a) => !a.Disabled).map((a) => [
              a.User,
              a.Name || a.User,
            ])
          ),
        ].map(([value, label]) => ({ value, label })),
      }),
    ]
  if (kind === "profile") {
    const users = new Map<string, string>()
    const devices = new Map<string, { value: string; label: string }[]>()
    for (const a of g.Accounts) {
      if (a.Disabled) continue
      users.set(a.User, a.Name || a.User)
      if (!a.Device || a.DeviceDisabled) continue
      const list = devices.get(a.User) ?? []
      list.push({ value: a.Device, label: g.Names?.[a.Device] || a.Device })
      devices.set(a.User, list)
    }
    const newDevice = { value: "+", label: tr("Новое устройство") }
    const devicesFor = (v: RecordData) => devices.get(String(v.owner)) ?? []
    const customName = (
      key: string,
      label: string,
      visibleWhen: (v: RecordData) => boolean
    ) =>
      field(key, label, {
        optional: true,
        resourceName: true,
        placeholder: tr("Как у профиля"),
        visibleWhen,
      })
    return [
      ...group(tr("Пользователь и устройство"), [
        { ...resourceName, label: tr("Имя профиля") },
        field("owner", tr("Пользователь"), {
          type: "select",
          required: true,
          options: [
            { value: "+", label: tr("Новый пользователь") },
            ...Array.from(users, ([value, label]) => ({ value, label })),
          ],
        }),
        customName(
          "username",
          tr("Имя пользователя"),
          (v) => !v.owner || v.owner === "+"
        ),
        field("device", tr("Устройство"), {
          type: "select",
          required: true,
          options: [newDevice],
          optionsWhen: (v) => [newDevice, ...devicesFor(v)],
          visibleWhen: (v) => devicesFor(v).length > 0,
        }),
        customName(
          "devicename",
          tr("Имя устройства"),
          (v) => !devicesFor(v).some((d) => d.value === v.device)
        ),
      ]),
      ...profileConnectionFields(g),
    ]
  }
  if (tunnel)
    fields.push(
      field("address", tr("IPv4 интерфейса / CIDR"), {
        required: true,
      }),
      address6
    )
  if (section(kind) === "exits") {
    fields.push(exitCheck)
    fields.push(
      field("endpoint", tr("IP и порт выхода"), {
        required: true,
        placeholder: "192.0.2.1:51820",
      })
    )
    if (kind !== "socks5-exit")
      fields.push(
        { ...port, required: true },
        field("public", tr("Публичный ключ"), { required: true })
      )
    if (kind === "wg-exit" || kind === "awg-exit")
      fields.push(
        number("checkseconds", tr("Интервал проверки в группе, s"), {
          max: 300,
          placeholder: "0",
        }),
        number("failurethreshold", tr("Порог неудачных проверок"), {
          max: 10,
          min: 1,
          placeholder: "1",
        })
      )
    if (kind === "warp-exit")
      fields.push(
        field("assigned", "IPv4 WARP", { required: true }),
        field("assigned6", "IPv6 WARP"),
        json("reserved", tr("Reserved · массив из трёх байтов"))
      )
  } else {
    fields.push(...listener(kind))
    if (kind === "vless")
      fields.push(
        field("sni", "SNI", { required: true }),
        field("target", tr("Адрес Reality · IP:443"), { required: true })
      )
  }
  if (section(kind) === "server") {
    const primary = [
      "name",
      "endpoint",
      "autoport",
      "port",
      "address",
      "address6",
      "sni",
      "target",
    ]
    return [
      ...primary.flatMap((key) => fields.filter((f) => f.key === key)),
      ...group(
        advanced,
        fields.filter((f) => !primary.includes(f.key))
      ),
    ]
  }
  return fields
}

const expiry = (label: string) =>
  field("expires", label, {
    type: "datetime-local",
    step: 1,
    help: tr("Время UTC. Оставьте поле пустым, чтобы снять ограничение."),
  })
const factors = { B: 1n, MiB: 1n << 20n, GiB: 1n << 30n }
const quotaNames = Object.keys(factors).filter(
  (key): key is keyof typeof factors => Object.hasOwn(factors, key)
)
export function quotaBytes(input: unknown, unit: unknown) {
  const text = String(input).trim().replace(",", ".")
  const scale = factors[quotaNames.find((key) => key === unit) ?? "B"]
  if (text.length <= 64 && /^\d+(?:\.\d+)?$/.test(text)) {
    const [whole, fraction = ""] = text.split(".")
    const divisor = 10n ** BigInt(fraction.length)
    const numerator = BigInt(whole + fraction) * scale
    if (numerator % divisor === 0n && numerator / divisor < 1n << 63n)
      return String(numerator / divisor)
  }
  throw Error(tr("Укажите целое число байтов в допустимом диапазоне."))
}
const quotaUnits: FormField = {
  key: "unit",
  type: "select",
  label: tr("Единица измерения"),
  options: quotaNames.map((value) => ({ value, label: value })),
}
export const editFields = (kind: string): Record<string, FormField[]> => ({
  "panel-access-user": [panelAccess],
  listener: listener(kind),
  ipv6: [address6],
  port: [port],
  global: [
    field("quota", tr("Общий лимит в месяц"), {
      required: true,
      help: tr("0 — без лимита. Между замерами возможен перерасход."),
    }),
    quotaUnits,
  ],
  limit: [
    field("quota", tr("Лимит на шлюзе в месяц"), {
      required: true,
      help: tr(
        "0 снимает лимит трафика. Дата окончания доступа сохраняется. Между замерами возможен перерасход."
      ),
    }),
    quotaUnits,
    expiry(tr("Доступ на этом шлюзе до")),
  ],
  "expire-device": [expiry(tr("Срок устройства"))],
  "expire-user": [expiry(tr("Срок пользователя"))],
})

export function changeDialog(
  g: Gateway,
  refresh: () => void,
  title: string,
  action: string,
  fields: FormField[],
  values: RecordData,
  danger = false,
  created?: (id: string) => void
): DialogSpec {
  const quota = action === "global" || action === "limit"
  if (quota) {
    const id = String(values.id)
    const exact = action === "global" ? g.ExactGlobal?.[id] : g.ExactQuota?.[id]
    const amount = BigInt(String(exact ?? values.quota ?? 0))
    const unit = amount
      ? (quotaNames.findLast((key) => amount % factors[key] === 0n) ?? "B")
      : "B"
    values = { ...values, unit, quota: String(amount / factors[unit]) }
  }
  // Extended ISO years cannot round-trip through datetime-local.
  const unixExpiry =
    fields.some((f) => f.type === "datetime-local") &&
    Number(values.expires) >= 253_402_300_800
  if (unixExpiry) {
    fields = fields.map((f) =>
      f.key === "expires"
        ? {
            ...f,
            type: "text",
            help: tr(
              "Срок в секундах Unix. Оставьте поле пустым, чтобы снять ограничение."
            ),
          }
        : f
    )
    const exact =
      action === "limit"
        ? g.ExactUntil
        : action === "expire-device"
          ? g.ExactDeviceExpiry
          : g.ExactExpiry
    values = {
      ...values,
      expires: exact?.[String(values.id)] ?? String(values.expires),
    }
  }
  const request = ["backup", "restart", "probe"].includes(action)
    ? uuidV7()
    : ""
  return {
    title,
    ...(values.id
      ? {
          description:
            values.id === g.ID
              ? g.Name
              : g.Names?.[String(values.id)] ||
                g.Accounts.find((a) => a.User === values.id)?.Name ||
                String(values.id),
        }
      : {}),
    fields: fields.map((f) =>
      f.type === "json" ? { ...f, section: advanced } : f
    ),
    ...(fields.some((f) => f.type === "json" || f.section === advanced)
      ? {
          collapsibleSections: {
            [advanced]: Boolean(values.rules || values.fallbacks),
          },
        }
      : {}),
    values: fields.some((f) => f.type === "datetime-local")
      ? { ...values, expires: utcInput(Number(values.expires)) }
      : values,
    danger,
    action: danger || !fields.length ? title : tr("Применить"),
    submit: async (draft, signal) => {
      const data = new URLSearchParams({
        action,
        gateway: g.ID,
        revision: String(g.Revision),
        request,
        replace: action,
      })
      const payload: RecordData = { id: values.id, ...draft }
      if (action === "create" && values.kind === "profile") {
        const { only, multiple } = routingPolicies(g.Items)
        if (!multiple) payload.policy = only?.ID ?? "+"
        payload.device ??= "+"
        if (payload.device !== "+") delete payload.owner
      }
      if (quota) {
        payload.quota = quotaBytes(draft.quota, draft.unit)
        delete payload.unit
      }
      if (values.accessRevisions)
        payload.accessRevisions = values.accessRevisions
      delete payload.preset
      if ("expires" in draft) {
        const input = String(draft.expires ?? "")
        if (unixExpiry && input) {
          if (!/^[1-9]\d{0,18}$/.test(input) || BigInt(input) >= 1n << 63n) {
            throw new RangeError(tr("Проверьте срок доступа."))
          }
          payload.expires = input
        } else {
          payload.expires = input ? utcSeconds(input) : 0
        }
      }
      if (action === "create" || action === "edit-exit")
        payload.kind = values.kind
      if (values.kind === "ikev2" && ["create", "listener"].includes(action))
        payload.port = 500
      for (const [key, value] of Object.entries(payload)) {
        if (value == null || value === false) continue
        data.set(
          key,
          typeof value === "object"
            ? JSON.stringify(value)
            : value === true
              ? "on"
              : String(value)
        )
      }
      if (
        !data.get("dns") &&
        (Number(data.get("dnsttl")) ||
          Number(data.get("dnstimeout")) ||
          ["tcp", "dot", "doh"].includes(data.get("transport") ?? "") ||
          data.has("clientdns") ||
          data.has("dnsredirect") ||
          data.has("dnshistory") ||
          data.get("dnsfallback"))
      )
        throw Error(tr("Укажите DNS для клиентов."))
      const response = await panelRequest("/change", {
        method: "POST",
        headers: { Accept: "application/json" },
        body: data,
        signal,
        redirect: "error",
      })
      if (response.status === 409) {
        if (
          response.headers
            .get("Content-Type")
            ?.startsWith("application/json") &&
          values.kind === "policy"
        )
          throw await policyError(response)
        switch (response.headers.get("Netaro-Conflict")) {
          case "access":
            throw Error(
              tr(
                "Состав или настройки шлюзов изменились. Откройте подтверждение заново."
              )
            )
          case "profile":
            throw Error(
              tr("Для этого устройства уже есть профиль на выбранном сервере.")
            )
          case "user":
            throw Error(
              tr(
                "Пользователь с таким именем уже существует. Выберите его в списке."
              )
            )
        }
      }
      if (response.status !== 204)
        throw new Error(
          featureError(response) ||
            (await response.text()).slice(0, 500) ||
            tr("Не удалось выполнить операцию")
        )
      refresh()
      const id = response.headers?.get("Netaro-Created")
      if (id) created?.(id)
    },
  }
}

export function hasFeature(g: Gateway, feature: string) {
  return g.AgentFeatures?.split(",").includes(feature) === true
}

export function supportsSuspension(g: Gateway) {
  return hasFeature(g, "profile-suspension-v1")
}

export function compatibilityState(g: Gateway) {
  const missing = (g.FeatureCatalog ?? []).filter((id) => !hasFeature(g, id))
  const blocked = (g.RequiredFeatures ?? []).filter((id) => !hasFeature(g, id))
  return { missing, blocked }
}

const featureLabels: Record<string, string> = {
  "profile-panel-access-v1": tr("Доступ к админке"),
  "profile-suspension-v1": tr("Отключение с сохранением IP и ключей"),
  "exit-rollback-v1": tr("Замена выхода с автоматическим откатом"),
  "awg-engine-switch-v1": tr("Переключение движка AmneziaWG с откатом"),
  "routing-rulesets-v1": tr("Именованные правила и списки маршрутизации"),
  "routing-strict-v1": tr("Строгая маршрутизация и ограничения доступа"),
  "source-protection-v1": tr("Пробная блокировка источников и откат"),
  "dual-stack-v1": tr("Совместная работа IPv4 и IPv6"),
  "awg-settings-v1": tr("Версии и параметры обфускации AmneziaWG"),
  "amnezia-dns-v1": "Amnezia DNS",
  "dns-exit-v1": tr("Выход для DNS"),
  "dns-advanced-v1": tr("DoH, DoT, резервный DNS, перехват и история"),
  "exit-balancing-v1": tr("Балансировка и резервные выходы"),
  "traffic-limits-v1": tr("Лимиты скорости и месячные квоты правил"),
  "client-options-v1": tr("MTU, Keepalive и входные адреса клиентов"),
  "agent-pull-v1": tr("Загрузка сборок агентами"),
  "remote-update-v1": tr("Удалённое обновление агента"),
}

export function featureLabel(id: string) {
  return featureLabels[id] ?? id
}

export function featureError(response: Response) {
  const id = response.headers?.get("Netaro-Features")
  if (response.status === 409 && id)
    return tr(
      "Для функции «{0}» обновите агент. Подробности в разделе «Совместимость».",
      featureLabel(id)
    )
}

export function incompatibleGateways(
  gateways: Gateway[],
  current: Gateway,
  action: string,
  target: string
) {
  if (action === "disable-profile")
    return supportsSuspension(current) ? [] : [current]
  if (action !== "disable-device" && action !== "disable-user") return []
  const field = action === "disable-device" ? "Device" : "Owner"
  return gateways.filter(
    (gateway) =>
      !supportsSuspension(gateway) &&
      gateway.Items.some(
        (p) => p.Kind === "profile" && !p.Disabled && p[field] === target
      )
  )
}

function activeProfile(item: Item) {
  return item.Kind === "profile" && !item.Disabled
}

export function withRates(list: Gateway[], previous?: Gateway[]) {
  const previousById = new Map(
    previous?.map((gateway) => [gateway.ID, gateway])
  )
  return list.map((g) => {
    const old = previousById.get(g.ID)
    if (!old || g.Stale || old.Stale) return g
    let repeated = false
    let advanced = false
    let rxBps = 0,
      txBps = 0
    for (const item of g.Items) {
      if (!activeProfile(item)) continue
      const a = old.States[item.ID],
        b = g.States[item.ID]
      if (
        !a ||
        !b ||
        a.Missing ||
        b.Missing ||
        a.Generation !== b.Generation ||
        b.RX < a.RX ||
        b.TX < a.TX
      )
        return g
      const elapsed = Number(b.Measured) - Number(a.Measured)
      if (elapsed === 0) {
        if (a.RX !== b.RX || a.TX !== b.TX) return g
        repeated = true
        continue
      }
      advanced = true
      if (!(elapsed > 0 && elapsed <= 90)) return g
      // Profile counters restart each UTC month, even if both already grew past the old totals.
      if (
        new Date(Number(a.Measured) * 1000).getUTCMonth() !==
        new Date(Number(b.Measured) * 1000).getUTCMonth()
      )
        return g
      rxBps += (b.RX - a.RX) / elapsed
      txBps += (b.TX - a.TX) / elapsed
    }
    if (repeated) {
      if (advanced || !old.Rates) return g
      const previousIDs = new Set(
        old.Items.filter(activeProfile).map((p) => p.ID)
      )
      for (const item of g.Items) {
        if (activeProfile(item) && !previousIDs.delete(item.ID)) return g
      }
      return previousIDs.size ? g : { ...g, Rates: old.Rates }
    }
    return { ...g, Rates: { rxBps, txBps } }
  })
}

export function resourceState(g: Gateway, item: Item) {
  if (g.Released?.[item.ID] === true) return "revoked"
  const s = g.States[item.ID]
  if (g.Revoking?.[item.ID] === true) return s?.Problem ? "error" : "revoking"
  if (
    item.Kind === "profile" &&
    item.Disabled &&
    !g.Stale &&
    s?.Applied === item.Generation &&
    !s.Problem
  )
    return "disabled"
  return g.AwaitingRevision
    ? "pending"
    : g.Stale
      ? "stale"
      : s?.Problem
        ? "error"
        : s?.Applied !== item.Generation
          ? "pending"
          : s.Blocked
            ? "stopped"
            : s.State
}
