import { TrafficSourcePicker } from "./traffic-source-picker"
import { dnsServerFields } from "./dns-fields"
import { dnsPresets } from "./dns-presets"
import { ReleaseVersion } from "./release-version"
import { newerRelease, sameVersion } from "./update-version"
import type { Plan } from "./agent-rollout"
import { post, useMonitor } from "./monitor-api"
import { ruleName, ruleSets, routingDefault } from "./routing-default"
import { toast } from "sonner"
import { panelRequest } from "./browser-session"
import { useRateUnit } from "./use-rate-unit"
import { rate, trafficTotals, volume } from "./traffic-units"
import { RateSwitch, TrafficChart, TrafficView } from "./traffic-card"
import { Picker, PickerOption } from "@/components/ui/picker"
import { Input } from "@/components/ui/input"
import { Switch } from "@/components/ui/switch"
import {
  Shield,
  Globe2,
  Database,
  Pencil,
  Server,
  Network,
  ArrowUpRight,
  Users,
} from "lucide-react"
import { SectionCard, SettingRow } from "./admin-pages"
import { ItemGroup, ItemSeparator } from "@/components/ui/item"
import { FactGrid } from "./ui"
import { NetworkDiagnostics } from "./service-tools"
import { usagePercent } from "./resource-usage"
import { validArchivePassword } from "./archive-password"
import { useHistoryHour } from "./hooks"
import {
  isSamples,
  isGatewayRates,
  inTrafficWindow,
  sampleRates,
  trafficTimeline,
  withHistoryGaps,
  hostHistory,
  hostWindows,
  type HostPeriod as Period,
  type HostReading,
} from "./traffic-history"
import { config, SeriesMark } from "./chart-series"
import { lazy, Suspense, useState, useEffect } from "react"
import { Button } from "@/components/ui/button"
import {
  Card,
  CardContent,
  CardHeader,
  CardTitle,
  CardDescription,
  CardAction,
} from "@/components/ui/card"
import { Loading, Notice, type DialogSpec, type FormField } from "./ui"
import { tr, fullTimestamp, locale } from "./locale"
import {
  hasFeature,
  routeLabel,
  ruleExitLabel,
  type Gateway,
  type Item,
} from "./master"
import { bytes, dateTime, type RecordData } from "./api"
const date = (v: number) => fullTimestamp(v * 1000)
const failed = () => tr("Не удалось выполнить операцию")

export function Activate({
  digest,
  show,
  g,
}: {
  digest?: string
  show: Show
  g?: Gateway
}) {
  if (g && !hasFeature(g, "remote-update-v1"))
    return (
      <span className="text-xs text-muted-foreground">
        {tr("Обновите агент на самом шлюзе")}
      </span>
    )
  if (!digest) return null
  const title = tr("Установить сборку")
  return (
    <Button
      variant="outline"
      disabled={!!g && (g.Stale || g.Revision !== g.Report.Applied)}
      onClick={() =>
        show({
          title,
          description: tr(
            "Сверьте SHA-256 и подтвердите перезапуск. Сначала обновите один шлюз и проверьте его состояние."
          ),
          content: (
            <p className="font-mono break-all">
              {g?.Name || tr("Мастер")} · {digest}
            </p>
          ),
          fields: [],
          danger: true,
          action: tr("Подтвердить"),
          submit: async (_v, signal) => {
            await post(
              "maintenance",
              {
                action: "activate-release",
                digest,
                gateway: g?.ID ?? "",
                id: g?.ID ?? "",
                revision: String(g?.Revision ?? 0),
              },
              signal
            )
          },
        })
      }
    >
      {title}
    </Button>
  )
}
type SystemInfo = {
  Plan?: Plan
  Latest: string
  Prerelease: boolean
  GitHubLatest: string
  Channel: string
  Branch: string
  Step?: { ID: string; Gateway: string; Digest: string; Started: number }
  Candidate?: string
  Pending: { ID: string; Expires: number }[]
  Backup: boolean
  Release: string
  Names: string[]
  Algorithm: string
  Fingerprint: string
  ValidUntil: number
}
type Show = (spec: DialogSpec) => void
const nameHint = () =>
  tr("До 64 символов. Очистите поле, чтобы вернуть стандартное имя.")
const nameError = () => tr("Имя шлюза не может быть длиннее 64 символов.")

async function saveGatewayName(
  g: Gateway,
  name: string,
  refresh: () => void,
  signal?: AbortSignal
) {
  const value = name.trim()
  if (Array.from(value).length > 64) throw new Error(nameError())
  if (value === g.CustomName || value === g.Name) return
  await post("name", { id: g.ID, name: value }, signal)
  refresh()
}

export function GatewayName({
  g,
  refresh,
}: {
  g: Gateway
  refresh: () => void
}) {
  const [draft, setDraft] = useState<string>()
  const [saving, setSaving] = useState(false)
  const [error, setError] = useState("")
  const cancel = () => {
    setDraft(undefined)
    setError("")
  }
  if (draft === undefined)
    return (
      <div className="flex items-center justify-end gap-2">
        <span className="min-w-0 wrap-anywhere">{g.Name}</span>
        <Button variant="outline" size="sm" onClick={() => setDraft(g.Name)}>
          <Pencil data-icon="inline-start" />
          {tr("Переименовать")}
        </Button>
      </div>
    )
  const value = draft.trim()
  const tooLong = Array.from(value).length > 64
  return (
    <form
      className="grid max-w-full min-w-0 gap-1.5"
      onKeyDown={(e) => {
        if (e.key === "Escape" && !saving) cancel()
      }}
      onSubmit={async (e) => {
        e.preventDefault()
        if (saving || tooLong) return
        setSaving(true)
        try {
          await saveGatewayName(g, draft, refresh)
          cancel()
        } catch {
          setError(tr("Не удалось сохранить имя шлюза. Повторите попытку."))
        } finally {
          setSaving(false)
        }
      }}
    >
      <div className="flex flex-wrap justify-end gap-2">
        <Input
          autoFocus
          onFocus={(e) => e.currentTarget.select()}
          aria-label={tr("Имя шлюза")}
          aria-describedby="gateway-name-hint"
          aria-invalid={tooLong}
          name="gateway-name"
          className="min-w-0 flex-1 basis-52"
          value={draft}
          disabled={saving}
          onChange={(e) => {
            setDraft(e.target.value)
            setError("")
          }}
        />
        <div className="flex gap-2">
          <Button
            type="button"
            disabled={saving}
            variant="outline"
            onClick={cancel}
          >
            {tr("Отмена")}
          </Button>
          <Button
            type="submit"
            disabled={
              saving || tooLong || value === g.CustomName || value === g.Name
            }
          >
            {value ? tr("Сохранить") : tr("Сбросить имя")}
          </Button>
        </div>
      </div>
      <span
        id="gateway-name-hint"
        className={
          tooLong || error
            ? "text-xs text-destructive"
            : "text-xs text-muted-foreground"
        }
        aria-live="polite"
      >
        {tooLong ? nameError() : error || nameHint()}
      </span>
    </form>
  )
}

export function rename(g: Gateway, refresh: () => void): DialogSpec {
  return {
    title: tr("Переименовать шлюз"),
    fields: [{ key: "name", label: tr("Имя шлюза"), help: nameHint() }],
    values: { name: g.Name },
    action: tr("Сохранить"),
    submit: async (v, signal) =>
      saveGatewayName(g, String(v.name ?? ""), refresh, signal),
  }
}
export function archiveFields(required = false): FormField[] {
  return [
    {
      key: "backup_pw",
      type: "password",
      autoComplete: "new-password",
      label: tr("Пароль резервных копий"),
      required,
      help: tr(
        "Используйте отдельный пароль длиной от 12 символов до 1024 байт в UTF-8. Сохраните его для восстановления."
      ),
    },
    {
      key: "repeat_pw",
      type: "password",
      autoComplete: "new-password",
      label: tr("Повторите пароль"),
      required,
    },
  ]
}
export function archivePass(v: RecordData) {
  const pw = String(v.backup_pw ?? "")
  if (pw !== String(v.repeat_pw ?? ""))
    throw Error(tr("Введённые пароли различаются."))
  if (pw && !validArchivePassword(pw))
    throw Error(
      tr(
        "Используйте отдельный пароль длиной от 12 символов до 1024 байт в UTF-8. Сохраните его для восстановления."
      )
    )
  return pw
}
export function downloadDialog(
  backup: boolean,
  done: () => void,
  hostKey = false
): DialogSpec {
  return {
    title: backup ? tr("Скачать копию мастера") : tr("Скачать приглашение"),
    description: backup
      ? hostKey
        ? tr("Оставьте пароль пустым, чтобы использовать ключ мастера.")
        : tr("Для восстановления потребуется пароль копии.")
      : tr("Мастер"),
    fields: backup
      ? [
          { key: "cluster", type: "switch", label: tr("Скачать комплект") },
          ...archiveFields(!hostKey),
        ]
      : [],
    action: backup ? tr("Скачать копию") : tr("Скачать приглашение"),
    submit: async (v, signal) => {
      const cluster = backup && !!v.cluster
      const res = await post(
        backup ? "backup" : "invite",
        {
          ...(cluster ? { delivery: "cluster" } : {}),
          ...(backup ? { archive_password: archivePass(v) } : {}),
        },
        signal
      )
      const a = document.createElement("a")
      a.href = URL.createObjectURL(await res.blob())
      a.download = cluster
        ? "netaro.zip"
        : backup
          ? "master.bin"
          : "invitation.json"
      a.click()
      setTimeout(() => URL.revokeObjectURL(a.href), 30000)
      done()
    },
  }
}

function recoveryDialog(): DialogSpec {
  return {
    title: tr("Восстановить из копий"),
    description: tr(
      "Выберите ZIP в поле «Мастер» или укажите отдельные архивы мастера и шлюзов. До 64 MiB на файл. Новый комплект будет создан отдельно. Для переключения потребуется остановить службы и заменить каталоги."
    ),
    fields: [
      {
        key: "archive_password",
        type: "password",
        label: tr("Пароль зашифрованной копии"),
        autoComplete: "new-password",
        help: tr("Оставьте пароль пустым, чтобы использовать ключ мастера."),
      },
      {
        key: "preview",
        type: "switch",
        label: tr("Только проверить архив и удалить временные файлы"),
      },
      { key: "master", type: "file", label: tr("Мастер"), required: true },
      { key: "agent", type: "file", multipleFiles: true, label: tr("Шлюзы") },
    ],
    action: tr("Продолжить"),
    submit: async (v, signal) => {
      const data = new FormData()
      if (v.archive_password)
        data.append("archive_password", String(v.archive_password))
      const master = v.master
      if (!(master instanceof File))
        throw Error(tr("Не удалось выполнить операцию"))
      data.append(
        master.name.toLowerCase().endsWith(".zip") ? "bundle" : "master",
        master
      )
      const agents = v.agent ?? []
      if (!Array.isArray(agents))
        throw Error(tr("Не удалось выполнить операцию"))
      for (const file of agents) {
        if (!(file instanceof File))
          throw Error(tr("Не удалось выполнить операцию"))
        if (file.name) data.append("agent", file)
      }
      const response = await panelRequest(
        v.preview ? "/console/recover?preview=1" : "/console/recover",
        {
          method: "POST",
          body: data,
          signal,
        }
      )
      if (!response.ok)
        throw Error(
          response.status === 409
            ? tr(
                "Проверьте ключ, полноту комплекта и состояние резервного копирования."
              )
            : failed()
        )
      const info = await response.json()
      return {
        content: (
          <>
            <p>
              {v.preview
                ? tr("Проверка пройдена. Копия установки не сохранена.")
                : tr(
                    "Восстановлено в отдельный каталог. Активная установка не изменена."
                  )}
            </p>
            <pre className="break-all whitespace-pre-wrap">
              {info.Directory}
              {"\n"}
              {info.Report}
            </pre>
            {info.Password && (
              <p>
                {tr("Новый пароль")} <code>{info.Password}</code>
              </p>
            )}
          </>
        ),
      }
    },
  }
}
export function Enrollment({
  pendingOnly = false,
  show,
}: {
  show: Show
  pendingOnly?: boolean
}) {
  const [revision, set] = useState(0)
  const { data, error } = useMonitor<SystemInfo>("/console/system", revision)
  if (pendingOnly && !data?.Pending?.length) return null
  return (
    <Card>
      <CardHeader>
        <CardTitle>
          {pendingOnly ? tr("Активные приглашения") : tr("Подключить шлюз")}
        </CardTitle>
        <CardDescription>
          {tr(
            "Передайте файл агенту через netaro join. Приглашение действует 10 минут и используется один раз."
          )}
        </CardDescription>
        {!pendingOnly && (
          <CardAction>
            <Button
              variant="outline"
              onClick={() =>
                show(downloadDialog(false, () => set((v) => v + 1)))
              }
            >
              {tr("Скачать приглашение")}
            </Button>
          </CardAction>
        )}
      </CardHeader>
      {error && (
        <CardContent>
          <Notice error={error || ""} />
        </CardContent>
      )}
      {data && data.Pending.length > 0 && (
        <CardContent>
          {data.Pending.map((i) => (
            <div
              key={i.ID}
              className="flex flex-wrap items-center justify-between gap-2 border-t py-2 text-sm"
            >
              <code>{i.ID}</code>
              {date(i.Expires)}
              <Button
                variant="outline"
                size="sm"
                onClick={() =>
                  show({
                    title: tr("Отозвать приглашение"),
                    description: i.ID,
                    danger: true,
                    action: tr("Отозвать"),
                    fields: [],
                    submit: async (_v, signal) => {
                      await post("cancel", { id: i.ID }, signal)
                      set((v) => v + 1)
                    },
                  })
                }
              >
                {tr("Отозвать")}
              </Button>
            </div>
          ))}
        </CardContent>
      )}
    </Card>
  )
}
function isPeriod(value: string): value is Period {
  return Object.hasOwn(hostWindows, value)
}
const periods = Object.keys(hostWindows).filter(isPeriod)
const periodLabels: Record<Period, string> = {
  "15m": tr("15 минут"),
  "1h": tr("1 час"),
  "3h": tr("3 часа"),
  "6h": tr("6 часов"),
  "24h": tr("24 часа"),
  "7d": tr("7 дней"),
  "30d": tr("30 дней"),
  "3mo": tr("За 3 месяца"),
}
function Periods({
  value,
  change,
}: {
  value: Period
  change: (period: Period) => void
}) {
  return (
    <div
      role="group"
      aria-label={tr("Период")}
      className="flex min-h-7 flex-wrap items-center gap-1"
    >
      {periods.map((v) => (
        <Button
          size="sm"
          key={v}
          aria-pressed={v === value}
          variant={value === v ? "secondary" : "ghost"}
          onClick={() => change(v)}
        >
          {periodLabels[v]}
        </Button>
      ))}
    </div>
  )
}

export function TrafficHistory({
  openHistory,
  g,
  probe,
}: {
  openHistory: () => void
  g: Gateway
  probe: (
    item: Item
  ) => { label: string; disabled?: boolean; act: () => void } | undefined
}) {
  const [period, change] = useState<Period>("24h")
  const [showResources, setShowResources] = useState(false)
  const { hour, setHour, anchor, end } = useHistoryHour()
  const [attempt, retry] = useState(0)
  const gatewayGroup = {
    key: "gateway",
    label: tr("Шлюз"),
    icon: Network,
    items: [],
  }
  const groups = [
    gatewayGroup,
    {
      key: "server",
      label: tr("Серверы"),
      icon: Server,
      items: g.Items.filter(
        (i) => i.Port && i.Kind !== "profile" && !i.Kind.endsWith("-exit")
      ),
    },
    {
      key: "exit",
      label: tr("Выходы"),
      icon: ArrowUpRight,
      items: g.Items.filter((i) => i.Kind.endsWith("-exit")),
    },
    {
      key: "profile",
      label: tr("Профили"),
      icon: Users,
      items: g.Items.filter((i) => i.Kind === "profile"),
    },
  ]
  const [source, setSource] = useState("gateway")
  const [selected, select] = useState<Record<string, string>>({})
  const group =
    groups.find((v) => v.key === source && v.items.length) ?? gatewayGroup
  const item =
    group.items.find((i) => i.ID === selected[group.key]) ?? group.items[0]
  const name = (i: Item) => g.Names?.[i.ID] || i.ID
  const check = group.key === "exit" && item && probe(item)
  const range = hour ? "detail" : period
  const id = item?.ID ?? "gateway"
  const { data: settings } = useMonitor<{
    Preferences: { ExitHistory: boolean }
  }>(group.key === "exit" ? "/console/lists?providers" : null)
  const disabledHistory = settings?.Preferences?.ExitHistory === false
  const { data: raw, error: loadError } = useMonitor<unknown>(
    "/console/traffic?" + new URLSearchParams({ gateway: g.ID, id, range }),
    attempt
  )
  const resourceToggle = (
    <div className="flex items-center text-sm font-medium">
      <Switch
        name="show-resources"
        label={tr("Ресурсы шлюза")}
        checked={showResources}
        onChange={(event) => setShowResources(event.currentTarget.checked)}
      />
    </div>
  )
  const resources = showResources && <HostHistory g={g} period={period} />
  const samples = item && isSamples(raw) ? raw : undefined
  const totals = !item && isGatewayRates(raw) ? raw : undefined
  const data = samples ?? totals
  const error =
    loadError ??
    (raw !== undefined && !data
      ? tr("Сервер вернул ответ в неожиданном формате.")
      : undefined)
  const rates =
    samples && item
      ? sampleRates(samples, hour ? "1h" : period, item.Kind === "profile")
      : (totals ?? []).map((s) => ({
          time: s.Bucket * 60000,
          rxBytes: s.RXRate === null ? undefined : s.RXBytes,
          txBytes: s.TXRate === null ? undefined : s.TXBytes,
          rx: s.RXRate ?? undefined,
          tx: s.TXRate ?? undefined,
          latency: s.SyncMicros ? s.SyncMicros / 1000 : undefined,
        }))
  const timeline = trafficTimeline(
    hour ? "1h" : period,
    end ?? Math.max(anchor, rates.at(-1)?.time ?? 0)
  )
  const points = rates
    .filter((p) => inTrafficWindow(p.time, timeline.domain))
    .map((p) => ({
      at_ms: p.time,
      rxBytes: p.rxBytes,
      txBytes: p.txBytes,
      rxBps: p.rx,
      txBps: p.tx,
      latency_ms: p.latency,
    }))
  return (
    <>
      <div className="grid min-w-0 gap-3">
        <div className="flex flex-wrap items-center justify-between gap-3">
          <div className="grid min-w-0 gap-1.5">
            <span className="text-xs font-medium text-muted-foreground">
              {tr("Источник трафика")}
            </span>
            <div
              role="group"
              aria-label={tr("Источник трафика")}
              className="grid grid-cols-2 gap-1 rounded-lg border bg-muted/40 p-1 sm:flex"
            >
              {groups.map(({ key, label, icon: Icon, items }) => (
                <Button
                  key={key}
                  size="sm"
                  variant={group.key === key ? "default" : "ghost"}
                  aria-pressed={group.key === key}
                  disabled={key !== "gateway" && !items.length}
                  onClick={() => setSource(key)}
                >
                  <Icon aria-hidden="true" />
                  {label}
                  {key !== "gateway" && (
                    <span className="text-xs tabular-nums opacity-70">
                      {items.length}
                    </span>
                  )}
                </Button>
              ))}
            </div>
          </div>
          {resourceToggle}
        </div>
        {!g.Items.length && (
          <p className="text-sm text-muted-foreground">
            {tr("На шлюзе нет ресурсов для измерения трафика")}
          </p>
        )}
      </div>
      {disabledHistory && (
        <div
          role="status"
          className="flex flex-wrap items-center gap-2 text-sm"
        >
          {tr("История трафика выключена")}
          <Button size="sm" variant="outline" onClick={openHistory}>
            {tr("Хранение истории")}
          </Button>
        </div>
      )}
      <TrafficView
        key={id}
        timeline={timeline}
        controls={
          item && (
            <div className="flex w-full min-w-0 flex-wrap items-center gap-2 sm:w-auto">
              <TrafficSourcePicker
                key={group.key}
                gateway={g}
                items={group.items}
                item={item}
                onChange={(v) => select({ ...selected, [group.key]: v })}
              />
              {check && (
                <Button
                  variant="outline"
                  disabled={check.disabled || g.Stale}
                  onClick={check.act}
                >
                  {check.label}
                </Button>
              )}
            </div>
          )
        }
        title={
          tr("История трафика") +
          " · " +
          (item ? name(item) : g.Name || tr("Шлюз"))
        }
        latencyLabel={tr("Ответ мастера")}
        exit={id}
        description={
          item
            ? tr("Средняя скорость между измерениями шлюза")
            : tr(
                "Средняя скорость по всем профилям. Приём и передача со стороны шлюза."
              )
        }
        history={{
          pending: !data && !error,
          ...(error !== undefined && { error }),
          ...(data
            ? {
                data: {
                  points,
                  from_ms: timeline.domain[0],
                  to_ms: timeline.domain[1],
                  step_ms: (hour ? 1 : hostWindows[period].step) * 60000,
                },
              }
            : {}),
        }}
        range={period}
        hour={hour}
        setHour={setHour}
        selectRange={(v) => {
          if (v && isPeriod(v)) {
            change(v)
            setHour("")
          }
        }}
        anchor={anchor}
        retry={() => retry((x) => x + 1)}
      />
      {points.some((p) => p.latency_ms === undefined) &&
        points.some((p) => p.latency_ms !== undefined) && (
          <p className="text-xs text-muted-foreground">
            {tr(
              "Разрыв линии ответа мастера означает, что за этот интервал нет замера задержки."
            )}
          </p>
        )}
      {item?.Kind === "profile" && <RuleUsage g={g} id={item.ID} />}
      {resources}
    </>
  )
}

export function History({
  g,
  initial = "",
  period,
}: {
  g: Gateway
  period?: Period
  initial?: string
}) {
  const profiles = g.Items.filter((i) => i.Kind === "profile")
  const [selected, select] = useState(initial)
  const id = profiles.find((i) => i.ID === selected)?.ID ?? profiles[0]?.ID
  const [local, range] = useState<Period>("24h")
  return id ? (
    <Card>
      <CardHeader>
        <CardTitle>{tr("Скорость")}</CardTitle>
        <CardDescription>
          {tr("Средняя скорость между измерениями шлюза")}
        </CardDescription>
        <CardAction className="flex flex-wrap gap-2">
          <select
            aria-label={tr("Профиль")}
            className="max-w-40 rounded-md border bg-background p-1 text-sm"
            value={id}
            onChange={(e) => select(e.target.value)}
          >
            {profiles.map((i) => (
              <option key={i.ID} value={i.ID}>
                {g.Names?.[i.ID] || i.ID}
              </option>
            ))}
          </select>
          {!period && <Periods value={local} change={range} />}
        </CardAction>
      </CardHeader>
      <CardContent>
        <Graph gateway={g.ID} id={id} period={period ?? local} />
        <RuleUsage g={g} id={id} />
      </CardContent>
    </Card>
  ) : null
}
function RuleUsage({ g, id }: { g: Gateway; id: string }) {
  const profile = g.Items.find((i) => i.ID === id)
  const policy = g.Items.find((i) => i.ID === profile?.Policy)
  const sets = ruleSets(policy)
  const route = routingDefault(policy)
  const rules = route.rules
  const rows = g.Report.RuleTraffic?.filter(
    (r) => r.Profile === id && (r.Up > 0 || r.Down > 0)
  )
  const destinations =
    g.Report.Destinations?.filter((r) => r.Profile === id) ?? []
  if (
    (!rows?.length && !destinations.length) ||
    g.Stale ||
    g.Report.Applied !== g.Revision
  )
    return null
  function trafficLabel(number: number) {
    if (!number) return tr("По умолчанию")
    const family = route.defaultFamily(number)
    if (family) {
      const target = routeLabel(g, route.mode)
      const blocked =
        family === "IPv6" &&
        g.Items.some((i) => route.mode === "exit:" + i.ID && !i.Address6)
      return (
        tr("По умолчанию") +
        " · " +
        family +
        " → " +
        (blocked
          ? tr("Блокировать") +
            " · " +
            tr("У выхода «{0}» нет IPv6-адреса.", target)
          : target)
      )
    }
    const rule = rules[number - 1]
    if (!rule) return "#" + number
    const set = sets[rule.Destination]
    return (
      "#" +
      number +
      " " +
      (set ? ruleName(set) : rule.Destination) +
      " → " +
      ruleExitLabel(g, route, rule.Exit)
    )
  }
  const names = new Map<string, Set<string>>()
  for (const q of g.Report.DNSHistory ?? []) {
    if (q.Policy !== profile?.Policy || (q.Profile && q.Profile !== id))
      continue
    for (const ip of q.Addresses ?? []) {
      const known = names.get(ip) ?? new Set<string>()
      known.add(q.Name)
      names.set(ip, known)
    }
  }
  return (
    <details className="mt-3 text-sm">
      <summary className="cursor-pointer">
        {tr("Трафик по правилам и популярные назначения")}
      </summary>
      {!!rows?.length && (
        <>
          <p className="my-2 text-muted-foreground">
            {tr(
              "Объём с последней загрузки правил шлюза, включая блокировки. Период графика на эти счётчики не влияет. До 1024 строк на шлюз."
            )}
          </p>
          <div className="max-h-72 overflow-auto">
            {rows?.map((row) => (
              <div
                key={row.Rule}
                className="flex flex-wrap justify-between gap-2 border-b py-2"
              >
                <span className="break-all">{trafficLabel(row.Rule)}</span>
                <span>
                  ↑ {bytes(row.Up)} · ↓ {bytes(row.Down)}
                </span>
              </div>
            ))}
          </div>
        </>
      )}
      {destinations.length > 0 && (
        <>
          <h4 className="mt-4 font-medium">{tr("Адреса назначения")}</h4>
          <p className="my-2 text-muted-foreground">
            {tr(
              "До 256 адресов на версию IP и направление. Запись исчезает через две минуты без трафика. Имена из истории DNS могут относиться к разным сайтам на одном IP."
            )}
          </p>
          <div className="max-h-72 overflow-auto">
            {destinations.map((row) => (
              <div
                key={row.Address}
                className="flex flex-wrap justify-between gap-2 border-b py-2"
              >
                <span className="break-all">
                  {row.Address}
                  {names.has(row.Address) && (
                    <span className="block text-muted-foreground">
                      {Array.from(names.get(row.Address) ?? []).join(", ")}
                    </span>
                  )}
                </span>
                <span>
                  ↑ {bytes(row.Up)} · ↓ {bytes(row.Down)}
                </span>
              </div>
            ))}
          </div>
        </>
      )}
    </details>
  )
}
function Graph({
  gateway,
  id,
  period,
}: {
  gateway: string
  id: string
  period: Period
}) {
  const { anchor } = useHistoryHour()
  const units = useRateUnit()
  const { data, error } = useMonitor<unknown>(
    "/console/traffic?" + new URLSearchParams({ gateway, id, range: period })
  )
  if (error) return <Notice error={error} />
  if (data === undefined) return <Loading />

  if (!isSamples(data))
    return <Notice error={tr("Сервер вернул ответ в неожиданном формате.")} />
  const points = sampleRates(data, period, true)
  const last = points.at(-1)
  const totals = trafficTotals(points)
  return totals ? (
    <Suspense fallback={<Loading />}>
      <div className="flex flex-wrap items-center justify-between gap-2 text-sm tabular-nums">
        <span>
          Total traffic · {volume(totals.total)} (↓ {volume(totals.rx)} · ↑{" "}
          {volume(totals.tx)})
        </span>
        <RateSwitch {...units} />
      </div>
      <TrafficChart
        unit={units.unit}
        timeline={trafficTimeline(period, Math.max(anchor, last?.time ?? 0))}
        points={withHistoryGaps(points, hostWindows[period].step * 60000)}
        keys={["rx", "tx"]}
      />
      <p className="text-sm text-muted-foreground">
        {date(data.at(-1)?.Measured ?? 0)}{" "}
        {last?.rx !== undefined &&
          last.tx !== undefined &&
          `↓ ${rate(last.rx, units.unit)} ↑ ${rate(last.tx, units.unit)}`}
      </p>
    </Suspense>
  ) : (
    <p className="text-sm text-muted-foreground">
      {tr("Для графика нужны два последовательных измерения.")}
    </p>
  )
}
export type AuditRow = RecordData & {
  Started: number
  Closed: number
  Seq: number
  At: number
  Action: string
  Gateway: string
  Target: string
  Label?: string
}

export async function downloadSigned(path: string, init?: RequestInit) {
  try {
    const response = await panelRequest(path, init)
    const name = response.headers
      .get("Content-Disposition")
      ?.match(/filename="?([\w.-]+)"?$/)?.[1]
    if (!response.ok || !name) throw Error(failed())
    const link = document.createElement("a")
    link.href = URL.createObjectURL(await response.blob())
    link.download = name
    link.click()
    setTimeout(() => URL.revokeObjectURL(link.href), 1000)
  } catch {
    toast.error(failed())
  }
}

export function Certificate() {
  const { data, error } = useMonitor<SystemInfo>("/console/system")
  if (error) return <Notice error={error} />
  if (!data) return <Loading />
  return (
    <Card>
      <CardHeader>
        <CardTitle>HTTPS · {data.Names?.join(", ")}</CardTitle>
        <CardDescription>
          {data.Algorithm} · {tr("Действует до")} {date(data.ValidUntil)}
        </CardDescription>
      </CardHeader>
      <CardContent className="space-y-3">
        <p className="text-sm">SHA-256</p>
        <code className="block text-xs wrap-anywhere">{data.Fingerprint}</code>
      </CardContent>
    </Card>
  )
}

type Metric = "cpu" | "memory" | "latency"
const loadKeys: Metric[] = ["cpu", "memory"]
const decimal = new Intl.NumberFormat(locale, { maximumFractionDigits: 1 })
function duration(seconds: number) {
  const days = Math.floor(seconds / 86400)
  const hours = Math.floor(seconds / 3600) % 24
  const minutes = Math.floor(seconds / 60) % 60
  if (days) return tr("{0} д {1} ч", days, hours)
  if (hours) return tr("{0} ч {1} мин", hours, minutes)
  return tr("{0} мин", minutes)
}

export function HostHistory({ g, period }: { g: Gateway; period?: Period }) {
  const [local, change] = useState<Period>("1h")
  const range = period ?? local
  const [keys, select] = useState<Metric[]>(loadKeys)
  const [revision, retry] = useState(0)
  const { data, error } = useMonitor<HostReading[]>(
    "/console/metrics?" + new URLSearchParams({ gateway: g.ID, range }),
    revision
  )
  const last = data?.at(-1)
  const stale = g.Stale || (last && Math.abs(g.Seen - last.At) >= 60)
  const timeline = hostHistory(data ?? [], range, g.Seen)
  const latest = timeline.points.at(-1)
  const ms = (n: number) =>
    tr("{0} мс", decimal.format(n)).replace(" ", "\u00a0")
  const values = {
    cpu: usagePercent(latest?.cpu),
    memory: usagePercent(latest?.memory),
    latency: latest?.latency === undefined ? "—" : ms(latest.latency),
  }
  const metrics = [
    ["cpu", tr("Загрузка процессора")],
    ["memory", tr("Занято ОЗУ")],
    ["latency", tr("Ответ мастера")],
  ] as const
  function toggle(metric: Metric) {
    const next = metrics
      .map(([key]) => key)
      .filter((key) =>
        key === metric ? !keys.includes(key) : keys.includes(key)
      )
    if (next.length) select(next)
  }
  const hasData = timeline.points.some((point) =>
    keys.some((key) => point[key] !== undefined)
  )
  return (
    <Card data-host-history="" className="@container gap-3">
      <CardHeader className="flex flex-wrap items-center justify-between gap-3">
        <div className="min-w-0">
          {period && <CardTitle>{tr("Ресурсы шлюза")}</CardTitle>}
          <CardDescription className="mt-1 wrap-anywhere">
            {g.Name || g.ID}
            {last && " · " + tr("Замер · {0} UTC", dateTime(last.At))}
            {last &&
              stale &&
              " · " + tr("Показано последнее известное состояние.")}
          </CardDescription>
        </div>
        {!period && (
          <div className="flex items-center gap-2 text-xs">
            <span className="text-muted-foreground">{tr("Период")}</span>
            <Picker
              aria-label={tr("Период")}
              value={local}
              onValueChange={(v) => {
                if (isPeriod(v)) change(v)
              }}
            >
              {periods.map((v) => (
                <PickerOption key={v} value={v}>
                  {periodLabels[v]}
                </PickerOption>
              ))}
            </Picker>
          </div>
        )}
      </CardHeader>
      <CardContent className="grid min-w-0 grid-cols-1 gap-4">
        {error ? (
          <Notice error={error} retry={() => retry((x) => x + 1)} />
        ) : data === undefined ? (
          <Loading />
        ) : !last ? (
          <p className="py-8 text-center text-muted-foreground">
            {tr("За этот период нет измерений")}
          </p>
        ) : (
          <>
            <div
              role="group"
              aria-label={tr("Показатель графика")}
              className="grid min-w-0 grid-cols-2 overflow-hidden rounded-md border @min-[680px]:grid-cols-4"
            >
              {metrics.map(([key, label]) => {
                const pressed = keys.includes(key)
                const samples = timeline.points.flatMap((point) =>
                  point[key] === undefined ? [] : [point[key]]
                )
                const peak = samples.length ? Math.max(...samples) : undefined
                return (
                  <button
                    type="button"
                    key={key}
                    data-metric={key}
                    style={{
                      borderTopColor: pressed
                        ? config[key].color
                        : "transparent",
                    }}
                    aria-pressed={pressed}
                    aria-disabled={pressed && keys.length === 1}
                    onClick={() => toggle(key)}
                    className="row-span-3 grid min-w-0 cursor-pointer grid-rows-subgrid items-center gap-1 border-t-2 border-b p-3 text-left last:border-0 odd:border-r hover:bg-muted/70 focus-visible:ring-2 focus-visible:ring-ring focus-visible:outline-none focus-visible:ring-inset aria-disabled:cursor-default aria-pressed:bg-muted/40 @max-[680px]:nth-3:border-b-0 @min-[680px]:border-r @min-[680px]:border-b-0"
                  >
                    <span className="flex w-full items-center justify-between gap-1 text-xs text-muted-foreground">
                      {label}
                      <span className={pressed ? "" : "opacity-30"}>
                        <SeriesMark series={key} />
                      </span>
                    </span>
                    <span className="text-lg font-semibold tabular-nums">
                      {values[key]}
                    </span>
                    <span className="text-xs wrap-anywhere text-muted-foreground tabular-nums">
                      {key === "memory"
                        ? last.Total
                          ? tr(
                              "{0} из {1}",
                              bytes(last.Used),
                              bytes(last.Total)
                            )
                          : "—"
                        : peak === undefined
                          ? "—"
                          : tr(
                              "Пик · {0}",
                              key === "cpu" ? usagePercent(peak) : ms(peak)
                            )}
                    </span>
                  </button>
                )
              })}
              <div className="row-span-3 grid min-w-0 grid-rows-subgrid items-center gap-1 border-t-2 border-t-transparent p-3">
                <span className="text-xs text-muted-foreground">
                  {tr("Без перезагрузки")}
                </span>
                <span className="text-lg font-semibold tabular-nums">
                  {last.Uptime ? duration(last.Uptime) : "—"}
                </span>
                <span className="text-xs text-muted-foreground">
                  {last.Uptime
                    ? tr("С {0} UTC", dateTime(last.At - last.Uptime))
                    : "—"}
                </span>
              </div>
            </div>
            <div className="flex flex-wrap items-center justify-between gap-x-4 gap-y-1 text-xs">
              <div className="flex flex-wrap gap-x-4 gap-y-1">
                {metrics
                  .filter(([key]) => keys.includes(key))
                  .map(([key, label]) => (
                    <span
                      key={key}
                      className="flex items-center gap-1.5 font-medium"
                    >
                      <SeriesMark series={key} />
                      {key === "latency"
                        ? tr("Время запроса к мастеру и получения ответа")
                        : label}
                    </span>
                  ))}
              </div>
              <span className="text-muted-foreground">
                {periodLabels[range]} ·{" "}
                {tr("Шаг · {0}", tr("{0} мин", hostWindows[range].step))} · UTC
              </span>
            </div>
            {!hasData ? (
              <p className="py-8 text-center text-muted-foreground">
                {tr("Нет измерений")}
              </p>
            ) : (
              <Suspense fallback={<Loading />}>
                <TrafficChart
                  points={timeline.points}
                  keys={keys}
                  timeline={timeline}
                />
              </Suspense>
            )}
          </>
        )}
      </CardContent>
    </Card>
  )
}

export function diagnosticReport(g: Gateway) {
  const report = {
    Gateway: g.ID,
    CollectedAt: new Date().toISOString(),
    Operations: g.Jobs.map(({ ID, Kind, Target, Result, Generation }) => ({
      ID,
      Kind,
      Target,
      Generation,
      Result: String(Result).startsWith("probe/") ? "done" : Result,
    })),
    Summary: {
      MonthBytes: g.Summary?.MonthBytes,
      Host: g.Summary?.Host,
      Protection: g.Summary?.Firewall && {
        Enabled: g.Summary.Firewall.Current.Enabled,
        Rules: g.Summary.Firewall.Current.Rules?.length,
        Failed: g.Summary.Firewall.Failed,
        ActiveBans: g.Summary.Firewall.Bans?.length ?? 0,
      },
    },
    Revision: g.Revision,
    Seen: g.Seen,
    Stale: g.Stale,
    Applied: g.Report.Applied,
    Engines: g.Capabilities.map(({ Engine, Build, Unavailable }) => ({
      Engine,
      Build,
      Unavailable,
    })),
    Resources: g.Items.map((i) => ({
      ID: i.ID,
      Kind: i.Kind,
      Generation: i.Generation,
      Applied: g.States[i.ID]?.Applied,
      State: g.States[i.ID]?.State,
      Problem: g.States[i.ID]?.Problem,
      Blocked: g.States[i.ID]?.Blocked,
      Counters: {
        RX: g.States[i.ID]?.RX,
        TX: g.States[i.ID]?.TX,
        Measured: g.States[i.ID]?.Measured,
        Missing: g.States[i.ID]?.Missing,
      },
      LastAttempt: g.States[i.ID]?.LastAttempt,
      LastObserved: g.States[i.ID]?.LastObserved,
      Disabled: i.Disabled,
      Port: i.Port,
      ActualPort: g.States[i.ID]?.ActualPort,
    })),
  }
  const link = document.createElement("a")
  link.href = URL.createObjectURL(
    new Blob([JSON.stringify(report, null, 2)], { type: "application/json" })
  )
  link.download = "netaro-" + g.ID + ".json"
  link.click()
  setTimeout(() => URL.revokeObjectURL(link.href), 30000)
}

type BrowserAccess = {
  ManagedIP: string
  Approved: string
  Proxy: boolean
  Automatic: { Host: string; Next: number; Method: string; Status: string }
  Address: string
  Host: string
  Until: number
}
export function BrowserSettings({
  show,
  addressOnly = false,
}: {
  show: Show
  addressOnly?: boolean
}) {
  const [revision, refresh] = useState(0)
  const { data, error } = useMonitor<BrowserAccess>("/console/https", revision)
  if (error) return <Notice error={error} />
  if (!data) return <Loading />
  function edit(action: "address" | "install" | "remove", title: string) {
    const install = action === "install"
    show({
      title,
      description: install
        ? tr(
            "Загрузите цепочку PEM и закрытый ключ ECDSA P-384. Подпись сертификата должна быть ECDSA SHA-384. Сертификат шлюзов сохранится."
          )
        : action === "remove"
          ? tr("После удаления используйте netaro.internal для входа в панель.")
          : tr(
              "Этот HTTPS-адрес используется для ссылок Telegram. Оставьте поле пустым для отключения."
            ),
      fields: [
        ...(install
          ? [
              { key: "host", label: tr("Домен"), required: true },
              {
                key: "chain",
                type: "file" as const,
                label: tr("Цепочка сертификатов"),
                required: true,
              },
              {
                key: "key",
                type: "file" as const,
                label: tr("Закрытый ключ"),
                required: true,
              },
            ]
          : action === "address"
            ? [
                {
                  key: "address",
                  label: tr("Публичный адрес"),
                  placeholder: "https://vpn.example.org",
                },
              ]
            : []),
      ],
      values: { address: data?.Address, host: data?.Host },
      danger: action === "remove",
      action: tr("Подтвердить"),
      submit: async (v, signal) => {
        const fields: Record<string, string> = {
          action,
        }
        if (install) {
          if (
            !(v.chain instanceof File) ||
            !(v.key instanceof File) ||
            v.chain.size + v.key.size > 65536
          )
            throw Error(tr("Проверьте файлы PEM. Общий размер до 64 KiB."))
          fields.chain = await v.chain.text()
          fields.key = await v.key.text()
          fields.host = String(v.host)
        } else if (action === "address")
          fields.address = String(v.address ?? "")
        await post("https", fields, signal)
        refresh((v) => v + 1)
      },
    })
  }
  const auto = data.Automatic
  function automate(action: "automatic" | "manual" | "proxy", title: string) {
    show({
      title,
      description: data?.Approved || auto.Host,
      fields: [
        ...(action === "automatic"
          ? ([
              {
                key: "method",
                label: tr("Способ проверки"),
                type: "select" as const,
                required: true,
                options: (data?.Approved
                  ? ["http-01", "dns-01", "cloudflare"]
                  : ["cloudflare"]
                ).map((value) => ({
                  value,
                  label: value.toUpperCase(),
                })),
              },
              {
                key: "host",
                label: tr("Домен"),
                required: true,
                visibleWhen: (v: RecordData) =>
                  !data?.Approved && v.method === "cloudflare",
              },
              {
                key: "zone",
                label: "Cloudflare Zone ID",
                required: true,
                visibleWhen: (v: RecordData) => v.method === "cloudflare",
              },
              {
                key: "cf_token",
                label: "Cloudflare API Token · DNS Edit",
                type: "password" as const,
                autoComplete: "new-password",
                required: true,
                visibleWhen: (v: RecordData) => v.method === "cloudflare",
              },
              {
                key: "terms",
                type: "switch" as const,
                label: tr("Принимаю условия Let’s Encrypt"),
                visibleWhen: (v: RecordData) => v.method === "cloudflare",
              },
            ] satisfies FormField[])
          : []),
      ],
      values: {
        host: data?.Approved || auto.Host,
        method: data?.Approved ? auto.Method || "http-01" : "cloudflare",
      },
      action: tr("Подтвердить"),
      submit: async (v, signal) => {
        await post(
          "https",
          {
            action,
            host: data?.Approved || String(v.host ?? ""),
            zone: String(v.zone ?? ""),
            cf_token: String(v.cf_token ?? ""),
            terms: v.terms ? "yes" : "no",
            method: String(v.method ?? ""),
          },
          signal
        )
        refresh((x) => x + 1)
      },
    })
  }
  return (
    <>
      {addressOnly ? (
        <SectionCard
          icon={Globe2}
          title={tr("Публичный адрес Netaro")}
          description={tr(
            "Адрес для ссылок на профили и приглашений шлюзов. Сертификат должен покрывать этот домен или IP."
          )}
          action={
            <Button
              variant="outline"
              onClick={() => edit("address", tr("Изменить адрес"))}
            >
              {tr("Изменить адрес")}
            </Button>
          }
        >
          <code className="wrap-anywhere">{data.Address}</code>
        </SectionCard>
      ) : (
        <SectionCard icon={Shield} title="HTTPS">
          <FactGrid
            entries={[
              [
                tr("Домен или IP"),
                <code>{data.Host || data.Approved || "netaro.internal"}</code>,
              ],
              [
                tr("Активный сертификат"),
                data.Host
                  ? data.Host === data.ManagedIP || auto.Host === data.Host
                    ? "ACME"
                    : tr("Сертификат панели")
                  : tr("Мастер"),
              ],
              [tr("Действует до"), data.Until ? date(data.Until) : "—"],
            ]}
          />
          {auto.Status === "failed" && (
            <Notice error={tr("Не удалось выполнить операцию")} />
          )}
          <ItemGroup className="gap-0">
            <SettingRow
              title={tr("Сертификат панели")}
              description={tr(
                "Выберите источник сертификата и способ проверки."
              )}
            >
              <Button
                variant="outline"
                onClick={() => edit("install", tr("Загрузить сертификат"))}
              >
                {tr("Загрузить сертификат")}
              </Button>
              {data.Host && data.Host !== data.ManagedIP && (
                <Button
                  variant="destructive"
                  onClick={() => edit("remove", tr("Удалить сертификат"))}
                >
                  {tr("Удалить сертификат")}
                </Button>
              )}
            </SettingRow>
            <ItemSeparator className="my-1" />
            <SettingRow
              title={tr("Выпуск сертификата ACME")}
              description={
                auto.Host
                  ? [
                      auto.Host,
                      auto.Method,
                      auto.Status,
                      auto.Next && auto.Status !== "running"
                        ? date(auto.Next)
                        : "",
                    ]
                      .filter(Boolean)
                      .join(" · ")
                  : data.ManagedIP
                    ? `Let’s Encrypt · ${data.ManagedIP} · TLS-ALPN-01`
                    : data.Approved
                      ? tr("Запросите сертификат для текущего адреса панели.")
                      : tr("Автоматический выпуск сертификата выключен.")
              }
            >
              <Button
                disabled={
                  auto.Status === "running" || auto.Status === "pending"
                }
                onClick={() =>
                  automate("automatic", tr("Выпуск сертификата ACME"))
                }
              >
                {tr("Выпустить сертификат")}
              </Button>
              {auto.Host && (
                <Button
                  variant="outline"
                  onClick={() =>
                    automate("manual", tr("Отключить автопродление"))
                  }
                >
                  {tr("Отключить автопродление")}
                </Button>
              )}
            </SettingRow>
            {data.Proxy && (
              <SettingRow
                title={tr("HTTP-проверка Let’s Encrypt")}
                description={tr(
                  "Веб-сервер должен отдавать проверочный файл на пути /.well-known/acme-challenge/."
                )}
              >
                <Button
                  variant="outline"
                  onClick={() =>
                    automate("proxy", tr("Настроить HTTP-проверку"))
                  }
                >
                  {tr("Настроить HTTP-проверку")}
                </Button>
              </SettingRow>
            )}
          </ItemGroup>
        </SectionCard>
      )}
    </>
  )
}

export function maintenanceDialog(
  g: Gateway,
  warp: boolean,
  id = ""
): DialogSpec {
  return {
    title: warp
      ? tr("Импорт ключа WARP")
      : tr("Подтвердить показания счётчиков"),
    description: warp
      ? tr(
          "Ключ передаётся только выбранному шлюзу. Существующий ключ заменить нельзя."
        )
      : tr(
          "Подтверждайте только проверенные показания. Пропущенный трафик не будет восстановлен."
        ),
    fields: [
      {
        key: "id",
        type: "select",
        label: warp ? tr("Выход") : tr("Профиль"),
        disabled: warp && !!id,
        required: true,
        options: g.Items.filter((i) =>
          warp
            ? i.Kind === "warp-exit" && !i.ImportedProfile
            : i.Kind === "profile" && g.Released?.[i.ID] !== true
        ).map((i) => ({
          value:
            !warp &&
            g.Items.some(
              (server) =>
                server.ID === i.Instance &&
                ["vless", "shadowsocks"].includes(server.Kind)
            )
              ? i.ID + ".g" + String(i.KeyGeneration)
              : i.ID,
          label: g.Names?.[i.ID] || i.ID,
        })),
      },
      ...(warp
        ? [
            {
              key: "key",
              type: "password" as const,
              label: tr("Закрытый ключ"),
              required: true,
            },
          ]
        : [
            { key: "rx", label: "RX", required: true },
            { key: "tx", label: "TX", required: true },
          ]),
    ],
    values: { id },
    action: tr("Подтвердить"),
    danger: true,
    submit: async (v, signal) => {
      await post(
        "maintenance",
        {
          action: warp ? "warp-key" : "settle",
          gateway: g.ID,
          revision: String(g.Revision),
          id: String(v.id),
          key: String(v.key ?? ""),
          rx: String(v.rx ?? ""),
          tx: String(v.tx ?? ""),
        },
        signal
      )
      return {
        content: (
          <p>
            {tr("Мастер принял изменение")} · {tr("Журнал операций")}
          </p>
        ),
      }
    },
  }
}
type ReviewTotal = {
  Owner: string
  Gateway: string
  Month: string
  Sequence: string
  Bytes: string
  Reading: string
}
export function Accounting({ g, show }: { g: Gateway; show: Show }) {
  const [revision, reload] = useState(0)
  const { data, error } = useMonitor<ReviewTotal[]>(
    "/console/maintenance",
    revision
  )
  if (error) return <Notice error={error} />
  const conflicts = data?.filter((v) => v.Gateway === g.ID)
  if (!conflicts?.length) return null
  return (
    <Card>
      <CardHeader>
        <CardTitle>{tr("Сверка трафика")}</CardTitle>
      </CardHeader>
      <CardContent className="divide-y">
        {conflicts.map((row) => (
          <div
            key={row.Owner + ":" + row.Month}
            className="flex flex-wrap items-center justify-between gap-2 py-2"
          >
            <code>
              {g.Accounts.find((a) => a.User === row.Owner)?.Name || row.Owner}{" "}
              · {row.Month} · {row.Reading} / {row.Bytes}
            </code>
            <Button
              variant="outline"
              onClick={() =>
                show({
                  title: tr("Сверка трафика"),
                  description: tr(
                    "Показание агента {0} B. Мастер сохранит накопленный максимум {1} B.",
                    row.Reading,
                    row.Bytes
                  ),
                  fields: [],
                  action: tr("Подтвердить"),
                  danger: true,
                  submit: async (_v, signal) => {
                    await post(
                      "maintenance",
                      {
                        action: "settle-total",
                        owner: row.Owner,
                        gateway: g.ID,
                        month: row.Month,
                        sequence: row.Sequence,
                        bytes: row.Bytes,
                      },
                      signal
                    )
                    reload((n) => n + 1)
                  },
                })
              }
            >
              {tr("Подтвердить")}
            </Button>
          </div>
        ))}
      </CardContent>
    </Card>
  )
}

export function DiagnosticsButton({ g, show }: { g: Gateway; show: Show }) {
  const [busy, setBusy] = useState(false)
  return (
    <Button
      variant="outline"
      disabled={busy || g.Stale}
      onClick={async () => {
        setBusy(true)
        try {
          const result = await post("maintenance", {
            action: "network-diagnostics",
            gateway: g.ID,
            id: g.ID,
            revision: String(g.Revision),
          })
          show({
            title: tr("Диагностика маршрутизации"),
            description: g.Name,
            wide: true,
            content: <NetworkDiagnostics data={await result.json()} />,
          })
        } catch {
          toast.error(tr("Не удалось получить отчёт шлюза."))
        } finally {
          setBusy(false)
        }
      }}
    >
      {busy ? tr("Проверяется…") : tr("Проверить сеть")}
    </Button>
  )
}

export function networkDialog(g: Gateway, journal = false): DialogSpec {
  if (journal)
    return {
      title: tr("Архив системного журнала"),
      description: tr(
        "Архив может содержать секреты других служб. Требуется NETARO_EXPORT_JOURNAL=yes на шлюзе. Лимит журнала до сжатия — 24 MiB."
      ),
      fields: [],
      action: tr("Скачать"),
      submit: async (_v, signal) => {
        const result = await post(
          "maintenance",
          {
            action: "journal-archive",
            gateway: g.ID,
            id: g.ID,
            revision: String(g.Revision),
          },
          signal
        )
        const url = URL.createObjectURL(await result.blob())
        const link = document.createElement("a")
        link.href = url
        link.download = g.ID + "-journal.log.gz"
        link.click()
        window.setTimeout(() => URL.revokeObjectURL(url), 30000)
      },
    }

  return {
    title: tr("Применить правила заново?"),
    description: g.Name,
    fields: [],
    action: tr("Применить правила"),
    submit: async (_v, signal) => {
      await post(
        "maintenance",
        {
          action: "reconcile",
          gateway: g.ID,
          id: g.ID,
          revision: String(g.Revision),
        },
        signal
      )
      return { content: tr("Запрошено повторное применение правил") }
    },
  }
}

const running = (plan?: Plan) =>
  !!plan &&
  ["waiting", "download", "activate", "commit", "paused"].includes(plan.Phase)

const AgentRollout = lazy(() => import("./agent-rollout"))

export function UpdatePlan({
  list,
  show,
  refresh,
}: {
  list: Gateway[]
  show: Show
  refresh: (mode?: "silent") => void
}) {
  const [revision, set] = useState(0)
  const { data, error } = useMonitor<SystemInfo>("/console/system", revision)
  const step = data?.Step
  const [now, tick] = useState(Date.now)
  useEffect(() => {
    const timer = setInterval(() => tick(Date.now()), 5000)
    return () => clearInterval(timer)
  }, [])
  if (error) return <Notice error={error} />
  if (step)
    return (
      <div className="grid gap-2">
        <strong>
          {tr("Идёт обновление шлюза")} ·{" "}
          {list.find((g) => g.ID === step.Gateway)?.Name || step.Gateway}
        </strong>
        <code className="break-all">{step.Digest}</code>
        {now / 1000 > step.Started + 151 && (
          <Button
            variant="outline"
            onClick={() =>
              show({
                title: tr("Завершить ожидание"),
                description: tr(
                  "Проверьте шлюз вручную. Завершение ожидания не отменяет замену файла."
                ),
                danger: true,
                action: tr("Подтвердить"),
                fields: [],
                submit: async (_v, signal) => {
                  await post(
                    "maintenance",
                    {
                      action: "finish-release",
                      id: step.ID,
                    },
                    signal
                  )
                  set((x) => x + 1)
                },
              })
            }
          >
            {tr("Завершить ожидание")}
          </Button>
        )}
      </div>
    )
  const active = running(data?.Plan)
  if (!data) return <Loading />
  return (
    <Suspense fallback={<Loading />}>
      <AgentRollout
        key={data.Latest}
        active={active}
        list={list}
        show={show}
        tag={data.Latest ?? ""}
        channel={data.Channel}
        branch={data.Branch}
        latest={data.GitHubLatest}
        prerelease={data.Prerelease}
        {...(data.Plan !== undefined && { plan: data.Plan })}
        master={data.Release}
        {...(data.Candidate !== undefined && {
          masterCandidate: data.Candidate,
        })}
        activate={(g) => {
          const digest = g ? g.Summary?.Host?.Candidate : data.Candidate
          return (
            <Activate
              show={show}
              {...(g && { g })}
              {...(digest !== undefined && { digest })}
            />
          )
        }}
        refresh={(mode) => {
          refresh(mode)
          set((x) => x + 1)
        }}
      />
    </Suspense>
  )
}

export function BackupSettings({ show }: { show: Show }) {
  const { data, error } = useMonitor<SystemInfo>("/console/system")
  if (error) return <Notice error={error} />
  return (
    <SectionCard icon={Database} title={tr("Резервные копии")}>
      <ItemGroup className="gap-0">
        <SettingRow
          title={tr("Экспорт конфигурации")}
          description={
            data?.Backup
              ? tr("Сохраните копию мастера и отдельные архивы шлюзов.")
              : tr(
                  "Скачайте зашифрованную копию мастера. Для восстановления нужен пароль."
                )
          }
        >
          <Button
            variant="outline"
            disabled={!data}
            onClick={() => show(downloadDialog(true, () => {}, data?.Backup))}
          >
            {tr("Скачать копию мастера")}
          </Button>
        </SettingRow>
        <ItemSeparator className="my-1" />
        <SettingRow
          title={tr("Восстановление конфигурации")}
          description={tr(
            "Восстановленный комплект сохраняется в отдельный каталог."
          )}
        >
          <Button
            variant="outline"
            disabled={!data}
            onClick={() => show(recoveryDialog())}
          >
            {tr("Восстановить из файла")}
          </Button>
        </SettingRow>
      </ItemGroup>
    </SectionCard>
  )
}

export function HistorySettings({
  show,
  scope,
}: {
  show: Show
  scope: "updates" | "network" | "lists" | "history"
}) {
  const [failedAt, setFailedAt] = useState<number>()
  const [checking, setChecking] = useState(false)
  const [revision, set] = useState(0)
  const { data, error } = useMonitor<{
    MasterVersion: string
    Network: {
      Transport: string
      Fallback: string
      FallbackTLSName: string
      Resolver: string
      TLSName: string
      Channel: string
      Branch: string
      Latest: string
      Prerelease: boolean
      GitHubLatest: string
      Checked: number
      Failed: boolean
      Hours: number
    }
    Preferences: {
      Revision: number
      ListHours: number
      ListVersions: number
      RawHours: number
      DNSLimit: number
      ExitHistory: boolean
    }
  }>("/console/lists?providers", revision)
  if (error) return <Notice error={error} />
  if (!data) return <Loading />
  const net = data.Network
  const latest =
    net.Branch ||
    sameVersion(data.MasterVersion, net.Latest) ||
    newerRelease(data.MasterVersion, net.Latest, net.Channel)
      ? net.Latest
      : ""
  const link =
    "https://github.com/wireguild/netaro/" +
    (net.Branch ? "commit/" : "releases/tag/") +
    encodeURIComponent(latest)
  const check = async () => {
    if (checking) return
    setChecking(true)
    try {
      await post("maintenance", { action: "check-updates" })
      setFailedAt(undefined)
    } catch {
      setFailedAt(net.Checked)
    } finally {
      setChecking(false)
      set((x) => x + 1)
    }
  }
  const p = data.Preferences
  const dnsSection = tr("DNS-серверы")
  const dnsFields = dnsServerFields(dnsSection, "master")
  const sections: Record<typeof scope, [string, string[]]> = {
    updates: [
      tr("Обновления Netaro"),
      ["channel", "sourceBuild", "branch", "update_hours"],
    ],
    network: [tr("DNS мастера"), dnsFields.map((f) => f.key)],
    lists: [tr("Обновление подписок"), ["hours", "versions"]],
    history: [tr("Хранение истории"), ["limit", "raw", "exits"]],
  }
  const [title, keys] = sections[scope]
  const values = {
    hours: p.ListHours,
    versions: p.ListVersions || 5,
    dns: net.Resolver,
    transport: net.Transport || (net.TLSName ? "dot" : "udp"),
    fallback: !!net.Fallback,
    dnsfallback: net.Fallback,
    dnstlsname: net.TLSName,
    dnsfallbacktlsname: net.FallbackTLSName,
    channel: net.Channel,
    sourceBuild: Boolean(net.Branch),
    branch: net.Branch || "master",
    update_hours: net.Hours,
    limit: p.DNSLimit,
    raw: p.RawHours,
    exits: p.ExitHistory,
  }
  const displayValues = new Map(Object.entries(values))
  const fields: FormField[] = [
    ...dnsFields,
    {
      key: "channel",
      type: "select",
      label: tr("Канал версий Netaro"),
      options: [
        { label: "Stable", value: "stable" },
        { label: "Unstable", value: "unstable" },
      ],
    },
    {
      key: "sourceBuild",
      type: "switch",
      label: tr("Сборка из исходников"),
      help: tr(
        "По умолчанию Unstable включает пре-релизы GitHub. Для сборки на сервере выберите ветку и запустите netaro update."
      ),
      visibleWhen: (v) => v.channel === "unstable",
    },
    {
      key: "branch",
      required: true,
      label: tr("Ветка GitHub"),
      placeholder: "master",
      visibleWhen: (v) => v.channel === "unstable" && v.sourceBuild === true,
    },
    {
      key: "update_hours",
      type: "number",
      min: 0,
      max: 720,
      required: true,
      label: tr("Проверять версии каждые N часов · 0 отключает проверку"),
    },
    {
      key: "hours",
      type: "number",
      label: tr("Период обновления подписок, h"),
      min: 0,
      required: true,
    },
    {
      key: "versions",
      type: "number",
      label: tr("Сколько предыдущих версий списка хранить"),
      min: 1,
      required: true,
    },
    {
      key: "limit",
      type: "number",
      label: tr("Число записей DNS на шлюз"),
      min: 1,
      max: 100,
      required: true,
    },
    {
      key: "raw",
      type: "number",
      label: tr("Минутная детализация трафика, h"),
      min: 1,
      max: 2160,
      required: true,
    },
    {
      key: "exits",
      type: "switch",
      label: tr("Сохранять историю трафика выходов"),
    },
  ]
  const selected = fields.filter((f) => keys.includes(f.key))
  const edit = () =>
    show({
      title,
      values,
      fields: selected,
      ...(scope === "network" ? { sectionAction: dnsPresets(dnsSection) } : {}),
      action: tr("Сохранить"),
      ...(scope === "lists"
        ? {
            description: tr(
              "Настройки действуют на весь кластер. Ноль отключает обновление подписок."
            ),
          }
        : {}),
      submit: async (draft, signal) => {
        const v: RecordData = { ...values, ...draft }
        const resolver = String(v.dns ?? "").trim()
        const secure = v.transport === "dot" || v.transport === "doh"
        if (!resolver && v.fallback) throw Error(tr("Укажите основной DNS."))
        await post(
          "lists",
          {
            action: scope === "lists" ? "list-schedule" : "preferences",
            updated: String(p.Revision),
            hours: String(v.hours),
            versions: String(v.versions),
            channel: scope === "lists" ? "" : String(v.channel),
            resolver,
            dns_transport: resolver ? String(v.transport) : "",
            tls_name: resolver && secure ? String(v.dnstlsname ?? "") : "",
            fallback: v.fallback ? String(v.dnsfallback ?? "") : "",
            fallback_tls_name:
              v.fallback && secure ? String(v.dnsfallbacktlsname ?? "") : "",
            branch:
              v.channel === "unstable" && v.sourceBuild
                ? String(v.branch || "master")
                : "",
            update_hours: String(v.update_hours),
            limit: String(v.limit),
            raw: String(v.raw),
            exits: v.exits ? "yes" : "no",
          },
          signal
        )
        set((x) => x + 1)
      },
    })
  if (scope === "lists")
    return (
      <Button variant="outline" onClick={edit}>
        {title} · {p.ListHours ? p.ListHours + " h" : tr("Выключено")}
      </Button>
    )
  return (
    <SectionCard
      icon={Database}
      title={title}
      action={
        <Button variant="outline" onClick={edit}>
          {scope === "network"
            ? tr("Изменить DNS мастера")
            : scope === "history"
              ? tr("Настроить хранение")
              : tr("Настроить обновления")}
        </Button>
      }
    >
      <dl className="divide-y">
        {selected.map(({ key, label, visibleWhen, options }) => {
          if (
            scope === "network" &&
            ((!net.Resolver && key !== "dns") ||
              key === "fallback" ||
              (visibleWhen && !visibleWhen(values)))
          )
            return null
          if (key === "sourceBuild" && net.Channel !== "unstable") return null
          if (key === "branch" && !net.Branch) return null
          const raw = displayValues.get(key)
          const value =
            key === "dns" && !raw
              ? tr("Системный DNS")
              : key === "transport"
                ? options?.find((o) => o.value === raw)?.label
                : raw
          return (
            <div key={key} className="flex justify-between gap-4 py-2 text-sm">
              <dt className="text-muted-foreground">{label}</dt>
              <dd className="text-right break-all">
                {typeof value === "boolean"
                  ? value
                    ? tr("Включено")
                    : tr("Выключено")
                  : value === ""
                    ? "—"
                    : value}
              </dd>
            </div>
          )
        })}
      </dl>
      {scope === "updates" && (
        <div className="flex flex-wrap items-center gap-3 text-sm">
          <Button
            variant="outline"
            onClick={check}
            disabled={checking}
            aria-busy={checking}
          >
            {checking ? tr("Проверяется…") : tr("Проверить версию Netaro")}
          </Button>
          <div role="status" className="grid min-w-0 gap-1">
            {!checking &&
              (net.Failed || failedAt === net.Checked ? (
                <span className="text-destructive">
                  {tr("Не удалось проверить версию на GitHub.")}
                </span>
              ) : (
                latest && (
                  <a
                    href={link}
                    target="_blank"
                    rel="noreferrer"
                    className="break-all underline"
                  >
                    {net.Branch ? (
                      <code title={latest}>
                        {net.Branch} · {latest.slice(0, 12)}
                      </code>
                    ) : (
                      <ReleaseVersion
                        tag={latest}
                        latest={net.GitHubLatest}
                        prerelease={net.Prerelease}
                      />
                    )}
                  </a>
                )
              ))}
            {!checking && net.Checked > 0 && (
              <span className="text-xs text-muted-foreground">
                {tr("Последняя проверка")} · {date(net.Checked)}
              </span>
            )}
          </div>
        </div>
      )}
    </SectionCard>
  )
}
