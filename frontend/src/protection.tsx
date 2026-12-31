import type { VPNListener } from "./master"
import { uuidV7 } from "./api"
import { useIsMobile } from "./hooks/use-mobile"
import { RollbackCountdown } from "./rollback-countdown"
import {
  Accordion,
  AccordionItem,
  AccordionTrigger,
  AccordionContent,
} from "@/components/ui/accordion"
import { Item } from "@/components/ui/item"
import { Hint } from "@/components/ui/hint"
import {
  Table,
  TableHeader,
  TableBody,
  TableFooter,
  TableHead,
  TableRow,
  TableCell,
} from "@/components/ui/table"
import { Notice, SettingHint } from "./ui"
import { Alert, AlertDescription, AlertTitle } from "@/components/ui/alert"
import {
  Field,
  FieldLabel,
  FieldSet,
  FieldError,
  FieldLegend,
} from "@/components/ui/field"
import { Checkbox } from "@/components/ui/checkbox"
import { Switch } from "@/components/ui/switch"
import {
  readPolicy,
  forGateway,
  policyFromDraft,
  protectionChanged,
} from "./protection-plan"
import { Templates } from "./protection-templates"

import { labels, notificationGroups } from "./security-kinds"
import { useEffect, useRef, useState, type ReactNode } from "react"
import { toast } from "sonner"
import {
  Shield,
  Plus,
  TriangleAlert,
  ListChecks,
  LockKeyhole,
  Network,
  GripVertical,
  Trash2,
} from "lucide-react"
import { Button } from "@/components/ui/button"
import { ButtonGroup } from "@/components/ui/button-group"
import { Input } from "@/components/ui/input"
import { Picker, PickerOption } from "@/components/ui/picker"
import { StatusBadge } from "@/components/status-badge"
import {
  Card,
  CardContent,
  CardHeader,
  CardTitle,
  CardDescription,
} from "@/components/ui/card"
import {
  ApiError,
  message,
  num,
  object,
  rows,
  request,
  nodeBasePath,
  clusterMode,
  str,
  type RecordData,
} from "./api"
import { useResource } from "./hooks"
import { reorderRuleIds } from "./routing-order"
import { tr, fullTimestamp } from "./locale"
import { Resource, type PageTools } from "./page-tools"

type Rule = {
  Family?: string
  Destination?: string
  Protocol: string
  Port: number
  Source: string
  Deny: boolean
  Until: number
}
type Permissions = {
  SSH?: boolean
  Panel?: boolean
  Docker?: boolean
  Peers?: boolean
  Networks?: string[]
}
export type Policy = {
  DenyVPN?: string[]
  DenyPanel?: string[]
  Access?: Record<string, Permissions>
  VPNOnly: boolean
  PanelPort: number
  Escalate: boolean
  LogDrops: boolean
  Notify?: Record<string, boolean>
  Enabled: boolean
  DefaultDeny: boolean
  Isolate: boolean
  AutoBan: boolean
  SSHPort: number
  Threshold: number
  Window: number
  Duration: number
  Trusted: string[]
  Rules: Rule[]
  Profiles: Record<string, string>
}
type DraftRule = Rule & { draftID: string }
export type DraftPolicy = Omit<Policy, "Rules"> & { Rules: DraftRule[] }

function draftRule(rule: Rule): DraftRule {
  return { ...rule, draftID: uuidV7() }
}

function draftPolicy(policy: Policy): DraftPolicy {
  return { ...policy, Rules: (policy.Rules ?? []).map(draftRule) }
}

const notificationKeys = notificationGroups.flatMap((group) => group.keys)

function NotificationPicker({
  value,
  update,
}: {
  value: Record<string, boolean>
  update: (next: Record<string, boolean>) => void
}) {
  function select(keys: string[], checked: boolean) {
    const next = { ...value }
    for (const key of keys) next[key] = checked
    update(next)
  }
  const count = notificationKeys.filter((key) => value[key]).length
  return (
    <div className="space-y-4">
      <div className="flex flex-wrap items-center gap-2">
        <Button
          type="button"
          variant="outline"
          disabled={count === notificationKeys.length}
          onClick={() => select(notificationKeys, true)}
        >
          {tr("Выбрать все")}
        </Button>
        <Button
          type="button"
          variant="ghost"
          disabled={!count}
          onClick={() => select(notificationKeys, false)}
        >
          {tr("Снять выбор")}
        </Button>
      </div>
      <div className="grid gap-5 md:grid-cols-2 xl:grid-cols-4">
        {notificationGroups.map(({ title, keys }) => {
          const selected = keys.filter((key) => value[key]).length
          return (
            <div
              key={title}
              role="group"
              aria-label={title}
              className="min-w-0"
            >
              <label className="mb-1 flex min-h-11 cursor-pointer items-center gap-2 border-b px-1 text-sm font-semibold md:min-h-9">
                <Checkbox
                  checked={
                    selected === keys.length
                      ? true
                      : selected
                        ? "indeterminate"
                        : false
                  }
                  className="aria-[checked=mixed]:bg-muted aria-[checked=mixed]:before:h-0.5 aria-[checked=mixed]:before:w-2 aria-[checked=mixed]:before:bg-foreground aria-[checked=mixed]:[&_svg]:hidden"
                  onCheckedChange={(v) => select(keys, v === true)}
                />
                {title}
                <span className="ms-auto text-xs font-normal text-muted-foreground tabular-nums">
                  {selected}/{keys.length}
                </span>
              </label>
              {keys.map((key) => (
                <label
                  key={key}
                  className="flex min-h-11 cursor-pointer items-center gap-2 rounded px-1 py-1 text-sm hover:bg-muted md:min-h-8 md:text-xs"
                >
                  <Checkbox
                    checked={!!value[key]}
                    onCheckedChange={(v) => select([key], v === true)}
                  />
                  {labels[key]}
                </label>
              ))}
            </div>
          )
        })}
      </div>
    </div>
  )
}

const path = "server/protection"
const grid = "grid gap-3 md:grid-cols-2"
function rule(Port: number, Source = "", Deny = false): Rule {
  return { Protocol: "tcp", Port, Source, Deny, Until: 0 }
}
export function Protection({ tools }: { tools: PageTools }) {
  const [reload, setReload] = useState(0)
  const resource = useResource(path, tools.base, reload, 5000)
  return (
    <Resource source={resource} retry={() => setReload((x) => x + 1)}>
      {(data) => {
        const policy = readPolicy(data.trial ?? data.policy)
        if (!policy)
          return (
            <Notice error={tr("Сервер вернул ответ в неожиданном формате.")} />
          )
        return (
          <Editor
            initialPolicy={policy}
            key={str(data.revision) + str(data.token) + reload}
            tools={tools}
            data={data}
            reload={() => setReload((x) => x + 1)}
          />
        )
      }}
    </Resource>
  )
}
function RuleValue({
  label,
  children,
}: {
  label: string
  children: ReactNode
}) {
  return (
    <TableCell className="max-lg:flex max-lg:flex-wrap max-lg:justify-between max-lg:gap-x-2">
      <span className="text-muted-foreground lg:hidden">{label}</span>
      <span>{children}</span>
    </TableCell>
  )
}

type TemplateActions = {
  hostDraft?: boolean
  host?: {
    name: string
    panelPort: number | undefined
    listeners: (VPNListener & { name: string; protocol: string })[]
    pending: boolean
    failed: boolean
    log: () => void
    bans: number
    ssh: number
    toggleVPN: (enabled: boolean) => void
    access?: { VPNOnly: boolean; Allowed?: string[]; VPN?: string[] }
  }
  section: string
  goSection: (section: string) => void
  save: (policy: Policy) => Promise<void>
  cancel: () => void
  saving: boolean
}

export function PolicyTemplates({ tools }: { tools: PageTools }) {
  return <Templates tools={tools} policyEditor={TemplatePolicyEditor} />
}

export function TemplatePolicyEditor({
  tools,
  policy,
  actions,
}: {
  tools?: PageTools
  policy: Policy
  actions: TemplateActions
}) {
  const [now] = useState(() => Math.floor(Date.now() / 1000))
  return (
    <Editor
      {...(tools !== undefined && { tools })}
      initialPolicy={policy}
      data={{ policy, now }}
      template={actions}
    />
  )
}

function Editor({
  initialPolicy,
  tools,
  data,
  reload,
  template,
}: {
  initialPolicy: Policy
  tools?: PageTools
  data: RecordData
} & (
  | { reload: () => void; template?: never }
  | { template: TemplateActions; reload?: never }
)) {
  const mobile = useIsMobile()
  const trial = !!data.trial
  const [initial] = useState(() => draftPolicy(initialPolicy))
  const [p, set] = useState(initial)
  const [busy, working] = useState(false)

  const [targets, choose] = useState<string[]>([])
  const [trusted, edit] = useState((p.Trusted ?? []).join(", "))
  const notificationsChanged = notificationKeys.some(
    (key) => !!p.Notify?.[key] !== !!initial.Notify?.[key]
  )
  const draft = policyFromDraft(p, trusted)
  const rulesChanged = protectionChanged(
    policyFromDraft(initial, (initial.Trusted ?? []).join(", ")),
    draft
  )
  const onlyNotifications = notificationsChanged && !rulesChanged
  const [checked, verify] = useState(false)
  const change = (patch: Partial<DraftPolicy>) => set({ ...p, ...patch })
  const rules = p.Rules
  const [dragging, setDragging] = useState<string>()
  const [dropTarget, setDropTarget] = useState<string>()
  const [movedPosition, setMovedPosition] = useState<number>()
  const ruleFocus = useRef<string>(null)
  const rulePointer = useRef<{
    id: number
    x: number
    y: number
    moved: boolean
  }>(null)

  const reorderable = !busy && !trial && rules.length > 1
  const dragIndex = rules.findIndex(({ draftID }) => draftID === dragging)
  const dropIndex = rules.findIndex(({ draftID }) => draftID === dropTarget)

  function ruleAt(x: number, y: number) {
    return document
      .elementFromPoint(x, y)
      ?.closest<HTMLElement>("[data-protection-rule]")?.dataset.protectionRule
  }

  function clearDrag() {
    rulePointer.current = null
    setDragging(undefined)
    setDropTarget(undefined)
  }

  function moveRule(source: string, target: string) {
    clearDrag()
    if (!reorderable || source === target) return
    const order = reorderRuleIds(
      rules.map(({ draftID }) => draftID),
      source,
      target
    )
    if (!order) return
    const byID = new Map(rules.map((r) => [r.draftID, r]))
    const reordered = order
      .map((id) => byID.get(id))
      .filter((rule) => rule !== undefined)
    if (reordered.length !== rules.length) return
    ruleFocus.current = `protection-move-${source}`
    change({ Rules: reordered })
    setMovedPosition(order.indexOf(source) + 1)
  }
  function addRule(port?: string) {
    const [number = "0", protocol = "tcp"] = port?.split("/") ?? ["0", "tcp"]
    const next = draftRule({ ...rule(Number(number)), Protocol: protocol })
    ruleFocus.current = `protection-${port ? "source" : "port"}-${next.draftID}`
    change({ Rules: [...rules, next] })
  }
  useEffect(() => {
    if (!ruleFocus.current) return
    document.getElementById(ruleFocus.current)?.focus()
    ruleFocus.current = null
  }, [rules])

  const now = num(data.now) ?? 0
  const detected = Array.isArray(data.detected) ? data.detected.map(String) : []
  const family = (value: string) =>
    !value || value === "trusted" ? "" : value.includes(":") ? "ip6" : "ip"
  const ruleFamily = (r: Rule) =>
    r.Family || family(r.Destination || "") || family(r.Source)
  const ruleErrors = rules.map((r, i) => {
    if (!Number.isInteger(r.Port) || r.Port < 1 || r.Port > 65535)
      return tr("Правило {0}. Укажите целый порт от 1 до 65535.", i + 1)
    const f = ruleFamily(r)
    if (
      [r.Source, r.Destination ?? ""].some(
        (value) => family(value) && family(value) !== f
      ) ||
      (r.Source === "trusted" &&
        f &&
        trusted.trim() &&
        !trusted.split(/[,\s]+/).some((ip) => family(ip) === f))
    )
      return tr("Правило {0}. Семейства адресов не совпадают.", i + 1)
    if (!p.Enabled || (r.Until && r.Until <= now)) return ""
    const protocols = r.Protocol === "both" ? ["tcp", "udp"] : [r.Protocol]
    const covering = protocols.map((protocol) =>
      rules.findIndex(
        (prev, j) =>
          j < i &&
          prev.Port === r.Port &&
          (!prev.Destination || prev.Destination === r.Destination) &&
          (!ruleFamily(prev) || ruleFamily(prev) === f) &&
          (prev.Protocol === "both" || prev.Protocol === protocol) &&
          (!prev.Source || prev.Source === r.Source) &&
          (!prev.Until || (r.Until > 0 && prev.Until >= r.Until))
      )
    )
    if (covering.includes(-1)) return ""
    return tr(
      "Правило {0} не сработает. Трафик уже обрабатывают правила выше ({1}).",
      i + 1,
      [...new Set(covering.map((j) => j + 1))].join(", ")
    )
  })
  const ports = Array.isArray(data.ports)
    ? data.ports.filter((port): port is string => typeof port === "string")
    : []
  const peers = rows(data.peers)
  const hasAdmin = peers.some((peer) => {
    const id = str(peer.id)
    return (
      peer.enabled &&
      (p.Profiles?.[id] === "admin" ||
        (p.Access?.[id]?.Panel && p.Access?.[id]?.SSH))
    )
  })
  const current = object(data.trial ?? data.policy)
  const activeRules = rows(current.Rules)
  const ruleCounters = object(data.counters)
  const blocked = ports.filter(
    (port) =>
      port !== String(data.port) + "/udp" &&
      p.DefaultDeny &&
      !rules.some(
        (r) =>
          !r.Deny &&
          (r.Protocol === "both"
            ? port === r.Port + "/tcp" || port === r.Port + "/udp"
            : r.Port + "/" + r.Protocol === port) &&
          (!r.Until || r.Until > now)
      )
  )
  const ssh = object(data.ssh)
  const missingTrusted =
    rules.some((r) => r.Source === "trusted") && !trusted.trim()
  const patchRule = (index: number, patch: Partial<Rule>) =>
    change({
      Rules: rules.map((r, i) => (i === index ? { ...r, ...patch } : r)),
    })
  async function send(Action: string, IP = "") {
    if (template || !tools) return
    working(true)
    let success = false
    try {
      for (const base of [
        ...(Action === "preview" || Action === "notify" ? targets : []),
        tools.base,
      ]) {
        const name =
          base === tools.base
            ? tools.gatewayName
            : str(
                tools.routers.find((x) => nodeBasePath(x.id) === base)?.name,
                base
              )
        try {
          const state = base === tools.base ? data : await request(path, base)
          if (state.nodeStale || (base !== tools.base && state.trial))
            throw new Error(tr("Проверьте состояние шлюза"))
          const currentPolicy = readPolicy(state.policy)
          if (!currentPolicy && base !== tools.base)
            throw Error(tr("Проверьте состояние шлюза"))
          const policy =
            base === tools.base || !currentPolicy
              ? draft
              : forGateway(draft, currentPolicy)
          await request(path, base, {
            method: "POST",
            data: {
              Action,
              Revision: state.revision,
              Token: state.token,
              IP,
              Policy: Action === "preview" ? policy : undefined,
              Notify:
                Action === "notify"
                  ? {
                      ...object(currentPolicy?.Notify),
                      ...Object.fromEntries(
                        notificationKeys.map((key) => [key, !!p.Notify?.[key]])
                      ),
                    }
                  : undefined,
            },
          })
          toast.success(name + " · " + tr("Готово"))
          if (base === tools.base) success = true
        } catch (error) {
          const hidden =
            error instanceof ApiError &&
            /^Policy\.Rules\[(\d+)\]$/.exec(error.field)
          toast.error(
            name +
              " · " +
              (hidden
                ? tr(
                    "Правило {0} полностью перекрыто предыдущими правилами. Проверьте источник и порядок.",
                    Number(hidden[1]) + 1
                  )
                : message(error))
          )
        }
      }
    } finally {
      working(false)
      if (success) reload()
    }
  }
  const numbers = [
    [
      "SSHPort",
      tr("Порт SSH"),
      tr(
        "TCP-порт, на котором SSH принимает подключения. Укажите фактический порт службы SSH."
      ),
    ],
    [
      "PanelPort",
      tr("Внешний порт панели"),
      tr(
        "TCP-порт, по которому к панели подключаются извне. Это значение используется в правилах управления и не меняет порт прослушивания панели."
      ),
    ],
    [
      "Threshold",
      tr("Порог ошибок SSH"),
      tr(
        "Сколько неудачных попыток с одного IP за указанный интервал приводит к блокировке."
      ),
    ],
    [
      "Window",
      tr("Интервал, s"),
      tr(
        "За сколько последних секунд учитываются ошибки входа в SSH с одного IP."
      ),
    ],
    [
      "Duration",
      tr("Срок блокировки, s"),
      tr(
        "На сколько секунд блокируется IP после достижения порога ошибок SSH."
      ),
    ],
  ] as const
  function renderSwitches(
    options: ReadonlyArray<
      readonly ["Enabled" | "Isolate" | "LogDrops" | "Escalate", string, string]
    >
  ) {
    return options
      .filter(
        ([key]) =>
          (!template?.host && !template?.hostDraft) || key !== "Isolate"
      )
      .map(([key, label, help]) => (
        <div key={key} className="flex min-w-0 items-center gap-1">
          <Switch
            label={label}
            checked={!!p[key]}
            onChange={(event) => change({ [key]: event.currentTarget.checked })}
          />
          <SettingHint label={label} text={help} />
        </div>
      ))
  }
  const banSeconds = Math.max(0, Math.trunc(p.Duration))
  const banDuration =
    [
      banSeconds >= 3600 && tr("{0} h", Math.floor(banSeconds / 3600)),
      banSeconds % 3600 >= 60 &&
        tr("{0} min", Math.floor((banSeconds % 3600) / 60)),
      banSeconds % 60 !== 0 && tr("{0} s", banSeconds % 60),
    ]
      .filter(Boolean)
      .join(" ") || tr("{0} s", 0)
  const bans = rows(data.bans)
  const vpnPort = num(data.port)
  const host = template?.host
  const listeners = host?.listeners ?? []
  const levels = (
    <ButtonGroup
      aria-label={tr("Уровни защиты")}
      orientation={mobile ? "vertical" : "horizontal"}
      className="max-md:w-full"
    >
      {[tr("Базовая"), tr("Рекомендуемая"), tr("Строгая")].map((label, i) => (
        <Button
          key={label}
          variant="outline"
          onClick={() =>
            change({
              Enabled: true,
              DefaultDeny: i > 0,
              AutoBan: true,
              Isolate: !template?.host && !template?.hostDraft,
              Rules:
                i === 0
                  ? []
                  : [p.SSHPort, p.PanelPort]
                      .filter(Boolean)
                      .map((port) =>
                        draftRule(rule(port, i === 2 ? "trusted" : ""))
                      ),
            })
          }
        >
          {label}
        </Button>
      ))}
    </ButtonGroup>
  )
  const backupMissing =
    !template?.host && Number(data.backupLast || 0) < now - 604800
  return (
    <div className="grid min-w-0 gap-4">
      {((!template && tools) || template?.host) && (
        <Card className="min-w-0">
          <CardHeader>
            <div className="flex flex-wrap items-start justify-between gap-3">
              <div className="flex min-w-0 items-start gap-2">
                <Shield
                  className="mt-0.5 size-4 shrink-0 text-muted-foreground"
                  aria-hidden="true"
                />
                <div className="grid min-w-0 gap-0.5">
                  <CardTitle>
                    <h2>{tr("Защита сервера")}</h2>
                  </CardTitle>
                  <CardDescription className="wrap-anywhere">
                    {host?.name ?? tools?.gatewayName}
                    {host && (
                      <span className="tabular-nums">
                        {" "}
                        · {tr("Правил VPN: {0}", listeners.length)} · SSH{" "}
                        {host.ssh}/TCP · {tr("Блокировки SSH")} ({host.bans})
                      </span>
                    )}
                  </CardDescription>
                </div>
              </div>
              <div className="flex flex-wrap items-center gap-2">
                <StatusBadge
                  tone={
                    host?.failed || host?.pending
                      ? "warn"
                      : current.Enabled
                        ? "good"
                        : "neutral"
                  }
                >
                  {host?.failed
                    ? tr("Ошибка применения")
                    : host?.pending
                      ? tr("Шлюз применяет изменения.")
                      : current.Enabled
                        ? tr("Защита включена")
                        : tr("Защита выключена")}
                </StatusBadge>
                <Button
                  variant="outline"
                  onClick={
                    template?.host?.log ??
                    (() => tools?.go("server", "security-log"))
                  }
                >
                  <ListChecks data-icon="inline-start" />
                  {tr("Журнал безопасности")}
                </Button>
              </div>
            </div>
          </CardHeader>
          {!host && (
            <CardContent className="grid gap-3">
              <dl className="grid min-w-0 gap-px overflow-hidden rounded-md border bg-border sm:grid-cols-2">
                <div className="grid content-start gap-1 bg-card p-3">
                  <dt className="text-muted-foreground">AmneziaWG</dt>
                  <dd className="font-medium tabular-nums">
                    {vpnPort !== undefined ? `${vpnPort}/UDP` : "—"}
                  </dd>
                  {vpnPort !== undefined && (
                    <dd className="text-muted-foreground">
                      {p.Enabled && p.DenyVPN?.length
                        ? tr("С ограничениями по IP")
                        : tr("Разрешён автоматически")}
                    </dd>
                  )}
                </div>
                <div className="grid content-start gap-1 bg-card p-3">
                  <dt className="text-muted-foreground">
                    {tr("Блокировки SSH")}
                  </dt>
                  <dd className="font-medium tabular-nums">{bans.length}</dd>
                  {data.demo !== true && (
                    <dd className="wrap-anywhere text-muted-foreground">
                      {ssh.port
                        ? tr(
                            "SSH · порт {0} · пароль {1} · ключи {2} · root {3}",
                            ssh.port,
                            ssh.passwordauthentication,
                            ssh.pubkeyauthentication,
                            ssh.permitrootlogin
                          )
                        : tr("Настройки SSH недоступны")}
                    </dd>
                  )}
                </div>
              </dl>
              {(data.demo === true ||
                data.update === true ||
                backupMissing) && (
                <div className="flex flex-wrap items-center gap-2">
                  {data.demo === true && (
                    <StatusBadge tone="info">
                      {tr("Демо без изменения сети")}
                    </StatusBadge>
                  )}
                  {data.update === true && (
                    <StatusBadge tone="info">
                      {tr("Доступно обновление Netaro")}
                    </StatusBadge>
                  )}
                  {backupMissing && (
                    <StatusBadge tone="warn">
                      {tr("Нет свежей копии Telegram")}
                    </StatusBadge>
                  )}
                </div>
              )}
            </CardContent>
          )}
        </Card>
      )}
      {p.VPNOnly && (
        <Alert variant="destructive">
          <TriangleAlert />
          <AlertDescription>
            {clusterMode
              ? tr(
                  "Нужен активный администратор VPN. Откройте новое подключение к SSH или панели через туннель. Общий порт master также будет закрыт для внешних шлюзов."
                )
              : tr(
                  "Для доступа через VPN нужен администратор VPN. Проверьте новое подключение к SSH или панели через туннель."
                )}{" "}
            {!template &&
              tools &&
              !hasAdmin &&
              tr("Назначьте права SSH и панели одному клиенту.")}
          </AlertDescription>
        </Alert>
      )}

      {trial && (
        <div className="grid gap-3">
          <Alert>
            <TriangleAlert />
            <AlertTitle>
              <RollbackCountdown remaining={data.remaining} />
            </AlertTitle>
            <AlertDescription>
              {data.canConfirm !== true && (
                <p>
                  {p.VPNOnly && data.demo
                    ? tr(
                        "В деморежиме нельзя подтвердить доступ только через VPN. Правила вернутся к прежним."
                      )
                    : tr(
                        "Подтверждение недоступно в этой сессии. Войдите в приватном окне и откройте «Защита сервера» для этого шлюза."
                      )}
                </p>
              )}
              {!(p.VPNOnly && data.demo) && (
                <p>
                  {p.VPNOnly &&
                    tr(
                      "Откройте новое подключение к SSH или панели через VPN."
                    )}{" "}
                  {clusterMode
                    ? tr(
                        "Проверьте SSH и связь шлюзов. На каждом шлюзе отметьте «Доступ проверен» и нажмите «Подтвердить» до конца отсчёта."
                      )
                    : tr(
                        "Проверьте SSH и панель. Отметьте «Доступ проверен» и подтвердите изменения до конца отсчёта."
                      )}
                </p>
              )}
            </AlertDescription>
          </Alert>
          {data.canConfirm === true && (
            <FieldLabel>
              <Checkbox
                checked={checked}
                onCheckedChange={(value) => verify(value === true)}
              />
              {tr("Доступ проверен")}
            </FieldLabel>
          )}
          <div className="flex gap-2">
            <Button
              disabled={busy || data.canConfirm !== true || !checked}
              onClick={() => send("confirm")}
            >
              {tr("Подтвердить")}
            </Button>
            <Button
              disabled={busy}
              variant="outline"
              onClick={() => send("rollback")}
            >
              {tr("Откатить")}
            </Button>
          </div>
        </div>
      )}
      <FieldSet
        disabled={busy || trial || template?.saving}
        hidden={template?.section === "gateways"}
        className="grid min-w-0 gap-4"
      >
        <Card
          className={
            template && !template.host && template.section !== "rules"
              ? "hidden"
              : "min-w-0"
          }
        >
          <CardHeader>
            <CardTitle className="flex items-center gap-2">
              <Network
                className="size-4 text-muted-foreground"
                aria-hidden="true"
              />
              <h2>{tr("Входящие подключения")}</h2>
              <SettingHint
                label={tr("Входящие подключения")}
                text={
                  clusterMode
                    ? tr(
                        "Пустой источник означает любой адрес. Для доверенных адресов введите trusted. Проверьте порты SSH, панели и связи с master."
                      )
                    : tr(
                        "Пустой источник означает любой адрес. Для доверенных адресов введите trusted. Проверьте порты SSH и панели."
                      )
                }
              />
            </CardTitle>
            <CardDescription>
              {tr(
                "Правила проверяются сверху вниз до первого совпадения. Порты Docker учитываются до перенаправления."
              )}
            </CardDescription>
          </CardHeader>
          <CardContent className="grid min-w-0 gap-3">
            <div className="flex min-w-0 flex-wrap items-center justify-between gap-2 rounded-md border bg-muted/25 px-3 py-2">
              {renderSwitches([
                [
                  "Enabled",
                  tr("Включить защиту"),
                  tr(
                    "Применяет правила входящих подключений и включённые ограничения этого шлюза."
                  ),
                ],
              ])}
              {mobile && host ? (
                <details className="w-full">
                  <summary className="cursor-pointer py-1 text-sm font-medium">
                    {tr("Уровни защиты")}
                  </summary>
                  {levels}
                </details>
              ) : (
                levels
              )}
            </div>
            {host && p.Enabled && !current.Enabled && (
              <p role="status" className="text-warning">
                {tr(
                  "Предпросмотр. Защита включится после применения настроек."
                )}
              </p>
            )}
            {!p.Enabled && (
              <p className="text-muted-foreground">
                {tr(
                  "В черновике защита выключена. Включите её, чтобы применить правила ниже."
                )}
              </p>
            )}
            {!template &&
              tools &&
              p.Enabled &&
              ((p.DenyVPN?.length ?? 0) > 0 ||
                (p.DenyPanel?.length ?? 0) > 0) && (
                <div className="grid gap-1 text-sm wrap-anywhere">
                  {!!p.DenyVPN?.length && (
                    <span>{tr("VPN закрыт на {0}", p.DenyVPN.join(", "))}</span>
                  )}
                  {!!p.DenyPanel?.length && (
                    <span>
                      {tr("Панель закрыта на {0}", p.DenyPanel.join(", "))}
                    </span>
                  )}
                  <Button
                    variant="link"
                    className="justify-self-start"
                    onClick={() => tools?.go("routing", "addresses")}
                  >
                    {tr("Доступ по IP")}
                  </Button>
                </div>
              )}
            <datalist id="protection-destinations">
              {detected.map((ip) => (
                <option key={ip} value={ip} />
              ))}
            </datalist>
            <div className="min-w-0 rounded-md border">
              <Table
                aria-label={tr("Входящие подключения")}
                className="max-lg:block max-lg:text-sm lg:min-w-[45rem] max-lg:[&_tbody]:block max-lg:[&_td]:min-w-0 max-lg:[&_td]:p-0 max-lg:[&_td]:wrap-anywhere max-lg:[&_td]:whitespace-normal max-lg:[&_td:empty]:hidden max-lg:[&_tfoot]:block max-lg:[&_tr]:grid max-lg:[&_tr]:grid-cols-1 max-lg:[&_tr]:gap-2 max-lg:[&_tr]:p-3"
              >
                <TableHeader className="bg-muted/50 max-lg:sr-only">
                  <TableRow>
                    <TableHead scope="col" className="w-18">
                      <span className="sr-only">{tr("Порядок")}</span>
                    </TableHead>
                    <TableHead scope="col" className="w-52">
                      {tr("Правило")}
                    </TableHead>
                    <TableHead scope="col" className="min-w-32">
                      {tr("Источник")} → {tr("IP назначения")}
                    </TableHead>
                    <TableHead scope="col" className="w-36">
                      {tr("Действие")}
                    </TableHead>
                    <TableHead scope="col" className="w-36">
                      {tr("Срок")}
                    </TableHead>
                    <TableHead scope="col" className="w-24">
                      <span className="sr-only">{tr("Действия")}</span>
                    </TableHead>
                  </TableRow>
                </TableHeader>
                <tbody className="border-b">
                  <TableRow className="bg-muted/25">
                    <TableCell colSpan={6}>
                      <div className="flex items-center gap-1">
                        <h3 className="font-medium">
                          {tr("Автоматические правила перед списком")}
                        </h3>
                        <SettingHint
                          label={tr("Автоматические правила перед списком")}
                          text={tr(
                            "До проверки этого списка Netaro пропускает уже установленные и связанные соединения, ICMP и трафик loopback."
                          )}
                        />
                      </div>
                    </TableCell>
                  </TableRow>
                  {host && (
                    <TableRow className="bg-muted/10">
                      <TableCell colSpan={6} className="whitespace-normal">
                        <p className="text-xs leading-relaxed text-muted-foreground">
                          {tr(
                            "Netaro разрешает порты VPN до пользовательских правил. При запуске сервера или смене порта список обновляется автоматически. При остановке или удалении сервера разрешение снимается."
                          )}
                        </p>
                        {!listeners.length && (
                          <p className="mt-1">
                            {tr(
                              "Нет включённых VPN-серверов с внешними портами."
                            )}
                          </p>
                        )}
                      </TableCell>
                    </TableRow>
                  )}
                  {listeners.map((l) => {
                    const excluded =
                      p.DenyVPN?.filter(
                        (ip) => l.Address === "*" || l.Address === ip
                      ) ?? []
                    return (
                      <TableRow
                        key={[l.ID, l.Transport, l.Port, l.Address].join("/")}
                        data-vpn-port={l.Port}
                        className="max-lg:relative"
                      >
                        <TableCell className="max-lg:absolute max-lg:top-4 max-lg:right-3">
                          <LockKeyhole
                            className="size-4 text-muted-foreground"
                            aria-label={tr("Автоматически")}
                          />
                        </TableCell>
                        <TableCell className="max-lg:pe-6!">
                          <div className="font-medium wrap-anywhere whitespace-normal">
                            {l.name}
                          </div>
                          <div className="flex flex-wrap items-center gap-2 text-xs">
                            <span className="text-muted-foreground">
                              {l.protocol}
                            </span>
                            <code className="rounded bg-muted px-1.5 py-0.5">
                              {l.Port}/{l.Transport.toUpperCase()}
                            </code>
                          </div>
                        </TableCell>
                        <RuleValue label={tr("Источник → IP назначения")}>
                          <span className="wrap-anywhere whitespace-normal">
                            {tr("Любой IP-адрес")} →{" "}
                            {l.Address === "*" ? tr("Все адреса") : l.Address}
                          </span>
                          {!!excluded.length && (
                            <span className="block text-xs wrap-anywhere whitespace-normal text-warning">
                              {tr("VPN закрыт на {0}", excluded.join(", "))}
                            </span>
                          )}
                        </RuleValue>
                        <RuleValue label={tr("Действие")}>
                          {!p.Enabled
                            ? tr("Неактивно")
                            : excluded.length && l.Address !== "*"
                              ? tr("Блокировать")
                              : tr("Разрешить")}
                        </RuleValue>
                        <RuleValue label={tr("Срок")}>
                          {tr("Пока сервер включён")}
                        </RuleValue>
                        <TableCell />
                      </TableRow>
                    )
                  })}
                  {vpnPort !== undefined && (
                    <TableRow className="max-lg:relative">
                      <TableCell className="max-lg:absolute max-lg:top-4 max-lg:right-3">
                        <LockKeyhole
                          className="size-4 text-muted-foreground"
                          aria-hidden="true"
                        />
                      </TableCell>
                      <TableCell className="max-lg:pe-6!">
                        <div className="font-medium">AmneziaWG</div>
                        <div className="font-mono text-muted-foreground">
                          {vpnPort}/UDP
                        </div>
                      </TableCell>
                      <RuleValue label={tr("Источник")}>
                        {p.Enabled && p.DenyVPN?.length
                          ? tr("С ограничениями по IP")
                          : tr("Любой IP-адрес")}
                      </RuleValue>
                      <RuleValue label={tr("Действие")}>
                        {tr("Разрешить")}
                      </RuleValue>
                      <RuleValue label={tr("Срок")}>
                        {tr("Без срока")}
                      </RuleValue>
                      <TableCell />
                    </TableRow>
                  )}
                  <TableRow className="max-lg:relative">
                    <TableCell className="max-lg:absolute max-lg:top-4 max-lg:right-3">
                      <LockKeyhole
                        className="size-4 text-muted-foreground"
                        aria-hidden="true"
                      />
                    </TableCell>
                    <TableCell className="max-lg:pe-6!">
                      <div className="flex items-center gap-1">
                        <span className="font-medium">
                          {tr("Автоблокировка SSH")}
                        </span>
                        <SettingHint
                          label={tr("Автоблокировка SSH")}
                          text={tr(
                            "Временно блокирует на порту SSH адреса, с которых слишком часто не удаётся войти."
                          )}
                        />
                      </div>
                      <div className="font-mono text-muted-foreground">
                        {p.SSHPort}/TCP
                      </div>
                    </TableCell>
                    <RuleValue label={tr("Источник")}>
                      {tr("IP из списка блокировок")}
                    </RuleValue>
                    <RuleValue label={tr("Действие")}>
                      {tr("Блокировать")}
                    </RuleValue>
                    <RuleValue label={tr("Срок")}>
                      <span
                        className="tabular-nums"
                        title={tr("Базовый срок блокировки — {0}", banDuration)}
                      >
                        {banDuration}
                      </span>
                    </RuleValue>
                    <TableCell>
                      <div className="flex items-center justify-end gap-2">
                        <Switch
                          aria-label={tr("Автоблокировка SSH")}
                          checked={p.AutoBan}
                          onChange={(event) =>
                            change({ AutoBan: event.currentTarget.checked })
                          }
                        />
                        {!template && tools && (
                          <Hint text={tr("Журнал блокировок SSH")}>
                            <Button asChild variant="ghost" size="icon-sm">
                              <a
                                href="#/server/security-log-ssh"
                                aria-label={tr("Журнал блокировок SSH")}
                              >
                                <ListChecks aria-hidden="true" />
                              </a>
                            </Button>
                          </Hint>
                        )}
                      </div>
                    </TableCell>
                  </TableRow>
                  {template?.host && (
                    <TableRow className="max-lg:relative">
                      <TableCell className="max-lg:absolute max-lg:top-4 max-lg:right-3">
                        <LockKeyhole
                          className="size-4 text-muted-foreground"
                          aria-hidden="true"
                        />
                      </TableCell>
                      <TableCell className="max-lg:pe-6!">
                        <div className="flex items-center gap-1">
                          <span className="font-medium">
                            {tr("Вход в панель")}
                          </span>
                          <SettingHint
                            label={tr("Вход в панель")}
                            text={tr(
                              "Ограничение действует на вход в панель всего кластера. Правила SSH задаются отдельно на шлюзе."
                            )}
                          />
                        </div>
                      </TableCell>
                      <RuleValue label={tr("Источник")}>
                        {(template.host.access?.VPNOnly
                          ? template.host.access.VPN
                          : template.host.access?.Allowed
                        )?.join(", ") || "—"}
                      </RuleValue>
                      <RuleValue label={tr("Действие")}>
                        {!template.host.access
                          ? tr("Нет данных")
                          : template.host.access.VPNOnly
                            ? tr("Только через VPN")
                            : template.host.access.Allowed?.length
                              ? tr("Доступ по IP")
                              : tr("Разрешить")}
                      </RuleValue>
                      <RuleValue label={tr("Срок")}>
                        {tr("Без срока")}
                      </RuleValue>
                      <TableCell>
                        <div className="flex items-center justify-end">
                          <Switch
                            aria-label={tr(
                              "Принимать вход только из указанных сетей VPN"
                            )}
                            disabled={!template.host.access}
                            checked={!!template.host.access?.VPNOnly}
                            onChange={(event) =>
                              template.host?.toggleVPN(
                                event.currentTarget.checked
                              )
                            }
                          />
                        </div>
                      </TableCell>
                    </TableRow>
                  )}
                  {!template?.host && !template?.hostDraft && (
                    <TableRow className="max-lg:relative">
                      <TableCell className="max-lg:absolute max-lg:top-4 max-lg:right-3">
                        <LockKeyhole
                          className="size-4 text-muted-foreground"
                          aria-hidden="true"
                        />
                      </TableCell>
                      <TableCell className="max-lg:pe-6!">
                        <div className="flex items-center gap-1">
                          <span className="font-medium">
                            {tr("SSH и панель")}
                          </span>
                          <SettingHint
                            label={tr(
                              "Управление SSH и панелью только через VPN"
                            )}
                            text={tr(
                              "Закрывает внешний доступ к SSH и панели. Для управления через VPN нужен клиент с правами на SSH и панель."
                            )}
                          />
                        </div>
                      </TableCell>
                      <RuleValue label={tr("Источник")}>—</RuleValue>
                      <RuleValue label={tr("Действие")}>
                        {tr("Только через VPN")}
                      </RuleValue>
                      <RuleValue label={tr("Срок")}>
                        {tr("Без срока")}
                      </RuleValue>
                      <TableCell>
                        <div className="flex items-center justify-end lg:pe-8">
                          <Switch
                            aria-label={tr(
                              "Управление SSH и панелью только через VPN"
                            )}
                            checked={p.VPNOnly}
                            onChange={(event) => {
                              const checked = event.currentTarget.checked
                              change(
                                checked
                                  ? {
                                      VPNOnly: true,
                                      Enabled: true,
                                      Isolate:
                                        !template?.host && !template?.hostDraft,
                                    }
                                  : { VPNOnly: false }
                              )
                            }}
                          />
                        </div>
                      </TableCell>
                    </TableRow>
                  )}
                </tbody>
                <TableBody>
                  <TableRow className="bg-muted/25">
                    <TableCell colSpan={6}>
                      <div className="flex flex-wrap items-center gap-3">
                        <h3 className="font-medium">
                          {tr("Пользовательские правила")}
                        </h3>
                        <Button
                          type="button"
                          size="sm"
                          onClick={() => addRule()}
                        >
                          <Plus data-icon="inline-start" />
                          {tr("Добавить правило")}
                        </Button>
                      </div>
                    </TableCell>
                  </TableRow>
                  {rules.length > 1 && (
                    <TableRow>
                      <TableCell colSpan={6}>
                        <p
                          className="flex items-center gap-2 text-muted-foreground"
                          role="status"
                        >
                          <GripVertical
                            className="size-4 shrink-0"
                            aria-hidden="true"
                          />
                          {dropIndex >= 0
                            ? tr(
                                "Отпустите, чтобы переместить на позицию {0}",
                                dropIndex + 1
                              )
                            : movedPosition !== undefined
                              ? tr(
                                  "Правило перемещено на позицию {0}.",
                                  movedPosition
                                )
                              : tr(
                                  "Перетащите строку. Клавиши ↑ и ↓ меняют порядок."
                                )}
                        </p>
                      </TableCell>
                    </TableRow>
                  )}
                  {rules.length === 0 && (
                    <TableRow>
                      <TableCell
                        colSpan={6}
                        className="whitespace-normal text-muted-foreground"
                      >
                        {tr("Нет пользовательских правил")}
                      </TableCell>
                    </TableRow>
                  )}
                  {rules.map((r, i) => {
                    const overlapsVPN = listeners.some(
                      (l) =>
                        l.Port === r.Port &&
                        (r.Protocol === "both" || r.Protocol === l.Transport) &&
                        (!r.Destination ||
                          l.Address === "*" ||
                          l.Address === r.Destination)
                    )
                    const packets =
                      JSON.stringify(draft.Rules[i]) ===
                      JSON.stringify(activeRules[i])
                        ? num(ruleCounters["rule-" + i])
                        : undefined
                    return (
                      <TableRow
                        key={r.draftID}
                        data-protection-rule={r.draftID}
                        data-drag-source={dragging === r.draftID || undefined}
                        data-drag-target={
                          dropTarget === r.draftID
                            ? dragIndex < i
                              ? "after"
                              : "before"
                            : undefined
                        }
                        className="data-[drag-source=true]:opacity-50 data-[drag-target]:bg-primary/10 data-[drag-target=after]:shadow-[inset_0_-2px_0_var(--color-primary)] data-[drag-target=before]:shadow-[inset_0_2px_0_var(--color-primary)]"
                      >
                        <TableCell>
                          <div className="flex items-center justify-end gap-2">
                            {rules.length > 1 && (
                              <Button
                                type="button"
                                variant="outline"
                                size="icon-sm"
                                id={`protection-move-${r.draftID}`}
                                data-rule-drag-handle=""
                                className="cursor-grab touch-none text-muted-foreground active:cursor-grabbing"
                                aria-label={tr(
                                  "Переместить строку «{0}»",
                                  tr("Правило {0}", i + 1)
                                )}
                                title={tr(
                                  "Перетащите строку. Клавиши ↑ и ↓ меняют порядок."
                                )}
                                disabled={!reorderable}
                                onPointerDown={(event) => {
                                  if (
                                    event.button !== 0 ||
                                    !event.isPrimary ||
                                    !reorderable
                                  )
                                    return
                                  rulePointer.current = {
                                    id: event.pointerId,
                                    x: event.clientX,
                                    y: event.clientY,
                                    moved: false,
                                  }
                                  event.currentTarget.setPointerCapture(
                                    event.pointerId
                                  )
                                }}
                                onPointerMove={(event) => {
                                  const pointer = rulePointer.current
                                  if (
                                    !pointer ||
                                    pointer.id !== event.pointerId
                                  )
                                    return
                                  if (!pointer.moved) {
                                    if (
                                      Math.hypot(
                                        event.clientX - pointer.x,
                                        event.clientY - pointer.y
                                      ) < 5
                                    )
                                      return
                                    pointer.moved = true
                                    setMovedPosition(undefined)
                                    setDragging(r.draftID)
                                  }
                                  const target = ruleAt(
                                    event.clientX,
                                    event.clientY
                                  )
                                  setDropTarget(
                                    target === r.draftID ? undefined : target
                                  )
                                }}
                                onPointerUp={(event) => {
                                  const pointer = rulePointer.current
                                  if (
                                    !pointer ||
                                    pointer.id !== event.pointerId
                                  )
                                    return
                                  const target =
                                    pointer.moved &&
                                    ruleAt(event.clientX, event.clientY)
                                  if (target) moveRule(r.draftID, target)
                                  else clearDrag()
                                }}
                                onPointerCancel={clearDrag}
                                onLostPointerCapture={clearDrag}
                                onKeyDown={(event) => {
                                  if (
                                    event.key !== "ArrowUp" &&
                                    event.key !== "ArrowDown"
                                  )
                                    return
                                  event.preventDefault()
                                  const neighbor =
                                    rules[
                                      i + (event.key === "ArrowUp" ? -1 : 1)
                                    ]
                                  if (neighbor)
                                    moveRule(r.draftID, neighbor.draftID)
                                }}
                              >
                                <GripVertical aria-hidden="true" />
                              </Button>
                            )}
                            <span className="text-muted-foreground tabular-nums">
                              {i + 1}
                            </span>
                          </div>
                        </TableCell>
                        <TableCell>
                          <div className="grid w-full grid-cols-[7.5rem_minmax(0,1fr)] items-center gap-2 lg:w-56">
                            <Field>
                              <FieldLabel
                                className="lg:sr-only"
                                htmlFor={`protection-protocol-${r.draftID}`}
                              >
                                {tr("Протокол")}
                              </FieldLabel>
                              <Picker
                                id={`protection-protocol-${r.draftID}`}
                                value={r.Protocol}
                                onValueChange={(nextValue) =>
                                  patchRule(i, { Protocol: nextValue })
                                }
                              >
                                <PickerOption value="tcp">TCP</PickerOption>
                                <PickerOption value="udp">UDP</PickerOption>
                                <PickerOption value="both">
                                  TCP + UDP
                                </PickerOption>
                              </Picker>
                            </Field>
                            <Field>
                              <FieldLabel
                                className="lg:sr-only"
                                htmlFor={`protection-port-${r.draftID}`}
                              >
                                {tr("Порт")}
                              </FieldLabel>
                              <Input
                                id={`protection-port-${r.draftID}`}
                                type="number"
                                aria-invalid={!!ruleErrors[i]}
                                aria-describedby={
                                  ruleErrors[i]
                                    ? "rule-error-" + r.draftID
                                    : undefined
                                }
                                className="[appearance:textfield] font-mono [&::-webkit-inner-spin-button]:appearance-none [&::-webkit-outer-spin-button]:appearance-none"
                                placeholder={tr("Порт")}
                                min={1}
                                max={65535}
                                value={r.Port || ""}
                                onChange={(e) =>
                                  patchRule(i, { Port: Number(e.target.value) })
                                }
                              />
                            </Field>
                          </div>
                          {overlapsVPN && (
                            <p
                              role="status"
                              className="mt-1 max-w-56 text-xs whitespace-normal text-warning"
                            >
                              {tr(
                                "Для совпадающего VPN-трафика автоматическое правило сработает раньше."
                              )}
                            </p>
                          )}
                        </TableCell>
                        <TableCell>
                          <Field>
                            <FieldLabel
                              className="lg:sr-only"
                              htmlFor={`protection-source-${r.draftID}`}
                            >
                              {tr("Источник")}
                            </FieldLabel>
                            <Input
                              aria-label={tr("Источник")}
                              id={`protection-source-${r.draftID}`}
                              placeholder={tr("Любой IP-адрес")}
                              value={r.Source}
                              onChange={(e) =>
                                patchRule(i, { Source: e.target.value.trim() })
                              }
                            />
                          </Field>
                          <div className="mt-2 grid min-w-0 gap-2 sm:grid-cols-[auto_minmax(0,1fr)] lg:mt-1 lg:min-w-64 lg:gap-1">
                            <Picker
                              aria-label={tr("Семейство IP")}
                              className="max-sm:w-full"
                              value={r.Family ?? ""}
                              onValueChange={(Family) =>
                                patchRule(i, { Family })
                              }
                            >
                              <PickerOption value="">{tr("Оба")}</PickerOption>
                              <PickerOption value="ip">IPv4</PickerOption>
                              <PickerOption value="ip6">IPv6</PickerOption>
                            </Picker>
                            <Input
                              list="protection-destinations"
                              aria-label={tr("IP назначения")}
                              placeholder={tr("IP назначения")}
                              value={r.Destination ?? ""}
                              onChange={(event) =>
                                patchRule(i, {
                                  Destination: event.target.value.trim(),
                                })
                              }
                            />
                          </div>
                        </TableCell>
                        <TableCell>
                          <Field>
                            <FieldLabel
                              className="lg:sr-only"
                              htmlFor={`protection-action-${r.draftID}`}
                            >
                              {tr("Действие")}
                            </FieldLabel>
                            <Picker
                              id={`protection-action-${r.draftID}`}
                              className="w-full"
                              value={Number(r.Deny)}
                              onValueChange={(nextValue) =>
                                patchRule(i, { Deny: nextValue === "1" })
                              }
                            >
                              <PickerOption value={0}>
                                {tr("Разрешить")}
                              </PickerOption>
                              <PickerOption value={1}>
                                {tr("Блокировать")}
                              </PickerOption>
                            </Picker>
                          </Field>
                        </TableCell>
                        <TableCell>
                          <Field>
                            <FieldLabel
                              className="lg:sr-only"
                              htmlFor={`protection-duration-${r.draftID}`}
                            >
                              {tr("Срок")}
                            </FieldLabel>
                            <Picker
                              id={`protection-duration-${r.draftID}`}
                              className="w-full"
                              value={r.Until ? "saved" : "0"}
                              onValueChange={(nextValue) =>
                                patchRule(i, {
                                  Until: +nextValue
                                    ? (template
                                        ? Math.floor(Date.now() / 1000)
                                        : now) + Number(nextValue)
                                    : 0,
                                })
                              }
                            >
                              {r.Until > 0 && (
                                <PickerOption value="saved">
                                  {fullTimestamp(r.Until * 1000)}
                                </PickerOption>
                              )}
                              <PickerOption value="0">
                                {tr("Без срока")}
                              </PickerOption>
                              <PickerOption value="900">
                                {tr("15 минут")}
                              </PickerOption>
                              <PickerOption value="3600">
                                {tr("1 час")}
                              </PickerOption>
                              <PickerOption value="86400">
                                {tr("24 часа")}
                              </PickerOption>
                            </Picker>
                          </Field>
                        </TableCell>
                        <TableCell>
                          <div className="flex items-center justify-end gap-2">
                            {packets !== undefined && (
                              <span className="text-muted-foreground tabular-nums">
                                {tr("Пакетов — {0}", packets)}
                              </span>
                            )}
                            <Hint text={tr("Удалить")}>
                              <Button
                                type="button"
                                variant="ghost"
                                size="icon-sm"
                                className="text-muted-foreground hover:text-destructive"
                                aria-label={tr("Удалить правило {0}", i + 1)}
                                onClick={() =>
                                  change({
                                    Rules: rules.filter((_, idx) => idx !== i),
                                  })
                                }
                              >
                                <Trash2 aria-hidden="true" />
                              </Button>
                            </Hint>
                          </div>
                        </TableCell>
                      </TableRow>
                    )
                  })}
                </TableBody>
                <TableFooter>
                  <TableRow>
                    <TableCell className="text-muted-foreground max-lg:hidden">
                      *
                    </TableCell>
                    <TableCell colSpan={2}>
                      <div className="flex flex-wrap items-center gap-1">
                        <FieldLabel htmlFor="protection-inbound-default">
                          {tr("По умолчанию")}
                        </FieldLabel>
                        <SettingHint
                          label={tr("Остальные входящие подключения")}
                          text={tr(
                            "Срабатывает в конце списка. Если выбрано «Пропустить», Netaro передаёт пакет дальше, где его всё ещё может блокировать системный файрвол."
                          )}
                        />
                      </div>
                      <p className="text-muted-foreground">
                        {tr("Остальные входящие подключения")}
                      </p>
                    </TableCell>
                    <TableCell>
                      <Picker
                        id="protection-inbound-default"
                        className="w-full"
                        value={p.DefaultDeny ? "block" : "pass"}
                        onValueChange={(value) =>
                          change({ DefaultDeny: value === "block" })
                        }
                      >
                        <PickerOption value="pass">
                          {tr("Пропустить")}
                        </PickerOption>
                        <PickerOption value="block">
                          {tr("Блокировать")}
                        </PickerOption>
                      </Picker>
                    </TableCell>
                    <TableCell />
                    <TableCell />
                  </TableRow>
                </TableFooter>
              </Table>
            </div>
            {rules.map(
              (rule, i) =>
                ruleErrors[i] && (
                  <FieldError
                    key={rule.draftID}
                    id={"rule-error-" + rule.draftID}
                  >
                    {ruleErrors[i]}
                  </FieldError>
                )
            )}
            {(ports.length > 0 || data.portsComplete === false) && (
              <div className="grid min-w-0 gap-2 border-t pt-3">
                <div className="flex min-w-0 flex-wrap items-center gap-x-2">
                  <h3 className="font-medium">{tr("Обнаруженные порты")}</h3>
                  <SettingHint
                    label={tr("Обнаруженные порты")}
                    text={tr(
                      "Выбор порта заполняет порт и протокол в новом правиле."
                    )}
                  />
                  {data.portsComplete === false && (
                    <StatusBadge tone="warn">
                      {tr("Список портов неполный")}
                    </StatusBadge>
                  )}
                </div>
                {ports.length > 0 && (
                  <ul className="grid min-w-0 gap-2 sm:grid-cols-2 2xl:grid-cols-3">
                    {ports.map((port) => {
                      const [number = "0", protocol = "tcp"] = port.split("/")
                      const automatic = port === `${vpnPort}/udp`
                      return (
                        <li
                          key={port}
                          className="flex min-w-0 flex-wrap items-center justify-between gap-2 rounded-md border bg-muted/25 px-3 py-2"
                        >
                          <div className="flex min-w-0 flex-wrap items-center gap-x-2 gap-y-1">
                            <span className="font-mono font-medium tabular-nums">
                              {number}
                            </span>
                            <span className="text-muted-foreground uppercase">
                              {protocol}
                            </span>
                          </div>
                          {automatic ? (
                            <StatusBadge tone="neutral">
                              {p.Enabled && p.DenyVPN?.length
                                ? tr("С ограничениями по IP")
                                : tr("Разрешён автоматически")}
                            </StatusBadge>
                          ) : (
                            <Button
                              variant="outline"
                              size="sm"
                              aria-label={tr("Добавить правило для {0}", port)}
                              onClick={() => addRule(port)}
                            >
                              <Plus data-icon="inline-start" />
                              {tr("В черновик")}
                            </Button>
                          )}
                        </li>
                      )
                    })}
                  </ul>
                )}
                {blocked.length > 0 && (
                  <Alert variant="destructive">
                    <TriangleAlert />
                    <AlertDescription className="wrap-anywhere">
                      {tr("Без разрешающего правила — {0}", blocked.join(", "))}
                    </AlertDescription>
                  </Alert>
                )}
              </div>
            )}
          </CardContent>
        </Card>
        <Card
          className={
            template && !template.host && template.section !== "settings"
              ? "hidden"
              : "min-w-0"
          }
        >
          <CardHeader>
            <CardTitle>
              <h2>{tr("Параметры защиты")}</h2>
            </CardTitle>
          </CardHeader>
          <CardContent className="grid gap-4 lg:grid-cols-2">
            <FieldSet className="min-w-0 rounded-md border p-3">
              <FieldLegend>{tr("Сетевой доступ")}</FieldLegend>
              {renderSwitches([
                [
                  "Isolate",
                  tr("Изолировать VPN-клиентов"),
                  tr(
                    "Ограничивает доступ VPN-клиентов к шлюзу, Docker и другим клиентам. Исключения задаются в разделе «Права VPN-клиентов»."
                  ),
                ],
                [
                  "LogDrops",
                  tr("Записывать IP и номер правила firewall"),
                  tr(
                    "Ядро записывает IP источника и метку правила при блокировке входящих пакетов. Частота записей ограничена."
                  ),
                ],
              ])}
              <Field data-invalid={missingTrusted}>
                <div className="flex min-w-0 items-center gap-1">
                  <FieldLabel htmlFor="trusted-addresses">
                    {tr("Доверенные IP и CIDR через запятую")}
                  </FieldLabel>
                  <SettingHint
                    label={tr("Доверенные IP и CIDR через запятую")}
                    text={tr(
                      "Адреса из этого списка не блокируются автоматически за ошибки SSH и используются в правилах с источником trusted."
                    )}
                  />
                </div>
                <Input
                  id="trusted-addresses"
                  aria-invalid={missingTrusted}
                  aria-describedby={
                    missingTrusted ? "trusted-error" : undefined
                  }
                  value={trusted}
                  onChange={(e) => edit(e.target.value)}
                />
                {missingTrusted && (
                  <FieldError id="trusted-error">
                    {tr("Укажите хотя бы один доверенный адрес")}
                  </FieldError>
                )}
              </Field>
            </FieldSet>
            <FieldSet className="min-w-0 rounded-md border p-3">
              <FieldLegend>{tr("SSH и порты")}</FieldLegend>
              {renderSwitches([
                [
                  "Escalate",
                  tr("Увеличивать срок повторных блокировок SSH"),
                  tr(
                    "Продлевает блокировку, если тот же IP снова достигает порога ошибок входа."
                  ),
                ],
              ])}
              <div className="grid gap-3 sm:grid-cols-2">
                {numbers.map(([k, label, help]) => (
                  <Field key={k} className="min-w-0">
                    <div className="flex min-w-0 items-center gap-1">
                      <FieldLabel htmlFor={"protection-" + k}>
                        {label}
                      </FieldLabel>
                      <SettingHint label={label} text={help} />
                    </div>
                    <Input
                      id={"protection-" + k}
                      type="number"
                      readOnly={k === "PanelPort" && !!host?.panelPort}
                      value={p[k] || ""}
                      onChange={(e) => change({ [k]: Number(e.target.value) })}
                    />
                  </Field>
                ))}
              </div>
              {data.warning === "journalctl" && (
                <Alert variant="destructive">
                  <TriangleAlert />
                  <AlertDescription>
                    {tr("Журнал SSH недоступен")}
                  </AlertDescription>
                </Alert>
              )}
            </FieldSet>
          </CardContent>
        </Card>
        {!template && tools && p.Isolate && (
          <Card className="min-w-0">
            <CardHeader>
              <CardTitle>
                <h2>{tr("Права VPN-клиентов")}</h2>
              </CardTitle>
            </CardHeader>
            <CardContent className="grid gap-3">
              {peers.length === 0 && (
                <p className="text-muted-foreground">
                  {tr("На шлюзе пока нет VPN-клиентов")}
                </p>
              )}
              {peers.map((peer) => {
                const id = str(peer.id),
                  v = p.Profiles?.[id] ?? "internet"
                const custom = v !== "internet" && v !== "admin"
                const grant = p.Access?.[id] ?? {}
                function profile(value: string, permissions?: Permissions) {
                  const Access = { ...p.Access }
                  if (permissions) Access[id] = permissions
                  else delete Access[id]
                  change({ Access, Profiles: { ...p.Profiles, [id]: value } })
                }
                return (
                  <Item key={id} variant="outline" className="grid min-w-0">
                    <div className={grid}>
                      <span className="text-sm break-all">
                        {str(peer.name)} · {str(peer.ip)}
                      </span>
                      <Picker
                        className="max-sm:flex-1"
                        aria-label={str(peer.ip)}
                        value={custom ? "custom" : v}
                        onValueChange={profile}
                      >
                        <PickerOption value="internet">
                          {tr("Только интернет")}
                        </PickerOption>
                        <PickerOption value="admin">
                          {tr("Администратор")}
                        </PickerOption>
                        <PickerOption value="custom">
                          {tr("Свои разрешения")}
                        </PickerOption>
                      </Picker>
                    </div>
                    {custom && (
                      <>
                        <div className="flex flex-wrap gap-4">
                          {(
                            [
                              ["SSH", "SSH"],
                              ["Panel", tr("Доступ к панели")],
                              ["Docker", "Docker"],
                              ["Peers", tr("Другие клиенты VPN")],
                            ] as const
                          ).map(([k, label]) => (
                            <FieldLabel key={k}>
                              <Checkbox
                                checked={!!grant[k]}
                                onCheckedChange={(value) =>
                                  profile("custom", {
                                    ...grant,
                                    Networks:
                                      grant.Networks ??
                                      (v === "custom" ? [] : [v]),
                                    [k]: value === true,
                                  })
                                }
                              />
                              {label}
                            </FieldLabel>
                          ))}
                        </div>
                        {grant.Docker && !data.dockerAllowed && (
                          <p className="text-sm text-destructive">
                            {tr(
                              "Для доступа к Docker включите разрешение на вкладке интерфейса."
                            )}
                          </p>
                        )}
                        <Input
                          placeholder={tr("Дополнительные CIDR через запятую")}
                          value={
                            v === "custom"
                              ? (grant.Networks ?? []).join(",")
                              : v
                          }
                          onChange={(e) =>
                            profile("custom", {
                              ...grant,
                              Networks: e.target.value
                                .split(",")
                                .map((x) => x.trim()),
                            })
                          }
                        />
                      </>
                    )}
                  </Item>
                )
              })}
            </CardContent>
          </Card>
        )}
        <Card
          className={
            template && template.section !== "notify" ? "hidden" : "min-w-0"
          }
        >
          <CardHeader>
            <CardTitle className="flex items-center gap-2">
              <h2>
                {!template && tools && clusterMode && tools.routers.length > 1
                  ? tr("Уведомления и синхронизация")
                  : tr("Уведомления")}
              </h2>
            </CardTitle>
          </CardHeader>
          <CardContent>
            <Accordion
              type="multiple"
              defaultValue={template ? ["notifications"] : []}
            >
              <AccordionItem data-notifications="" value="notifications">
                <AccordionTrigger>
                  <span>
                    {clusterMode ? tr("События Telegram на шлюзе") : "Telegram"}{" "}
                    · {notificationKeys.filter((key) => p.Notify?.[key]).length}
                    /{notificationKeys.length}
                  </span>
                </AccordionTrigger>
                <AccordionContent>
                  <NotificationPicker
                    value={p.Notify ?? {}}
                    update={(Notify) => change({ Notify })}
                  />
                </AccordionContent>
              </AccordionItem>
              {!template && tools && tools.routers.length > 1 && (
                <AccordionItem value="targets">
                  <AccordionTrigger>
                    {tr("Также применить на других шлюзах")}
                  </AccordionTrigger>
                  <AccordionContent>
                    <p className="my-2 text-sm">
                      {onlyNotifications
                        ? tr(
                            "Изменятся только уведомления Telegram. Повторный вход не нужен."
                          )
                        : tr(
                            "Права клиентов останутся локальными. Каждый шлюз нужно подтвердить отдельно."
                          )}
                    </p>
                    {tools.routers.map((node) => {
                      const base = nodeBasePath(node.id)
                      return (
                        base !== tools.base && (
                          <FieldLabel key={base}>
                            <Checkbox
                              checked={targets.includes(base)}
                              onCheckedChange={(value) =>
                                choose(
                                  value === true
                                    ? [...targets, base]
                                    : targets.filter((x) => x !== base)
                                )
                              }
                            />
                            {str(node.name)}
                          </FieldLabel>
                        )
                      )
                    })}
                  </AccordionContent>
                </AccordionItem>
              )}
            </Accordion>
          </CardContent>
        </Card>
        {!template &&
          tools &&
          !trial &&
          (rulesChanged || notificationsChanged || targets.length > 0) && (
            <Card className="min-w-0">
              <CardContent className="flex flex-wrap items-center justify-between gap-3">
                <p className="max-w-prose text-muted-foreground">
                  {onlyNotifications
                    ? tr(
                        "Изменятся только уведомления Telegram. Повторный вход не нужен."
                      )
                    : p.VPNOnly && data.demo
                      ? tr(
                          "В деморежиме нельзя подтвердить доступ только через VPN. Правила вернутся к прежним."
                        )
                      : tr(
                          "Заранее войдите в панель в приватном окне. После применения у вас будет 120 секунд на подтверждение в другой сессии."
                        )}
                </p>
                <Button
                  disabled={
                    !!data.nodeStale ||
                    (!onlyNotifications &&
                      (ruleErrors.some(Boolean) ||
                        missingTrusted ||
                        (p.VPNOnly && !hasAdmin)))
                  }
                  className="ms-auto h-auto min-h-9 max-w-full whitespace-normal max-sm:w-full"
                  onClick={() => send(onlyNotifications ? "notify" : "preview")}
                >
                  {onlyNotifications
                    ? tr("Сохранить уведомления")
                    : tr("Применить на 120 секунд")}
                  {targets.length > 0 && ` · ${targets.length + 1}`}
                </Button>
              </CardContent>
            </Card>
          )}
        {bans.length > 0 && (
          <Card className="min-w-0">
            <CardHeader>
              <CardTitle>
                <h2>{tr("Блокировки SSH")}</h2>
              </CardTitle>
            </CardHeader>
            <CardContent className="grid gap-2">
              {bans.map((b) => (
                <div
                  key={str(b.IP)}
                  className="flex flex-wrap items-center gap-2 wrap-anywhere"
                >
                  {str(b.IP)} · {fullTimestamp(Number(b.Until) * 1000)}
                  <Button
                    variant="outline"
                    onClick={() => send("unban", str(b.IP))}
                  >
                    {tr("Разблокировать")}
                  </Button>
                </div>
              ))}
            </CardContent>
          </Card>
        )}
      </FieldSet>
      {template && (
        <div className="sticky bottom-2 z-10 flex flex-wrap items-center justify-end gap-2 rounded-lg border bg-card p-3 shadow-md">
          {(missingTrusted || ruleErrors.some(Boolean)) && (
            <Button
              variant="link"
              className="me-auto h-auto whitespace-normal text-destructive"
              onClick={() =>
                template.goSection(missingTrusted ? "settings" : "rules")
              }
            >
              {missingTrusted
                ? tr("Укажите хотя бы один доверенный адрес")
                : ruleErrors.find(Boolean)}
            </Button>
          )}
          <Button
            variant="outline"
            disabled={template.saving}
            onClick={template.cancel}
          >
            {tr("Отмена")}
          </Button>
          <Button
            disabled={
              template.saving || ruleErrors.some(Boolean) || missingTrusted
            }
            onClick={() => void template.save(draft)}
          >
            {template.host
              ? tr("Применить с автооткатом")
              : tr("Сохранить шаблон")}
          </Button>
        </div>
      )}
      {!template && tools && !trial && (
        <Card className="min-w-0">
          <CardHeader>
            <CardTitle className="flex items-center gap-2">
              <LockKeyhole
                className="size-4 text-muted-foreground"
                aria-hidden="true"
              />
              <h2>{tr("Шаблоны защиты")}</h2>
            </CardTitle>
          </CardHeader>
          <CardContent>
            <Accordion type="multiple">
              <Templates
                tools={tools}
                policy={draft}
                targets={targets}
                load={(policy, bases) => {
                  set(draftPolicy(policy))
                  edit((policy.Trusted ?? []).join(", "))
                  choose(bases)
                }}
              />
            </Accordion>
          </CardContent>
        </Card>
      )}
    </div>
  )
}
