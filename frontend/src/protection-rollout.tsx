import { useEffect, useState } from "react"
import { Button } from "@/components/ui/button"
import { Checkbox } from "@/components/ui/checkbox"
import { StatusBadge } from "@/components/status-badge"
import { RollbackCountdown } from "./rollback-countdown"
import { tr, locale } from "./locale"
import { message, request, sessionBase, str, type RecordData } from "./api"
import { labels } from "./security-kinds"
import { differences, type Target } from "./protection-plan"
import { toast } from "sonner"
import type { Policy } from "./protection"

const names: Partial<Record<keyof Policy, string>> = {
  Enabled: tr("Включить защиту"),
  DefaultDeny: tr("По умолчанию"),
  Isolate: tr("Изолировать VPN-клиентов"),
  VPNOnly: tr("Управление SSH и панелью только через VPN"),
  LogDrops: tr("Записывать IP и номер правила firewall"),
  AutoBan: tr("Автоблокировка SSH"),
  Escalate: tr("Увеличивать срок повторных блокировок SSH"),
  Threshold: tr("Порог ошибок SSH"),
  Window: tr("Интервал, s"),
  Duration: tr("Срок блокировки, s"),
  PanelPort: tr("Внешний порт панели"),
  SSHPort: tr("Порт SSH"),
  Trusted: tr("Доверенные IP и CIDR через запятую"),
  Rules: tr("Пользовательские правила"),
  Notify: tr("Уведомления"),
}
function format(p: Policy, key: keyof Policy) {
  const value = p[key]
  if (key === "DefaultDeny") return value ? tr("Блокировать") : tr("Разрешить")
  if (key === "Rules")
    return (
      (p.Rules ?? [])
        .map((r, i) =>
          [
            i + 1 + ".",
            r.Deny ? tr("Блокировать") : tr("Разрешить"),
            r.Protocol === "both" ? "TCP + UDP" : r.Protocol.toUpperCase(),
            r.Port,
            r.Family === "ip" ? "IPv4" : r.Family === "ip6" ? "IPv6" : "",
            r.Source || tr("Любой IP-адрес"),
            "→",
            r.Destination || tr("Любой IP-адрес"),
            r.Until
              ? new Date(r.Until * 1000).toLocaleString(locale, {
                  timeZone: "UTC",
                })
              : tr("Без срока"),
          ]
            .filter(Boolean)
            .join(" ")
        )
        .join("\n") || "—"
    )
  if (key === "Notify")
    return (
      Object.entries(p.Notify ?? {})
        .map(([k, v]) => (labels[k] ?? k) + " · " + (v ? tr("Да") : tr("Нет")))
        .join("\n") || "—"
    )
  if (typeof value === "boolean") return value ? tr("Да") : tr("Нет")
  return Array.isArray(value) ? value.join(", ") || "—" : String(value ?? "—")
}
type Row = Target & { error?: string; selected: boolean }
const resource = "server/protection"
export function ProtectionRollout({
  template,
  revision,
  routers,
  close,
}: {
  template: RecordData
  revision: unknown
  routers: { base: string; name: string }[]
  close: () => void
}) {
  const [plan] = useState(() => ({
    revision,
    policy: template.Policy as Policy,
    name: str(template.Name),
    routers: routers.filter(
      (r) =>
        Array.isArray(template.Gateways) && template.Gateways.includes(r.base)
    ),
  }))
  const [rows, setRows] = useState<Row[]>()
  const [busy, setBusy] = useState(false)
  const [error, setError] = useState<string>()
  useEffect(() => {
    const load = new AbortController()
    void Promise.all(
      plan.routers.map(async (r) => {
        try {
          const state = await request(resource, r.base, {
            signal: AbortSignal.any([load.signal, AbortSignal.timeout(15000)]),
          })
          if (
            state.nodeStale ||
            state.trial ||
            !state.policy ||
            !state.revision
          )
            throw new Error(tr("Проверьте состояние шлюза"))
          return {
            ...r,
            state,
            selected:
              differences(state.policy as Policy, plan.policy).length > 0,
          }
        } catch (e) {
          return { ...r, state: {}, selected: false, error: message(e) }
        }
      })
    ).then((list) => {
      if (!load.signal.aborted) setRows(list)
    })
    return () => {
      load.abort()
    }
  }, [plan])
  const selected = rows?.filter((r) => r.selected) ?? []
  async function start() {
    if (busy || !selected.length) return
    setBusy(true)
    try {
      await request("system/security/templates/rollout", sessionBase, {
        method: "POST",
        data: {
          name: plan.name,
          revision: plan.revision,
          targets: selected.map(({ base, state }) => ({
            base,
            revision: state.revision,
          })),
        },
      })
      close()
    } catch (e) {
      setError(message(e))
      setBusy(false)
    }
  }
  return (
    <div className="grid gap-3 text-sm">
      <h3 className="font-semibold wrap-anywhere">
        {tr("Предпросмотр")} · {plan.name}
      </h3>
      <p className="text-muted-foreground">{instructions()}</p>
      {!rows && <StatusBadge tone="busy">{tr("Проверяется…")}</StatusBadge>}
      {error && (
        <p role="alert" className="text-destructive">
          {error}
        </p>
      )}
      {rows?.map((row) => {
        const before = row.state.policy as Policy
        const diff = row.error ? [] : differences(before, plan.policy)
        return (
          <div
            key={row.base}
            className="min-w-0 overflow-hidden rounded-lg border"
          >
            <div className="flex flex-wrap items-center justify-between gap-2 bg-muted/40 p-3">
              <label className="flex items-center gap-2 font-medium">
                <Checkbox
                  checked={row.selected}
                  disabled={busy || !diff.length}
                  onCheckedChange={(v) =>
                    setRows(
                      rows.map((r) =>
                        r === row ? { ...r, selected: v === true } : r
                      )
                    )
                  }
                />
                {row.name}
              </label>
              {row.error ? (
                <span className="text-destructive">{row.error}</span>
              ) : !diff.length ? (
                <StatusBadge tone="good">
                  {tr("Совпадает с шаблоном")}
                </StatusBadge>
              ) : null}
            </div>
            {diff.map((key) => (
              <div
                key={key}
                className="grid gap-2 border-t p-3 wrap-anywhere sm:grid-cols-2"
              >
                <strong className="sm:col-span-2">{names[key] ?? key}</strong>
                <div className="whitespace-pre-line text-muted-foreground">
                  {tr("Было")} · {format(before, key)}
                </div>
                <div className="whitespace-pre-line">
                  {tr("По шаблону")} · {format(plan.policy, key)}
                </div>
              </div>
            ))}
          </div>
        )
      })}
      <div className="sticky bottom-2 z-10 flex flex-wrap items-center justify-end gap-2 rounded-md border bg-card p-3">
        <Button variant="outline" disabled={busy} onClick={close}>
          {tr("Отмена")}
        </Button>
        <Button
          disabled={busy || !selected.length}
          onClick={() => void start()}
        >
          {tr("Начать применение · {0}", selected.length)}
        </Button>
      </div>
    </div>
  )
}

export function QueueStatus({
  job,
  refresh,
}: {
  job: RecordData
  refresh: () => void
}) {
  const [busy, setBusy] = useState(false)
  const [hidden, hide] = useState("")
  const phase = str(job.phase)
  const names = Array.isArray(job.gateways)
    ? job.gateways.map((x) => str(x))
    : []
  const index = Number(job.index)
  const outcome: Record<string, string> = {
    done: tr("Все выбранные шлюзы подтвердили изменения."),
    rollback: tr("Возвращены прежние правила. Очередь остановлена."),
    changed: tr(
      "Шаблон или настройки шлюза изменились. Проверьте различия заново."
    ),
    unknown: tr("Не удалось подтвердить результат. Очередь остановлена."),
    stopped: tr(
      "Очередь остановлена. Неподтверждённые правила отменятся автоматически."
    ),
  }
  if (!job.id || hidden === job.id) return null
  async function stop() {
    setBusy(true)
    try {
      await request("system/security/templates/rollout", sessionBase, {
        method: "POST",
        data: { stop: job.id },
      })
      refresh()
    } catch (e) {
      toast.error(message(e))
    } finally {
      setBusy(false)
    }
  }
  return (
    <section className="grid gap-3 rounded-lg border p-3 text-sm">
      <div className="flex flex-wrap items-center justify-between gap-2">
        <strong className="wrap-anywhere">{str(job.name)}</strong>
        {outcome[phase] ? (
          <Button size="sm" variant="outline" onClick={() => hide(str(job.id))}>
            {tr("Готово")}
          </Button>
        ) : (
          <Button
            size="sm"
            variant="outline"
            disabled={busy}
            onClick={() => void stop()}
          >
            {tr("Остановить очередь")}
          </Button>
        )}
      </div>
      <div
        role="status"
        className="flex flex-wrap items-center justify-between gap-2"
      >
        {outcome[phase] ??
          tr("Шаг {0} из {1} · {2}", index + 1, names.length, names[index])}
        {phase === "trial" && <RollbackCountdown remaining={job.remaining} />}
      </div>
      {!outcome[phase] && (
        <p className="text-muted-foreground">{instructions()}</p>
      )}
      <ol className="divide-y">
        {names.map((name, i) => (
          <li className="flex items-center justify-between gap-2 py-2" key={i}>
            {name}
            {i < index || phase === "done" ? (
              <StatusBadge tone="good">{tr("Проверено")}</StatusBadge>
            ) : i > index ? (
              <StatusBadge tone="queued">
                {outcome[phase] ? tr("Пропущено") : tr("В очереди")}
              </StatusBadge>
            ) : outcome[phase] ? (
              <StatusBadge tone="warn">{tr("Остановлено")}</StatusBadge>
            ) : (
              <StatusBadge tone="busy">
                {phase === "trial"
                  ? tr("Ожидает проверки")
                  : tr("Проверяется…")}
              </StatusBadge>
            )}
          </li>
        ))}
      </ol>
    </section>
  )
}

function instructions() {
  return tr(
    "Очередь выполняется на сервере. Вкладку можно закрыть. На каждом шлюзе подтвердите доступ в разделе «Защита сервера» в другом сеансе за 120 секунд. При откате очередь остановится. Уже подтверждённые изменения сохранятся."
  )
}
