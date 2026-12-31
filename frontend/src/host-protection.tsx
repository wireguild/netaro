import { Checkbox } from "@/components/ui/checkbox"
import { differences, hostTemplatePolicy, panelDraft } from "./protection-plan"
import { StatusBadge } from "@/components/status-badge"
import { Plus, RefreshCw, ArrowUpRight } from "lucide-react"
import { Notice } from "./ui"
import { useState, useEffect } from "react"
import { Button } from "@/components/ui/button"
import { TemplatePolicyEditor, type Policy } from "./protection"
import { uuidV7 } from "./api"
import { post, useMonitor } from "./monitor-api"
import { protocolNames, type Gateway } from "./master"
import type { DialogSpec } from "./ui"
import { tr, fullTimestamp } from "./locale"

export type Firewall = {
  Events?: { At: number; Kind: string; IP: string; Until: number }[]
  Current: Policy
  Trial?: Policy
  Deadline: number
  Revision: number
  Failed: boolean
  Bans?: { IP: string; Until: number }[]
}
export function HostProtection({
  g,
  show,
  refresh,
  log,
}: {
  g: Gateway
  show: (spec: DialogSpec) => void
  refresh: () => void
  log: () => void
}) {
  const state = g.Summary?.Firewall
  const [accessRevision, reloadAccess] = useState(0)
  const access = useMonitor<{
    remote: string
    policy: { VPNOnly: boolean; Allowed?: string[]; VPN?: string[] }
  }>("/console/access", accessRevision)

  const [reset, set] = useState(0)
  const now = useClock()
  if (!state || g.Stale)
    return <Notice error={tr("Нет актуальных данных о защите шлюза.")} />
  const { Revision, Deadline, Current, Trial } = state
  const active = Trial && Deadline > now
  const draft = active ? Trial : panelDraft(Current, g.Summary?.LocalPanelPort)
  function send(
    title: string,
    Mode: string,
    Policy?: Policy,
    Address?: string
  ) {
    show({
      title,
      description:
        Mode === "trial"
          ? tr(
              "Проверьте новый вход по SSH до подтверждения. Без подтверждения правила откатятся через 120 секунд."
            )
          : g.ID,
      fields: [],
      action: tr("Подтвердить"),
      danger: true,
      submit: async (_v, signal) => {
        if (
          (Mode === "confirm" || Mode === "rollback") &&
          Deadline <= Date.now() / 1000
        )
          throw Error(
            tr("Срок подтверждения истёк. Проверьте состояние шлюза.")
          )
        await post(
          "maintenance",
          {
            action: "host-policy",
            gateway: g.ID,
            id: g.ID,
            revision: String(g.Revision),
            policy: JSON.stringify({ Revision, Mode, Policy, Address }),
          },
          signal
        )
        refresh()
      },
    })
  }
  const last = g.Jobs.find((j) => j.Kind === "host-policy")
  const pending = last?.Result === "pending"
  return (
    <>
      {(state.Failed || last?.Result === "failed") && (
        <p role="alert">
          {tr(
            "Ошибка применения защиты. Проверьте nftables и журнал SSH на шлюзе."
          )}
        </p>
      )}
      {last && last.Result !== "failed" && (
        <p role="status">
          {tr("Последняя операция")} ·{" "}
          {pending
            ? tr("В очереди")
            : last.Result === "done"
              ? tr("Применено")
              : last.Result === "stale"
                ? tr("Отчёт устарел или шлюз ещё применяет изменения.")
                : tr(
                    "Результат операции неизвестен. Проверьте состояние шлюза."
                  )}
        </p>
      )}
      {active && (
        <div className="flex flex-wrap items-center gap-2">
          <span>
            {tr("Применить с автооткатом")} · {Deadline - now} s
          </span>
          <Button
            disabled={pending || state.Failed}
            onClick={() => send(tr("Доступ проверен"), "confirm")}
          >
            {tr("Доступ проверен")}
          </Button>
          <Button
            variant="outline"
            disabled={pending}
            onClick={() => send(tr("Откатить"), "rollback")}
          >
            {tr("Откатить")}
          </Button>
        </div>
      )}
      {state.Bans?.filter((b) => b.Until > now).map((b) => (
        <div key={b.IP} className="flex items-center gap-2">
          {b.IP} · {fullTimestamp(b.Until * 1000)}
          <Button
            variant="outline"
            disabled={pending}
            onClick={() =>
              send(tr("Разблокировать"), "release", undefined, b.IP)
            }
          >
            {tr("Разблокировать")}
          </Button>
        </div>
      ))}
      {!active && Current.PanelPort && draft.PanelPort !== Current.PanelPort ? (
        <p role="status">
          {tr(
            "Порт панели в черновике изменён с {0} на {1}. Проверьте правила перед применением.",
            Current.PanelPort,
            draft.PanelPort
          )}
        </p>
      ) : null}
      <TemplatePolicyEditor
        key={[g.ID, Revision, reset, !!active, g.Summary?.LocalPanelPort].join(
          ":"
        )}
        policy={draft}
        actions={{
          host: {
            name: g.Name || g.ID,
            panelPort: g.Summary?.LocalPanelPort,
            listeners: (g.Summary?.VPNListeners ?? []).map((l) => ({
              ...l,
              name: g.Names?.[l.ID] || l.ID,
              protocol: protocolNames[l.Kind] || l.Kind,
            })),
            pending: g.Revision !== g.Report.Applied,
            failed: state.Failed,
            log,
            bans: state.Bans?.filter((b) => b.Until > now).length ?? 0,
            ssh: (active ? Trial : Current).SSHPort,
            ...(access.data?.policy !== undefined && {
              access: access.data?.policy,
            }),
            toggleVPN: (enabled) => {
              const info = access.data
              if (!info) return
              show({
                title: tr("Принимать вход только из указанных сетей VPN"),
                description: tr(
                  "Сервер видит ваш IP как {0}. Новый список должен разрешать этот адрес. Учитывайте NAT и прокси.",
                  info.remote
                ),
                fields: [
                  {
                    key: "vpn",
                    label: tr("Адреса VPN, видимые панели"),
                    required: enabled,
                  },
                ],
                values: { vpn: (info.policy.VPN ?? []).join(", ") },
                action: enabled ? tr("Включить") : tr("Выключить"),
                submit: async (v, signal) => {
                  await post(
                    "access",
                    {
                      policy: JSON.stringify({
                        ...info.policy,
                        VPNOnly: enabled,
                        VPN: String(v.vpn ?? "")
                          .split(/[,\s]+/)
                          .filter(Boolean),
                      }),
                    },
                    signal
                  )
                  reloadAccess((i) => i + 1)
                  refresh()
                },
              })
            },
          },
          section: "host",
          goSection: (part) =>
            document
              .querySelector<HTMLElement>(
                part === "settings"
                  ? "#trusted-addresses"
                  : '[aria-invalid="true"]'
              )
              ?.focus(),
          saving: !!active || pending,
          cancel: () => set(reset + 1),
          save: async (policy) =>
            send(tr("Применить с автооткатом"), "trial", policy),
        }}
      />
    </>
  )
}

type Template = { ID: string; Name: string; Revision: number; Policy: Policy }
export function HostTemplates({
  open,
  gateways,
  show,
  refresh,
}: {
  open: (id: string) => void
  gateways: Gateway[]
  show: (spec: DialogSpec) => void
  refresh: (mode?: "silent") => void
}) {
  const now = useClock()
  const [revision, bump] = useState(0)
  const { data, error } = useMonitor<Template[]>("/console/templates", revision)
  const [templateID, select] = useState("")
  const [draft, edit] = useState<Template>()
  const [selection, choose] = useState<{
    template: string
    revision: number
    ids: string[]
  }>()
  const [section, goSection] = useState("rules")
  const available = gateways.filter((g) => !g.Stale && g.Summary?.Firewall)
  const update = (mode?: "silent") => {
    bump((v) => v + 1)
    refresh(mode)
  }
  function save(t: Template, remove = false) {
    show({
      title: remove ? tr("Удалить шаблон") : tr("Сохранить шаблон"),
      description: t.Name,
      values: { name: t.Name },
      fields: remove
        ? []
        : [{ key: "name", label: tr("Имя шаблона"), required: true }],
      danger: remove,
      action: remove ? tr("Удалить шаблон") : tr("Сохранить шаблон"),
      submit: async (v, signal) => {
        const title = remove ? t.Name : String(v.name).trim()
        await post(
          "templates",
          {
            action: remove ? "remove" : "save",
            id: t.ID,
            name: title,
            revision: String(t.Revision),
            policy: JSON.stringify(t.Policy),
          },
          signal
        )
        select(remove ? "" : t.ID)
        edit(undefined)
        choose(undefined)
        update()
      },
    })
  }
  if (draft)
    return (
      <>
        {error && <Notice error={error} />}
        <div className="flex flex-wrap gap-2">
          {(
            [
              ["rules", tr("Правила")],
              ["settings", tr("Параметры защиты")],
            ] as const
          ).map(([key, title]) => (
            <Button
              variant={section === key ? "secondary" : "outline"}
              key={key}
              onClick={() => goSection(key)}
            >
              {title}
            </Button>
          ))}
        </div>
        <TemplatePolicyEditor
          policy={draft.Policy}
          actions={{
            hostDraft: true,
            section,
            goSection,
            saving: false,
            cancel: () => edit(undefined),
            save: async (Policy) => save({ ...draft, Policy }),
          }}
        />
      </>
    )
  if (!data) return error ? <Notice error={error} /> : null
  const current = data.find((t) => t.ID === templateID) ?? data[0]
  // A refresh may replace the selected template or change its rules.
  const targets =
    selection &&
    selection.template === current?.ID &&
    selection.revision === current.Revision
      ? selection.ids
      : []
  const selected = available.flatMap((g) => {
    const state = g.Summary?.Firewall
    return current && state && targets.includes(g.ID) && !(state.Deadline > now)
      ? [
          {
            g,
            state,
            policy: hostTemplatePolicy(
              current.Policy,
              state.Current,
              g.Summary?.LocalPanelPort
            ),
          },
        ]
      : []
  })
  function apply() {
    if (!current) return
    show({
      title: tr("Применить с автооткатом"),
      description: tr(
        "Проверьте новый вход по SSH до подтверждения. Без подтверждения правила откатятся через 120 секунд."
      ),
      content: (
        <div>
          {selected.map(({ g, state, policy }) => (
            <p key={g.ID}>
              {g.Name || g.ID} ·{" "}
              {differences(state.Current, policy).join(", ") || "—"}
            </p>
          ))}
        </div>
      ),
      fields: [],
      danger: true,
      action: tr("Подтвердить"),
      submit: async (_v, signal) => {
        const results = await Promise.allSettled(
          selected.map(({ g, state, policy }) => {
            return post(
              "maintenance",
              {
                action: "host-policy",
                gateway: g.ID,
                id: g.ID,
                revision: String(g.Revision),
                policy: JSON.stringify({
                  Revision: state.Revision,
                  Mode: "trial",
                  Policy: policy,
                }),
              },
              signal
            )
          })
        )
        choose(undefined)
        update("silent")
        return {
          content: (
            <div>
              {results.map((r, i) => {
                const gateway = selected[i]?.g
                if (!gateway) return null
                return (
                  <p key={gateway.ID}>
                    {gateway.Name || gateway.ID} ·{" "}
                    {r.status === "fulfilled"
                      ? tr("Мастер принял изменение")
                      : r.reason instanceof Error
                        ? r.reason.message
                        : tr("Не удалось выполнить операцию")}
                  </p>
                )
              })}
            </div>
          ),
        }
      },
    })
  }
  return (
    <div className="grid min-w-0 gap-4">
      <p className="text-sm text-muted-foreground">
        {tr(
          "Измените правила шаблона, затем сравните их с настройками шлюзов и выберите, где применить изменения."
        )}
      </p>
      <div className="flex flex-wrap items-center gap-2">
        {current ? (
          <>
            <select
              className="min-w-0 flex-1 rounded-md border bg-background p-2"
              aria-label={tr("Имя шаблона")}
              value={current.ID}
              onChange={(e) => {
                select(e.target.value)
                choose(undefined)
              }}
            >
              {data.map((t) => (
                <option key={t.ID} value={t.ID}>
                  {t.Name}
                </option>
              ))}
            </select>
            <Button variant="outline" onClick={() => edit(current)}>
              {tr("Изменить шаблон")}
            </Button>
            <Button variant="outline" onClick={() => save(current, true)}>
              {tr("Удалить шаблон")}
            </Button>
          </>
        ) : (
          <span className="flex-1 text-muted-foreground">
            {tr("Шаблонов пока нет")}
          </span>
        )}
        <Button
          disabled={!available.length || data.length >= 32}
          onClick={() => {
            const summary =
              available.find((g) => g.Summary?.LocalPanelPort)?.Summary ??
              available[0]?.Summary
            const policy = summary?.Firewall?.Current
            if (!policy) return
            goSection("rules")
            edit({
              ID: uuidV7(),
              Name: "",
              Revision: 0,
              Policy: panelDraft(policy, summary?.LocalPanelPort),
            })
          }}
        >
          <Plus />
          {tr("Создать шаблон")}
        </Button>
      </div>
      <div className="divide-y overflow-hidden rounded-lg border">
        <div className="flex flex-wrap items-center gap-2 bg-muted/40 px-3 py-2">
          <strong className="me-auto">{tr("Шлюзы")}</strong>
          <Button size="sm" variant="ghost" onClick={() => update("silent")}>
            <RefreshCw />
            {tr("Обновить данные")}
          </Button>
          {current && (
            <Button size="sm" disabled={!selected.length} onClick={apply}>
              {tr("Применить изменения")}
            </Button>
          )}
        </div>
        {gateways.map((g) => {
          const f = g.Summary?.Firewall
          const active = f && f.Deadline > now
          const changes =
            f && current
              ? differences(
                  f.Current,
                  hostTemplatePolicy(
                    current.Policy,
                    f.Current,
                    g.Summary?.LocalPanelPort
                  )
                )
              : []
          return (
            <div
              key={g.ID}
              className="flex flex-wrap items-center gap-3 px-3 py-3"
            >
              {current && (
                <Checkbox
                  aria-label={g.Name || g.ID}
                  checked={targets.includes(g.ID)}
                  disabled={!f || g.Stale || active}
                  onCheckedChange={(v) =>
                    choose({
                      template: current.ID,
                      revision: current.Revision,
                      ids: v
                        ? [...targets, g.ID]
                        : targets.filter((id) => id !== g.ID),
                    })
                  }
                />
              )}
              <div className="min-w-0 flex-1 basis-32 wrap-anywhere">
                <strong>{g.Name || g.ID}</strong>
                <p className="text-xs text-muted-foreground">
                  {!f || g.Stale
                    ? tr("Проверьте состояние шлюза")
                    : active
                      ? tr("Применить с автооткатом")
                      : current
                        ? changes.join(", ") || "✓"
                        : f.Current.Enabled
                          ? tr("Защита включена")
                          : tr("Защита выключена")}
                </p>
              </div>
              {!f || g.Stale ? (
                <StatusBadge tone="warn">{tr("Нет данных")}</StatusBadge>
              ) : !current ? (
                <StatusBadge tone="neutral">{tr("Не назначен")}</StatusBadge>
              ) : !changes.length ? (
                <StatusBadge tone="good">
                  {tr("Совпадает с шаблоном")}
                </StatusBadge>
              ) : (
                <StatusBadge tone="warn">{tr("Есть отличия")}</StatusBadge>
              )}
              <Button
                size="sm"
                variant="ghost"
                aria-label={(g.Name || g.ID) + " · " + tr("Защита сервера")}
                onClick={() => open(g.ID)}
              >
                {tr("Защита сервера")}
                <ArrowUpRight />
              </Button>
            </div>
          )
        })}
      </div>
    </div>
  )
}

function useClock() {
  const [now, tick] = useState(() => Math.floor(Date.now() / 1000))
  useEffect(() => {
    const timer = setInterval(() => tick(Math.floor(Date.now() / 1000)), 1000)
    return () => clearInterval(timer)
  }, [])
  return now
}
