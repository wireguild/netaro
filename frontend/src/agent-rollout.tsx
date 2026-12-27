import { useState, type ReactNode } from "react"
import { Button } from "@/components/ui/button"
import { tr } from "./locale"
import { hasFeature, type Gateway } from "./master"
import { newerRelease, sameVersion } from "./update-version"
import { ReleaseVersion } from "./release-version"
import { post } from "./monitor-api"
import { Status, type DialogSpec } from "./ui"

export type Plan = {
  ID: string
  Tag: string
  Phase: string
  Order: string[]
  Index: number
  Deadline: number
}
function label(phase: string) {
  const labels: Record<string, string> = {
    waiting: tr("Ожидание готовности шлюза"),
    download: tr("Загрузка и проверка сборки"),
    activate: tr("Перезапуск и проверка шлюза"),
    commit: tr("Подтверждение установки"),
    done: tr("Все выбранные шлюзы обновлены"),
    failed: tr("Не удалось скачать или проверить сборку"),
    incompatible: tr("Сборка не прошла проверку перед запуском"),
    rollback: tr("Восстановлена предыдущая сборка"),
    conflict: tr("На шлюзе уже подготовлена другая сборка"),
    unsupported: tr("Шлюз не поддерживает загрузку сборок"),
    paused: tr("Первый шлюз обновлён. Ожидается подтверждение."),
    stopped: tr("Обновление остановлено"),
    timeout: tr("Нет подтверждения в срок. Проверьте шлюз."),
  }
  return labels[phase] ?? phase
}

export default function AgentRollout({
  master,
  masterCandidate,
  activate,
  list,
  tag,
  channel,
  latest,
  prerelease,
  branch,
  plan,
  active,
  show,
  refresh,
}: {
  master?: string
  masterCandidate?: string
  activate: (g?: Gateway) => ReactNode
  list: Gateway[]
  tag: string
  channel?: string
  latest?: string
  prerelease?: boolean
  branch?: string
  active: boolean
  plan?: Plan
  show: (spec: DialogSpec) => void
  refresh: (mode?: "silent") => void
}) {
  const [selected, choose] = useState<string[]>([])
  const [pause, setPause] = useState(true)
  const name = (id: string) => list.find((g) => g.ID === id)?.Name || id
  function reason(g: Gateway) {
    const current = g.Summary?.Host?.Release
    if (g.Stale) return tr("Дождитесь подключения шлюза.")
    if (g.Revision !== g.Report.Applied)
      return tr("Дождитесь применения конфигурации.")
    if (!hasFeature(g, "remote-update-v1"))
      return tr("Обновите агент на самом шлюзе")
    if (g.Summary?.Host?.Candidate) return tr("Сборка готова к установке")
    if (!tag || branch) return ""
    if (sameVersion(current, tag)) return tr("Установлена выбранная версия")
    if (!hasFeature(g, "agent-pull-v1"))
      return tr("Шлюз не поддерживает загрузку сборок")
    if (!current) return tr("Шлюз не сообщил версию")
    if (!newerRelease(current, tag, channel))
      return tr("Проверьте версию и канал обновлений.")
    return ""
  }
  const versions = list
    .filter((g) => !g.Stale)
    .map((g) => g.Summary?.Host?.Release)
  const eligible = tag && !branch ? list.filter((g) => !reason(g)) : []
  const single = list.length === 1 && eligible.length === 1
  const order = single
    ? eligible.map((gateway) => gateway.ID)
    : selected.filter((id) => eligible.some((g) => g.ID === id))
  const activeGateway = plan?.Order[plan.Index]
  const failed = plan && !active && !["done", "stopped"].includes(plan.Phase)
  const retry =
    failed && single && plan.Tag === tag && plan.Order[plan.Index] === order[0]
  const start = retry
    ? tr("Повторить обновление")
    : single
      ? tr("Обновить шлюз")
      : tr("Обновить выбранные")
  const version = (value?: string) => (
    <ReleaseVersion
      {...(value !== undefined && { tag: value })}
      {...(latest !== undefined && { latest })}
      prerelease={value === tag && !!prerelease}
    />
  )
  function confirm(action: string, title: string) {
    const ids =
      action === "start-rollout" ? order : (plan?.Order.slice(plan.Index) ?? [])
    show({
      title,
      action: title,
      fields: [],
      danger: true,
      description:
        action === "stop-rollout"
          ? tr("Оставшиеся шлюзы не будут обновлены.")
          : tr(
              "Шлюзы скачают сборку из GitHub Releases и перезапустятся по очереди. При ошибке очередь остановится."
            ),
      content: (
        <p className="break-words">
          {version(action === "start-rollout" ? tag : plan?.Tag)} ·{" "}
          {ids.map(name).join(" → ")}
        </p>
      ),
      submit: async (_, signal) => {
        await post(
          "maintenance",
          {
            action,
            id: plan?.ID ?? "",
            tag,
            order: ids.join(","),
            pause: pause && ids.length > 1 ? "1" : "0",
          },
          signal
        )
        choose([])
        refresh()
      },
    })
  }
  return (
    <div className="grid min-w-0 gap-4 text-sm">
      {plan && (
        <div
          role="status"
          className={`grid gap-2 rounded-lg border p-3 ${failed ? "border-destructive/35 bg-destructive/5" : "bg-muted/30"}`}
        >
          <div className="flex flex-wrap items-center gap-x-2 gap-y-1">
            <strong className={failed ? "text-destructive" : ""}>
              {failed ? tr("Обновление не выполнено") : label(plan.Phase)}
            </strong>
            {plan.Phase !== "done" && activeGateway && (
              <span className="wrap-anywhere">{name(activeGateway)}</span>
            )}
            {(active || plan.Tag !== tag || branch) && (
              <span className="font-mono text-xs wrap-anywhere">
                {plan.Tag}
              </span>
            )}
          </div>
          {failed && <p>{label(plan.Phase)}</p>}
          {plan.Phase === "incompatible" && (
            <details className="text-muted-foreground">
              <summary className="cursor-pointer font-medium text-foreground">
                {tr("Что проверить на шлюзе")}
              </summary>
              <p className="mt-2">
                {tr(
                  "Новая сборка не запущена. На шлюзе проверьте контрольную сумму, версию, схему данных и совместимость движков."
                )}
              </p>
            </details>
          )}
          {plan.Order.length > 1 && (
            <ol className="flex flex-wrap gap-2">
              {plan.Order.map((id, i) => (
                <li
                  key={id}
                  className={
                    i === plan.Index ? "font-semibold" : "text-muted-foreground"
                  }
                >
                  {i > 0 && "→ "}
                  {i < plan.Index || plan.Phase === "done" ? "✓ " : ""}
                  {name(id)}
                </li>
              ))}
            </ol>
          )}
          {active && (
            <div className="flex flex-wrap gap-2">
              {plan.Phase === "paused" && (
                <Button
                  onClick={() =>
                    confirm("resume-rollout", tr("Продолжить обновление"))
                  }
                >
                  {tr("Продолжить обновление")}
                </Button>
              )}
              {!["activate", "commit"].includes(plan.Phase) && (
                <Button
                  variant="outline"
                  onClick={() =>
                    confirm("stop-rollout", tr("Остановить очередь"))
                  }
                >
                  {tr("Остановить очередь")}
                </Button>
              )}
            </div>
          )}
        </div>
      )}
      {!active && (
        <>
          <div className="flex flex-wrap items-center justify-between gap-2">
            {branch ? (
              <p>
                {tr(
                  "Сборка из ветки {0} запускается на сервере командой netaro update.",
                  branch
                )}
              </p>
            ) : tag ? (
              <div className="flex flex-wrap items-center gap-2">
                <strong>{tr("Целевая версия")}</strong>
                {version(tag)}
              </div>
            ) : (
              <p>
                {tr(
                  "Выберите GitHub Releases и проверьте наличие обновлений ниже."
                )}
              </p>
            )}
            <Button size="sm" variant="ghost" onClick={() => refresh("silent")}>
              {tr("Обновить данные")}
            </Button>
          </div>
          {new Set(versions.filter(Boolean)).size > 1 && (
            <p className="text-warning">{tr("Версии шлюзов различаются")}</p>
          )}
          {list.length > 1 && versions.some((v) => !v) && (
            <p className="text-warning">{tr("Не все шлюзы сообщили версию")}</p>
          )}
          {list.length > 1 && eligible.length > 0 && (
            <div className="flex flex-wrap items-center justify-between gap-2">
              <span className="text-muted-foreground">
                {tr("Выберите шлюзы в порядке обновления.")}
              </span>
              {eligible.length > 1 && (
                <Button
                  size="sm"
                  variant="outline"
                  onClick={() =>
                    choose(
                      order.length === eligible.length
                        ? []
                        : eligible.map((g) => g.ID)
                    )
                  }
                >
                  {order.length === eligible.length
                    ? tr("Снять выбор")
                    : tr("Выбрать все шлюзы")}
                </Button>
              )}
            </div>
          )}
          <div className="divide-y rounded-lg border">
            {list.map((g) => {
              const can = eligible.includes(g)
              const pos = order.indexOf(g.ID)
              return (
                <div
                  key={g.ID}
                  className="flex flex-wrap items-center gap-3 p-3"
                >
                  <label
                    className={`flex min-w-0 flex-1 basis-44 items-center gap-3 ${can && !single ? "cursor-pointer" : ""}`}
                  >
                    {can && !single && (
                      <input
                        type="checkbox"
                        checked={pos >= 0}
                        onChange={(e) =>
                          choose(
                            e.target.checked
                              ? [...order, g.ID]
                              : order.filter((id) => id !== g.ID)
                          )
                        }
                      />
                    )}
                    <span className="grid min-w-0 gap-1">
                      <span className="flex flex-wrap items-center gap-2">
                        <strong className="wrap-anywhere">{name(g.ID)}</strong>
                        <Status
                          value={
                            g.Stale
                              ? "stale"
                              : g.Revision === g.Report.Applied
                                ? "online"
                                : "pending"
                          }
                        />
                        {pos >= 0 && !single && <b>#{pos + 1}</b>}
                      </span>
                      <span className="font-mono text-xs wrap-anywhere text-muted-foreground">
                        {g.Summary?.Host?.Release || "—"}
                      </span>
                      {reason(g) && (
                        <span className="text-muted-foreground">
                          {reason(g)}
                        </span>
                      )}
                    </span>
                  </label>
                  {g.Summary?.Host?.Candidate &&
                    hasFeature(g, "remote-update-v1") &&
                    activate(g)}
                  {single && (
                    <Button onClick={() => confirm("start-rollout", start)}>
                      {start}
                    </Button>
                  )}
                </div>
              )
            })}
            {!single && order.length > 0 && (
              <div className="flex flex-wrap items-center justify-between gap-3 p-3">
                {order.length > 1 && (
                  <label className="flex items-center gap-2">
                    <input
                      type="checkbox"
                      checked={pause}
                      onChange={(e) => setPause(e.target.checked)}
                    />
                    {tr("Пауза после первого шлюза")}
                  </label>
                )}
                <Button onClick={() => confirm("start-rollout", start)}>
                  {start} · {order.length}
                </Button>
              </div>
            )}
            <div className="flex flex-wrap items-center justify-between gap-3 bg-muted/20 p-3">
              <div className="grid min-w-0 gap-1">
                <strong>{tr("Мастер")}</strong>
                <span className="font-mono text-xs wrap-anywhere text-muted-foreground">
                  {master || "—"}
                </span>
              </div>
              {masterCandidate ? (
                activate()
              ) : !branch && newerRelease(master, tag, channel) ? (
                <span className="text-muted-foreground">
                  {tr("На сервере мастера выполните")}{" "}
                  <code className="text-foreground select-all">
                    sudo netaro update
                  </code>
                </span>
              ) : tag && !branch && sameVersion(master, tag) ? (
                tr("Установлена выбранная версия")
              ) : null}
            </div>
          </div>
        </>
      )}
    </div>
  )
}
