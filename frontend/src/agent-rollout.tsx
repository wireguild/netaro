import { useState } from "react"
import { Button } from "@/components/ui/button"
import { tr } from "./locale"
import { hasFeature, type Gateway } from "./master"
import { newerRelease } from "./update-version"
import { ReleaseVersion } from "./release-version"
import { post } from "./monitor-api"
import type { DialogSpec } from "./ui"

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
  list: Gateway[]
  tag: string
  channel?: string
  latest?: string
  prerelease?: boolean
  branch?: string
  active: boolean
  plan?: Plan
  show: (spec: DialogSpec) => void
  refresh: () => void
}) {
  const [selected, choose] = useState<string[]>([])
  const [pause, setPause] = useState(true)
  const name = (id: string) => list.find((g) => g.ID === id)?.Name || id
  const eligible = list.filter(
    (g) =>
      tag &&
      !g.Stale &&
      g.Revision === g.Report.Applied &&
      hasFeature(g, "agent-pull-v1") &&
      hasFeature(g, "remote-update-v1") &&
      !g.Summary?.Host?.Candidate &&
      newerRelease(g.Summary?.Host?.Release, tag, channel)
  )
  const order = selected.filter((id) => eligible.some((g) => g.ID === id))
  const version = (value?: string) => (
    <ReleaseVersion
      tag={value}
      latest={latest}
      prerelease={value === tag && prerelease}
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
            pause: pause ? "1" : "0",
          },
          signal
        )
        choose([])
        refresh()
      },
    })
  }
  return (
    <div className="grid min-w-0 gap-3">
      {plan && (
        <div
          className="grid gap-2 rounded-lg border bg-muted/30 p-3"
          role="status"
        >
          <div className="flex flex-wrap items-center justify-between gap-2">
            <strong>{label(plan.Phase)}</strong>
            <span className="font-mono text-xs">
              {version(plan.Tag)} · {plan.Index + 1} / {plan.Order.length}
            </span>
          </div>
          <ol className="flex flex-wrap gap-2 text-sm">
            {plan.Order.map((id, i) => (
              <li
                className={
                  i === plan.Index ? "font-semibold" : "text-muted-foreground"
                }
                key={id}
              >
                {i > 0 && "→ "}
                {i < plan.Index || plan.Phase === "done" ? "✓ " : ""}
                {name(id)}
              </li>
            ))}
          </ol>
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
          <strong>
            {tr("Загрузка сборок агентами")} · {version(tag)}
          </strong>
          {!tag ? (
            <p className="text-sm text-muted-foreground">
              {branch
                ? tr(
                    "Сборка из ветки {0} запускается на сервере командой netaro update.",
                    branch
                  )
                : tr(
                    "Выберите GitHub Releases и проверьте наличие обновлений ниже."
                  )}
            </p>
          ) : !eligible.length ? (
            <p className="text-sm text-muted-foreground">
              {tr(
                "Нет готовых к обновлению шлюзов. Проверьте версии и совместимость."
              )}
            </p>
          ) : (
            <>
              <p className="text-sm text-muted-foreground">
                {tr(
                  "Выберите шлюзы в порядке обновления. Каждый скачает свою сборку напрямую из GitHub Releases."
                )}
              </p>
              <div className="divide-y rounded-lg border">
                {eligible.map((g) => (
                  <label
                    key={g.ID}
                    className="flex cursor-pointer items-center gap-3 px-3 py-2 text-sm"
                  >
                    <input
                      type="checkbox"
                      checked={order.includes(g.ID)}
                      onChange={(e) =>
                        choose(
                          e.target.checked
                            ? [...order, g.ID]
                            : order.filter((id) => id !== g.ID)
                        )
                      }
                    />
                    <span className="min-w-0 flex-1 break-words">
                      {name(g.ID)}
                    </span>
                    <span className="text-muted-foreground">
                      {version(g.Summary?.Host?.Release)}
                    </span>
                    {order.includes(g.ID) && (
                      <strong>#{order.indexOf(g.ID) + 1}</strong>
                    )}
                  </label>
                ))}
              </div>
              {order.length > 1 && (
                <label className="flex items-center gap-2 text-sm">
                  <input
                    type="checkbox"
                    checked={pause}
                    onChange={(e) => setPause(e.target.checked)}
                  />
                  {tr("Пауза после первого шлюза")}
                </label>
              )}
              <div className="flex flex-wrap gap-2">
                <Button
                  disabled={!order.length}
                  onClick={() =>
                    confirm("start-rollout", tr("Обновить агентов"))
                  }
                >
                  {tr("Обновить агентов")} · {order.length}
                </Button>
                <Button
                  variant="outline"
                  onClick={() => choose(eligible.map((g) => g.ID))}
                >
                  {tr("Выбрать все шлюзы")}
                </Button>
              </div>
            </>
          )}
        </>
      )}
    </div>
  )
}
