import { ArrowRight, Check, CircleAlert, History, Network } from "lucide-react"
import { Button } from "@/components/ui/button"
import { SectionCard } from "./admin-pages"
import { Activate } from "./master-monitor"
import {
  featureLabel,
  hasFeature,
  compatibilityState,
  type Gateway,
} from "./master"
import { tr } from "./locale"
import { type DialogSpec } from "./ui"

export function Compatibility({
  g,
  show,
}: {
  g: Gateway
  show: (spec: DialogSpec) => void
}) {
  const { missing, blocked } = compatibilityState(g)
  const host = g.Summary?.Host
  const remote = hasFeature(g, "remote-update-v1")
  const status = blocked.length
    ? tr("Отправка настроек приостановлена")
    : g.Stale
      ? tr("Ожидаем свежий отчёт")
      : missing.length
        ? tr("Часть функций недоступна")
        : tr("Все функции поддерживаются")
  const rows = [
    ...missing,
    ...(g.FeatureCatalog ?? []).filter((id) => !missing.includes(id)),
  ]
  return (
    <SectionCard
      icon={Network}
      title={tr("Совместимость")}
      description={g.Name}
    >
      <div className="grid gap-4">
        <div className="grid min-w-0 grid-cols-[1fr_auto_1fr] items-center gap-3 rounded-lg bg-muted/50 p-4">
          {[tr("Мастер"), tr("Агент шлюза")].map((name, index) => (
            <div
              key={name}
              className={index ? "col-start-3 min-w-0 text-right" : "min-w-0"}
            >
              <div className="text-xs text-muted-foreground">{name}</div>
              <code className="text-sm font-semibold wrap-anywhere">
                {(index ? host?.Release : g.MasterVersion) || "—"}
              </code>
            </div>
          ))}
          <ArrowRight
            className="col-start-2 row-start-1 size-4 text-muted-foreground"
            aria-hidden="true"
          />
        </div>
        <div className="flex flex-wrap items-center justify-between gap-3">
          <div className="min-w-0 flex-1 basis-64">
            <h3 className="text-sm font-medium">{status}</h3>
            <p className="mt-1 text-sm text-muted-foreground">
              {blocked.length
                ? tr(
                    "На шлюзе могут действовать прежние правила. Обновите агент на самом шлюзе и дождитесь подтверждения ревизии."
                  )
                : !remote
                  ? tr(
                      "Агент не подтвердил удалённое обновление. Установите новую версию на самом шлюзе."
                    )
                  : g.Stale
                    ? tr("Показаны данные последней синхронизации.")
                    : !host?.Candidate
                      ? tr("На шлюзе нет подготовленной сборки для установки.")
                      : tr("На шлюзе подготовлена сборка для установки.")}
            </p>
          </div>
          {remote && !blocked.length && host?.Candidate ? (
            <Activate digest={host.Candidate} show={show} g={g} />
          ) : (
            <Button disabled variant="outline">
              {tr("Установить сборку")}
            </Button>
          )}
        </div>
        <ul className="divide-y border-t" aria-label={tr("Возможности агента")}>
          {rows.map((id) => {
            const active = g.UsedFeatures?.includes(id)
            const confirmed = hasFeature(g, id)
            const held = blocked.includes(id)
            const legacy = active && !confirmed && !held
            const Icon = confirmed ? Check : legacy ? History : CircleAlert
            return (
              <li
                key={id}
                data-feature={id}
                className="flex flex-wrap items-center justify-between gap-x-4 gap-y-1 py-3 text-sm"
              >
                <div className="min-w-0 flex-1 basis-56">
                  <div className="font-medium">{featureLabel(id)}</div>
                  {legacy && (
                    <p className="mt-1 text-xs text-muted-foreground">
                      {tr(
                        "Текущая настройка сохранена. Для её изменения обновите агент."
                      )}
                    </p>
                  )}
                </div>
                <span
                  className={`inline-flex items-center gap-1.5 text-xs ${held ? "text-destructive" : confirmed ? "text-muted-foreground" : "text-foreground"}`}
                >
                  <Icon
                    aria-hidden="true"
                    className={`size-4 shrink-0 ${confirmed ? "text-emerald-600 dark:text-emerald-400" : ""}`}
                  />
                  {confirmed
                    ? active
                      ? tr("Используется")
                      : tr("Поддерживается")
                    : legacy
                      ? tr("Прежняя настройка")
                      : held
                        ? tr("Блокирует синхронизацию")
                        : id === "agent-pull-v1"
                          ? tr("Нужна служба systemd с поддержкой отката")
                          : tr("Требуется обновление агента")}
                </span>
              </li>
            )
          })}
        </ul>
        <p className="text-xs text-muted-foreground">
          {tr(
            "Поддержка функций зависит от версии агента. Доступность движков и модулей ядра проверяется отдельно в настройках сервера."
          )}
        </p>
      </div>
    </SectionCard>
  )
}
