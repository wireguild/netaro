import { CheckCircle2, History, RefreshCw, TriangleAlert } from "lucide-react"
import { Alert, AlertDescription, AlertTitle } from "@/components/ui/alert"
import { Badge } from "@/components/ui/badge"
import { Button } from "@/components/ui/button"
import { dateTime, str, type RecordData } from "./api"
import { eventMessage } from "./event-message"
import { tr } from "./locale"

export function OverviewConnection({
  mapError,
  eventsError,
  clientsError,
  lastUpdate,
  serverError,
  openServer,
  retry,
}: {
  mapError?: string
  eventsError?: string
  clientsError?: string
  lastUpdate?: number
  serverError: boolean
  openServer: () => void
  retry: () => void
}) {
  if (!mapError && !eventsError && !clientsError && !serverError) return null
  const needsAttention = serverError && !mapError
  return (
    <Alert
      role="status"
      variant={needsAttention ? "destructive" : "default"}
      data-overview-connection
      className="min-w-0"
    >
      {needsAttention ? (
        <TriangleAlert aria-hidden="true" />
      ) : (
        <RefreshCw aria-hidden="true" />
      )}
      <AlertTitle>
        {mapError
          ? tr("Обновление карты приостановлено")
          : needsAttention
            ? tr("Шлюз требует внимания")
            : eventsError
              ? tr("Не удалось обновить события")
              : tr("Не удалось обновить клиентов")}
      </AlertTitle>
      <AlertDescription className="flex min-w-0 flex-wrap items-center justify-between gap-2">
        <p className="min-w-0 flex-1 wrap-anywhere">
          {mapError
            ? lastUpdate
              ? tr(
                  "Последние данные: {0}. Подключаемся снова…",
                  dateTime(lastUpdate)
                )
              : tr("Подключаемся к панели. Данные ещё не получены.")
            : needsAttention
              ? tr("Проверьте состояние сервера и применение маршрутизации.")
              : eventsError || clientsError}
        </p>
        <Button
          type="button"
          variant="outline"
          size="sm"
          onClick={needsAttention ? openServer : retry}
        >
          {needsAttention ? tr("Настройки сервера") : tr("Обновить данные")}
        </Button>
      </AlertDescription>
    </Alert>
  )
}

export function OverviewHistory({
  events,
  go,
}: {
  events: RecordData[]
  go: (page: string, id?: string) => void
}) {
  if (!events.length) return null
  return (
    <section
      aria-label={tr("Последние события")}
      className="shrink-0 rounded-xl border bg-card"
      data-overview-history
    >
      <div className="flex items-center justify-between gap-3 px-3 py-2">
        <h2 className="flex items-center gap-2 text-xs font-medium text-muted-foreground">
          <History className="size-3.5" aria-hidden="true" />
          {tr("Последние события")}
        </h2>
        <Button variant="ghost" size="sm" onClick={() => go("events")}>
          {tr("Журнал событий")}
        </Button>
      </div>
      <ul className="divide-y border-t">
        {events.map((event) => {
          const recovered = event.stage === "recovered"
          const Icon = recovered ? CheckCircle2 : TriangleAlert
          return (
            <li key={str(event.id)}>
              <button
                type="button"
                className="flex w-full items-start gap-2 rounded-lg px-3 py-2 text-start text-xs transition-colors hover:bg-muted/50 focus-visible:outline-2 focus-visible:outline-ring"
                onClick={() => go("events", str(event.incidentId))}
              >
                <Icon
                  className="mt-0.5 size-3.5 shrink-0 text-muted-foreground"
                  aria-hidden="true"
                />
                <span className="min-w-0 grow wrap-anywhere">
                  {eventMessage(event)}
                </span>
                <span className="flex shrink-0 flex-wrap items-center justify-end gap-x-3 gap-y-1 max-sm:max-w-28">
                  <Badge variant="secondary">
                    {recovered ? tr("Восстановлено") : tr("Событие журнала")}
                  </Badge>
                  <span className="text-muted-foreground">
                    {dateTime(event.t)}
                  </span>
                </span>
              </button>
            </li>
          )
        })}
      </ul>
    </section>
  )
}
