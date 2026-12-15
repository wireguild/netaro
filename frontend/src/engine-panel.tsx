import { Hint } from "@/components/ui/hint"
import { useEffect, useRef, useState } from "react"
import { Cpu, ChevronDown, Download } from "lucide-react"
import { StatusBadge } from "@/components/status-badge"
import { Button } from "@/components/ui/button"
import {
  Card,
  CardContent,
  CardDescription,
  CardHeader,
  CardTitle,
} from "@/components/ui/card"
import {
  Item,
  ItemActions,
  ItemContent,
  ItemDescription,
  ItemGroup,
  ItemTitle,
  ItemFooter,
} from "@/components/ui/item"
import {
  AlertDialog,
  AlertDialogContent,
  AlertDialogHeader,
  AlertDialogTitle,
  AlertDialogDescription,
  AlertDialogFooter,
  AlertDialogCancel,
  AlertDialogAction,
} from "@/components/ui/alert-dialog"
import {
  Collapsible,
  CollapsibleContent,
  CollapsibleTrigger,
} from "@/components/ui/collapsible"
import {
  ApiError,
  ApprovalCancelled,
  dateTime,
  message,
  num,
  object,
  request,
  str,
  type RecordData,
} from "./api"
import { installationStatus } from "./engine-status"
import { tr } from "./locale"
import { useKernelInstallation } from "./maintenance"
import { OperationLink, TechnicalOutput, type PageTools } from "./page-tools"
import { Notice } from "./ui"

const phases = {
  queued: { tone: "queued", label: tr("Установка в очереди") },
  running: { tone: "busy", label: tr("Идёт установка") },
  done: { tone: "good", label: tr("Установка завершена") },
  failed: { tone: "bad", label: tr("Установка не удалась") },
  unknown: { tone: "warn", label: tr("Результат не подтверждён") },
} as const

type Action = "kernel" | "go" | "install"

export function EnginePanel({
  tools,
  engine,
  configured,
  stale,
}: {
  tools: PageTools
  engine: RecordData
  configured: boolean
  stale: boolean
}) {
  const command = useKernelInstallation(tools)
  const {
    job,
    receipt,
    operation,
    intent,
    awaitingReceipt,
    missingReceipt,
    active,
  } = command
  const [confirm, setConfirm] = useState<Action>()
  const [sending, setSending] = useState<Action>()
  const [error, setError] = useState("")
  const module = object(engine.module)
  const current = str(engine.server || engine.current || engine.kind)
  const snapshot = job.data ?? object(engine.install)
  const status = installationStatus(
    snapshot,
    awaitingReceipt && !active ? undefined : operation,
    command.previousStarted
  )
  const newJob =
    intent?.previousStarted !== undefined &&
    (num(snapshot.started) ?? 0) > intent.previousStarted
  const waiting =
    awaitingReceipt && !active && !newJob && snapshot.state !== "running"
  const installing = sending === "install" || waiting
  const running = status.state === "running" || status.state === "queued"
  const reboot = status.reboot && module.optimized !== true
  const outdated = stale || !!job.error || job.data?.nodeStale === true
  const busy =
    !!sending ||
    installing ||
    running ||
    !!active ||
    snapshot.state === "running"
  const locked = busy || outdated || !job.data || job.pending
  const ready = module.ok === true
  const canInstall =
    engine.fit === true && !reboot && (!ready || module.optimized === false)
  const version = str(module.version)
  const names = { go: "AmneziaWG Go", kernel: tr("Модуль ядра") }
  const installLabel =
    status.state === "failed"
      ? tr("Повторить установку")
      : module.loaded
        ? tr("Обновить модуль")
        : tr("Установить")
  const last = useRef(status.state)
  useEffect(() => {
    const changed = last.current !== status.state
    last.current = status.state
    if (changed && (status.state === "done" || status.state === "failed"))
      tools.refresh()
  }, [status.state, tools])

  async function run(action: Action) {
    setSending(action)
    setConfirm(undefined)
    setError("")
    try {
      if (action === "install") {
        if (intent && waiting && missingReceipt) await command.send(intent)
        else await command.submit(num(snapshot.started) ?? 0)()
      } else {
        await request("server/engine/selection", tools.base, {
          method: "PUT",
          data: { engine: action },
        })
      }
      tools.refresh()
    } catch (reason) {
      if (!(reason instanceof ApprovalCancelled)) setError(message(reason))
    } finally {
      setSending(undefined)
    }
  }

  const pending =
    confirm === "install"
      ? canInstall
      : confirm &&
        configured &&
        current !== confirm &&
        (confirm === "go" || (ready && !reboot))
  return (
    <Card>
      <CardHeader>
        <CardTitle className="flex items-center gap-2">
          <Cpu aria-hidden className="size-4" />
          <h2>{tr("Движок AmneziaWG")}</h2>
        </CardTitle>
        <CardDescription className="wrap-anywhere">
          {tools.gatewayName}
        </CardDescription>
      </CardHeader>
      <CardContent className="flex min-w-0 flex-col gap-3">
        <ItemGroup>
          {(["go", "kernel"] as const).map((id) => {
            const kernel = id === "kernel"
            const selected = current === id
            const canSwitch =
              configured && !selected && (!kernel || (ready && !reboot))
            return (
              <Item
                key={id}
                role="listitem"
                variant={selected ? "muted" : "outline"}
                size="sm"
              >
                <ItemContent className="min-w-0 basis-44">
                  <ItemTitle className="flex-wrap">
                    {names[id]}
                    {selected && (
                      <StatusBadge tone="good">
                        {tr("Используется")}
                      </StatusBadge>
                    )}
                  </ItemTitle>
                  <ItemDescription className="line-clamp-none wrap-anywhere">
                    {!kernel
                      ? tr("Работает в пользовательском пространстве.")
                      : version
                        ? tr("Версия {0}", version)
                        : ready
                          ? tr("Модуль загружен")
                          : engine.fit === false
                            ? tr(
                                "Автоматическая установка недоступна на этом шлюзе."
                              )
                            : tr("Модуль не загружен")}
                  </ItemDescription>
                  {kernel && ready && canSwitch && status.state === "done" && (
                    <ItemDescription className="line-clamp-none">
                      {tr(
                        "Модуль готов. Выберите «Переключить», чтобы использовать его на шлюзе."
                      )}
                    </ItemDescription>
                  )}
                </ItemContent>
                {!busy && !pending && (canSwitch || (kernel && canInstall)) && (
                  <ItemActions className="flex-wrap">
                    {canSwitch && (
                      <Button
                        variant="outline"
                        aria-label={tr("Переключить на {0}", names[id])}
                        disabled={locked}
                        onClick={() => setConfirm(id)}
                      >
                        {tr("Переключить")}
                      </Button>
                    )}
                    {kernel && canInstall && (
                      <Button
                        variant={ready ? "outline" : "default"}
                        disabled={locked}
                        onClick={() => setConfirm("install")}
                      >
                        <Download data-icon="inline-start" />
                        {installLabel}
                      </Button>
                    )}
                  </ItemActions>
                )}
                {kernel && (installing || status.state !== "idle") && (
                  <ItemFooter className="min-w-0 flex-col items-stretch gap-2 border-t pt-3">
                    {installing ? (
                      waiting && missingReceipt && !sending ? (
                        <>
                          <StatusBadge tone="warn" role="status">
                            {tr("Запуск пока не подтверждён.")}
                          </StatusBadge>
                          <Button
                            variant="outline"
                            className="self-start"
                            disabled={outdated || snapshot.state === "running"}
                            onClick={() => void run("install")}
                          >
                            {tr("Повторить отправку")}
                          </Button>
                        </>
                      ) : (
                        <StatusBadge tone="busy" role="status">
                          {tr("Проверяем подтверждение запуска…")}
                        </StatusBadge>
                      )
                    ) : (
                      <InstallationDetails
                        status={status}
                        reboot={reboot}
                        tools={tools}
                      />
                    )}
                  </ItemFooter>
                )}
              </Item>
            )
          })}
        </ItemGroup>
        {confirm && pending && !busy && (
          <AlertDialog
            open
            onOpenChange={(open) => {
              if (!open) setConfirm(undefined)
            }}
          >
            <AlertDialogContent>
              <AlertDialogHeader>
                <AlertDialogTitle className="wrap-anywhere">
                  {confirm === "install"
                    ? tr("Установка модуля ядра")
                    : tr("Переключить на {0}", names[confirm])}{" "}
                  · {tools.gatewayName}
                </AlertDialogTitle>
                <AlertDialogDescription>
                  {confirm === "install"
                    ? tr(
                        "Netaro установит зависимости и соберёт модуль AmneziaWG для текущего ядра Linux через DKMS."
                      )
                    : tr(
                        "Подключения к этому шлюзу могут кратковременно прерваться."
                      )}
                </AlertDialogDescription>
              </AlertDialogHeader>
              {confirm === "install" && (
                <div className="grid gap-2 rounded-md bg-muted p-3 text-sm">
                  {current === "go" && (
                    <p>
                      {tr(
                        "После установки выберите «Переключить». При смене движка соединения ненадолго прервутся."
                      )}
                    </p>
                  )}
                  <p className="text-muted-foreground">
                    {tr(
                      "Если потребуется перезагрузка шлюза, вы увидите уведомление. Автоматической перезагрузки при установке нет."
                    )}
                  </p>
                </div>
              )}
              <AlertDialogFooter>
                <AlertDialogCancel>{tr("Отмена")}</AlertDialogCancel>
                <AlertDialogAction
                  disabled={locked}
                  onClick={() => void run(confirm)}
                >
                  {confirm === "install" ? installLabel : tr("Переключить")}
                </AlertDialogAction>
              </AlertDialogFooter>
            </AlertDialogContent>
          </AlertDialog>
        )}
        {sending && sending !== "install" && (
          <StatusBadge tone="busy" role="status">
            {tr("Переключаем движок…")}
          </StatusBadge>
        )}
        {error && <Notice error={error} />}
        {(outdated ||
          (receipt.error && !missingReceipt) ||
          command.historyError) && (
          <Notice
            error={tr("Показано последнее известное состояние.")}
            retry={tools.refresh}
          />
        )}
      </CardContent>
    </Card>
  )
}

function InstallationDetails({
  status,
  reboot,
  tools,
}: {
  status: ReturnType<typeof installationStatus>
  reboot: boolean
  tools: PageTools
}) {
  const [expanded, setExpanded] = useState(false)
  const { state, started, log, operationId } = status
  const working = state === "running" || state === "queued"
  const failed = state === "failed" || state === "unknown"
  const preview = working || failed
  const canExpand = log.length > (preview ? 3 : 0)
  return (
    <>
      <div className="flex flex-wrap items-center justify-between gap-2">
        {state !== "idle" && (
          <StatusBadge
            role="status"
            tone={reboot ? "warn" : phases[state].tone}
          >
            {reboot ? tr("Требуется перезагрузка") : phases[state].label}
          </StatusBadge>
        )}
        {!!started && (
          <span className="text-muted-foreground">
            {working ? (
              <Elapsed started={started} />
            ) : (
              tr("Начало установки · {0}", dateTime(started))
            )}
          </span>
        )}
      </div>
      {reboot && (
        <p>
          {tr(
            "Для загрузки установленного модуля требуется перезагрузить шлюз."
          )}
        </p>
      )}
      {failed && status.operation && !!status.operation.code && (
        <Notice error={new ApiError(409, status.operation).message} />
      )}
      {preview && (!canExpand || !expanded) && log.length > 0 && (
        <TechnicalOutput>{log.slice(-3).join("\n")}</TechnicalOutput>
      )}
      {(canExpand || !!operationId) && (
        <Collapsible open={expanded} onOpenChange={setExpanded}>
          <div className="flex flex-wrap items-center justify-between gap-2">
            {canExpand && (
              <CollapsibleTrigger asChild>
                <Button variant="ghost">
                  {tr("Журнал выполнения")}
                  <ChevronDown
                    data-icon="inline-end"
                    className="group-aria-expanded/button:rotate-180"
                  />
                </Button>
              </CollapsibleTrigger>
            )}
            <OperationLink tools={tools} id={operationId} />
          </div>
          {canExpand && (
            <CollapsibleContent className="pt-2">
              <TechnicalOutput>{log.join("\n")}</TechnicalOutput>
            </CollapsibleContent>
          )}
        </Collapsible>
      )}
    </>
  )
}

function Elapsed({ started }: { started: unknown }) {
  const [now, setNow] = useState(Date.now)
  useEffect(() => {
    const timer = window.setInterval(() => setNow(Date.now()), 1000)
    return () => window.clearInterval(timer)
  }, [])
  const start =
    typeof started === "number" ? started * 1000 : Date.parse(str(started))
  if (!Number.isFinite(start) || start > now) return dateTime(started)
  const seconds = Math.floor((now - start) / 1000)
  return (
    <Hint text={dateTime(started)}>
      <span className="font-mono tabular-nums">
        {Math.floor(seconds / 60)}:{String(seconds % 60).padStart(2, "0")}
      </span>
    </Hint>
  )
}
