import {
  Cable,
  Globe2,
  SlidersHorizontal,
  Activity,
  ArrowDown,
  ArrowUp,
  Play,
} from "lucide-react"
import { Button } from "@/components/ui/button"
import { Card, CardContent } from "@/components/ui/card"
import { Actions, Status, type RowAction } from "./ui"
import { CopyButton } from "./page-tools"
import { bytes } from "./api"
import { tr, locale } from "./locale"
import { protocolNames, type Gateway, type Item } from "./master"
import { Obfuscation } from "./obfuscation"

export type ResourceAction = RowAction & {
  role?: "edit" | "probe" | "start" | "awg"
}

function Address({ value }: { value: string }) {
  return (
    <span className="flex min-w-0 items-center gap-1">
      <span className="min-w-0 wrap-anywhere">{value}</span>
      <CopyButton
        className="size-7 shrink-0 border-0 bg-transparent text-muted-foreground shadow-none [&_svg]:size-3.5"
        value={value}
        label={
          <span className="sr-only">
            {tr("Копировать")} {value}
          </span>
        }
      />
    </span>
  )
}

export function ExitSummary({
  item: r,
  g,
  actions,
  status,
}: {
  item: Item
  g: Gateway
  actions: ResourceAction[]
  status: string
}) {
  const s = g.States[r.ID]
  const probe = g.Jobs.find(
    (j) =>
      j.Kind === "probe" && j.Target === r.ID && j.Generation === r.Generation
  )
  const [prefix, micros, ip] = String(probe?.Result ?? "").split("/")
  const pending = prefix === "pending"
  const edit = actions.find((a) => a.role === "edit")
  const run = actions.find((a) => a.role === (r.Disabled ? "start" : "probe"))
  const awg = actions.find((a) => a.role === "awg")
  const applied =
    s?.Applied === r.Generation
      ? tr("Применена · v{0}", r.Generation)
      : tr("Применено") + " " + (s?.Applied ?? "—") + " / " + r.Generation
  const facts = [
    ...(r.Endpoint ? [[tr("Адрес сервера"), r.Endpoint]] : []),
    ...(r.Port ? [[tr("Порт выхода"), String(r.Port)]] : []),
    ...(r.Address ? [[tr("IPv4 туннеля"), r.Address]] : []),
    ...(r.Address6 ? [[tr("IPv6 туннеля"), String(r.Address6)]] : []),
    [tr("Конфигурация"), applied],
  ]
  return (
    <div className="@container flex min-w-0 flex-col gap-4">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div className="flex min-w-0 flex-1 flex-wrap items-center gap-x-3 gap-y-1">
          <h2 className="min-w-0 font-mono text-xl font-semibold wrap-anywhere @lg:text-2xl">
            {g.Names?.[r.ID] || r.ID}
          </h2>
          <Status value={status} />
          <span className="basis-full text-sm text-muted-foreground @lg:basis-auto @lg:border-s @lg:ps-3">
            {protocolNames[r.Kind] ?? r.Kind}
          </span>
        </div>
        <div className="flex items-center gap-2">
          <Button
            aria-label={edit?.label}
            variant="outline"
            disabled={!edit || g.Stale}
            onClick={edit?.act}
          >
            <SlidersHorizontal />
            <span className="hidden @lg:inline">{tr("Настроить")}</span>
          </Button>
          <Actions
            items={actions
              .filter((a) => !a.role)
              .map((a) => ({ ...a, disabled: g.Stale || a.disabled }))}
          />
        </div>
      </div>
      <div className="grid min-w-0 gap-4 @4xl:grid-cols-2">
        <Card className="min-w-0">
          <CardContent>
            <h3 className="mb-2 flex items-center gap-2 text-base font-semibold">
              <Cable className="size-4 text-muted-foreground" />
              {tr("Подключение")}
            </h3>
            <dl className="divide-y">
              {facts.map(([name, value]) => (
                <div
                  key={name}
                  className="flex min-h-12 flex-wrap items-center justify-between gap-x-3 gap-y-1 py-2 text-sm"
                >
                  <dt className="text-muted-foreground">{name}</dt>
                  <dd className="min-w-0 font-mono font-medium">
                    {value === applied || value === String(r.Port) ? (
                      <span className="pe-8">{value}</span>
                    ) : (
                      <Address value={value} />
                    )}
                  </dd>
                </div>
              ))}
            </dl>
          </CardContent>
        </Card>
        <Card className="order-first min-w-0 @4xl:order-last">
          <CardContent className="flex h-full flex-col">
            <div className="flex flex-wrap items-center justify-between gap-2">
              <h3 className="flex items-center gap-2 text-base font-semibold">
                <Globe2 className="size-4 text-muted-foreground" />
                {tr("Диагностика")}
              </h3>
              <Button
                size="sm"
                disabled={g.Stale || (!r.Disabled && pending) || !run}
                onClick={run?.act}
              >
                {r.Disabled ? <Play /> : <Activity />}
                {r.Disabled
                  ? tr("Запустить")
                  : pending
                    ? tr("Проверяется…")
                    : tr("Проверить IP")}
              </Button>
            </div>
            <div
              className="flex min-h-24 flex-1 items-center py-4"
              aria-live="polite"
            >
              {!r.Disabled && prefix === "probe" && ip ? (
                <dl className="grid w-full grid-cols-1 gap-3 text-sm text-muted-foreground @2xs:grid-cols-[1.55fr_1fr]">
                  <div className="min-w-0">
                    <dt>{tr("Внешний IP")}</dt>
                    <dd className="mt-1 font-mono text-base font-medium text-foreground @4xl:text-xl">
                      <Address value={ip} />
                    </dd>
                  </div>
                  <div>
                    <dt>{tr("Время HTTPS")}</dt>
                    <dd className="mt-1 font-mono text-base font-medium text-foreground @4xl:text-xl">
                      {(Number(micros) / 1000).toLocaleString(locale, {
                        minimumFractionDigits: 2,
                        maximumFractionDigits: 2,
                      })}{" "}
                      <span className="text-sm">{tr("ms")}</span>
                    </dd>
                  </div>
                </dl>
              ) : (
                <p className="text-sm text-muted-foreground">
                  {r.Disabled
                    ? tr("Для проверки внешнего IP запустите выход.")
                    : pending
                      ? tr("Проверяется…")
                      : !probe
                        ? tr("Внешний IP ещё не проверяли.")
                        : tr("Не удалось определить внешний IP.")}
                </p>
              )}
            </div>
            <dl className="grid grid-cols-[1.55fr_1fr] gap-3 border-t pt-4 text-sm">
              {(
                [
                  [tr("Принято"), s?.RX, ArrowDown],
                  [tr("Передано"), s?.TX, ArrowUp],
                ] as const
              ).map(([label, count, Icon]) => (
                <div key={label}>
                  <dt className="flex items-center gap-1 text-muted-foreground">
                    <Icon
                      className={
                        Icon === ArrowDown
                          ? "size-4 text-sky-500"
                          : "size-4 text-violet-400"
                      }
                    />
                    {label}
                  </dt>
                  <dd className="mt-1 font-mono text-base">
                    {count == null ? "—" : bytes(count)}
                  </dd>
                </div>
              ))}
            </dl>
          </CardContent>
        </Card>
      </div>
      <Obfuscation g={g} item={r} edit={awg?.act} />
    </div>
  )
}
