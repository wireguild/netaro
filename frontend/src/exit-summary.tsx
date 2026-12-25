import { Activity, Play, ArrowDown, ArrowUp } from "lucide-react"
import { Button } from "@/components/ui/button"
import { FactGrid, Status, type RowAction } from "./ui"
import { Address } from "./page-tools"
import { bytes } from "./api"
import { tr, locale } from "./locale"
import { protocolNames, type Gateway, type Item } from "./master"
import { Obfuscation } from "./obfuscation"

export type ResourceAction = RowAction & {
  role?: "edit" | "probe" | "start" | "awg"
}

export default function ExitSummary({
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
  const run = actions.find((a) => a.role === (r.Disabled ? "start" : "probe"))
  const applied =
    s?.Applied === r.Generation
      ? tr("Применена · v{0}", r.Generation)
      : tr("Применено") + " " + (s?.Applied ?? "—") + " / " + r.Generation
  const facts: [string, React.ReactNode][] = [
    [tr("Тип"), protocolNames[r.Kind] ?? r.Kind],
    [tr("Состояние"), <Status value={status} />],
  ]
  if (r.Endpoint)
    facts.push([tr("Адрес сервера"), <Address value={r.Endpoint} />])
  if (r.Port) facts.push([tr("Порт выхода"), String(r.Port)])
  if (r.Address) facts.push([tr("IPv4 туннеля"), <Address value={r.Address} />])
  if (r.Address6)
    facts.push([tr("IPv6 туннеля"), <Address value={String(r.Address6)} />])
  facts.push([tr("Конфигурация"), applied])
  return (
    <>
      <FactGrid entries={facts} />
      <div className="@container border-t pt-4">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <h3 className="text-sm font-semibold">{tr("Диагностика")}</h3>
          <Button
            size="sm"
            disabled={
              g.Stale || (!r.Disabled && pending) || !run || run.disabled
            }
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
      </div>
      <Obfuscation g={g} item={r} />
    </>
  )
}
