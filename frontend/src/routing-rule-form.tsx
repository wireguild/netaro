import {
  normalizeDestination,
  isDomainTarget,
  needsListDNS,
} from "./routing-dns"
import { useState, useRef, useEffect } from "react"
import {
  RefreshCw,
  X,
  Plus,
  Check,
  SlidersHorizontal,
  ChevronDown,
} from "lucide-react"
import { toast } from "sonner"
import { Input } from "@/components/ui/input"
import { Button } from "@/components/ui/button"
import { Checkbox } from "@/components/ui/checkbox"
import { Picker, PickerOption } from "@/components/ui/picker"
import { tr, fullTimestamp, locale } from "./locale"
import { panelRequest } from "./browser-session"
import { post, useMonitor } from "./monitor-api"

import { type List, type RuleSet } from "./routing-default"
import { Switch } from "@/components/ui/switch"
import type { RecordData } from "./api"
import { readRule, reference } from "./routing-rule"
type Source = List & {
  Source?: string
  Failed?: boolean
  NetworksOnly?: boolean
}
type Option = { value: string; label: string }
function useSelection({
  clearError,
  initial,
  manual,
}: {
  clearError: () => void
  initial: List[]
  manual?: () => void
}) {
  const [selected, set] = useState(initial)
  const [revision, reload] = useState(0)
  const { data, error } = useMonitor<Source[]>(
    "/console/lists?summary",
    revision
  )
  const [busy, mark] = useState("")
  const available = (data ?? []).filter(
    (l) => !selected.some((s) => s.ID === l.ID)
  )
  async function refresh(row: Source) {
    mark(row.ID)
    try {
      if (row.Source)
        await post("lists", {
          action: "save",
          id: row.ID,
          source: row.Source,
          updated: String(row.Updated),
        })
      const response = await panelRequest("/console/lists?summary")
      if (!response.ok) throw Error()
      const latest = ((await response.json()) as Source[]).find(
        (l) => l.ID === row.ID
      )
      if (!latest) throw Error()
      clearError()
      set((prev) =>
        prev.map((l) =>
          l.ID === row.ID
            ? reference({
                ...latest,
                Filter: l.Filter,
                Static: l.Static,
                Names: l.Names,
              })
            : l
        )
      )
      reload((x) => x + 1)
      toast.success(tr("Список обновлён"))
    } catch (error) {
      toast.error(
        tr("Не удалось обновить список. Сохранена предыдущая версия."),
        { description: error instanceof Error ? error.message : undefined }
      )
    } finally {
      mark("")
    }
  }
  const needsDNS = needsListDNS(selected, data)
  const fields = (
    <div className="flex flex-wrap items-center gap-2">
      <span className="w-full font-medium">{tr("Списки и IP-адреса")}</span>
      <input
        type="hidden"
        name="lists"
        value={JSON.stringify(selected.map(reference))}
      />
      {busy && <input type="hidden" name="refreshing" value="yes" />}
      {selected.map((l) => {
        const source = data?.find((x) => x.ID === l.ID)
        return (
          <div
            key={l.ID}
            className="flex w-full flex-wrap items-center gap-1 rounded-md border bg-muted ps-2"
            title={
              tr("Записей") +
              " · " +
              l.Count.toLocaleString(locale) +
              " · " +
              fullTimestamp(l.Updated * 1000)
            }
          >
            <strong className="me-auto wrap-anywhere">{l.Name || l.ID}</strong>
            {source && !source.NetworksOnly && (
              <Switch
                label={tr("Динамические шаблоны DNS")}
                checked={!l.Static}
                onChange={(event) => {
                  clearError()
                  const dynamic = event.currentTarget.checked
                  set(
                    selected.map((item) =>
                      item.ID === l.ID
                        ? {
                            ...item,
                            Static: !dynamic,
                            Names: dynamic ? undefined : item.Names,
                          }
                        : item
                    )
                  )
                }}
              />
            )}
            {data && !source && (
              <span className="text-destructive">{tr("Недоступен")}</span>
            )}
            {source && (source.Source || source.Updated !== l.Updated) && (
              <Button
                type="button"
                variant="ghost"
                size="icon-sm"
                aria-label={tr("Обновить список")}
                disabled={!!busy}
                onClick={() => refresh(source)}
              >
                <RefreshCw className={busy === l.ID ? "animate-spin" : ""} />
              </Button>
            )}
            <Button
              type="button"
              variant="ghost"
              size="icon-sm"
              aria-label={tr("Убрать список")}
              onClick={() => {
                clearError()
                set(selected.filter((s) => s.ID !== l.ID))
              }}
            >
              <X />
            </Button>
          </div>
        )
      })}
      <div className="flex flex-wrap gap-2">
        <Picker
          aria-label={tr("Добавить список")}
          value=""
          disabled={!available.length}
          className="border-dashed"
          triggerValue={
            <span className="inline-flex items-center gap-1">
              <Plus className="size-4" />
              {tr("Добавить список")}
            </span>
          }
          onValueChange={(id) => {
            const item = available.find((l) => l.ID === id)
            clearError()
            if (item) set([...selected, reference(item)])
          }}
        >
          {available.map((l) => (
            <PickerOption key={l.ID} value={l.ID}>
              {l.Name || l.ID}
            </PickerOption>
          ))}
        </Picker>
        {manual && (
          <Button
            type="button"
            variant="link"
            className="text-muted-foreground"
            onClick={manual}
          >
            {tr("Указать адрес вручную")}
          </Button>
        )}
      </div>
      {error && <p className="text-xs text-destructive">{error}</p>}
    </div>
  )
  return { fields, needsDNS }
}
type Props = {
  initial?: RuleSet
  manual: string
  current: boolean
  policyDNS: string
  domains?: Record<string, string[]>
  cancel: () => void
  submit: (v: RecordData) => Promise<string | undefined>
  busy: boolean
  reserves: Option[]
  exits: Option[]
  choices: Option[]
  exit: string
  members: string[]
  fallback: string
  used: number
}
export function RoutingRuleForm({
  initial,
  manual,
  current,
  policyDNS,
  domains,
  cancel,
  submit,
  busy,
  exits,
  reserves: reserveOptions,
  choices,
  exit,
  members,
  fallback,
  used,
}: Props) {
  const form = useRef<HTMLFormElement>(null)
  useEffect(() => {
    form.current?.scrollIntoView({ block: "nearest" })
  }, [])
  const [target, select] = useState(exit)
  const [reserve, setReserve] = useState(fallback)
  const [active, toggle] = useState(members)
  const [action, change] = useState(initial?.Block ? "deny" : "notify")
  const [limits, expand] = useState(false)
  const [rates, setRates] = useState<Record<string, number>>({
    monthly: (initial?.MonthlyBytes ?? 0) / 1e9,
    download: (initial?.Download ?? 0) / 125000,
    upload: (initial?.Upload ?? 0) / 125000,
  })
  const summary = [
    rates.monthly && tr("{0} ГБ в месяц", rates.monthly.toLocaleString(locale)),
    rates.download &&
      "↓ " + tr("{0} Мбит/с", rates.download.toLocaleString(locale)),
    rates.upload &&
      "↑ " + tr("{0} Мбит/с", rates.upload.toLocaleString(locale)),
  ]
    .filter(Boolean)
    .join(" · ")
  const [enabled, enable] = useState(!initial?.Disabled)
  const [manualVisible, showManual] = useState(!!manual)
  const [dnsError, setDNSError] = useState("")
  const [serverNeedsDNS, setServerNeedsDNS] = useState(false)
  function resetDNS() {
    setServerNeedsDNS(false)
    setDNSError("")
  }
  const selection = useSelection({
    clearError: resetDNS,
    initial: initial?.Lists ?? [],
    manual: manualVisible ? undefined : () => showManual(true),
  })
  const [address, setAddress] = useState(manual)
  const dns = useRef<HTMLInputElement>(null)
  const destination = normalizeDestination(address)
  const manualDNS =
    isDomainTarget(destination) && !domains?.[destination]?.length
  const required =
    !policyDNS &&
    (serverNeedsDNS || (enabled && (selection.needsDNS || manualDNS)))
  const reserves = [
    { value: "deny", label: tr("Блокировать") },
    { value: "direct", label: tr("Напрямую") },
    ...reserveOptions,
  ]
  if (!reserves.some((x) => x.value === reserve))
    reserves.push({ value: reserve, label: reserve })
  const number = (name: string, title: string) => (
    <label className="grid min-w-0 gap-1.5 font-medium">
      {title}
      <Input
        name={name}
        type="number"
        step="any"
        min={0}
        max={name === "monthly" ? 9000000 : 1000000}
        defaultValue={rates[name] || ""}
        onChange={(e) => setRates({ ...rates, [name]: Number(e.target.value) })}
        onInvalid={() => expand(true)}
        placeholder={tr("Без лимита")}
      />
    </label>
  )
  return (
    <form
      ref={form}
      className="scroll-my-20"
      onSubmit={async (e) => {
        e.preventDefault()
        const values = readRule(new FormData(e.currentTarget))
        const error =
          required && !values.dns
            ? tr("Для доменных правил укажите основной DNS политики.")
            : await submit(values)
        if (error) {
          setServerNeedsDNS(true)
          setDNSError(error)
          requestAnimationFrame(() => dns.current?.focus())
        }
      }}
      onKeyDown={(e) => {
        if (e.key === "Escape" && !e.defaultPrevented && !busy) cancel()
      }}
    >
      <fieldset disabled={busy} className="grid min-w-0 gap-4">
        <div className="flex items-center justify-between gap-2">
          <h3 className="text-sm font-semibold">
            {current ? tr("Изменить правило") : tr("Новое правило")}
          </h3>
          {manual !== "0.0.0.0/0" && manual !== "::/0" ? (
            <Switch
              name="enabled"
              checked={enabled}
              onChange={() => {
                resetDNS()
                enable(!enabled)
              }}
              label={tr("Правило включено")}
            />
          ) : (
            <input type="hidden" name="enabled" value="yes" />
          )}
        </div>
        <div
          className={`grid items-start gap-4 ${required ? "md:grid-cols-3" : "md:grid-cols-2"}`}
        >
          <div className="grid gap-1.5">
            <span className="font-medium">{tr("Выход")}</span>
            <Picker
              className="w-full"
              name="exit"
              aria-label={tr("Выход")}
              value={target}
              onValueChange={select}
            >
              {choices.map((o) => (
                <PickerOption key={o.value} value={o.value}>
                  {o.label}
                </PickerOption>
              ))}
            </Picker>
          </div>
          {required && (
            <label className="grid min-w-0 gap-1.5 font-medium">
              <span>{tr("Основной DNS")} *</span>
              <Input
                ref={dns}
                onChange={() => setDNSError("")}
                name="dns"
                aria-required={required}
                aria-invalid={!!dnsError}
                aria-describedby="rule-dns-help"
                placeholder={tr("Публичный IP, например 1.1.1.1")}
              />
              {dnsError ? (
                <span
                  id="rule-dns-help"
                  role="alert"
                  className="text-xs text-destructive"
                >
                  {dnsError}
                </span>
              ) : (
                <span
                  id="rule-dns-help"
                  className="text-xs font-normal text-muted-foreground"
                >
                  {tr("Будет использоваться для всей политики.")}
                </span>
              )}
            </label>
          )}
          {policyDNS && dnsError && (
            <span role="alert" className="text-xs text-destructive">
              {dnsError}
            </span>
          )}
          <label className="grid gap-1.5 font-medium">
            {tr("Имя правила")}
            <Input
              autoFocus
              name="ruleName"
              maxLength={128}
              defaultValue={initial?.Name}
              placeholder={tr("Необязательно")}
            />
          </label>
        </div>
        <div className="grid gap-2">
          {selection.fields}
          {manualVisible ? (
            <label className="grid gap-1.5 font-medium">
              {tr("Назначение / CIDR")}
              <Input
                name="destination"
                value={address}
                onChange={(e) => {
                  resetDNS()
                  setAddress(e.target.value)
                }}
                placeholder="192.0.2.0/24"
              />
            </label>
          ) : null}
        </div>
        {target === ":balance" && (
          <div className="grid gap-4 md:grid-cols-[1.3fr_1fr]">
            <div className="grid content-start gap-2">
              <span className="font-medium">
                {tr("Выходы для балансировки")}
              </span>
              <div className="flex flex-wrap items-center gap-4 py-1">
                {exits.map((o) => (
                  <label key={o.value} className="flex items-center gap-2">
                    <Checkbox
                      name="members"
                      value={o.value}
                      checked={active.includes(o.value)}
                      disabled={o.value === reserve}
                      onCheckedChange={(on) => {
                        toggle(
                          on
                            ? [...active, o.value]
                            : active.filter((id) => id !== o.value)
                        )
                      }}
                    />
                    {o.label}
                  </label>
                ))}
              </div>
            </div>
            <div className="grid gap-1.5">
              <span className="font-medium">
                {tr("Если все выходы недоступны")}
              </span>
              <Picker
                className="w-full"
                name="fallback"
                aria-label={tr("Если все выходы недоступны")}
                value={reserve}
                onValueChange={setReserve}
              >
                {reserves.map((o) => (
                  <PickerOption
                    key={o.value}
                    value={o.value}
                    disabled={active.includes(o.value)}
                  >
                    {o.label}
                  </PickerOption>
                ))}
              </Picker>
              {reserve !== "direct" && reserve !== "deny" && (
                <span className="text-xs text-muted-foreground">
                  {tr(
                    "Если резервный выход тоже недоступен, трафик блокируется."
                  )}
                </span>
              )}
            </div>
          </div>
        )}
        <div className="flex items-center gap-2">
          <Button
            variant="ghost"
            type="button"
            aria-expanded={limits}
            onClick={() => expand(!limits)}
          >
            <SlidersHorizontal />
            {tr("Лимиты")}
            <ChevronDown className={limits ? "rotate-180" : ""} />
          </Button>
          {!limits && (
            <span className="text-muted-foreground">
              {summary || tr("Без лимита")}
            </span>
          )}
        </div>
        <div hidden={!limits}>
          <div className="grid gap-4 lg:grid-cols-2">
            <div className="grid content-start gap-2">
              <div className="grid gap-3 sm:grid-cols-2">
                {number("monthly", tr("Лимит трафика, ГБ в месяц"))}
                <div className="grid gap-1.5">
                  <span className="font-medium">
                    {tr("Когда лимит исчерпан")}
                  </span>
                  <Picker
                    name="quotaAction"
                    className="w-full"
                    aria-label={tr("Когда лимит исчерпан")}
                    value={action}
                    onValueChange={change}
                  >
                    <PickerOption value="notify">
                      {tr("Только уведомить")}
                    </PickerOption>
                    <PickerOption value="deny">
                      {tr("Блокировать")}
                    </PickerOption>
                  </Picker>
                </div>
              </div>
              <p className="text-xs text-muted-foreground">
                {tr(
                  "Сумма загрузки и отдачи всех клиентов правила. Сброс 1-го числа в 00:00 UTC."
                )}{" "}
                {used > 0 &&
                  tr(
                    "Использовано {0} ГБ",
                    (used / 1e9).toLocaleString(locale)
                  )}
              </p>
            </div>
            <div className="grid gap-2">
              <div className="grid gap-3 sm:grid-cols-2">
                {number("download", tr("Загрузка по правилу, Мбит/с"))}
                {number("upload", tr("Отдача по правилу, Мбит/с"))}
              </div>
              <p className="text-xs text-muted-foreground">
                {tr("Все клиенты правила делят эту скорость между собой.")}
              </p>
            </div>
          </div>
        </div>
        <div className="flex justify-end gap-2 border-t pt-3">
          <Button type="button" variant="outline" onClick={cancel}>
            {tr("Отмена")}
          </Button>
          <Button type="submit">
            {busy ? <RefreshCw className="animate-spin" /> : <Check />}
            {tr("Сохранить")}
          </Button>
        </div>
      </fieldset>
    </form>
  )
}
