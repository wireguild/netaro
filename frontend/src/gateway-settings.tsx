import { RouteResult } from "./route-result"
import { traceAddress, traceError, traceGroups } from "./route-trace"
import { policyError, RuleDNSError } from "./list-error"
import type { RecordData } from "./api"
import { RoutingRuleForm } from "./routing-rule-form"
import { saveTargets } from "./routing-rule"
import { EngineCatalog } from "./engine-catalog"
import { panelRequest } from "./browser-session"
import { toast } from "sonner"
import { useEffect, useId, useState, type ReactNode } from "react"
import {
  ArrowDownLeft,
  ArrowUpRight,
  GripVertical,
  Trash2,
  Globe2,
  Network,
  Server,
  Plus,
} from "lucide-react"
import { Button } from "@/components/ui/button"
import { Field, FieldLabel, FieldGroup } from "@/components/ui/field"
import { Input } from "@/components/ui/input"
import {
  Card,
  CardHeader,
  CardDescription,
  CardTitle,
  CardContent,
} from "@/components/ui/card"
import { Picker, PickerOption } from "@/components/ui/picker"
import { Switch } from "@/components/ui/switch"
import { SectionCard } from "./admin-pages"
import {
  Pager,
  SettingHint,
  SearchBox,
  FactGrid,
  Status,
  Notice,
  type DialogSpec,
  type FormField,
} from "./ui"
import { dnsPresets, plainDnsOnly } from "./dns-presets"
import {
  routingDefault,
  routingPolicies,
  ruleSets,
  ruleName,
  balanceMembers,
} from "./routing-default"
import {
  changeDialog,
  featureError,
  routeLabel,
  protocolNames,
  ruleExitLabel,
  dnsParameters,
  section,
  type Gateway,
  type Item,
} from "./master"
import { tr } from "./locale"

type Props = {
  g: Gateway
  refresh: () => void
  tab: string
  children: ReactNode
  stop: (item: Item) => void
  editListener: (item: Item) => void
  configureIPv6: (item: Item) => void
  show: (d: DialogSpec) => void
  go: (page: string, id?: string) => void
}
export default function GatewaySettings({
  g,
  tab,
  refresh,
  children,
  editListener,
  configureIPv6,
  stop,
  show,
  go,
}: Props) {
  const { policies, multiple } = routingPolicies(g.Items)
  const servers = g.Items.filter((i) => section(i.Kind) === "server")
  const [selected, select] = useState("")
  const policy = policies.find((i) => i.ID === selected) ?? policies[0]
  const picker = multiple ? (
    <Picker
      aria-label={tr("Политика")}
      value={policy.ID}
      onValueChange={select}
    >
      {policies.map((i) => (
        <PickerOption key={i.ID} value={i.ID}>
          {g.Names?.[i.ID] || i.ID}
        </PickerOption>
      ))}
    </Picker>
  ) : null
  const exits = g.Items.filter(
    (i) => section(i.Kind) === "exits" && !i.Disabled
  )
  const route = routingDefault(policy)
  const exitName = (id: string) => g.Names?.[id] || id
  const ids = exits.map((e) => e.ID)
  const options = exits.map((e) => ({ value: e.ID, label: exitName(e.ID) }))
  function memberOptions(previous: string[]) {
    return [
      ...options,
      ...previous
        .filter((id) => !ids.includes(id))
        .map((value) => ({
          value,
          label: exitName(value) + " · " + tr("Остановлен"),
        })),
    ]
  }
  const label = (value: string) => routeLabel(g, value)
  const newPolicy = changeDialog(
    g,
    refresh,
    tr("Маршрутизация"),
    "create",
    [],
    { kind: "policy" }
  )
  async function savePolicy(resource: object, signal: AbortSignal) {
    const res = await panelRequest("/api", {
      method: "POST",
      signal,
      headers: {
        "Content-Type": "application/json",
      },
      body: JSON.stringify({
        Gateway: g.ID,
        Revision: g.Revision,
        Action: policy ? "policy" : "create",
        Resource: resource,
      }),
    })
    if (!res.ok) {
      const feature = featureError(res)
      if (feature) throw Error(feature)
      throw await policyError(res)
    }
    refresh()
  }
  const [savingStrict, setSavingStrict] = useState(false)
  async function toggleStrict() {
    if (!policy) {
      show({
        title: tr("Строгая маршрутизация"),
        description: tr(
          "После сохранения трафик по умолчанию пойдёт напрямую."
        ),
        fields: [],
        action: tr("Включить"),
        submit: async (_, signal) => {
          await newPolicy.submit?.({ direct: true, strict: true }, signal)
        },
      })
      return
    }
    setSavingStrict(true)
    try {
      await savePolicy(
        { ...policy, Strict: !policy.Strict },
        new AbortController().signal
      )
    } catch {
      toast.error(tr("Проверьте адрес и состояние шлюза."))
    } finally {
      setSavingStrict(false)
    }
  }
  function balanceFields(fallback: string): FormField[] {
    const reserves = [
      { value: "deny", label: label("deny") },
      { value: "direct", label: label("direct") },
      ...options,
    ]
    if (!reserves.some((o) => o.value === fallback))
      reserves.push({ value: fallback, label: exitName(fallback) })
    return [
      {
        key: "members",
        type: "multiple",
        label: tr("Выходы для балансировки"),
        options: memberOptions(route.members),
      },
      {
        key: "fallback",
        type: "select",
        label: tr("Если все выходы недоступны"),
        options: reserves,
        required: true,
        help: tr("Если резервный выход тоже недоступен, трафик блокируется."),
      },
    ]
  }
  function readBalance(v: Record<string, unknown>, previous: string[]) {
    const members = balanceMembers(ids, previous, v.members)
    if (members.length < 2)
      throw Error(
        tr("Выберите минимум два включённых выхода для балансировки.")
      )
    const fallback = String(v.fallback)
    if (members.includes(fallback))
      throw Error(tr("Резервный выход не должен участвовать в балансировке."))
    return { members, fallback }
  }
  function changeDefault(value: string) {
    const balance = value === "balance"
    show({
      title: tr("Выход по умолчанию") + " · " + label(value),
      description:
        [
          multiple && exitName(policy.ID),
          route.replacesRules &&
            tr(
              "Правила 0.0.0.0/0 и ::/0 будут заменены выбранным действием. Остальные правила сохранятся."
            ),
          exits.some((e) => value === "exit:" + e.ID && !e.Address6) &&
            tr(
              "У этого выхода нет IPv6-адреса. Для маршрута по умолчанию IPv6 будет заблокирован."
            ),
          balance &&
            tr(
              "Только для трафика без совпадений. Выберите минимум два выхода."
            ),
        ]
          .filter(Boolean)
          .join(" · ") || undefined,
      fields: balance ? balanceFields(route.fallback) : [],
      values: {
        members: route.mode === "balance" ? route.members : ids,
        fallback: route.fallback,
      },
      action: tr("Применить"),
      submit: async (v, signal) => {
        const pool = balance ? readBalance(v, route.members) : undefined
        const next = route.change(
          value,
          pool?.members ?? ids,
          g.Items.map((i) => i.ID),
          pool?.fallback
        )
        if (policy) return savePolicy({ ...policy, ...next }, signal)
        await newPolicy.submit?.(
          {
            direct: next.Direct,
            rules: next.Rules,
            groups: next.Groups,
            defaultbalance: next.DefaultBalance,
            balancefallbacks: next.BalanceFallbacks,
          },
          signal
        )
      },
    })
  }
  const defaultPicker = (
    <div className="flex max-w-64 flex-wrap items-center gap-1">
      <Picker
        className="flex-1"
        aria-label={tr("Выход по умолчанию")}
        value={policy ? route.mode : ""}
        triggerValue={label(route.mode)}
        onValueChange={changeDefault}
        disabled={!!policy?.RequireDomain}
      >
        <PickerOption value="deny">{label("deny")}</PickerOption>
        {exits.length >= 2 && (
          <PickerOption value="balance">{label("balance")}</PickerOption>
        )}
        <PickerOption value="direct">{label("direct")}</PickerOption>
        {options.map((o) => (
          <PickerOption key={o.value} value={"exit:" + o.value}>
            {o.label}
          </PickerOption>
        ))}
      </Picker>
      {route.mode === "balance" && (
        <Button variant="link" onClick={() => changeDefault("balance")}>
          {tr("Настроить")}
        </Button>
      )}
    </div>
  )
  function ruleForm(
    index: number | undefined,
    cancel: () => void,
    submit: (v: RecordData) => Promise<string | undefined>,
    busy: boolean
  ) {
    const current = index === undefined ? undefined : route.rules[index]
    const pool = current ? route.ruleBalance(current.Exit) : undefined
    const canBalance = ids.length >= 2 || !!pool
    const groups = Object.keys(route.groups)
      .filter((key) => !route.ruleBalance(key))
      .map((value) => ({
        value,
        label: tr("Группа") + " · " + value,
      }))
    const targets = [
      { value: "deny", label: label("deny") },
      { value: "direct", label: label("direct") },
      ...(canBalance ? [{ value: ":balance", label: label("balance") }] : []),
      ...options,
      ...groups,
    ]
    if (current && !pool && !targets.some((o) => o.value === current.Exit))
      targets.push({ value: current.Exit, label: exitName(current.Exit) })
    const initial = current ? ruleSets(policy)[current.Destination] : undefined
    return (
      <RoutingRuleForm
        policyDNS={String(policy?.DNS ?? "")}
        domains={policy?.Domains as Record<string, string[]> | undefined}
        current={!!current}
        initial={initial}
        manual={initial ? (initial.Manual ?? "") : (current?.Destination ?? "")}
        exits={memberOptions(pool?.members ?? [])}
        reserves={memberOptions(
          pool?.fallback && !["deny", "direct"].includes(pool.fallback)
            ? [pool.fallback]
            : []
        )}
        choices={targets}
        exit={pool ? ":balance" : (current?.Exit ?? "direct")}
        members={pool?.members ?? ids}
        fallback={pool?.fallback ?? "deny"}
        cancel={cancel}
        submit={submit}
        busy={busy}
        used={g.Report.RuleUsage?.[policy?.ID + current?.Destination] ?? 0}
      />
    )
  }
  async function saveRule(
    index: number | undefined,
    v: RecordData,
    signal: AbortSignal
  ) {
    const rules = Array.isArray(policy?.Rules) ? policy.Rules : []
    const current = index === undefined ? undefined : rules[index]
    const firstDefault = rules.findIndex(
      (r) => r.Destination === "0.0.0.0/0" || r.Destination === "::/0"
    )
    const position = index ?? (firstDefault < 0 ? rules.length : firstDefault)
    if (v.move !== undefined && index !== undefined && policy) {
      const updated = [...rules]
      updated.splice(index, 1)
      updated.splice(Number(v.move), 0, current)
      return savePolicy({ ...policy, Rules: updated }, signal)
    }
    const updated = [...rules]
    if (index !== undefined) updated.splice(index, 1)
    const { Destination, sets, domains } = await saveTargets(
      policy,
      index,
      v,
      signal
    )
    if (Destination)
      updated.splice(position, 0, {
        Destination,
        Exit: v.exit,
      })
    const changes = route.updateRule(
      updated,
      current?.Exit,
      !v.remove && v.exit === ":balance"
        ? readBalance(
            v,
            current ? (route.ruleBalance(current.Exit)?.members ?? []) : []
          )
        : undefined,
      g.Items.map((i) => i.ID)
    )
    if (policy)
      return savePolicy(
        {
          ...policy,
          ...changes,
          DNS: policy.DNS || v.dns || "",
          RuleSets: sets,
          Domains: domains,
        },
        signal
      )
    await newPolicy.submit?.(
      {
        direct: true,
        rules: changes.Rules,
        rulesets: sets,
        dns: v.dns,
        domains,
        groups: changes.Groups,
        balancefallbacks: changes.BalanceFallbacks,
      },
      signal
    )
  }
  function dnsSettings(toggle?: string) {
    const next =
      toggle === "DNSFallback" ? !policy?.DNSFallback : !!policy?.DNSFallback
    const values: Record<string, string | number | boolean> = {
      fallback: next,
      transport: policy?.DNSHTTPS
        ? "doh"
        : policy?.DNSTLS
          ? "dot"
          : policy?.DNSTCP
            ? "tcp"
            : "udp",
    }
    for (const name of [
      "DNS",
      "DNSFallback",
      "ClientDNS",
      "DNSRedirect",
      "RequireDomain",
      "DNSHistory",
      "DNSTLSName",
      "DNSFallbackTLSName",
      "DNSTTL",
      "DNSTimeout",
    ]) {
      const v = policy?.[name]
      values[name.toLowerCase()] =
        toggle === name && name !== "DNSFallback"
          ? !v
          : typeof v === "boolean"
            ? v
            : String(v || "")
    }
    const serversSection = tr("DNS-серверы")
    const clientsSection = tr("Клиенты VPN")
    const plainDNS = tr("Порт 53 · без шифрования")
    show({
      title: tr("DNS для клиентов"),
      description: policy
        ? undefined
        : tr("После сохранения трафик по умолчанию пойдёт напрямую."),
      values,
      sectionAction: dnsPresets(serversSection),
      splitSections: {
        [serversSection]: <Server aria-hidden="true" />,
        [clientsSection]: <Network aria-hidden="true" />,
      },
      fields: [
        {
          section: serversSection,
          key: "dns",
          label: tr("Основной DNS"),
          required: true,
          placeholder: tr("Публичный IP, например 1.1.1.1"),
        },
        {
          section: serversSection,
          key: "fallback",
          label: tr("Резервный DNS"),
          type: "switch",
        },
        {
          section: serversSection,
          key: "dnsfallback",
          label: tr("Адрес резервного DNS"),
          required: true,
          placeholder: "9.9.9.9",
          visibleWhen: (v) => !!v.fallback,
        },
        {
          section: serversSection,
          key: "transport",
          type: "segments",
          label: tr("Транспорт от шлюза до DNS-сервера"),
          options: [
            { value: "udp", label: "UDP", help: plainDNS },
            { value: "tcp", label: "TCP", help: plainDNS },
            {
              value: "dot",
              disabledWhen: plainDnsOnly,
              label: "DoT",
              help: tr("DNS over TLS · порт 853"),
            },
            {
              value: "doh",
              label: "DoH",
              disabledWhen: plainDnsOnly,
              help: tr("DNS over HTTPS · порт 443 · /dns-query"),
            },
          ],
        },
        ...dnsParameters.map((field) => ({
          ...field,
          section: serversSection,
          ...(field.key === "dnstlsname" && {
            help: tr("Без имени сертификат проверяется по IP."),
          }),
          ...(field.type === "number" && {
            label: field.key === "dnsttl" ? tr("Кэш, с") : tr("Таймаут, мс"),
            help: tr("От {0} до {1}", field.min, field.max),
          }),
        })),
        {
          section: clientsSection,
          key: "clientdns",
          label: tr("Добавлять DNS в профили"),
          help: tr("WireGuard, AmneziaWG и OpenVPN"),
          type: "switch",
        },
        {
          section: clientsSection,
          key: "dnsredirect",
          label: tr("DNS через Netaro"),
          type: "switch",
          help: tr(
            "Перенаправлять запросы к другим DNS на порту 53. DoH и DoT клиентов это не затронет."
          ),
        },
        {
          section: clientsSection,
          key: "requiredomain",
          label: tr("Только адреса из доменных правил"),
          type: "switch",
          help: tr("Отключает IP-правила и прямой выход по умолчанию."),
        },
        {
          section: clientsSection,
          key: "dnshistory",
          label: tr("Записывать историю DNS"),
          type: "switch",
        },
      ],
      action: tr("Применить"),
      submit: async (v, signal) => {
        const resource = {
          ...(policy ?? {
            Kind: "policy",
            ID: "",
            Direct: true,
          }),
          DNS: String(v.dns).trim(),
          DNSFallback: v.fallback ? String(v.dnsfallback).trim() : "",
          ClientDNS: !!v.clientdns,
          DNSRedirect: !!v.dnsredirect,
          RequireDomain: !!v.requiredomain,
          DNSHistory: !!v.dnshistory,
          DNSTCP: v.transport === "tcp",
          DNSTLS: v.transport === "dot",
          DNSHTTPS: v.transport === "doh",
          DNSTLSName:
            v.transport === "dot" || v.transport === "doh"
              ? String(v.dnstlsname || "").trim()
              : "",
          DNSFallbackTLSName:
            (v.transport === "dot" || v.transport === "doh") && v.fallback
              ? String(v.dnsfallbacktlsname || "").trim()
              : "",
          DNSTTL: Number(v.dnsttl || 0),
          DNSTimeout: Number(v.dnstimeout || 0),
        }
        await savePolicy(resource, signal)
      },
    })
  }
  if (tab === "trace")
    return (
      <Card>
        <CardHeader>
          <CardTitle>{tr("Проверка маршрута")}</CardTitle>
          <CardDescription>
            {tr(
              "Проверьте, какой выход шлюз выберет для IP-адреса или домена."
            )}
          </CardDescription>
        </CardHeader>
        <CardContent>
          {picker}
          <RouteForm
            key={policy?.ID}
            g={g}
            policy={policy}
            configureIPv6={configureIPv6}
          />
        </CardContent>
      </Card>
    )
  if (tab === "rules")
    return (
      <>
        <SectionCard
          icon={Network}
          title={multiple ? tr("Политика шлюза") : tr("Маршрутизация")}
          description={tr("Правила проверяются сверху вниз.")}
          action={picker}
        >
          <div className="flex flex-wrap items-center justify-between gap-3">
            <div className="flex min-w-0 items-center gap-1 text-sm font-medium">
              <Switch
                label={tr("Строгая маршрутизация")}
                checked={!!policy?.Strict}
                disabled={savingStrict}
                onChange={toggleStrict}
              />
              <SettingHint
                label={tr("Строгая маршрутизация")}
                text={tr(
                  "Блокирует IPv4- и IPv6-трафик, если есть доменные правила, а обработчик доменов недоступен."
                )}
              />
            </div>
          </div>
          {policy && (
            <details className="mt-3 border-t pt-3" key={policy.ID}>
              <summary className="cursor-pointer text-xs font-medium">
                {tr("Расширенные параметры")}
              </summary>
              <GatewayLimits
                key={policy.Generation}
                policy={policy}
                save={savePolicy}
              />
            </details>
          )}
        </SectionCard>
        <RuleList
          g={g}
          ruleForm={ruleForm}
          saveRule={saveRule}
          show={show}
          policy={policy}
          defaultPicker={defaultPicker}
          route={route}
          hint={
            !policy
              ? tr(
                  "Выберите выход по умолчанию или добавьте правило маршрутизации."
                )
              : policy.RequireDomain
                ? tr("Только адреса из доменов")
                : route.mode === "balance"
                  ? [
                      route.members.map(exitName).join(", "),
                      tr("Если все выходы недоступны") +
                        " → " +
                        (route.fallback === "direct" ||
                        route.fallback === "deny"
                          ? label(route.fallback)
                          : exitName(route.fallback)),
                      route.members.filter((id) =>
                        exits.some((e) => e.ID === id)
                      ).length < 2 &&
                        tr(
                          "Для балансировки добавьте и включите минимум два выхода."
                        ),
                    ]
                      .filter(Boolean)
                      .join(" · ")
                  : exits.length < 2
                    ? tr(
                        "Для балансировки добавьте и включите минимум два выхода."
                      )
                    : undefined
          }
          go={go}
          key={policy?.ID}
        />
      </>
    )
  if (tab === "dns") {
    const history = (g.Report.DNSHistory ?? [])
      .filter((row) => row.Policy === policy?.ID && policy?.DNSHistory)
      .reverse()
    return (
      <>
        <SectionCard
          icon={Globe2}
          title={tr("DNS для клиентов")}
          description={tr("Резолверы, которые получают VPN-клиенты.")}
          action={
            <Button variant="outline" onClick={() => dnsSettings()}>
              {tr("Расширенные настройки DNS")}
            </Button>
          }
        >
          {picker}
          <FactGrid
            entries={[
              [
                tr("Динамические ответы DNS"),
                g.Report.DNSCache
                  ? tr(
                      "{0} из {1} на шлюзе, до {2} на политику. Отказов с запуска {3}",
                      g.Report.DNSCache.Used,
                      g.Report.DNSCache.Capacity,
                      g.Report.DNSCache.PerPolicy,
                      g.Report.DNSCache.Rejected
                    )
                  : "—",
              ],
              [
                tr("DNS-серверы"),
                [policy?.DNS, policy?.DNSFallback].filter(Boolean).join(", ") ||
                  "—",
              ],
              ...(policy?.DNS
                ? [
                    [
                      tr("Транспорт DNS"),
                      policy.DNSHTTPS
                        ? "DNS over HTTPS"
                        : policy.DNSTLS
                          ? "DNS over TLS"
                          : policy.DNSTCP
                            ? "TCP"
                            : "UDP",
                    ] as [string, string],
                  ]
                : []),
            ]}
          />
          <div className="grid gap-x-6 gap-y-2 border-t pt-3 sm:grid-cols-2">
            {(
              [
                ["DNSRedirect", tr("DNS через Netaro")],
                ["DNSFallback", tr("Использовать резервный DNS")],
                ["RequireDomain", tr("Только адреса из доменов")],
                ["DNSHistory", tr("Записывать историю DNS")],
              ] as const
            ).map(([key, label]) => (
              <div key={key} className="flex min-w-0 items-center gap-1">
                <Switch
                  label={label}
                  aria-label={label}
                  checked={!!policy?.[key]}
                  onChange={() => dnsSettings(key)}
                />
              </div>
            ))}
          </div>
        </SectionCard>
        <SectionCard
          icon={Globe2}
          title={tr("История DNS")}
          description={tr(
            "Последние запросы клиентов и шлюза за сутки. Перезапуск очищает историю."
          )}
        >
          {history.length === 0
            ? tr("Нет данных")
            : history.map((row, i) => (
                <div
                  className="grid gap-1 border-b py-2 text-sm wrap-anywhere sm:grid-cols-4"
                  key={i}
                >
                  <time>
                    {new Date(row.At * 1000).toLocaleString(undefined, {
                      timeZone: "UTC",
                    })}
                  </time>
                  <div>
                    <strong>{row.Name}</strong>
                    {row.Client && (
                      <div>
                        {row.Profile && (g.Names?.[row.Profile] || row.Profile)}{" "}
                        · {row.Client}
                      </div>
                    )}
                  </div>
                  <code>{row.Resolver}</code>
                  <span>
                    {row.Client
                      ? "DNS"
                      : row.Addresses?.join(", ") || tr("Нет данных")}
                  </span>
                </div>
              ))}
        </SectionCard>
      </>
    )
  }

  if (tab === "engine")
    return (
      <>
        <EngineCatalog key={g.ID} g={g} show={show} refresh={refresh} />
        {children}
      </>
    )
  const addresses = servers.length ? (
    <SectionCard
      icon={Globe2}
      title={
        tab === "addresses"
          ? tr("IP-адреса")
          : tr("Входящие и исходящие адреса")
      }
      action={
        <Button variant="outline" onClick={() => go("server", "protection")}>
          {tr("Доступ по IP")}
        </Button>
      }
    >
      <div className="divide-y">
        {servers.map((i) => (
          <div
            key={i.ID}
            className="flex flex-wrap items-center justify-between gap-3 py-2"
          >
            <div className="grid min-w-0 gap-1">
              <strong className="text-sm wrap-anywhere">
                {g.Names?.[i.ID] || i.Kind}
              </strong>
              <code className="text-xs wrap-anywhere text-muted-foreground">
                {[
                  i.Endpoint.includes(":")
                    ? "[" + i.Endpoint + "]"
                    : i.Endpoint,
                  i.Port,
                ]
                  .filter(Boolean)
                  .join(":")}
                {[i.Address, i.Address6]
                  .filter(Boolean)
                  .map((a) => " · " + String(a))}
              </code>
            </div>
            <Button
              variant="outline"
              disabled={g.Stale}
              onClick={() => (i.Disabled ? editListener(i) : stop(i))}
            >
              {i.Disabled ? tr("Настроить адреса") : tr("Остановить")}
            </Button>
          </div>
        ))}
      </div>
      {servers.some((i) => !i.Disabled) && (
        <p className="text-sm text-muted-foreground">
          {tr("Для изменения адреса остановите нужный сервер.")}
        </p>
      )}
    </SectionCard>
  ) : null
  if (tab === "addresses")
    return (
      <>
        {addresses}
        <div className="grid gap-4 lg:grid-cols-2">
          <AddressSection g={g} go={go} show={show} direction="Inbound" />
          <AddressSection g={g} go={go} show={show} direction="Outbound" />
        </div>
      </>
    )
  return (
    <>
      <Card className="min-w-0 gap-4">
        <CardHeader className="flex flex-wrap items-center gap-3">
          <div className="flex size-10 shrink-0 items-center justify-center rounded-lg bg-muted">
            <Server className="size-5" aria-hidden="true" />
          </div>
          <div className="grid min-w-0 flex-1 gap-1">
            <div className="flex flex-wrap items-center gap-2">
              <h2 className="font-mono text-base font-semibold wrap-anywhere">
                {tr("VPN-сервер")}
              </h2>
              <Status value={g.Stale ? "stale" : "online"} />
            </div>
            <CardDescription>{g.Name || g.ID}</CardDescription>
          </div>
        </CardHeader>
      </Card>
      {addresses}
      {children}
    </>
  )
}

function GatewayLimits({
  policy,
  save,
}: {
  policy: Item
  save: (resource: object, signal: AbortSignal) => Promise<void>
}) {
  const dockerHelp = useId()
  const [busy, mark] = useState(false)
  return (
    <form
      className="mt-3"
      onSubmit={async (e) => {
        e.preventDefault()
        const data = new FormData(e.currentTarget)
        mark(true)
        try {
          await save(
            {
              ...policy,
              Outbound: String(data.get("outbound") ?? "").trim(),
              DockerClients: data.has("dockerclients"),
              RateKB: Number(data.get("ratekb")),
              DownloadKB: Number(data.get("downloadkb")),
            },
            new AbortController().signal
          )
          toast.success(tr("Изменения сохранены"))
        } catch {
          toast.error(tr("Проверьте адрес и состояние шлюза."))
        } finally {
          mark(false)
        }
      }}
    >
      <fieldset disabled={busy} className="grid gap-3 text-xs">
        <div className="grid gap-3 md:grid-cols-3">
          <label className="grid gap-1">
            {tr("Исходящий IP прямого маршрута")}
            <Input
              name="outbound"
              defaultValue={String(policy.Outbound || "")}
            />
          </label>
          <label className="grid gap-1">
            {tr("Отдача клиента, KiB/s")}
            <Input
              name="ratekb"
              type="number"
              min={0}
              max={10000000}
              defaultValue={Number(policy.RateKB) || ""}
              placeholder={tr("Без лимита")}
            />
          </label>
          <label className="grid gap-1">
            {tr("Приём клиента, KiB/s")}
            <Input
              name="downloadkb"
              type="number"
              min={0}
              max={10000000}
              defaultValue={Number(policy.DownloadKB) || ""}
              placeholder={tr("Без лимита")}
            />
          </label>
        </div>
        <div className="flex flex-wrap items-center justify-between gap-2">
          <div className="min-w-0 flex-1">
            <Switch
              name="dockerclients"
              defaultChecked={!!policy.DockerClients}
              label={tr("Разрешить прямой доступ к контейнерам Docker")}
              aria-describedby={dockerHelp}
            />
            <p id={dockerHelp} className="mt-1 text-xs text-muted-foreground">
              {tr(
                "Если выключено, через прямой маршрут доступны только опубликованные порты, разрешённые файрволом. Если включено, доступ к внутренним адресам контейнеров также зависит от сетевой политики Docker."
              )}
            </p>
          </div>
          <Button type="submit">{tr("Сохранить")}</Button>
        </div>
      </fieldset>
    </form>
  )
}
function RouteForm({
  g,
  policy,
  configureIPv6,
}: {
  g: Gateway
  policy?: Item
  configureIPv6: Props["configureIPv6"]
}) {
  function name(id: string) {
    const item = g.Items.find((i) => i.ID === id)
    return (
      g.Names?.[id] || (item && protocolNames[item.Kind]) || tr("Без названия")
    )
  }
  const [client, set] = useState("-")
  const [busy, saving] = useState(false)
  const [result, display] = useState<
    | { revision: number; groups: ReturnType<typeof traceGroups> }
    | { error: string }
    | null
  >(null)
  return (
    <form
      className="flex min-w-0 flex-col gap-4"
      onSubmit={async (e) => {
        e.preventDefault()
        if (!policy || busy || g.Stale) return
        const address = traceAddress(
          String(new FormData(e.currentTarget).get("address"))
        )
        display(null)
        saving(true)
        try {
          const query = new URLSearchParams({
            gateway: g.ID,
            id: policy.ID,
            address,
            profile: client === "-" ? "" : client,
          })
          const response = await panelRequest("/console/trace?" + query)
          if (!response.ok) {
            display({ error: await traceError(response) })
            return
          }
          const groups = traceGroups(address, await response.json())
          display({ groups, revision: g.Revision })
        } catch {
          display({
            error: tr(
              "Не удалось получить ответ панели. Проверьте соединение."
            ),
          })
        } finally {
          saving(false)
        }
      }}
    >
      <FieldGroup className="gap-3 xl:flex-row xl:items-start xl:*:data-[slot=field]:flex-1">
        <Field>
          <FieldLabel htmlFor="trace-address">{tr("IP или домен")}</FieldLabel>
          <Input
            id="trace-address"
            disabled={busy}
            name="address"
            placeholder="example.net"
            required
            onChange={() => display(null)}
          />
        </Field>
        <Field>
          <FieldLabel>{tr("Клиент")}</FieldLabel>
          <Picker
            aria-label={tr("Клиент")}
            disabled={busy}
            value={client}
            onValueChange={(v) => {
              set(v)
              display(null)
            }}
          >
            <PickerOption value="-">{tr("Правила шлюза")}</PickerOption>
            {g.Items.filter(
              (i) =>
                i.Kind === "profile" &&
                g.Released?.[i.ID] !== true &&
                i.Policy === policy?.ID
            ).map((i) => (
              <PickerOption key={i.ID} value={i.ID}>
                {g.Names?.[i.ID] || i.ID}
              </PickerOption>
            ))}
          </Picker>
        </Field>
        <Button className="xl:mt-6" disabled={busy || !policy || g.Stale}>
          {tr("Проверить маршрут")}
        </Button>
      </FieldGroup>
      {g.Stale ? (
        <p role="status">
          {tr("Нет актуального отчёта шлюза. Дождитесь синхронизации.")}
        </p>
      ) : busy ? (
        <p role="status">{tr("Ожидание ответа шлюза…")}</p>
      ) : result && "error" in result ? (
        <Notice error={result.error} />
      ) : result?.revision === g.Revision ? (
        <RouteResult
          groups={result.groups}
          name={name}
          configureIPv6={(id) => {
            const item = g.Items.find((i) => i.ID === id)
            if (item) configureIPv6(item)
          }}
        />
      ) : null}
    </form>
  )
}

function RuleList({
  g,
  ruleForm,
  saveRule,
  show,
  policy,
  defaultPicker,
  route,
  hint,
  go,
}: {
  g: Gateway
  policy?: Item
  show: Props["show"]
  ruleForm: (
    index: number | undefined,
    cancel: () => void,
    submit: (v: RecordData) => Promise<string | undefined>,
    busy: boolean
  ) => ReactNode
  saveRule: (
    index: number | undefined,
    v: RecordData,
    signal: AbortSignal
  ) => Promise<void>
  defaultPicker: ReactNode
  route: ReturnType<typeof routingDefault>
  hint?: string
  go: Props["go"]
}) {
  const [query, search] = useState("")
  const sets = ruleSets(policy)
  const rules = route.rules.map((r, i) => ({
    index: i,
    destination: r.Destination,
    target: r.Exit,
    name: sets[r.Destination]
      ? ruleName(sets[r.Destination])
      : String(r.Destination),
    detail: sets[r.Destination]?.Lists?.map((l) => l.Name).join(", "),
    disabled: sets[r.Destination]?.Disabled,
    exhausted:
      !!sets[r.Destination]?.MonthlyBytes &&
      (g.Report.RuleUsage?.[policy?.ID + r.Destination] ?? 0) >=
        (sets[r.Destination]?.MonthlyBytes ?? 0),
    exit: ruleExitLabel(g, route, r.Exit),
  }))
  const exhausted = rules
    .filter((r) => r.exhausted && !r.disabled)
    .map((r) => r.name)
    .join(", ")
  useEffect(() => {
    if (
      exhausted &&
      !g.Stale &&
      !policy?.Disabled &&
      g.Report.Applied === g.Revision
    )
      toast.warning(tr("Месячный лимит исчерпан"), {
        description: exhausted,
        id: g.ID + "-quota-" + policy?.ID,
      })
  }, [
    exhausted,
    g.ID,
    g.Stale,
    g.Report.Applied,
    g.Revision,
    policy?.ID,
    policy?.Disabled,
  ])
  const filtered = rules.filter((r) =>
    (r.name + " " + (r.detail ?? "") + " " + r.exit)
      .toLowerCase()
      .includes(query.trim().toLowerCase())
  )
  const [draft, open] = useState<{
    index?: number
    generation?: number
    savedAt?: number
  }>()
  // A successful POST starts the console refresh. Keep the form in its row
  // until that refresh actually replaces the old gateway configuration.
  const editor =
    draft?.savedAt !== undefined && g.Revision > draft.savedAt
      ? undefined
      : draft
  const [posting, mark] = useState(false)
  const refreshing = editor?.savedAt !== undefined
  const busy = posting || refreshing
  const [error, report] = useState("")
  const [page, goPage] = useState(0)
  const [drag, grab] = useState<number>()
  const size = 25
  const last = Math.max(0, Math.ceil(filtered.length / size) - 1)
  const current = Math.min(last, page)
  const locked = busy || !!editor
  const stale = editor && editor.generation !== policy?.Generation
  function cancel() {
    open(undefined)
    report("")
  }
  function begin(index?: number) {
    if (locked) return
    if (index === undefined) {
      search("")
      goPage(Math.floor(rules.length / size))
    }
    open({ index, generation: policy?.Generation })
  }
  async function commit(index: number | undefined, v: RecordData) {
    if (busy) return
    if (stale) return
    mark(true)
    report("")
    try {
      await saveRule(index, v, new AbortController().signal)
      if (editor) open({ ...editor, savedAt: g.Revision })
    } catch (e) {
      const message =
        e instanceof Error
          ? e.message
          : tr("Проверьте адрес и состояние шлюза.")
      if (editor && e instanceof RuleDNSError) return message
      if (editor) report(message)
      else toast.error(message)
    } finally {
      mark(false)
    }
  }
  const expanded = editor && (
    <div className="border-t bg-muted/25 p-4" data-rule-editor="">
      {stale ? (
        <div className="flex items-center justify-between gap-2">
          <p role="alert">{tr("Порядок правил изменился. Обновите данные.")}</p>
          <Button variant="outline" onClick={cancel}>
            {tr("Закрыть")}
          </Button>
        </div>
      ) : (
        ruleForm(editor.index, cancel, (v) => commit(editor.index, v), busy)
      )}
      {refreshing && (
        <p role="status" className="mt-2 text-muted-foreground">
          {tr("Правило сохранено. Обновляем список…")}
        </p>
      )}
      {error && (
        <p role="alert" className="mt-2 text-destructive">
          {error}
        </p>
      )}
    </div>
  )
  const layout =
    "grid grid-cols-[2rem_minmax(0,1.3fr)_minmax(0,1fr)_5rem] items-center gap-x-4 px-4 py-2.5 max-md:grid-cols-[1.75rem_minmax(0,1fr)_auto] max-md:gap-x-2 max-md:px-3"
  const canMove = !locked && !query && rules.length > 1
  function move(from: number, to: number) {
    if (!canMove || from === to || to < 0 || to >= rules.length) return
    goPage(Math.floor(to / size))
    void commit(from, { move: to })
  }
  return (
    <section
      aria-busy={busy}
      className="min-w-0 overflow-hidden rounded-xl border bg-card text-xs"
    >
      <div className="flex flex-wrap items-center gap-2 px-4 py-3">
        <fieldset disabled={locked} className="w-full min-w-0 sm:w-64">
          <SearchBox
            value={query}
            onChange={(v) => {
              search(v)
              goPage(0)
            }}
            placeholder={tr("Правило, список или выход")}
          />
        </fieldset>
        <div className="flex flex-wrap gap-2 sm:ms-auto">
          <Button disabled={locked} onClick={() => begin()}>
            <Plus data-icon="inline-start" />
            {tr("Добавить правило")}
          </Button>
          <Button
            variant="outline"
            disabled={locked}
            onClick={() => go("routing", "trace")}
          >
            {tr("Проверить маршрут")}
          </Button>
          <Button
            variant="outline"
            disabled={locked}
            onClick={() => go("routing", "catalog")}
          >
            {tr("Из каталога")}
          </Button>
        </div>
      </div>
      <div
        className={layout + " border-t bg-muted/50 font-semibold max-md:hidden"}
      >
        <span className="text-center">#</span>
        <span>{tr("Правило")}</span>
        <span>{tr("Выход")}</span>
        <span className="text-end">{tr("Действия")}</span>
      </div>
      {filtered.slice(current * size, (current + 1) * size).map((r) => {
        const i = r.index
        if (!stale && editor?.index === i) return <div key={i}>{expanded}</div>
        const original = sets[r.destination]
        const family = r.destination === "0.0.0.0/0" || r.destination === "::/0"
        return (
          <div
            key={i}
            data-route-row=""
            className={
              layout +
              " border-t " +
              (locked ? "" : "cursor-pointer hover:bg-muted/40 ") +
              (r.disabled ? "text-muted-foreground" : "")
            }
            onClick={() => begin(i)}
            onDragOver={(e) => {
              if (drag !== undefined) e.preventDefault()
            }}
            onDrop={(e) => {
              e.preventDefault()
              if (drag !== undefined) move(drag, i)
              grab(undefined)
            }}
          >
            <div className="flex items-center gap-1 text-muted-foreground tabular-nums">
              <button
                type="button"
                disabled={!canMove}
                className="cursor-grab disabled:cursor-default disabled:opacity-40"
                draggable={canMove}
                aria-label={tr("Переместить строку «{0}»", r.name)}
                onClick={(e) => e.stopPropagation()}
                onDragStart={(e) => {
                  e.dataTransfer.setData("text/plain", String(i))
                  grab(i)
                }}
                onDragEnd={() => grab(undefined)}
                onKeyDown={(e) => {
                  if (e.key === "ArrowUp" || e.key === "ArrowDown") {
                    e.preventDefault()
                    move(i, i + (e.key === "ArrowUp" ? -1 : 1))
                  }
                }}
              >
                <GripVertical className="size-4" />
              </button>
              {i + 1}
            </div>
            <button
              type="button"
              disabled={locked}
              className="text-start font-semibold wrap-anywhere enabled:hover:underline"
            >
              {r.name}
              {r.exhausted && !r.disabled && (
                <span role="status" className="block text-amber-500">
                  {tr("Месячный лимит исчерпан")}
                </span>
              )}
            </button>
            <span className="wrap-anywhere max-md:col-start-2 max-md:row-start-2">
              {r.exit}
            </span>
            <div
              className="flex items-center justify-end gap-2 max-md:col-start-3 max-md:row-span-2 max-md:row-start-1"
              onClick={(e) => e.stopPropagation()}
            >
              {!family && (
                <Switch
                  aria-label={tr("Правило включено") + " · " + r.name}
                  disabled={locked}
                  checked={!r.disabled}
                  onChange={() =>
                    commit(i, {
                      enabled: !!r.disabled,
                      exit: r.target,
                      toggle: true,
                      destination:
                        original?.Manual ?? (original ? "" : r.destination),
                      lists: original?.Lists ?? [],
                    })
                  }
                />
              )}
              <Button
                type="button"
                variant="ghost"
                size="icon-sm"
                className="text-muted-foreground hover:text-destructive"
                disabled={locked}
                aria-label={tr("Удалить правило {0}", i + 1)}
                onClick={() => {
                  show({
                    title: tr("Удалить правило?"),
                    description: r.name,
                    danger: true,
                    action: tr("Удалить"),
                    submit: (_, signal) =>
                      saveRule(i, { remove: true }, signal),
                  })
                }}
              >
                <Trash2 />
              </Button>
            </div>
          </div>
        )
      })}
      {editor && (stale || editor.index === undefined) && expanded}
      {!filtered.length && !editor && (
        <p className="border-t px-4 py-3 text-muted-foreground">
          {query ? tr("Правила не найдены") : tr("Нет правил маршрутизации")}
        </p>
      )}
      {last > 0 && (
        <div className="flex items-center justify-between border-t px-4 py-2">
          <Pager
            count={filtered.length}
            previous={
              !locked && current > 0 ? () => goPage(current - 1) : undefined
            }
            next={
              !locked && current < last ? () => goPage(current + 1) : undefined
            }
          />
        </div>
      )}
      <div className={layout + " border-t bg-muted/50 py-3"}>
        <span className="text-center">*</span>
        <div className="grid gap-1 max-md:col-span-2">
          <strong>{tr("По умолчанию")}</strong>
          <span className="text-muted-foreground">
            {tr("Если ни одно правило не подошло")}
          </span>
          {hint && <span className="text-muted-foreground">{hint}</span>}
        </div>
        <fieldset
          disabled={locked}
          className="min-w-0 max-md:col-span-2 max-md:col-start-2 max-md:mt-2"
        >
          {defaultPicker}
        </fieldset>
      </div>
    </section>
  )
}

function AddressSection({
  g,
  go,
  show,
  direction,
}: Pick<Props, "g" | "go" | "show"> & { direction: "Inbound" | "Outbound" }) {
  const inbound = direction === "Inbound"
  const items = g.Items.filter((i) =>
    inbound
      ? i.Kind === "profile" && !i.Disabled
      : i.Kind === "policy" ||
        (i.Kind.endsWith("-exit") && i.Kind !== "socks5-exit")
  )
  const title = inbound
    ? tr("Адрес подключения клиентов")
    : tr("Исходящий IP шлюза")
  const assigned = items.filter((i) => i[direction]).length
  return (
    <SectionCard
      icon={inbound ? ArrowDownLeft : ArrowUpRight}
      title={title}
      description={
        inbound
          ? tr(
              "Клиенты подключаются к шлюзу по IP или домену из своего профиля."
            )
          : tr(
              "Для прямых маршрутов и туннельных выходов можно выбрать, с какого IP шлюз отправляет трафик."
            )
      }
    >
      <div className="flex flex-wrap items-center justify-between gap-3 border-t pt-3">
        {items.length ? (
          <>
            <span className="text-sm text-muted-foreground">
              {inbound
                ? tr(
                    "Активные профили со своим адресом — {0} из {1}",
                    assigned,
                    items.length
                  )
                : tr(
                    "Маршруты и выходы со своим IP — {0} из {1}",
                    assigned,
                    items.length
                  )}
            </span>
            <Button
              disabled={g.Stale}
              variant="outline"
              onClick={() => show(assignments(g, items, direction, title))}
            >
              {inbound
                ? tr("Изменить адрес подключения")
                : tr("Изменить исходящий IP")}
            </Button>
          </>
        ) : (
          <>
            <span className="text-sm text-muted-foreground">
              {inbound
                ? tr("Нет активных профилей. Выдайте профиль клиенту.")
                : tr(
                    "Нет прямых маршрутов или туннельных выходов. Добавьте туннельный выход."
                  )}
            </span>
            <Button
              variant="outline"
              onClick={() => go(inbound ? "profiles" : "exits")}
            >
              {inbound ? tr("Открыть профили") : tr("Открыть выходы")}
            </Button>
          </>
        )}
      </div>
    </SectionCard>
  )
}

function assignments(
  g: Gateway,
  items: Item[],
  direction: "Inbound" | "Outbound",
  title: string
): DialogSpec {
  const inbound = direction === "Inbound"
  const { only } = routingPolicies(g.Items)
  return {
    title,
    description: inbound
      ? tr(
          "Выберите профили, для которых изменится адрес подключения. После сохранения обновите профили на устройствах клиентов."
        )
      : tr(
          "Выберите маршруты и выходы, которые будут использовать один IP сетевого интерфейса шлюза."
        ),
    fields: [
      {
        key: "targets",
        type: "multiple",
        label: inbound
          ? tr("Профили")
          : tr("Прямые маршруты и туннельные выходы"),
        options: items.map((i) => ({
          value: i.ID,
          label:
            (i === only ? tr("Прямой выход") : g.Names?.[i.ID] || i.ID) +
            " · " +
            (i[direction] || tr("По умолчанию")),
        })),
      },
      {
        key: "useDefault",
        type: "checkbox",
        label: tr("Использовать адрес по умолчанию"),
      },
      {
        key: "address",
        label: inbound
          ? tr("IP или домен")
          : tr("IP сетевого интерфейса шлюза"),
        placeholder: inbound ? "vpn.example.com" : "192.0.2.10",
        visibleWhen: (values) => !values.useDefault,
        required: true,
      },
    ],
    action: tr("Применить"),
    submit: async (v, signal) => {
      const address = v.useDefault ? "" : String(v.address ?? "").trim()
      const targets = items.filter(
        (i) => Array.isArray(v.targets) && v.targets.includes(i.ID)
      )
      if (!targets.length)
        throw Error(
          inbound
            ? tr("Выберите хотя бы один профиль.")
            : tr("Выберите маршрут или выход.")
        )
      if (!v.useDefault && !address)
        throw Error(tr("Введите адрес или выберите адрес по умолчанию."))
      const [first, ...Batch] = targets.map((i) => ({
        Action: inbound ? "assign-inbound" : "assign-outbound",
        Resource: { ID: i.ID, [direction]: address },
      }))
      const res = await panelRequest("/api", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        signal,
        body: JSON.stringify({
          ...first,
          Batch,
          Gateway: g.ID,
          Revision: g.Revision,
        }),
      })
      if (!res.ok)
        throw Error(
          featureError(res) || tr("Проверьте адрес и состояние шлюза.")
        )
    },
  }
}
