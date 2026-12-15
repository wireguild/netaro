import { clientSettingsPatch } from "./client-settings"
import { ValidatedForm } from "./validated-form"
import { eventMessage } from "./event-message"
import { Hint } from "@/components/ui/hint"
import { Checkbox } from "@/components/ui/checkbox"
import { tr, locale, serverText } from "./locale"
import { useId, useState } from "react"
import { toast } from "sonner"
import {
  TriangleAlert,
  ArrowLeft,
  ArrowRight,
  SlidersHorizontal,
  X,
  Download,
  Search,
} from "lucide-react"
import { Alert, AlertDescription, AlertTitle } from "@/components/ui/alert"
import { Button } from "@/components/ui/button"
import { Badge } from "@/components/ui/badge"
import {
  Item,
  ItemContent,
  ItemDescription,
  ItemGroup,
  ItemTitle,
} from "@/components/ui/item"
import {
  Accordion,
  AccordionContent,
  AccordionItem,
  AccordionTrigger,
} from "@/components/ui/accordion"
import {
  Field,
  FieldDescription,
  FieldError,
  FieldGroup,
  FieldLabel,
} from "@/components/ui/field"
import { Input } from "@/components/ui/input"
import {
  DropdownMenu,
  DropdownMenuCheckboxItem,
  DropdownMenuContent,
  DropdownMenuGroup,
  DropdownMenuLabel,
  DropdownMenuRadioGroup,
  DropdownMenuRadioItem,
  DropdownMenuSeparator,
  DropdownMenuTrigger,
} from "@/components/ui/dropdown-menu"
import { Picker, PickerOption } from "@/components/ui/picker"
import {
  Card,
  CardContent,
  CardDescription,
  CardHeader,
  CardTitle,
} from "@/components/ui/card"
import {
  ApiError,
  bytes,
  dateTime,
  download,
  message,
  num,
  object,
  request,
  rows,
  segment,
  sessionBase,
  str,
  type RecordData,
} from "./api"
import {
  assignClientExit,
  clientMasking,
  clientRouting,
  optionalLimit,
  routeChoices,
} from "./routing-tools"
import { translate } from "./api"
import { ProfileQR } from "./panel-assets"
import { useResource } from "./hooks"
import { protocol } from "./overview"
import { TrafficCard } from "./traffic-card"
import { ToggleGroup, ToggleGroupItem } from "@/components/ui/toggle-group"
import {
  Actions,
  Blank,
  DataTable,
  Details,
  FactGrid,
  Loading,
  Notice,
  Pager,
  SearchBox,
  Status,
  TableText,
  type DialogSpec,
} from "./ui"

import {
  asyncAction,
  askDelete,
  CopyButton,
  Disclosure,
  TechnicalOutput,
  type CreateContinuation,
  enabledField,
  nameField,
  OperationLink,
  PageSections,
  Resource,
  write,
  type PageTools,
} from "./page-tools"

export function createClient(tools: PageTools) {
  tools.show({
    title: tr("Добавить клиента"),
    description: tr(
      "VPN-профиль будет создан на шлюзе «{0}».",
      tools.gatewayName
    ),
    fields: [
      nameField,
      {
        key: "host",
        label: tr("Адрес подключения"),
        placeholder: tr("Из настроек шлюза"),
        help: tr(
          "Используйте адрес, настроенный на шлюзе, или оставьте поле пустым."
        ),
        optional: true,
      },
    ],
    action: tr("Создать клиента"),
    submit: async (values) => {
      const result = await write(
        tools,
        "clients",
        "POST",
        values,
        undefined,
        tr("Клиент создан")
      )
      tools.go("clients", str(result.id))
    },
  })
}

function editClient(tools: PageTools, client: RecordData) {
  const path = `clients/${segment(client.id)}/configuration`
  return asyncAction(async () => {
    const configuration = await request(path, tools.base)
    const policy = object(configuration.policy)
    const limits = object(configuration.limits)
    const expiry = num(limits.expires)
    const expiryDate = expiry ? new Date(expiry * 1000) : undefined
    const expiryDay = expiryDate
      ? [
          String(expiryDate.getFullYear()).padStart(4, "0"),
          String(expiryDate.getMonth() + 1).padStart(2, "0"),
          String(expiryDate.getDate()).padStart(2, "0"),
        ].join("-")
      : ""
    tools.show({
      title: tr("Настройки клиента"),
      description: str(client.name) || str(client.ip),
      fields: [
        { ...nameField, section: tr("Подключение") },
        {
          key: "host",
          section: tr("Подключение"),
          label: tr("Адрес подключения"),
        },
        { ...enabledField, section: tr("Подключение") },
        { key: "note", section: tr("Подключение"), label: tr("Заметка") },
        {
          key: "expires",
          section: tr("Срок и лимиты"),
          label: tr("Действует до"),
          type: "date",
        },
        {
          ...optionalLimit("quota_gb", tr("Квота, ГиБ")),
          section: tr("Срок и лимиты"),
        },
        {
          key: "period",
          section: tr("Срок и лимиты"),
          label: tr("Период квоты"),
          type: "select",
          options: [
            { value: "month", label: tr("За месяц") },
            { value: "total", label: tr("За всё время") },
          ],
        },
        {
          ...optionalLimit("rate_down", tr("Приём, Мбит/с")),
          section: tr("Срок и лимиты"),
        },
        {
          ...optionalLimit("rate_up", tr("Передача, Мбит/с")),
          section: tr("Срок и лимиты"),
        },
      ],
      values: {
        ...limits,
        ...policy,
        ...configuration,
        quota_gb:
          num(limits.quota) === undefined ? "" : num(limits.quota)! / 1024 ** 3,
        expires: expiryDay,
        period: str(limits.period, "month"),
      },
      submit: async (values) => {
        await write(
          tools,
          path,
          "PATCH",
          clientSettingsPatch(values, expiryDay, configuration.enabled),
          str(configuration.revision)
        )
      },
    })
  })
}

export function clientProfile(tools: PageTools, client: RecordData) {
  return asyncAction(async () => {
    const preparation = tools.prepareDialog()
    const profile = await request(
      `clients/${segment(client.id)}/profile`,
      tools.base
    )
    if (preparation.aborted) return
    const conf = str(profile.conf ?? profile.config)
    const link = str(profile.link)
    tools.show({
      wide: true,
      title: tr("Профиль подключения"),
      description: [str(client.name) || str(client.ip), tools.gatewayName]
        .filter(Boolean)
        .join(" · "),
      content: (
        <>
          {profile.warn_host === true && (
            <Notice
              error={tr(
                "Проверьте публичный адрес шлюза перед импортом профиля."
              )}
            />
          )}
          <div className="group/profile grid shrink-0 items-center gap-5 sm:grid-cols-[18rem_minmax(0,1fr)] sm:has-[[data-large]]:grid-cols-1">
            <ProfileQR expandable value={link || conf} />
            <div className="flex min-w-0 flex-col gap-4">
              <div className="flex flex-col gap-2">
                <h3 className="text-sm font-medium">
                  {tr("Импорт в приложение")}
                </h3>
                <p className="hidden text-sm text-muted-foreground group-has-[img]/profile:block">
                  {tr("Отсканируйте QR-код в VPN-приложении.")}
                </p>
                {link && (
                  <CopyButton
                    className="h-9"
                    value={link}
                    label={tr("Копировать ссылку vpn://")}
                  />
                )}
              </div>
              {conf && (
                <div className="flex flex-col gap-2 border-t pt-4">
                  <h3 className="text-sm font-medium">
                    {tr("Конфигурация VPN")}
                  </h3>
                  <Button
                    className="h-9"
                    onClick={() =>
                      download(str(profile.filename, "netaro.conf"), conf)
                    }
                  >
                    <Download data-icon="inline-start" /> {tr("Скачать .conf")}
                  </Button>
                  <CopyButton
                    className="h-9"
                    value={conf}
                    label={tr("Копировать конфигурацию")}
                  />
                </div>
              )}
            </div>
          </div>
          <p className="text-sm text-muted-foreground">
            {tr(
              "Профиль содержит закрытый ключ. Передавайте его только владельцу устройства."
            )}
          </p>
        </>
      ),
    })
  })
}

function clientShare(
  tools: PageTools,
  client: RecordData,
  method: "POST" | "DELETE"
) {
  const resource =
    client.has_config === false
      ? tr("статистике и лимитам")
      : tr("VPN-профилю, статистике и лимитам")
  const issue =
    client.share_url || client.share
      ? tr("Заменить ссылку")
      : tr("Выпустить ссылку")
  const target = str(client.name) || str(client.ip)
  return () =>
    tools.show({
      title:
        method === "POST"
          ? issue + (locale === "zh" ? "？" : "?")
          : tr("Отозвать ссылку?"),
      description:
        method === "POST"
          ? tr(
              "Новая ссылка даст доступ к {0} клиента «{1}». Ранее выданная ссылка перестанет работать.",
              resource,
              target
            )
          : tr(
              "Получатели потеряют доступ к {0} клиента «{1}» по текущей ссылке.",
              resource,
              target
            ),
      action: method === "POST" ? issue : tr("Отозвать"),
      danger: method === "DELETE",
      submit: async () => {
        const result = await write(
          tools,
          `clients/${segment(client.id)}/share-link`,
          method,
          method === "POST" ? { rotate: true } : undefined,
          undefined,
          method === "POST" ? tr("Ссылка выпущена") : tr("Ссылка отозвана")
        )
        const url = str(result.url)
        if (url)
          tools.show({
            title:
              client.has_config === false
                ? tr("Ссылка на статистику клиента")
                : tr("Ссылка на VPN-профиль"),
            content: (
              <div className="flex max-w-full min-w-0 flex-col items-start gap-3 wrap-anywhere">
                <code>{url}</code>
                <CopyButton value={url} />
              </div>
            ),
          })
      },
    })
}

function ClientCounters({ traffic }: { traffic: RecordData }) {
  return (
    <span className="inline-flex gap-2 font-mono text-xs whitespace-nowrap tabular-nums">
      <Hint text={tr("Получено")}>
        <span>↓ {bytes(traffic.month_rx)}</span>
      </Hint>
      <Hint text={tr("Передано")}>
        <span>↑ {bytes(traffic.month_tx)}</span>
      </Hint>
    </span>
  )
}

function ResetFilters({ onReset }: { onReset: () => void }) {
  return (
    <Button size="sm" variant="ghost" onClick={onReset}>
      <X data-icon="inline-start" /> {tr("Сбросить фильтры")}
    </Button>
  )
}

function expiryLabel(value: unknown) {
  const expiry = num(value)
  if (expiry === undefined || expiry <= 0) return tr("Без срока")
  return new Intl.DateTimeFormat(locale, {
    dateStyle: "medium",
    timeStyle: "short",
  }).format(new Date(expiry * 1000))
}

function clientHistoryMessage(event: RecordData) {
  switch (event.hint) {
    case "rm_expiring":
      return tr("Срок доступа истекает в течение трёх дней.")
    case "rm_quota_warn":
      return tr("Использовано не менее 90% квоты.")
    case "rm_expired":
      return tr("Доступ отключён по истечении срока.")
    case "rm_quota":
      return tr("Доступ отключён после исчерпания квоты.")
    case "rm_quota_reset":
      return tr("Начался новый период квоты. Доступ снова включён.")
    default:
      return str(event.message)
  }
}

function ClientHistory({ tools, id }: { tools: PageTools; id: string }) {
  const history = useResource(
    "clients/" + segment(id) + "/history",
    tools.base,
    tools.revision
  )
  const fields: Record<string, [string, (value: unknown) => string]> = {
    enabled: [
      tr("Доступ"),
      (value) => (value === true ? tr("Включён") : tr("Отключён")),
    ],
    expires: [tr("Доступ до"), expiryLabel],
    quota: [
      tr("Квота"),
      (value) => (num(value) ? bytes(value) : tr("Без лимита")),
    ],
    period: [
      tr("Период"),
      (value) => (value === "total" ? tr("За всё время") : tr("За месяц")),
    ],
  }
  return (
    <Resource source={history} retry={tools.refresh}>
      {(data) => (
        <div className="space-y-4">
          <p className="text-sm text-muted-foreground">
            {tr("Хранятся данные за текущий и два предыдущих месяца по UTC.")}
          </p>
          <Details
            entries={rows(data.usage).map((month) => [
              new Intl.DateTimeFormat(locale, {
                month: "long",
                year: "numeric",
                timeZone: "UTC",
              }).format(new Date(str(month.month) + "-01T00:00:00Z")),
              tr(
                "Получено {0} · передано {1}",
                bytes(month.rx),
                bytes(month.tx)
              ),
            ])}
          />
          {rows(data.usage).length === 0 && (
            <p>{tr("Нет сохранённых месяцев.")}</p>
          )}
          {rows(data.events).length === 0 && (
            <p>{tr("В журнале пока нет записей по этому клиенту.")}</p>
          )}
          <ItemGroup>
            {rows(data.events).map((event) => (
              <Item
                role="listitem"
                size="xs"
                variant="outline"
                key={str(event.id)}
              >
                <ItemContent className="min-w-0 wrap-anywhere">
                  <ItemDescription>
                    {dateTime(event.t)}{" "}
                    {event.source === "master"
                      ? tr("Мастер")
                      : event.source === "panel"
                        ? tr("Панель")
                        : event.source === "telegram"
                          ? "Telegram"
                          : ""}
                  </ItemDescription>
                  {Object.keys(object(event.changes)).length ? (
                    Object.entries(object(event.changes)).map(
                      ([key, value]) => {
                        const field = fields[key]
                        if (!field) return null
                        const change = object(value)
                        return (
                          <div key={key}>
                            {field[0]} · {field[1](change.before)} →{" "}
                            {field[1](change.after)}
                          </div>
                        )
                      }
                    )
                  ) : (
                    <div>{clientHistoryMessage(event)}</div>
                  )}
                </ItemContent>
              </Item>
            ))}
          </ItemGroup>
        </div>
      )}
    </Resource>
  )
}

type SelectedClient = { id: string; name: string }

function bulkClientAccess(tools: PageTools, clients: SelectedClient[]) {
  tools.show({
    title: tr("Изменить доступ выбранных клиентов"),
    description: tr(
      "Выбрано клиентов на шлюзе «{0}» — {1}.",
      tools.gatewayName,
      clients.length
    ),
    action: tr("Предпросмотр"),
    fields: [
      {
        key: "days",
        label: tr("Продлить доступ на (дней)"),
        help: tr("Если срок уже истёк, дни отсчитываются с текущего момента."),
        type: "number",
        min: 1,
        max: 3650,
        optional: true,
      },
      {
        key: "gib",
        label: tr("Увеличить квоту на (ГиБ)"),
        type: "number",
        min: 1,
        max: 1000000,
        optional: true,
      },
      {
        key: "access",
        label: tr("Доступ"),
        type: "select",
        options: [
          { value: "keep", label: tr("Оставить как есть") },
          { value: "enable", label: tr("Включить") },
          { value: "disable", label: tr("Отключить") },
        ],
      },
    ],
    values: { access: "keep" },
    submit: async ({ days, gib, access }) => {
      const addDays = num(days) ?? 0
      const addGiB = num(gib) ?? 0
      if (
        !Number.isInteger(addDays) ||
        !Number.isInteger(addGiB) ||
        (!addDays && !addGiB && access !== "enable" && access !== "disable")
      ) {
        throw new Error(tr("Укажите изменение доступа, срока или квоты."))
      }
      const now = Math.floor(Date.now() / 1000)
      const changes: {
        client: SelectedClient
        path?: string
        revision?: string
        patch?: RecordData
        label: string
      }[] = []
      for (const client of clients) {
        const path = "clients/" + segment(client.id) + "/configuration"
        try {
          const config = await request(path, tools.base)
          const revision = str(config.revision)
          if (!revision) throw new Error(tr("Конфигурация недоступна"))
          const limits = object(config.limits)
          const patch: RecordData = {}
          const limitsPatch: RecordData = {}
          const preview: string[] = []
          const expires = num(limits.expires) ?? 0
          const quota = num(limits.quota) ?? 0
          if (expires > 0 && addDays) {
            limitsPatch.expires = Math.max(expires, now) + addDays * 86400
            preview.push(tr("Доступ до {0}", expiryLabel(limitsPatch.expires)))
          }
          if (quota > 0 && addGiB) {
            limitsPatch.quota_gb = quota / 1073741824 + addGiB
            preview.push(
              tr("Квота {0}", bytes(Number(limitsPatch.quota_gb) * 1073741824))
            )
          }
          if (addDays && !expires) preview.push(tr("Доступ бессрочный"))
          if (addGiB && !quota) preview.push(tr("Квота без ограничений"))
          if (Object.keys(limitsPatch).length) patch.limits = limitsPatch
          if (
            (access === "enable" || access === "disable") &&
            config.enabled !== (access === "enable")
          ) {
            patch.enabled = access === "enable"
            preview.push(patch.enabled ? tr("Включить") : tr("Отключить"))
          }
          changes.push({
            client,
            path,
            revision,
            patch,
            label:
              preview.join(" · ") ||
              tr("Запрошенные параметры уже выставлены."),
          })
        } catch (error) {
          changes.push({ client, label: message(error) })
        }
      }
      tools.show({
        title: tr("Проверьте изменения перед сохранением"),
        description: tr(
          "Срок изменится только у клиентов с датой окончания доступа, квота — у клиентов с заданным лимитом."
        ),
        action: tr("Применить"),
        content: (
          <Details
            entries={changes.map(({ client, label }) => [client.name, label])}
          />
        ),
        submit: async () => {
          const results: [string, string][] = []
          for (const change of changes) {
            let result = change.label
            if (
              change.path &&
              change.patch &&
              Object.keys(change.patch).length
            ) {
              try {
                await request(change.path, tools.base, {
                  method: "PATCH",
                  revision: change.revision,
                  data: change.patch,
                })
                result = tr("Настройки сохранены. {0}", change.label)
              } catch (error) {
                result =
                  error instanceof ApiError && error.status === 412
                    ? tr(
                        "Настройки изменились после предпросмотра. Проверьте текущий доступ клиента."
                      )
                    : message(error)
              }
            }
            results.push([change.client.name, result])
          }
          tools.refresh()
          tools.show({
            title: tr("Результат изменений доступа"),
            content: <Details entries={results} />,
          })
        },
      })
    },
  })
}

export function ClientsPage(tools: PageTools) {
  const [query, setQuery] = useState("")
  const [status, setStatus] = useState("")
  const [cursor, setCursor] = useState("")
  const [sort, setSort] = useState("ip")
  const [expiring, setExpiring] = useState(false)
  const [selection, setSelection] = useState<{
    base: string
    clients: SelectedClient[]
  }>()
  const selected =
    selection?.base === tools.base ? (selection?.clients ?? []) : []
  const refreshInterval = 2_000
  const searching = new URLSearchParams({
    q: query,
    status,
    cursor,
    sort,
    limit: "30",
    ...(expiring ? { soon: "1" } : {}),
  }).toString()
  const catalog = useResource(
    "clients?" + searching,
    tools.base,
    tools.revision,
    refreshInterval,
    { search: query }
  )
  const detail = useResource(
    tools.id ? "clients/" + segment(tools.id) : null,
    tools.base,
    tools.revision,
    refreshInterval
  )
  const exitData = useResource("exits", tools.base, tools.revision)
  const exits = rows(exitData.data?.items)
  if (cursor && catalog.errorCode === "err.cursor_expired") {
    setCursor((current) => (current === cursor ? "" : current))
  }
  const statuses = [
    { key: "", label: tr("Все") },
    { key: "online", label: tr("В сети") },
    { key: "offline", label: tr("Не в сети") },
    { key: "disabled", label: tr("Отключённые") },
  ]
  const filtered = Boolean(query || status || expiring)
  function resetFilters() {
    setQuery("")
    setStatus("")
    setExpiring(false)
    setCursor("")
  }
  if (tools.id)
    return (
      <>
        <Button
          className="self-start"
          variant="ghost"
          onClick={() => tools.go("clients")}
        >
          <ArrowLeft data-icon="inline-start" /> {tr("Все клиенты")}
        </Button>
        <Resource source={detail} retry={tools.refresh}>
          {(data) => {
            const client: RecordData = { ...data, id: tools.id }
            const name = str(client.name) || str(client.ip) || tr("Клиент")
            const link = str(client.share_url ?? client.share)
            const choices = routeChoices(exits)
            const policy = object(client.policy)
            const assigned = str(policy.outbound, "inherit")
            const effective = client.effectiveId || client.effective
            const traffic = object(client.traffic)
            const limits = object(client.limits)
            const hasProfile = client.has_config !== false
            return (
              <div className="grid min-w-0 items-start gap-4 xl:grid-cols-[minmax(0,1fr)_16rem]">
                <div className="flex min-w-0 flex-col gap-4">
                  <Card className="min-w-0">
                    <CardHeader className="flex flex-wrap items-start justify-between gap-3">
                      <div className="min-w-0 grow">
                        <CardTitle className="flex flex-wrap items-center gap-2">
                          <h2 className="min-w-0 text-xl wrap-anywhere">
                            {name}
                          </h2>
                          <Status
                            value={
                              client.status ??
                              (client.enabled === false ? "disabled" : "")
                            }
                          />
                        </CardTitle>
                        <CardDescription className="mt-1">
                          AmneziaWG
                          {catalog.data?.simulated === true &&
                            " · " + tr("Демотрафик")}
                        </CardDescription>
                      </div>
                      <div className="flex flex-wrap items-center gap-2">
                        {hasProfile && (
                          <Button onClick={clientProfile(tools, client)}>
                            <Download data-icon="inline-start" />{" "}
                            {tr("Выдать профиль")}
                          </Button>
                        )}
                        <Button
                          variant="outline"
                          onClick={editClient(tools, client)}
                        >
                          {tr("Настроить")}
                        </Button>
                        <Actions
                          label={tr("Действия: {0}", name)}
                          items={[
                            {
                              label: tr("Удалить клиента"),
                              danger: true,
                              act: () =>
                                askDelete(
                                  {
                                    ...tools,
                                    refresh: () => {
                                      tools.refresh()
                                      tools.go("clients")
                                    },
                                  },
                                  tr(
                                    "Клиент «{0}» исчезнет из панели. VPN и ссылка на профиль перестанут работать. Настройки и история трафика сохранятся.",
                                    name
                                  ),
                                  "clients/" +
                                    segment(client.id) +
                                    "/configuration",
                                  tr("Удалить клиента?")
                                ),
                            },
                          ]}
                        />
                      </div>
                    </CardHeader>
                    <CardContent>
                      <FactGrid
                        entries={[
                          [
                            tr("VPN-адрес"),
                            <code>{str(client.ip) || "—"}</code>,
                          ],
                          ["IPv6", <code>{str(client.ipv6) || "—"}</code>],
                          [tr("Доступ до"), expiryLabel(limits.expires)],
                          [
                            tr("Последнее рукопожатие"),
                            dateTime(object(client.live).handshake),
                          ],
                        ]}
                      />
                      {str(policy.note) && (
                        <p className="mt-3 wrap-anywhere whitespace-pre-wrap text-muted-foreground">
                          {str(policy.note)}
                        </p>
                      )}
                    </CardContent>
                    <CardContent className="flex min-w-0 flex-col gap-4 border-t pt-4">
                      <CardTitle>{tr("Маршрут и трафик")}</CardTitle>
                      {exitData.error && (
                        <Notice error={exitData.error} retry={tools.refresh} />
                      )}
                      <FactGrid
                        entries={[
                          [
                            tr("Назначенный выход"),
                            outboundLabel(assigned, choices),
                          ],
                          [
                            tr("Текущий выход"),
                            outboundLabel(effective, choices),
                          ],
                          [
                            tr("За месяц"),
                            <ClientCounters traffic={traffic} />,
                          ],
                          [
                            tr("За 3 месяца"),
                            `↓ ${bytes(traffic.total_rx)} · ↑ ${bytes(traffic.total_tx)}`,
                          ],
                        ]}
                      />
                      {Boolean(num(limits.quota)) && (
                        <p className="text-sm text-muted-foreground">
                          {limits.period === "total"
                            ? tr("Квота за всё время")
                            : tr("Квота за месяц")}{" "}
                          · {bytes(limits.quota)}
                        </p>
                      )}
                      <div className="grid grid-cols-2 gap-2 max-sm:*:h-auto max-sm:*:min-h-9 max-sm:*:px-1.5 max-sm:*:whitespace-normal sm:flex sm:flex-wrap">
                        <Button
                          variant="outline"
                          onClick={assignClientExit(tools, client)}
                        >
                          {tr("Назначить выход")}
                        </Button>
                        <Button
                          variant="outline"
                          onClick={traceClient(tools, client)}
                        >
                          <Search data-icon="inline-start" />{" "}
                          {tr("Проверить маршрут")}
                        </Button>
                        <Button
                          variant="outline"
                          onClick={clientRouting(tools, client)}
                        >
                          {tr("Правила клиента")}
                        </Button>
                        <Button
                          variant="outline"
                          onClick={clientMasking(tools, client)}
                        >
                          {tr("Маскировка")}
                        </Button>
                      </div>
                    </CardContent>
                    <CardContent className="border-t pt-4">
                      <Disclosure label={tr("История клиента")}>
                        <ClientHistory tools={tools} id={str(client.id)} />
                      </Disclosure>
                    </CardContent>
                    <CardContent className="flex flex-col gap-3 border-t pt-4">
                      <CardTitle>
                        {hasProfile
                          ? tr("Ссылка на профиль")
                          : tr("Ссылка на статистику")}
                      </CardTitle>
                      <CardDescription>
                        {!hasProfile
                          ? tr(
                              "Конфигурация недоступна. По ссылке видны состояние подключения, трафик и лимиты."
                            )
                          : link
                            ? tr(
                                "Ссылка активна. Передавайте её только владельцу устройства."
                              )
                            : tr(
                                "Можно выпустить ссылку для импорта в VPN-клиент."
                              )}
                      </CardDescription>
                      {link && (
                        <Disclosure
                          key={tools.id}
                          label={tr("Показать ссылку")}
                          expandedLabel={tr("Скрыть ссылку")}
                        >
                          <TechnicalOutput>{link}</TechnicalOutput>
                        </Disclosure>
                      )}
                      <div className="flex flex-wrap items-center gap-2">
                        {link && (
                          <CopyButton
                            value={link}
                            label={tr("Копировать ссылку")}
                          />
                        )}
                        <Button
                          variant="outline"
                          onClick={clientShare(tools, client, "POST")}
                        >
                          {link
                            ? tr("Заменить ссылку")
                            : tr("Выпустить ссылку")}
                        </Button>
                        {link && (
                          <Button
                            variant="outline"
                            onClick={clientShare(tools, client, "DELETE")}
                          >
                            {tr("Отозвать ссылку")}
                          </Button>
                        )}
                      </div>
                    </CardContent>
                  </Card>
                </div>
                <Card className="hidden min-w-0 xl:flex">
                  <CardHeader>
                    <CardTitle>{tr("Клиенты шлюза")}</CardTitle>
                  </CardHeader>
                  <CardContent className="min-w-0">
                    <SearchBox
                      value={query}
                      onChange={(value) => {
                        setQuery(value)
                        setCursor("")
                      }}
                      placeholder={tr("Имя или VPN-адрес")}
                      maxLength={120}
                    />
                    {(status || expiring) && (
                      <div className="mt-2 flex flex-wrap items-center gap-1 text-xs text-muted-foreground">
                        {[
                          status &&
                            statuses.find((item) => item.key === status)?.label,
                          expiring && tr("Срок или квота"),
                        ]
                          .filter(Boolean)
                          .join(" · ")}
                        <ResetFilters onReset={resetFilters} />
                      </div>
                    )}
                    <Resource source={catalog} retry={tools.refresh}>
                      {(result) => (
                        <>
                          {rows(result.items).length ? (
                            <ItemGroup
                              role="group"
                              aria-label={tr("Клиенты шлюза")}
                              className="mt-2 max-h-96 gap-0 overflow-y-auto pe-1"
                            >
                              {rows(result.items).map((row) => {
                                const selected = row.id === client.id
                                const target = str(row.id)
                                return (
                                  <Item
                                    key={target}
                                    variant={selected ? "muted" : "default"}
                                    size="xs"
                                    asChild
                                  >
                                    <a
                                      href={"#/clients/" + segment(target)}
                                      aria-current={
                                        selected ? "page" : undefined
                                      }
                                      onClick={() =>
                                        tools.go("clients", target)
                                      }
                                    >
                                      <ItemContent className="min-w-0">
                                        <ItemTitle className="block w-auto truncate">
                                          {str(row.name) || str(row.ip)}
                                        </ItemTitle>
                                        <ItemDescription>
                                          <code>{str(row.ip)}</code>
                                        </ItemDescription>
                                      </ItemContent>
                                    </a>
                                  </Item>
                                )
                              })}
                            </ItemGroup>
                          ) : (
                            <Blank title={tr("Клиенты не найдены")} />
                          )}
                          {(Boolean(result.hasPrevious) ||
                            Boolean(result.nextCursor)) && (
                            <Pager
                              count={num(result.count ?? result.total)}
                              previous={
                                result.hasPrevious
                                  ? () => setCursor(str(result.previousCursor))
                                  : undefined
                              }
                              next={
                                result.nextCursor
                                  ? () => setCursor(str(result.nextCursor))
                                  : undefined
                              }
                            />
                          )}
                        </>
                      )}
                    </Resource>
                  </CardContent>
                </Card>
              </div>
            )
          }}
        </Resource>
      </>
    )
  const data = catalog.data ?? {}
  return (
    <DataTable
      entries={rows(data.items)}
      loading={catalog.pending}
      feedback={
        catalog.error ? (
          <Notice error={catalog.error} retry={tools.refresh} />
        ) : data.nodeStale === true ? (
          <Notice
            error={tr(
              "Шлюз не ответил. Показаны последние сохранённые данные."
            )}
            retry={tools.refresh}
          />
        ) : undefined
      }
      emptyHint={
        filtered
          ? tr("Измените запрос или сбросьте фильтры.")
          : tr("Нажмите «Добавить клиента», чтобы создать первый VPN-профиль.")
      }
      empty={
        filtered
          ? tr("Клиенты по заданным условиям не найдены")
          : tr("На шлюзе пока нет клиентов")
      }
      toolbar={
        <>
          {selected.length > 0 && (
            <>
              <Button
                variant="outline"
                onClick={() => bulkClientAccess(tools, selected)}
              >
                {tr("Изменить доступ ({0})", selected.length)}
              </Button>
              <Button variant="ghost" onClick={() => setSelection(undefined)}>
                {tr("Снять выбор")}
              </Button>
            </>
          )}
          <div className="flex w-full sm:w-auto">
            <SearchBox
              value={query}
              onChange={(value) => {
                setQuery(value)
                setCursor("")
              }}
              placeholder={tr("Имя или VPN-адрес")}
              maxLength={120}
            />
          </div>
          <DropdownMenu>
            <DropdownMenuTrigger asChild>
              <Button variant="outline" className="max-w-full">
                <SlidersHorizontal data-icon="inline-start" />
                {status || expiring
                  ? [
                      status &&
                        statuses.find((item) => item.key === status)?.label,
                      expiring && tr("Срок или квота"),
                    ]
                      .filter(Boolean)
                      .join(" · ")
                  : tr("Фильтры")}
              </Button>
            </DropdownMenuTrigger>
            <DropdownMenuContent
              align="start"
              className="w-72 max-w-[calc(100vw-2rem)]"
            >
              <DropdownMenuGroup>
                <DropdownMenuLabel>{tr("Все клиенты шлюза")}</DropdownMenuLabel>
                <DropdownMenuRadioGroup
                  value={status}
                  onValueChange={(value) => {
                    setStatus(value)
                    setCursor("")
                  }}
                >
                  {statuses.map((item) => (
                    <DropdownMenuRadioItem key={item.key} value={item.key}>
                      {item.key ? item.label : tr("Все состояния")}
                      <span className="ms-auto ps-4 text-muted-foreground tabular-nums">
                        {num(
                          item.key
                            ? object(data.statusCounts)[item.key]
                            : data.total
                        ) ?? "—"}
                      </span>
                    </DropdownMenuRadioItem>
                  ))}
                </DropdownMenuRadioGroup>
              </DropdownMenuGroup>
              <DropdownMenuSeparator />
              <DropdownMenuGroup>
                <DropdownMenuCheckboxItem
                  checked={expiring}
                  onCheckedChange={(checked) => {
                    setExpiring(checked === true)
                    setCursor("")
                  }}
                >
                  <span className="flex flex-col">
                    {tr("Срок или квота")}{" "}
                    <span className="text-xs text-muted-foreground">
                      {tr("До 3 дней или осталось ≤ 10% квоты")}
                    </span>
                  </span>
                  <span className="ms-auto ps-2 text-muted-foreground tabular-nums">
                    {num(data.soonCount) ?? "—"}
                  </span>
                </DropdownMenuCheckboxItem>
              </DropdownMenuGroup>
            </DropdownMenuContent>
          </DropdownMenu>
          <Picker
            aria-label={tr("Сортировка клиентов")}
            className="max-w-full"
            value={sort}
            onValueChange={(nextValue) => {
              setSort(nextValue)
              setCursor("")
            }}
          >
            <PickerOption value="ip">{tr("По IP")}</PickerOption>
            <PickerOption value="name">{tr("По имени")}</PickerOption>
            <PickerOption value="traffic">{tr("По трафику")}</PickerOption>
            <PickerOption value="activity">{tr("По активности")}</PickerOption>
          </Picker>
          {(status || expiring) && <ResetFilters onReset={resetFilters} />}
        </>
      }
      columns={[
        {
          label: tr("Выбор"),
          className: "w-14 text-center",
          render: (row) => {
            const id = str(row.id)
            const name =
              [str(row.name), str(row.ip)].filter(Boolean).join(" · ") || id
            const checked = selected.some((item) => item.id === id)
            return (
              <Checkbox
                className="mx-auto"
                aria-label={tr("Выбрать {0}", name)}
                checked={checked}
                disabled={!checked && selected.length >= 30}
                onCheckedChange={(value) =>
                  setSelection({
                    base: tools.base,
                    clients:
                      value === true
                        ? [...selected, { id, name }]
                        : selected.filter((item) => item.id !== id),
                  })
                }
              />
            )
          },
        },
        {
          label: tr("Клиент"),
          render: (row) => (
            <Button
              data-row-primary=""
              variant="ghost"
              size="sm"
              className="h-auto justify-start px-0 text-start whitespace-normal"
              onClick={() => tools.go("clients", str(row.id))}
            >
              <span className="flex min-w-0 flex-col gap-0.5">
                <TableText
                  value={str(row.name) || str(row.ip) || tr("Без имени")}
                />
                <code className="text-xs text-muted-foreground md:hidden">
                  {str(row.ip)}
                </code>
                <span className="min-[400px]:hidden">
                  <Status value={row.status} />
                </span>
              </span>
            </Button>
          ),
        },
        {
          label: tr("VPN-адрес"),
          className: "hidden md:table-cell",
          render: (row) => <code>{str(row.ip, "—")}</code>,
        },
        {
          label: tr("Состояние"),
          className: "hidden min-[400px]:table-cell",
          render: (row) => <Status value={row.status} />,
        },
        {
          label: tr("Выход"),
          className: "hidden lg:table-cell",
          render: (row) => (
            <TableText
              value={
                str(exits.find((exit) => exit.id === row.effectiveId)?.name) ||
                (row.effectiveId === "direct"
                  ? tr("Напрямую")
                  : str(row.effectiveId, "—"))
              }
            />
          ),
        },
        {
          label: tr("Трафик за месяц"),
          className: "hidden lg:table-cell",
          render: (row) => <ClientCounters traffic={object(row.traffic)} />,
        },
        {
          label: tr("Профиль"),
          className: "hidden sm:table-cell",
          render: (row) =>
            row.hasProfile === false ? (
              "—"
            ) : (
              <Button
                size="sm"
                variant="ghost"
                onClick={clientProfile(tools, row)}
              >
                <Download data-icon="inline-start" /> {tr("Профиль")}
              </Button>
            ),
        },
      ]}
      actions={(row) => [
        ...(row.hasProfile === false
          ? []
          : [{ label: tr("Профиль"), act: clientProfile(tools, row) }]),
        { label: tr("Настроить"), act: editClient(tools, row) },
        { label: tr("Назначить выход"), act: assignClientExit(tools, row) },
        { label: tr("Правила клиента"), act: clientRouting(tools, row) },
        { label: tr("Маскировка"), act: clientMasking(tools, row) },
        {
          label: tr("Удалить"),
          danger: true,
          act: () =>
            askDelete(
              tools,
              tr(
                "Клиент «{0}» исчезнет из панели. VPN и ссылка на профиль перестанут работать. Настройки и история трафика сохранятся.",
                str(row.name)
              ),
              "clients/" + segment(row.id) + "/configuration",
              tr("Удалить клиента?")
            ),
        },
      ]}
      footer={
        catalog.data && (
          <Pager
            count={num(data.count ?? data.total)}
            previous={
              !catalog.pending && data.hasPrevious
                ? () => setCursor(str(data.previousCursor))
                : undefined
            }
            next={
              !catalog.pending && data.nextCursor
                ? () => setCursor(str(data.nextCursor))
                : undefined
            }
          />
        )
      }
    />
  )
}

const exitTypes = [
  { value: "awg", label: "AmneziaWG" },
  { value: "wireguard", label: "WireGuard" },
  { value: "warp", label: "Cloudflare WARP" },
  { value: "socks5", label: "SOCKS5" },
]

export function configureExit(
  tools: PageTools,
  row?: RecordData,
  continuation?: CreateContinuation
) {
  return asyncAction(async () => {
    const preparation = tools.prepareDialog()
    const path = row ? `exits/${segment(row.id)}/configuration` : "exits"
    const current = row
      ? await request(path, tools.base)
      : { kind: "awg", enabled: true }
    const view = continuation ? {} : await request("views/routing", tools.base)
    const available = rows(view.upstreams)
    const lists = rows(view.lists)
    const availableSources = rows(object(view.addrs).out)
    const assigned = rows(object(view.routing).rules)
      .filter((rule) => rule.outbound === row?.id && rule.enabled !== false)
      .flatMap((rule) => (Array.isArray(rule.lists) ? rule.lists : []))
    const listOptions = (domains: boolean) =>
      lists
        .filter((list) => (list.kind === "domains") === domains)
        .map((list) => ({
          value: str(list.id),
          label: str(list.name) || str(list.id),
        }))
    const savedExit = object(current)
    const ownList = lists.find((list) => list.id === savedExit.own_list)
    const usesDomains = assigned.includes(savedExit.own_list)
    const existingDomains =
      usesDomains && ownList
        ? await request(
            "routing/lists/" + segment(ownList.id) + "/configuration",
            tools.base
          )
        : {}
    const previousRouting = {
      default: savedExit.default === true,
      domains: str(existingDomains.source),
      domain_lists: listOptions(true)
        .filter(
          (option) =>
            option.value !== savedExit.own_list &&
            assigned.includes(option.value)
        )
        .map((option) => option.value),
      net_lists: listOptions(false)
        .filter((option) => assigned.includes(option.value))
        .map((option) => option.value),
    }
    const routeTargets = [
      { value: "block", label: tr("Блокировать") },
      { value: "direct", label: tr("Напрямую") },
      ...available
        .filter((exit) => exit.id !== row?.id)
        .map((exit) => ({
          value: str(exit.id),
          label: str(exit.name, str(exit.id)),
        })),
    ]
    const spec: DialogSpec = {
      title: row ? tr("Настроить выход") : tr("Добавить выход"),
      onCancel: continuation?.onCancel,
      description: continuation
        ? tr("Сохранённый выход будет выбран в черновике правила.")
        : row
          ? str(row.name)
          : tr(
              "Шлюз «{0}» · AmneziaWG, WireGuard, Cloudflare WARP или SOCKS5",
              tools.gatewayName
            ),
      values: {
        ...current,
        ...previousRouting,
        fallback: str(savedExit.fallback) || "block",
        quota_action: str(savedExit.quota_action, "notify"),
        quota_gb: num(savedExit.quota) ? num(savedExit.quota)! / 1024 ** 3 : "",
        bind: str(savedExit.bind),
        quic: savedExit.quic !== false,
      },
      fields: [
        { ...nameField, section: tr("Подключение") },
        ...(!row
          ? [
              {
                key: "kind",
                section: tr("Подключение"),
                label: tr("Протокол"),
                type: "select" as const,
                options: exitTypes,
              },
            ]
          : []),
        {
          key: "warp_tos",
          section: tr("Подключение"),
          label: tr("Принимаю условия использования Cloudflare WARP"),
          type: "checkbox",
          required: true,
          visibleWhen: (values) => !row && values.kind === "warp",
          help: (
            <>
              {tr(
                "При сохранении шлюз зарегистрирует устройство в Cloudflare и создаст выход WireGuard."
              )}{" "}
              <a
                className="underline"
                href="https://www.cloudflare.com/application/terms/"
                target="_blank"
                rel="noreferrer"
              >
                {tr("Условия использования")}
              </a>
            </>
          ),
        },
        {
          visibleWhen: (values) => values.kind !== "warp",
          key: "config",
          section: tr("Подключение"),
          label: row ? tr("Новая конфигурация") : tr("Конфигурация"),
          type: "textarea",
          optional: true,
          help: row
            ? tr(
                "Вставьте содержимое .conf или адрес socks5://хост:порт. Пустое поле сохраняет текущую конфигурацию."
              )
            : tr("Вставьте содержимое .conf или адрес socks5://хост:порт."),
        },
        {
          key: "config_file",
          visibleWhen: (values) => values.kind !== "warp",
          section: tr("Подключение"),
          label: tr("Или загрузить конфигурацию"),
          type: "file",
          accept: ".conf,.txt,.vpn,text/plain",
        },
        { ...enabledField, section: tr("Подключение") },
        {
          key: "fallback",
          section: tr("Сетевой путь"),
          label: tr("Резервный выход"),
          type: "select",
          options: routeTargets,
        },
        {
          key: "bind",
          section: tr("Сетевой путь"),
          label: tr("Исходящий адрес"),
          type: "select",
          options: [
            { value: "", label: tr("По настройкам шлюза") },
            { value: "system", label: tr("Системный маршрут") },
            ...availableSources.map((source) => ({
              value: str(source.ip),
              label: str(source.ip),
            })),
          ],
        },
        {
          ...optionalLimit("quota_gb", tr("Квота за месяц, ГиБ")),
          section: tr("Квоты и скорость"),
        },
        {
          key: "quota_action",
          section: tr("Квоты и скорость"),
          label: tr("Действие при исчерпании квоты"),
          type: "select",
          options: [
            { value: "notify", label: tr("Уведомить") },
            ...routeTargets,
          ],
        },
        {
          ...optionalLimit("rate_down", tr("Приём, Мбит/с")),
          section: tr("Квоты и скорость"),
        },
        {
          ...optionalLimit("rate_up", tr("Передача, Мбит/с")),
          section: tr("Квоты и скорость"),
        },
        {
          ...optionalLimit("link_rx_mbps", tr("Канал приёма, Мбит/с")),
          section: tr("Квоты и скорость"),
        },
        {
          ...optionalLimit("link_tx_mbps", tr("Канал передачи, Мбит/с")),
          section: tr("Квоты и скорость"),
        },
        {
          key: "quic",
          visibleWhen: (values) => values.kind === "socks5",
          section: tr("Сетевой путь"),
          label: tr("Разрешить QUIC через SOCKS5"),
          type: "switch",
        },
        {
          key: "default",
          section: tr("Маршрутизация"),
          label: tr("Выход по умолчанию"),
          type: "checkbox",
        },
        {
          key: "domains",
          section: tr("Маршрутизация"),
          label: tr("Домены выхода"),
          type: "textarea",
        },
        {
          key: "domain_lists",
          section: tr("Маршрутизация"),
          label: tr("Доменные списки"),
          type: "multiple",
          options: listOptions(true).filter(
            (option) => option.value !== savedExit.own_list
          ),
        },
        {
          key: "net_lists",
          section: tr("Маршрутизация"),
          label: tr("Списки IP и сетей"),
          type: "multiple",
          options: listOptions(false),
        },
      ],
      action: row ? tr("Сохранить") : tr("Добавить выход"),
      submit: async ({
        default: useByDefault,
        domains,
        domain_lists,
        net_lists,
        config_file,
        quic,
        ...values
      }) => {
        if (config_file instanceof File && config_file.size) {
          if (config_file.size > 4 * 1024 * 1024)
            throw new Error(tr("Файл конфигурации слишком большой."))
          values.config = (await config_file.text()).trim()
        }
        if (!row && values.kind !== "warp" && !values.config)
          throw new Error(tr("Вставьте или загрузите конфигурацию."))
        const kind = str(values.kind ?? savedExit.kind)
        if (kind === "socks5") {
          values.quic = quic
          const text = str(values.config).trim()
          if (text && !text.includes("://") && !/\s/.test(text))
            values.config = "socks5://" + text
        }
        const routing = {
          default: useByDefault,
          domains,
          domain_lists,
          net_lists,
        }
        if (
          !continuation &&
          JSON.stringify(routing) !== JSON.stringify(previousRouting)
        )
          values.routing = routing
        // The channel fields accept an empty string to clear a stored capacity.
        if (!continuation) {
          values.link_rx_mbps ??= ""
          values.link_tx_mbps ??= ""
        }
        const saved = await write(
          tools,
          path,
          row ? "PATCH" : "POST",
          values,
          str(savedExit.revision),
          row ? tr("Выход сохранён") : tr("Выход создан")
        )
        continuation?.onCreated({ id: saved.id, name: values.name })
      },
    }
    if (continuation)
      spec.fields = spec.fields?.filter(
        (field) => field.section === tr("Подключение")
      )
    if (!preparation.aborted) tools.show(spec)
  })
}

function removeExit(tools: PageTools, row: RecordData) {
  return asyncAction(async () => {
    const id = segment(row.id)
    const path = `exits/${id}/replacements`
    const state = await request(path, tools.base)
    const references = Array.isArray(state.references)
      ? state.references.map(String)
      : []
    if (!references.length) {
      askDelete(
        tools,
        str(row.name),
        `exits/${id}/configuration`,
        tr("Удалить выход?")
      )
      return
    }
    const available = rows((await request("exits", tools.base)).items)
    tools.show({
      title: tr("Заменить и удалить выход"),
      description: str(row.name),
      content: (
        <div className="flex flex-col gap-2 text-sm">
          <p>{tr("Замена будет применена к этим настройкам.")}</p>
          <ul className="list-disc ps-5 wrap-anywhere">
            {references.map((reference, index) => (
              <li key={index}>{reference}</li>
            ))}
          </ul>
        </div>
      ),
      fields: [
        {
          key: "replacementId",
          label: tr("Новый выход"),
          type: "select",
          required: true,
          options: [
            { value: "", label: tr("Выберите замену") },
            { value: "direct", label: tr("Напрямую") },
            { value: "block", label: tr("Блокировать") },
            ...available
              .filter((exit) => exit.id !== row.id)
              .map((exit) => ({
                value: str(exit.id),
                label: str(exit.name, str(exit.id)),
              })),
          ],
        },
      ],
      action: tr("Заменить и удалить"),
      danger: true,
      submit: async (values) => {
        await write(
          tools,
          path,
          "POST",
          { ...values, expectedRevision: state.revision },
          undefined,
          tr("Выход заменён и удалён")
        )
      },
    })
  })
}

function probeExit(tools: PageTools, id: string, name: string) {
  return asyncAction(async () => {
    const toastId = toast.loading(tr("Проверяется доступность выхода"), {
      id: tools.base + "/probe/" + id,
    })
    try {
      const probe = await request(
        "exits/" + segment(id) + "/probes",
        tools.base,
        { method: "POST" }
      )
      if (probe.ok === false)
        throw new ApiError(409, {
          ...probe,
          code: str(probe.code, "operation.probe_failed"),
        })
      const latency = num(probe.latency_ms ?? probe.latencyMs)
      tools.show({
        title:
          probe.simulated === true
            ? tr("Проверка выполнена в деморежиме.")
            : tr("Выход доступен"),
        description: name,
        content: (
          <>
            <Details
              entries={[
                [
                  tr("Внешний адрес"),
                  str(probe.ip ?? probe.address ?? probe.seen, "—"),
                ],
                [
                  tr("Задержка"),
                  latency === undefined ? "—" : tr("{0} мс", latency),
                ],
                [
                  "UDP",
                  probe.udp === true
                    ? tr("Доступен")
                    : probe.udp === false
                      ? tr("Недоступен")
                      : tr("Нет результата"),
                ],
              ]}
            />
            <OperationLink tools={tools} id={probe.operationId} />
          </>
        ),
      })
    } catch (error) {
      tools.show({
        title: tr("Проверка выхода"),
        description: name,
        content: (
          <>
            <Notice error={message(error)} />
            <OperationLink
              tools={tools}
              id={error instanceof ApiError ? error.operationId : undefined}
            />
          </>
        ),
      })
    } finally {
      toast.dismiss(toastId)
      tools.refresh()
    }
  })
}

function exitState(row: RecordData) {
  const state = str(row.status ?? row.state)
  return row.enabled === false || state === "off" ? "disabled" : state
}

function exitLatency(row: RecordData) {
  const ms = num(object(row.health).latency_ms ?? row.latencyMs)
  return ms === undefined ? "—" : tr("{0} мс", ms)
}

export function ExitsPage(tools: PageTools) {
  const [search, setSearch] = useState("")
  const [status, setStatus] = useState("")
  const source = useResource("exits", tools.base, tools.revision, 15_000)
  return (
    <Resource source={source} retry={tools.refresh}>
      {(data) => {
        const all = rows(data.items)
        const active = all.find((exit) => exit.id === tools.id)
        if (tools.id && !active)
          return (
            <>
              <Button
                className="self-start"
                variant="ghost"
                onClick={() => tools.go("exits")}
              >
                <ArrowLeft data-icon="inline-start" /> {tr("Все выходы")}
              </Button>
              <Blank
                title={tr("Выход не найден")}
                description={tr(
                  "Проверьте выбранный шлюз или вернитесь к списку выходов."
                )}
              />
            </>
          )
        if (active)
          return (
            <>
              <Button
                className="self-start"
                variant="ghost"
                onClick={() => tools.go("exits")}
              >
                <ArrowLeft data-icon="inline-start" /> {tr("Все выходы")}
              </Button>
              <Card className="min-w-0">
                <CardHeader className="flex flex-wrap items-start justify-between gap-3">
                  <div className="min-w-0 grow">
                    <CardTitle className="flex flex-wrap items-center gap-2">
                      <h2 className="min-w-0 text-xl wrap-anywhere">
                        {str(active.name)}
                      </h2>
                      <Status value={exitState(active)} />
                    </CardTitle>
                    <CardDescription className="mt-1">
                      {protocol(active.kind)}
                    </CardDescription>
                  </div>
                  <div className="flex flex-wrap items-center gap-2 max-sm:grid max-sm:w-full max-sm:grid-cols-[1fr_auto]">
                    <Button
                      variant="outline"
                      className="max-sm:col-span-2"
                      onClick={probeExit(
                        tools,
                        str(active.id),
                        str(active.name)
                      )}
                    >
                      {tr("Проверить доступность")}
                    </Button>
                    <Button onClick={configureExit(tools, active)}>
                      {tr("Настроить")}
                    </Button>
                    <Actions
                      label={tr("Действия: {0}", str(active.name))}
                      items={[
                        {
                          label: tr("Скачать конфигурацию"),
                          act: asyncAction(async () => {
                            const result = await request(
                              "exits/" + segment(active.id) + "/tunnel",
                              tools.base
                            )
                            if (!str(result.config))
                              throw new Error(
                                tr("Конфигурация выхода отсутствует.")
                              )
                            download(
                              (str(active.name) || str(active.id)).replace(
                                /[^a-zA-Z0-9._-]/g,
                                "_"
                              ) + ".conf",
                              str(result.config)
                            )
                          }),
                        },
                        {
                          label: tr("Удалить"),
                          danger: true,
                          act: removeExit(
                            {
                              ...tools,
                              refresh: () => {
                                tools.refresh()
                                tools.go("exits")
                              },
                            },
                            active
                          ),
                        },
                      ]}
                    />
                  </div>
                </CardHeader>
                <CardContent>
                  <FactGrid
                    entries={[
                      [
                        tr("Конечная точка"),
                        <code>{str(active.endpoint, "—")}</code>,
                      ],
                      [
                        tr("Резервный выход"),
                        outboundLabel(active.fallback, routeChoices(all)),
                      ],
                      [tr("Задержка"), exitLatency(active)],
                      ...(active.address
                        ? ([
                            ["IPv4", <code>{str(active.address)}</code>],
                            [
                              "IPv6",
                              <code>{str(active.address6) || "—"}</code>,
                            ],
                          ] as [string, React.ReactNode][])
                        : []),
                    ]}
                  />
                  {Boolean(active.address && !active.address6) && (
                    <p className="mt-3 text-sm text-muted-foreground">
                      {tr(
                        "Туннель работает только по IPv4. Для IPv6 укажите выданный адрес в Address и добавьте ::/0 в AllowedIPs."
                      )}
                    </p>
                  )}
                </CardContent>
                <CardContent className="flex flex-col gap-3 border-t pt-4">
                  <div className="flex flex-wrap items-center justify-between gap-2">
                    <CardTitle>{tr("Трафик за месяц")}</CardTitle>
                    <Button
                      size="sm"
                      variant="ghost"
                      onClick={() => tools.go("traffic", str(active.id))}
                    >
                      {tr("К трафику")} <ArrowRight data-icon="inline-end" />
                    </Button>
                  </div>
                  <FactGrid
                    entries={[
                      [
                        tr("Лимит"),
                        num(active.quota)
                          ? bytes(active.quota)
                          : tr("Без ограничения"),
                      ],
                      [
                        tr("Получено"),
                        bytes(
                          object(active.traffic).month_rx ??
                            object(active.traffic).month_in
                        ),
                      ],
                      [
                        tr("Передано"),
                        bytes(
                          object(active.traffic).month_tx ??
                            object(active.traffic).month_out
                        ),
                      ],
                    ]}
                  />
                </CardContent>
              </Card>
              <TrafficCard
                base={tools.base}
                exit={str(active.id)}
                revision={tools.revision}
                title={tr("История выхода")}
              />
            </>
          )
        const filtered = Boolean(status || search)
        const term = search.trim().toLowerCase()
        const entries = all.filter(
          (row) =>
            (!status || exitState(row) === status) &&
            [row.name, row.kind, protocol(row.kind), row.endpoint].some(
              (value) => str(value).toLowerCase().includes(term)
            )
        )
        return (
          <DataTable
            entries={entries}
            results={{ total: all.length, filtered }}
            pageKey={JSON.stringify([search, status])}
            emptyHint={
              filtered
                ? tr("Измените запрос или сбросьте фильтры.")
                : tr(
                    "Добавьте WireGuard, Cloudflare WARP, AmneziaWG или SOCKS5."
                  )
            }
            empty={
              filtered ? tr("Выходы не найдены") : tr("Нет настроенных выходов")
            }
            toolbar={
              <>
                <SearchBox
                  value={search}
                  onChange={setSearch}
                  placeholder={tr("Поиск выхода")}
                />
                <Picker
                  aria-label={tr("Состояние выхода")}
                  value={status}
                  onValueChange={setStatus}
                >
                  <PickerOption value="">{tr("Все состояния")}</PickerOption>
                  <PickerOption value="up">{tr("Доступен")}</PickerOption>
                  <PickerOption value="error">{tr("Ошибка")}</PickerOption>
                  <PickerOption value="stale">{tr("Устарел")}</PickerOption>
                  <PickerOption value="connecting">
                    {tr("Подключается")}
                  </PickerOption>
                  <PickerOption value="disabled">{tr("Отключён")}</PickerOption>
                </Picker>
                {status && (
                  <ResetFilters
                    onReset={() => {
                      setStatus("")
                      setSearch("")
                    }}
                  />
                )}
              </>
            }
            columns={[
              {
                label: tr("Выход"),
                render: (row) => (
                  <Button
                    data-row-primary=""
                    variant="ghost"
                    size="sm"
                    className="h-auto justify-start px-0 text-start whitespace-normal"
                    onClick={() => tools.go("exits", str(row.id))}
                  >
                    <span className="flex min-w-0 flex-col gap-0.5">
                      <TableText value={str(row.name, str(row.id))} />
                      <span className="text-xs text-muted-foreground md:hidden">
                        {protocol(row.kind)}
                      </span>
                    </span>
                  </Button>
                ),
              },
              {
                label: tr("Протокол"),
                className: "hidden md:table-cell",
                render: (row) => protocol(row.kind),
              },
              {
                label: tr("Конечная точка"),
                className: "hidden lg:table-cell",
                render: (row) => <code>{str(row.endpoint, "—")}</code>,
              },
              {
                label: tr("Состояние"),
                render: (row) => <Status value={exitState(row)} />,
              },
              {
                label: tr("Задержка"),
                className: "hidden sm:table-cell",
                render: exitLatency,
              },
            ]}
            actions={(row) => [
              {
                label: tr("Открыть"),
                act: () => tools.go("exits", str(row.id)),
              },
              {
                label: tr("Трафик"),
                act: () => tools.go("traffic", str(row.id)),
              },
              {
                label: tr("Проверить доступность"),
                act: probeExit(tools, str(row.id), str(row.name)),
              },
              { label: tr("Настроить"), act: configureExit(tools, row) },
              {
                label: tr("Удалить"),
                danger: true,
                act: removeExit(tools, row),
              },
            ]}
          />
        )
      }}
    </Resource>
  )
}

function rootTools(tools: PageTools): PageTools {
  return { ...tools, base: sessionBase }
}

export function inviteNode(tools: PageTools) {
  return asyncAction(async () => {
    const preparation = tools.prepareDialog()
    const preview = await request("cluster/invitations/preview", sessionBase)
    if (preparation.aborted) return
    const warning =
      preview.warning === "http"
        ? tr(
            "При установке потребуется доступный шлюзу HTTPS-адрес панели. Ссылку можно создать сейчас."
          )
        : preview.warning === "loopback"
          ? tr(
              "Этот адрес ведёт на сам шлюз. Для подключения нужен доступ к панели через локальный туннель."
            )
          : preview.warning === "private"
            ? tr(
                "Внутренний адрес. Убедитесь, что новый шлюз видит панель по этому адресу."
              )
            : ""
    tools.show({
      title: tr("Пригласить шлюз"),
      description: tr(
        "Создайте одноразовую ссылку для установки Netaro на новом сервере."
      ),
      content: warning && (
        <Alert>
          <TriangleAlert />
          <AlertTitle>{str(preview.origin)}</AlertTitle>
          <AlertDescription>{warning}</AlertDescription>
        </Alert>
      ),
      action: tr("Создать приглашение"),
      fields: [nameField],
      submit: async (values) => {
        const result = await request("cluster/invitations", sessionBase, {
          method: "POST",
          data: { name: values.name, linkOnly: true },
        })
        const link = str(result.invitationLink)
        if (!link) throw new Error(tr("Не удалось завершить действие."))
        tools.refresh()
        return {
          content: (
            <Field>
              <FieldLabel htmlFor="gateway-invitation">
                {tr("Ссылка для установки")}
              </FieldLabel>
              <Input
                id="gateway-invitation"
                autoFocus
                readOnly
                value={link}
                onFocus={(event) => event.currentTarget.select()}
              />
              <FieldDescription>
                {tr(
                  "На новом сервере запустите sudo bash install.sh и вставьте ссылку при первом запросе. Ссылка действует {0} мин. и только один раз.",
                  Math.floor(Number(result.expiresIn) / 60)
                )}
              </FieldDescription>
            </Field>
          ),
          footerActions: (
            <CopyButton primary value={link} label={tr("Скопировать ссылку")} />
          ),
        }
      },
    })
  })()
}

function MonitoringTokens({ tools }: { tools: PageTools }) {
  const tokens = useResource(
    "cluster/monitoring-tokens",
    sessionBase,
    tools.revision
  )
  return (
    <Resource source={tokens} retry={tools.refresh}>
      {(data) => (
        <div className="space-y-4">
          <p className="text-sm">
            {tr(
              "Токены дают доступ к состоянию шлюзов и их месячному трафику."
            )}
          </p>
          <a
            className="underline"
            href="/api/v1/openapi.json"
            target="_blank"
            rel="noreferrer"
          >
            OpenAPI
          </a>
          <ItemGroup>
            {rows(data.items).map((token) => (
              <Item
                role="listitem"
                size="xs"
                variant="outline"
                key={str(token.id)}
              >
                <ItemContent className="min-w-0 wrap-anywhere">
                  <ItemTitle className="line-clamp-none max-w-full">
                    {str(token.name)}
                  </ItemTitle>
                  <ItemDescription>{dateTime(token.expiresAt)}</ItemDescription>
                </ItemContent>
                <Button
                  size="sm"
                  variant="outline"
                  onClick={() =>
                    tools.show({
                      title: tr("Отозвать токен мониторинга?"),
                      description: str(token.name),
                      action: tr("Отозвать"),
                      danger: true,
                      submit: async () => {
                        await request(
                          "cluster/monitoring-tokens/" + segment(token.id),
                          sessionBase,
                          { method: "DELETE" }
                        )
                        tools.refresh()
                      },
                    })
                  }
                >
                  {tr("Отозвать")}
                </Button>
              </Item>
            ))}
          </ItemGroup>
          <Button
            onClick={() =>
              tools.show({
                title: tr("Выпустить токен мониторинга"),
                action: tr("Выпустить"),
                fields: [
                  nameField,
                  {
                    key: "days",
                    label: tr("Срок в днях"),
                    type: "number",
                    min: 1,
                    max: 90,
                    required: true,
                  },
                ],
                values: { days: 30 },
                submit: async (values) => {
                  const created = await request(
                    "cluster/monitoring-tokens",
                    sessionBase,
                    {
                      method: "POST",
                      data: { name: str(values.name), days: num(values.days) },
                    }
                  )
                  tools.refresh()
                  tools.show({
                    title: tr("Токен мониторинга выпущен"),
                    description: tr(
                      "Скопируйте токен сейчас. Он показывается один раз."
                    ),
                    content: (
                      <CopyButton
                        value={str(created.token)}
                        label={tr("Копировать токен")}
                      />
                    ),
                  })
                },
              })
            }
          >
            {tr("Выпустить токен")}
          </Button>
        </div>
      )}
    </Resource>
  )
}

function previewNodeTemplate(tools: PageTools) {
  const gateways = tools.routers.map((node) => ({
    value: str(node.id),
    label: str(node.name, str(node.id)),
  }))
  tools.show({
    title: tr("Сравнить шаблон шлюза"),
    description: tr(
      "Предпросмотр использует последние конфигурации, полученные мастером."
    ),
    action: tr("Сравнить"),
    fields: [
      {
        key: "source",
        label: tr("Шлюз-источник"),
        type: "select",
        required: true,
        options: gateways,
      },
      {
        key: "target",
        label: tr("Целевой шлюз"),
        type: "select",
        required: true,
        options: gateways,
      },
    ],
    values: { source: gateways[0]?.value, target: gateways[1]?.value },
    submit: async ({ source, target }) => {
      if (source === target) throw new Error(tr("Выберите два разных шлюза."))
      const preview = await request(
        "cluster/nodes/" +
          segment(target) +
          "/template-preview?" +
          new URLSearchParams({ source: str(source) }),
        sessionBase
      )
      const missing = Array.isArray(preview.missingExits)
        ? preview.missingExits.map(String)
        : []
      tools.show({
        title: tr("Предпросмотр шаблона шлюза"),
        description: `${str(preview.source)} → ${str(preview.target)}`,
        content: (
          <Details
            entries={[
              [
                tr("Списки на источнике и цели"),
                `${num(preview.sourceLists)} / ${num(preview.targetLists)}`,
              ],
              [
                tr("Правила на источнике и цели"),
                `${num(preview.sourceRules)} / ${num(preview.targetRules)}`,
              ],
              [tr("Добавлено"), num(preview.listsAdded) ?? 0],
              [tr("Изменено"), num(preview.listsChanged) ?? 0],
              [tr("Удалено"), num(preview.listsRemoved) ?? 0],
              [
                tr("Политика"),
                preview.policyChanged === true
                  ? tr("Настройки различаются")
                  : tr("Без изменений"),
              ],
              [
                tr("Выходы, требующие настройки на цели"),
                missing.join(", ") || "—",
              ],
            ]}
          />
        ),
      })
    },
  })
}

export function NodesPage(
  tools: PageTools & { chooseNode: (id: string) => void; clustered: boolean }
) {
  const [query, setQuery] = useState("")
  const review = useResource(
    tools.clustered ? "cluster/nodes?review=1" : null,
    sessionBase,
    tools.revision,
    30000
  )
  const byId = new Map(rows(review.data?.nodes).map((node) => [node.id, node]))
  if (!tools.ready) return <Loading />
  return (
    <DataTable
      feedback={
        review.error && <Notice error={review.error} retry={tools.refresh} />
      }
      entries={tools.routers.filter((row) =>
        [
          row.name,
          row.id,
          object(row.shape).interface,
          object(row.shape).address,
        ].some((value) =>
          str(value).toLowerCase().includes(query.trim().toLowerCase())
        )
      )}
      pageKey={query}
      toolbar={
        <>
          <SearchBox
            value={query}
            onChange={setQuery}
            placeholder={tr("Поиск шлюза")}
          />
          {tools.clustered && (
            <>
              <Button
                variant="outline"
                onClick={() =>
                  tools.show({
                    title: tr("Токены мониторинга"),
                    content: <MonitoringTokens tools={tools} />,
                  })
                }
              >
                {tr("Токены мониторинга")}
              </Button>
              {tools.routers.length > 1 && (
                <Button
                  variant="outline"
                  onClick={() => previewNodeTemplate(tools)}
                >
                  {tr("Сравнить шаблон шлюза")}
                </Button>
              )}
            </>
          )}
        </>
      }
      empty={query ? tr("Шлюзы не найдены") : tr("Шлюзов пока нет")}
      emptyHint={
        query
          ? tr("Проверьте имя, адрес или интерфейс.")
          : tools.clustered
            ? tr("Пригласите шлюз, чтобы подключить его к кластеру.")
            : undefined
      }
      columns={[
        {
          label: tr("Шлюз"),
          render: (row) => (
            <Button
              data-row-primary=""
              variant="ghost"
              size="sm"
              className="h-auto justify-start px-0 text-start whitespace-normal"
              onClick={() => {
                tools.chooseNode(str(row.id))
                tools.go("server")
              }}
            >
              <span className="flex min-w-0 flex-col gap-0.5">
                <TableText value={str(row.name, str(row.id))} />
                <code className="text-xs text-muted-foreground md:hidden">
                  {str(object(row.shape).interface)}
                </code>
              </span>
            </Button>
          ),
        },
        {
          label: tr("Интерфейс"),
          className: "hidden md:table-cell",
          render: (row) => (
            <div className="flex flex-col gap-1">
              <code>{str(object(row.shape).interface, "—")}</code>
              {str(object(row.shape).address) && (
                <code className="text-xs text-muted-foreground">
                  {str(object(row.shape).address)}
                </code>
              )}
            </div>
          ),
        },
        {
          label: tr("Состояние"),
          render: (row) => {
            const reviewNode = byId.get(row.id)
            return (
              <div className="flex flex-col items-start gap-1">
                <Status
                  value={
                    row.stale
                      ? "stale"
                      : row.online === true
                        ? "online"
                        : row.online === false
                          ? "offline"
                          : ""
                  }
                />
                {reviewNode?.conflict === true && <Status value="conflict" />}
                {rows(reviewNode?.issues).map((issue, index) => (
                  <Hint key={str(issue.id)} text={str(issue.id)}>
                    <Button
                      variant="link"
                      size="sm"
                      className="h-auto px-0"

                      onClick={() => {
                        tools.chooseNode(str(row.id))
                        tools.go("events", "operations/" + str(issue.id))
                      }}
                    >
                      {issue.failed
                        ? tr("Ошибка операции")
                        : tr("Ожидает применения")}{" "}
                      · {index + 1}
                    </Button>
                  </Hint>
                ))}
              </div>
            )
          },
        },
        {
          label: tr("Клиенты"),
          className: "hidden sm:table-cell",
          render: (row) => {
            const runtime = object(row.runtime)
            const online =
              runtime.clientsObserved === true &&
              !row.stale &&
              row.online !== false
                ? num(runtime.clientsOnline)
                : undefined
            const total = num(object(row.shape).clientCount)
            const count =
              online !== undefined
                ? tr("{0} в сети из {1}", online, total ?? "—")
                : (total ?? tr("Клиенты"))
            return (
              <Button
                size="sm"
                variant="link"
                className="px-0 tabular-nums"
                aria-label={tr(
                  "{0} · Клиенты шлюза {1}",
                  count,
                  str(row.name, str(row.id))
                )}
                onClick={() => {
                  tools.chooseNode(str(row.id))
                  tools.go("clients")
                }}
              >
                {count} <ArrowRight data-icon="inline-end" />
              </Button>
            )
          },
        },
        {
          label: tr("Трафик за месяц"),
          className: "hidden lg:table-cell",
          render: (row) =>
            bytes(row.monthBytes ?? object(row.runtime).monthBytes),
        },
      ]}
      actions={(row) => [
        {
          label: tr("Открыть сервер"),
          act: () => {
            tools.chooseNode(str(row.id))
            tools.go("server")
          },
        },
        {
          label: tr("Клиенты шлюза"),
          act: () => {
            tools.chooseNode(str(row.id))
            tools.go("clients")
          },
        },
        {
          label: tr("Диагностика шлюза"),
          act: () => {
            tools.chooseNode(str(row.id))
            tools.go("settings", "diagnostics")
          },
        },
        ...(tools.clustered
          ? [
              {
                label: tr("Сверить конфигурацию"),
                act: () =>
                  tools.show({
                    title: tr("Сверить конфигурацию"),
                    description: str(row.name),
                    fields: [
                      {
                        key: "choice",
                        type: "select",
                        label: tr("Источник конфигурации"),
                        options: [
                          {
                            value: "master",
                            label: tr("Применить конфигурацию мастера"),
                          },
                          {
                            value: "node",
                            label: tr("Принять конфигурацию узла"),
                          },
                        ],
                      },
                    ],
                    values: { choice: "master" },
                    submit: async (values) => {
                      await write(
                        rootTools(tools),
                        `cluster/nodes/${segment(row.id)}/reconciliations`,
                        "POST",
                        values
                      )
                    },
                  }),
              },
              ...(byId.has(row.id) && !byId.get(row.id)?.local
                ? [
                    {
                      label: tr("Отозвать доступ"),
                      danger: true,
                      act: () =>
                        tools.show({
                          title: tr("Отозвать доступ шлюза?"),
                          description: str(row.name),
                          danger: true,
                          action: tr("Отозвать"),
                          submit: async () => {
                            await write(
                              rootTools(tools),
                              `cluster/nodes/${segment(row.id)}`,
                              "DELETE",
                              undefined,
                              undefined,
                              tr("Доступ отозван")
                            )
                          },
                        }),
                    },
                  ]
                : []),
            ]
          : []),
      ]}
    />
  )
}

export function TrafficPage(tools: PageTools) {
  const exits = useResource("exits", tools.base, tools.revision, 15_000)
  const selected = tools.id || "direct"
  const selectExit = (value: string) => {
    if (value) tools.go("traffic", value === "direct" ? undefined : value)
  }
  return (
    <Resource source={exits} retry={tools.refresh}>
      {(data) => {
        const catalog = rows(data.items)
        const active = catalog.find((row) => row.id === selected)
        const available = selected === "direct" || Boolean(active)
        const options = [
          { id: "direct", name: tr("Напрямую") },
          ...catalog
            .filter((row) => row.id !== "direct")
            .map((row) => ({
              id: str(row.id),
              name: str(row.name, str(row.id)),
            })),
        ]
        return (
          <>
            <div className="flex flex-wrap items-center gap-2">
              {available &&
              options.length <= 7 &&
              options.every((option) => option.name.length <= 24) ? (
                <ToggleGroup
                  type="single"
                  variant="outline"
                  aria-label={tr("Выход")}
                  value={selected}
                  onValueChange={selectExit}
                  className="max-w-full flex-wrap"
                >
                  {options.map((option) => (
                    <ToggleGroupItem
                      key={option.id}
                      value={option.id}
                      className="max-w-full"
                    >
                      <span className="truncate">{option.name}</span>
                    </ToggleGroupItem>
                  ))}
                </ToggleGroup>
              ) : (
                <Picker
                  aria-label={tr("Выход")}
                  className="max-w-full"
                  value={selected}
                  onValueChange={selectExit}
                >
                  {!available && (
                    <PickerOption value={selected}>
                      {tr("Выход недоступен")}
                    </PickerOption>
                  )}
                  {options.map((option) => (
                    <PickerOption key={option.id} value={option.id}>
                      {option.name}
                    </PickerOption>
                  ))}
                </Picker>
              )}
              {active && (
                <>
                  <Status value={exitState(active)} />
                  <Button
                    variant="ghost"
                    size="sm"
                    onClick={() => tools.go("exits", selected)}
                  >
                    {tr("К выходу")} <ArrowRight data-icon="inline-end" />
                  </Button>
                </>
              )}
              <Button
                className="sm:ms-auto"
                variant="outline"
                disabled={!available}
                onClick={probeExit(
                  tools,
                  selected,
                  selected === "direct"
                    ? tr("Прямое соединение")
                    : str(active?.name)
                )}
              >
                {tr("Проверить доступность")}
              </Button>
            </div>
            {available ? (
              <TrafficCard
                base={tools.base}
                revision={tools.revision}
                exit={selected}
                title={tr("История трафика")}
              />
            ) : (
              <Notice
                error={tr(
                  "Этот выход отсутствует на шлюзе. Выберите другой выход для просмотра трафика."
                )}
              />
            )}
          </>
        )
      }}
    </Resource>
  )
}

const operationLabels: Record<string, string> = {
  "routing.apply": tr("Применение маршрутизации"),
  clients: tr("Создание клиента"),
  "clients/*/configuration": tr("Настройки клиента"),
  "clients/*/share-link": tr("Ссылка на VPN-профиль"),
  "clients/profile-revocations": tr("Отзыв VPN-профиля"),
  exits: tr("Создание выхода"),
  "exits/*/configuration": tr("Настройки выхода"),
  "exits/*/replacements": tr("Замена выхода"),
  "exits/*/probes": tr("Проверка выхода"),
  "routing/lists": tr("Создание списка"),
  "routing/lists/*/configuration": tr("Настройки списка"),
  "routing/lists/*/refreshes": tr("Обновление списка"),
  "server/configuration": tr("Настройки VPN-сервера"),
  "server/restarts": tr("Перезапуск VPN-сервера"),
  "server/engine/installations": tr("Установка движка"),
  "system/reconciliations": tr("Повторное применение правил"),
  "system/restores": tr("Восстановление резервной копии"),
  "system/updates": tr("Обновление Netaro"),
  "system/tls/renewals": tr("Обновление сертификата"),
  "system/notifications/telegram/backups": tr("Отправка копии в Telegram"),
}

function operationTitle(row: RecordData) {
  const kind = str(row.kind)
  const resource = kind.replace(
    /^(clients|exits|routing\/lists)\/[^/]+(?=\/)/,
    "$1/*"
  )
  return operationLabels[resource] ?? (kind || tr("Операция"))
}

function operationEventMessage(event: RecordData) {
  const title = str(event.command)
  if (event.kind === "client_configuration")
    return tr("Изменены настройки доступа клиента.")
  if (event.kind === "login" && event.msg === "Signed in to Netaro.")
    return tr("Вход в панель")
  if (!title) return eventMessage(event)
  const name = operationTitle({ kind: title })
  switch (event.stage) {
    case "running":
      return tr("{0} — выполнение началось.", name)
    case "succeeded":
      return tr("{0} — завершено.", name)
    case "failed":
      return event.code
        ? tr(
            "{0} — {1}",
            name,
            translate(str(event.code), object(event.params))
          )
        : tr("{0} — операция завершилась ошибкой.", name)
    case "unknown":
      return tr("{0} — шлюз не подтвердил результат.", name)
    default:
      return str(event.msg)
  }
}

function OperationDetails({
  operation,
  tools,
}: {
  operation: RecordData
  tools: PageTools
}) {
  const operationId = str(operation.panelOperationId ?? operation.operationId)
  const activity = useResource(
    operationId ? "events?" + new URLSearchParams({ operationId }) : null,
    tools.base,
    tools.revision,
    operation.state === "running" || operation.state === "queued" ? 3000 : 0
  )
  const kind = str(operation.kind)
  const [category, resource, action] = kind.split("/")
  const source =
    category === "exits" && resource && action === "probes"
      ? {
          page: resource === "direct" ? "traffic" : "exits",
          id: resource,
          label:
            resource === "direct" ? tr("Открыть трафик") : tr("Открыть выход"),
        }
      : kind === "system/restores"
        ? {
            page: "settings",
            id: "backup",
            label: tr("Открыть резервные копии"),
          }
        : kind === "routing.apply"
          ? { page: "routing", label: tr("Открыть правила") }
          : undefined
  return (
    <>
      <Details
        entries={[
          [tr("Состояние"), <Status operation value={operation.state} />],
          [tr("Команда создана"), dateTime(operation.startedAt)],
          ...(typeof operation.gatewayAccepted === "boolean"
            ? [
                [
                  tr("Подтверждение шлюза"),
                  operation.gatewayAccepted
                    ? tr("Шлюз принял команду.")
                    : tr("Мастер ждёт ответа шлюза."),
                ] as [string, string],
              ]
            : []),
          [tr("Завершение"), dateTime(operation.finishedAt)],
          ...(operation.code
            ? [
                [
                  tr("Результат"),
                  serverText(str(operation.code), object(operation.params)) ??
                    tr("Подробности результата доступны в технических данных."),
                ] as [string, string],
              ]
            : []),
          [tr("Идентификатор"), <code>{str(operation.operationId)}</code>],
        ]}
      />
      {activity.error && (
        <Notice error={activity.error} retry={tools.refresh} />
      )}
      {rows(activity.data?.items).length > 0 && (
        <div className="my-3 space-y-2">
          <h3 className="font-medium">{tr("Журнал применения")}</h3>
          <ol className="space-y-2 text-sm">
            {rows(activity.data?.items)
              .slice()
              .reverse()
              .map((entry) => (
                <li
                  key={str(entry.id)}
                  className="flex flex-wrap items-center gap-2"
                >
                  <time className="text-muted-foreground">
                    {dateTime(entry.t)}
                  </time>
                  <Status operation value={entry.stage} />{" "}
                  {operationEventMessage(entry)}
                </li>
              ))}
          </ol>
        </div>
      )}
      {source && (
        <Button
          className="my-2 self-start"
          variant="outline"
          onClick={() => tools.go(source.page, source.id)}
        >
          {source.label}
        </Button>
      )}
      <Accordion type="single" collapsible>
        <AccordionItem value="details">
          <AccordionTrigger>{tr("Технические детали")}</AccordionTrigger>
          <AccordionContent>
            <TechnicalOutput jsonResult>
              {JSON.stringify(operation, null, 2)}
            </TechnicalOutput>
          </AccordionContent>
        </AccordionItem>
      </Accordion>
    </>
  )
}

export function EventsPage(tools: PageTools) {
  const mode = tools.id.startsWith("operations") ? "operations" : "events"
  const [query, setQuery] = useState("")
  const [severity, setSeverity] = useState("")
  const [period, setPeriod] = useState("")
  const [cursors, setCursors] = useState([""])
  const incident = !tools.id.startsWith("operations") ? tools.id : ""
  const queryString = new URLSearchParams({
    q: query,
    severity,
    period,
    cursor: cursors.at(-1) ?? "",
  }).toString()
  const source = useResource(
    mode === "operations"
      ? tools.id.startsWith("operations/")
        ? "operations/" + segment(tools.id.slice(11))
        : "operations"
      : incident
        ? "incidents/" + segment(incident)
        : "events?" + queryString,
    tools.base,
    tools.revision,
    mode === "operations" || incident || cursors.length === 1 ? 20_000 : 0,
    { search: mode === "events" && !incident ? query : undefined }
  )
  const cursorExpired = source.errorCode === "err.cursor_expired"
  const data = cursorExpired ? {} : (source.data ?? {})
  const filtered =
    !incident && mode === "events" && Boolean(query || severity || period)
  const entries = (
    <DataTable
      entries={rows(data.items)}
      loading={source.pending}
      feedback={
        source.error ? (
          <Notice
            error={source.error}
            retry={cursorExpired ? () => setCursors([""]) : tools.refresh}
            retryLabel={cursorExpired ? tr("На первую страницу") : undefined}
          />
        ) : data.nodeStale === true ? (
          <Notice
            error={tr(
              "Шлюз не ответил. Показаны последние сохранённые данные."
            )}
            retry={tools.refresh}
          />
        ) : undefined
      }
      empty={
        filtered
          ? tr("События не найдены")
          : mode === "events"
            ? tr("Событий пока нет")
            : tr("Операций пока нет")
      }
      emptyHint={
        filtered ? tr("Измените запрос или сбросьте фильтры.") : undefined
      }
      toolbar={
        mode === "events" &&
        !incident && (
          <>
            <SearchBox
              value={query}
              onChange={(value) => {
                setQuery(value)
                setCursors([""])
              }}
              placeholder={tr("Поиск по сообщению")}
              maxLength={160}
            />
            <Picker
              aria-label={tr("Уровень события")}
              className="max-w-full"
              value={severity}
              onValueChange={(nextValue) => {
                setSeverity(nextValue)
                setCursors([""])
              }}
            >
              <PickerOption value="">{tr("Все уровни")}</PickerOption>
              <PickerOption value="info">{tr("Информация")}</PickerOption>
              <PickerOption value="warn">{tr("Внимание")}</PickerOption>
              <PickerOption value="error">{tr("Ошибки")}</PickerOption>
            </Picker>
            <Picker
              aria-label={tr("Период журнала")}
              className="max-w-full"
              value={period}
              onValueChange={(nextValue) => {
                setPeriod(nextValue)
                setCursors([""])
              }}
            >
              <PickerOption value="">{tr("За всё время")}</PickerOption>
              <PickerOption value="day">{tr("За сутки")}</PickerOption>
              <PickerOption value="week">{tr("За неделю")}</PickerOption>
            </Picker>
            {(severity || period) && (
              <ResetFilters
                onReset={() => {
                  setQuery("")
                  setSeverity("")
                  setPeriod("")
                  setCursors([""])
                }}
              />
            )}
          </>
        )
      }
      columns={
        mode === "events"
          ? [
              {
                label: tr("Время"),
                className: "hidden md:table-cell",
                render: (row) => <code>{dateTime(row.t)}</code>,
              },
              {
                label: tr("Событие"),
                render: (row) => (
                  <Button
                    data-row-primary=""
                    variant="link"
                    className="h-auto p-0 text-start whitespace-normal"
                    onClick={() =>
                      row.incidentId
                        ? tools.go("events", str(row.incidentId))
                        : tools.show({
                            title: tr("Событие"),
                            description: dateTime(row.t),
                            content: (
                              <>
                                <Details
                                  entries={[
                                    [
                                      tr("Сообщение"),
                                      operationEventMessage(row),
                                    ],
                                    [tr("Категория"), str(row.kind)],
                                    [tr("Объект"), str(row.entity, "—")],
                                  ]}
                                />
                                <OperationLink
                                  tools={tools}
                                  id={row.operationId ?? row.operation}
                                />
                              </>
                            ),
                          })
                    }
                  >
                    <span className="flex min-w-0 flex-col items-start gap-1">
                      <span className="text-xs text-muted-foreground md:hidden">
                        {dateTime(row.t)}
                      </span>
                      <span className="max-w-prose wrap-anywhere whitespace-normal">
                        {operationEventMessage(row)}
                      </span>
                    </span>
                  </Button>
                ),
              },
              {
                label: tr("Источник"),
                className: "hidden lg:table-cell",
                render: (row) => (
                  <TableText
                    value={
                      str(row.entity) ||
                      (row.kind === "operation"
                        ? tr("Операция")
                        : row.kind === "client_configuration"
                          ? tr("Настройки клиента")
                          : row.kind === "login"
                            ? tr("Панель")
                            : str(row.kind, "—"))
                    }
                  />
                ),
              },
              {
                label: tr("Уровень"),
                render: (row) =>
                  row.resolvedAt ? (
                    <Badge variant="secondary">
                      {row.stage === "recovered"
                        ? tr("Восстановлено")
                        : tr("Закрыто")}
                    </Badge>
                  ) : (
                    <Status value={row.level} />
                  ),
              },
            ]
          : [
              {
                label: tr("Операция"),
                render: (row) => (
                  <Button
                    data-row-primary=""
                    variant="link"
                    className="h-auto p-0 text-start whitespace-normal"
                    onClick={() =>
                      tools.go(
                        "events",
                        "operations/" + str(row.operationId ?? row.id)
                      )
                    }
                  >
                    <span className="flex min-w-0 flex-col items-start gap-1">
                      <span className="text-xs text-muted-foreground md:hidden">
                        {dateTime(row.startedAt ?? row.submittedAt)}
                      </span>
                      <span className="max-w-prose wrap-anywhere whitespace-normal">
                        {operationTitle(row)}
                      </span>
                    </span>
                  </Button>
                ),
              },
              {
                label: tr("Состояние"),
                render: (row) => <Status operation value={row.state} />,
              },
              {
                label: tr("Время"),
                className: "hidden md:table-cell",
                render: (row) => dateTime(row.startedAt ?? row.submittedAt),
              },
            ]
      }
      footer={
        mode === "events" &&
        !incident && (
          <Pager
            count={num(data.count)}
            previous={
              !source.pending && !cursorExpired && cursors.length > 1
                ? () => setCursors(cursors.slice(0, -1))
                : undefined
            }
            next={
              !source.pending && data.nextCursor
                ? () => setCursors([...cursors, str(data.nextCursor)])
                : undefined
            }
          />
        )
      }
    />
  )
  if (tools.id.startsWith("operations/"))
    return (
      <>
        <Button
          className="self-start"
          variant="ghost"
          onClick={() => tools.go("events", "operations")}
        >
          {tr("← Все операции")}
        </Button>
        <Resource source={source} retry={tools.refresh}>
          {(operation) => (
            <Card className="min-w-0 [&_[data-slot=card-content]]:flex [&_[data-slot=card-content]]:flex-col [&_[data-slot=card-content]]:gap-3">
              <CardHeader>
                <CardTitle>{operationTitle(operation)}</CardTitle>
              </CardHeader>
              <CardContent>
                <OperationDetails operation={operation} tools={tools} />
              </CardContent>
            </Card>
          )}
        </Resource>
      </>
    )
  if (incident)
    return (
      <>
        <Button
          className="self-start"
          variant="ghost"
          onClick={() => tools.go("events")}
        >
          {tr("← Все события")}
        </Button>
        <h2 className="text-lg font-semibold">{tr("История инцидента")}</h2>
        {source.data && (
          <Card data-incident-summary className="gap-0">
            <CardHeader>
              <CardTitle>
                {data.status === "recovered"
                  ? tr("Инцидент закрыт")
                  : tr("Восстановление ещё не подтверждено")}
              </CardTitle>
              <CardDescription>
                {data.status === "recovered"
                  ? tr(
                      "Восстановление подтверждено {0}.",
                      dateTime(data.resolvedAt)
                    )
                  : tr(
                      "Последнее событие не содержит подтверждения восстановления."
                    )}
              </CardDescription>
            </CardHeader>
          </Card>
        )}
        {entries}
      </>
    )
  return (
    <PageSections
      tools={tools}
      page="events"
      label={tr("Журнал")}
      sections={[
        ["events", tr("События")],
        ["operations", tr("Операции")],
      ]}
    >
      {() => entries}
    </PageSections>
  )
}

export function outboundLabel(
  value: unknown,
  options: ReturnType<typeof routeChoices>
) {
  const id = str(value)
  if (id === "inherit") return tr("По политике шлюза")
  if (id === "system") return tr("Напрямую")
  if (typeof value === "number" && value > 0) return tr("Туннель №{0}", value)
  return options.find((option) => option.value === id)?.label || id || "—"
}

function traceClient(tools: PageTools, client: RecordData) {
  return () =>
    tools.show({
      title: tr("Проверка маршрута"),
      description: str(client.name) || str(client.ip),
      content: <RouteTraceForm tools={tools} fixedClient={client} />,
    })
}

export function verifyRouting(tools: PageTools, rule?: RecordData) {
  return () =>
    tools.show({
      title: tr("Проверка маршрута"),
      description: rule
        ? tr(
            "Правило «{0}». Введите IP или домен из списка назначений.",
            str(rule.comment) || tr("Без названия")
          )
        : tr(
            "Проверьте, какое правило и выход выберет шлюз для IP-адреса или домена."
          ),
      content: <RouteTraceForm tools={tools} inDialog expectedRule={rule} />,
    })
}

export function RouteTrace({ tools }: { tools: PageTools }) {
  return (
    <Card>
      <CardHeader>
        <CardTitle>{tr("Проверка маршрута")}</CardTitle>
        <CardDescription>
          {tr("Проверьте, какой выход шлюз выберет для IP-адреса или домена.")}
        </CardDescription>
      </CardHeader>
      <CardContent>
        <RouteTraceForm tools={tools} />
      </CardContent>
    </Card>
  )
}

function RouteTraceForm({
  tools,
  fixedClient,
  expectedRule,
  inDialog = false,
}: {
  tools: PageTools
  fixedClient?: RecordData
  expectedRule?: RecordData
  inDialog?: boolean
}) {
  const id = useId()
  const [destination, setDestination] = useState("")
  const [state, setState] = useState<{
    data?: RecordData
    error?: string
    field?: string
    busy?: boolean
  }>({})
  const [clientSearch, setClientSearch] = useState("")
  const [client, setClient] = useState<{ id: string; label: string }>()
  const search = clientSearch.trim()
  const routing = useResource("views/routing", tools.base, tools.revision)
  const clients = useResource(
    fixedClient ? null : "clients?limit=100",
    tools.base,
    tools.revision
  )
  const matches = useResource(
    !fixedClient && search
      ? "clients?" + new URLSearchParams({ limit: "100", q: search })
      : null,
    tools.base,
    tools.revision,
    0,
    { search }
  )
  const clientSource = search ? matches : clients
  const options = rows(clientSource.data?.items).map((row) => ({
    id: str(row.id),
    label:
      [str(row.name), str(row.ip)].filter(Boolean).join(" · ") || str(row.id),
  }))
  if (client && !options.some((option) => option.id === client.id))
    options.unshift(client)

  const upstreams = rows(routing.data?.upstreams)
  const choices = routeChoices(upstreams, object(routing.data?.addrs))
  const effective = state.data?.effective
  const effectiveId =
    str(state.data?.effectiveId) ||
    (typeof effective === "number"
      ? str(upstreams.find((exit) => exit.effective === effective)?.effectiveId)
      : str(effective))
  const matchedRuleId = str(state.data?.ruleId)
  const appliedRules =
    state.data?.decision === "client_rule"
      ? rows(object(fixedClient?.policy).rules)
      : rows(object(routing.data?.routing).rules)
  const matchedRule = appliedRules.find((rule) => rule.id === matchedRuleId)
  const matchedTitle =
    str(matchedRule?.comment) ||
    (matchedRule
      ? tr("Без названия")
      : state.data?.decision === "client_rule"
        ? tr("Правило клиента")
        : matchedRuleId)
  const otherRule =
    expectedRule && state.data && matchedRuleId !== expectedRule.id
  const listNames = new Map(
    rows(routing.data?.lists).map((list) => [str(list.id), str(list.name)])
  )
  const listIds = state.data?.listIds
  const matchedLists = Array.isArray(listIds)
    ? listIds.map((id) => listNames.get(str(id)) || String(id)).join(", ")
    : ""
  const actualOutbound = outboundLabel(effectiveId || effective, choices)
  const exitHealth = object(state.data?.exitHealth)
  const probeAt = num(exitHealth.probeAt)
  const latency = num(exitHealth.latency)
  const latencyAt = num(exitHealth.latencyAt)
  const plannedOutbound = outboundLabel(
    state.data?.result ?? state.data?.outbound,
    choices
  )
  const destinationError = state.field === "ip" || state.field === "destination"
  return (
    <div className="flex min-w-0 flex-col gap-4">
      <ValidatedForm
        report={(error) => setState({ error, field: "destination" })}
        onSubmit={async (event) => {
          event.preventDefault()
          if (state.busy) return
          setState({ busy: true })
          try {
            setState({
              data: await request("routing/traces", tools.base, {
                method: "POST",
                data: {
                  destination: destination.trim(),
                  clientId: fixedClient
                    ? str(fixedClient.id)
                    : (client?.id ?? ""),
                },
              }),
            })
          } catch (error) {
            setState({
              error: message(error),
              field: error instanceof ApiError ? error.field : undefined,
            })
          }
        }}
      >
        <FieldGroup
          className={
            fixedClient
              ? "gap-3 sm:flex-row sm:items-start sm:*:data-[slot=field]:flex-1"
              : inDialog
                ? "gap-3"
                : "gap-3 xl:flex-row xl:items-start xl:*:data-[slot=field]:flex-1"
          }
        >
          <Field data-invalid={destinationError || undefined}>
            <FieldLabel htmlFor={id + "-destination"}>
              {tr("IP или домен")}
            </FieldLabel>
            <Input
              id={id + "-destination"}
              className="max-w-full"
              required
              disabled={state.busy}
              aria-invalid={destinationError || undefined}
              aria-describedby={destinationError ? id + "-error" : undefined}
              value={destination}
              onChange={(event) => {
                setDestination(event.target.value)
                setState({})
              }}
              placeholder="example.net"
            />
            {destinationError && (
              <FieldError id={id + "-error"}>{state.error}</FieldError>
            )}
          </Field>
          {!fixedClient && (
            <Field>
              <FieldLabel htmlFor={id + "-client"}>{tr("Клиент")}</FieldLabel>
              {(num(clients.data?.total) ?? 0) > 100 && (
                <Input
                  aria-label={tr("Имя или VPN-адрес клиента для проверки")}
                  placeholder={tr("Имя или VPN-адрес клиента")}
                  maxLength={120}
                  disabled={state.busy}
                  value={clientSearch}
                  onChange={(event) => setClientSearch(event.target.value)}
                />
              )}
              <Picker
                id={id + "-client"}
                className="w-full max-w-full"
                disabled={state.busy}
                value={client?.id ?? ""}
                onValueChange={(nextValue) => {
                  setClient(options.find((option) => option.id === nextValue))
                  setState({})
                }}
              >
                <PickerOption value="">{tr("Политика шлюза")}</PickerOption>
                {options.map((option) => (
                  <PickerOption value={option.id} key={option.id}>
                    {option.label}
                  </PickerOption>
                ))}
              </Picker>
              {search &&
                !clientSource.pending &&
                !clientSource.error &&
                !rows(clientSource.data?.items).length && (
                  <FieldDescription>
                    {tr("Клиенты не найдены.")}
                  </FieldDescription>
                )}
            </Field>
          )}
          <Button
            type="submit"
            className={
              fixedClient
                ? "self-start sm:mt-6"
                : inDialog
                  ? "self-start"
                  : "self-start xl:mt-6"
            }
            disabled={state.busy || !destination.trim()}
          >
            {state.busy ? tr("Проверяется…") : tr("Проверить")}
          </Button>
        </FieldGroup>
      </ValidatedForm>
      {routing.error && <Notice error={routing.error} retry={tools.refresh} />}
      {clientSource.error && (
        <Notice error={clientSource.error} retry={tools.refresh} />
      )}
      {state.error && !destinationError && <Notice error={state.error} />}
      {state.data && (
        <div className="flex min-w-0 flex-col gap-3" aria-live="polite">
          {state.data.simulated === true && (
            <p className="text-sm text-muted-foreground">
              {tr("Проверка выполнена в деморежиме.")}
            </p>
          )}
          {otherRule && (
            <Notice
              error={tr(
                "Для этого назначения выбранное правило не сработало. Ниже показан результат проверки."
              )}
            />
          )}
          {state.data.clientDefaultPending === true && (
            <Notice
              error={tr(
                "Сохранённое назначение ещё не действует. Показан маршрут по текущей политике шлюза."
              )}
            />
          )}
          <Details
            entries={[
              [
                tr("Выход по действующей политике"),
                <strong>{actualOutbound}</strong>,
              ],
              ...(probeAt && typeof exitHealth.probeOK === "boolean"
                ? [
                    [
                      tr("Последняя проверка выхода"),
                      exitHealth.probeOK
                        ? tr("Выход ответил · {0}", dateTime(probeAt))
                        : tr(
                            "Выход не прошёл проверку · {0}",
                            dateTime(probeAt)
                          ),
                    ] as [string, string],
                  ]
                : effectiveId && state.data.decision !== "blocked"
                  ? [
                      [tr("Последняя проверка выхода"), tr("Нет замера")] as [
                        string,
                        string,
                      ],
                    ]
                  : []),
              ...(latency !== undefined && latencyAt
                ? [
                    [
                      tr("Задержка при проверке выхода"),
                      tr(
                        "{0} мс · {1}",
                        Math.round(latency),
                        dateTime(latencyAt)
                      ),
                    ] as [string, string],
                  ]
                : []),
              ...(actualOutbound === plannedOutbound
                ? []
                : [[tr("По правилам"), plannedOutbound] as [string, string]]),
              ...(matchedRuleId
                ? [[tr("Сработало правило"), matchedTitle] as [string, string]]
                : []),
              ...(matchedLists
                ? [[tr("Списки правила"), matchedLists] as [string, string]]
                : []),
              [
                tr("Назначение"),
                str(state.data.destination ?? state.data.ip, "—"),
              ],
              ...(state.data.dnsAddress
                ? [["DNS", str(state.data.dnsAddress)] as [string, string]]
                : []),
            ]}
          />
          {rows(state.data.steps).length > 0 && (
            <Disclosure label={tr("Как выбран маршрут")}>
              <ol className="flex list-decimal flex-col gap-1 ps-5 text-sm wrap-anywhere">
                {rows(state.data.steps).map((step, index) => {
                  const params = object(step.p)
                  const listName = listNames.get(str(params.list))
                  return (
                    <li key={index}>
                      {translate(
                        str(step.$t),
                        listName ? { ...params, list: listName } : params
                      )}
                    </li>
                  )
                })}
              </ol>
            </Disclosure>
          )}
          {!fixedClient && !inDialog && Boolean(state.data.ruleId) && (
            <Button
              className="self-start"
              variant="outline"
              onClick={() =>
                tools.go(
                  "routing",
                  state.data?.decision === "client_rule" ? "clients" : undefined
                )
              }
            >
              {tr("Открыть правила")}
            </Button>
          )}
        </div>
      )}
    </div>
  )
}
