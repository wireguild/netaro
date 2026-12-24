import { ValidatedForm } from "./validated-form"
import { eventMessage } from "./event-message"
import { Hint } from "@/components/ui/hint"
import { tr, serverText } from "./locale"
import { useId, useState } from "react"
import { toast } from "sonner"
import { TriangleAlert, ArrowLeft, ArrowRight, X } from "lucide-react"
import { Alert, AlertDescription, AlertTitle } from "@/components/ui/alert"
import { Button } from "@/components/ui/button"
import { Badge } from "@/components/ui/badge"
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
import { optionalLimit, routeChoices } from "./routing-tools"
import { translate } from "./api"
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

function ResetFilters({ onReset }: { onReset: () => void }) {
  return (
    <Button size="sm" variant="ghost" onClick={onReset}>
      <X data-icon="inline-start" /> {tr("Сбросить фильтры")}
    </Button>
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
          ...optionalLimit("quota_gb", tr("Квота за месяц, GiB")),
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
          ...optionalLimit("rate_down", tr("Приём, Mbps")),
          section: tr("Квоты и скорость"),
        },
        {
          ...optionalLimit("rate_up", tr("Передача, Mbps")),
          section: tr("Квоты и скорость"),
        },
        {
          ...optionalLimit("link_rx_mbps", tr("Канал приёма, Mbps")),
          section: tr("Квоты и скорость"),
        },
        {
          ...optionalLimit("link_tx_mbps", tr("Канал передачи, Mbps")),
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
                  latency === undefined ? "—" : tr("{0} ms", latency),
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
  return ms === undefined ? "—" : tr("{0} ms", ms)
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
                tr("Маршрутизация"),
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
      results={{ total: tools.routers.length, filtered: !!query.trim() }}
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
          {tools.clustered && tools.routers.length > 1 && (
            <Button
              variant="outline"
              onClick={() => previewNodeTemplate(tools)}
            >
              {tr("Сравнить шаблон шлюза")}
            </Button>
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
          label: tr("Профили"),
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
                : (total ?? tr("Профили"))
            return (
              <Button
                size="sm"
                variant="link"
                className="px-0 tabular-nums"
                aria-label={tr(
                  "{0} · Профили шлюза {1}",
                  count,
                  str(row.name, str(row.id))
                )}
                onClick={() => {
                  tools.chooseNode(str(row.id))
                  tools.go("profiles")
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
          label: tr("Профили шлюза"),
          act: () => {
            tools.chooseNode(str(row.id))
            tools.go("profiles")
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
  clients: tr("Выдача профиля"),
  "clients/*/configuration": tr("Настройки профиля"),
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
    tools.revision + ":" + str(operation.state),
    operation.state === "running" || operation.state === "queued" ? 3000 : 0
  )
  const settled =
    operation.state === "succeeded" || operation.state === "failed"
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
      <FactGrid
        entries={[
          [tr("Команда создана"), dateTime(operation.startedAt)],
          [tr("Завершение"), dateTime(operation.finishedAt)],
          ...(operation.gatewayAccepted === true ||
          (operation.gatewayAccepted === false && operation.state === "queued")
            ? [
                [
                  tr("Подтверждение шлюза"),
                  operation.gatewayAccepted
                    ? tr("Шлюз принял команду.")
                    : tr("Мастер ждёт ответа шлюза."),
                ] as [string, string],
              ]
            : []),
          ...(operation.code
            ? [
                [
                  tr("Результат"),
                  serverText(str(operation.code), object(operation.params)) ??
                    tr("Подробности результата доступны в технических данных."),
                ] as [string, string],
              ]
            : []),
        ]}
      />
      {activity.error && (
        <Notice error={activity.error} retry={tools.refresh} />
      )}
      {rows(activity.data?.items).length > 0 && (
        <div className="space-y-3 border-t pt-4">
          <h3 className="text-sm font-semibold">{tr("История операции")}</h3>
          <ol className="space-y-2 text-sm">
            {rows(activity.data?.items)
              .slice()
              .reverse()
              .map((entry) => (
                <li
                  key={str(entry.id)}
                  className="flex flex-wrap items-baseline gap-x-4 gap-y-1 border-s-2 ps-3"
                >
                  <time className="text-xs text-muted-foreground tabular-nums">
                    {dateTime(entry.t)}
                  </time>
                  {settled && entry.stage === "unknown" ? (
                    <span>
                      {tr("На тот момент шлюз ещё не подтвердил результат.")}
                    </span>
                  ) : (
                    <>
                      <Status operation value={entry.stage} />
                      <span className="wrap-anywhere">
                        {operationEventMessage(entry)}
                      </span>
                    </>
                  )}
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
                          ? tr("Настройки профиля")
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
            <Card className="w-full max-w-4xl min-w-0">
              <CardHeader>
                <div className="flex flex-wrap items-center gap-x-3 gap-y-1">
                  <CardTitle>{operationTitle(operation)}</CardTitle>
                  <Status operation value={operation.state} />
                </div>
                <div className="text-xs text-muted-foreground">
                  {tr("Идентификатор")}{" "}
                  <code className="wrap-anywhere">
                    {str(operation.operationId)}
                  </code>
                </div>
              </CardHeader>
              <CardContent className="flex min-w-0 flex-col gap-5">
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
  if (id === "inherit") return tr("По правилам шлюза")
  if (id === "system") return tr("Напрямую")
  if (typeof value === "number" && value > 0) return tr("Туннель №{0}", value)
  return options.find((option) => option.value === id)?.label || id || "—"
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
  expectedRule,
  inDialog = false,
}: {
  tools: PageTools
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
  const clients = useResource("clients?limit=100", tools.base, tools.revision)
  const matches = useResource(
    search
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
      ? []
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
                  clientId: client?.id ?? "",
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
            inDialog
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
              <PickerOption value="">{tr("Правила шлюза")}</PickerOption>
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
                <FieldDescription>{tr("Клиенты не найдены.")}</FieldDescription>
              )}
          </Field>
          <Button
            type="submit"
            className={inDialog ? "self-start" : "self-start xl:mt-6"}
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
                "Сохранённое назначение ещё не действует. Показан текущий маршрут шлюза."
              )}
            />
          )}
          <Details
            entries={[
              [tr("Текущий выход"), <strong>{actualOutbound}</strong>],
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
                        "{0} ms · {1}",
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
          {!inDialog && Boolean(state.data.ruleId) && (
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
