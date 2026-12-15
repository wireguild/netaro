import { tr } from "./locale"
import {
  Accordion,
  AccordionContent,
  AccordionItem,
  AccordionTrigger,
} from "@/components/ui/accordion"
import {
  dateTime,
  download,
  object,
  request,
  str,
  type RecordData,
} from "./api"
import { Button } from "@/components/ui/button"
import {
  asyncAction,
  CopyButton,
  TechnicalOutput,
  write,
  type PageTools,
} from "./page-tools"
import { routeChoices } from "./routing-tools"
import { Details, Notice, type FormField } from "./ui"

export function webChallenge(tools: PageTools) {
  return asyncAction(async () => {
    const path = "system/tls/web"
    const state = await request(path, tools.base)
    const mode = state.auto ? "add" : "manual"
    const snippet = str(state.snippet)
    tools.show({
      title: tr("Веб-сервер для TLS"),
      content: (
        <>
          <Details
            entries={[
              [tr("Веб-сервер"), str(state.process) || str(state.kind, "—")],
              [tr("Домен"), str(state.host, "—")],
              [tr("Конфигурация"), str(state.file ?? state.path, "—")],
            ]}
          />
          {snippet && (
            <div className="flex min-w-0 flex-col items-start gap-3 wrap-anywhere">
              <TechnicalOutput>{snippet}</TechnicalOutput>
              <CopyButton value={snippet} />
            </div>
          )}
        </>
      ),
      description:
        state.kind === "none"
          ? tr(
              "Netaro не обнаружил другой веб-сервер для HTTP-проверки домена."
            )
          : tr("Настройте обработку HTTP-проверки сертификата."),
      action: state.auto ? tr("Применить") : tr("Проверить"),
      submit:
        state.kind === "none"
          ? undefined
          : async () => {
              await write(tools, path, "PUT", { mode })
            },
    })
  })
}

export function systemDiagnostics(tools: PageTools) {
  return asyncAction(async () => {
    const data = await request("system/diagnostics", tools.base)
    const groups = [
      ["ruleset", tr("Правила nftables")],
      ["ip_rules", tr("Правила IP")],
      ["routes", tr("Таблицы маршрутизации")],
    ] as const
    const previewLimit = 12_000
    tools.show({
      title: tr("Диагностика маршрутизации"),
      wide: true,
      content: (
        <div className="grid min-w-0 gap-3">
          {str(data.error) && <Notice error={str(data.error)} />}
          <Accordion type="single" collapsible>
            {groups.map(([key, label]) => {
              const value = str(data[key])
              const shortened = value.length > previewLimit
              return (
                <AccordionItem key={key} value={key}>
                  <AccordionTrigger
                    data-diagnostic={key}
                    className="min-h-10 items-center px-3 text-sm focus-visible:ring-2 focus-visible:ring-ring focus-visible:ring-inset"
                  >
                    <span>{label}</span>
                    {!value && (
                      <span className="ms-auto text-xs text-muted-foreground">
                        {tr("Нет данных")}
                      </span>
                    )}
                  </AccordionTrigger>
                  <AccordionContent className="flex flex-col items-start gap-2">
                    {value ? (
                      <>
                        <div className="flex flex-wrap gap-2">
                          <CopyButton value={value} />
                          <Button
                            type="button"
                            variant="outline"
                            size="sm"
                            onClick={() =>
                              download("netaro-" + key + ".txt", value)
                            }
                          >
                            {tr("Скачать")}
                          </Button>
                        </div>
                        {shortened && (
                          <p className="text-xs text-muted-foreground">
                            {tr(
                              "Показано начало вывода. Копирование и скачивание сохраняют полный текст."
                            )}
                          </p>
                        )}
                        <TechnicalOutput wrap={false}>
                          {shortened ? value.slice(0, previewLimit) : value}
                        </TechnicalOutput>
                      </>
                    ) : (
                      <p>{tr("Шлюз не вернул данные для этого раздела.")}</p>
                    )}
                  </AccordionContent>
                </AccordionItem>
              )
            })}
          </Accordion>
        </div>
      ),
    })
  })
}

const eventLabels: Record<string, string> = {
  exit: tr("Состояние выходов"),
  server: tr("VPN-сервер"),
  system: tr("Система"),
  clients: tr("Клиенты"),
  login: tr("Вход в панель"),
  tls: tr("Сертификаты"),
  update: tr("Обновления"),
  monthly: tr("Отчёт за месяц"),
}

function tgOptions(exits: RecordData[], settings: RecordData) {
  const options = routeChoices(exits).filter(
    (option) => option.value !== "block"
  )
  const via = str(settings.via, "direct")
  if (!options.some((option) => option.value === via))
    options.push({ value: via, label: via })
  return options
}

export function telegramEditor(
  tools: PageTools,
  settings: RecordData,
  exits: RecordData[],
  chat?: string
) {
  return () => {
    const events = object(settings.events)
    const choices = [
      ...new Set([...Object.keys(eventLabels), ...Object.keys(events)]),
    ]
    tools.show({
      title: tr("Настройки Telegram"),
      values: {
        ...settings,
        chat_id: chat ?? settings.chat_id,
        fallback: settings.fallback !== false,
        clients: settings.clients !== false,
        lang: str(settings.lang, "ru"),
        via: str(settings.via, "direct"),
        backup: str(settings.backup, "off"),
        events: choices.filter((event) => events[event] !== false),
      },
      fields: [
        {
          key: "enabled",
          section: tr("Подключение бота"),
          label: tr("Включить Telegram"),
          help: tr(
            "Включает подключение бота для уведомлений и Telegram WebApp."
          ),
          type: "switch",
        },
        {
          key: "token",
          section: tr("Подключение бота"),
          label: tr("Токен бота"),
          type: "password",
          optional: true,
          help: settings.has_token
            ? tr("Пустое поле сохраняет текущий токен.")
            : undefined,
        },
        {
          key: "chat_id",
          section: tr("Подключение бота"),
          label: tr("ID чата"),
        },
        {
          key: "lang",
          section: tr("Уведомления"),
          label: tr("Язык сообщений"),
          type: "select",
          options: [
            { value: "ru", label: tr("Русский") },
            { value: "en", label: "English" },
            { value: "zh", label: "中文" },
          ],
        },
        {
          key: "via",
          section: tr("Подключение бота"),
          label: tr("Выход Telegram"),
          type: "select",
          options: tgOptions(exits, settings),
        },
        {
          key: "fallback",
          section: tr("Подключение бота"),
          label: tr("Разрешить прямое соединение при сбое выхода"),
          type: "switch",
        },
        {
          key: "control",
          section: tr("Telegram WebApp"),
          label: tr("Открывать панель администратора в Telegram"),
          help: tr(
            "Укажите публичный адрес Netaro во вкладке HTTPS. Затем отправьте /start боту в личном чате и нажмите «Открыть Netaro»."
          ),
          type: "switch",
        },
        ...(settings.control_chat_supported === true
          ? [
              {
                key: "control_chat_id",
                section: tr("Telegram WebApp"),
                label: tr("ID личного чата администратора"),
                help: tr(
                  "Укажите ID личного чата с ботом. Если уведомления уже приходят в этот личный чат, оставьте поле пустым."
                ),
              },
            ]
          : []),
        {
          key: "clients",
          section: tr("Telegram WebApp"),
          label: tr("Клиентский кабинет в Telegram"),
          help: tr("Клиент открывает персональную ссылку-приглашение бота."),
          type: "switch",
        },
        {
          key: "events",
          section: tr("Уведомления"),
          label: tr("Категории уведомлений"),
          type: "multiple",
          options: choices.map((key) => ({
            value: key,
            label: eventLabels[key] ?? key,
          })),
        },
        {
          key: "backup",
          section: tr("Резервные копии"),
          label: tr("Расписание резервных копий"),
          type: "select",
          options: [
            { value: "off", label: tr("Выключено") },
            { value: "daily", label: tr("Ежедневно") },
            { value: "weekly", label: tr("Еженедельно") },
          ],
        },
        {
          key: "backup_pw",
          section: tr("Резервные копии"),
          label: tr("Пароль резервных копий"),
          help: settings.has_backup_pw
            ? tr("Пустое поле сохраняет текущий пароль.")
            : undefined,
          type: "password",
          optional: true,
        },
        ...(settings.has_backup_pw
          ? [
              {
                key: "backup_pw_clear",
                section: tr("Резервные копии"),
                label: tr("Удалить сохранённый пароль копий"),
                type: "checkbox" as const,
              },
            ]
          : []),
      ],
      submit: async ({ events: enabled, ...values }) => {
        const picked = Array.isArray(enabled) ? enabled : []
        await write(
          tools,
          "system/notifications/telegram",
          "PATCH",
          {
            ...values,
            events: Object.fromEntries(
              choices.map((key) => [key, picked.includes(key)])
            ),
          },
          undefined,
          tr("Настройки Telegram сохранены")
        )
      },
    })
  }
}

export function detectTelegram(
  tools: PageTools,
  settings: RecordData,
  exits: RecordData[]
) {
  return () =>
    tools.show({
      title: tr("Найти чат Telegram"),
      action: tr("Получить команду"),
      values: { via: str(settings.via, "direct") },
      fields: [
        {
          key: "token",
          label: tr("Токен бота"),
          type: "password",
          optional: Boolean(settings.has_token),
          required: !settings.has_token,
        },
        {
          key: "via",
          label: tr("Выход Telegram"),
          type: "select",
          options: tgOptions(exits, settings),
        },
      ],
      submit: async (values) => {
        const path = "system/notifications/telegram/detections"
        const state = await request(path, tools.base, {
          method: "POST",
          data: values,
        })
        const command = str(state.command)
        if (!command)
          throw new Error(tr("Сервер не выдал команду для поиска чата."))
        tools.show({
          title: tr("Подтвердите чат Telegram"),
          description: tr(
            "Отправьте команду боту в нужном чате, затем нажмите «Проверить»."
          ),
          content: (
            <div className="flex min-w-0 flex-col items-start gap-3 wrap-anywhere">
              <TechnicalOutput>{command}</TechnicalOutput>
              <CopyButton value={command} />
            </div>
          ),
          action: tr("Проверить"),
          submit: async () => {
            const chat = await request(path, tools.base, {
              method: "POST",
              data: { ...values, challenge: state.challenge },
            })
            if (chat.pending) throw new Error(tr("Бот ещё не получил команду."))
            if (chat.expired)
              throw new Error(tr("Команда истекла. Начните поиск заново."))
            if (chat.id === undefined)
              throw new Error(tr("Сервер не вернул ID чата."))
            telegramEditor(
              tools,
              { ...settings, ...values },
              exits,
              String(chat.id)
            )()
          },
        })
      },
    })
}

export function telegramStatus(
  settings: RecordData,
  bot: RecordData,
  path: RecordData,
  error: unknown
) {
  if (!settings.enabled) return null
  return (
    <>
      <Details
        entries={[
          [tr("Бот"), str(bot.username) || str(settings.token_hint, "—")],
          [
            tr("Выход"),
            (path.via ?? settings.via) === "direct"
              ? tr("Напрямую")
              : str(path.via ?? settings.via, tr("Напрямую")),
          ],
          [tr("Последняя резервная копия"), dateTime(settings.backup_last)],
        ]}
      />
      {str(error || settings.backup_error) && (
        <Notice error={str(error || settings.backup_error)} />
      )}
    </>
  )
}

export function serverMasking(tools: PageTools, generated = false) {
  return asyncAction(async () => {
    const state = await request("server/configuration", tools.base)
    const generatedParams = generated
      ? object(
          (
            await request("server/obfuscation/generations", tools.base, {
              method: "POST",
            })
          ).params
        )
      : {}
    const params = object(state.params)
    const details = object(state.param_meta)
    const candidates = { ...params, ...generatedParams }
    const fields: FormField[] = Object.keys(candidates).map((key) => ({
      key,
      label: key,
      type: str(object(details[key]).type) === "bool" ? "switch" : "text",
    }))
    const values = Object.fromEntries(
      fields.map((field) => [
        field.key,
        field.type === "switch"
          ? candidates[field.key] === true || candidates[field.key] === "true"
          : candidates[field.key],
      ])
    )
    tools.show({
      title: tr("Маскировка AmneziaWG"),
      description: generated
        ? tr(
            "Новые параметры будут применены после сохранения. Клиентам понадобятся обновлённые профили."
          )
        : tr("Параметры обфускации интерфейса и клиентских профилей."),
      fields,
      values,
      submit: async (submitted) => {
        const patch = Object.fromEntries(
          Object.entries(submitted)
            .filter(
              ([key, value]) =>
                String(value ?? "") !== String(params[key] ?? "")
            )
            .map(([key, value]) => [key, str(value, String(value))])
        )
        if (Object.keys(patch).length)
          await write(
            tools,
            "server/configuration",
            "PATCH",
            { params: patch, confirm: true },
            str(state.revision)
          )
      },
    })
  })
}
