import { SectionCard } from "./admin-pages"
import { Bell, KeyRound, Plus } from "lucide-react"
import { useState } from "react"
import { Button } from "@/components/ui/button"
import { Input } from "@/components/ui/input"
import {
  Card,
  CardAction,
  CardContent,
  CardHeader,
  CardTitle,
  CardDescription,
} from "@/components/ui/card"
import { FactGrid, Notice, Status, type DialogSpec } from "./ui"
import { post, useMonitor } from "./monitor-api"
import { archiveFields, archivePass } from "./master-monitor"
import { tr } from "./locale"
import { resourceName } from "./master"

type IntegrationsInfo = {
  Schedule: { Chat: string; Period: string; Status: string; Due: number }
  BackupReady: boolean
  HasBackupPassword: boolean
  BackupChat: string
  Bot: boolean
  Enabled: boolean
  Public: boolean
  Clients: boolean
  Control: boolean
  Via: string
  Fallback: boolean
  Routes?: string[] | null
  ControlChat: string
  Language: string
  DetectedChat: string
  Invitation: { UID: string; Owner: string } | null
  Notifications: boolean
  Events: string[] | null
  Webhook: boolean
  Bindings: { UID: string; Owner: string }[]
  Keys: { Label?: string; Gateway: string; Name: string; Expires: number }[]
}
export default function Integrations({
  go,
  section,
  gateways,
  users,
  show,
}: {
  go: (page: string, id: string) => void
  section: "api" | "notifications" | "backup"
  gateways: { ID: string; Name: string; Names?: Record<string, string> }[]
  users: Map<string, string>
  show: (s: DialogSpec) => void
}) {
  const [search, find] = useState("")
  const [revision, set] = useState(0)
  const { data, error } = useMonitor<IntegrationsInfo>(
    "/console/integrations",
    revision
  )
  if (!data) return error ? <Notice error={error} /> : null
  const run = async (
    action: string,
    params: Record<string, string>,
    signal: AbortSignal
  ) => {
    const response = await post("integrations", { action, ...params }, signal)
    set((v) => v + 1)
    return response.json()
  }
  const issue = () =>
    show({
      title: tr("Создать ключ API"),
      description: tr(
        "Ключ читает весь кластер. Можно разрешить запуск, остановку и перезапуск серверов одного шлюза. Скопируйте ключ после создания."
      ),
      fields: [
        resourceName,
        {
          key: "gateway",
          type: "select",
          label: tr("Управление серверами"),
          required: true,
          options: [
            { label: tr("Только чтение"), value: "read" },
            ...gateways.map((g) => ({ label: g.Name || g.ID, value: g.ID })),
          ],
        },
        {
          key: "days",
          type: "number",
          label: tr("Срок в днях"),
          min: 1,
          max: 365,
          required: true,
        },
      ],
      values: { days: 30, gateway: "read" },
      action: tr("Создать"),
      submit: async (v, signal) => {
        const key = await run(
          "issue",
          {
            name: String(v.name),
            days: String(v.days),
            gateway: v.gateway === "read" ? "" : String(v.gateway),
          },
          signal
        )
        return {
          content: (
            <Input
              readOnly
              value={key}
              aria-label="Bearer"
              onFocus={(e) => e.target.select()}
            />
          ),
        }
      },
    })
  const invitation = data.Invitation
  const invite = () =>
    show({
      title: tr("Пригласить клиента"),
      description: tr(
        "Ссылка действует пять минут и заменяет предыдущее приглашение. После запуска бота сверьте ID клиента и подтвердите привязку."
      ),
      fields: [
        {
          key: "owner",
          label: tr("Пользователь"),
          type: "select",
          required: true,
          options: [...users].map(([value, label]) => ({ value, label })),
        },
        {
          key: "username",
          label: tr("Имя бота в Telegram"),
          placeholder: "@netaro_bot",
          required: true,
        },
      ],
      action: tr("Создать приглашение"),
      submit: async (v, signal) => {
        const name = String(v.username).trim().replace(/^@/, "")
        if (!/^[a-z0-9_]{2,29}bot$/i.test(name))
          throw Error(tr("Проверьте имя бота в Telegram"))
        const command: string = await run(
          "invite-client",
          { owner: String(v.owner) },
          signal
        )
        return {
          content: (
            <Input
              readOnly
              value={
                "https://t.me/" +
                name +
                "?start=" +
                encodeURIComponent(command.slice(7))
              }
              onFocus={(e) => e.target.select()}
            />
          ),
        }
      },
    })
  const bind = () =>
    show({
      title: tr("Привязать Telegram"),
      description: tr(
        "Владелец этого Telegram ID сможет скачать и отозвать профили пользователя."
      ),
      fields: [
        { key: "id", label: "Telegram ID", required: true },
        {
          key: "owner",
          label: tr("Пользователь"),
          type: "select",
          required: true,
          options: [...users].map(([value, label]) => ({ value, label })),
        },
      ],
      action: tr("Привязать Telegram"),
      submit: async (v, signal) => {
        await run(
          "bind",
          {
            id: String(v.id),
            owner: String(v.owner),
          },
          signal
        )
      },
    })
  const remove = (id: string, owner?: string) =>
    show({
      title: owner ? tr("Отвязать Telegram") : tr("Отозвать ключ API"),
      description: owner
        ? (users.get(owner) || owner) + " · " + id
        : data.Keys.find((k) => k.Name === id)?.Label || id,
      action: owner ? tr("Отвязать Telegram") : tr("Отозвать ключ API"),
      danger: true,
      fields: [],
      submit: async (_v, signal) => {
        await run(
          owner ? "unbind" : "withdraw",
          { id, owner: owner ?? "" },
          signal
        )
      },
    })
  const routeFields: import("./ui").FormField[] = [
    {
      key: "via",
      label: tr("Выход Telegram"),
      type: "select",
      help: tr(
        "Туннели WireGuard, AmneziaWG и WARP используют выбранный шлюз. SOCKS5 должен быть доступен с мастера."
      ),
      options: [
        { label: tr("По умолчанию"), value: "default" },
        ...[...new Set([...(data.Routes ?? []), data.Via])]
          .filter(Boolean)
          .map((value) => {
            const [gateway, id] = value.split("/")
            const g = gateways.find((item) => item.ID === gateway)
            return {
              value,
              label: g && id ? g.Name + " · " + (g.Names?.[id] || id) : value,
            }
          }),
      ],
    },
    {
      key: "fallback",
      type: "switch",
      label: tr("Разрешить прямое подключение при недоступности выхода"),
      visibleWhen: (v) => !!v.via && v.via !== "default",
    },
  ]
  const routeValues = { via: data.Via || "default", fallback: data.Fallback }
  const botTool = (findChat: boolean) =>
    show({
      title: findChat
        ? tr("Найти чат Telegram")
        : tr("Тестовое сообщение в Telegram"),
      description: findChat
        ? tr(
            "Отправьте команду боту в нужном чате в течение пяти минут. Затем выберите найденный ID и подтвердите сохранение."
          )
        : tr(
            "Введите токен и ID для разового теста без сохранения. С пустым токеном доступна только проверка включённого бота и сохранённого чата."
          ),
      values: findChat ? {} : { ...routeValues, chat: data.BackupChat },
      fields: findChat
        ? []
        : [
            {
              key: "token",
              type: "password",
              label: tr("Токен бота"),
              autoComplete: "new-password",
              required: !data.Bot || !data.Enabled || !data.BackupChat,
            },
            { key: "chat", label: tr("ID чата"), required: true },
            ...routeFields,
          ],
      action: findChat
        ? tr("Найти чат Telegram")
        : tr("Отправить тестовое сообщение"),
      submit: async (v, signal) => {
        const result = await run(
          findChat ? "find-chat" : "test-bot",
          {
            via: v.via === "default" ? "" : String(v.via ?? ""),
            fallback: v.fallback ? "yes" : "no",
            chat: String(v.chat ?? ""),
            token: String(v.token ?? ""),
          },
          signal
        )
        return {
          content: findChat ? (
            <Input readOnly value={result} onFocus={(e) => e.target.select()} />
          ) : (
            <p>{tr("Тестовое сообщение отправлено")}</p>
          ),
        }
      },
    })
  const testButton = (
    <Button type="button" variant="outline" onClick={() => botTool(false)}>
      {tr("Тестовое сообщение")}
    </Button>
  )
  const configure = (disconnect = false, chat = data.BackupChat) =>
    show({
      title: disconnect ? tr("Отключить Telegram") : tr("Настроить Telegram"),
      description: disconnect
        ? tr("Токен, секрет вебхука, ID чата и расписание будут удалены.")
        : tr(
            "Для копий укажите ID чата. При смене бота, чата или пароля копий расписание отключится."
          ),
      danger: disconnect,
      fields: disconnect
        ? []
        : [
            {
              key: "enabled",
              type: "switch",
              label: tr("Включить Telegram"),
            },
            {
              key: "token",
              autoComplete: "new-password",
              type: "password",
              label: tr("Токен бота"),
              required: !data.Bot,
              help: data.Bot
                ? tr("Пустое поле сохраняет текущий токен.")
                : undefined,
            },
            { key: "chat_id", label: tr("ID чата") },
            ...routeFields,
            {
              key: "secret",
              autoComplete: "new-password",
              type: "password",
              label: "Webhook secret · 24–256",
              help: tr(
                "Для входящих команд /telegram. Оставьте пустым, чтобы сохранить секрет текущего бота."
              ),
            },
            {
              key: "clear_secret",
              type: "switch",
              label: tr("Удалить секрет вебхука"),
              visibleWhen: (v) => data.Webhook && !v.secret && !v.control,
            },
            {
              key: "lang",
              type: "select",
              label: tr("Язык сообщений"),
              options: [
                { value: "ru", label: "Русский" },
                { value: "en", label: "English" },
                { value: "zh", label: "中文" },
              ],
            },
            {
              key: "clients",
              type: "switch",
              label: tr("Клиентский кабинет в Telegram"),
            },
            {
              key: "control",
              type: "switch",
              label: tr("Открывать панель администратора в Telegram"),
              help: tr(
                "Для /start нужны публичный адрес и вебхук. Вход в админку требует обычной авторизации."
              ),
            },
            {
              key: "control_chat_id",
              label: tr("ID личного чата администратора"),
              help: tr(
                "Укажите ID личного чата с ботом. Если уведомления уже приходят в этот личный чат, оставьте поле пустым."
              ),
              visibleWhen: (v) => Boolean(v.control),
            },
            { key: "notify", type: "switch", label: tr("Оповещения") },
            {
              key: "events",
              visibleWhen: (v) => Boolean(v.notify),
              type: "multiple",
              label: tr("Категории уведомлений"),
              help: tr(
                "О входах и изменениях защиты бот сообщает сразу, о сбое и восстановлении — по одному разу. При блокировке доступа или 5 отказах во входе за 5 минут приходит предупреждение. Остальные события — в сводке раз в 15 минут. Пользователи получают изменения профилей и предупреждение при расходе 90% лимита."
              ),
              options: [
                { value: "exit", label: tr("Состояние выходов") },
                { value: "server", label: tr("VPN-сервер") },
                { value: "clients", label: tr("Клиенты") },
                { value: "system", label: tr("Шлюзы и резервные копии") },
                { value: "login", label: tr("Вход и защита панели") },
                { value: "tls", label: tr("Сертификаты") },
                { value: "update", label: tr("Обновления") },
                { value: "monthly", label: tr("Отчёт за месяц") },
              ],
            },
            ...archiveFields(),
            {
              key: "backup_pw_clear",
              label: tr("Удалить сохранённый пароль копий"),
              help: tr("Пустое поле сохраняет текущий пароль."),
              type: "switch",
              visibleWhen: () => data.HasBackupPassword,
            },
          ],
      values: {
        notify: data.Notifications,
        events: data.Events ?? [],
        chat_id: chat,
        ...routeValues,
        lang: data.Language || "ru",
        enabled: data.Enabled,
        clients: data.Clients,
        control: data.Control,
        control_chat_id: data.ControlChat,
      },
      action: disconnect ? tr("Отключить Telegram") : tr("Сохранить"),
      submit: async (v, signal) => {
        await run(
          disconnect ? "disconnect-bot" : "configure-bot",
          {
            token: String(v.token ?? ""),
            via: v.via === "default" ? "" : String(v.via ?? ""),
            fallback: v.fallback ? "yes" : "no",
            chat_id: String(v.chat_id ?? ""),
            secret: String(v.secret ?? ""),
            backup_pw: archivePass(v),
            backup_pw_clear: v.backup_pw_clear ? "yes" : "no",
            enabled: v.enabled ? "yes" : "no",
            clients: v.clients ? "yes" : "no",
            control: v.control ? "yes" : "no",
            control_chat_id: String(v.control_chat_id ?? ""),
            lang: String(v.lang ?? "ru"),
            clear_secret: v.clear_secret ? "yes" : "no",
            events: JSON.stringify(v.events ?? data.Events ?? []),
            notify: v.notify ? "yes" : "no",
          },
          signal
        )
      },
    })
  const status = (v: boolean) => <Status value={v ? "enabled" : "disabled"} />
  return (
    <>
      {section === "api" && (
        <SectionCard
          icon={KeyRound}
          title={tr("Ключи API")}
          description={tr(
            "Ключи для чтения статуса и трафика или управления выбранным шлюзом."
          )}
          action={
            <Button onClick={issue}>
              <Plus data-icon="inline-start" />
              {tr("Создать ключ API")}
            </Button>
          }
        >
          <div className="flex flex-wrap items-center gap-x-4 gap-y-2 border-b pb-4 text-sm">
            <code className="break-all">GET /api · POST /api</code>
            <code className="break-all">Authorization: Bearer</code>
          </div>
          {!data.Keys.length && (
            <p className="py-4 text-center text-sm text-muted-foreground">
              {tr("Токенов пока нет")}
            </p>
          )}
          {data.Keys.map((k) => (
            <div
              key={k.Name}
              className="flex flex-wrap items-center justify-between gap-2 border-t py-2 text-sm"
            >
              <code className="min-w-0 wrap-anywhere">{k.Label || k.Name}</code>
              <span>
                {k.Gateway
                  ? "POST /api · " +
                    (gateways.find((g) => g.ID === k.Gateway)?.Name ||
                      k.Gateway)
                  : tr("Только чтение")}
              </span>
              {new Date(k.Expires * 1000).toLocaleString(
                document.documentElement.lang,
                { timeZone: "UTC" }
              )}
              <Button
                size="sm"
                variant="outline"
                onClick={() => remove(k.Name)}
              >
                {tr("Отозвать ключ API")}
              </Button>
            </div>
          ))}
        </SectionCard>
      )}
      {section === "notifications" && (
        <SectionCard
          icon={Bell}
          title="Telegram"
          description={tr("Оповещения, управление и резервное копирование")}
        >
          <FactGrid
            entries={[
              [
                tr("Оповещения"),
                data.Enabled && data.Notifications
                  ? tr("Включены")
                  : tr("Выключены"),
              ],
              [
                tr("Панель в Telegram"),
                data.Bot &&
                data.Enabled &&
                data.Control &&
                data.Webhook &&
                data.Public
                  ? tr("Включено")
                  : tr("Выключено"),
              ],
            ]}
          />
          <div className="flex flex-wrap items-center gap-2">
            {data.BackupChat && (
              <span className="text-sm">
                {tr("ID чата")} · {data.BackupChat}
              </span>
            )}
            <Button onClick={() => configure()}>
              {tr("Настроить Telegram")}
            </Button>
            {testButton}
            <Button variant="outline" onClick={() => go("settings", "backup")}>
              {tr("Копии в Telegram")}
            </Button>
            {data.Bot && data.Enabled && data.Webhook && (
              <Button variant="outline" onClick={() => botTool(true)}>
                {tr("Найти чат Telegram")}
              </Button>
            )}
            {data.DetectedChat && (
              <Button
                variant="outline"
                onClick={() => configure(false, data.DetectedChat)}
              >
                {tr("Подтвердите чат Telegram")} · {data.DetectedChat}
              </Button>
            )}
            {data.Bot && (
              <Button variant="outline" onClick={() => configure(true)}>
                {tr("Отключить Telegram")}
              </Button>
            )}
            {data.Bot && data.Enabled && data.Webhook && data.Clients && (
              <>
                <Button
                  variant="outline"
                  disabled={!users.size}
                  onClick={invite}
                >
                  {tr("Пригласить клиента")}
                </Button>
                {invitation && (
                  <Button
                    variant="outline"
                    onClick={() =>
                      show({
                        title: tr("Привязать Telegram"),
                        description:
                          invitation.Owner +
                          " · Telegram ID " +
                          invitation.UID +
                          " · " +
                          tr(
                            "Владелец этого Telegram ID сможет скачать и отозвать профили пользователя."
                          ),
                        fields: [],
                        action: tr("Привязать Telegram"),
                        submit: async (_v, signal) => {
                          await run(
                            "approve-client",
                            {
                              id: invitation.UID,
                              owner: invitation.Owner,
                            },
                            signal
                          )
                        },
                      })
                    }
                  >
                    {tr("Привязать Telegram")} ·{" "}
                    {users.get(invitation.Owner) || invitation.Owner} ·{" "}
                    {invitation.UID}
                  </Button>
                )}
              </>
            )}
            <Button variant="outline" disabled={!users.size} onClick={bind}>
              {tr("Привязать Telegram")}
            </Button>
            <Button variant="outline" asChild>
              <a href="#/cluster">{tr("Публичный адрес Netaro")}</a>
            </Button>
          </div>
          {data.Bindings.length > 0 && (
            <Input
              placeholder={tr("Найти чат")}
              value={search}
              onChange={(e) => find(e.target.value)}
            />
          )}
          {data.Bindings.filter((b) =>
            ((users.get(b.Owner) || b.Owner) + " " + b.UID)
              .toLowerCase()
              .includes(search.trim().toLowerCase())
          ).map((b) => (
            <div
              key={b.UID}
              className="flex flex-wrap items-center justify-between gap-2 border-t py-2 text-sm"
            >
              <code>{b.UID}</code>
              {users.get(b.Owner) || b.Owner}
              <Button
                variant="outline"
                size="sm"
                onClick={() => remove(b.UID, b.Owner)}
              >
                {tr("Отвязать Telegram")}
              </Button>
            </div>
          ))}
        </SectionCard>
      )}
      {section === "backup" && (
        <Card>
          <CardHeader>
            <CardTitle>{tr("Копии в Telegram")}</CardTitle>
            <CardDescription className="wrap-anywhere">
              {data.Schedule.Due
                ? tr(
                    "Следующая отправка в чат {0} — {1}",
                    data.Schedule.Chat,
                    new Date(data.Schedule.Due * 1000).toLocaleString(
                      undefined,
                      { timeZone: "UTC" }
                    )
                  )
                : tr(
                    "Зашифрованные копии мастера и шлюзов будут отправлены в чат {0} без ключа восстановления.",
                    data.BackupChat || "—"
                  )}
            </CardDescription>
            <CardAction>
              {!data.Bot ||
              !data.BackupChat ||
              !data.BackupReady ||
              !data.Enabled ? (
                <Button
                  variant="outline"
                  onClick={() => go("settings", "notifications")}
                >
                  {tr("Настроить Telegram")}
                </Button>
              ) : null}
              <Button
                variant="outline"
                disabled={
                  !data.Schedule.Due &&
                  (!data.Bot ||
                    !data.Enabled ||
                    !data.BackupChat ||
                    !data.BackupReady)
                }
                onClick={() =>
                  show({
                    title: tr("Расписание копий"),
                    description: tr(
                      "Зашифрованные копии мастера и шлюзов будут отправлены в чат {0} без ключа восстановления.",
                      data.BackupChat || "—"
                    ),
                    fields: [
                      {
                        key: "period",
                        type: "select",
                        label: tr("Расписание копий"),
                        required: true,
                        options: [
                          { label: tr("Выключено"), value: "off" },
                          { label: tr("Ежедневно"), value: "daily" },
                          { label: tr("Еженедельно"), value: "weekly" },
                        ],
                      },
                    ],
                    values: { period: data.Schedule.Period || "off" },
                    action: tr("Сохранить"),
                    submit: async (v, signal) => {
                      await run(
                        "backup-schedule",
                        {
                          period: String(v.period),
                          chat: data.BackupChat,
                        },
                        signal
                      )
                    },
                  })
                }
              >
                {tr("Расписание копий")}
              </Button>
            </CardAction>
          </CardHeader>
          <CardContent className="space-y-3">
            <FactGrid
              entries={[
                [
                  tr("Расписание копий"),
                  data.Schedule.Period === "daily"
                    ? tr("Ежедневно")
                    : data.Schedule.Period === "weekly"
                      ? tr("Еженедельно")
                      : tr("Выключено"),
                ],
                [tr("Бот"), status(data.Bot && data.Enabled)],
                ["Webhook", status(data.Enabled && data.Webhook)],
              ]}
            />
            {data.Schedule.Due > 0 &&
              data.Schedule.Chat !== data.BackupChat && (
                <Notice
                  error={tr("Чат изменился. Настройте расписание заново.")}
                />
              )}
            {data.Schedule.Status === "unknown" && (
              <Notice
                error={tr(
                  "Доставка не подтверждена. Проверьте чат перед повторной отправкой."
                )}
              />
            )}
            {data.Schedule.Status === "incomplete" && (
              <Notice
                error={tr(
                  "Нет полного комплекта копий. Проверьте ревизии и NETARO_SHARE_BACKUP на шлюзах."
                )}
              />
            )}
            {data.Schedule.Status === "failed" && (
              <Notice error={tr("Не удалось выполнить операцию")} />
            )}
            {data.Schedule.Status === "sent" && <p>{tr("Копия отправлена")}</p>}
            <div className="flex flex-wrap items-center gap-2">
              <Button
                variant="outline"
                disabled={
                  !data.Bot ||
                  !data.Enabled ||
                  !data.BackupChat ||
                  !data.BackupReady
                }
                onClick={() =>
                  show({
                    title: tr("Отправить резервную копию в Telegram?"),
                    description: tr(
                      "Зашифрованные копии мастера и шлюзов будут отправлены в чат {0} без ключа восстановления.",
                      data.BackupChat
                    ),
                    fields: [],
                    action: tr("Отправить копию"),
                    submit: async (_v, signal) => {
                      const result = await post(
                        "backup",
                        {
                          delivery: "telegram",
                          chat: data.BackupChat,
                        },
                        signal
                      )
                      if (result.status !== 204)
                        throw Error(tr("Не удалось выполнить операцию"))
                      return {
                        title: tr("Копия отправлена"),
                        content: <code>{data.BackupChat}</code>,
                      }
                    },
                  })
                }
              >
                {tr("Отправка копии в Telegram")}
              </Button>
              {(!data.BackupChat || !data.BackupReady) && (
                <span className="text-xs wrap-anywhere">
                  {!data.BackupChat
                    ? tr("Укажите ID чата в настройках Telegram.")
                    : tr(
                        "Укажите пароль резервных копий в настройках Telegram."
                      )}
                </span>
              )}
            </div>
          </CardContent>
        </Card>
      )}
    </>
  )
}
