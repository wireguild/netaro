import { accessDate as date } from "./utc"
import { useListValue, useStoredListValue } from "./list-memory"
import { useMemo, type ReactNode } from "react"
import { ArrowLeft, Laptop, Plus } from "lucide-react"
import { Card, CardContent, CardTitle } from "@/components/ui/card"
import { Button } from "@/components/ui/button"
import { Picker, PickerOption } from "@/components/ui/picker"
import { StatusBadge } from "@/components/status-badge"
import {
  activateRow,
  Actions,
  Pager,
  SearchBox,
  Status,
  Blank,
  type RowAction,
} from "./ui"
import { bytes, type RecordData } from "./api"
import { tr } from "./locale"
import { protocolNames, type Gateway, type Item } from "./master"
import {
  accessProgress,
  type AccessUpdate,
  available,
  directory,
  profileExpiry,
  profileReasons,
} from "./access-model"
import {
  tablePage,
  tablePageSize,
  isRowCursor,
  type RowCursor,
} from "./table-page"

type Props = {
  progress?: AccessUpdate
  g: Gateway
  list: Gateway[]
  page: string
  id: string
  go: (page: string, id?: string) => void
  switchGateway: (id: string) => void
  create: (kind: string, label: string, values?: RecordData) => void
  action: (
    label: string,
    op: string,
    target: string,
    values?: RecordData,
    danger?: boolean,
    gateway?: Gateway
  ) => RowAction
  state: (g: Gateway, item: Item) => string
  downloads: (g: Gateway, item: Item) => ReactNode
}
const line = "flex flex-wrap items-center justify-between gap-2"
const muted = "text-xs text-muted-foreground"
const amount = (limit: number) => (limit ? bytes(limit) : "∞")

export default function AccessDirectory({
  progress,
  g,
  list,
  page,
  id,
  go,
  switchGateway,
  create,
  action,
  state,
  downloads,
}: Props) {
  const path = page === "profiles" ? "profiles/all" : page
  const model = useMemo(() => directory(g, list), [g, list])
  const [searchText, search] = useListValue(page + "/search", "")
  const [cursor, setCursor] = useStoredListValue<RowCursor | undefined>(
    page + "/cursor",
    undefined,
    isRowCursor
  )
  const rows =
    page === "devices"
      ? model.devices
      : page === "profiles"
        ? model.profiles
        : model.users
  // A new record or a quick-search link can point outside the current filter.
  // Show that record and keep the original filter for the return to the list.
  const target = id && rows.find((row) => row.id === id)
  const query =
    target &&
    !target.search.toLowerCase().includes(searchText.trim().toLowerCase())
      ? ""
      : searchText
  const term = query.trim().toLowerCase()
  const hits = term
    ? rows.filter((r) => r.search.toLowerCase().includes(term))
    : rows
  const index = hits.findIndex((r) => r.id === id)
  const start = index - (index % tablePageSize)
  const boundary = hits[start]
  const slice = tablePage(
    hits,
    (r) => r.id,
    index >= 0 && boundary
      ? {
          key: boundary.id,
          hint: start,
          before: false,
        }
      : cursor
  )
  if (id && !target)
    return (
      <Card>
        <CardContent className="space-y-3">
          <p>
            {tr(
              "Запись не найдена. Возможно, она удалена или перенесена в архив."
            )}
          </p>
          <Button variant="outline" onClick={() => go(path)}>
            <ArrowLeft />
            {tr("Назад")}
          </Button>
        </CardContent>
      </Card>
    )
  const selected = hits[index] ?? slice.visible[0]
  const user = selected?.owner
  const children = user ? (model.children.get(user.User) ?? []) : []
  const focused =
    selected?.device ||
    (term
      ? children.find((d) => d.search.toLowerCase().includes(term))?.id
      : undefined)
  const ordered = focused
    ? [...children].sort(
        (a, b) => Number(b.id === focused) - Number(a.id === focused)
      )
    : children
  const all = children.flatMap((d) => d.profiles)
  const changePage = (next?: RowCursor) => {
    setCursor(next)
    if (id) go(path)
  }
  const issue = (owner: string, device?: string) =>
    create("profile", tr("Выдать профиль"), {
      owner,
      device: device || "+",
    })
  const open = (gateway: Gateway, p: Item) => {
    if (gateway.ID !== g.ID) switchGateway(gateway.ID)
    go("profiles", p.ID)
  }
  const deviceTarget =
    focused || ordered.find((d) => !d.owner.DeviceDisabled)?.id
  const local = user && model.quotas.get(g.ID)?.get(user.User)
  const toggle = (device?: typeof selected) => {
    if (!user) return null
    const off = device ? device.owner.DeviceDisabled : user.Disabled
    const command = device
      ? off
        ? action(tr("Включить устройство"), "enable-device", device.id)
        : action(
            tr("Отключить устройство"),
            "disable-device",
            device.id,
            {},
            true
          )
      : off
        ? action(tr("Включить пользователя"), "enable-user", user.User)
        : action(
            tr("Отключить пользователя"),
            "disable-user",
            user.User,
            {},
            true
          )
    return (
      <Button variant="outline" size="sm" onClick={command.act}>
        {command.label}
      </Button>
    )
  }
  return (
    <div
      className={
        hits.length
          ? "grid min-w-0 items-start gap-4 lg:grid-cols-[minmax(16rem,30%)_minmax(0,1fr)]"
          : "min-w-0"
      }
    >
      <Card
        className={
          "min-w-0 gap-0 pt-3 pb-0 " + (id && index >= 0 ? "max-lg:hidden" : "")
        }
      >
        {!!rows.length && (
          <CardContent className="flex pb-3">
            <SearchBox
              placeholder={tr("Имя, устройство или IP")}
              value={query}
              onChange={(v) => {
                search(v)
                changePage()
              }}
            />
          </CardContent>
        )}
        {slice.visible.map((r) => {
          const profiles = r.profiles
          const count = profiles.filter(available).length
          const blocked =
            r.owner.Disabled || (!!r.device && r.owner.DeviceDisabled)
          return (
            <button
              type="button"
              key={r.id}
              data-access-key={r.id}
              aria-current={selected === r}
              className="flex min-w-0 items-center justify-between gap-2 border-t px-4 py-2.5 text-left hover:bg-muted focus-visible:ring-2 focus-visible:ring-ring focus-visible:ring-inset lg:aria-current:bg-muted"
              onClick={() => go(path, r.id)}
            >
              <span className="min-w-0 wrap-anywhere">
                <span className="block font-medium">{r.name}</span>
                <span className={muted}>
                  {page === "users"
                    ? tr(
                        "Устройств {0} · Профилей {1}",
                        model.children.get(r.id)?.length || 0,
                        profiles.length
                      )
                    : [
                        r.owner.Name || r.owner.User,
                        page === "profiles" ? profiles[0]?.gateway.Name : "",
                      ]
                        .filter(Boolean)
                        .join(" · ")}
                </span>
              </span>
              {blocked ? (
                <Status value="disabled" />
              ) : profiles.length ? (
                <StatusBadge
                  tone={count === profiles.length ? "good" : "neutral"}
                >
                  {tr("{0} из {1}", count, profiles.length)}
                </StatusBadge>
              ) : (
                <span className={muted}>{tr("Нет профилей")}</span>
              )}
            </button>
          )
        })}
        {!hits.length && (
          <Blank
            title={
              term && rows.length
                ? tr("Ничего не найдено")
                : page === "users"
                  ? tr("Пользователи ещё не добавлены")
                  : page === "devices"
                    ? tr("Нет устройств")
                    : tr("Нет профилей")
            }
            description={
              term && rows.length
                ? tr("Измените запрос или очистите поиск.")
                : tr(
                    "Добавьте пользователя, затем укажите его устройства и выдайте им VPN-профили."
                  )
            }
          />
        )}
        {!!hits.length && (
          <div className={line + " border-t px-4 py-3 text-muted-foreground"}>
            <Pager
              count={hits.length}
              {...(term ? { unfilteredCount: rows.length } : {})}
              {...(slice.previous
                ? { previous: () => changePage(slice.previous) }
                : {})}
              {...(slice.next ? { next: () => changePage(slice.next) } : {})}
            />
          </div>
        )}
      </Card>
      {selected && user && local && (
        <div
          className={"min-w-0 space-y-4 " + (index < 0 ? "max-lg:hidden" : "")}
        >
          <Button
            className="lg:hidden"
            variant="ghost"
            onClick={() => go(path)}
          >
            <ArrowLeft />
            {tr("Назад")}
          </Button>
          <Card>
            <CardContent className="space-y-4">
              <div className={line}>
                <div className="flex min-w-0 flex-wrap items-center gap-2">
                  <CardTitle className="wrap-anywhere">
                    {user.Name || user.User}
                  </CardTitle>
                  <Status
                    value={
                      user.Disabled
                        ? "disabled"
                        : user.Expires && user.Expires <= (g.Now ?? g.Seen)
                          ? "stopped"
                          : "enabled"
                    }
                  />
                </div>
                <div className="flex items-center gap-1">
                  {toggle()}
                  <Actions
                    label={tr("Действия: {0}", user.Name || user.User)}
                    items={[
                      {
                        label: tr("Добавить устройство"),
                        disabled: user.Disabled,
                        act: () =>
                          create("device", tr("Добавить устройство"), {
                            owner: user.User,
                          }),
                      },
                      action(
                        tr("Доступ к админке"),
                        "panel-access-user",
                        user.User,
                        { PanelAccess: user.PanelAccess === true }
                      ),
                      action(tr("Изменить общий лимит"), "global", user.User, {
                        quota: user.Global,
                      }),
                      action(
                        tr("Изменить лимит на шлюзе"),
                        "limit",
                        user.User,
                        { quota: local.Quota, expires: local.Until }
                      ),
                      action(
                        tr("Изменить срок доступа пользователя"),
                        "expire-user",
                        user.User,
                        { expires: user.Expires }
                      ),
                    ]}
                  />
                </div>
              </div>
              <div className="flex flex-wrap gap-x-8 gap-y-3">
                {[
                  [
                    tr("Доступно профилей"),
                    tr("{0} из {1}", all.filter(available).length, all.length),
                  ],
                  [
                    tr("Доступ к админке"),
                    user.PanelAccess ? tr("Да") : tr("Нет"),
                  ],
                  [tr("Общий лимит"), amount(user.Global)],
                  [
                    tr("Срок пользователя"),
                    date(user.Expires, g.ExactExpiry?.[user.User]),
                  ],
                ].map(([label, v]) => (
                  <div key={label}>
                    <div className={muted}>{label}</div>
                    <div className="mt-1 text-sm font-medium">{v}</div>
                  </div>
                ))}
              </div>
              {progress?.owner === user.User && progress.groups.length > 0 && (
                <div role="status" className="space-y-2 border-t pt-2">
                  <p>
                    {tr("Применение изменений")} · {progress.subject}
                  </p>
                  {accessProgress(progress, list).map((row) => (
                    <div key={row.id} className={line}>
                      <span>{row.name}</span>
                      {row.status === "superseded" ? (
                        tr("Изменено повторно")
                      ) : row.status === "succeeded" ? (
                        <StatusBadge tone="good">{tr("Применено")}</StatusBadge>
                      ) : row.status === "pending" ? (
                        tr("Ожидает применения")
                      ) : (
                        <Status value={row.status} />
                      )}
                    </div>
                  ))}
                </div>
              )}
              {list.map((node) => {
                const a = model.quotas.get(node.ID)?.get(user.User)
                if (!a || (!a.Until && !a.Quota && node.ID !== g.ID))
                  return null
                const edit = action(
                  tr("Изменить лимит на шлюзе"),
                  "limit",
                  user.User,
                  { quota: a.Quota, expires: a.Until },
                  false,
                  node
                )
                return (
                  <div key={node.ID} className={line + " border-t pt-2"}>
                    <span className="wrap-anywhere">
                      {node.Name} · {amount(a.Quota)}
                      {!!a.Until && (
                        <span className="block text-xs text-muted-foreground">
                          {tr(
                            "Доступ до {0}",
                            date(a.Until, node.ExactUntil?.[a.User])
                          )}
                        </span>
                      )}
                    </span>
                    <Button variant="link" size="sm" onClick={edit.act}>
                      {edit.label}
                    </Button>
                  </div>
                )
              })}
            </CardContent>
          </Card>
          <div className={line}>
            <h2 className="text-sm font-medium">
              {tr("Устройства")} · {children.length}
            </h2>
            <div className="flex min-w-0 flex-wrap gap-2">
              {list.length > 1 && (
                <Picker
                  aria-label={tr("Шлюз")}
                  value={g.ID}
                  onValueChange={switchGateway}
                >
                  {list.map((node) => (
                    <PickerOption key={node.ID} value={node.ID}>
                      {node.Name}
                    </PickerOption>
                  ))}
                </Picker>
              )}
              {!user.Disabled &&
                !model.devices.find((d) => d.id === deviceTarget)?.owner
                  .DeviceDisabled && (
                  <Button onClick={() => issue(user.User, deviceTarget)}>
                    <Plus />
                    {tr("Выдать профиль")}
                  </Button>
                )}
            </div>
          </div>
          {!children.length && <p className={muted}>{tr("Нет устройств")}</p>}
          {ordered.map((device) => {
            const a = device.owner
            return (
              <Card
                key={device.id}
                className={
                  "min-w-0 gap-3 pb-0 " +
                  (focused === device.id ? "ring-foreground/40" : "")
                }
              >
                <CardContent>
                  <div className={line}>
                    <div className="flex min-w-0 flex-wrap items-center gap-2">
                      <Laptop className="size-4" />
                      <CardTitle className="wrap-anywhere">
                        {device.name}
                      </CardTitle>
                      <Status
                        value={
                          a.DeviceDisabled
                            ? "disabled"
                            : a.DeviceExpires &&
                                a.DeviceExpires <= (g.Now ?? g.Seen)
                              ? "stopped"
                              : "enabled"
                        }
                      />
                    </div>
                    <div className="flex items-center gap-1">
                      {toggle(device)}
                      <Actions
                        label={tr("Действия: {0}", device.name)}
                        items={[
                          action(
                            tr("Изменить срок доступа устройства"),
                            "expire-device",
                            device.id,
                            { expires: a.DeviceExpires }
                          ),
                          {
                            label: tr("Выдать профиль"),
                            disabled: a.Disabled || a.DeviceDisabled,
                            act: () => issue(user.User, device.id),
                          },
                        ]}
                      />
                    </div>
                  </div>
                  {!!a.DeviceExpires && (
                    <p className={muted}>
                      {tr("Срок устройства")} ·{" "}
                      {date(a.DeviceExpires, g.ExactDeviceExpiry?.[a.Device])}
                    </p>
                  )}
                  {(a.Disabled || a.DeviceDisabled) && (
                    <p className="mt-2 text-muted-foreground">
                      {a.Disabled
                        ? tr("Сначала включите пользователя.")
                        : tr(
                            "Чтобы вернуть доступ, включите устройство. IP и ключи сохранены."
                          )}
                    </p>
                  )}
                </CardContent>
                <div>
                  {!device.profiles.length && (
                    <p className="border-t px-4 py-3 text-muted-foreground">
                      {tr("Нет профилей")}
                    </p>
                  )}
                  {device.profiles.map((profile) => {
                    const { item: p, gateway: node, server } = profile
                    const end = Number(p.Expires || 0)
                    const exact = Number.isSafeInteger(end)
                      ? undefined
                      : profileExpiry(node, profile.account, end).exact
                    const reasons = profileReasons(profile)
                    const pause = node.Paused?.[p.ID]
                    const command = pause
                      ? action(
                          tr("Включить профиль"),
                          "enable-profile",
                          p.ID,
                          {},
                          false,
                          node
                        )
                      : action(
                          tr("Отключить профиль"),
                          "disable-profile",
                          p.ID,
                          {},
                          false,
                          node
                        )
                    return (
                      <div
                        key={p.ID}
                        onClick={activateRow}
                        className={
                          line +
                          " cursor-pointer border-t px-4 py-2.5 hover:bg-muted " +
                          (page === "profiles" && p.ID === id ? "bg-muted" : "")
                        }
                      >
                        <div className="min-w-0 flex-1 basis-44 wrap-anywhere">
                          <Button
                            variant="link"
                            className="h-auto max-w-full px-0 text-start wrap-anywhere whitespace-normal"
                            data-access-key={"profile/" + p.ID}
                            data-row-primary=""
                            onClick={() => open(node, p)}
                          >
                            {node.Names?.[p.ID] || p.ID}
                          </Button>{" "}
                          <span className="font-mono text-xs text-muted-foreground">
                            {p.Address}
                          </span>
                          <div className={muted}>
                            {[
                              node.Name,
                              node.Names?.[p.Instance] || p.Instance,
                              server && protocolNames[server.Kind],
                            ]
                              .filter(Boolean)
                              .join(" · ")}
                          </div>
                          {!!end && (
                            <div className={muted}>
                              {tr("Доступ до {0}", date(end, exact))}
                            </div>
                          )}
                          {node.Stale && (
                            <div className={muted}>
                              {tr("Последний отчёт")} · {date(node.Seen)}
                            </div>
                          )}
                          {reasons.length > 0 && (
                            <div>{reasons.join(" · ")}</div>
                          )}
                        </div>
                        <Status value={state(node, p)} />
                        {downloads(node, p)}
                        {!a.Disabled &&
                          !a.DeviceDisabled &&
                          (!p.Disabled || pause) &&
                          !node.Revoking?.[p.ID] && (
                            <Button
                              size="sm"
                              variant="outline"
                              onClick={command.act}
                            >
                              {command.label}
                            </Button>
                          )}
                      </div>
                    )
                  })}
                </div>
              </Card>
            )
          })}
        </div>
      )}
    </div>
  )
}
