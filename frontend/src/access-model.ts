import type { Account, Gateway, Item } from "./master"
import { tr } from "./locale"
import { exactSeconds } from "./utc"

export function profileExpiry(g: Gateway, a: Account, end: number) {
  const limits = [
    {
      value: a.Expires,
      raw: g.ExactExpiry?.[a.User],
      source: tr("Срок пользователя"),
    },
    {
      value: a.DeviceExpires,
      raw: g.ExactDeviceExpiry?.[a.Device],
      source: tr("Срок устройства"),
    },
    {
      value: a.Until,
      raw: g.ExactUntil?.[a.User],
      source: tr("На шлюзе") + " · " + g.Name,
    },
  ].filter((limit) => limit.value === end)
  if (Number.isSafeInteger(end))
    return { exact: undefined, sources: limits.map((l) => l.source) }

  // Distinct int64 deadlines can round to the same JSON number.
  let exact: string | undefined
  for (const limit of limits) {
    const raw = exactSeconds(end, limit.raw)
    if (!raw) return { exact: undefined, sources: [] }
    if (!exact || BigInt(raw) < BigInt(exact)) exact = raw
  }
  return {
    exact,
    sources: limits.filter((l) => l.raw === exact).map((l) => l.source),
  }
}

export function isDirectoryPage(page: string, id: string, gateways: number) {
  return (
    page === "users" ||
    page === "devices" ||
    (page === "profiles" && id === "all" && gateways > 1)
  )
}

export function profileView(
  g: Gateway,
  page: string,
  id: string,
  gateways: number
) {
  const profiles = page === "profiles"
  const allGateways = profiles && isDirectoryPage(page, id, gateways)
  const archive = profiles && (id === "archive" || g.Released?.[id] === true)
  const archived = profiles
    ? g.Items.filter((i) => i.Kind === "profile" && g.Released?.[i.ID] === true)
    : []
  return { allGateways, archive, archived }
}

export type AccessProfile = {
  gateway: Gateway
  item: Item
  account: Account
  server?: Item
}
type Entry = {
  id: string
  name: string
  owner: Account
  profiles: AccessProfile[]
  search: string
  device?: string
}
const nameOrder = new Intl.Collator(undefined, { numeric: true })
export const compareAccessNames = nameOrder.compare

export function directory(g: Gateway, list: Gateway[]) {
  const people = new Map<string, Entry>()
  const devices = new Map<string, Entry>()
  const children = new Map<string, Entry[]>()
  const profiles: Entry[] = []
  const quotas = new Map<string, Map<string, Account>>()
  for (const a of g.Accounts) {
    const name = a.Name || a.User
    let owned = children.get(a.User)
    if (!owned) {
      owned = []
      people.set(a.User, {
        id: a.User,
        name,
        owner: a,
        profiles: [],
        search: [name, a.User].join(" "),
      })
      children.set(a.User, owned)
    }
    if (!a.Device) continue
    const device = g.Names?.[a.Device] || a.Device
    const entry: Entry = {
      id: a.Device,
      device: a.Device,
      name: device,
      owner: a,
      profiles: [],
      search: [name, a.User, device, a.Device].join(" "),
    }
    devices.set(a.Device, entry)
    owned.push(entry)
  }
  for (const gateway of list) {
    const accounts = new Map(gateway.Accounts.map((a) => [a.Device, a]))
    quotas.set(gateway.ID, new Map(gateway.Accounts.map((a) => [a.User, a])))
    const items = new Map(gateway.Items.map((item) => [item.ID, item]))
    for (const item of gateway.Items) {
      if (item.Kind !== "profile" || gateway.Released?.[item.ID]) continue
      const account = accounts.get(item.Device)
      const device = devices.get(item.Device)
      if (!account || !device) continue
      const server = items.get(item.Instance)
      const profile = { gateway, item, account, ...(server && { server }) }
      const name = gateway.Names?.[item.ID] || item.ID
      const terms = [
        name,
        item.ID,
        item.Address,
        item.Address6,
        gateway.Name,
        gateway.Names?.[item.Instance],
        server?.Kind,
      ].join(" ")
      profiles.push({
        id: item.ID,
        device: item.Device,
        name,
        owner: account,
        profiles: [profile],
        search: [
          account.Name,
          account.User,
          device.name,
          item.Device,
          terms,
        ].join(" "),
      })
      device.profiles.push(profile)
      device.search += " " + terms
      people.get(account.User)?.profiles.push(profile)
    }
  }
  for (const [id, person] of people)
    person.search +=
      " " + (children.get(id) ?? []).map((d) => d.search).join(" ")
  const sort = (rows: Entry[]) =>
    rows.sort((a, b) => compareAccessNames(a.name, b.name))
  return {
    users: sort([...people.values()]),
    devices: sort([...devices.values()]),
    profiles: sort(profiles),
    children,
    quotas,
  }
}

export function restrictions(a: Account, now: number) {
  const reasons: string[] = []
  if (a.Disabled) reasons.push(tr("Отключён пользователь"))
  if (a.DeviceDisabled) reasons.push(tr("Отключено устройство"))
  if (a.Expires && a.Expires <= now) reasons.push(tr("Истёк срок пользователя"))
  if (a.DeviceExpires && a.DeviceExpires <= now)
    reasons.push(tr("Истёк срок устройства"))
  if (a.Until && a.Until <= now) reasons.push(tr("Истёк срок доступа на шлюзе"))
  return reasons
}
export function restrictionReason(reason: string, gatewayName: string) {
  const labels: Record<string, string> = {
    "monthly limit": tr(
      "Исчерпан лимит пользователя на шлюзе «{0}» за календарный месяц (UTC)",
      gatewayName
    ),
    "global confirmation required": tr("Ожидается подтверждение общего лимита"),
    "accounting uncertain": tr("Нет точных данных о расходе"),
    "clock confirmation required": tr("Требуется сверка времени"),
    "measurement required": tr("Ожидается замер трафика"),
    expired: tr("Срок доступа истёк"),
    "permission expired": tr("Истекло разрешение шлюза"),
  }
  return labels[reason] || reason
}
export function profileReasons({
  gateway: g,
  item: p,
  account,
  server,
}: AccessProfile) {
  if (g.Released?.[p.ID]) return []
  const reasons = restrictions(account, g.Now ?? g.Seen)
  if (g.Paused?.[p.ID]) reasons.push(tr("Профиль на паузе"))
  if (
    p.Disabled &&
    !g.Inherited?.[p.ID] &&
    !g.Paused?.[p.ID] &&
    !g.Revoking?.[p.ID]
  )
    reasons.push(tr("Причина отключения неизвестна"))
  if (server?.Disabled) reasons.push(tr("Сервер остановлен"))
  const st = g.States[p.ID]
  if (
    st?.Blocked &&
    (g.AwaitingRevision || (!g.Stale && st.Applied === p.Generation))
  ) {
    if (
      st.Blocked !== "expired" ||
      ![account.Expires, account.DeviceExpires, account.Until].some(
        (end) => end && end <= (g.Now ?? g.Seen)
      )
    ) {
      const cause = restrictionReason(st.Blocked, g.Name)
      reasons.push(
        g.AwaitingRevision ? tr("По последнему отчёту — {0}", cause) : cause
      )
    }
  }
  return reasons
}
export function available(profile: AccessProfile) {
  const { item: p, gateway: g } = profile
  const st = g.States[p.ID]
  return (
    !g.Stale &&
    !p.Disabled &&
    !g.Revoking?.[p.ID] &&
    !st?.Problem &&
    st?.Applied === p.Generation &&
    st.State === "running" &&
    !profileReasons(profile).length
  )
}
export function occupied(g: Gateway, values: Record<string, unknown>) {
  if (
    !values.device ||
    values.device === "+" ||
    !g.Accounts.some(
      (a) => a.User === values.owner && a.Device === values.device
    )
  )
    return
  return g.Items.find(
    (p) =>
      p.Kind === "profile" &&
      p.Instance === values.instance &&
      p.Device === values.device &&
      !g.Released?.[p.ID]
  )
}

export function relatedProfiles(
  gateways: Gateway[],
  target: string,
  device: boolean
) {
  return gateways.flatMap((gateway) => {
    const profiles = gateway.Items.filter(
      (p) =>
        p.Kind === "profile" &&
        !gateway.Released?.[p.ID] &&
        !gateway.Revoking?.[p.ID] &&
        (device ? p.Device : p.Owner) === target
    )
    return profiles.length ? [{ gateway, profiles }] : []
  })
}

export type AccessUpdate = {
  owner: string
  subject: string
  source: string
  revision: number
  disabled: boolean
  groups: {
    id: string
    name: string
    profiles: { id: string; generation: number }[]
  }[]
}

// Match refreshProfiles: an inherited block clears only if both parents
// permit access. An independent pause or a legacy block must survive.
export function affectedGroups(
  groups: ReturnType<typeof relatedProfiles>,
  device: boolean,
  disabled: boolean
): AccessUpdate["groups"] {
  return groups.flatMap(({ gateway, profiles }) => {
    const accounts = new Map(gateway.Accounts.map((a) => [a.Device, a]))
    const changed = profiles.filter((p) => {
      if (disabled) return !p.Disabled
      const a = accounts.get(p.Device)
      return (
        p.Disabled &&
        gateway.Inherited?.[p.ID] &&
        !gateway.Paused?.[p.ID] &&
        a &&
        !(device ? a.Disabled : a.DeviceDisabled)
      )
    })
    return changed.length
      ? [
          {
            id: gateway.ID,
            name: gateway.Name,
            profiles: changed.map((p) => ({
              id: p.ID,
              generation: p.Generation + 1,
            })),
          },
        ]
      : []
  })
}

export function accessProgress(update: AccessUpdate, list: Gateway[]) {
  const source = list.find((g) => g.ID === update.source)
  return update.groups.map((group) => {
    const g = list.find((node) => node.ID === group.id)
    const status = () => {
      if (!g) return "unknown"
      if (!source) return "unknown"
      if (source.Revision < update.revision)
        return g.Stale && !g.AwaitingRevision ? "stale" : "pending"
      const items = new Map(g.Items.map((p) => [p.ID, p]))
      for (const { id, generation } of group.profiles) {
        const p = items.get(id)
        if (!p || g.Released?.[id]) return "unknown"
        if (p.Generation !== generation || !!p.Disabled !== update.disabled)
          return "superseded"
      }
      if (g.AwaitingRevision) return "pending"
      if (g.Stale) return "stale"
      if (
        group.profiles.some(
          ({ id }) => g.States[id]?.Problem || g.States[id]?.State === "error"
        )
      )
        return "error"
      if (
        g.Report.Applied !== g.Revision ||
        group.profiles.some(
          ({ id, generation }) => g.States[id]?.Applied !== generation
        )
      )
        return "pending"
      return "succeeded"
    }
    return { id: group.id, name: g?.Name || group.name, status: status() }
  })
}

export function hiddenSelectionCount(selected: Item[], matching: Item[]) {
  const visible = new Set(matching.map((p) => p.ID))
  return selected.filter((p) => !visible.has(p.ID)).length
}

// Keep local server/exit commands scoped to the current gateway, while making
// profiles on every gateway discoverable from either tunnel address.
export function searchResources(
  gateways: Gateway[],
  activeID?: string,
  onlyPolicy?: Item
) {
  return gateways.flatMap((node) =>
    node.Items.filter((item) =>
      node.ID === activeID ? item !== onlyPolicy : item.Kind === "profile"
    ).map((item) => ({
      node,
      item,
      keywords: [
        node.Names?.[item.ID] || "",
        node.Name,
        item.Kind,
        item.Address,
        String(item.Address6 || ""),
        item.Endpoint,
      ].filter(Boolean),
    }))
  )
}
