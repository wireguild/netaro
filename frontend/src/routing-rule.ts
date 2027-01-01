import { normalizeDestination, isDomainTarget } from "./routing-dns"
import { RuleDNSError } from "./list-error"
import { tr } from "./locale"
import { uuidV7, type RecordData } from "./api"
import type { Item } from "./master"
import { isRoutingList, ruleSets, type List } from "./routing-default"
export function reference(source: List, settings: List = source): List {
  const { ID, Name, Updated, Count } = source
  const { Filter, Static, Names } = settings
  return {
    ID,
    Name: Name || ID,
    Updated,
    Count,
    ...(Filter !== undefined && { Filter }),
    ...(Static !== undefined && { Static }),
    ...(Names !== undefined && { Names }),
  }
}
export function readRule(form: FormData): RecordData {
  return {
    ...Object.fromEntries(form),
    dns: String(form.get("dns") ?? "").trim(),
    members: form.getAll("members"),
    enabled: form.has("enabled"),
    lists: JSON.parse(String(form.get("lists"))),
  }
}

// The full byte range fits in a safe integer, but rounding to a JS number
// in GB first can lose a byte. Shift the decimal point in text instead.
export function monthlyInput(bytes = 0) {
  if (!bytes) return ""
  const digits = String(bytes).padStart(10, "0")
  return (digits.slice(0, -9) + "." + digits.slice(-9)).replace(/\.?0+$/, "")
}

function monthlyBytes(input: unknown) {
  if (!input) return 0
  const [amount, exponent = "0"] = String(input).split(/e/i)
  return Math.round(Number(amount + "e" + (Number(exponent) + 9)))
}

export async function saveTargets(
  policy: Item | undefined,
  index: number | undefined,
  v: RecordData,
  signal: AbortSignal
) {
  if (v.refreshing) throw Error(tr("Дождитесь обновления списка."))
  const rules = policy?.Rules ?? []
  const previous = index === undefined ? undefined : rules[index]?.Destination
  const sets = { ...ruleSets(policy) }
  const old = previous ? sets[previous] : undefined
  if (previous) delete sets[previous]
  const domains = { ...policy?.Domains }
  const managed = new Set(
    Object.values(ruleSets(policy)).flatMap((s) => s.ManagedDomains ?? [])
  )
  // Older standalone rules have no ManagedDomains metadata. Transfer
  // ownership on edit so removing the last reference also stops DNS lookups.
  if (
    previous &&
    !old &&
    Object.hasOwn(domains, previous) &&
    !domains[previous]?.length
  )
    managed.add(previous)
  for (const name of managed) if (!domains[name]?.length) delete domains[name]
  function syncDomains() {
    for (const s of Object.values(sets)) {
      if (s.Disabled) continue
      for (const name of s.ManagedDomains ?? []) domains[name] ??= []
      if (previous && managed.has(previous) && s.Targets?.includes(previous))
        domains[previous] ??= []
    }
    for (const [i, r] of rules.entries())
      if (i !== index && managed.has(r.Destination))
        domains[r.Destination] ??= []
  }
  if (v.remove) {
    syncDomains()
    return { sets, domains }
  }
  if (v.toggle && old && previous) {
    if (
      v.enabled &&
      !policy?.DNS &&
      old.ManagedDomains?.some((name) => !domains[name]?.length)
    )
      throw new RuleDNSError(
        tr("Для доменных правил укажите основной DNS политики.")
      )
    sets[previous] = { ...old, Disabled: !v.enabled }
    syncDomains()
    return { Destination: previous, sets, domains }
  }
  const ManagedDomains: string[] = []
  const Manual = normalizeDestination(String(v.destination ?? ""))
  const Lists: unknown = v.lists
  if (!Array.isArray(Lists) || !Lists.every(isRoutingList))
    throw Error(tr("Сервер вернул ответ в неожиданном формате."))
  const Name = String(v.ruleName ?? "").trim()
  const targets = new Set<string>()
  if (Manual) targets.add(Manual)
  signal.throwIfAborted()
  if (!targets.size && !Lists.length)
    throw Error(tr("Выберите список или укажите адрес вручную."))
  for (const d of targets) {
    if ((d === "0.0.0.0/0" || d === "::/0") && d !== previous)
      throw Error(
        tr("Для маршрута по умолчанию выберите выход в строке «По умолчанию».")
      )
    if (isDomainTarget(d)) {
      if (!Object.hasOwn(domains, d)) {
        if (v.enabled && !policy?.DNS && !v.dns)
          throw new RuleDNSError(
            tr("Для доменных правил укажите основной DNS политики.")
          )
        ManagedDomains.push(d)
      }
    }
  }
  const MonthlyBytes = monthlyBytes(v.monthly),
    Download = Math.round(Number(v.download ?? 0) * 125000),
    Upload = Math.round(Number(v.upload ?? 0) * 125000)
  if (
    !old &&
    !Name &&
    !Lists.length &&
    !ManagedDomains.length &&
    !MonthlyBytes &&
    !Download &&
    !Upload &&
    v.enabled
  ) {
    syncDomains()
    return { Destination: Manual, sets, domains }
  }
  if (Manual === "0.0.0.0/0" || Manual === "::/0")
    throw Error(
      tr("Для маршрута по умолчанию выберите выход в строке «По умолчанию».")
    )
  const Destination = old && previous ? previous : "@" + uuidV7()
  sets[Destination] = {
    Name,
    Manual,
    Lists,
    Targets: Lists.length ? [] : [...targets],
    ManagedDomains,
    MonthlyBytes,
    Download,
    Upload,
    Block: v.quotaAction === "deny",
    Disabled: !v.enabled,
  }
  syncDomains()
  return { Destination, sets, domains }
}
