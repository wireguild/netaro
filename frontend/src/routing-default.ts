import {
  isRecord,
  isDictionary,
  isStringList,
  isString,
} from "./json-values.ts"

export function routingPolicies<T extends { Kind: string }>(items: T[]) {
  const policies = items.filter((item) => item.Kind === "policy")
  return {
    policies,
    only: policies.length === 1 ? policies[0] : undefined,
    multiple: policies.length > 1,
  }
}

export type Rule = { Destination: string; Exit: string }
export type RoutingFields = {
  Rules?: Rule[] | null
  Groups?: Record<string, string[]> | null
  BalanceFallbacks?: Record<string, string> | null
  RuleSets?: Record<string, RuleSet> | null
}
type Policy = Record<string, unknown> & RoutingFields

export function isRoutingList(value: unknown): value is List {
  return (
    isRecord(value) &&
    isString(value.ID) &&
    isString(value.Name) &&
    Number.isFinite(value.Count) &&
    Number.isFinite(value.Updated) &&
    (value.Filter === undefined || isString(value.Filter)) &&
    (value.Static === undefined || typeof value.Static === "boolean") &&
    (value.Names === undefined || isString(value.Names))
  )
}
export type RouteList = List & {
  Source: string
  Entries: string
  Failed: boolean
  NetworksOnly: boolean
}
export function isRouteLists(data: unknown): data is RouteList[] {
  return (
    Array.isArray(data) &&
    data.every(
      (value: unknown) =>
        isRecord(value) &&
        isString(value.Source) &&
        isString(value.Entries) &&
        typeof value.Failed === "boolean" &&
        typeof value.NetworksOnly === "boolean" &&
        isRoutingList(value)
    )
  )
}
function isRuleSet(value: unknown): value is RuleSet {
  return (
    isRecord(value) &&
    (value.Targets === null || isStringList(value.Targets)) &&
    (value.Lists === undefined ||
      (Array.isArray(value.Lists) && value.Lists.every(isRoutingList))) &&
    (value.ManagedDomains === undefined ||
      isStringList(value.ManagedDomains)) &&
    ["Name", "Manual"].every(
      (key) => value[key] === undefined || isString(value[key])
    ) &&
    ["Disabled", "Block"].every(
      (key) => value[key] === undefined || typeof value[key] === "boolean"
    ) &&
    ["MonthlyBytes", "Upload", "Download"].every(
      (key) => value[key] === undefined || Number.isFinite(value[key])
    )
  )
}
export function validRoutingFields(
  value: Record<string, unknown>
): value is Policy {
  return (
    (value.Rules == null ||
      (Array.isArray(value.Rules) &&
        value.Rules.every(
          (r: unknown) =>
            isRecord(r) && isString(r.Destination) && isString(r.Exit)
        ))) &&
    (value.Groups == null || isDictionary(value.Groups, isStringList)) &&
    (value.BalanceFallbacks == null ||
      isDictionary(value.BalanceFallbacks, isString)) &&
    (value.RuleSets == null || isDictionary(value.RuleSets, isRuleSet))
  )
}
const families = ["0.0.0.0/0", "::/0"]
const pool = "netaro-default"

export function routingDefault(policy: Policy | undefined) {
  const rules = policy?.Rules ?? []
  const groups = policy?.Groups ?? {}
  const defaults = rules.filter((r) => families.includes(r.Destination))
  const group = defaults[0]?.Exit ?? ""
  const pair =
    group !== "" &&
    defaults.length === 2 &&
    families.every(
      (d, i) =>
        rules.at(i - 2)?.Destination === d && rules.at(i - 2)?.Exit === group
    )
  const legacy =
    !policy?.DefaultBalance &&
    !!policy?.Balance &&
    /^netaro-default(?:-shared)?(?:-\d+)?$/.test(group)
  const managed =
    pair &&
    (policy?.DefaultBalance === group || legacy) &&
    Object.hasOwn(groups, group) &&
    !rules.slice(0, -2).some((r) => r.Exit === group)
  const fallbacks = policy?.BalanceFallbacks ?? {}
  const ordinaryFallbacks = { ...fallbacks }
  if (managed) delete ordinaryFallbacks[group]
  const Groups = { ...groups }
  if (managed) delete Groups[group]
  const Balance =
    !!policy?.Balance &&
    !(managed && legacy && !group.startsWith(pool + "-shared"))
  function current() {
    if (policy?.RequireDomain) return "deny"
    if (managed) return "balance"
    if (pair && (group === "direct" || group === "deny")) return group
    if (pair && !Object.hasOwn(groups, group)) return "exit:" + group
    if (defaults.length) return "custom"
    return !policy || policy.Direct ? "direct" : "deny"
  }
  const mode = current()
  const hidden =
    managed || (pair && mode !== "custom" && !policy?.RequireDomain)
  return {
    mode,
    Balance,
    groups: hidden ? Groups : groups,
    replacesRules: defaults.length > 0 && !managed,
    defaultFamily(number: number) {
      if (!hidden) return
      if (number === rules.length - 1) return "IPv4"
      if (number === rules.length) return "IPv6"
    },
    rules: hidden ? rules.slice(0, -2) : rules,
    ordinaryFallbacks,
    fallback: managed ? (fallbacks[group] ?? "deny") : "deny",
    ruleBalance(exit: string) {
      const members = groups[exit]
      const fallback = ordinaryFallbacks[exit]
      return members &&
        fallback !== undefined &&
        Object.hasOwn(ordinaryFallbacks, exit)
        ? { members, fallback }
        : undefined
    },
    updateRule(
      updated: Rule[],
      previous: string | undefined,
      balance: { members: string[]; fallback: string } | undefined,
      occupied: string[]
    ) {
      const nextGroups = { ...groups }
      const nextFallbacks = { ...fallbacks }
      if (
        previous &&
        Object.hasOwn(ordinaryFallbacks, previous) &&
        !updated.some((r) => r.Exit === previous)
      ) {
        delete nextGroups[previous]
        delete nextFallbacks[previous]
      }
      if (balance) {
        let groupName = "netaro-rule"
        for (
          let i = 2;
          occupied.includes(groupName) || Object.hasOwn(nextGroups, groupName);
          i++
        )
          groupName = "netaro-rule-" + i
        nextGroups[groupName] = balance.members
        nextFallbacks[groupName] = balance.fallback
        updated = updated.map((r) =>
          r.Exit === ":balance" ? { ...r, Exit: groupName } : r
        )
      }
      return {
        Rules: updated,
        Groups: nextGroups,
        BalanceFallbacks: nextFallbacks,
      }
    },
    members: managed ? (groups[group] ?? []) : [],
    change(
      next: string,
      exits: string[],
      occupied: string[],
      fallback = "deny"
    ) {
      if (policy?.RequireDomain && next !== "deny")
        throw Error("Domain-only policy")
      const Rules = rules.filter((r) => !families.includes(r.Destination))
      const result = {
        Direct: next === "direct",
        Balance,
        Rules,
        Groups: { ...Groups },
        DefaultBalance: "",
        BalanceFallbacks: { ...ordinaryFallbacks },
      }
      if (next === "direct" || next === "deny") return result
      let name = next.slice(5)
      if (next === "balance") {
        const members = [...new Set(exits)]
        if (members.length < 2) throw Error("Two exits required")
        name = pool
        for (
          let i = 2;
          occupied.includes(name) || Object.hasOwn(Groups, name);
          i++
        )
          name = pool + "-" + i
        result.Groups[name] = members
        result.DefaultBalance = name
        result.BalanceFallbacks[name] = fallback
      } else if (!next.startsWith("exit:") || !exits.includes(name))
        throw Error("Unknown exit")
      for (const Destination of families)
        Rules.push({ Destination, Exit: name })
      return result
    },
  }
}

export type List = {
  ID: string
  Name: string
  Count: number
  Updated: number
  Filter?: string
  Static?: boolean
  Names?: string
}
export type RuleSet = {
  Name?: string
  Lists?: List[]
  Manual?: string
  Targets: string[] | null
  ManagedDomains?: string[]
  Disabled?: boolean
  MonthlyBytes?: number
  Block?: boolean
  Upload?: number
  Download?: number
}
export function ruleSets(p?: Policy) {
  return p?.RuleSets ?? {}
}
export function ruleName(s: RuleSet | undefined, fallback = "") {
  if (!s) return fallback
  return (
    s.Name ||
    s.Lists?.map((x) => x.Name).join(", ") ||
    s.Manual ||
    s.Targets?.[0] ||
    fallback
  )
}

// Keep the saved order: the gateway hashes each client to a member index.
// Stopping an exit must not remove it when another setting is edited.
export function balanceMembers(
  enabled: string[],
  previous: string[],
  selected: unknown
) {
  if (!Array.isArray(selected)) return []
  const ids = new Set(selected)
  const members = [
    ...previous.filter((id) => ids.has(id)),
    ...enabled.filter((id) => ids.has(id) && !previous.includes(id)),
  ]
  if (members.length < 2) return []
  if (
    members.filter((id) => enabled.includes(id)).length < 2 &&
    (members.length !== previous.length ||
      members.some((id, i) => id !== previous[i]))
  )
    return []
  return members
}

export function exitReferences(policy: Policy, from: string) {
  const rules = policy.Rules ?? []
  const groups = policy.Groups ?? {}
  const reserves = policy.BalanceFallbacks ?? {}
  const excluded = new Set<string>()
  let used = policy.DNSExit === from || rules.some((r) => r.Exit === from)
  for (const [key, ids] of Object.entries(groups)) {
    const fallback = reserves[key]
    if (fallback === from) {
      used = true
      for (const id of ids) excluded.add(id)
    }
    if (!ids.includes(from)) continue
    used = true
    if (fallback) excluded.add(fallback)
    if ((fallback || key === policy.DefaultBalance) && ids.length === 2)
      for (const id of ids) excluded.add(id)
  }
  return { used, excluded }
}
