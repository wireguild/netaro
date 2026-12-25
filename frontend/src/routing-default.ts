export function routingPolicies<T extends { Kind: string }>(items: T[]) {
  const policies = items.filter((item) => item.Kind === "policy")
  return {
    policies,
    only: policies.length === 1 ? policies[0] : undefined,
    multiple: policies.length > 1,
  }
}

type Rule = { Destination: string; Exit: string }
type Policy = Record<string, unknown>
const families = ["0.0.0.0/0", "::/0"]
const pool = "netaro-default"

export function routingDefault(policy: Policy | undefined) {
  const rules: Rule[] = Array.isArray(policy?.Rules) ? policy.Rules : []
  const groups = (policy?.Groups ?? {}) as Record<string, string[]>
  const defaults = rules.filter((r) => families.includes(r.Destination))
  const group = defaults[0]?.Exit
  const pair =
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
  const fallbacks = (policy?.BalanceFallbacks ?? {}) as Record<string, string>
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
      return Object.hasOwn(ordinaryFallbacks, exit)
        ? { members: groups[exit], fallback: ordinaryFallbacks[exit] }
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
    members: managed ? groups[group] : [],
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
  Targets: string[]
  ManagedDomains?: string[]
  Disabled?: boolean
  MonthlyBytes?: number
  Block?: boolean
  Upload?: number
  Download?: number
}
export function ruleSets(p?: Policy) {
  return (p?.RuleSets ?? {}) as Record<string, RuleSet>
}
export function ruleName(s: RuleSet) {
  return (
    s.Name || s.Lists?.map((x) => x.Name).join(", ") || s.Manual || s.Targets[0]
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
  const rules: Rule[] = Array.isArray(policy.Rules) ? policy.Rules : []
  const groups = (policy.Groups ?? {}) as Record<string, string[]>
  const reserves = (policy.BalanceFallbacks ?? {}) as Record<string, string>
  const excluded = new Set<string>()
  let used = rules.some((r) => r.Exit === from)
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
