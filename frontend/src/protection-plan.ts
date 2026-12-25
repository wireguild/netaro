import type { DraftPolicy, Policy } from "./protection"
import type { RecordData } from "./api"

export function policyFromDraft(p: DraftPolicy, trusted: string): Policy {
  return {
    ...p,
    Rules: p.Rules.map(({ draftID: _draftID, ...rule }) => rule),
    Trusted: trusted.split(/[,\s]+/).filter(Boolean),
    Access:
      p.Access &&
      Object.fromEntries(
        Object.entries(p.Access).map(([id, grant]) => [
          id,
          { ...grant, Networks: grant.Networks?.filter(Boolean) },
        ])
      ),
  }
}

export function shared(p: Policy) {
  return {
    ...p,
    DenyPanel: undefined,
    DenyVPN: undefined,
    Access: null,
    Profiles: null,
  }
}

export function forGateway(template: Policy, current: Policy): Policy {
  return {
    ...template,
    Access: current.Access,
    Profiles: current.Profiles,
    DenyVPN: current.DenyVPN,
    DenyPanel: current.DenyPanel,
  }
}

function canonical(value: unknown) {
  return JSON.stringify(value, (_, v) =>
    v && typeof v === "object" && !Array.isArray(v)
      ? Object.fromEntries(
          Object.entries(v).sort(([a], [b]) => a.localeCompare(b))
        )
      : v
  )
}

// Only subscriptions can be changed without testing gateway access.
// Unlike template comparisons, this must include local grants and restrictions.
export function protectionChanged(before: Policy, after: Policy) {
  return (
    canonical({ ...before, Notify: undefined }) !==
    canonical({ ...after, Notify: undefined })
  )
}

export function differences(before: Policy, after: Policy) {
  const normalize = (p: Policy) => ({
    ...shared(p),
    Rules: p.Rules ?? [],
    Trusted: p.Trusted ?? [],
    Notify: p.Notify ?? {},
  })
  const a = normalize(before),
    b = normalize(after)
  return (Object.keys(b) as (keyof Policy)[]).filter(
    (key) => canonical(a[key]) !== canonical(b[key])
  )
}

export type Target = { base: string; name: string; state: RecordData }
