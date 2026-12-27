import type { DraftPolicy, Policy } from "./protection"
import type { RecordData } from "./api"
import {
  isRecord,
  isDictionary,
  isString,
  isStringList,
} from "./json-values.ts"

const flags = [
  "VPNOnly",
  "Escalate",
  "LogDrops",
  "Enabled",
  "DefaultDeny",
  "Isolate",
  "AutoBan",
] as const
const numbers = [
  "PanelPort",
  "SSHPort",
  "Threshold",
  "Window",
  "Duration",
] as const
const sharedKeys = [
  ...flags,
  ...numbers,
  "Trusted",
  "Rules",
  "Notify",
] as const satisfies readonly (keyof Policy)[]

function validPolicy(p: RecordData): p is Policy {
  return (
    flags.every((key) => typeof p[key] === "boolean") &&
    numbers.every((key) => Number.isSafeInteger(p[key])) &&
    isStringList(p.Trusted) &&
    Array.isArray(p.Rules) &&
    p.Rules.every(
      (r: unknown) =>
        isRecord(r) &&
        isString(r.Protocol) &&
        isString(r.Source) &&
        typeof r.Deny === "boolean" &&
        Number.isSafeInteger(r.Port) &&
        Number.isSafeInteger(r.Until) &&
        (r.Family === undefined || isString(r.Family)) &&
        (r.Destination === undefined || isString(r.Destination))
    ) &&
    isDictionary(p.Profiles, isString) &&
    (p.Notify === undefined ||
      (isRecord(p.Notify) &&
        Object.values(p.Notify).every((v) => typeof v === "boolean"))) &&
    (p.DenyPanel === undefined || isStringList(p.DenyPanel)) &&
    (p.DenyVPN === undefined || isStringList(p.DenyVPN)) &&
    (p.Access === undefined ||
      (isRecord(p.Access) &&
        Object.values(p.Access).every(
          (grant) =>
            isRecord(grant) &&
            ["SSH", "Panel", "Docker", "Peers"].every(
              (key) =>
                grant[key] === undefined || typeof grant[key] === "boolean"
            ) &&
            (grant.Networks === undefined || isStringList(grant.Networks))
        )))
  )
}

// Go encodes nil slices and maps as null. Local grants are absent in shared templates.
export function readPolicy(value: unknown): Policy | undefined {
  if (!isRecord(value)) return
  const p: RecordData = {
    ...value,
    Profiles: value.Profiles ?? {},
    Trusted: value.Trusted ?? [],
    Rules: value.Rules ?? [],
  }
  for (const key of ["Access", "Notify", "DenyPanel", "DenyVPN"])
    if (p[key] === null) delete p[key]
  return validPolicy(p) ? p : undefined
}

export function policyFromDraft(p: DraftPolicy, trusted: string): Policy {
  return {
    ...p,
    Rules: p.Rules.map(({ draftID: _draftID, ...rule }) => rule),
    Trusted: trusted.split(/[,\s]+/).filter(Boolean),
    ...(p.Access && {
      Access: Object.fromEntries(
        Object.entries(p.Access).map(([id, grant]) => [
          id,
          {
            ...grant,
            ...(grant.Networks && { Networks: grant.Networks.filter(Boolean) }),
          },
        ])
      ),
    }),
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
  const { Access, Profiles, DenyVPN, DenyPanel } = current
  const result = { ...template, Profiles }
  if (Access === undefined) delete result.Access
  else result.Access = Access
  if (DenyVPN === undefined) delete result.DenyVPN
  else result.DenyVPN = DenyVPN
  if (DenyPanel === undefined) delete result.DenyPanel
  else result.DenyPanel = DenyPanel
  return result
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
  return sharedKeys.filter((key) => canonical(a[key]) !== canonical(b[key]))
}

export type Target = { base: string; name: string; state: RecordData }
