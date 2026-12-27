import { isRecord } from "./json-values.ts"
import parse from "semver/functions/parse.js"

function release(value: unknown) {
  if (typeof value !== "string" || value.trim() !== value) return null
  // Go accepts decimal components wider than Number.MAX_SAFE_INTEGER.
  // Validate the suffix with semver and retain the original core as integers.
  if (value.length > 256) return null
  const match =
    /^v?(0|[1-9]\d*)\.(0|[1-9]\d*)(?:\.(0|[1-9]\d*)([-+].*)?)?$/.exec(value)
  if (!match) return null
  const suffix = parse("0.0.0" + (match[4] ?? ""))
  if (!suffix) return null
  const core = [BigInt(match[1]!), BigInt(match[2]!), BigInt(match[3] ?? 0)]
  const prerelease = suffix.prerelease.map((id) =>
    /^\d+$/.test(String(id)) ? BigInt(id) : String(id)
  )
  return { core, prerelease, build: suffix.build }
}

type Release = NonNullable<ReturnType<typeof release>>

function compare(a: Release, b: Release) {
  for (const [i, n] of a.core.entries()) {
    if (n !== b.core[i]) return n < b.core[i]! ? -1 : 1
  }
  const x = a.prerelease
  const y = b.prerelease
  if (!x.length || !y.length) return y.length - x.length
  for (let i = 0; i < Math.min(x.length, y.length); i++) {
    if (x[i] === y[i]) continue
    if (typeof x[i] !== typeof y[i]) return typeof x[i] === "bigint" ? -1 : 1
    return x[i]! < y[i]! ? -1 : 1
  }
  return x.length - y.length
}

export function versionNumber(value: string) {
  return value.startsWith("v") && release(value) ? value.slice(1) : value
}

export function sameVersion(current: unknown, target: string) {
  if (!target) return false
  if (current === target) return true
  if (typeof current === "string" && isRevision(current) && isRevision(target))
    return (
      current.replace(/^git-/, "").toLowerCase() ===
      target.replace(/^git-/, "").toLowerCase()
    )
  const installed = release(current)
  const next = release(target)
  return !!installed && !!next && compare(installed, next) === 0
}

function isRevision(value: string) {
  const sha = value.startsWith("git-") ? value.slice(4) : value
  return (
    (sha.length === 40 || sha.length === 64) &&
    [...sha.toLowerCase()].every((c) => "0123456789abcdef".includes(c))
  )
}

function canUpgrade(current: unknown, next: Release, channel: unknown) {
  const installed = release(current)
  if (next.prerelease.length && channel !== "unstable") return false
  if (installed) return compare(installed, next) < 0
  if (typeof current !== "string") return false
  return (
    ["devel", "(devel)", "unknown"].includes(current) || isRevision(current)
  )
}

export function newerRelease(
  current: unknown,
  target: string,
  channel: unknown = "stable"
) {
  const next = release(target)
  return (
    !!next &&
    target.length <= 64 &&
    !next.build.length &&
    canUpgrade(current, next, channel)
  )
}

export function releaseLabel(tag: string, latest?: string, prerelease = false) {
  if (!tag) return ""
  if (prerelease || release(tag)?.prerelease.length) return "Pre-release"
  return latest && versionNumber(tag) === versionNumber(latest) ? "Latest" : ""
}

export function releaseStep(
  current: unknown,
  latest: string,
  available: unknown,
  channel: unknown = "stable"
) {
  if (sameVersion(current, latest)) return "installed"
  const next = release(latest)
  if (
    next
      ? !canUpgrade(current, next, channel)
      : channel !== "unstable" || !isRevision(latest)
  )
    return "stop"
  return available === true ? "install" : "stop"
}

// An existing rollout keeps its original order, even when the roster changes.
export function stagedOrder(ids: string[], first: string, planned?: string[]) {
  const order = planned ?? [first, ...ids.filter((id) => id !== first)]
  if (
    order.length < 2 ||
    new Set(order).size !== order.length ||
    order.some((id) => !id || !ids.includes(id))
  )
    return null
  return order
}

export type UpdatePlan = {
  release: string
  version: string
  nodes: string[]
  steps: (
    | (import("./api").OperationRequest & { node: string; id?: string })
    | { node: string; installed: true }
  )[]
  created: number
}

export function isUpdatePlan(value: unknown): value is UpdatePlan {
  if (!isRecord(value)) return false
  const { release, version, nodes, steps, created } = value
  const text = (field: unknown) =>
    typeof field === "string" && field.trim() !== ""
  return (
    text(release) &&
    text(version) &&
    typeof created === "number" &&
    Number.isSafeInteger(created) &&
    created > 0 &&
    Array.isArray(nodes) &&
    nodes.length >= 2 &&
    nodes.every((node) => text(node) && node !== "." && node !== "..") &&
    new Set(nodes).size === nodes.length &&
    Array.isArray(steps) &&
    steps.length > 0 &&
    steps.length <= nodes.length &&
    steps.every(
      (step: unknown, index) =>
        isRecord(step) &&
        step.node === nodes[index] &&
        ("installed" in step
          ? step.installed === true
          : text(step.key) &&
            text(step.scope) &&
            (step.id === undefined || typeof step.id === "string"))
    )
  )
}
