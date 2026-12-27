import { isRecord } from "./json-values.ts"
import type { SemVer } from "semver"
import parse from "semver/functions/parse.js"

function release(value: unknown) {
  if (typeof value !== "string" || value.trim() !== value) return null
  // Older tags omit the patch number.
  return (
    parse(value) ?? (value.split(".").length === 2 ? parse(value + ".0") : null)
  )
}

export function versionNumber(value: string) {
  return value.startsWith("v") && release(value) ? value.slice(1) : value
}

export function sameVersion(current: unknown, target: string) {
  if (!target) return false
  if (current === target) return true
  const installed = release(current)
  const next = release(target)
  return !!installed && !!next && installed.compare(next) === 0
}

function isRevision(value: string) {
  const sha = value.startsWith("git-") ? value.slice(4) : value
  return (
    (sha.length === 40 || sha.length === 64) &&
    [...sha.toLowerCase()].every((c) => "0123456789abcdef".includes(c))
  )
}

function canUpgrade(current: unknown, next: SemVer, channel: unknown) {
  const installed = release(current)
  if (next.prerelease.length && channel !== "unstable") return false
  if (installed) return installed.compare(next) < 0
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
