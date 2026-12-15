import type { RecordData } from "./api"

function time(value: unknown) {
  if (typeof value === "number") return value * 1000
  return typeof value === "string" ? Date.parse(value) || 0 : 0
}

function phase(state: unknown) {
  switch (state) {
    case "idle":
    case "queued":
    case "running":
    case "done":
    case "failed":
      return state
    case "succeeded":
      return "done"
    default:
      return "unknown"
  }
}

// An installation started by engine selection may have no journal entry.
// A master and its gateway can also assign different IDs to the same job.
export function installationStatus(
  job: RecordData,
  operation?: RecordData,
  previousStarted?: number
) {
  const hasJob = !!job.state && job.state !== "idle"
  const gatewayId = operation?.panelOperationId || operation?.operationId
  const sameId = !!job.operationId && job.operationId === gatewayId
  const started = time(job.started)
  const requested = time(operation?.startedAt)
  const finished = time(operation?.finishedAt)
  const newer = hasJob && !sameId && finished > 0 && started > finished
  const previous =
    !sameId &&
    ((!!job.operationId && !!operation?.panelOperationId) ||
      (job.started === previousStarted && previousStarted !== undefined) ||
      (requested > 0 &&
        started > 0 &&
        started < requested &&
        previousStarted === undefined))
  const active =
    operation?.state === "queued" ||
    operation?.state === "running" ||
    operation?.recovering === true
  const standalone =
    !operation ||
    newer ||
    (job.state === "running" && !active && !previous && !sameId)
  const matches = hasJob && (standalone || !previous)
  const receipt = standalone ? undefined : operation
  const state =
    matches && (job.state === "running" || !active || sameId)
      ? job.state
      : receipt?.recovering
        ? "running"
        : receipt?.state
  return {
    state: phase(state ?? "idle"),
    started: matches ? job.started : receipt?.startedAt,
    log:
      matches && Array.isArray(job.log)
        ? job.log.filter((line): line is string => typeof line === "string")
        : [],
    reboot: matches
      ? job.reboot === true
      : (receipt?.result as RecordData | undefined)?.reboot === true,
    operationId: receipt?.operationId,
    operation: receipt,
  } as const
}
