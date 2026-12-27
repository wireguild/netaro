import { isRecord } from "./json-values.ts"
import { utcMillis } from "./utc.ts"
import type { RecordData } from "./api"

function time(value: unknown) {
  if (typeof value === "number") return value * 1000
  return typeof value === "string" ? utcMillis(value) || 0 : 0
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
      : isRecord(receipt?.result) && receipt.result.reboot === true,
    operationId: receipt?.operationId,
    operation: receipt,
  } as const
}

// The gateway reports a timestamped milestone, not a live process state.
export function lastModuleEvent(log?: string) {
  const line = log?.trim().split("\n").at(-1)
  const match = line?.match(/^(\S+) (\S+)$/)
  if (!match?.[1] || !match[2] || !Number.isFinite(utcMillis(match[1]))) return
  return { at: match[1], stage: match[2] }
}

type Capability = {
  Engine: string
  Build?: string
  Features?: string[]
  Unavailable?: string
}

// Match Resource.SupportsKernelAWG and the agent's per-protocol capabilities.
export function awgEngines(capabilities: Capability[]) {
  return ["awg1.5", "awg2.0", "awg3.1"].map((kind) => {
    const cap = capabilities.find((c) => c.Engine === kind)
    const available = !!cap && !cap.Unavailable
    return {
      kind,
      go: available && cap.Build !== "kernel",
      kernel: available && !!cap.Features?.includes("kernel-awg"),
    }
  })
}

// Protocols in one group share an image. An AWG capability with Build="kernel"
// must never be treated as a container that can be updated or rolled back.
const imageKinds = {
  awg: ["awg3.1", "awg2.0", "awg1.5", "awg-exit"],
  xray: ["vless", "shadowsocks"],
  pki: ["openvpn-tcp", "openvpn-udp", "ikev2"],
  egress: ["warp-exit", "socks5-exit"],
}
export type ImageGroup = keyof typeof imageKinds

export function engineImage<T extends Capability>(
  caps: T[],
  group: ImageGroup
) {
  return imageKinds[group]
    .map((kind) =>
      caps.find((c) => c.Engine === kind && c.Build?.startsWith("sha256:"))
    )
    .find((c) => c !== undefined)
}

export function containerEvent(status?: string) {
  const match = status?.match(
    /^(\S+) (check|update|rollback|list) (all|awg|xray|pki|egress) (.+)$/
  )
  if (!match) return
  const [, at, action, group, result] = match
  if (!at || !action || !group || !result || !Number.isFinite(utcMillis(at)))
    return
  return { at, action, group, result }
}

export function runningEngine(
  item: {
    Kind: string
    Generation: number
    Disabled: boolean
    KernelAWG?: unknown
  },
  status?: RecordData
) {
  if (
    item.Disabled ||
    !status ||
    status.State !== "running" ||
    status.Generation !== item.Generation ||
    status.Applied !== item.Generation ||
    status.Problem ||
    status.Missing
  )
    return
  if (item.Kind === "wireguard") return "wg"
  if (["awg1.5", "awg2.0", "awg3.1"].includes(item.Kind))
    return item.KernelAWG ? "kernel" : "awg"
}

export type EngineRequest = {
  previousJob: unknown
  previousStatus?: string
  seen: number
}

// A successful job receipt only confirms that systemd accepted the request.
export function launchState(
  job: RecordData | undefined,
  status: string | undefined,
  seen: number,
  request?: EngineRequest
) {
  if (job?.Result === "pending") return "queued"
  if (!request) return
  const fresh = job && job.ID !== request.previousJob
  if (fresh && job.Result !== "done") return "failed"
  if (status && status !== request.previousStatus) return
  if (seen - request.seen > 90) return "unconfirmed"
  return fresh ? "starting" : "queued"
}

export function moduleProgress(
  log: string | undefined,
  seen: number,
  uptime?: number
) {
  const events = (log ?? "")
    .trim()
    .split("\n")
    .flatMap((line) => lastModuleEvent(line) ?? [])
  const last = events.at(-1)
  if (!last) return
  const age = seen - utcMillis(last.at) / 1000
  // The installer log survives a gateway reboot.
  if (last.stage === "reboot" && uptime && age > uptime) return
  const finished = ["failed", "ready", "reboot"].includes(last.stage)
  const delayed = !finished && age > 15 * 60
  return { events, last, delayed, busy: !finished && !delayed }
}
