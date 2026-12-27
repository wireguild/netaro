import { useEffect, useState } from "react"
import { num } from "./api"
import { SegmentDisplay } from "./components/segment-display"
import { tr } from "./locale"
import "./styles/rollback-countdown.css"

export function RollbackCountdown({
  remaining,
  receivedAt,
}: {
  remaining: unknown
  receivedAt?: number
}) {
  const seconds = num(remaining)
  if (seconds === undefined)
    return <span>{tr("Автооткат через {0} s", "—")}</span>
  return (
    <Countdown
      key={receivedAt ?? seconds}
      seconds={seconds}
      {...(receivedAt !== undefined && { receivedAt })}
    />
  )
}

function Countdown({
  seconds,
  receivedAt,
}: {
  seconds: number
  receivedAt?: number
}) {
  // The server supplies whole seconds. Interpolate locally between polls.
  const [deadline] = useState(() => (receivedAt ?? Date.now()) + seconds * 1000)
  const [left, setLeft] = useState(() =>
    Math.max(0, Math.ceil((deadline - Date.now()) / 1000))
  )
  useEffect(() => {
    let timer: number
    function tick() {
      const ms = deadline - Date.now()
      setLeft(Math.max(0, Math.ceil(ms / 1000)))
      if (ms > 0) timer = window.setTimeout(tick, ms % 1000 || 1000)
    }
    tick()
    return () => window.clearTimeout(timer)
  }, [deadline])
  const time = [Math.floor(left / 60), left % 60]
    .map((n) => String(n).padStart(2, "0"))
    .join(":")
  return (
    <span className="rollback-countdown" role="timer" aria-live="off">
      <span className="sr-only">{tr("Автооткат через {0} s", left)}</span>
      <span aria-hidden>{tr("Автооткат через")}</span>
      <span className="rollback-digits" aria-hidden>
        <SegmentDisplay value={time} />
      </span>
    </span>
  )
}
