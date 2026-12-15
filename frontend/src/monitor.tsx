import "./styles/monitor.css"

export function MonitorText({ children }: { children: string }) {
  return (
    <span className="monitor-text" aria-hidden="true" lang="ja">
      {children}
    </span>
  )
}

export function Readout({ value }: { value: string | number }) {
  const match = typeof value === "string" && /^(.*) ([^ ]+)$/.exec(value)
  return (
    <span className="readout">
      {match ? (
        <>
          {match[1]}
          <span className="readout-unit"> {match[2]}</span>
        </>
      ) : (
        value
      )}
    </span>
  )
}
