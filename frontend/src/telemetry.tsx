import { gatewayUsage } from "./resource-usage"
import { SegmentDisplay } from "./components/segment-display"
import { useEffect, useState } from "react"
import { bytes, object, type RecordData } from "./api"
import { MonitorText, Readout } from "./monitor"
import { tr } from "./locale"
import { gatewayStatus } from "./overview-status"

function Clock() {
  const [now, setNow] = useState(() => new Date())
  useEffect(() => {
    const timer = window.setInterval(() => setNow(new Date()), 1000)
    return () => window.clearInterval(timer)
  }, [])
  const value = now.toISOString().slice(11, 19)
  return (
    <time dateTime={now.toISOString()} aria-label={value + " UTC"}>
      <SegmentDisplay value={value} />
    </time>
  )
}

export function Telemetry({
  router,
  clients,
  exits,
  volume,
  simulated,
  children,
}: {
  router?: RecordData
  clients: number
  exits: number
  volume: string
  simulated: boolean
  children: React.ReactNode
}) {
  const { cpu, memory } = gatewayUsage(router)
  const rates =
    router && ["online", "running", "up", "ok"].includes(gatewayStatus(router))
      ? object(object(router.runtime).clients)
      : {}
  const metrics = [
    { label: tr("Клиенты"), value: clients, code: "VPN", jp: "端末" },
    { label: tr("Выходы"), value: exits, code: "OUT", jp: "出口" },
    ...(router
      ? [
          {
            label: tr("Приём"),
            value: bytes(rates.rxBps, tr("/с")),
            code: "RX",
            jp: "受信",
          },
          {
            label: tr("Передача"),
            value: bytes(rates.txBps, tr("/с")),
            code: "TX",
            jp: "送信",
          },
          { label: tr("Нагрузка CPU"), value: cpu, code: "CPU", jp: "処理" },
          {
            label: tr("Использование ОЗУ"),
            value: memory,
            code: "RAM",
            jp: "メモリ",
          },
        ]
      : []),
  ]
  return (
    <div className="telemetry">
      <div className="station">
        <span className="monitor-only station-title">
          {tr("Сводка по шлюзам")} <MonitorText>通信状況</MonitorText>
        </span>
        <div className="station-heading">
          <span>{tr("Время")} // UTC</span>
          {children}
        </div>
        <Clock />
        <div className="station-volume">
          {tr("За месяц")} <b>{volume}</b>
          {simulated && tr(" · Демотрафик")}
        </div>
      </div>
      <dl>
        {metrics.map(({ label, value, code, jp }) => (
          <div key={code} data-channel={code}>
            <dt>
              {label}
              <MonitorText>{jp}</MonitorText>
              <span className="channel-code" aria-hidden>
                {code}
              </span>
            </dt>
            <dd>
              <Readout value={value} />
            </dd>
          </div>
        ))}
      </dl>
    </div>
  )
}
