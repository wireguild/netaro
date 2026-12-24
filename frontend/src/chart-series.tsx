import { tr } from "./locale"
import type { TrafficKey } from "./traffic-history"
import type { ChartConfig } from "@/components/ui/chart"
export const config = {
  cpu: { label: "CPU", color: "var(--success)" },
  memory: { label: tr("Использование ОЗУ"), color: "var(--chart-2)" },
  latency: { label: tr("Задержка"), color: "var(--chart-latency)" },
  rx: {
    label: tr("Входящий"),
    color: "var(--chart-rx)",
  },
  tx: { label: tr("Исходящий"), color: "var(--chart-2)" },
} satisfies ChartConfig

export const patterns = {
  cpu: undefined,
  memory: "8 3",
  rx: undefined,
  tx: "8 3",
  latency: "2 3",
}

export function SeriesMark({ series }: { series: TrafficKey }) {
  return (
    <svg
      aria-hidden="true"
      width="21"
      height="8"
      viewBox="0 0 21 8"
      className="series-mark shrink-0"
    >
      <path
        d="M0 4H21"
        stroke={config[series].color}
        strokeWidth={2}
        strokeDasharray={patterns[series]}
      />
    </svg>
  )
}
