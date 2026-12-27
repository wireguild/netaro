export type RateUnit = "bits" | "bytes"

const decimal = new Intl.NumberFormat("en-US", { maximumFractionDigits: 2 })
const byteUnits = ["B", "KiB", "MiB", "GiB", "TiB", "PiB", "EiB"]
const bitUnits = ["bit", "kbit", "Mbit", "Gbit", "Tbit", "Pbit", "Ebit"]

function scaled(value: number, base: number, units: string[]) {
  let index = 0
  while (value >= base && index < units.length - 1) {
    value /= base
    index++
  }
  return decimal.format(value) + " " + units[index]
}

export function rate(value: number, unit: RateUnit) {
  return (
    (unit === "bits" ? scaled(value * 8, 1000, bitUnits) : volume(value)) + "/s"
  )
}

export function volume(value: number) {
  return scaled(value, 1024, byteUnits)
}

type Transfer = { rxBytes?: number | undefined; txBytes?: number | undefined }

export function trafficTotals(points: Transfer[]) {
  let rx = 0,
    tx = 0,
    observed = false
  for (const { rxBytes, txBytes } of points) {
    if (rxBytes === undefined || txBytes === undefined) continue
    observed = true
    rx += rxBytes
    tx += txBytes
  }
  return observed ? { rx, tx, total: rx + tx } : undefined
}
