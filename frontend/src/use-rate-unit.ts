import { useState } from "react"
import type { RateUnit } from "./traffic-units"

const key = "netaro.traffic.rateUnit"

export function useRateUnit() {
  const [unit, setUnit] = useState<RateUnit>(() => {
    try {
      return localStorage.getItem(key) === "bytes" ? "bytes" : "bits"
    } catch {
      return "bits"
    }
  })
  function selectUnit(next: string) {
    if (next !== "bits" && next !== "bytes") return
    setUnit(next)
    try {
      localStorage.setItem(key, next)
    } catch {
      // The switch still works when storage is disabled.
    }
  }
  return { unit, selectUnit }
}
