import { tr } from "./locale"
import type { RecordData } from "./api"

export function eventMessage(event: RecordData) {
  switch (event.msg) {
    case "AmneziaWG server is unavailable.":
      return tr("AmneziaWG стал недоступен.")
    case "AmneziaWG server is available again.":
      return tr("Доступность AmneziaWG восстановлена.")
    default:
      return typeof event.msg === "string" ? event.msg : ""
  }
}
