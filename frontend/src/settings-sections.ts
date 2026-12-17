import { clusterMode } from "./api"
import { tr } from "./locale"

const security = ["security", tr("Безопасность")] as const
const https = ["tls", "HTTPS"] as const
export const clusterSections = [
  ["general", tr("Основное")],
  security,
  https,
  ["api", tr("API и интеграции")],
  ["templates", tr("Шаблоны защиты")],
  ["maintenance", tr("Обслуживание")],
  ["security-log", tr("Журнал безопасности")],
] as const
export const settingsTitle = clusterMode
  ? tr("Настройки шлюза")
  : tr("Настройки")
export const gatewaySections = [
  ["general", tr("Основное")],
  ...(!clusterMode ? [security, https] : []),
  ["list-sources", tr("Источники списков")],
  ["backup", tr("Резервные копии")],
  ["notifications", "Telegram"],
  ["diagnostics", tr("Обслуживание")],
] as const
