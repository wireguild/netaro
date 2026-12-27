import { tr } from "./locale.ts"

// Convert internationalized domain names without accepting URLs or credentials.
export function traceAddress(input: string) {
  const name = input.trim()
  if (/^[\p{L}\p{M}\p{N}.-]+$/u.test(name) && /[^\p{ASCII}]/u.test(name)) {
    try {
      return new URL("https://" + name).hostname
    } catch {
      return name
    }
  }
  return name
}

export async function traceError(response: Response) {
  switch ((await response.text()).trim()) {
    case "invalid":
      return tr("Введите IP-адрес или доменное имя без протокола и пути.")
    case "stale":
      return tr("Нет актуального отчёта шлюза. Дождитесь синхронизации.")
    case "policy_changed":
      return tr("Политика отключена или изменилась. Обновите страницу.")
    case "profile":
      return tr("Клиент больше не связан с этой политикой.")
    case "busy":
      return tr(
        "Шлюз уже проверяет другой домен. Повторите через несколько секунд."
      )
    case "unsupported":
      return tr("Обновите агент шлюза для проверки доменов через DNS.")
    case "gateway_timeout":
      return tr("Шлюз не ответил на запрос проверки за 10 секунд.")
    case "dns_not_found":
      return tr("DNS шлюза не нашёл домен или его IP-адреса.")
    case "dns_timeout":
      return tr("DNS-сервер не ответил шлюзу вовремя.")
    case "dns_empty":
      return tr("В ответе DNS нет адресов IPv4 или IPv6.")
    case "dns_failed":
      return tr("Шлюзу не удалось получить корректный ответ от DNS-сервера.")
    case "policy_conflict":
      return tr(
        "В строгом режиме правила для одного IP указывают разные выходы."
      )
    case "policy_dns":
      return tr(
        "В отчёте шлюза нет действительных DNS-ответов для всех активных правил."
      )
    case "unavailable":
      return tr("Панель не смогла загрузить данные шлюза.")
    default:
      return tr("Ошибка проверки маршрута (HTTP {0}).", response.status)
  }
}

type TraceRule = {
  Destination: string
  Exit: string
  Reason?: string
  Target?: string
}
type TraceResponse = TraceRule | { Routes: Record<string, TraceRule> }

export function traceGroups(address: string, result: TraceResponse) {
  const routes = "Routes" in result ? result.Routes : { [address]: result }
  const groups = new Map<
    string,
    {
      exit: string
      reason: string | undefined
      target: string | undefined
      addresses: { ip: string; rule: string }[]
    }
  >()
  for (const [ip, route] of Object.entries(routes)) {
    const { Exit: exit, Reason: reason, Target: target } = route
    const key = JSON.stringify([exit, reason, target])
    let group = groups.get(key)
    if (!group) {
      group = { exit, reason, target, addresses: [] }
      groups.set(key, group)
    }
    group.addresses.push({ ip, rule: route.Destination })
  }
  return [...groups.values()]
}

export function traceReason(reason: string | undefined, name: string) {
  switch (reason) {
    case "no_ipv6":
      return tr("У выхода «{0}» нет IPv6-адреса.", name)
    case "exit_disabled":
      return tr("Выход «{0}» отключён.", name)
    case "exit_unavailable":
      return tr("Выход «{0}» недоступен.", name)
    case "group_no_ipv6":
      return tr("В группе и на резервном маршруте нет выхода с IPv6.")
    case "group_unavailable":
      return tr(
        "Для этого адреса нет доступного выхода в группе или резервного маршрута."
      )
    case "rule_deny":
      return tr("Трафик запрещён правилом.")
    case "restricted_address":
      return tr("Шлюз запрещает доступ к этой подсети.")
    case "default_deny":
      return tr("Нет подходящего правила. Трафик запрещён по умолчанию.")
    default:
      return ""
  }
}
