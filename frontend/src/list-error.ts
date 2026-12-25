import { tr } from "./locale.ts"

export class RuleDNSError extends Error {}

export async function policyError(response: Response) {
  const detail = await response.json().catch(() => null)
  if (detail?.code === "list.dns.required")
    return new RuleDNSError(
      tr("Для доменных правил укажите основной DNS политики.")
    )
  if (detail?.code === "policy.dns.invalid")
    return new RuleDNSError(tr("Укажите публичный IP-адрес основного DNS."))
  if (detail?.code === "list.stale" || detail?.code === "list.entries")
    return Error(listMessage(detail, response.status))
  return Error(
    tr(
      "Не удалось сохранить политику. Проверьте настройки и обновите данные (HTTP {0}).",
      response.status
    )
  )
}

export async function listError(response: Response) {
  const detail = await response.json().catch(() => null)
  return listMessage(detail, response.status)
}

function listMessage(
  detail: { code?: string; status?: number; line?: number } | null,
  status: number
) {
  let message: string
  switch (detail?.code) {
    case "list.timeout":
      message = tr("Истекло время загрузки. Проверьте соединение с источником.")
      break
    case "list.dns.required":
      message = tr("Для доменных правил укажите основной DNS политики.")
      break
    case "list.dns":
      message = tr(
        "Панель не смогла определить IP-адрес источника. Проверьте DNS."
      )
      break
    case "list.download":
      message = tr(
        "Панель не смогла скачать файл. Проверьте доступ к источнику с сервера панели."
      )
      break
    case "list.http":
      if (!Number.isInteger(detail.status))
        return tr("Панель отклонила запрос списка (HTTP {0}).", status)
      message = tr("Источник вернул HTTP {0}.", Number(detail.status))
      break
    case "list.decode":
      message = tr(
        "Не удалось прочитать данные. Проверьте формат файла и название категории."
      )
      break
    case "list.source.invalid":
      message = tr("Проверьте адрес HTTPS, формат и параметры источника.")
      break
    case "list.entries":
      message = tr("Список пуст или содержит недопустимые записи.")
      break
    case "list.remote.required":
      message = tr("Добавьте хотя бы один удалённый источник.")
      break
    case "list.stale":
      message = tr("Список изменён или удалён. Обновите страницу.")
      break
    case "list.write":
      message = tr("Не удалось записать список в базу данных панели.")
      break
    default:
      return tr("Панель отклонила запрос списка (HTTP {0}).", status)
  }
  return Number.isInteger(detail.line) && (detail.line ?? 0) > 0
    ? tr("Строка {0}. {1}", Number(detail.line), message)
    : message
}
