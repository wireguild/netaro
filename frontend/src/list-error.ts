import { tr } from "./locale.ts"

export async function listError(response: Response) {
  const detail = await response.json().catch(() => null)
  let message: string
  switch (detail?.code) {
    case "list.timeout":
      message = tr("Истекло время загрузки. Проверьте соединение с источником.")
      break
    case "list.dns.required":
      message = tr("Укажите DNS для клиентов.")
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
        return tr("Панель отклонила запрос списка (HTTP {0}).", response.status)
      message = tr("Источник вернул HTTP {0}.", detail.status)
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
      return tr("Панель отклонила запрос списка (HTTP {0}).", response.status)
  }
  return Number.isInteger(detail.line) && detail.line > 0
    ? tr("Строка {0}. {1}", detail.line, message)
    : message
}
