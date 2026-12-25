import { tr } from "./locale"
import { plainDnsOnly } from "./dns-presets"
import { dnsParameters } from "./master"
import type { FormField } from "./ui"

export function dnsServerFields(
  serversSection: string,
  scope: "master" | "gateway"
): FormField[] {
  const master = scope === "master"
  const plainDNS = tr("Порт 53 · без шифрования")
  return [
    {
      section: serversSection,
      key: "dns",
      label: tr("Основной DNS"),
      required: !master,
      ...(master && {
        help: tr(
          "Пустое поле оставляет системный DNS. Используется для подписок, обновлений, WARP и прямой связи с Telegram."
        ),
      }),
      placeholder: tr("Публичный IP, например 1.1.1.1"),
    },
    {
      section: serversSection,
      key: "fallback",
      label: tr("Резервный DNS"),
      type: "switch",
    },
    {
      section: serversSection,
      key: "dnsfallback",
      label: tr("Адрес резервного DNS"),
      required: true,
      placeholder: "9.9.9.9",
      visibleWhen: (v) => !!v.fallback,
    },
    {
      section: serversSection,
      key: "transport",
      type: "segments",
      label: master
        ? tr("Транспорт DNS")
        : tr("Транспорт от шлюза до DNS-сервера"),
      options: [
        { value: "udp", label: "UDP", help: plainDNS },
        { value: "tcp", label: "TCP", help: plainDNS },
        {
          value: "dot",
          disabledWhen: plainDnsOnly,
          label: "DoT",
          help: tr("DNS over TLS · порт 853"),
        },
        {
          value: "doh",
          label: "DoH",
          disabledWhen: plainDnsOnly,
          help: tr("DNS over HTTPS · порт 443 · /dns-query"),
        },
      ],
    },
    ...dnsParameters
      .filter((field) => !master || field.type !== "number")
      .map((field) => ({
        ...field,
        section: serversSection,
        ...(field.key === "dnstlsname" && {
          help: tr("Без имени сертификат проверяется по IP."),
        }),
        ...(field.type === "number" && {
          label: field.key === "dnsttl" ? tr("Кэш, с") : tr("Таймаут, мс"),
          help: tr("От {0} до {1}", field.min, field.max),
        }),
      })),
  ]
}
