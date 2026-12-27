import { Button } from "@/components/ui/button"
import { tr } from "./locale"
import {
  clientTunnelFields,
  changeDialog,
  type Item,
  type Gateway,
} from "./master"
import { ParameterRole, type DialogSpec, type FormField } from "./ui"
import {
  awgValues,
  generateAWG,
  keepaliveValue,
  parameterRole,
  junk,
  padding,
  headers,
  signatures,
  signatureSize,
  timing,
  templates,
} from "./awg-options"

const timingNames = Object.keys(timing)

function roleHelp(server: boolean) {
  return server
    ? tr(
        "Серверные параметры должны совпадать у сервера и всех клиентов. Клиентские попадут в новые профили."
      )
    : tr(
        "Для выхода используйте серверные параметры удалённого узла. Клиентские действуют на этом выходе. Изменение перезапустит туннель."
      )
}

export function Obfuscation({
  g,
  item,
  edit,
  expanded,
}: {
  g: Gateway
  item: Item
  edit?: () => void
  expanded?: boolean
}) {
  if (item.Kind === "wireguard" || item.Kind === "wg-exit")
    return (
      <p className="text-sm text-muted-foreground">
        {tr("Для обфускации J, S, H и I нужен AmneziaWG.")}
      </p>
    )
  if (!item.Kind.startsWith("awg")) return null
  const options = awgValues(item, g.States[item.ID])
  return (
    <details
      open={expanded}
      className="min-w-0 rounded-lg bg-card p-4 text-sm ring-1 ring-foreground/10"
    >
      <summary className="cursor-pointer font-medium">
        {tr("Параметры обфускации")}
      </summary>
      {options ? (
        <>
          <p className="mt-3 text-sm text-muted-foreground">
            {roleHelp(item.Kind !== "awg-exit")}
          </p>
          <div className="@container my-4 divide-y">
            {[
              junk,
              padding,
              headers,
              ["HeaderProtectionKey"],
              timingNames,
              signatures,
            ].map((group) => {
              const names = group.filter((name) =>
                name === "HeaderProtectionKey"
                  ? item.ImportedAWG
                    ? g.States[item.ID]?.ProtectedHeader
                    : item.Kind === "awg3.1" || item.Kind === "awg-exit"
                  : options[name] !== undefined
              )
              if (!names.length) return null
              return (
                <dl
                  key={group[0]}
                  className={
                    "grid gap-x-6 gap-y-3 py-3 " +
                    (group === junk
                      ? "@md:grid-cols-3"
                      : group === timingNames
                        ? "@xl:grid-cols-2 @5xl:grid-cols-4"
                        : group === signatures
                          ? "grid-cols-1"
                          : "@xs:grid-cols-2 @3xl:grid-cols-4")
                  }
                >
                  {names.map((name) => (
                    <div key={name} className="min-w-0">
                      <dt className="flex flex-wrap items-center gap-1 font-mono text-xs text-muted-foreground">
                        {name}
                        <ParameterRole role={parameterRole(name)} />
                      </dt>
                      <dd className="mt-1 font-mono wrap-anywhere">
                        {name === "HeaderProtectionKey"
                          ? tr("Хранится на шлюзе")
                          : options[name]}
                      </dd>
                    </div>
                  ))}
                </dl>
              )
            })}
          </div>
          {edit && (
            <Button
              variant="outline"
              disabled={g.Stale || !!item.PreviousExit}
              onClick={edit}
            >
              {tr("Изменить параметры")}
            </Button>
          )}
        </>
      ) : (
        <p className="mt-3">{tr("Ожидаем параметры профиля от шлюза.")}</p>
      )}
    </details>
  )
}

export function obfuscationDialog(
  g: Gateway,
  item: Item,
  refresh: () => void
): DialogSpec {
  const title = tr("Параметры обфускации")
  const options = awgValues(item, g.States[item.ID])
  const server = item.Kind !== "awg-exit"
  if (!options || (server && !item.Disabled) || item.PreviousExit || g.Stale)
    return {
      title,
      description:
        server && !item.Disabled
          ? tr("Для изменения параметров остановите сервер.")
          : tr("Дождитесь синхронизации со шлюзом."),
      content: <Obfuscation expanded g={g} item={item} />,
    }
  const dialog = changeDialog(g, refresh, title, "obfuscation", [], {
    id: item.ID,
    clientmtu: item.ClientMTU ?? "",
    clientkeepalive: keepaliveValue(item),
  })
  return awgEditor(
    { ...dialog, description: roleHelp(server), action: tr("Применить") },
    item.Kind,
    options,
    "edit",
    !!item.ImportedAWG,
    !!g.States[item.ID]?.ProtectedHeader
  )
}

export function withServerAWG(
  kind: string,
  dialog: DialogSpec,
  item?: Record<string, unknown>
): DialogSpec {
  if (!["awg1.5", "awg2.0", "awg3.1"].includes(kind)) return dialog
  const options = awgValues(item ?? { Kind: kind })
  if (!options) throw Error(tr("Не удалось выполнить операцию"))
  return awgEditor(dialog, kind, options, item ? "listener" : "create")
}

function awgEditor(
  dialog: DialogSpec,
  kind: string,
  options: Record<string, string>,
  mode: "create" | "listener" | "edit",
  imported = false,
  protectedHeader = false
): DialogSpec {
  const server = kind !== "awg-exit"
  const v3 = kind === "awg3.1" || !server
  const values: Record<string, unknown> = { ...dialog.values }
  const fields: FormField[] = []
  const add = (names: string[], section: string, help: string[] = []) =>
    names.forEach((name, i) => {
      const key = name.toLowerCase()
      values[key] = options[name] ?? ""
      const toggle = name === "RandomTrailers" || name === "DisableCookies"
      fields.push({
        key,
        label: name,
        parameterRole: parameterRole(name),
        section,
        help: help[i],
        ...(signatures.includes(name)
          ? {
              valueHint: (value) => {
                const size = signatureSize(value.trim())
                return !value.trim() ? null : size <= 1400 ? (
                  tr("{0} байт", size)
                ) : (
                  <span className="text-destructive">
                    {tr("Проверьте теги и размер пакета до 1400 байт.")}
                  </span>
                )
              },
            }
          : {}),
        required: !imported && !signatures.includes(name),
        type: toggle
          ? "select"
          : signatures.includes(name)
            ? "textarea"
            : "text",
        ...(toggle
          ? {
              options: [
                ...(imported ? [{ value: "", label: tr("По умолчанию") }] : []),
                { value: "on", label: tr("Вкл.") },
                { value: "off", label: tr("Выкл.") },
              ],
            }
          : {}),
      })
    })
  if (server && mode === "edit") {
    fields.push(
      ...clientTunnelFields(kind).map((field) => ({
        ...field,
        section: tr("Клиентский профиль"),
      }))
    )
  }
  const first = tr("Пакеты перед рукопожатием")
  if (mode !== "edit") {
    values.preset = "manual"
    fields.push({
      key: "preset",
      type: "select",
      section: first,
      label: tr("Маскировка AmneziaWG"),
      options: [
        { value: "manual", label: tr("Вручную") },
        { value: "default", label: "Jc 5 · 10–50" },
        { value: "light", label: "Jc 3 · 16–64" },
      ],
    })
  }
  add(junk, first, [
    tr("Количество пакетов"),
    tr("Минимум, байт"),
    tr("Максимум, байт"),
  ])
  const types = [tr("Инициатор"), tr("Ответ"), "Cookie", tr("Данные")]
  add(
    kind === "awg1.5" ? padding.slice(0, 2) : padding,
    tr("Добавочные байты сообщений"),
    types
  )
  add(headers, tr("Заголовки сообщений"), types)
  if (v3) {
    const section = tr("Защита заголовков и тайминги")
    if (!imported && mode !== "create")
      fields.push({
        key: "rotateheader",
        parameterRole: "server",
        type: "switch",
        label: tr("Заменить HeaderProtectionKey"),
        section,
        help: tr("Шлюз создаст новый ключ. S1–S4 должны быть не меньше 12."),
      })
    else if (imported)
      fields.push({
        key: "protected",
        parameterRole: "server",
        type: "text",
        label: "HeaderProtectionKey",
        disabled: true,
        section,
        help: tr("Для смены ключа замените конфигурацию выхода."),
      })
    values.protected = protectedHeader ? tr("Хранится на шлюзе") : "—"
    add(timingNames, section, [
      tr("Дополнение данных, байт"),
      tr("Новое рукопожатие, с"),
      tr("Повтор рукопожатия, с"),
      tr("Срок сессии, с"),
      tr("Ожидание активности, с"),
      tr("Попытки рукопожатия"),
      tr("Случайные окончания пакетов"),
      tr("Отключить cookie-ответы"),
    ])
  }
  const section = tr("Сигнатурные пакеты")
  const labels: Record<string, string> = {
    custom: tr("Свои значения"),
    none: tr("Без сигнатуры"),
    response: "DNS · icloud.com",
    stun: "STUN · WebRTC",
    quic: "QUIC · HTTP/3",
    dns: tr("DNS-запрос"),
    sip: "SIP",
  }
  fields.push({
    key: "signature",
    parameterRole: "client",
    label: tr("Шаблон"),
    section,
    type: "select",
    options: Object.entries(labels).map(([value, label]) => ({ value, label })),
    help: tr("Выбор шаблона заменит I1–I5."),
  })
  values.signature = signatures.slice(1).some((name) => options[name])
    ? "custom"
    : (Object.keys(templates).find(
        (key) => templates[key] === (options.I1 ?? "")
      ) ?? "custom")
  add(signatures, section)
  if (mode === "create") Object.assign(values, generateAWG(kind))
  return {
    ...dialog,
    values,
    fields: [...(dialog.fields ?? []), ...fields],
    wide: true,
    sectionAction: {
      section: first,
      keys: fields.map((f) => f.key),
      render: ({ update, busy, values: draft }) => (
        <>
          <Button
            type="button"
            className="ms-2"
            size="sm"
            variant="outline"
            disabled={busy}
            onClick={() =>
              update({
                ...generateAWG(kind, mode === "create" ? undefined : options),
                preset: "manual",
              })
            }
          >
            {server
              ? tr("Сгенерировать параметры")
              : tr("Сгенерировать клиентские параметры")}
          </Button>
          <span
            className="mt-2 block text-sm font-normal text-muted-foreground"
            aria-live="polite"
          >
            {!server ? (
              tr("Генерация сохранит S, H, ключ и сигнатуры I1–I5.")
            ) : mode === "create" ? (
              v3 ? (
                tr("При запуске шлюз создаст новый HeaderProtectionKey.")
              ) : (
                tr("Проверьте значения перед созданием сервера.")
              )
            ) : (
              <>
                {draft.rotateheader
                  ? tr("После применения шлюз заменит HeaderProtectionKey.") +
                    " "
                  : ""}
                {tr("После изменения параметров обновите клиентские профили.")}
              </>
            )}
          </span>
        </>
      ),
      change: (draft, key, value) => {
        const next = { ...draft, [key]: value }
        if (key === "preset" && value !== "manual")
          Object.assign(
            next,
            value === "light"
              ? { jc: "3", jmin: "16", jmax: "64" }
              : { jc: "5", jmin: "10", jmax: "50" }
          )
        if (/^j(c|min|max)$/.test(key)) next.preset = "manual"
        if (key === "signature" && String(value) in templates)
          signatures.forEach(
            (s, i) =>
              (next[s.toLowerCase()] = i ? "" : templates[String(value)])
          )
        if (/^i[1-5]$/.test(key)) next.signature = "custom"
        return next
      },
    },
    submit: async (draft, signal) => {
      for (const name of signatures) {
        const size = signatureSize(
          String(draft[name.toLowerCase()] ?? "").trim()
        )
        if (!(size <= 1400))
          throw Error(
            name + " · " + tr("Проверьте теги и размер пакета до 1400 байт.")
          )
      }
      if (!imported && Number(draft.jmin) >= Number(draft.jmax))
        throw Error(tr("Jmax должен быть больше Jmin."))
      if (Number(draft.jmin) > Number(draft.jmax) && draft.jmax)
        throw Error(tr("Jmax должен быть не меньше Jmin."))
      if (
        v3 &&
        (!imported || protectedHeader) &&
        padding.some((s) => Number(draft[s.toLowerCase()]) < 12)
      )
        throw Error(tr("Для защиты заголовков нужны S1–S4 от 12 байт."))
      return dialog.submit?.(
        mode !== "edit"
          ? { ...draft, awgsettings: true }
          : server
            ? { ...draft, profileoptions: true }
            : draft,
        signal
      )
    },
  }
}
