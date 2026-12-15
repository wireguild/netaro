import {
  Item,
  ItemGroup,
  ItemContent,
  ItemTitle,
  ItemDescription,
  ItemActions,
} from "@/components/ui/item"
import { useState } from "react"
import { Button } from "@/components/ui/button"
import { Link2, Pencil, RotateCcw } from "lucide-react"
import { Card } from "@/components/ui/card"
import { Blank } from "./ui"
import { Badge } from "@/components/ui/badge"
import { rows, str, type RecordData } from "./api"
import { useResource } from "./hooks"
import { tr } from "./locale"
import { Resource, write, type PageTools } from "./page-tools"
import { SubscriptionToolbar, subscriptionEditor } from "./routing-catalog"

const path = "routing/list-sources/configuration"
const sections = [
  { title: tr("Каталог"), formats: ["geosite", "geoip", "domains", "cloud"] },
  { title: tr("Страны"), formats: ["country"] },
  { title: "ASN", formats: ["asn"] },
  { title: tr("Пользовательские списки"), formats: ["custom"] },
]
function names(value: unknown): string[] {
  return Array.isArray(value) ? value.map((x) => str(x)) : []
}

export function ListSourcesSettings({
  tools,
  editList,
}: {
  tools: PageTools
  editList: (row: RecordData) => void
}) {
  const source = useResource(path, tools.base, tools.revision)
  const routing = useResource("views/routing", tools.base, tools.revision)
  const exits = rows(routing.data?.upstreams)
  const [query, setQuery] = useState("")
  return (
    <Resource source={source} retry={tools.refresh}>
      {(data) => {
        const edit = (row: RecordData, reset = false) => {
          const affected = names(row.lists)
          const placeholder = str(row.placeholder)
          tools.show({
            title:
              (reset ? tr("Вернуть исходный адрес") : tr("Изменить адрес")) +
              " · " +
              str(row.label),
            description: affected.length
              ? tr("После сохранения обновятся списки на этом шлюзе") +
                " · " +
                affected.join(", ")
              : tr("Адрес будет использоваться при создании списков."),
            wide: true,
            values: { url: row.url },
            fields: reset
              ? []
              : [
                  {
                    key: "url",
                    label: tr("Адрес загрузки"),
                    type: "textarea",
                    required: true,
                    help: placeholder
                      ? tr(
                          "Сохраните в HTTPS-адресе подстановку {0}",
                          placeholder
                        )
                      : tr(
                          "Укажите прямую HTTPS-ссылку на файл в том же формате."
                        ),
                  },
                ],
            content: reset ? (
              <code className="block text-xs wrap-anywhere">
                {str(row.default)}
              </code>
            ) : undefined,
            action: reset ? tr("Восстановить") : tr("Сохранить"),
            submit: async (values) => {
              await write(
                tools,
                path,
                "PATCH",
                {
                  key: row.key,
                  url: reset ? row.default : str(values.url).trim(),
                },
                str(data.revision)
              )
            },
          })
        }
        const entries = [
          ...rows(data.items),
          ...rows(data.custom).map((r): RecordData => ({
            ...r,
            format: "custom",
            key: r.id,
            label: str(r.name) || str(r.id),
          })),
        ]
        const visible = entries.filter((row) =>
          [
            row.label,
            row.url,
            row.format,
            ...names(row.urls),
            ...names(row.lists),
          ]
            .join(" ")
            .toLowerCase()
            .includes(query.trim().toLowerCase())
        )
        return (
          <Card className="min-w-0 gap-0 py-0">
            <div className="p-3 sm:p-4">
              <SubscriptionToolbar
                query={query}
                onChange={setQuery}
                placeholder={tr("Поиск по адресу или названию")}
                create={subscriptionEditor(tools, exits)}
              />
            </div>
            {!visible.length && (
              <Blank
                title={tr("Списки не найдены")}
                description={tr("Измените запрос или очистите поиск.")}
              />
            )}
            {sections.map((section) => {
              const items = visible.filter((row) =>
                section.formats.includes(str(row.format))
              )
              if (!items.length) return null
              return (
                <section key={section.title}>
                  <h2 className="flex items-center gap-2 border-y bg-muted/50 px-4 py-2.5 text-sm font-semibold">
                    <Link2
                      aria-hidden="true"
                      className="size-4 text-muted-foreground"
                    />
                    {section.title}
                    <span className="text-xs font-normal text-muted-foreground tabular-nums">
                      {items.length}
                    </span>
                  </h2>
                  <ItemGroup className="gap-0">
                    {items.map((row) => {
                      const custom = row.format === "custom"
                      const changed = !custom && row.url !== row.default
                      return (
                        <Item
                          role="listitem"
                          className="rounded-none not-last:border-b-border"
                          key={str(row.key)}
                        >
                          <ItemContent className="min-w-0 basis-52 wrap-anywhere">
                            <ItemTitle className="line-clamp-none max-w-full flex-wrap">
                              <span className="flex flex-wrap items-baseline gap-x-2 gap-y-1">
                                <span>{str(row.label)}</span>
                                {changed && (
                                  <Badge variant="secondary">
                                    {tr("Изменён")}
                                  </Badge>
                                )}
                                {names(row.lists).length > 0 && (
                                  <span className="text-xs font-normal text-muted-foreground">
                                    {tr("Списки")} · {names(row.lists).length}
                                  </span>
                                )}
                              </span>
                            </ItemTitle>
                            {(custom ? names(row.urls) : [str(row.url)]).map(
                              (url, i) => (
                                <ItemDescription
                                  key={i}
                                  className="line-clamp-none wrap-anywhere select-all"
                                >
                                  <code>{url}</code>
                                </ItemDescription>
                              )
                            )}
                          </ItemContent>
                          <ItemActions className="ms-auto max-w-full flex-wrap justify-end">
                            {changed && (
                              <Button
                                size="sm"
                                variant="ghost"
                                onClick={() => edit(row, true)}
                              >
                                <RotateCcw data-icon="inline-start" />
                                {tr("Вернуть исходный адрес")}
                              </Button>
                            )}
                            <Button
                              size="sm"
                              variant="outline"
                              onClick={() =>
                                custom
                                  ? row.kind === "subscription"
                                    ? subscriptionEditor(
                                        tools,
                                        exits,
                                        undefined,
                                        row
                                      )()
                                    : editList(row)
                                  : edit(row)
                              }
                            >
                              <Pencil data-icon="inline-start" />
                              {tr("Изменить")}
                            </Button>
                          </ItemActions>
                        </Item>
                      )
                    })}
                  </ItemGroup>
                </section>
              )
            })}
          </Card>
        )
      }}
    </Resource>
  )
}
