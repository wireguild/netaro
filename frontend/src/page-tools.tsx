import { useIsMobile } from "./hooks/use-mobile"
import { Picker, PickerOption } from "./components/ui/picker"
import { tr } from "./locale"
import { Suspense, useState, type ReactNode } from "react"
import { ChevronDown, Copy } from "lucide-react"
import { toast } from "sonner"
import { Button } from "@/components/ui/button"
import {
  Collapsible,
  CollapsibleContent,
  CollapsibleTrigger,
} from "@/components/ui/collapsible"
import { Tabs, TabsContent, TabsList, TabsTrigger } from "@/components/ui/tabs"
import { message, request, str, type RecordData } from "./api"
import type { useResource } from "./hooks"
import { Loading, Notice, type DialogSpec, type FormField } from "./ui"

export type PageTools = {
  chooseNode: (id: string) => void
  prepareDialog: () => AbortSignal
  gatewayName: string
  base: string
  id: string
  revision: number
  routers: RecordData[]
  ready: boolean
  show: (spec: DialogSpec) => void
  refresh: () => void
  go: (page: string, id?: string) => void
}

export type CreateContinuation = {
  onCreated: (resource: RecordData) => void
  onCancel: () => void
}

export function PageSections({
  tools,
  page,
  label,
  sections,
  children,
}: {
  tools: Pick<PageTools, "id" | "go">
  page: string
  label: string
  sections: readonly (readonly [string, string])[]
  children: (section: string) => ReactNode
}) {
  const mobile = useIsMobile()
  const first = sections[0]?.[0]
  if (first === undefined) return null
  const section = sections.find(([id]) => id === tools.id)?.[0] ?? first
  return (
    <Tabs
      value={section}
      data-page-section={page}
      orientation="horizontal"
      className="min-w-0 gap-3"
      onValueChange={(value) =>
        tools.go(page, value === first ? undefined : value)
      }
    >
      {mobile ? (
        <Picker
          aria-label={label}
          className="w-full"
          value={section}
          onValueChange={(value) =>
            tools.go(page, value === first ? undefined : value)
          }
        >
          {sections.map(([key, title]) => (
            <PickerOption key={key} value={key}>
              {title}
            </PickerOption>
          ))}
        </Picker>
      ) : (
        <TabsList
          aria-label={label}
          className="w-full flex-wrap group-data-horizontal/tabs:h-auto"
        >
          {sections.map(([key, title]) => (
            <TabsTrigger
              key={key}
              value={key}
              className="h-7 flex-auto max-sm:h-9"
            >
              {title}
            </TabsTrigger>
          ))}
        </TabsList>
      )}
      <TabsContent
        {...(mobile
          ? {
              role: "region",
              "aria-label": label,
              "aria-labelledby": undefined,
              tabIndex: -1,
            }
          : {})}
        value={section}
        className="flex min-w-0 flex-col gap-4 text-sm focus-visible:outline-2 focus-visible:outline-ring"
      >
        <Suspense fallback={<Loading />}>{children(section)}</Suspense>
      </TabsContent>
    </Tabs>
  )
}

export const nameField: FormField = {
  key: "name",
  label: tr("Название"),
  required: true,
}
export const enabledField: FormField = {
  key: "enabled",
  label: tr("Включён"),
  type: "switch",
}

export async function write(
  tools: PageTools,
  path: string,
  method: string,
  data?: unknown,
  revision?: string,
  success = tr("Изменения сохранены")
) {
  const result = await request(path, tools.base, {
    method,
    data,
    ...(revision !== undefined && { revision }),
  })
  tools.refresh()
  toast.success(success)
  return result
}

export function asyncAction(action: () => Promise<unknown>) {
  return () => {
    void action().catch((error) => toast.error(message(error)))
  }
}

export function askDelete(
  tools: PageTools,
  label: string,
  path: string,
  title = tr("Удалить запись?")
) {
  tools.show({
    title,
    description: label,
    danger: true,
    action: tr("Удалить"),
    submit: async () => {
      const current = await request(path, tools.base)
      await write(
        tools,
        path,
        "DELETE",
        undefined,
        str(current.revision),
        tr("Запись удалена")
      )
    },
  })
}

export function Disclosure({
  rowPrimary,
  label,
  expandedLabel,
  children,
}: {
  label: string
  rowPrimary?: boolean
  expandedLabel?: string
  children: ReactNode
}) {
  const [open, setOpen] = useState(false)
  return (
    <Collapsible open={open} onOpenChange={setOpen} className="min-w-0">
      <CollapsibleTrigger asChild>
        <Button
          data-row-primary={rowPrimary ? "" : undefined}
          type="button"
          variant="ghost"
          className="h-auto min-h-8 max-w-full text-start wrap-anywhere whitespace-normal"
        >
          {open && expandedLabel ? expandedLabel : label}
          <ChevronDown
            aria-hidden="true"
            data-icon="inline-end"
            className="group-aria-expanded/button:rotate-180 motion-safe:transition-transform"
          />
        </Button>
      </CollapsibleTrigger>
      <CollapsibleContent className="min-w-0 pt-2">
        {children}
      </CollapsibleContent>
    </Collapsible>
  )
}

export function TechnicalOutput({
  children,
  jsonResult,
  wrap = true,
}: {
  children: string
  jsonResult?: boolean
  wrap?: boolean
}) {
  return (
    <pre
      data-technical-output=""
      data-json-result={jsonResult}
      className={
        "max-h-80 w-full min-w-0 overflow-auto rounded-md border bg-muted p-3 font-mono text-xs leading-relaxed text-foreground " +
        (wrap ? "wrap-anywhere whitespace-pre-wrap" : "whitespace-pre")
      }
    >
      {children}
    </pre>
  )
}

export function Address({ value }: { value: string }) {
  return (
    <span className="flex min-w-0 items-center gap-1">
      <span className="min-w-0 wrap-anywhere">{value}</span>
      <CopyButton
        className="size-7 shrink-0 border-0 bg-transparent text-muted-foreground shadow-none [&_svg]:size-3.5"
        value={value}
        label={
          <span className="sr-only">
            {tr("Копировать")} {value}
          </span>
        }
      />
    </span>
  )
}

export function CopyButton({
  primary,
  value,
  label = tr("Копировать"),
  className,
}: {
  value: string
  label?: ReactNode
  primary?: boolean
  className?: string
}) {
  return (
    <Button
      className={className}
      type="button"
      variant={primary ? "default" : "outline"}
      size={primary ? "default" : "sm"}
      onClick={asyncAction(async () => {
        await navigator.clipboard.writeText(value)
        toast.success(tr("Скопировано"))
      })}
    >
      <Copy data-icon="inline-start" />
      {label}
    </Button>
  )
}

export function OperationLink({
  tools,
  id,
}: {
  tools: PageTools
  id: unknown
}) {
  const operation = str(id)
  if (!operation) return null
  return (
    <Button
      type="button"
      className="self-start"
      variant="outline"
      onClick={() => tools.go("events", "operations/" + operation)}
    >
      {tr("Открыть операцию в журнале")}
    </Button>
  )
}

export function Resource({
  source,
  retry,
  children,
}: {
  source: ReturnType<typeof useResource>
  retry?: () => void
  children: (data: RecordData) => ReactNode
}) {
  if (!source.data)
    return source.error ? (
      <Notice error={source.error} {...(retry !== undefined && { retry })} />
    ) : (
      <Loading />
    )
  return (
    <>
      {source.error && (
        <Notice error={source.error} {...(retry !== undefined && { retry })} />
      )}
      {source.data.nodeStale === true && (
        <Notice
          error={tr("Шлюз не ответил. Показаны последние сохранённые данные.")}
          {...(retry !== undefined && { retry })}
        />
      )}
      {children(source.data)}
    </>
  )
}
