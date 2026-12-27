import { isRecord } from "./json-values"
import { useStoredListValue } from "./list-memory"
import { useIsMobile } from "./hooks/use-mobile"
import { ValidatedForm } from "./validated-form"
import { Hint } from "@/components/ui/hint"
import { Emergency } from "./emergency"
import { useTheme } from "next-themes"
import { alternativeThemes } from "./themes"
import { tr } from "./locale"
import { tablePage, isRowCursor, type RowCursor } from "./table-page"
import {
  useCallback,
  useEffect,
  useId,
  useRef,
  useState,
  type FormEvent,
  type ReactNode,
} from "react"
import {
  CircleHelp,
  ArrowLeft,
  ArrowUp,
  ArrowDown,
  ArrowRight,
  Inbox,
  MoreHorizontal,
  GripVertical,
  ChevronDown,
  Search,
  X,
} from "lucide-react"
import { Loading, Notice } from "./feedback"
import {
  AlertDialog,
  AlertDialogAction,
  AlertDialogCancel,
  AlertDialogContent,
  AlertDialogDescription,
  AlertDialogFooter,
  AlertDialogHeader,
  AlertDialogTitle,
} from "@/components/ui/alert-dialog"
import { StatusBadge, type StatusTone } from "@/components/status-badge"
import { Button } from "@/components/ui/button"
import { ButtonGroup } from "@/components/ui/button-group"
import { Card, CardFooter } from "@/components/ui/card"
import { Switch } from "@/components/ui/switch"
import {
  Drawer,
  DrawerContent,
  DrawerDescription,
  DrawerFooter,
  DrawerHeader,
  DrawerTitle,
} from "@/components/ui/drawer"
import { Checkbox } from "@/components/ui/checkbox"
import {
  Dialog,
  DialogContent,
  DialogDescription,
  DialogFooter,
  DialogHeader,
  DialogTitle,
} from "@/components/ui/dialog"
import {
  DropdownMenu,
  DropdownMenuContent,
  DropdownMenuGroup,
  DropdownMenuItem,
  DropdownMenuTrigger,
} from "@/components/ui/dropdown-menu"
import {
  Empty,
  EmptyDescription,
  EmptyHeader,
  EmptyMedia,
  EmptyTitle,
} from "@/components/ui/empty"
import {
  Field,
  FieldDescription,
  FieldError,
  FieldGroup,
  FieldLabel,
  FieldLegend,
  FieldSet,
} from "@/components/ui/field"
import { Input } from "@/components/ui/input"
import {
  InputGroup,
  InputGroupAddon,
  InputGroupButton,
  InputGroupInput,
} from "@/components/ui/input-group"
import { Picker, PickerOption } from "@/components/ui/picker"
import {
  Table,
  TableBody,
  TableCell,
  TableHead,
  TableHeader,
  TableRow,
} from "@/components/ui/table"
import { Textarea } from "@/components/ui/textarea"
import { Spinner } from "@/components/ui/spinner"
import { cn } from "@/lib/utils"
import { ApiError, message, str, type RecordData } from "./api"

export { Loading, Notice }

const states: Record<string, [string, StatusTone]> = {
  conflict: [tr("Конфликт конфигураций"), "bad"],
  online: [tr("В сети"), "good"],
  up: [tr("Доступен"), "good"],
  ok: [tr("В норме"), "good"],
  running: [tr("Работает"), "good"],
  enabled: [tr("Включён"), "good"],
  succeeded: [tr("Успешно"), "good"],
  offline: [tr("Не в сети"), "neutral"],
  disabled: [tr("Отключён"), "neutral"],
  stopped: [tr("Остановлен"), "neutral"],
  revoking: [tr("Ожидает отзыва"), "queued"],
  revoked: [tr("Доступ отозван"), "neutral"],
  connecting: [tr("Подключается"), "busy"],
  starting: [tr("Запускается"), "busy"],
  pending: [tr("В очереди"), "queued"],
  queued: [tr("В очереди"), "queued"],
  unknown: [tr("Результат не подтверждён"), "warn"],
  degraded: [tr("Ограничен"), "warn"],
  stale: [tr("Устарел"), "warn"],
  warn: [tr("Внимание"), "warn"],
  warning: [tr("Внимание"), "warn"],
  failed: [tr("Ошибка"), "bad"],
  error: [tr("Ошибка"), "bad"],
  down: [tr("Недоступен"), "bad"],
  info: [tr("Информация"), "info"],
}
export function Status({
  value,
  operation = false,
}: {
  value: unknown
  operation?: boolean
}) {
  const name = str(value)
  if (operation && name === "running")
    return <StatusBadge tone="busy">{tr("Выполняется…")}</StatusBadge>
  const [label, tone] = states[name] ?? [name || tr("Нет данных"), "neutral"]
  return <StatusBadge tone={tone}>{label}</StatusBadge>
}

export function Blank({
  children,
  title = tr("Здесь пока пусто"),
  description,
}: {
  title?: string
  description?: string
  children?: React.ReactNode
}) {
  return (
    <Empty>
      <EmptyHeader>
        <EmptyMedia variant="icon">
          <Inbox />
        </EmptyMedia>
        <EmptyTitle>{title}</EmptyTitle>
        {description && <EmptyDescription>{description}</EmptyDescription>}
      </EmptyHeader>
      {children}
    </Empty>
  )
}

export function SearchBox({
  filter,
  value,
  onChange,
  placeholder = tr("Поиск…"),
  maxLength,
}: {
  value: string
  onChange: (value: string) => void
  placeholder?: string
  maxLength?: number
  filter?: ReactNode
}) {
  const input = useRef<HTMLInputElement>(null)
  return (
    <InputGroup className="min-w-40 flex-1 max-sm:basis-full sm:max-w-80">
      <InputGroupInput
        ref={input}
        aria-label={placeholder}
        placeholder={placeholder}
        maxLength={maxLength}
        value={value}
        onChange={(event) => onChange(event.target.value)}
        onKeyDown={(event) => {
          if (
            event.key === "Escape" &&
            value &&
            !event.nativeEvent.isComposing
          ) {
            event.preventDefault()
            event.stopPropagation()
            onChange("")
          }
        }}
      />
      <InputGroupAddon>
        <Search />
      </InputGroupAddon>
      {filter && <InputGroupAddon align="inline-end">{filter}</InputGroupAddon>}
      {value && (
        <InputGroupAddon align="inline-end">
          <InputGroupButton
            size="icon-xs"
            aria-label={tr("Очистить поиск")}
            onClick={() => {
              onChange("")
              input.current?.focus()
            }}
          >
            <X />
          </InputGroupButton>
        </InputGroupAddon>
      )}
    </InputGroup>
  )
}

export function SettingHint({ label, text }: { label: string; text: string }) {
  return (
    <Hint text={text}>
      <Button
        type="button"
        variant="ghost"
        size="icon-sm"
        className="text-muted-foreground"
        aria-label={tr("О параметре «{0}»", label)}
      >
        <CircleHelp className="size-3.5" aria-hidden="true" />
      </Button>
    </Hint>
  )
}

export function TableText({
  value,
  fitColumn = false,
}: {
  value: string
  fitColumn?: boolean
}) {
  return (
    <Hint text={value}>
      <span
        className={cn(
          "line-clamp-2 wrap-anywhere whitespace-normal",
          fitColumn ? "max-w-full min-w-0" : "max-w-40 min-w-24 sm:max-w-64"
        )}
      >
        {value}
      </span>
    </Hint>
  )
}

export type RowAction = {
  label: string
  act: () => void
  danger?: boolean
  disabled?: boolean
}
function isAlternativeTheme(
  value?: string
): value is keyof typeof alternativeThemes {
  return !!value && Object.hasOwn(alternativeThemes, value)
}
export type Column<T extends RecordData = RecordData> = {
  label: string
  render: (row: T) => ReactNode
  className?: string
}
export function Actions({
  items,
  label = tr("Действия"),
}: {
  items: RowAction[]
  label?: string
}) {
  if (!items.length) return null
  const [first] = items
  if (items.length === 1 && first && !first.danger)
    return (
      <Button
        type="button"
        size="sm"
        variant="outline"
        disabled={first.disabled}
        onClick={first.act}
      >
        {first.label}
      </Button>
    )
  return (
    <DropdownMenu>
      <DropdownMenuTrigger asChild>
        <Button type="button" variant="ghost" size="icon-sm" aria-label={label}>
          <MoreHorizontal aria-hidden="true" />
        </Button>
      </DropdownMenuTrigger>
      <DropdownMenuContent
        align="end"
        className="w-max max-w-[min(22rem,90vw)]"
      >
        <DropdownMenuGroup>
          {items.map((item) => (
            <DropdownMenuItem
              key={item.label}
              className="wrap-anywhere"
              variant={item.danger ? "destructive" : "default"}
              disabled={item.disabled}
              onSelect={item.act}
            >
              {item.label}
            </DropdownMenuItem>
          ))}
        </DropdownMenuGroup>
      </DropdownMenuContent>
    </DropdownMenu>
  )
}

export function activateRow(event: React.MouseEvent<HTMLElement>) {
  const target = event.target
  const row = event.currentTarget
  if (
    !(target instanceof Element) ||
    !row.contains(target) ||
    event.defaultPrevented ||
    event.button !== 0 ||
    event.metaKey ||
    event.ctrlKey ||
    event.shiftKey ||
    event.altKey ||
    target.closest(
      'a,button,input,label,select,textarea,summary,[role="button"],[role="menuitem"],[contenteditable]'
    ) ||
    window.getSelection()?.type === "Range"
  )
    return
  row.querySelector<HTMLButtonElement>("[data-row-primary]")?.click()
}

type TableProps<T extends RecordData> = {
  hideSinglePage?: boolean
  inspect?: boolean
  columns: Column<T>[]
  entries: T[]
  endRow?: T
  actionName?: (row: T) => string | undefined
  rowKey?: (row: T) => string
  rowClassName?: (row: T) => string | undefined
  actions?: (row: T) => RowAction[]
  empty?: string
  emptyHint?: string
  toolbar?: ReactNode
  footer?: ReactNode
  results?: { total: number; filtered: boolean }
  inlineEditor?: { id?: string; content: ReactNode }
  feedback?: ReactNode
  loading?: boolean
  memoryKey?: string
  pageKey?: string
  onReorder?: (source: string, target: string) => Promise<void>
  reorderDisabled?: boolean
}
export function DataTable<T extends RecordData = RecordData>({
  actionName,
  inspect,
  hideSinglePage,
  columns,
  entries,
  endRow,
  rowKey = (row) => str(row.id, str(row.name)),
  rowClassName,
  actions,
  empty,
  emptyHint,
  toolbar,
  footer,
  results,
  feedback,
  inlineEditor,
  loading,
  pageKey = "",
  memoryKey,
  onReorder,
  reorderDisabled,
}: TableProps<T>) {
  const [dragging, setDragging] = useState<string>()
  const [dropTarget, setDropTarget] = useState<string>()
  const [reordering, setReordering] = useState(false)
  const [reorderError, setReorderError] = useState<string>()
  const canReorder =
    !loading && !reordering && !reorderDisabled && entries.length > 1
  async function move(source: string, target: string) {
    setDragging(undefined)
    setDropTarget(undefined)
    if (!onReorder || !canReorder || source === target) return
    setReordering(true)
    setReorderError(undefined)
    try {
      await onReorder(source, target)
    } catch (error) {
      setReorderError(message(error))
    } finally {
      setReordering(false)
    }
  }
  const [page, setPage] = useStoredListValue<
    { key: string; cursor: RowCursor } | undefined
  >(
    memoryKey && memoryKey + "/cursor",
    undefined,
    (value): value is { key: string; cursor: RowCursor } =>
      isRecord(value) &&
      typeof value.key === "string" &&
      isRowCursor(value.cursor)
  )
  const [detailKey, setDetailKey] = useState<string>()
  const detail =
    inspect && detailKey !== undefined
      ? entries.find((row) => rowKey(row) === detailKey)
      : undefined
  const local = footer
    ? undefined
    : tablePage(
        entries,
        rowKey,
        page?.key === pageKey ? page.cursor : undefined
      )
  const visible = local?.visible ?? entries
  const displayed: (T | null)[] = [...visible]
  const draftRow = null
  if (inlineEditor) {
    const index = visible.findIndex((row) => rowKey(row) === inlineEditor.id)
    if (index >= 0) displayed.splice(index, 1, draftRow)
    else displayed.push(draftRow)
  }
  if (endRow && !local?.next) displayed.push(endRow)
  const navigate = (cursor: RowCursor) => () =>
    setPage({ key: pageKey, cursor })
  const navigation =
    footer ||
    (local &&
      !loading &&
      (!hideSinglePage ||
        local.previous ||
        local.next ||
        results?.filtered) && (
        <Pager
          count={entries.length}
          {...(results?.filtered ? { unfilteredCount: results.total } : {})}
          {...(local.previous && { previous: navigate(local.previous) })}
          {...(local.next && { next: navigate(local.next) })}
        />
      ))
  const mobile = useIsMobile()
  const dragIndex = entries.findIndex((row) => rowKey(row) === dragging)
  const targetIndex = entries.findIndex((row) => rowKey(row) === dropTarget)
  const dropEdge = dragIndex < targetIndex ? "after" : "before"
  function renderCell(row: T, column: Column<T>, i: number) {
    return inspect && i === 0 ? (
      <Button
        type="button"
        data-row-primary=""
        variant="link"
        className="h-auto p-0 text-start whitespace-normal"
        onClick={() => setDetailKey(rowKey(row))}
      >
        {column.render(row)}
      </Button>
    ) : (
      column.render(row)
    )
  }
  function renderActions(row: T) {
    return (
      actions &&
      row !== endRow && (
        <Actions
          items={actions(row)}
          label={
            actionName?.(row) || row.name || row.Name
              ? tr(
                  "Действия: {0}",
                  String(actionName?.(row) || row.name || row.Name)
                )
              : tr("Действия")
          }
        />
      )
    )
  }
  function renderCard(row: T) {
    return (
      <Card
        key={rowKey(row)}
        size="sm"
        onClick={activateRow}
        className={cn(
          "min-w-0 gap-2 wrap-anywhere has-[[data-row-primary]]:cursor-pointer",
          row === endRow && "border-t-2 border-dashed bg-muted/40",
          rowClassName?.(row)
        )}
      >
        <dl className="flex flex-col gap-2 px-3">
          {columns.map((column, i) => (
            <div
              key={column.label}
              className="grid grid-cols-[minmax(0,35%)_minmax(0,1fr)] items-center gap-2"
            >
              <dt className="text-[13px] text-muted-foreground">
                {column.label}
              </dt>
              <dd className="min-w-0 *:max-w-full *:min-w-0 *:whitespace-normal">
                {renderCell(row, column, i)}
              </dd>
            </div>
          ))}
        </dl>
        {(actions || onReorder) && row !== endRow && (
          <CardFooter className="justify-between gap-2 border-t">
            {onReorder && (
              <div className="flex gap-2">
                {[-1, 1].map((offset) => {
                  const neighbor = entries[entries.indexOf(row) + offset]
                  return (
                    <Button
                      key={offset}
                      type="button"
                      size="icon"
                      variant="outline"
                      aria-label={
                        offset < 0
                          ? tr("Переместить выше")
                          : tr("Переместить ниже")
                      }
                      disabled={!canReorder || !neighbor}
                      onClick={() =>
                        neighbor && void move(rowKey(row), rowKey(neighbor))
                      }
                    >
                      {offset < 0 ? <ArrowUp /> : <ArrowDown />}
                    </Button>
                  )
                })}
              </div>
            )}

            <div className="ms-auto">{renderActions(row)}</div>
          </CardFooter>
        )}
      </Card>
    )
  }
  const actionCell =
    "sticky end-0 z-10 w-1 border-s bg-card lg:static lg:border-s-0 lg:bg-transparent"
  return (
    <Card
      data-table-panel=""
      className="min-w-0 gap-0 overflow-hidden py-0"
      aria-busy={loading || reordering || undefined}
    >
      {toolbar && (
        <div className="flex flex-wrap items-center gap-2 border-b p-3 sm:px-4">
          {toolbar}
        </div>
      )}
      {onReorder && (
        <div
          role="status"
          className="flex min-h-9 items-center gap-2 border-b bg-muted/35 px-4 py-2 text-xs text-muted-foreground"
        >
          <GripVertical className="size-4 shrink-0" aria-hidden="true" />
          {reordering
            ? tr("Сохраняем порядок…")
            : targetIndex >= 0
              ? tr(
                  "Отпустите, чтобы переместить на позицию {0}",
                  targetIndex + 1
                )
              : mobile
                ? tr("Меняйте порядок кнопками со стрелками.")
                : tr("Перетащите строку. Клавиши ↑ и ↓ меняют порядок.")}
        </div>
      )}
      {feedback && <div className="p-3">{feedback}</div>}
      {reorderError && (
        <div className="p-3">
          <Notice error={reorderError} />
        </div>
      )}
      {displayed.length && mobile ? (
        <div className="flex flex-col gap-3 bg-muted/30 p-2">
          {displayed.map((row) =>
            row === draftRow ? (
              <div key="inline-editor">{inlineEditor?.content}</div>
            ) : (
              renderCard(row)
            )
          )}
        </div>
      ) : displayed.length ? (
        <Table>
          <TableHeader className="bg-muted/50">
            <TableRow>
              {onReorder && (
                <TableHead scope="col" className="w-9">
                  <span className="sr-only">{tr("Порядок")}</span>
                </TableHead>
              )}
              {columns.map((column) => (
                <TableHead
                  scope="col"
                  key={column.label}
                  className={column.className}
                >
                  {column.label}
                </TableHead>
              ))}
              {actions && (
                <TableHead scope="col" className={actionCell}>
                  <span className="sr-only">{tr("Действия")}</span>
                </TableHead>
              )}
            </TableRow>
          </TableHeader>
          <TableBody>
            {displayed.map((row) =>
              row === draftRow ? (
                <TableRow key="inline-editor" className="hover:bg-transparent">
                  <TableCell
                    className="whitespace-normal"
                    colSpan={
                      columns.length + Number(!!actions) + Number(!!onReorder)
                    }
                  >
                    {inlineEditor?.content}
                  </TableCell>
                </TableRow>
              ) : (
                <TableRow
                  key={rowKey(row)}
                  data-reorder-id={
                    row !== endRow && onReorder ? rowKey(row) : undefined
                  }
                  data-end-row={row === endRow || undefined}
                  data-drag-target={
                    dropTarget === rowKey(row) ? dropEdge : undefined
                  }
                  data-drag-source={dragging === rowKey(row) || undefined}
                  className={cn(
                    "has-[[data-row-primary]]:cursor-pointer data-[drag-source=true]:bg-muted data-[drag-source=true]:text-muted-foreground data-[drag-target]:bg-primary/10 data-[end-row=true]:border-t-2 data-[end-row=true]:border-dashed data-[end-row=true]:bg-muted/40 [&[data-drag-source=true]>td]:opacity-45 [&[data-drag-target=after]>td]:shadow-[inset_0_-3px_0_var(--color-primary)] [&[data-drag-target=before]>td]:shadow-[inset_0_3px_0_var(--color-primary)]",
                    rowClassName?.(row)
                  )}
                  onClick={activateRow}
                  onDragOver={
                    onReorder && row !== endRow
                      ? (event) => {
                          if (!dragging || !canReorder) return
                          event.preventDefault()
                          event.dataTransfer.dropEffect = "move"
                          setDropTarget(
                            dragging === rowKey(row) ? undefined : rowKey(row)
                          )
                        }
                      : undefined
                  }
                  onDragLeave={
                    onReorder && row !== endRow
                      ? (event) => {
                          if (
                            event.relatedTarget instanceof Node &&
                            event.currentTarget.contains(event.relatedTarget)
                          )
                            return
                          setDropTarget((current) =>
                            current === rowKey(row) ? undefined : current
                          )
                        }
                      : undefined
                  }
                  onDrop={
                    onReorder && row !== endRow
                      ? (event) => {
                          if (!dragging) return
                          event.preventDefault()
                          void move(dragging, rowKey(row))
                        }
                      : undefined
                  }
                >
                  {onReorder && (
                    <TableCell className="w-12 ps-3 pe-1">
                      {row !== endRow && (
                        <Button
                          type="button"
                          variant="outline"
                          size="icon"
                          className="cursor-grab text-muted-foreground hover:text-foreground active:cursor-grabbing"
                          disabled={!canReorder}
                          draggable={canReorder}
                          aria-label={tr(
                            "Переместить строку «{0}»",
                            str(row.name, str(row.comment, rowKey(row)))
                          )}
                          title={tr(
                            "Перетащите строку. Клавиши ↑ и ↓ меняют порядок."
                          )}
                          onDragStart={(event) => {
                            event.dataTransfer.effectAllowed = "move"
                            event.dataTransfer.setData(
                              "text/plain",
                              str(row.name, str(row.comment, rowKey(row)))
                            )
                            const preview = event.currentTarget.closest("tr")
                            if (preview) {
                              const rect = preview.getBoundingClientRect()
                              event.dataTransfer.setDragImage(
                                preview,
                                event.clientX - rect.left,
                                event.clientY - rect.top
                              )
                            }
                            setDragging(rowKey(row))
                          }}
                          onDragEnd={() => {
                            setDragging(undefined)
                            setDropTarget(undefined)
                          }}
                          onKeyDown={(event) => {
                            if (
                              event.key !== "ArrowUp" &&
                              event.key !== "ArrowDown"
                            )
                              return
                            event.preventDefault()
                            const neighbor =
                              entries[
                                entries.indexOf(row) +
                                  (event.key === "ArrowUp" ? -1 : 1)
                              ]
                            if (neighbor)
                              void move(rowKey(row), rowKey(neighbor))
                          }}
                        >
                          <GripVertical aria-hidden="true" />
                        </Button>
                      )}
                    </TableCell>
                  )}
                  {columns.map((column, i) => (
                    <TableCell key={column.label} className={column.className}>
                      {renderCell(row, column, i)}
                    </TableCell>
                  ))}
                  {actions && (
                    <TableCell className={actionCell}>
                      {renderActions(row)}
                    </TableCell>
                  )}
                </TableRow>
              )
            )}
          </TableBody>
        </Table>
      ) : loading ? (
        <Loading />
      ) : !feedback ? (
        <Blank
          {...(empty !== undefined && { title: empty })}
          {...(emptyHint !== undefined && { description: emptyHint })}
        />
      ) : null}
      {endRow && !visible.length && !inlineEditor && !loading && !feedback && (
        <Blank
          {...(empty !== undefined && { title: empty })}
          {...(emptyHint !== undefined && { description: emptyHint })}
        />
      )}
      {detail && (
        <EditorDialog
          close={() => setDetailKey(undefined)}
          spec={{
            title: tr("Детали объекта"),
            content: (
              <Details
                entries={columns.map((column) => [
                  column.label,
                  column.render(detail),
                ])}
              />
            ),
          }}
        />
      )}
      {navigation && (
        <CardFooter className="flex-wrap justify-between gap-2 border-t px-3 py-2 text-muted-foreground">
          {navigation}
        </CardFooter>
      )}
    </Card>
  )
}

export function Pager({
  count,
  unfilteredCount,
  previous,
  next,
}: {
  count: number | undefined
  unfilteredCount?: number
  previous?: () => void
  next?: () => void
}) {
  return (
    <>
      <span role="status">
        {count === undefined
          ? ""
          : unfilteredCount === undefined
            ? tr("Всего: {0}", count)
            : tr("Найдено: {0} из {1}", count, unfilteredCount)}
      </span>
      {(previous || next) && (
        <ButtonGroup aria-label={tr("Страницы")}>
          <Button
            size="sm"
            variant="outline"
            disabled={!previous}
            onClick={previous}
          >
            <ArrowLeft data-icon="inline-start" /> {tr("Назад")}
          </Button>
          <Button size="sm" variant="outline" disabled={!next} onClick={next}>
            {tr("Далее")} <ArrowRight data-icon="inline-end" />
          </Button>
        </ButtonGroup>
      )}
    </>
  )
}

export function ParameterRole({ role }: { role: "server" | "client" }) {
  return (
    <span
      className={cn(
        "ms-auto shrink-0 rounded border px-1.5 py-0.5 font-sans text-[11px] leading-none font-medium",
        role === "server"
          ? "border-amber-500/40 text-amber-700 dark:text-amber-400"
          : "text-muted-foreground"
      )}
    >
      {role === "server" ? tr("сервер") : tr("клиент")}
    </span>
  )
}
export type FormField = {
  parameterRole?: "server" | "client"
  multipleFiles?: boolean
  key: string
  label: string
  section?: string
  type?:
    | "text"
    | "number"
    | "password"
    | "textarea"
    | "select"
    | "segments"
    | "multiple"
    | "checkbox"
    | "switch"
    | "json"
    | "date"
    | "datetime-local"
    | "file"
  optionsWhen?: (values: RecordData) => FormField["options"]
  options?: {
    value: string
    label: string
    help?: string
    disabledWhen?: (values: RecordData) => boolean
  }[]
  help?: ReactNode
  valueHint?: (value: string) => ReactNode
  visibleWhen?: (values: RecordData) => boolean
  disabled?: boolean | ((values: RecordData) => boolean)
  required?: boolean
  autoComplete?: "current-password" | "new-password"
  confirm?: string
  presenceKey?: string
  optional?: boolean
  resourceName?: boolean
  placeholder?: string
  min?: number
  max?: number
  accept?: string
  step?: number | "any"
  empty?: unknown
  relatedAction?: { label: string; open: (draft: RecordData) => void }
}
type DialogResult = { content: ReactNode; footerActions?: ReactNode }

export type DialogSpec = {
  summary?: (values: RecordData) => ReactNode
  alternative?: (
    values: RecordData
  ) => { message: string; label: string; open: () => void } | undefined
  footerActions?: ReactNode
  wide?: boolean
  splitSections?: Record<string, ReactNode>
  sectionAction?: {
    section: string
    keys: string[]
    render: (props: {
      values: RecordData
      update: (patch: RecordData) => void
      busy: boolean
    }) => ReactNode
    change: (
      values: RecordData,
      key: string,
      value: string | boolean
    ) => RecordData
  }
  stackedFields?: boolean
  title: string
  description?: string
  fields?: FormField[]
  collapsibleSections?: Readonly<Record<string, boolean>>
  values?: RecordData
  content?: ReactNode
  submit?: (
    values: RecordData,
    signal: AbortSignal
  ) => Promise<void | DialogResult>
  cancelWhileSubmitting?: boolean
  action?: string
  danger?: boolean
  onCancel?: () => void
}

class FieldValueError extends Error {
  field: string
  constructor(field: FormField, reason?: string) {
    super(reason ?? tr("Проверьте JSON в поле «{0}».", field.label))
    this.field = field.key
  }
}

// Compare submitted values, including repeated names and unchecked options.
function changed(form: HTMLFormElement, initial: FormData) {
  const before = Array.from(initial)
  const after = Array.from(new FormData(form))
  return (
    before.length !== after.length ||
    after.some(([key, value], index) => {
      const previous = before[index]
      if (!previous) return true
      const [oldKey, oldValue] = previous
      if (key !== oldKey) return true
      // Empty file inputs produce a new, unnamed File for each read.
      if (value instanceof File) return value.name !== ""
      return value !== oldValue
    })
  )
}

export function EditorDialog({
  inline = false,
  spec,
  close,
}: {
  inline?: boolean
  spec: DialogSpec
  close: () => void
}) {
  // Keep the mounted form and its draft intact when rotating the device.
  const mobile = useIsMobile()
  const [openedOnMobile] = useState(mobile)
  const { resolvedTheme } = useTheme()
  const [submitted, setSubmitted] = useState<DialogResult>()
  const [selections, setSelections] = useState<RecordData>(spec.values ?? {})
  const alternative = spec.alternative?.(selections)
  const action = spec.sectionAction
  function changeField(key: string, value: string | boolean) {
    setSelections((previous) =>
      action
        ? action.change(previous, key, value)
        : { ...previous, [key]: value }
    )
  }
  const formId = useId()
  const editor = useRef<HTMLFormElement>(null)
  useEffect(() => {
    if (!inline) return
    editor.current
      ?.querySelector<HTMLInputElement>('input:not([type="hidden"])')
      ?.focus({ preventScroll: true })
    editor.current?.closest("section")?.scrollIntoView({ block: "nearest" })
  }, [inline])
  const baseline = useRef<FormData | null>(null)
  const lastField = useRef<HTMLElement | null>(null)
  const [discard, setDiscard] = useState(false)
  const [busy, setBusy] = useState(false)
  const submission = useRef<AbortController | null>(null)
  useEffect(() => () => submission.current?.abort(), [])
  const [error, setError] = useState<{ text: string; field?: string }>()
  function hasDraft() {
    return (
      editor.current &&
      baseline.current &&
      changed(editor.current, baseline.current)
    )
  }
  const captureForm = useCallback((element: HTMLFormElement | null) => {
    editor.current = element
    baseline.current = null
    // Radix attaches checkbox inputs during mount. Snapshot after the commit,
    // before the browser can deliver the first user interaction.
    if (element)
      queueMicrotask(() => {
        if (editor.current === element) baseline.current = new FormData(element)
      })
  }, [])
  useEffect(() => {
    if (busy || !spec.fields?.length) return
    const warn = (event: BeforeUnloadEvent) => {
      if (hasDraft()) event.preventDefault()
    }
    window.addEventListener("beforeunload", warn)
    return () => window.removeEventListener("beforeunload", warn)
  }, [busy, spec.fields])
  useEffect(() => {
    if (!error?.field) return
    const target = document.getElementById(`${formId}-${error.field}`)
    const details = target?.closest("details")
    if (details) details.open = true
    target?.focus({ preventScroll: true })
    target?.scrollIntoView({ block: "center" })
  }, [error, formId])
  function focusEditor(event: Event) {
    // Radix returns focus after the alert exits. The draft can also be
    // unmounted at that point if the user explicitly discarded it.
    const form = editor.current
    if (!form) return
    const target =
      lastField.current && form.contains(lastField.current)
        ? lastField.current
        : form.querySelector<HTMLElement>(
            'input:not([type="hidden"]):enabled:not([aria-hidden="true"]),button[role="combobox"]:enabled,textarea:enabled,button[role="checkbox"]:enabled'
          )
    if (!target) return
    event.preventDefault()
    target.focus()
  }
  function readValues(form: FormData) {
    const result: RecordData = {}
    for (const field of spec.fields ?? []) {
      if (field.visibleWhen && !field.visibleWhen(selections)) continue
      if (
        typeof field.disabled === "function"
          ? field.disabled(selections)
          : field.disabled
      ) {
        result[field.key] = spec.values?.[field.key]
        continue
      }
      const value = str(form.get(field.key))
      if (field.resourceName) {
        if (field.optional && !value.trim()) continue
        const name = value.trim()
        if (!name || Array.from(name).length > 64 || /\p{Cc}/u.test(name))
          throw new FieldValueError(
            field,
            tr("Введите имя от 1 до 64 символов без управляющих знаков.")
          )
        result[field.key] = name
        continue
      }
      if (field.confirm) {
        if (!value || value !== form.get(field.confirm))
          throw new FieldValueError(
            field,
            tr("Пароли не совпадают. Повторите новый пароль.")
          )
        continue
      }
      if (field.type === "select" && field.required && !value)
        throw new FieldValueError(field, tr("Выберите значение."))
      if (field.optional && value === "" && field.type !== "multiple") continue
      if (field.type === "multiple")
        result[field.key] = form.getAll(field.key).map(String)
      else if (field.type === "file")
        result[field.key] = field.multipleFiles
          ? form.getAll(field.key)
          : form.get(field.key)
      else if (field.type === "checkbox" || field.type === "switch")
        result[field.key] = form.has(field.key)
      else if (field.type === "number")
        result[field.key] = value === "" ? field.empty : Number(value)
      else if (field.type === "json") {
        try {
          result[field.key] = value === "" ? undefined : JSON.parse(value)
        } catch {
          throw new FieldValueError(field)
        }
      } else result[field.key] = value
    }
    return result
  }

  function cancel() {
    submission.current?.abort()
    close()
    spec.onCancel?.()
  }

  function reportError(reason: unknown) {
    const field =
      reason instanceof ApiError || reason instanceof FieldValueError
        ? reason.field
        : ""
    const input = spec.fields?.find(
      (item) => item.key === field || field.endsWith("." + item.key)
    )
    setError({
      text: message(reason),
      ...(input?.key !== undefined && { field: input?.key }),
    })
  }

  async function submit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault()
    if (busy || discard || submitted || alternative) return
    const form = new FormData(event.currentTarget)
    setBusy(true)
    setError(undefined)
    const request = new AbortController()
    submission.current = request
    try {
      const result = readValues(form)
      const response = await spec.submit?.(result, request.signal)
      if (request.signal.aborted) return
      if (response) {
        baseline.current = null
        setSubmitted(response)
      } else close()
    } catch (reason) {
      if (!request.signal.aborted) reportError(reason)
    } finally {
      submission.current = null
      if (!request.signal.aborted) setBusy(false)
    }
  }
  const sections = new Map<string, FormField[]>()
  for (const field of spec.fields ?? []) {
    const section = field.section ?? ""
    const fields = sections.get(section)
    if (fields) fields.push(field)
    else sections.set(section, [field])
  }
  const emergency =
    spec.danger && !submitted && isAlternativeTheme(resolvedTheme)
  const grouped = [...sections.keys()].some(Boolean)
  const columns = !grouped && (spec.fields?.length ?? 0) >= 8
  const fieldLayout = spec.stackedFields
    ? "flex-col gap-3"
    : "gap-x-4 gap-y-3 sm:flex-row sm:flex-wrap sm:items-start"
  const fullscreen =
    grouped || columns || spec.wide || (spec.fields?.length ?? 0) > 2
  const drawer = openedOnMobile && !fullscreen && !emergency
  const EditorHeader = inline ? "header" : drawer ? DrawerHeader : DialogHeader
  const EditorTitle = inline ? "h3" : drawer ? DrawerTitle : DialogTitle
  const EditorDescription = inline
    ? "p"
    : drawer
      ? DrawerDescription
      : DialogDescription
  const EditorFooter = inline ? "footer" : drawer ? DrawerFooter : DialogFooter
  function onOpenChange(open: boolean) {
    if (open || (busy && !spec.cancelWhileSubmitting) || discard) return
    if (busy) {
      cancel()
      return
    }
    if (hasDraft()) setDiscard(true)
    else cancel()
  }
  const content = (
    <>
      <EditorHeader
        className={cn(
          "max-h-[30dvh] shrink-0 overflow-y-auto p-4",
          !drawer && "pe-14"
        )}
      >
        <EditorTitle className="font-semibold wrap-anywhere max-md:text-base">
          {spec.title}
        </EditorTitle>
        <EditorDescription
          className={cn("wrap-anywhere", !spec.description && "sr-only")}
        >
          {spec.description || spec.title}
        </EditorDescription>
      </EditorHeader>
      <div
        data-editor-body=""
        className={
          submitted || spec.content || spec.fields?.length
            ? "flex min-h-0 scroll-py-4 flex-col gap-4 overflow-y-auto overscroll-contain px-4 pb-4 wrap-anywhere max-md:grow md:min-h-20 [&>*]:shrink-0"
            : "hidden"
        }
      >
        {spec.content}
        {spec.summary?.(selections)}
        {alternative && (
          <p role="status" className="text-sm">
            {alternative.message}
          </p>
        )}
        {spec.submit && (
          <ValidatedForm
            ref={captureForm}
            report={(text, field) => setError({ text, field })}
            id={formId}
            onSubmit={submit}
            onFocusCapture={(event) => {
              lastField.current = event.target
            }}
            onChange={(event) => {
              if (
                spec.summary &&
                event.target instanceof HTMLInputElement &&
                event.target.type === "text" &&
                event.target.name
              )
                changeField(event.target.name, event.target.value)
              if (
                error?.field &&
                event.target.getAttribute("name") === error.field
              )
                setError(undefined)
            }}
            className={spec.fields?.length ? "min-w-0" : "hidden"}
          >
            <FieldGroup
              className={cn(grouped && "gap-5", columns && fieldLayout)}
            >
              {[...sections].map(([section, fields]) => {
                const renderedFields = fields.map((field) => {
                  const options =
                    field.optionsWhen?.(selections) ?? field.options
                  const hidden =
                    field.visibleWhen && !field.visibleWhen(selections)
                  const id = formId + "-" + field.key
                  const managed = action?.keys.includes(field.key)
                  const initial = managed
                    ? selections[field.key]
                    : spec.values?.[field.key]
                  const fieldError =
                    error?.field === field.key ? error.text : undefined
                  const defaultValue =
                    initial == null
                      ? ""
                      : field.type === "json"
                        ? JSON.stringify(initial, null, 2)
                        : String(initial)
                  const attrs = {
                    id,
                    name: field.key,
                    required: field.required,
                    disabled:
                      busy ||
                      hidden ||
                      Boolean(
                        typeof field.disabled === "function"
                          ? field.disabled(selections)
                          : field.disabled
                      ),
                    defaultValue,
                    placeholder: field.placeholder,
                    "aria-describedby":
                      [field.help && id + "-help", fieldError && id + "-error"]
                        .filter(Boolean)
                        .join(" ") || undefined,
                    "aria-invalid": Boolean(fieldError) || undefined,
                  }
                  const relatedAction = field.relatedAction && (
                    <Button
                      type="button"
                      variant="outline"
                      size="sm"
                      className="w-fit! max-w-full self-start whitespace-normal"
                      disabled={busy}
                      onClick={(event) => {
                        const form = event.currentTarget.form
                        if (!form) return
                        try {
                          field.relatedAction?.open(
                            readValues(new FormData(form))
                          )
                        } catch (reason) {
                          reportError(reason)
                        }
                      }}
                    >
                      {field.relatedAction.label}
                    </Button>
                  )
                  if (field.type === "segments") {
                    const help =
                      field.options?.find(
                        (option) => option.value === selections[field.key]
                      )?.help ?? field.help
                    return (
                      <FieldSet
                        key={field.key}
                        hidden={hidden}
                        disabled={attrs.disabled}
                        className="min-w-0 gap-1"
                        aria-invalid={attrs["aria-invalid"]}
                        aria-describedby={
                          [help && id + "-help", fieldError && id + "-error"]
                            .filter(Boolean)
                            .join(" ") || undefined
                        }
                      >
                        <FieldLegend variant="label">{field.label}</FieldLegend>
                        <div className="flex gap-1">
                          {field.options?.map((option, index) => (
                            <label
                              key={option.value}
                              className="relative flex min-h-11 flex-1 cursor-pointer items-center justify-center rounded-md border text-sm font-semibold hover:bg-muted has-checked:border-primary/60 has-checked:bg-primary/10 has-checked:text-primary has-focus-visible:outline-2 has-focus-visible:outline-offset-2 has-focus-visible:outline-ring has-disabled:cursor-not-allowed has-disabled:opacity-45 md:min-h-9"
                            >
                              <input
                                className="sr-only"
                                type="radio"
                                disabled={option.disabledWhen?.(selections)}
                                name={field.key}
                                id={index === 0 ? id : undefined}
                                value={option.value}
                                required={field.required}
                                defaultChecked={defaultValue === option.value}
                                onChange={() =>
                                  changeField(field.key, option.value)
                                }
                              />
                              {option.label}
                            </label>
                          ))}
                        </div>
                        {help && (
                          <FieldDescription id={id + "-help"}>
                            {help}
                          </FieldDescription>
                        )}
                        {fieldError && (
                          <FieldError id={id + "-error"}>
                            {fieldError}
                          </FieldError>
                        )}
                      </FieldSet>
                    )
                  }
                  if (field.type === "multiple")
                    return (
                      <FieldSet
                        key={field.key}
                        id={id}
                        style={hidden ? { display: "none" } : undefined}
                        tabIndex={-1}
                        aria-invalid={attrs["aria-invalid"]}
                        aria-describedby={attrs["aria-describedby"]}
                        className="w-full min-w-0 gap-2"
                        data-invalid={Boolean(fieldError) || undefined}
                      >
                        <FieldLegend
                          variant="label"
                          className={
                            relatedAction && spec.collapsibleSections
                              ? "w-full"
                              : undefined
                          }
                        >
                          {relatedAction && spec.collapsibleSections ? (
                            <span className="flex flex-wrap items-center justify-between gap-2">
                              {field.label}
                              {relatedAction}
                            </span>
                          ) : (
                            field.label
                          )}
                        </FieldLegend>
                        {!spec.collapsibleSections && relatedAction}
                        {field.options?.length ? (
                          <FieldGroup className="grid gap-0 rounded-lg border p-3 sm:grid-cols-2 md:max-h-52 md:gap-3 md:overflow-auto">
                            {field.options?.map((option, index) => {
                              const optionId = `${id}-${index}`
                              return (
                                <Field
                                  key={option.value}
                                  orientation="horizontal"
                                  data-disabled={attrs.disabled || undefined}
                                >
                                  <Checkbox
                                    id={optionId}
                                    name={field.key}
                                    value={option.value}
                                    disabled={attrs.disabled}
                                    onCheckedChange={(checked) =>
                                      setSelections((previous) => {
                                        const current = previous[field.key]
                                        const values = Array.isArray(current)
                                          ? current.filter(
                                              (v) => v !== option.value
                                            )
                                          : []
                                        return {
                                          ...previous,
                                          [field.key]:
                                            checked === true
                                              ? [...values, option.value]
                                              : values,
                                        }
                                      })
                                    }
                                    defaultChecked={
                                      Array.isArray(initial) &&
                                      initial.includes(option.value)
                                    }
                                  />
                                  <FieldLabel
                                    htmlFor={optionId}
                                    className="min-w-0 cursor-pointer wrap-anywhere max-md:min-h-11 max-md:items-center"
                                  >
                                    {option.label}
                                  </FieldLabel>
                                </Field>
                              )
                            })}
                          </FieldGroup>
                        ) : (
                          !field.relatedAction && (
                            <p className="text-sm text-muted-foreground">
                              {tr("Нет доступных вариантов")}
                            </p>
                          )
                        )}
                        {field.help && (
                          <FieldDescription id={id + "-help"}>
                            {field.help}
                          </FieldDescription>
                        )}
                        {fieldError && (
                          <FieldError id={id + "-error"}>
                            {fieldError}
                          </FieldError>
                        )}
                      </FieldSet>
                    )
                  return (
                    <Field
                      key={field.key}
                      data-field-type={
                        spec.splitSections ? field.type : undefined
                      }
                      style={hidden ? { display: "none" } : undefined}
                      className={cn(
                        field.type === "switch"
                          ? field.help
                            ? "min-w-0 flex-wrap gap-y-1 [&>p]:w-full [&>p]:ps-10"
                            : "min-h-8 max-w-full min-w-0 self-start pb-0.5"
                          : field.type === "checkbox"
                            ? "min-w-0 flex-wrap gap-y-1 [&>p]:w-full [&>p]:ps-6"
                            : ["textarea", "json", "file"].includes(
                                  field.type ?? ""
                                )
                              ? "min-w-0"
                              : section || columns || spec.collapsibleSections
                                ? "min-w-0 sm:grow sm:basis-[calc(50%-0.5rem)]"
                                : "min-w-0"
                      )}
                      data-disabled={attrs.disabled || undefined}
                      data-invalid={Boolean(fieldError) || undefined}
                      orientation={
                        field.type === "checkbox" || field.type === "switch"
                          ? "horizontal"
                          : "vertical"
                      }
                    >
                      {field.type === "checkbox" && (
                        <Checkbox
                          id={id}
                          name={field.key}
                          defaultChecked={initial === true}
                          disabled={attrs.disabled}
                          onCheckedChange={(checked) =>
                            setSelections((previous) => ({
                              ...previous,
                              [field.key]: checked === true,
                            }))
                          }
                          required={field.required}
                          aria-describedby={attrs["aria-describedby"]}
                          aria-invalid={attrs["aria-invalid"]}
                        />
                      )}
                      {field.type === "switch" && (
                        <Switch
                          id={id}
                          name={field.key}
                          {...(managed
                            ? { checked: initial === true }
                            : { defaultChecked: initial === true })}
                          disabled={attrs.disabled}
                          onChange={(event) =>
                            changeField(field.key, event.currentTarget.checked)
                          }
                          required={field.required}
                          aria-describedby={attrs["aria-describedby"]}
                          aria-invalid={attrs["aria-invalid"]}
                        />
                      )}
                      <div
                        className={
                          relatedAction && spec.collapsibleSections
                            ? "flex flex-wrap items-center justify-between gap-2"
                            : "contents"
                        }
                      >
                        <FieldLabel
                          className={
                            field.type === "checkbox" || field.type === "switch"
                              ? "min-h-6 min-w-0 flex-1 cursor-pointer wrap-anywhere"
                              : field.parameterRole
                                ? "w-full min-w-0 flex-wrap font-mono wrap-anywhere"
                                : undefined
                          }
                          htmlFor={id}
                        >
                          {field.label}
                          {field.required && (
                            <span
                              aria-hidden="true"
                              className="text-destructive"
                            >
                              *
                            </span>
                          )}
                          {field.parameterRole && (
                            <ParameterRole role={field.parameterRole} />
                          )}
                        </FieldLabel>
                        {spec.collapsibleSections && relatedAction}
                      </div>
                      {field.type === "select" && (
                        <Picker
                          className="w-full"
                          id={id}
                          name={field.key}
                          {...(field.required !== undefined && {
                            required: field.required,
                          })}
                          disabled={attrs.disabled}
                          aria-describedby={attrs["aria-describedby"]}
                          aria-invalid={attrs["aria-invalid"]}
                          value={
                            options?.find(
                              (option) =>
                                option.value ===
                                String(selections[field.key] ?? "")
                            )?.value ??
                            options?.[0]?.value ??
                            ""
                          }
                          onValueChange={(value) => {
                            if (fieldError) setError(undefined)
                            changeField(field.key, value)
                          }}
                        >
                          {options?.map((option) => (
                            <PickerOption
                              value={option.value}
                              key={option.value}
                            >
                              {option.label}
                            </PickerOption>
                          ))}
                        </Picker>
                      )}
                      {(field.type === "textarea" || field.type === "json") && (
                        <Textarea
                          {...attrs}
                          {...(managed && {
                            defaultValue: undefined,
                            value: defaultValue,
                            onChange: (
                              event: React.ChangeEvent<HTMLTextAreaElement>
                            ) =>
                              changeField(field.key, event.currentTarget.value),
                          })}
                          className={cn(
                            "max-h-64 resize-y",
                            field.type === "json" && "font-mono"
                          )}
                          rows={5}
                        />
                      )}
                      {field.type === "file" && (
                        <Input
                          type="file"
                          multiple={field.multipleFiles}
                          id={id}
                          name={field.key}
                          accept={field.accept}
                          required={field.required}
                          disabled={busy || hidden}
                          aria-describedby={attrs["aria-describedby"]}
                          aria-invalid={attrs["aria-invalid"]}
                        />
                      )}
                      {(!field.type ||
                        [
                          "text",
                          "number",
                          "password",
                          "date",
                          "datetime-local",
                        ].includes(field.type)) && (
                        <Input
                          {...attrs}
                          onChange={(event) => {
                            if (field.presenceKey)
                              changeField(
                                field.presenceKey,
                                Boolean(event.currentTarget.value.trim())
                              )
                          }}
                          {...(managed && {
                            defaultValue: undefined,
                            value: defaultValue,
                            onChange: (
                              event: React.ChangeEvent<HTMLInputElement>
                            ) =>
                              changeField(field.key, event.currentTarget.value),
                          })}
                          readOnly={Boolean(submitted)}
                          type={field.type ?? "text"}
                          autoComplete={
                            field.autoComplete ??
                            (field.type === "password" ? "off" : undefined)
                          }
                          step={field.step}
                          min={field.min}
                          max={field.max}
                        />
                      )}
                      {field.valueHint && (
                        <FieldDescription>
                          {field.valueHint(defaultValue)}
                        </FieldDescription>
                      )}
                      {!spec.collapsibleSections && relatedAction}
                      {field.help && (
                        <FieldDescription id={id + "-help"}>
                          {field.help}
                        </FieldDescription>
                      )}
                      {fieldError && (
                        <FieldError id={id + "-error"}>{fieldError}</FieldError>
                      )}
                    </Field>
                  )
                })
                if (
                  section &&
                  spec.collapsibleSections &&
                  section in spec.collapsibleSections
                )
                  return (
                    <details
                      key={section}
                      open={spec.collapsibleSections[section] || undefined}
                      className="group rounded-lg border bg-muted/15"
                    >
                      <summary className="flex cursor-pointer list-none items-center justify-between gap-2 rounded-lg px-3 py-2.5 text-sm font-medium hover:bg-muted/40 focus-visible:outline-2 focus-visible:outline-ring [&::-webkit-details-marker]:hidden">
                        {section}
                        <ChevronDown
                          className="size-4 text-muted-foreground transition-transform group-open:rotate-180 motion-reduce:transition-none"
                          aria-hidden="true"
                        />
                      </summary>
                      <FieldGroup className={cn(fieldLayout, "border-t p-3")}>
                        {renderedFields}
                      </FieldGroup>
                    </details>
                  )
                if (!section && spec.collapsibleSections)
                  return (
                    <FieldGroup key="" className={fieldLayout}>
                      {renderedFields}
                    </FieldGroup>
                  )
                return section ? (
                  <FieldSet key={section} className="min-w-0 gap-2">
                    <FieldLegend className="w-full border-b pb-2">
                      {spec.splitSections?.[section]}
                      {section}
                      {action?.section === section &&
                        action.render({
                          values: selections,
                          busy,
                          update: (patch) => {
                            setSelections((previous) => ({
                              ...previous,
                              ...patch,
                            }))
                            if (
                              error?.field &&
                              Object.hasOwn(patch, error.field)
                            )
                              setError(undefined)
                          },
                        })}
                    </FieldLegend>
                    <FieldGroup className={fieldLayout}>
                      {renderedFields}
                    </FieldGroup>
                  </FieldSet>
                ) : (
                  renderedFields
                )
              })}
            </FieldGroup>
          </ValidatedForm>
        )}
        {submitted?.content}
      </div>
      {error && !error.field && (
        <div className="max-h-[22dvh] shrink-0 overflow-y-auto px-4 pb-3">
          <Notice error={error.text} />
        </div>
      )}
      <EditorFooter
        className={cn(
          "flex shrink-0 flex-wrap justify-end gap-2 px-4 pb-4 max-md:flex-row max-md:border-t max-md:py-2.5 [&>button]:h-auto [&>button]:wrap-anywhere [&>button]:whitespace-normal max-md:[&>button]:flex-[1_1_100px] md:[&>button]:min-h-8"
        )}
      >
        <Button
          type="button"
          variant="outline"
          disabled={busy && !spec.cancelWhileSubmitting}
          onClick={cancel}
        >
          {spec.submit && !submitted ? tr("Отмена") : tr("Закрыть")}
        </Button>
        {submitted ? submitted.footerActions : spec.footerActions}
        {alternative && (
          <Button
            type="button"
            onClick={() => {
              close()
              alternative.open()
            }}
          >
            {alternative.label}
          </Button>
        )}
        {spec.submit && !submitted && !alternative && (
          <Button
            type="submit"
            form={formId}
            variant={spec.danger ? "destructive" : "default"}
            disabled={busy}
          >
            {busy && <Spinner data-icon="inline-start" aria-hidden="true" />}
            <span aria-live="polite">
              {busy ? tr("Выполняется…") : (spec.action ?? tr("Сохранить"))}
            </span>
          </Button>
        )}
      </EditorFooter>
      <AlertDialog open={discard} onOpenChange={setDiscard}>
        <AlertDialogContent
          className="max-h-[94dvh] w-[calc(100%-2rem)] overflow-y-auto data-[size=default]:sm:max-w-lg"
          onCloseAutoFocus={focusEditor}
        >
          <AlertDialogHeader>
            <AlertDialogTitle>
              {tr("Закрыть без сохранения изменений?")}
            </AlertDialogTitle>
            <AlertDialogDescription className="wrap-anywhere">
              {spec.title}
            </AlertDialogDescription>
          </AlertDialogHeader>
          <AlertDialogFooter className="sm:flex-wrap [&>button]:h-auto [&>button]:wrap-anywhere [&>button]:whitespace-normal md:[&>button]:min-h-8">
            <AlertDialogCancel>
              {tr("Продолжить редактирование")}
            </AlertDialogCancel>
            <AlertDialogAction variant="destructive" onClick={cancel}>
              {tr("Закрыть без сохранения")}
            </AlertDialogAction>
          </AlertDialogFooter>
        </AlertDialogContent>
      </AlertDialog>
    </>
  )
  if (inline)
    return (
      <section
        aria-label={String(spec.title)}
        className="rounded-lg border bg-muted/20 text-sm"
      >
        {content}
      </section>
    )
  if (drawer)
    return (
      <Drawer
        open
        onOpenChange={onOpenChange}
        dismissible={!discard && (!busy || !!spec.cancelWhileSubmitting)}
        repositionInputs={false}
      >
        <DrawerContent resetDrag={discard} data-editor="" className="text-sm">
          {content}
        </DrawerContent>
      </Drawer>
    )
  return (
    <Dialog open onOpenChange={onOpenChange}>
      <DialogContent
        data-editor=""
        data-split-editor={spec.splitSections ? "" : undefined}
        data-emergency={emergency || undefined}
        overlayContent={
          emergency ? <Emergency theme={resolvedTheme} /> : undefined
        }
        className={cn(
          "flex max-h-[min(94dvh,56rem)] flex-col gap-0 overflow-y-auto p-0 max-md:top-[calc(var(--visible-top,0px)+var(--edge-top))] max-md:left-(--edge-left) max-md:h-[calc(var(--window-height)-var(--edge-top))] max-md:max-h-none max-md:w-[calc(100%-var(--edge-left)-var(--edge-right))] max-md:max-w-none max-md:translate-none max-md:rounded-none max-md:bg-background max-md:pb-(--edge-bottom) max-md:text-sm",
          grouped || columns || spec.wide
            ? "md:max-w-[min(46rem,94vw)]"
            : "md:max-w-sm"
        )}
        showCloseButton={!busy || (spec.cancelWhileSubmitting ?? true)}
        onOpenAutoFocus={
          mobile ? (event) => event.preventDefault() : focusEditor
        }
      >
        {content}
      </DialogContent>
    </Dialog>
  )
}

export function FactGrid({ entries }: { entries: [string, ReactNode][] }) {
  return (
    <dl className="grid min-w-0 grid-cols-2 gap-x-4 gap-y-3 lg:grid-cols-[repeat(auto-fit,minmax(8rem,1fr))]">
      {entries.map(([label, value]) => (
        <div className="flex min-w-0 flex-col gap-1" key={label}>
          <dt className="text-xs text-muted-foreground">{label}</dt>
          <dd className="text-sm font-medium wrap-anywhere tabular-nums">
            {value ?? "—"}
          </dd>
        </div>
      ))}
    </dl>
  )
}

export function Details({ entries }: { entries: [string, ReactNode][] }) {
  return (
    <dl data-details="" className="min-w-0 divide-y border-t">
      {entries.map(([key, value]) => (
        <div
          key={key}
          className="flex min-w-0 flex-wrap items-baseline justify-between gap-x-3 gap-y-1 py-2"
        >
          <dt className="min-w-0 text-xs text-muted-foreground">{key}</dt>
          <dd className="min-w-0 text-end text-sm wrap-anywhere tabular-nums">
            {value ?? "—"}
          </dd>
        </div>
      ))}
    </dl>
  )
}
