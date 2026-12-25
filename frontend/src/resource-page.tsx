import type { ReactNode } from "react"
import { ArrowLeft } from "lucide-react"
import { Button } from "@/components/ui/button"
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card"
import { tr } from "./locale"
import { Address } from "./page-tools"
import { Actions, FactGrid, Status, type RowAction } from "./ui"

export function ResourcePage({
  name,
  status,
  backLabel,
  back,
  settings,
  actions,
  children,
}: {
  name: string
  status: string
  backLabel: string
  back: () => void
  settings?: () => void
  actions: RowAction[]
  children: ReactNode
}) {
  return (
    <div data-resource-page="" className="grid min-w-0 grid-cols-1 gap-4">
      <Button
        variant="ghost"
        size="sm"
        className="max-w-full justify-self-start"
        onClick={back}
      >
        <ArrowLeft />
        <span className="truncate">{backLabel}</span>
      </Button>
      <div className="flex flex-wrap items-center gap-3">
        <h1
          id="page-title"
          className="min-w-0 font-heading text-xl font-semibold wrap-anywhere"
        >
          {name}
        </h1>
        <Status value={status} />
        <div className="ms-auto flex items-center gap-2">
          {settings && <Button onClick={settings}>{tr("Настройки")}</Button>}
          <Actions items={actions} />
        </div>
      </div>
      {children}
    </div>
  )
}

export function Connection({
  facts,
  addresses,
}: {
  facts: [string, ReactNode][]
  addresses: [string, string][]
}) {
  return (
    <Card>
      <CardHeader>
        <CardTitle>{tr("Подключение")}</CardTitle>
      </CardHeader>
      <CardContent className="grid min-w-0 gap-4">
        <FactGrid entries={facts} />
        {!!addresses.length && (
          <div className="grid grid-cols-[repeat(auto-fit,minmax(min(100%,15rem),1fr))] gap-3 border-t pt-4 text-sm">
            {addresses.map(([label, value]) => (
              <div key={label} className="min-w-0">
                <div className="text-xs text-muted-foreground">{label}</div>
                <Address value={value} />
              </div>
            ))}
          </div>
        )}
      </CardContent>
    </Card>
  )
}
