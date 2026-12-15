import { RollbackCountdown } from "./rollback-countdown"
import {
  AccordionItem,
  AccordionTrigger,
  AccordionContent,
} from "@/components/ui/accordion"
import { Field, FieldLabel, FieldSet } from "@/components/ui/field"
import { StatusBadge } from "@/components/status-badge"
import { useState } from "react"
import { toast } from "sonner"
import { Button } from "@/components/ui/button"
import { Input } from "@/components/ui/input"
import { useResource } from "./hooks"
import { tr } from "./locale"
import {
  num,
  request,
  message,
  str,
  rows,
  object,
  isNodeBase,
  nodeBasePath,
  sessionBase,
  type RecordData,
} from "./api"
import type { PageTools } from "./page-tools"
import type { Policy } from "./protection"
import { Notice } from "./ui"

const path = "system/security/templates"
type Props = {
  tools: PageTools
  policy: Policy
  targets: string[]
  load: (policy: Policy, targets: string[]) => void
}
function shared(p: Policy) {
  return { ...p, Access: null, Profiles: null }
}
function fingerprint(p: Policy) {
  return JSON.stringify(shared(p), (_, value) =>
    value && typeof value === "object" && !Array.isArray(value)
      ? Object.fromEntries(
          Object.entries(value).sort(([a], [b]) => a.localeCompare(b))
        )
      : value
  )
}
export function Templates({ tools, policy, targets, load }: Props) {
  const [rev, refresh] = useState(0)
  const source = useResource(path, sessionBase, rev)
  const items = rows(source.data?.Items)
  const [name, edit] = useState("")
  const [busy, working] = useState(false)
  const [reports, show] = useState<Record<string, RecordData>>({})
  const routers = isNodeBase(tools.base)
    ? tools.routers.map((r) => ({
        name: str(r.name),
        base: nodeBasePath(r.id),
      }))
    : [{ name: tools.gatewayName, base: tools.base }]
  async function inspect() {
    working(true)
    const result: Record<string, RecordData> = {}
    for (const r of routers) {
      try {
        const report = await request("server/protection", r.base)
        result[r.base] = { ...report, receivedAt: Date.now() }
      } catch (error) {
        result[r.base] = { error: message(error) }
      }
    }
    show(result)
    working(false)
  }
  async function save(erase = false) {
    working(true)
    try {
      const Items = items.filter((t) => t.Name !== name.trim())
      if (!erase)
        Items.push({
          Name: name.trim(),
          Policy: shared(policy),
          Gateways: [tools.base, ...targets],
        })
      await request(path, sessionBase, {
        method: "POST",
        data: { Items, Revision: source.data?.Revision },
      })
      refresh((x) => x + 1)
      toast.success(tr("Готово"))
    } catch (e) {
      toast.error(message(e))
    } finally {
      working(false)
    }
  }
  const selected = items.find((t) => t.Name === name.trim())
  return (
    <AccordionItem value="templates">
      <AccordionTrigger>{tr("Шаблоны и состояние шлюзов")}</AccordionTrigger>
      <AccordionContent>
        <FieldSet
          disabled={busy}
          className="grid min-w-0 grid-cols-1 gap-3 wrap-anywhere [&_button]:h-auto md:[&_button]:min-h-8 [&_button]:max-w-full [&_button]:whitespace-normal"
        >
          {source.error && <Notice error={source.error} />}
          <p className="text-muted-foreground">
            {tr(
              "Шаблон сохраняет правила и выбранные шлюзы. Права клиентов остаются на каждом шлюзе. Синхронизация запускает проверку на 120 секунд."
            )}
          </p>
          <div className="flex flex-wrap gap-2">
            {items.map((t) => (
              <Button
                variant="outline"
                key={str(t.Name)}
                onClick={() => edit(str(t.Name))}
              >
                {str(t.Name)}
              </Button>
            ))}
          </div>
          <Field>
            <FieldLabel htmlFor="template-name">{tr("Имя шаблона")}</FieldLabel>
            <Input
              id="template-name"
              value={name}
              onChange={(e) => edit(e.target.value)}
            />
          </Field>
          <div className="flex flex-wrap gap-2">
            <Button
              disabled={!name.trim() || !source.data}
              variant="outline"
              onClick={() => save()}
            >
              {selected ? tr("Заменить шаблон") : tr("Сохранить шаблон")}
            </Button>
            {selected && (
              <>
                <Button
                  variant="outline"
                  disabled={
                    !Array.isArray(selected.Gateways) ||
                    !selected.Gateways.includes(tools.base)
                  }
                  onClick={() => {
                    const bases = Array.isArray(selected.Gateways)
                      ? selected.Gateways
                      : []
                    load(
                      {
                        ...(selected.Policy as Policy),
                        Profiles: policy.Profiles,
                        Access: policy.Access,
                      },
                      routers
                        .filter(
                          (r) => bases.includes(r.base) && r.base !== tools.base
                        )
                        .map((r) => r.base)
                    )
                  }}
                >
                  {tr("Загрузить для синхронизации")}
                </Button>
                <Button variant="ghost" onClick={() => save(true)}>
                  {tr("Удалить")}
                </Button>
              </>
            )}
          </div>
          <Button variant="outline" onClick={inspect}>
            {tr("Проверить все шлюзы")}
          </Button>
          {routers.map(({ base, name }) => {
            const r = reports[base]
            if (!r) return null
            const cfg = object(r.policy)
            const template = items.find(
              (t) =>
                Array.isArray(t.Gateways) &&
                t.Gateways.includes(base) &&
                t.Name === selected?.Name
            )
            return (
              <div
                key={base}
                className="flex flex-wrap justify-between gap-2 border-t pt-2"
              >
                <strong>{name}</strong>
                {r.error ? (
                  <span className="text-destructive">{str(r.error)}</span>
                ) : (
                  <>
                    <StatusBadge tone={cfg.Enabled ? "good" : "neutral"}>
                      {cfg.Enabled
                        ? tr("Защита включена")
                        : tr("Защита выключена")}
                    </StatusBadge>
                    <span>SSH · {rows(r.bans).length}</span>
                    {r.trial != null && (
                      <RollbackCountdown
                        remaining={r.remaining}
                        receivedAt={num(r.receivedAt)}
                      />
                    )}
                    {template && (
                      <span>
                        {fingerprint(cfg as Policy) ===
                        fingerprint(template.Policy as Policy)
                          ? tr("Совпадает с шаблоном")
                          : tr("Есть отличия")}
                      </span>
                    )}
                    {r.update === true && (
                      <StatusBadge tone="info">
                        {tr("Доступно обновление Netaro")}
                      </StatusBadge>
                    )}
                    {Number(r.backupLast || 0) < Number(r.now) - 604800 && (
                      <StatusBadge tone="warn">
                        {tr("Нет свежей копии Telegram")}
                      </StatusBadge>
                    )}
                  </>
                )}
              </div>
            )
          })}
        </FieldSet>
      </AccordionContent>
    </AccordionItem>
  )
}
