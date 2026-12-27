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
  request,
  message,
  str,
  rows,
  object,
  clusterMode,
  nodeBasePath,
  sessionBase,
  type RecordData,
} from "./api"
import type { PageTools } from "./page-tools"
import { Checkbox } from "@/components/ui/checkbox"
import type { Policy, TemplatePolicyEditor } from "./protection"
import { Picker, PickerOption } from "@/components/ui/picker"
import { Plus, RefreshCw, Trash2, ArrowUpRight } from "lucide-react"
import { ProtectionRollout, QueueStatus } from "./protection-rollout"
import { readPolicy, shared, differences, forGateway } from "./protection-plan"
import { Notice } from "./ui"

const path = "system/security/templates"
type Editor = {
  policyEditor?: never
  policy: Policy
  targets: string[]
  load: (policy: Policy, targets: string[]) => void
}
function GatewayComparison({
  tools,
  base,
  name,
  id,
  template,
  revision,
}: {
  tools: PageTools
  base: string
  name: string
  id: string
  template?: RecordData
  revision: number
}) {
  const report = useResource("server/protection", base, revision, 30000)
  const data = report.data
  const policy = readPolicy(data?.trial ?? data?.policy)
  const target = readPolicy(template?.Policy)
  const assigned =
    Array.isArray(template?.Gateways) && template.Gateways.includes(base)
  const matches =
    assigned && policy && target && !differences(policy, target).length
  const unavailable =
    report.error || data?.nodeStale === true || (data && !policy)
  function open() {
    tools.chooseNode(id)
    tools.go("server", "protection")
  }
  return (
    <div className="flex flex-wrap items-center gap-3 px-3 py-3">
      <div className="min-w-0 flex-1 basis-32 wrap-anywhere">
        <strong>{name}</strong>
        <p className="text-xs text-muted-foreground">
          {unavailable
            ? str(report.error) || tr("Проверьте состояние шлюза")
            : data?.trial != null
              ? tr("Пробный режим · подтвердите в новом сеансе")
              : data
                ? policy?.Enabled
                  ? tr("Защита включена")
                  : tr("Защита выключена")
                : tr("Проверяется…")}
        </p>
      </div>
      {unavailable ? (
        <StatusBadge tone="warn">{tr("Нет данных")}</StatusBadge>
      ) : data?.trial != null ? (
        <RollbackCountdown remaining={data.remaining} />
      ) : report.pending ? (
        <StatusBadge tone="busy">{tr("Проверяется…")}</StatusBadge>
      ) : !assigned ? (
        <StatusBadge tone="neutral">{tr("Не назначен")}</StatusBadge>
      ) : matches ? (
        <StatusBadge tone="good">{tr("Совпадает с шаблоном")}</StatusBadge>
      ) : (
        <StatusBadge tone="warn">{tr("Есть отличия")}</StatusBadge>
      )}
      <Button
        size="sm"
        variant="ghost"
        onClick={open}
        aria-label={name + " · " + tr("Защита сервера")}
      >
        {tr("Защита сервера")}
        <ArrowUpRight />
      </Button>
    </div>
  )
}
export function Templates({
  tools,
  ...editor
}: { tools: PageTools } & (
  Editor | { policy?: never; policyEditor: typeof TemplatePolicyEditor }
)) {
  const manage = !editor.policy
  const [review, setReview] = useState<RecordData & { Policy: Policy }>()
  const [section, goSection] = useState("rules")
  const [draft, setDraft] = useState<{
    original?: string
    name: string
    policy: Policy
    targets: string[]
    revision: unknown
  }>()
  const local = !clusterMode
  const [rev, refresh] = useState(0)
  const source = useResource(path, sessionBase, rev + tools.revision)
  const queue = useResource(
    manage && clusterMode && !draft && !review ? path + "/rollout" : null,
    sessionBase,
    rev,
    2000
  )
  const running =
    queue.data?.phase === "starting" || queue.data?.phase === "trial"
  const items = rows(source.data?.Items)
  const [name, edit] = useState("")
  const [busy, working] = useState(false)

  const routers = clusterMode
    ? tools.routers.map((r) => ({
        name: str(r.name),
        base: nodeBasePath(r.id),
      }))
    : [{ name: tools.gatewayName, base: tools.base }]
  const selectedName = name.trim() || (manage ? str(queue.data?.name) : "")
  const selected =
    items.find((t) => t.Name === selectedName) ??
    (manage ? items[0] : undefined)
  const selectedPolicy = readPolicy(selected?.Policy)
  if (selected && !selectedPolicy)
    return <Notice error={tr("Сервер вернул ответ в неожиданном формате.")} />
  const step = running
    ? String(queue.data?.index) + "-" + str(queue.data?.phase)
    : "idle"
  async function persist(Items: RecordData[], next: string) {
    await request(path, sessionBase, {
      method: "POST",
      data: { Items, Revision: source.data?.Revision },
    })
    edit(next)
    refresh((x) => x + 1)
    toast.success(tr("Готово"))
  }
  async function save() {
    if (!editor.policy) return
    working(true)
    try {
      await persist(
        [
          ...items.filter((t) => t !== selected),
          {
            Name: name.trim(),
            Policy: shared(editor.policy),
            Gateways: [tools.base, ...editor.targets],
          },
        ],
        name.trim()
      )
    } catch (e) {
      toast.error(message(e))
    } finally {
      working(false)
    }
  }
  function remove() {
    tools.show({
      title: tr("Удалить шаблон?"),
      description: str(selected?.Name),
      action: tr("Удалить"),
      danger: true,
      submit: () =>
        persist(
          items.filter((t) => t !== selected),
          ""
        ),
    })
  }
  function configure(existing?: RecordData) {
    goSection("rules")
    const revision = source.data?.Revision
    if (existing) {
      const policy = readPolicy(existing.Policy)
      if (!policy) return
      setDraft({
        original: str(existing.Name),
        name: str(existing.Name),
        policy,
        targets: Array.isArray(existing.Gateways)
          ? existing.Gateways.map(String)
          : [],
        revision,
      })
      return
    }
    const options = routers.map((r) => ({ value: r.base, label: r.name }))
    tools.show({
      title: tr("Создать шаблон"),
      description: tr(
        "Выберите исходные настройки. Перед сохранением их можно изменить."
      ),
      action: tr("Далее"),
      values: { source: options[0]?.value },
      fields: [
        {
          key: "source",
          type: "select",
          label: tr("Скопировать правила со шлюза"),
          options,
          required: true,
        },
      ],
      submit: async (values) => {
        const state = await request("server/protection", str(values.source))
        const policy = readPolicy(state.policy)
        if (state.nodeStale || state.trial || !policy)
          throw new Error(tr("Проверьте состояние шлюза"))
        setDraft({
          name: "",
          policy,
          targets: [],
          revision,
        })
      },
    })
  }
  if (review)
    return (
      <ProtectionRollout
        template={review}
        revision={source.data?.Revision}
        routers={routers}
        close={() => {
          setReview(undefined)
          refresh((x) => x + 1)
        }}
      />
    )
  if (editor.policyEditor && draft) {
    const PolicyEditor = editor.policyEditor
    async function saveDraft(policy: Policy) {
      if (!draft) return
      const next = draft.name.trim()
      if (
        !next ||
        items.some((t) => t.Name !== draft.original && t.Name === next)
      ) {
        toast.error(tr("Укажите уникальное имя шаблона."))
        document.getElementById("cluster-template-name")?.focus()
        return
      }
      if (source.data?.Revision !== draft.revision || !source.data) {
        toast.error(tr("Список шаблонов изменился. Откройте шаблон заново."))
        return
      }
      const item = {
        Name: next,
        Policy: shared(policy),
        Gateways: draft.targets,
      }
      working(true)
      try {
        await persist(
          draft.original
            ? items.map((t) => (t.Name === draft.original ? item : t))
            : [...items, item],
          next
        )
        setDraft(undefined)
      } catch (error) {
        toast.error(message(error))
      } finally {
        working(false)
      }
    }
    return (
      <div className="grid min-w-0 gap-4">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <h3 className="font-semibold">
            {draft.original ? tr("Изменить шаблон") : tr("Создать шаблон")}
          </h3>
        </div>
        <Field>
          <FieldLabel htmlFor="cluster-template-name">
            {tr("Имя шаблона")}
          </FieldLabel>
          <Input
            id="cluster-template-name"
            required
            maxLength={128}
            value={draft.name}
            disabled={busy}
            onChange={(e) => setDraft({ ...draft, name: e.target.value })}
          />
        </Field>
        <div className="flex flex-wrap gap-1 rounded-lg bg-muted/50 p-1">
          {(
            [
              ["rules", tr("Входящие подключения")],
              ["settings", tr("Параметры защиты")],
              ["notify", tr("Уведомления")],
              ["gateways", tr("Шлюзы") + " · " + draft.targets.length],
            ] as const
          ).map(([key, title]) => (
            <Button
              key={key}
              className="flex-auto"
              size="sm"
              variant={section === key ? "outline" : "ghost"}
              aria-pressed={section === key}
              onClick={() => goSection(key)}
            >
              {title}
            </Button>
          ))}
        </div>
        {section === "gateways" && (
          <FieldSet
            disabled={busy}
            aria-label={tr("Шлюзы")}
            className="min-w-0"
          >
            <div className="grid gap-2 sm:grid-cols-2">
              {routers.map((r) => (
                <FieldLabel
                  key={r.base}
                  className="flex w-full min-w-0 cursor-pointer items-center gap-3 rounded-md border p-3 hover:bg-muted/60 has-[[data-state=checked]]:border-foreground/30 has-[[data-state=checked]]:bg-muted"
                >
                  <Checkbox
                    checked={draft.targets.includes(r.base)}
                    onCheckedChange={(checked) =>
                      setDraft({
                        ...draft,
                        targets:
                          checked === true
                            ? [...draft.targets, r.base]
                            : draft.targets.filter((base) => base !== r.base),
                      })
                    }
                  />
                  <span className="min-w-0 wrap-anywhere">{r.name}</span>
                </FieldLabel>
              ))}
            </div>
          </FieldSet>
        )}
        <p className="text-xs text-muted-foreground">
          {tr(
            "Сохранение не меняет шлюзы. Права клиентов и ограничения доступа по IP остаются локальными."
          )}
        </p>
        <PolicyEditor
          tools={tools}
          policy={draft.policy}
          actions={{
            section,
            goSection,
            save: saveDraft,
            cancel: () => setDraft(undefined),
            saving: busy,
          }}
        />
      </div>
    )
  }
  if (manage)
    return (
      <div className="grid min-w-0 gap-4">
        {queue.error && (
          <Notice error={queue.error} retry={() => refresh((x) => x + 1)} />
        )}
        {queue.data && (
          <QueueStatus job={queue.data} refresh={() => refresh((x) => x + 1)} />
        )}
        <p className="text-sm text-muted-foreground">
          {tr(
            "Измените правила шаблона, затем сравните их с настройками шлюзов и выберите, где применить изменения."
          )}
        </p>
        {source.error && <Notice error={source.error} retry={tools.refresh} />}
        <div className="flex flex-wrap items-center gap-2">
          {selected ? (
            <>
              <Picker
                className="max-w-full min-w-0 flex-1"
                aria-label={tr("Имя шаблона")}
                value={str(selected.Name)}
                onValueChange={edit}
              >
                {items.map((t) => (
                  <PickerOption key={str(t.Name)} value={str(t.Name)}>
                    {str(t.Name)}
                  </PickerOption>
                ))}
              </Picker>
              <Button
                variant="outline"
                disabled={source.pending}
                onClick={() => configure(selected)}
              >
                {tr("Изменить шаблон")}
              </Button>
              <Button
                variant="ghost"
                size="icon"
                aria-label={tr("Удалить шаблон?")}
                disabled={source.pending}
                onClick={remove}
              >
                <Trash2 />
              </Button>
            </>
          ) : (
            <span className="flex-1 text-muted-foreground">
              {source.pending ? tr("Проверяется…") : tr("Шаблонов пока нет")}
            </span>
          )}
          <Button
            disabled={
              !source.data ||
              source.pending ||
              !routers.length ||
              items.length >= 32
            }
            onClick={() => configure()}
          >
            <Plus />
            {tr("Создать шаблон")}
          </Button>
        </div>
        {selected && (
          <div className="grid gap-2 rounded-lg bg-muted/40 p-3 text-sm">
            <div className="flex flex-wrap items-center justify-between gap-2">
              <strong>{tr("Что применится на шлюзе")}</strong>
              <StatusBadge
                tone={object(selected.Policy).Enabled ? "good" : "neutral"}
              >
                {object(selected.Policy).Enabled
                  ? tr("Защита включена")
                  : tr("Защита выключена")}
              </StatusBadge>
            </div>
            {object(selected.Policy).Enabled ? (
              <div className="flex flex-wrap gap-2">
                {(
                  [
                    ["Isolate", tr("Изолировать VPN-клиентов")],
                    ["AutoBan", tr("Автоблокировка SSH")],
                    [
                      "VPNOnly",
                      tr("Управление SSH и панелью только через VPN"),
                    ],
                  ] as const
                ).map(([field, label]) => (
                  <StatusBadge
                    key={field}
                    tone={object(selected.Policy)[field] ? "info" : "neutral"}
                  >
                    {label} ·{" "}
                    {object(selected.Policy)[field] ? tr("Да") : tr("Нет")}
                  </StatusBadge>
                ))}
              </div>
            ) : (
              <p>{tr("Этот шаблон отключает защиту сервера.")}</p>
            )}
            <div className="flex flex-wrap justify-between gap-2 text-muted-foreground">
              <span>
                {tr(
                  "Пользовательских правил — {0}",
                  rows(object(selected.Policy).Rules).length
                )}
              </span>
              <span>
                {tr(
                  "Назначено шлюзов — {0}",
                  routers.filter(
                    (r) =>
                      Array.isArray(selected.Gateways) &&
                      selected.Gateways.includes(r.base)
                  ).length
                )}
              </span>
            </div>
          </div>
        )}
        <div className="divide-y overflow-hidden rounded-lg border">
          <div className="flex flex-wrap items-center gap-2 bg-muted/40 px-3 py-2">
            <strong className="me-auto">{tr("Шлюзы")}</strong>
            <Button
              size="sm"
              variant="ghost"
              onClick={() => refresh((x) => x + 1)}
            >
              <RefreshCw />
              {tr("Обновить данные")}
            </Button>
            {selected && (
              <Button
                size="sm"
                disabled={
                  source.pending ||
                  running ||
                  !!source.error ||
                  !routers.some(
                    (r) =>
                      Array.isArray(selected.Gateways) &&
                      selected.Gateways.includes(r.base)
                  )
                }
                onClick={() =>
                  selectedPolicy &&
                  setReview({ ...selected, Policy: selectedPolicy })
                }
              >
                {tr("Применить изменения")}
              </Button>
            )}
          </div>
          {tools.routers.map((r) => (
            <GatewayComparison
              key={str(r.id) + ":" + step}
              id={str(r.id)}
              base={nodeBasePath(r.id)}
              name={str(r.name)}
              {...(selected !== undefined && { template: selected })}
              revision={rev + tools.revision}
              tools={tools}
            />
          ))}
          {!routers.length && (
            <p className="p-3 text-muted-foreground">
              {tr("Нет выбранного шлюза")}
            </p>
          )}
        </div>
      </div>
    )
  const content = (
    <FieldSet
      disabled={busy || source.pending}
      className="grid min-w-0 grid-cols-1 gap-3 wrap-anywhere [&_button]:h-auto [&_button]:max-w-full [&_button]:whitespace-normal md:[&_button]:min-h-8"
    >
      {source.error && <Notice error={source.error} />}
      <p className="text-muted-foreground">
        {local
          ? tr("Шаблон сохраняет правила защиты без прав клиентов.")
          : tr(
              "Шаблон сохраняет правила и выбранные шлюзы. Права клиентов остаются на каждом шлюзе. Синхронизация запускает проверку на 120 секунд."
            )}
      </p>
      <div className="flex flex-wrap gap-2">
        {items.map((t) => (
          <Button
            aria-pressed={selected === t}
            variant={selected === t ? "secondary" : "outline"}
            key={str(t.Name)}
            onClick={() => edit(str(t.Name))}
          >
            {str(t.Name)}
          </Button>
        ))}
      </div>
      {editor.policy && (
        <>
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
              onClick={save}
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
                    if (!selectedPolicy) return
                    editor.load(
                      forGateway(selectedPolicy, editor.policy),
                      routers
                        .filter(
                          (r) => bases.includes(r.base) && r.base !== tools.base
                        )
                        .map((r) => r.base)
                    )
                  }}
                >
                  {local
                    ? tr("Загрузить шаблон")
                    : tr("Загрузить для синхронизации")}
                </Button>
                {local && (
                  <Button variant="ghost" onClick={remove}>
                    {tr("Удалить")}
                  </Button>
                )}
              </>
            )}
          </div>
        </>
      )}
    </FieldSet>
  )

  return (
    <AccordionItem value="templates">
      <AccordionTrigger>
        {local ? tr("Локальные шаблоны") : tr("Выбор и сохранение шаблона")}
      </AccordionTrigger>
      <AccordionContent>
        {content}
        {!local && (
          <Button
            variant="link"
            onClick={() => tools.go("cluster", "templates")}
          >
            {tr("Управление шаблонами")}
          </Button>
        )}
      </AccordionContent>
    </AccordionItem>
  )
}
