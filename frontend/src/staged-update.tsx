import { uuidV7 } from "./api"
import { ArrowUpToLine, RefreshCw } from "lucide-react"
import { StatusBadge } from "@/components/status-badge"
import { useResource } from "./hooks"
import { useState } from "react"
import { toast } from "sonner"
import { Button } from "@/components/ui/button"
import { tr } from "./locale"
import {
  message,
  object,
  nodeBasePath,
  request,
  segment,
  str,
  type OperationRequest,
} from "./api"
import { type PageTools } from "./page-tools"
import { ReleaseVersion } from "./release-version"
import { sameVersion, releaseStep, stagedOrder } from "./update-version"
import { Details } from "./ui"

type Step =
  | (OperationRequest & { node: string; id?: string })
  | { node: string; installed: true }
type Plan = {
  release: string
  version: string
  nodes: string[]
  steps: Step[]
  created: number
}
const storage = "netaro.console.staged-update"
const updates = "system/updates"

function load(): Plan | undefined {
  try {
    const p = JSON.parse(
      sessionStorage.getItem(storage) ?? "null"
    ) as Plan | null
    if (
      p &&
      Array.isArray(p.steps) &&
      Array.isArray(p.nodes) &&
      p.nodes.length &&
      p.steps.length > 0 &&
      p.steps.length <= p.nodes.length &&
      p.steps.every(
        (s, i) =>
          s.node === p.nodes[i] &&
          ("installed" in s ? s.installed === true : s.key && s.scope)
      )
    )
      return p
  } catch {
    return
  }
}

async function checkNode(node: string, demo?: boolean) {
  const view = await request("views/system", nodeBasePath(node))
  if (
    Boolean(object(view.version).branch) ||
    view.phase !== "running" ||
    (demo !== undefined && (view.demo === true) !== demo)
  )
    throw new Error(tr("Шлюз не готов или режимы работы шлюзов различаются."))
  const job = await request(updates + "/status", nodeBasePath(node))
  if (job.staged !== true)
    throw new Error(tr("Шлюз не поддерживает поэтапное обновление."))
  if (job.state === "running")
    throw new Error(tr("Установка ещё выполняется. Проверьте результат позже."))
  return {
    job,
    demo: view.demo === true,
    channel: object(view.version).channel,
  }
}

async function verify(plan: Plan) {
  for (const step of plan.steps) {
    if ("installed" in step) {
      const { job } = await checkNode(step.node, false)
      if (!sameVersion(job.current, plan.version))
        throw new Error(tr("План устарел. Завершите его и начните заново."))
      continue
    }
    const op = await request(
      step.id ? "operations/" + segment(step.id) : updates,
      nodeBasePath(step.node),
      { operationRequest: step.id ? undefined : step }
    )
    if (op.state === "queued" || op.state === "running")
      throw new Error(
        tr("Установка ещё выполняется. Проверьте результат позже.")
      )
    if (op.state !== "succeeded" || !op.panelOperationId)
      throw new Error(
        tr("Успешная установка не подтверждена. Проверьте журнал операций.")
      )
    const { job } = await checkNode(step.node, plan.release === "demo")
    if (
      job.state !== "done" ||
      job.operationId !== op.panelOperationId ||
      !sameVersion(job.current, plan.version) ||
      !sameVersion(job.to, plan.version)
    )
      throw new Error(
        tr(
          "Версия или номер установки не совпадает с планом. Обновление остановлено."
        )
      )
  }
}

function UpdateRow({
  node,
  label,
  index,
  plan,
  revision,
  choose,
}: {
  node: string
  label: string
  index: number
  plan?: Plan
  revision: number
  choose?: () => void
}) {
  const step = plan?.steps[index]
  const active =
    step && index === plan!.steps.length - 1 && !("installed" in step)
  const status = useResource(
    updates + "/status",
    nodeBasePath(node),
    revision,
    active ? 5000 : 0
  )
  const job = status.data
  const current = str(job?.current)
  const running = job?.state === "running"
  return (
    <div className="flex flex-wrap items-center gap-3 px-3 py-3">
      <span className="flex size-7 items-center justify-center rounded-full border bg-muted font-mono text-xs">
        {index + 1}
      </span>
      <div className="min-w-0 flex-1 basis-32 wrap-anywhere">
        <strong>{label}</strong>
        <p className="font-mono text-xs text-muted-foreground">
          {current || "—"}
        </p>
      </div>
      {status.error || job?.nodeStale === true ? (
        <StatusBadge tone="warn">
          {active ? tr("Ожидаем подключения") : tr("Нет данных")}
        </StatusBadge>
      ) : !job ? (
        <StatusBadge tone="busy">{tr("Проверяется…")}</StatusBadge>
      ) : running ? (
        <StatusBadge tone="busy">{tr("Идёт обновление шлюза")}</StatusBadge>
      ) : job.staged !== true ? (
        <StatusBadge tone="warn">
          {tr("Шлюз не поддерживает поэтапное обновление.")}
        </StatusBadge>
      ) : active ? (
        <StatusBadge tone={job.state === "failed" ? "warn" : "info"}>
          {job.state === "failed"
            ? tr("Установка не удалась")
            : tr("Ожидает проверки")}
        </StatusBadge>
      ) : step ? (
        <StatusBadge tone="good">{tr("Проверено")}</StatusBadge>
      ) : index === (plan?.steps.length ?? 0) ? (
        <StatusBadge tone="info">
          {plan ? tr("Следующий шлюз") : tr("Первый шлюз")}
        </StatusBadge>
      ) : plan ? (
        <StatusBadge tone="neutral">{tr("В очереди")}</StatusBadge>
      ) : null}
      {!plan && index > 0 && (
        <Button
          size="sm"
          variant="ghost"
          disabled={!choose || running || !job?.staged || !!status.error}
          onClick={choose}
        >
          <ArrowUpToLine />
          {tr("Начать с него")}
        </Button>
      )}
    </div>
  )
}
export function StagedUpdate({ tools }: { tools: PageTools }) {
  const [plan, setPlan] = useState(load)
  const [preferred, choose] = useState("")
  const [busy, setBusy] = useState(false)
  const ids = tools.routers.map((r) => str(r.id))
  const first = ids.includes(preferred) ? preferred : ids[0]
  const order = plan?.nodes ?? stagedOrder(ids, first) ?? ids
  const name = (node: string) =>
    str(tools.routers.find((r) => r.id === node)?.name, node)
  function save(next?: Plan) {
    if (next) sessionStorage.setItem(storage, JSON.stringify(next))
    else sessionStorage.removeItem(storage)
    setPlan(next)
  }
  async function advance(now: number) {
    setBusy(true)
    try {
      const nodes = stagedOrder(ids, first, plan?.nodes)
      if (!plan && !nodes) throw new Error(tr("Выберите шлюз"))
      if (!nodes || (plan && now - plan.created > 23 * 3600000))
        throw new Error(tr("План устарел. Завершите его и начните заново."))
      if (plan) await verify(plan)
      const index = plan?.steps.length ?? 0
      if (index === nodes.length) {
        save()
        toast.success(
          plan?.release === "demo"
            ? tr("Тест завершён на всех шлюзах. Версии не изменились.")
            : tr(
                "Все шлюзы проверены. Установлена версия {0}.",
                plan?.version ?? ""
              )
        )
        return
      }
      const node = nodes[index]
      const { job, demo, channel } = await checkNode(
        node,
        plan ? plan.release === "demo" : undefined
      )
      const status = demo
        ? null
        : await request(updates + "/checks", nodeBasePath(node), {
            method: "POST",
          })
      const release = demo ? "demo" : str(status?.release_url)
      const version = demo ? str(job.current) : str(status?.latest)
      const decision = demo
        ? "install"
        : releaseStep(
            job.current,
            version,
            status?.available,
            status?.channel ?? channel
          )
      if (
        !release ||
        !version ||
        (!demo && (decision === "stop" || status?.error)) ||
        (plan && (release !== plan.release || version !== plan.version))
      )
        throw new Error(
          tr(
            "Для шлюза «{0}» нет подходящего релиза. Проверьте источник и версию.",
            name(node)
          )
        )
      const current = plan ?? {
        release,
        version,
        nodes,
        steps: [],
        created: now,
      }
      if (decision === "installed") {
        save({
          ...current,
          steps: [...current.steps, { node, installed: true }],
        })
        toast.success(
          tr("На шлюзе «{0}» уже установлена версия {1}.", name(node), version)
        )
        return
      }
      tools.show({
        title: tr("Шаг {0} из {1} · {2}", index + 1, nodes.length, name(node)),
        description: demo
          ? tr(
              "Демонстрация. Шлюз выполнит тестовую установку без замены версии."
            )
          : tr(
              "Обновится только выбранный шлюз. Возможен краткий перерыв связи."
            ),
        content: (
          <Details
            entries={[
              [tr("Установлено"), str(job.current)],
              [tr("Целевая версия"), <ReleaseVersion tag={version} />],
              [
                tr("Проверены"),
                current.steps.map((s) => name(s.node)).join(", ") || "—",
              ],
              [
                tr("Останутся без изменений"),
                nodes
                  .slice(index + 1)
                  .map(name)
                  .join(", ") || "—",
              ],
            ]}
          />
        ),
        action: demo
          ? tr("Запустить тест на шлюзе")
          : tr("Установить обновление"),
        submit: async () => {
          if (JSON.stringify(load()) !== JSON.stringify(plan))
            throw new Error(tr("План устарел. Завершите его и начните заново."))
          await verify(current)
          await checkNode(node, demo)
          const scope = await window.netaroSession?.operationScope()
          if (!scope)
            throw new Error(tr("Не удалось подтвердить подключение к панели."))
          const step: Step = { node, key: uuidV7(), scope }
          const next = { ...current, steps: [...current.steps, step] }
          save(next)
          const receipt = await request(updates, nodeBasePath(node), {
            method: "POST",
            data: { release },
            waitForOperation: false,
            operationRequest: step,
          })
          save({
            ...next,
            steps: [
              ...current.steps,
              { ...step, id: str(receipt.operationId) },
            ],
          })
          tools.refresh()
          toast.success(
            tr(
              "Запрос отправлен на шлюз «{0}». Проверьте результат перед продолжением.",
              name(node)
            )
          )
        },
      })
    } catch (e) {
      toast.error(message(e))
    } finally {
      setBusy(false)
    }
  }
  if (!plan && ids.length < 2)
    return (
      <p className="text-sm text-muted-foreground">
        {tr("Для поэтапного обновления нужны хотя бы два шлюза.")}
      </p>
    )
  return (
    <div className="grid min-w-0 gap-4">
      <p className="text-sm text-muted-foreground">
        {tr(
          "Шлюзы обновляются по одному. Перед каждым следующим шагом панель проверит предыдущий шлюз и запросит подтверждение."
        )}
      </p>
      <div className="divide-y overflow-hidden rounded-lg border">
        <div className="flex flex-wrap items-center justify-between gap-2 bg-muted/40 px-3 py-2">
          <strong>{tr("Порядок обновления")}</strong>
          <Button size="sm" variant="ghost" onClick={tools.refresh}>
            <RefreshCw />
            {tr("Обновить данные")}
          </Button>
        </div>
        {order.map((node, index) => (
          <UpdateRow
            key={node}
            node={node}
            index={index}
            label={name(node)}
            plan={plan}
            revision={tools.revision}
            choose={busy ? undefined : () => choose(node)}
          />
        ))}
      </div>
      <div className="flex flex-wrap items-center gap-2">
        <p className="min-w-0 flex-1 basis-40 text-sm wrap-anywhere text-muted-foreground">
          {plan
            ? tr(
                "Шаг {0} из {1} · {2}",
                plan.steps.length,
                order.length,
                name(order[plan.steps.length - 1])
              )
            : tr("Первый шлюз · {0}", name(first))}
        </p>
        <Button disabled={busy} onClick={() => void advance(Date.now())}>
          {busy
            ? tr("Проверяется…")
            : plan
              ? plan.steps.length === order.length
                ? tr("Проверить результат")
                : tr("Проверить и продолжить")
              : tr("Начать поэтапно")}
        </Button>
        {plan && (
          <Button
            variant="outline"
            disabled={busy}
            onClick={() =>
              tools.show({
                title: tr("Завершить план?"),
                description: tr(
                  "Текущая установка продолжится. Новые установки не запустятся."
                ),
                action: tr("Завершить план"),
                submit: async () => save(),
              })
            }
          >
            {tr("Завершить план")}
          </Button>
        )}
      </div>
    </div>
  )
}
