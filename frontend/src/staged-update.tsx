import { useState } from "react"
import { toast } from "sonner"
import { Button } from "@/components/ui/button"
import { tr } from "./locale"
import {
  message,
  nodeBasePath,
  request,
  segment,
  str,
  type OperationRequest,
} from "./api"
import { type PageTools } from "./page-tools"
import { sameVersion, releaseStep } from "./update-version"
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
    view.phase !== "running" ||
    (demo !== undefined && (view.demo === true) !== demo)
  )
    throw new Error(tr("Шлюз не готов или режимы работы шлюзов различаются."))
  const job = await request(updates + "/status", nodeBasePath(node))
  if (job.staged !== true)
    throw new Error(tr("Шлюз не поддерживает поэтапное обновление."))
  if (job.state === "running")
    throw new Error(tr("Установка ещё выполняется. Проверьте результат позже."))
  return { job, demo: view.demo === true }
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

export function StagedUpdate({ tools }: { tools: PageTools }) {
  const [plan, setPlan] = useState(load)
  const [busy, setBusy] = useState(false)
  const ids = tools.routers.map((r) => str(r.id))
  const name = (node: string) =>
    str(tools.routers.find((r) => r.id === node)?.name, node)
  function save(next?: Plan) {
    if (next) sessionStorage.setItem(storage, JSON.stringify(next))
    else sessionStorage.removeItem(storage)
    setPlan(next)
  }
  async function advance() {
    setBusy(true)
    try {
      const pilot = ids.find((id) => nodeBasePath(id) === tools.base)
      if (!pilot) throw new Error(tr("Выберите шлюз"))
      const nodes = plan?.nodes ?? [pilot, ...ids.filter((id) => id !== pilot)]
      if (
        nodes.some((id) => !ids.includes(id)) ||
        (plan && Date.now() - plan.created > 23 * 3600000)
      )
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
      const { job, demo } = await checkNode(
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
        : releaseStep(job.current, version, status?.available)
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
        created: Date.now(),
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
              [tr("Целевая версия"), version],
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
          const step: Step = { node, key: crypto.randomUUID(), scope }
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
  return (
    <>
      {plan && (
        <span className="text-sm wrap-anywhere">
          {tr(
            "Шаг {0} из {1} · {2}",
            plan.steps.length,
            plan.nodes.length,
            name(plan.nodes[plan.steps.length - 1])
          )}
        </span>
      )}
      <Button disabled={busy} onClick={advance}>
        {plan ? tr("Проверить результат") : tr("Начать поэтапно")}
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
    </>
  )
}
