import { FactGrid } from "./ui"
import { Field, FieldLabel, FieldSet } from "@/components/ui/field"
import { Switch } from "@/components/ui/switch"
import { useState } from "react"
import { toast } from "sonner"
import { Button } from "@/components/ui/button"
import { Input } from "@/components/ui/input"
import {
  message,
  object,
  num,
  request,
  sessionBase,
  str,
  type RecordData,
} from "./api"
import { tr } from "./locale"
import { useResource } from "./hooks"
import { Resource } from "./page-tools"

const path = "system/security/access"
const split = (s: string) => s.split(/[,\s]+/).filter(Boolean)
const list = (x: unknown) => (Array.isArray(x) ? x.join(", ") : "")
export function AccessPanel({ revision }: { revision: number }) {
  const [rev, bump] = useState(0)
  const refresh = () => bump((v) => v + 1)
  const source = useResource(path, sessionBase, revision + rev)
  const info = useResource(
    "system/security/status",
    sessionBase,
    revision + rev,
    30000
  )
  const status = info.data
  const activity = object(status?.activity)
  const loginWindow = num(activity.window)
  const loginFailures = num(activity.failures)
  const loginLocks = num(activity.locked)

  return (
    <>
      <Resource source={info} retry={refresh}>
        {() => (
          <FactGrid
            entries={[
              [
                tr("Коды из приложения (TOTP)"),
                status?.totp === true
                  ? tr("Настроены")
                  : status?.totp === false
                    ? tr("Не настроены")
                    : tr("Нет данных"),
              ],
              [
                loginWindow === undefined
                  ? tr("Ошибки пароля и кода")
                  : tr("Ошибки пароля и кода за {0} мин.", loginWindow),
                loginFailures ?? tr("Нет данных"),
              ],
              [
                tr("Заблокированные IP и подсети"),
                loginLocks ?? tr("Нет данных"),
              ],
            ]}
          />
        )}
      </Resource>
      <Resource source={source} retry={refresh}>
        {(data) => (
          <Settings
            key={str(object(data.policy).Revision)}
            data={data}
            refresh={refresh}
            totp={!!status?.totp}
          />
        )}
      </Resource>
    </>
  )
}
function Settings({
  data,
  refresh,
  totp,
}: {
  data: RecordData
  refresh: () => void
  totp: boolean
}) {
  const [p, set] = useState(object(data.policy))
  const [allowed, edit] = useState(list(p.Allowed))
  const [vpn, editVPN] = useState(list(p.VPN))
  const [busy, working] = useState(false)
  async function save() {
    working(true)
    try {
      await request(path, sessionBase, {
        method: "POST",
        data: { ...p, Allowed: split(allowed), VPN: split(vpn) },
      })
      toast.success(tr("Готово"))
      refresh()
    } catch (e) {
      toast.error(message(e))
    } finally {
      working(false)
    }
  }
  return (
    <FieldSet disabled={busy} className="grid min-w-0 gap-4">
      <p className="text-muted-foreground">
        {tr(
          "Сервер видит ваш IP как {0}. Новый список должен разрешать этот адрес. Учитывайте NAT и прокси.",
          str(data.remote)
        )}
      </p>
      <div className="grid gap-3 md:grid-cols-2">
        {[
          ["Allowed", tr("Разрешённые IP и CIDR (пусто — все)")],
          ["VPN", tr("Адреса VPN, видимые панели")],
        ].map(([k, label]) => (
          <Field key={k} className="min-w-0 justify-end">
            <FieldLabel htmlFor={"access-" + k}>{label}</FieldLabel>
            <Input
              id={"access-" + k}
              value={k === "VPN" ? vpn : allowed}
              onChange={(e) => (k === "VPN" ? editVPN : edit)(e.target.value)}
            />
          </Field>
        ))}
      </div>
      {[
        ["VPNOnly", tr("Принимать вход только из указанных сетей VPN")],
        ["RequireTOTP", tr("Требовать TOTP при входе с паролем")],
        ["Confirm", tr("Повторно подтверждать критические операции")],
      ].map(([k, label]) => (
        <Switch
          key={k}
          label={label}
          checked={!!p[k]}
          disabled={k === "RequireTOTP" && !totp}
          onChange={(event) => set({ ...p, [k]: event.currentTarget.checked })}
        />
      ))}
      {!totp && <p>{tr("Сначала подключите TOTP в настройках аккаунта.")}</p>}
      <p className="text-muted-foreground">
        {tr(
          "Время сессии действует для новых входов. Нулевой порог отключает дополнительную блокировку. Базовые лимиты остаются."
        )}
      </p>
      <div className="grid gap-3 md:grid-cols-2">
        {(
          [
            ["Minutes", tr("Срок сессии, мин"), 5, 240],
            ["LoginFailures", tr("Порог ошибок входа"), 0, 100],
            ["APIFailures", tr("Порог ошибок авторизации API"), 0, 500],
            ["WindowSeconds", tr("Интервал, с"), 30, 86400],
            ["BanSeconds", tr("Срок блокировки, с"), 30, 86400],
          ] as const
        ).map(([k, label, min, max]) => (
          <Field key={k} className="min-w-0 justify-end">
            <FieldLabel htmlFor={"access-" + k}>
              {label} ({min}–{max})
            </FieldLabel>
            <Input
              id={"access-" + k}
              type="number"
              min={min}
              max={max}
              value={Number(p[k])}
              onChange={(e) => set({ ...p, [k]: Number(e.target.value) })}
            />
          </Field>
        ))}
      </div>
      <Button
        className="h-auto min-h-8 whitespace-normal sm:justify-self-start"
        onClick={save}
      >
        {tr("Сохранить правила входа")}
      </Button>
    </FieldSet>
  )
}
