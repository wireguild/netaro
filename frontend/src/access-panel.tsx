import { post, useMonitor } from "./monitor-api"
import { FactGrid, Loading, Notice, type DialogSpec } from "./ui"
import { Field, FieldLabel, FieldSet } from "@/components/ui/field"
import { Switch } from "@/components/ui/switch"
import { useState } from "react"
import { toast } from "sonner"
import { Button } from "@/components/ui/button"
import { Input } from "@/components/ui/input"
import { object, str, type RecordData } from "./api"
import { tr } from "./locale"
const split = (s: string) => s.split(/[,\s]+/).filter(Boolean)
const list = (x: unknown) => (Array.isArray(x) ? x.join(", ") : "")
type AccessProps = { show: (s: DialogSpec) => void; refresh: () => void }
export function AccessPanel({ show, refresh }: AccessProps) {
  const [revision, set] = useState(0)
  const { data, error } = useMonitor<RecordData>(
    "/console/access",
    revision,
    true
  )
  if (!data) return error ? <Notice error={error} /> : <Loading />
  return (
    <>
      {error ? (
        <Notice error={error} />
      ) : (
        <FactGrid
          entries={[
            [
              tr("Коды из приложения (TOTP)"),
              data.totp ? tr("Настроены") : tr("Не настроены"),
            ],
            [tr("Ошибки пароля и кода"), Number(data.failures)],
            [tr("Заблокированные IP и подсети"), Number(data.locked)],
          ]}
        />
      )}
      <Settings
        disabled={!!error}
        key={String(object(data.policy).Revision)}
        data={data}
        show={show}
        refresh={() => {
          set((v) => v + 1)
          refresh()
        }}
      />
    </>
  )
}
function Settings({
  data,
  refresh,
  show,
  disabled,
}: AccessProps & { data: RecordData; disabled: boolean }) {
  const [p, set] = useState(object(data.policy))
  const [allowed, edit] = useState(list(p.Allowed))
  const [vpn, editVPN] = useState(list(p.VPN))
  function save() {
    show({
      title: tr("Сохранить правила входа"),
      fields: [],
      action: tr("Подтвердить"),
      submit: async (_v, signal) => {
        await post(
          "access",
          {
            policy: JSON.stringify({
              ...p,
              Allowed: split(allowed),
              VPN: split(vpn),
            }),
          },
          signal
        )
        toast.success(tr("Готово"))
        refresh()
      },
    })
  }
  return (
    <FieldSet className="grid min-w-0 gap-4" disabled={disabled}>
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
      {(
        [
          ["VPNOnly", tr("Принимать вход только из указанных сетей VPN")],

          ["RequireTOTP", tr("Требовать TOTP при входе с паролем")],
        ] as const
      ).map(([k, label]) => (
        <Switch
          key={k}
          label={label}
          checked={!!p[k]}
          disabled={k === "RequireTOTP" && !data.totp}

          onChange={(event) => set({ ...p, [k]: event.currentTarget.checked })}
        />
      ))}
      {!data.totp && (
        <p>{tr("Сначала подключите TOTP в настройках аккаунта.")}</p>
      )}
      <p className="text-muted-foreground">
        {tr(
          "Время сессии действует для новых входов. Нулевой порог отключает дополнительную блокировку. Базовые лимиты остаются."
        )}
      </p>
      <div className="grid gap-3 md:grid-cols-2">
        {(
          [
            ["Minutes", tr("Срок сессии, min"), 5, 240],
            ["LoginFailures", tr("Порог ошибок входа"), 0, 100],
            ["APIFailures", tr("Порог ошибок авторизации API"), 0, 500],
            ["WindowSeconds", tr("Интервал, s"), 30, 86400],
            ["BanSeconds", tr("Срок блокировки, s"), 30, 86400],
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
