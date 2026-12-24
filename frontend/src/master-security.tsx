import { panelPath } from "./panel-path"
import { panelRequest } from "./browser-session"
import { SessionRows, SectionCard, SettingRow } from "./admin-pages"
import { ItemGroup, ItemSeparator } from "@/components/ui/item"
import { StatusBadge } from "@/components/status-badge"
import { Monitor, Shield } from "lucide-react"
import { useEffect, useState } from "react"
import { tr } from "./locale"
import { Spinner } from "@/components/ui/spinner"
import { Fingerprint } from "lucide-react"
import { Button } from "@/components/ui/button"
import { Input } from "@/components/ui/input"
import { Notice, type DialogSpec } from "./ui"
import { post, useMonitor } from "./monitor-api"
import { credential, type KeyStatus } from "./passkeys"

export function shareProfile(gateway: string, id: string): DialogSpec {
  return {
    title: tr("Одноразовая ссылка"),
    description: tr(
      "Ссылка на профиль {0} действует пять минут. Передавайте её только владельцу.",
      id
    ),
    action: tr("Создать"),
    fields: [],
    submit: async (_v, signal) => {
      const path: string = await (
        await post("share", { gateway, id }, signal)
      ).json()
      return {
        content: (
          <Input
            aria-label={tr("Одноразовая ссылка")}
            value={new URL(path, location.origin).href}
            readOnly
            onFocus={(e) => e.target.select()}
          />
        ),
      }
    },
  }
}
type Access = {
  TOTP: boolean
  Required: boolean
  Sessions: {
    KeyID: string
    ID: string
    Client: string
    IP: string
    Issued: number
    Expires: number
    Current: boolean
  }[]
}
export function Security({
  show,
  mode = "all",
}: {
  show: (spec: DialogSpec) => void
  mode?: "all" | "access" | "sessions"
}) {
  const [revision, refresh] = useState(0)
  const { data, error } = useMonitor<Access>("/console/security", revision)
  const [problem, set] = useState("")
  if (!data) return error ? <Notice error={error} /> : null
  const enabled = data.TOTP
  const title = enabled ? tr("Отключить TOTP") : tr("Включить TOTP")
  async function rotatePassword() {
    set("")
    try {
      const next: string = await (
        await post("security", { action: "generate" })
      ).json()
      show({
        title: tr("Сменить пароль"),
        description: tr(
          "Сохраните новый пароль и повторите его в течение пяти минут. После подтверждения прежний пароль перестанет действовать. Все сеансы завершатся."
        ),
        content: (
          <Input
            readOnly
            value={next}
            aria-label={tr("Новый пароль")}
            onFocus={(e) => e.target.select()}
          />
        ),
        fields: [
          {
            key: "password",
            type: "password",
            label: tr("Текущий пароль"),
            autoComplete: "current-password",
            required: true,
          },
          {
            key: "confirm",
            type: "password",
            label: tr("Повторите новый пароль"),
            autoComplete: "new-password",
            required: true,
          },
        ],
        action: tr("Сменить пароль"),
        submit: async (v, signal) => {
          await post(
            "security",
            {
              action: "change-password",
              password: String(v.password),
              confirm: String(v.confirm),
            },
            signal
          )
          location.replace(panelPath("/login"))
        },
      })
    } catch {
      set(tr("Не удалось выполнить операцию"))
    }
  }
  async function configure() {
    set("")
    try {
      const secret: { QR: string; Seed: string } | undefined = enabled
        ? undefined
        : await (await post("security", { action: "prepare" })).json()
      show({
        title,
        description: tr(
          "После изменения все сеансы завершатся. Для следующего входа дождитесь нового кода."
        ),
        content: secret && (
          <div className="flex flex-col items-center gap-2">
            <img
              width="220"
              height="220"
              alt="TOTP"
              src={"data:image/png;base64," + secret.QR}
            />
            <code className="text-center text-xs wrap-anywhere">
              {secret.Seed}
            </code>
            <span>HMAC-SHA-256 · 6 · 30 s</span>
          </div>
        ),
        fields: [
          ...(enabled
            ? [
                {
                  key: "password",
                  label: tr("Пароль"),
                  type: "password" as const,
                  required: true,
                  autoComplete: "current-password" as const,
                },
              ]
            : []),
          { key: "code", label: tr("Код TOTP"), required: true },
        ],
        action: title,
        danger: enabled,
        submit: async (v, signal) => {
          await post(
            "security",
            {
              action: enabled ? "disable" : "enable",
              ...(enabled ? { password: String(v.password) } : {}),
              code: String(v.code),
            },
            signal
          )
          location.replace(panelPath("/login"))
        },
      })
    } catch {
      set(tr("Не удалось выполнить операцию"))
    }
  }
  const others = data.Sessions.some((s) => !s.Current)
  return (
    <>
      {problem && <Notice error={problem} />}
      {mode !== "sessions" && (
        <SectionCard icon={Shield} title={tr("Способы входа")}>
          <ItemGroup className="gap-0">
            <SettingRow
              title={tr("Пароль")}
              description={tr("После смены пароля другие сессии завершатся.")}
            >
              <Button
                variant="outline"
                disabled={!data.Sessions.some((s) => s.Current)}
                onClick={() => void rotatePassword()}
              >
                {mode === "all" ? tr("Сменить пароль") : tr("Изменить пароль")}
              </Button>
            </SettingRow>
            <ItemSeparator />
            <SettingRow
              title={tr("Двухфакторная аутентификация")}
              description={tr("Одноразовые коды из приложения (TOTP).")}
            >
              <StatusBadge tone={enabled ? "good" : "neutral"}>
                {enabled ? tr("Включена") : tr("Выключена")}
              </StatusBadge>
              <Button
                disabled={data.Required}
                title={
                  data.Required
                    ? tr("Требовать TOTP при входе с паролем")
                    : undefined
                }
                variant="outline"
                onClick={() => void configure()}
              >
                {mode === "access" && !enabled ? tr("Подключить TOTP") : title}
              </Button>
            </SettingRow>
            <ItemSeparator />
            <Keys
              show={show}
              verified={data.Sessions.some((s) => s.Current && !!s.KeyID)}
            />
          </ItemGroup>
        </SectionCard>
      )}
      {mode !== "access" && (
        <SectionCard
          icon={Monitor}
          title={tr("Активные сессии")}
          action={
            others && (
              <Button
                variant="outline"
                onClick={() =>
                  void post("security", { action: "terminate-others" })
                    .then(() => refresh((v) => v + 1))
                    .catch(() => set(tr("Не удалось выполнить операцию")))
                }
              >
                {tr("Завершить другие сессии")}
              </Button>
            )
          }
        >
          <SessionRows
            items={data.Sessions.map((s) => ({
              id: s.ID,
              userAgent: s.Client,
              ip: s.IP,
              issuedAt: s.Issued,
              expiresAt: s.Expires,
              current: s.Current,
            }))}
            action={(row) => (
              <Button
                variant="outline"
                onClick={async () => {
                  try {
                    await post("security", {
                      action: row.current ? "logout" : "terminate",
                      id: String(row.id),
                    })
                    if (row.current) location.replace(panelPath("/login"))
                    else refresh((v) => v + 1)
                  } catch {
                    set(tr("Не удалось выполнить операцию"))
                  }
                }}
              >
                {row.current ? tr("Выйти") : tr("Завершить сессию")}
              </Button>
            )}
          />
        </SectionCard>
      )}
    </>
  )
}

export function ProfileQR({ gateway, id }: { gateway: string; id: string }) {
  const [large, zoom] = useState(false)
  const [src, load] = useState("")
  const [error, set] = useState("")
  useEffect(() => {
    const controller = new AbortController()
    const signal = controller.signal
    async function request() {
      try {
        const response = await panelRequest("/export", {
          method: "POST",
          body: new URLSearchParams({ gateway, id, format: "qr" }),
          signal,
          redirect: "error",
        })
        if (
          !response.ok ||
          response.headers.get("Content-Type") !== "image/png"
        )
          throw Error()
        const blob = await response.blob()
        const reader = new FileReader()
        reader.onload = () => {
          if (!signal.aborted) load(String(reader.result))
        }
        reader.onerror = () => set(tr("Не удалось выполнить операцию"))
        reader.readAsDataURL(blob)
      } catch {
        if (!signal.aborted) set(tr("Не удалось выполнить операцию"))
      }
    }
    const timer = setTimeout(request, 0)
    return () => {
      clearTimeout(timer)
      controller.abort()
    }
  }, [gateway, id])
  if (error) return <Notice error={error} />
  if (!src) return <Spinner />
  return (
    <div className="flex flex-col items-center gap-2">
      <button
        type="button"
        className={
          large ? "w-full cursor-zoom-out" : "w-72 max-w-full cursor-zoom-in"
        }
        aria-label={large ? tr("Уменьшить QR-код") : tr("Увеличить QR-код")}
        onClick={() => zoom(!large)}
      >
        <img alt="QR" src={src} className="w-full" />
      </button>
      <p className="text-sm">{tr("Отсканируйте QR-код в VPN-приложении.")}</p>
    </div>
  )
}

function Keys({
  show,
  verified,
}: {
  show: (s: DialogSpec) => void
  verified: boolean
}) {
  const [revision, update] = useState(0)
  const { data, error } = useMonitor<KeyStatus>("/console/passkeys", revision)
  if (!data) return error ? <Notice error={error} /> : null
  const policy = data.Required
    ? tr("Разрешить вход по паролю")
    : tr("Требовать ключ при входе")
  const supported =
    typeof globalThis.PublicKeyCredential?.parseCreationOptionsFromJSON ===
    "function"
  function confirm(title: string, id?: string, toggle = false) {
    show({
      title,
      fields: [],
      danger: true,
      action: id
        ? tr("Удалить ключ доступа")
        : toggle
          ? data?.Disabled
            ? tr("Включить WebAuthn")
            : tr("Выключить WebAuthn")
          : policy,
      submit: async (_v, signal) => {
        await post(
          "passkeys",
          {
            ...(toggle
              ? { action: data?.Disabled ? "enable" : "disable" }
              : id
                ? { action: "remove", id }
                : { action: "policy", required: String(!data?.Required) }),
          },
          signal
        )
        location.reload()
      },
    })
  }
  return (
    <>
      <SettingRow
        title={tr("Ключи доступа")}
        description={
          !supported
            ? tr("Для регистрации ключа нужен браузер с поддержкой WebAuthn.")
            : data.Disabled
              ? tr("Вход с поддержкой WebAuthn")
              : data.Required
                ? tr("Только ключ доступа")
                : tr("Пароль или ключ доступа")
        }
      >
        <StatusBadge tone={data.Disabled ? "neutral" : "good"}>
          {data.Disabled ? tr("Выключены") : tr("Включены")}
        </StatusBadge>
        <Button
          disabled={!supported || data.Disabled}
          variant="outline"
          onClick={() =>
            show({
              title: tr("Добавить ключ доступа"),
              fields: [{ key: "name", label: tr("Название"), required: true }],
              action: tr("Зарегистрировать"),
              submit: async (v, signal) => {
                await credential("register", { name: String(v.name) }, signal)
                update((v) => v + 1)
              },
            })
          }
        >
          <Fingerprint data-icon="inline-start" />
          {tr("Добавить ключ")}
        </Button>
      </SettingRow>
      {(data.Keys ?? []).map((k) => (
        <div
          key={k.ID}
          className="flex flex-wrap items-center justify-between gap-2"
        >
          <span className="wrap-anywhere">
            {k.Name} · {k.Origin}
          </span>
          <Button
            variant="outline"
            onClick={() => confirm(tr("Удалить ключ доступа?"), k.ID)}
          >
            {tr("Удалить ключ доступа")}
          </Button>
        </div>
      ))}
      <div className="flex flex-wrap items-center gap-2">
        <Button
          disabled={!verified || data.Disabled}
          variant="outline"
          onClick={() => confirm(policy)}
        >
          {policy}
        </Button>
        <Button
          variant="outline"
          disabled={data.Required}
          onClick={() =>
            confirm(
              data.Disabled
                ? tr("Включить WebAuthn")
                : tr("Выключить WebAuthn?"),
              undefined,
              true
            )
          }
        >
          {data.Disabled ? tr("Включить WebAuthn") : tr("Выключить WebAuthn")}
        </Button>
      </div>
      {!supported && (
        <Notice
          error={tr("Браузер не поддерживает регистрацию ключей доступа.")}
        />
      )}
      {!verified && data.Keys?.length ? (
        <p className="text-sm text-muted-foreground">
          {tr("Войдите с ключом, чтобы включить обязательный вход с ключом.")}
        </p>
      ) : null}
    </>
  )
}
