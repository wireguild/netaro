import { panelPath } from "./panel-path"
import { panelRequest } from "./browser-session"
import { useState, type FormEvent } from "react"
import { ValidatedForm } from "./validated-form"
import { tr } from "./locale"
import { LoginField } from "./login-field"
import { NetaroIcon } from "@/components/netaro"
import { LanguagePicker } from "./language-picker"
import {
  InputGroup,
  InputGroupAddon,
  InputGroupButton,
  InputGroupInput,
} from "@/components/ui/input-group"
import { Spinner } from "@/components/ui/spinner"
import { ArrowRight, Eye, EyeOff, Fingerprint } from "lucide-react"
import { Button } from "@/components/ui/button"
import { Card, CardContent, CardHeader } from "@/components/ui/card"
import { Field, FieldGroup, FieldLabel } from "@/components/ui/field"
import { Input } from "@/components/ui/input"
import { Notice } from "./feedback"
import { useMonitor } from "./monitor-api"
import { credential, type KeyStatus } from "./passkeys"

export default function SignIn() {
  const { data: keys } = useMonitor<KeyStatus>("/console/passkeys")
  async function keyLogin() {
    setBusy(true)
    try {
      await credential("assert", {})
      location.replace(panelPath("/") + location.hash)
    } catch {
      setError(tr("Не удалось выполнить операцию"))
    } finally {
      setBusy(false)
    }
  }
  const [busy, setBusy] = useState(false)
  const [error, setError] = useState("")
  const [visible, setVisible] = useState(false)
  const [totp, setTotp] = useState(false)
  async function signIn(event: FormEvent<HTMLFormElement>) {
    event.preventDefault()
    if (busy) return
    const form = new FormData(event.currentTarget)
    setBusy(true)
    setError("")
    try {
      const res = await panelRequest("/login", {
        method: "POST",
        body: new URLSearchParams({
          password: String(form.get("password")),
          code: String(form.get("code") ?? ""),
        }),
        redirect: "error",
      })
      if (res.status === 202) {
        setTotp(true)
        return
      }
      if (res.status === 429) {
        setError(tr("Слишком много попыток. Повторите через минуту."))
        return
      }
      if (res.status !== 204) {
        setError(tr("Проверьте пароль и код входа."))
        return
      }
      location.replace(panelPath("/") + location.hash)
    } catch {
      setError(tr("Не удалось выполнить операцию"))
    } finally {
      setBusy(false)
    }
  }

  return (
    <main className="login-screen">
      <LoginField />
      <Card className="w-full max-w-sm shadow-sm [--card-spacing:--spacing(6)]">
        <CardHeader>
          <div className="flex items-start justify-between gap-2">
            <NetaroIcon className="mb-3 size-10 rounded-lg" />
            <LanguagePicker iconOnly />
          </div>
          <h1 className="sr-only">{tr("Вход в Netaro")}</h1>
        </CardHeader>
        <CardContent className="flex flex-col gap-4">
          {!keys?.Required && (
            <ValidatedForm className="flex flex-col gap-3" onSubmit={signIn}>
              <FieldGroup>
                <Field>
                  <FieldLabel htmlFor="password">{tr("Пароль")}</FieldLabel>
                  <InputGroup>
                    <InputGroupInput
                      id="password"
                      name="password"
                      type={visible ? "text" : "password"}
                      autoComplete="current-password"
                      required
                      disabled={busy}
                    />
                    <InputGroupAddon align="inline-end">
                      <InputGroupButton
                        type="button"
                        variant="ghost"
                        size="icon-sm"
                        aria-label={
                          visible ? tr("Скрыть пароль") : tr("Показать пароль")
                        }
                        disabled={busy}
                        onClick={() => setVisible(!visible)}
                      >
                        {visible ? <EyeOff /> : <Eye />}
                      </InputGroupButton>
                    </InputGroupAddon>
                  </InputGroup>
                </Field>
                {totp && (
                  <Field>
                    <FieldLabel htmlFor="code">{tr("Код TOTP")}</FieldLabel>
                    <Input
                      autoFocus
                      id="code"
                      name="code"
                      inputMode="numeric"
                      autoComplete="one-time-code"
                      pattern="[0-9]{6}"
                      maxLength={6}
                      required
                      readOnly={busy}
                      onChange={() => setError("")}
                    />
                  </Field>
                )}
              </FieldGroup>
              <Button
                size="lg"
                type="submit"
                disabled={busy}
                data-pending={busy}
              >
                {busy ? tr("Проверяем…") : tr("Войти")}{" "}
                {busy ? (
                  <Spinner data-icon="inline-end" />
                ) : (
                  <ArrowRight data-icon="inline-end" />
                )}
              </Button>
            </ValidatedForm>
          )}
          {keys?.Available && (
            <Button
              disabled={busy}
              variant="outline"
              onClick={() => void keyLogin()}
            >
              <Fingerprint data-icon="inline-start" />{" "}
              {tr("Войти с ключом доступа")}
            </Button>
          )}
          {keys?.Required && !keys.Available && (
            <Notice
              error={tr("Для входа нужен домен регистрации ключа доступа.")}
            />
          )}
          {error && <Notice error={error} />}
        </CardContent>
      </Card>
    </main>
  )
}
