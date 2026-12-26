import { useState, type ComponentProps } from "react"
import { FieldError } from "@/components/ui/field"
import { tr } from "./locale"

function problem(input: HTMLInputElement | HTMLTextAreaElement) {
  const valid = input.validity
  if (valid.valueMissing && input.type === "checkbox")
    return tr("Установите флажок для продолжения.")
  if (valid.badInput)
    return input.type === "date" || input.type === "datetime-local"
      ? tr("Введите дату полностью.")
      : tr("Введите число.")
  if (valid.valueMissing)
    return input.type === "file"
      ? tr("Выберите файл.")
      : tr("Заполните это поле.")
  if (input instanceof HTMLInputElement) {
    if (valid.rangeUnderflow)
      return tr("Минимальное значение — {0}.", input.min)
    if (valid.rangeOverflow)
      return tr("Максимальное значение — {0}.", input.max)
    if (valid.stepMismatch) return tr("Шаг значения — {0}.", input.step || "1")
    if (valid.patternMismatch && input.autocomplete === "one-time-code")
      return tr("Введите шестизначный код.")
  }
  return input.validationMessage
}

// Keep browser constraints and submission blocking. Report the first invalid
// field once, even when several required controls fail on the same submit.
export function ValidatedForm({
  report,
  children,
  ...props
}: ComponentProps<"form"> & {
  report?: (text: string, name: string) => void
}) {
  const [message, setMessage] = useState("")
  return (
    <form
      {...props}
      onInvalid={(event) => {
        const input = event.target
        if (!(
          input instanceof HTMLInputElement ||
          input instanceof HTMLTextAreaElement
        ))
          return
        event.preventDefault()
        if (
          event.currentTarget.querySelector(
            "input:invalid, textarea:invalid"
          ) !== input
        )
          return
        const text = problem(input)
        if (report) report(text, input.name)
        else setMessage(text)
        if (!input.hasAttribute("aria-hidden")) input.focus()
      }}
      onInput={() => {
        if (message) setMessage("")
      }}
      onBlur={(event) => {
        if (message && event.target.validity?.valid) setMessage("")
      }}
    >
      {children}
      {message && <FieldError>{message}</FieldError>}
    </form>
  )
}
