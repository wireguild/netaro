import { Picker, PickerOption } from "@/components/ui/picker"
import { Globe } from "lucide-react"
import { toast } from "sonner"
import { tr, locale, languages } from "./locale"

export function LanguagePicker({ iconOnly = false }: { iconOnly?: boolean }) {
  const label = tr("Язык интерфейса")
  return (
    <Picker
      aria-label={label}
      title={iconOnly ? label : undefined}
      className={
        iconOnly ? "size-7 justify-center px-0 [&>svg]:hidden" : undefined
      }
      triggerValue={
        iconOnly ? (
          <>
            <Globe className="size-4" aria-hidden="true" />
            <span className="sr-only">{languages[locale]}</span>
          </>
        ) : undefined
      }
      value={locale}
      onValueChange={(next) => {
        if (!Object.hasOwn(languages, next) || next === locale) return
        try {
          localStorage.setItem("awgr.lang", next)
          window.location.reload()
        } catch {
          toast.error(
            tr(
              "Не удалось сохранить язык. Разрешите браузеру сохранять данные сайта."
            )
          )
        }
      }}
    >
      {Object.entries(languages).map(([code, name]) => (
        <PickerOption key={code} lang={code} value={code}>
          {name}
        </PickerOption>
      ))}
    </Picker>
  )
}
