import { RippleQR } from "@/components/ui/ripple-qr"
import { Maximize2, Minimize2 } from "lucide-react"
import { Toggle } from "@/components/ui/toggle"
import { tr } from "./locale"
import { useEffect, useState } from "react"

const assets =
  document.querySelector<HTMLMetaElement>('meta[name="netaro-assets"]')
    ?.content ?? ""
const loads = new Map<string, Promise<void>>()

function loadAsset(path: string) {
  const active = loads.get(path)
  if (active) return active
  const ready = new Promise<void>((resolve, reject) => {
    const script = document.createElement("script")
    script.src = assets + path
    script.onload = () => resolve()
    script.onerror = () => {
      loads.delete(path)
      script.remove()
      reject(new Error(tr("Не удалось загрузить ") + path))
    }
    document.head.append(script)
  })
  loads.set(path, ready)
  return ready
}

type QR = {
  addData: (value: string, mode: string) => void
  make: () => void
  getModuleCount(): number
  isDark(row: number, col: number): boolean
}
declare global {
  interface Window {
    qrcode?: (version: number, correction: string) => QR
  }
}

export function ProfileQR({
  value,
  expandable = false,
}: {
  value: string
  expandable?: boolean
}) {
  const [large, setLarge] = useState(false)
  const [image, setImage] = useState<{ value: string; matrix: QR | null }>()

  useEffect(() => {
    if (!value) return
    let cancelled = false
    void loadAsset("qrcode.js")
      .then(() => {
        if (cancelled || !window.qrcode) return
        for (const level of ["M", "L"]) {
          try {
            const code = window.qrcode(0, level)
            code.addData(value, "Byte")
            code.make()
            setImage({ value, matrix: code })
            return
          } catch {
            /* Retry longer profiles with lower correction. */
          }
        }
        setImage({ value, matrix: null })
      })
      .catch(() => {
        if (!cancelled) setImage({ value, matrix: null })
      })
    return () => {
      cancelled = true
    }
  }, [value])

  if (!value) return null
  return (
    <div
      data-access-qr
      className={
        expandable
          ? "grid min-w-0 justify-items-center gap-2 text-sm text-muted-foreground sm:data-[large]:col-span-full"
          : "grid max-w-full justify-items-start gap-2 text-sm text-muted-foreground"
      }
      data-large={large || undefined}
    >
      {image?.value === value ? (
        image.matrix ? (
          <>
            <RippleQR
              className={
                expandable
                  ? "w-full max-w-[clamp(20rem,64dvh,36rem)]"
                  : "w-56 max-w-full"
              }
              matrix={image.matrix}
              label={tr("QR-код профиля подключения")}
            />
            {expandable && (
              <Toggle
                className="hidden sm:inline-flex"

                size="sm"
                type="button"
                pressed={large}
                onPressedChange={setLarge}
              >
                {large ? (
                  <Minimize2 data-icon="inline-start" />
                ) : (
                  <Maximize2 data-icon="inline-start" />
                )}
                {large ? tr("Уменьшить QR-код") : tr("Увеличить QR-код")}
              </Toggle>
            )}
          </>
        ) : (
          <small>
            {tr("Профиль не помещается в QR-код. Используйте файл.")}
          </small>
        )
      ) : (
        <small>{tr("Подготовка QR-кода…")}</small>
      )}
    </div>
  )
}
