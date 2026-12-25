import { AlertCircle } from "lucide-react"
import { Alert, AlertDescription } from "@/components/ui/alert"
import { Button } from "@/components/ui/button"
import { Spinner } from "@/components/ui/spinner"
import { tr } from "./locale"

export function Notice({
  error,
  retry,
  retryLabel = tr("Повторить"),
}: {
  error: string
  retry?: () => void
  retryLabel?: string
}) {
  return (
    <Alert
      data-notice=""
      className="min-w-0 items-center [&>svg]:translate-y-0"
    >
      <AlertCircle aria-hidden="true" />
      <AlertDescription className="flex min-w-0 flex-wrap items-center justify-between gap-2 wrap-anywhere">
        <span>{error}</span>
        {retry && (
          <Button
            type="button"
            className="w-fit"
            variant="outline"
            size="sm"
            onClick={retry}
          >
            {retryLabel}
          </Button>
        )}
      </AlertDescription>
    </Alert>
  )
}

export function Loading() {
  return (
    <div
      className="flex items-center justify-center gap-2 p-5 text-muted-foreground"
      role="status"
    >
      <Spinner aria-hidden="true" /> {tr("Загрузка данных")}
    </div>
  )
}

export function QRLoading() {
  return (
    <div
      className="mx-auto grid aspect-square w-4/5 max-w-72 place-items-center text-muted-foreground"
      role="status"
      aria-label={tr("Загрузка данных")}
    >
      <Spinner className="size-6" aria-hidden="true" />
    </div>
  )
}
