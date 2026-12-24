import { lazy, type ComponentType } from "react"
import { Notice } from "./feedback"
import { tr } from "./locale"

function LoadFailure() {
  return (
    <Notice
      error={tr("Не удалось загрузить часть интерфейса.")}
      retryLabel={tr("Обновить страницу")}
      retry={() => location.reload()}
    />
  )
}

// After a deployment an open tab can still reference the previous asset hashes.
// Offer a reload without discarding unsaved changes automatically.
export function lazyView<Props extends object>(
  load: () => Promise<{ default: ComponentType<Props> }>
) {
  return lazy<ComponentType<Props>>(() =>
    load().catch((error) => {
      console.error(error)
      return { default: LoadFailure }
    })
  )
}
