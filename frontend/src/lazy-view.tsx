import {
  startTransition,
  useEffect,
  useState,
  type ComponentType,
  type ReactNode,
} from "react"
import { Loading, Notice } from "./feedback"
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
  load: () => Promise<{ default: ComponentType<Props> }>,
  fallback: ReactNode = <Loading />
) {
  // A chain of Suspense retries can delay each screen even after its chunk
  // has arrived. Publish it as an interruptible transition.
  type Module = { default: ComponentType<Props> }
  let pending: Promise<Module> | undefined
  let loaded: Module | undefined

  return function View(props: Props) {
    const [module, setModule] = useState(() => loaded)
    useEffect(() => {
      if (module) return
      let active = true
      pending ??= load()
        .catch((error) => {
          console.error(error)
          return { default: LoadFailure }
        })
        .then((result) => (loaded = result))
      void pending.then((result) => {
        if (active) startTransition(() => setModule(result))
      })
      return () => {
        active = false
      }
    }, [module])
    if (!module) return fallback
    const Screen = module.default
    return <Screen {...props} />
  }
}
