import { useSyncExternalStore } from "react"

// Match Tailwind's md breakpoint even with a custom browser font size.
const query = "(width < 48rem)"

function subscribe(notify: () => void) {
  const media = window.matchMedia(query)
  media.addEventListener("change", notify)
  return () => media.removeEventListener("change", notify)
}

export function useIsMobile() {
  return useSyncExternalStore(
    subscribe,
    () => window.matchMedia(query).matches,
    () => false
  )
}
