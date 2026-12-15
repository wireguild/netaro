import { useEffect, useRef } from "react"

type TelegramApp = {
  initData: string
  colorScheme: "dark" | "light"
  ready(): void
  expand(): void
  onEvent(event: "themeChanged", handler: () => void): void
  offEvent(event: "themeChanged", handler: () => void): void
  BackButton?: {
    show(): void
    hide(): void
    onClick(handler: () => void): void
    offClick(handler: () => void): void
  }
}

export const telegram = (
  window as Window & { Telegram?: { WebApp?: TelegramApp } }
).Telegram?.WebApp

// The keyboard can shrink the visible viewport without resizing the layout.
export function useMobileViewport() {
  useEffect(() => {
    const root = document.documentElement
    const viewport = window.visualViewport
    if (!viewport) return
    const sync = () => {
      root.style.setProperty("--visible-height", viewport.height + "px")
      root.style.setProperty("--visible-top", viewport.offsetTop + "px")
      root.toggleAttribute(
        "data-keyboard",
        innerHeight - viewport.height > 120 && viewport.scale === 1
      )
    }
    sync()
    viewport.addEventListener("resize", sync)
    viewport.addEventListener("scroll", sync)
    return () => {
      viewport.removeEventListener("resize", sync)
      viewport.removeEventListener("scroll", sync)
      root.style.removeProperty("--visible-height")
      root.style.removeProperty("--visible-top")
      root.removeAttribute("data-keyboard")
    }
  }, [])
}

// Let Radix close the topmost layer first, respecting pending/dirty forms.
export function useTelegramBack(back?: () => void) {
  const callback = useRef(back)
  useEffect(() => {
    callback.current = back
  }, [back])
  const active = Boolean(back)
  useEffect(() => {
    const button = telegram?.BackButton
    if (!button) return
    const overlay = () =>
      document.querySelector(
        '[role="dialog"],[role="alertdialog"],[role="menu"],[role="listbox"]'
      )
    const sync = () => {
      if (active || overlay()) button.show()
      else button.hide()
    }
    const handle = () => {
      if (!overlay()) return callback.current?.()
      ;(document.activeElement ?? document).dispatchEvent(
        new KeyboardEvent("keydown", {
          key: "Escape",
          bubbles: true,
          cancelable: true,
        })
      )
    }
    const observer = new MutationObserver(sync)
    observer.observe(document.body, { childList: true, subtree: true })
    sync()
    button.onClick(handle)
    return () => {
      observer.disconnect()
      button.offClick(handle)
      button.hide()
    }
  }, [active])
}

export function isPanelPath(path: unknown): path is string {
  return typeof path === "string" && /^\/(?:[A-Za-z0-9_-]+\/)*$/.test(path)
}
