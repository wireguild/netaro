import { lazyView } from "./lazy-view"
import { languageError, locale } from "./locale"
import { toast } from "sonner"
import { Toaster } from "@/components/ui/sonner"
import { StrictMode, Suspense, useEffect, useState } from "react"
import { createRoot } from "react-dom/client"

import "@/styles/globals.css"
import "@fontsource-variable/geist"
import "@fontsource-variable/geist-mono"
import "@fontsource/barlow-condensed/latin-600.css"
import "@fontsource/barlow-condensed/latin-700.css"
import "@fontsource/share-tech-mono/latin-400.css"
import "@fontsource-variable/league-gothic"
import "@fontsource-variable/oswald"
import "@/styles/themes.css"
import "@/styles/controls.css"
import "@/styles/instruments.css"
import { consoleThemes } from "./themes"
import { panelPath } from "./panel-path"
import { TooltipProvider } from "@/components/ui/tooltip"
import { Loading } from "./feedback"
import { telegram, useMobileViewport } from "./mobile"
import { ThemeProvider, useTheme } from "next-themes"

const Screen =
  location.pathname === panelPath("/login")
    ? lazyView(() => import("./sign-in"))
    : lazyView(() => import("./App"))

const launch = new URLSearchParams(location.search)
const insideTelegram = launch.get("telegram") === "1"
function ThemeSync({ sync }: { sync: (value?: string) => void }) {
  const { theme } = useTheme()
  useEffect(() => {
    if (!insideTelegram) return
    const update = () => {
      const scheme = telegram?.colorScheme ?? launch.get("scheme")
      sync(
        theme === "system" && (scheme === "light" || scheme === "dark")
          ? scheme
          : undefined
      )
    }
    update()
    telegram?.onEvent("themeChanged", update)
    return () => telegram?.offEvent("themeChanged", update)
  }, [theme, sync])
  return null
}

function Console() {
  useMobileViewport()
  const [scheme, setScheme] = useState<string>()
  useEffect(() => {
    if (languageError)
      toast.error("Не удалось загрузить перевод. Обновите страницу.", {
        id: "language-error",
      })
    if (insideTelegram) {
      telegram?.ready()
      telegram?.expand()
      telegram?.BackButton?.hide()
    }
  }, [])
  return (
    <ThemeProvider
      attribute={["class", "data-theme"]}
      themes={consoleThemes}
      defaultTheme="system"
      forcedTheme={scheme}
      storageKey="netaro-console-theme"
      disableTransitionOnChange
    >
      <ThemeSync sync={setScheme} />
      <Toaster />
      <TooltipProvider>
        <Suspense fallback={<Loading />}>
          <Screen />
        </Suspense>
      </TooltipProvider>
    </ThemeProvider>
  )
}

document.documentElement.lang = locale
document.title = "Netaro"
const root = document.getElementById("root")
if (!root) throw new Error("Missing root element")
createRoot(root).render(
  <StrictMode>
    <Console />
  </StrictMode>
)
