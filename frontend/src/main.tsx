import { languageError, locale } from "./locale"
import { toast } from "sonner"
import { StrictMode, useEffect, useState } from "react"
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
import App from "./App.tsx"
import { telegram, useMobileViewport } from "./mobile"
import { ThemeProvider, useTheme } from "next-themes"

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
      <App />
    </ThemeProvider>
  )
}

document.documentElement.lang = locale
document.title = "Netaro"
createRoot(document.getElementById("root")!).render(
  <StrictMode>
    <Console />
  </StrictMode>
)

if (languageError)
  toast.error("Не удалось загрузить перевод. Обновите страницу.")
