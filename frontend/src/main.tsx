import { languageError, locale } from "./locale"
import { toast } from "sonner"
import { StrictMode } from "react"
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
import { ThemeProvider } from "next-themes"

document.documentElement.lang = locale
document.title = "Netaro"

createRoot(document.getElementById("root")!).render(
  <StrictMode>
    <ThemeProvider
      attribute={["class", "data-theme"]}
      themes={consoleThemes}
      storageKey="netaro-console-theme"
      disableTransitionOnChange
    >
      <App />
    </ThemeProvider>
  </StrictMode>
)

if (languageError)
  toast.error("Не удалось загрузить перевод. Обновите страницу.")
