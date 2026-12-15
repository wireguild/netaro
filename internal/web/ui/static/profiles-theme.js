const appearance = matchMedia("(prefers-color-scheme: dark)")
const syncAppearance = () => document.documentElement.classList.toggle("dark", appearance.matches)
syncAppearance()
appearance.addEventListener("change", syncAppearance)

document.addEventListener("DOMContentLoaded", () => {
  const picker = document.getElementById("language-picker")
  const select = document.getElementById("lang-top")
  if (!picker || !select || typeof setLang !== "function") return

  const labels = Array.from(document.querySelectorAll("[data-ru][data-zh]"), node => ({
    node, en: node.textContent, ru: node.dataset.ru, zh: node.dataset.zh,
  }))
  const expiry = document.querySelector("time[datetime]")
  const checks = Array.from(document.querySelectorAll("[data-profile-check]"), button => ({
    button, status: button.parentElement.querySelector("[data-profile-status]"),
    href: button.parentElement.querySelector("a[href]")?.href, message: "",
  })).filter(check => check.href && check.status)
  const connectionStatus = {
    checking: { en: "Checking…", ru: "Проверяется…", zh: "正在检查…" },
    connected: { en: "The gateway recorded a handshake.", ru: "Шлюз зарегистрировал рукопожатие.", zh: "网关已记录握手。" },
    waiting: { en: "Waiting for a handshake. Turn on the tunnel in the app.", ru: "Ожидаем рукопожатие. Включите туннель в приложении.", zh: "正在等待握手。请在应用中启用隧道。" },
    disabled: { en: "VPN access is disabled.", ru: "Доступ к VPN отключён.", zh: "VPN 访问已禁用。" },
    unavailable: { en: "Connection status is unavailable.", ru: "Состояние подключения недоступно.", zh: "无法获取连接状态。" },
  }
  function showConnection(check) {
    check.status.textContent = connectionStatus[check.message]?.[LANG] ?? ""
  }
  for (const check of checks) {
    check.button.hidden = false
    check.button.addEventListener("click", async () => {
      check.button.disabled = true
      check.message = "checking"
      showConnection(check)
      try {
        const response = await fetch(check.href + "?status=1", {
          credentials: "omit", cache: "no-store", signal: AbortSignal.timeout(10000),
        })
        if (!response.ok) throw new Error("Profile status unavailable")
        const data = await response.json()
        check.message = !data.enabled ? "disabled" : data.handshake > 0 ? "connected" : "waiting"
      } catch {
        check.message = "unavailable"
      } finally {
        check.button.disabled = false
        showConnection(check)
      }
    })
  }
  function translate() {
    select.value = LANG
    for (const label of labels) label.node.textContent = label[LANG]
    for (const check of checks) showConnection(check)
    document.title = document.querySelector("h1").textContent + " · Netaro"
    if (expiry) {
      expiry.textContent = new Date(expiry.dateTime).toLocaleString(LANG, {
        year: "numeric", month: "short", day: "numeric",
        hour: "2-digit", minute: "2-digit", timeZoneName: "short",
      })
    }
  }

  select.addEventListener("change", () => {
    setLang(select.value, true)
    translate()
  })
  translate()
  picker.hidden = false
})
