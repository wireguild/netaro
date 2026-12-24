import { TooltipProvider } from "@/components/ui/tooltip"
import { Hint } from "@/components/ui/hint"
import { NetaroLogo } from "@/components/netaro"
import { useEffect, useLayoutEffect, useRef, useState } from "react"
import { flushSync } from "react-dom"
import { createRoot } from "react-dom/client"
import {
  Code2,
  Copy,
  Download,
  LockKeyhole,
  Monitor,
  Moon,
  QrCode,
  Sun,
  TriangleAlert,
} from "lucide-react"
import { toast } from "sonner"
import {
  Accordion,
  AccordionContent,
  AccordionItem,
  AccordionTrigger,
} from "@/components/ui/accordion"
import { Alert, AlertDescription } from "@/components/ui/alert"
import { StatusBadge } from "@/components/status-badge"
import { Button } from "@/components/ui/button"
import {
  Card,
  CardHeader,
  CardContent,
  CardTitle,
  CardDescription,
} from "@/components/ui/card"
import { Picker, PickerOption } from "@/components/ui/picker"
import { Progress } from "@/components/ui/progress"
import { Spinner } from "@/components/ui/spinner"
import { Toaster } from "@/components/ui/sonner"
import "@/styles/globals.css"
import {
  isPanelPath,
  telegram,
  useMobileViewport,
  useTelegramBack,
} from "./mobile"

type Config = {
  conf: string
  link?: string
  warn_host?: boolean
  filename?: string
}
type Profile = {
  role?: "admin" | "client"
  panel?: string
  gateway?: string
  selected?: string
  profiles?: { id: string; name: string; ip: string }[]
  enabled: boolean
  handshake?: number
  now: number
  limits?: {
    expires?: number
    quota?: number
    period?: string
    auto_off?: string
  }
  traffic?: Record<string, number>
  config?: Config
}
type Stream = { close: () => void; poll: () => Promise<void> }
type Matrix = {
  addData(text: string, mode: string): void
  make(): void
  isDark(row: number, col: number): boolean
  getModuleCount(): number
}

// Public page scripts are independent of authenticated console modules.
declare const LANGS: Record<string, { name: string }>
declare const LANG: string
declare function t(key: string, params?: Record<string, string>): string
declare function setLang(language: string, chosen?: boolean): void
declare function loadLanguage(language: string): Promise<void>
declare const qrcode: {
  (size: number, level: string): Matrix
  stringToBytes: (text: string) => number[]
  stringToBytesFuncs: Record<string, (text: string) => number[]>
}
declare function watchJSONResource(
  url: string,
  options: {
    request: (url: string, options: RequestInit) => Promise<Response>
    accepts: (value: unknown) => boolean
    interval: number
    load: (signal: AbortSignal) => Promise<Profile>
    receive: (value: Profile | { same: true }) => void
    onError: (error: { status?: number }) => void
    unauthorized: () => void
  }
): Stream

const mini = /^\/s\/(?:[a-f0-9]{64}\.)?mini$/.test(location.pathname)
const app = mini ? telegram : undefined

function profileRequest(url: string, options: RequestInit) {
  const headers = new Headers(options.headers)
  if (app?.initData) headers.set("X-Telegram-Init-Data", app.initData)
  return fetch(url, {
    ...options,
    headers,
    credentials: "omit",
    redirect: "error",
  })
}

const systemTheme = window.matchMedia("(prefers-color-scheme: dark)")
function initialTheme() {
  try {
    const saved = localStorage.getItem(
      mini ? "netaro-mini-theme" : "awgr-theme"
    )
    if (saved === "dark" || saved === "light") return saved
  } catch {
    /* Storage is optional. */
  }
  return "system"
}
function bytes(value: number) {
  const units =
    LANG === "ru"
      ? ["B", "KiB", "MiB", "GiB", "TiB"]
      : ["B", "KB", "MB", "GB", "TB"]
  const power = Math.min(
    units.length - 1,
    Math.floor(Math.log2(Math.max(1, value)) / 10)
  )
  return (
    (value / 1024 ** power).toLocaleString(LANG, {
      maximumFractionDigits: power ? 1 : 0,
    }) +
    " " +
    units[power]
  )
}
function age(value: number) {
  const seconds = Math.max(0, Math.round(value))
  const fmt = new Intl.RelativeTimeFormat(LANG, {
    style: "short",
    numeric: "always",
  })
  if (seconds < 60) return fmt.format(-seconds, "second")
  if (seconds < 3600) return fmt.format(-Math.floor(seconds / 60), "minute")
  if (seconds < 86400) return fmt.format(-Math.floor(seconds / 3600), "hour")
  return fmt.format(-Math.floor(seconds / 86400), "day")
}
async function download(config: Config) {
  // Keep the configuration on-device. Telegram downloadFile requires a public URL.
  if (app && navigator.share && navigator.canShare) {
    const files = [
      new File([config.conf], config.filename || "netaro.conf", {
        type: "application/octet-stream",
      }),
    ]
    try {
      if (navigator.canShare({ files })) {
        await navigator.share({ files })
        return
      }
    } catch (error) {
      if (error instanceof DOMException && error.name === "AbortError") return
      // WebViews may disallow file sharing. Try the ordinary download below.
    }
  }
  try {
    // Android browsers may append .txt to a text/plain download.
    const url = URL.createObjectURL(
      new Blob([config.conf], { type: "application/octet-stream" })
    )
    const a = document.createElement("a")
    a.href = url
    a.download = config.filename || "netaro.conf"
    document.body.append(a)
    try {
      a.click()
    } finally {
      a.remove()
      window.setTimeout(() => URL.revokeObjectURL(url), 2000)
    }
  } catch {
    toast.error(t("share.download_error"))
  }
}
async function copy(text: string) {
  try {
    await navigator.clipboard.writeText(text)
  } catch {
    const previous = document.activeElement
    const input = document.createElement("textarea")
    input.className = "fixed top-0 left-0 opacity-0"
    input.readOnly = true
    input.value = text
    document.body.append(input)
    try {
      input.select()
      if (!document.execCommand("copy")) throw new Error()
    } catch {
      toast.error(t("toast.copy_failed"))
      return
    } finally {
      input.remove()
      if (previous instanceof HTMLElement)
        previous.focus({ preventScroll: true })
    }
  }
  toast.success(t("toast.copied"))
}
function matrix(text: string) {
  if (typeof qrcode === "undefined") return "share.qr_error"
  qrcode.stringToBytes = qrcode.stringToBytesFuncs["UTF-8"]
  for (const level of ["M", "L"]) {
    try {
      const code = qrcode(0, level)
      code.addData(text, "Byte")
      code.make()
      return code
    } catch {
      /* Try the lower correction level for large configurations. */
    }
  }
  return "cl.qr_too_big"
}

function ProfileQr({ text, dark }: { text: string; dark: boolean }) {
  const canvas = useRef<HTMLCanvasElement>(null)
  const [code] = useState(() => matrix(text))
  useLayoutEffect(() => {
    const target = canvas.current
    const box = target?.parentElement
    if (!target || !box || typeof code === "string") return
    const ctx = target.getContext("2d")
    if (!ctx) {
      target.hidden = true
      toast.error(t("share.qr_error"))
      return
    }
    const count = code.getModuleCount()
    const margin = dark ? 6 : 4
    const size = count + margin * 2
    function draw() {
      if (!target || !ctx || !box || typeof code === "string") return
      // Render whole physical pixels. Preserve a quiet zone around the QR on dark screens.
      const dpr = window.devicePixelRatio || 1
      const room = box.clientWidth
      if (!room) return
      const scale = Math.max(
        1,
        Math.min(
          Math.floor((room * dpr) / size),
          Math.max(3, Math.floor((300 * dpr) / size))
        )
      )
      const padding = dark
        ? Math.max(
            0,
            Math.min(
              Math.floor(64 * dpr),
              Math.floor((room * dpr - size * scale) / 2)
            )
          )
        : 0
      target.width = target.height = size * scale + padding * 2
      target.style.width = target.width / dpr + "px"
      ctx.fillStyle = "#fff"
      ctx.fillRect(0, 0, target.width, target.height)
      ctx.fillStyle = "#000"
      for (let y = 0; y < count; y++)
        for (let x = 0; x < count; x++) {
          if (code.isDark(y, x))
            ctx.fillRect(
              padding + (x + margin) * scale,
              padding + (y + margin) * scale,
              scale,
              scale
            )
        }
    }
    const observer = new ResizeObserver(draw)
    observer.observe(box)
    window.addEventListener("resize", draw)
    draw()
    return () => {
      observer.disconnect()
      window.removeEventListener("resize", draw)
    }
  }, [code, dark])
  if (typeof code === "string") return <p>{t(code)}</p>
  return (
    <div id="qr-output" className="flex w-full justify-center pb-2">
      <canvas
        ref={canvas}
        role="img"
        aria-label={t("share.qr")}
        className="max-w-full"
      />
    </div>
  )
}

function Usage({ data, period }: { data: Profile; period: "month" | "total" }) {
  const label = t("share." + period)
  const rx = data.traffic?.[period + "_rx"]
  const tx = data.traffic?.[period + "_tx"]
  const transferred =
    typeof rx === "number" &&
    Number.isFinite(rx) &&
    typeof tx === "number" &&
    Number.isFinite(tx)
      ? rx + tx
      : null
  const quota = data.limits?.period === period ? (data.limits.quota ?? 0) : 0
  const used =
    period === "total" && quota > 0
      ? (data.traffic?.quota_used ?? transferred)
      : transferred
  return (
    <div>
      <dt className="text-sm text-muted-foreground">{label}</dt>
      <dd className="font-medium tabular-nums">
        {used === null
          ? "—"
          : quota > 0
            ? t("share.of", { used: bytes(used), limit: bytes(quota) })
            : bytes(used)}
        {mini && quota > 0 && used !== null && (
          <span className="block text-xs text-muted-foreground">
            {t("share.remaining", { amount: bytes(Math.max(0, quota - used)) })}
          </span>
        )}
        {quota > 0 && used !== null && (
          <Progress
            className="mt-2"
            aria-label={label}
            value={Math.min(100, (100 * used) / quota)}
          />
        )}
      </dd>
    </div>
  )
}

function Access({ data }: { data: Profile }) {
  const limits = data.limits
  const reason =
    limits?.auto_off === "exp"
      ? "share.off_exp"
      : limits?.auto_off?.startsWith("quota:")
        ? "share.off_quota"
        : "share.off_admin"
  return (
    <div id="share-status" className="flex flex-col gap-3 md:gap-5">
      <StatusBadge tone={data.enabled ? "good" : "bad"} role="status">
        {data.enabled ? t("share.active") : t("share.off") + " · " + t(reason)}
      </StatusBadge>
      <dl className="grid grid-cols-2 gap-3 sm:gap-4 max-[400px]:[&_dd]:text-sm max-md:[&_dt]:text-[13px] [&>div]:row-span-2 [&>div]:grid [&>div]:grid-rows-subgrid [&>div]:gap-y-0">
        <div>
          <dt className="text-sm text-muted-foreground">{t("share.until")}</dt>
          <dd className="font-medium">
            {limits?.expires
              ? new Date(limits.expires * 1000).toLocaleDateString(LANG, {
                  timeZone: "UTC",
                  day: "numeric",
                  month: "long",
                  year: "numeric",
                })
              : t("share.unlimited")}
          </dd>
        </div>
        <div>
          <dt className="text-sm text-muted-foreground">{t("share.last")}</dt>
          <dd className="font-medium">
            {data.handshake ? age(data.now - data.handshake) : t("never")}
          </dd>
        </div>
        <Usage data={data} period="month" />
        <Usage data={data} period="total" />
      </dl>
    </div>
  )
}

function Share() {
  const [language, setLanguage] = useState(LANG)
  const [changing, setChanging] = useState(false)
  const [theme, setTheme] = useState(initialTheme)
  const [systemDark, setSystemDark] = useState(
    app ? app.colorScheme === "dark" : systemTheme.matches
  )
  const dark = theme === "system" ? systemDark : theme === "dark"
  const [data, setData] = useState<Profile>()
  const [error, setError] = useState("")
  const [pending, setPending] = useState(false)
  const [open, setOpen] = useState<string[]>([])
  useMobileViewport()
  useTelegramBack(
    open.length ? () => setOpen((previous) => previous.slice(0, -1)) : undefined
  )
  const [selected, setSelected] = useState("")
  const endpoint =
    "/s/api/" +
    encodeURIComponent(location.pathname.split("/").filter(Boolean).pop() ?? "")
  const watcher = useRef<Stream | null>(null)
  useLayoutEffect(() => {
    const root = document.documentElement
    root.classList.toggle("dark", dark)
    root.dataset.theme = dark ? "dark" : "light"
    root.style.colorScheme = root.dataset.theme
    document.title = t("share.title") + " · Netaro"
  }, [dark, language])
  useEffect(() => {
    if (app) {
      const sync = () => setSystemDark(app.colorScheme === "dark")
      app.onEvent("themeChanged", sync)
      app.ready()
      app.expand()
      return () => app.offEvent("themeChanged", sync)
    }
    const sync = () => setSystemDark(systemTheme.matches)
    systemTheme.addEventListener("change", sync)
    return () => systemTheme.removeEventListener("change", sync)
  }, [])
  useEffect(() => {
    const query = selected ? "?profile=" + encodeURIComponent(selected) : ""
    let gone = false
    let previous: Config | undefined
    function stop() {
      watcher.current?.close()
      watcher.current = null
    }
    function hide() {
      stop()
      flushSync(() => setOpen([]))
    }
    function fail({ status }: { status?: number }) {
      if (status === 404 || status === 401) {
        if (status === 404 && selected) {
          setSelected("")
        }
        gone = true
        stop()
        previous = undefined
        setOpen([])
        setData(undefined)
        setError(mini ? "share.telegram_reopen" : "share.gone")
      } else
        setError(status === 503 ? "share.server_unavailable" : "share.offline")
    }
    function subscribe() {
      if (gone || document.hidden || watcher.current) return
      if (mini && !app?.initData) {
        fail({ status: 401 })
        return
      }
      watcher.current = watchJSONResource(endpoint + "/stream" + query, {
        request: profileRequest,
        accepts: (value) =>
          !!value &&
          typeof value === "object" &&
          (("same" in value && value.same === true) ||
            ("enabled" in value && typeof value.enabled === "boolean") ||
            (mini &&
              "role" in value &&
              value.role === "admin" &&
              "panel" in value)),
        interval: 60000,
        load: async (signal) => {
          const response = await profileRequest(endpoint + query, {
            cache: "no-store",
            signal,
          })
          if (!response.ok)
            throw Object.assign(new Error("HTTP " + response.status), {
              status: response.status,
            })
          return response.json()
        },
        receive: (value) => {
          setError("")
          if ("same" in value) return
          if (mini && value.role === "admin") {
            stop()
            if (!isPanelPath(value.panel)) {
              setError("share.server_unavailable")
              return
            }
            const dashboard = new URL(value.panel, location.origin)
            dashboard.searchParams.set("telegram", "1")
            if (app) dashboard.searchParams.set("scheme", app.colorScheme)
            if (value.gateway)
              dashboard.searchParams.set("gateway", value.gateway)
            location.replace(dashboard.href)
            return
          }
          const next = value.config
          if (
            previous?.conf !== next?.conf ||
            previous?.link !== next?.link ||
            previous?.filename !== next?.filename ||
            previous?.warn_host !== next?.warn_host
          )
            setOpen([])
          previous = next
          setData(value)
        },
        onError: fail,
        unauthorized: () => fail({ status: 401 }),
      })
    }
    const visible = () => (document.hidden ? hide() : subscribe())
    document.addEventListener("visibilitychange", visible)
    window.addEventListener("pagehide", hide)
    window.addEventListener("pageshow", subscribe)
    subscribe()
    return () => {
      stop()
      document.removeEventListener("visibilitychange", visible)
      window.removeEventListener("pagehide", hide)
      window.removeEventListener("pageshow", subscribe)
    }
  }, [selected, endpoint])
  async function changeLanguage(next: string) {
    setChanging(true)
    try {
      await loadLanguage(next)
      setLang(next, true)
      setLanguage(next)
      setOpen([])
    } catch {
      toast.error(t("share.language_error"))
    } finally {
      setChanging(false)
    }
  }
  function chooseTheme(next: string) {
    setTheme(next)
    try {
      localStorage.setItem(mini ? "netaro-mini-theme" : "awgr-theme", next)
    } catch {
      /* Keep the preference for this page only. */
    }
  }
  const cfg = data?.config
  const themeName = t(dark ? "theme.light" : "theme.dark")
  return (
    <div className="min-h-dvh bg-background pt-(--edge-top) pr-(--edge-right) pb-(--edge-bottom) pl-(--edge-left)">
      <header className="border-b bg-card">
        <div className="mx-auto flex max-w-2xl items-center gap-2 px-4 py-1.5 md:py-3">
          <NetaroLogo className="me-auto w-28" />
          {mini ? (
            <Picker
              id="theme"
              aria-label={t("theme.label")}
              value={theme}
              onValueChange={chooseTheme}
              triggerValue={
                theme === "system" ? <Monitor /> : dark ? <Moon /> : <Sun />
              }
            >
              <PickerOption value="system">{t("theme.system")}</PickerOption>
              <PickerOption value="light">{t("theme.light")}</PickerOption>
              <PickerOption value="dark">{t("theme.dark")}</PickerOption>
            </Picker>
          ) : (
            <Hint text={themeName}>
              <Button
                type="button"
                id="theme"
                variant="ghost"
                size="icon"

                aria-label={themeName}
                onClick={() => chooseTheme(dark ? "light" : "dark")}
              >
                {dark ? <Sun /> : <Moon />}
              </Button>
            </Hint>
          )}
          <Picker
            id="lang-top"
            aria-label={t("lang")}
            value={language}
            disabled={changing}
            onValueChange={(nextValue) => void changeLanguage(nextValue)}
          >
            {Object.entries(LANGS).map(([code, item]) => (
              <PickerOption key={code} value={code}>
                {item.name}
              </PickerOption>
            ))}
          </Picker>
        </div>
      </header>
      <main
        id="main"
        tabIndex={-1}
        className="mx-auto flex max-w-2xl flex-col gap-3 px-4 py-3 wrap-anywhere sm:py-10 md:gap-5 md:py-6"
      >
        <h1 className="text-2xl font-semibold tracking-tight">
          {t("share.title")}
        </h1>
        {error && (
          <Alert id="share-update">
            <TriangleAlert aria-hidden="true" />
            <AlertDescription className="gap-2">
              <p>
                {t(error)} {data && t("share.stale")}
              </p>
              {error !== "share.gone" && error !== "share.telegram_reopen" && (
                <Button
                  id="share-retry"
                  className="w-fit"
                  variant="outline"
                  disabled={pending}
                  onClick={async () => {
                    setPending(true)
                    try {
                      await watcher.current?.poll()
                    } finally {
                      setPending(false)
                    }
                  }}
                >
                  {pending && <Spinner />}
                  {t("btn.retry")}
                </Button>
              )}
            </AlertDescription>
          </Alert>
        )}
        {!data && !error && (
          <p
            role="status"
            className="flex items-center gap-2 text-muted-foreground"
          >
            <Spinner />
            {t("probe.checking")}
          </p>
        )}
        {data && (
          <>
            {mini && data.profiles && data.profiles.length > 1 && (
              <Picker
                className="w-full"
                aria-label={t("mini.connection")}
                value={data.selected ?? ""}
                onValueChange={(id) => {
                  setOpen([])
                  setData(undefined)
                  setSelected(id)
                }}
              >
                {data.profiles.map((p) => (
                  <PickerOption key={p.id} value={p.id}>
                    {p.name} · {p.ip}
                  </PickerOption>
                ))}
              </Picker>
            )}
            <Access data={data} />
            <Card
              aria-labelledby="share-connect"
              className="max-md:gap-3 max-md:py-3"
            >
              <CardHeader>
                <CardTitle>
                  <h2 id="share-connect">{t("share.conn")}</h2>
                </CardTitle>
                {!cfg?.conf && (
                  <CardDescription>{t("share.no_config")}</CardDescription>
                )}
              </CardHeader>
              {cfg?.conf && (
                <CardContent className="flex min-w-0 flex-col gap-2.5 md:gap-4">
                  {cfg.warn_host && (
                    <Alert>
                      <TriangleAlert />
                      <AlertDescription>
                        {t("share.host_unavailable")}
                      </AlertDescription>
                    </Alert>
                  )}
                  <div className="flex flex-col gap-2 sm:flex-row sm:flex-wrap [&>button]:h-auto [&>button]:whitespace-normal md:[&>button]:min-h-9">
                    <Button id="s-dl" onClick={() => void download(cfg)}>
                      <Download data-icon="inline-start" />
                      {t("cl.download")}
                    </Button>
                    {cfg.link && (
                      <Button
                        variant="outline"
                        id="s-link"
                        onClick={() => void copy(cfg.link!)}
                      >
                        <Copy data-icon="inline-start" />
                        {t("cl.copy_link")}
                      </Button>
                    )}
                  </div>
                  <Accordion
                    type="multiple"
                    value={open}
                    onValueChange={setOpen}
                  >
                    <AccordionItem id="share-qr" value="qr">
                      <AccordionTrigger>
                        <span className="flex items-center gap-2">
                          <QrCode className="size-4" />
                          {t("share.qr")}
                        </span>
                      </AccordionTrigger>
                      <AccordionContent className="flex flex-col gap-3">
                        <p>{t("share.scan")}</p>
                        {open.includes("qr") && (
                          <ProfileQr text={cfg.conf} dark={dark} />
                        )}
                      </AccordionContent>
                    </AccordionItem>
                    <AccordionItem id="share-code" value="code">
                      <AccordionTrigger>
                        <span className="flex items-center gap-2">
                          <Code2 className="size-4" />
                          {t("share.raw")}
                        </span>
                      </AccordionTrigger>
                      <AccordionContent className="flex flex-col gap-3">
                        {open.includes("code") && (
                          <pre
                            dir="ltr"
                            tabIndex={0}
                            className="max-h-64 overflow-auto rounded-md bg-muted p-3 font-mono text-xs whitespace-pre-wrap"
                          >
                            {cfg.conf}
                          </pre>
                        )}
                        <Button
                          variant="outline"
                          id="s-copy"
                          className="self-start"
                          onClick={() => void copy(cfg.conf)}
                        >
                          <Copy data-icon="inline-start" />
                          {t("cl.copy_conf")}
                        </Button>
                      </AccordionContent>
                    </AccordionItem>
                    <AccordionItem value="guide">
                      <AccordionTrigger>{t("share.guide")}</AccordionTrigger>
                      <AccordionContent className="space-y-2 text-sm">
                        <p>
                          {t("share.step1")}{" "}
                          {t(cfg.link ? "share.import" : "share.import_file")}
                        </p>
                        <p className="md:hidden">{t("share.setup_mobile")}</p>
                        <p className="hidden md:block">
                          {t("share.setup_desktop")}
                        </p>
                      </AccordionContent>
                    </AccordionItem>
                  </Accordion>
                  <p className="flex items-start gap-2 text-sm text-muted-foreground">
                    <LockKeyhole
                      className="mt-0.5 size-4 shrink-0"
                      aria-hidden="true"
                    />
                    {t("share.privacy")}
                  </p>
                </CardContent>
              )}
            </Card>
          </>
        )}
      </main>
      <Toaster theme={dark ? "dark" : "light"} position="bottom-center" />
    </div>
  )
}

async function start() {
  if (!location.pathname.startsWith("/s/")) return
  try {
    await loadLanguage(LANG)
  } catch {
    setLang("en")
  }
  createRoot(document.getElementById("root")!).render(
    <TooltipProvider>
      <Share />
    </TooltipProvider>
  )
}
void start()
