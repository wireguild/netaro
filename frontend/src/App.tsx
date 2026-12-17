import { versionNumber } from "./update-version"
import {
  clusterSections,
  gatewaySections,
  settingsTitle,
} from "./settings-sections"
import { useTelegramBack } from "./mobile"
import { routingSections } from "./routing-sections"
import { ValidatedForm } from "./validated-form"
import { Hint } from "@/components/ui/hint"
import { tr } from "./locale"
import { LoginField } from "./login-field"
import { NetaroIcon, NetaroLogo } from "@/components/netaro"
import { LanguagePicker } from "./language-picker"
import {
  InputGroup,
  InputGroupInput,
  InputGroupButton,
  InputGroupAddon,
} from "@/components/ui/input-group"
import { Separator } from "@/components/ui/separator"
import { Spinner } from "@/components/ui/spinner"
import { useEffect, useState, type FormEvent } from "react"
import {
  Activity,
  ArrowRight,
  Bell,
  ChevronDown,
  Fingerprint,
  Eye,
  EyeOff,
  Globe2,
  LayoutGrid,
  Layers,
  Menu,
  Laptop,
  Network,
  Plus,
  RefreshCw,
  Search,
  Server,
  Settings,
  Shuffle,
  Users,
} from "lucide-react"
import { AppSidebar } from "./components/app-sidebar"
import {
  Breadcrumb,
  BreadcrumbList,
  BreadcrumbItem,
  BreadcrumbPage,
  BreadcrumbSeparator,
} from "@/components/ui/breadcrumb"
import { Badge } from "@/components/ui/badge"
import { Button } from "@/components/ui/button"
import {
  Command,
  CommandDialog,
  CommandEmpty,
  CommandGroup,
  CommandInput,
  CommandItem,
  CommandList,
} from "@/components/ui/command"
import { Card, CardContent, CardHeader } from "@/components/ui/card"
import {
  DropdownMenu,
  DropdownMenuContent,
  DropdownMenuGroup,
  DropdownMenuItem,
  DropdownMenuSeparator,
  DropdownMenuTrigger,
} from "@/components/ui/dropdown-menu"
import { Field, FieldGroup, FieldLabel } from "@/components/ui/field"
import { Input } from "@/components/ui/input"
import { Kbd, KbdGroup } from "@/components/ui/kbd"
import {
  SidebarInset,
  SidebarProvider,
  SidebarTrigger,
  useSidebar,
} from "@/components/ui/sidebar"
import { TooltipProvider } from "@/components/ui/tooltip"
import { Toaster } from "@/components/ui/sonner"
import {
  ApiError,
  clusterMode,
  message,
  nodeBasePath,
  object,
  panelBase,
  passkeySignIn,
  request,
  sessionBase,
  str,
} from "./api"
import {
  createUser,
  NoGateway,
  RoutingPage,
  ClusterSettingsPage,
  UserSettingsPage,
  ServerPage,
  SettingsPage,
  UsersPage,
} from "./admin-pages"
import {
  ClientsPage,
  configureExit,
  createClient,
  EventsPage,
  ExitsPage,
  inviteNode,
  NodesPage,
  TrafficPage,
} from "./network-pages"
import { asyncAction, type PageTools } from "./page-tools"
import { Overview, topologyRouters, useTopology } from "./overview"
import { EditorDialog, Loading, Notice, type DialogSpec } from "./ui"

const overviewPage = {
  id: "overview",
  name: tr("Обзор"),
  icon: LayoutGrid,
  description: tr("Сводка по всем шлюзам сети."),
}
const destinations = {
  clients: {
    id: "clients",
    name: tr("Клиенты"),
    icon: Laptop,
    description: tr("Устройства и VPN-профили."),
  },
  users: {
    id: "users",
    name: tr("Пользователи"),
    icon: Users,
    description: tr("Пользователи и доступ их устройств."),
  },
  nodes: {
    id: "nodes",
    name: tr("Шлюзы"),
    icon: Server,
    description: tr("Состояние и управление шлюзами."),
  },
  server: {
    id: "server",
    name: tr("VPN-сервер"),
    icon: Network,
    description: tr("Интерфейс AmneziaWG, DNS и ресурсы шлюза."),
  },
  exits: {
    id: "exits",
    name: tr("Выходы"),
    icon: Globe2,
    description: tr("Туннели и прокси для исходящего трафика."),
  },
  routing: {
    id: "routing",
    name: tr("Маршрутизация"),
    icon: Shuffle,
    description: tr("Правила передачи трафика и списки назначений."),
  },
  traffic: {
    id: "traffic",
    name: tr("Трафик"),
    icon: Activity,
    description: tr("Скорость и объём по выходам."),
  },
  events: {
    id: "events",
    name: tr("Журнал"),
    icon: Bell,
    description: tr("События сети и результаты операций."),
  },
  cluster: {
    id: "cluster",
    name: tr("Настройки кластера"),
    icon: Layers,
    description: tr("Публичный адрес, API и токены мониторинга."),
  },
  settings: {
    id: "settings",
    name: settingsTitle,
    icon: Settings,
    description: tr("Параметры шлюза, копии и обслуживание."),
  },
  account: {
    id: "account",
    name: tr("Настройки пользователя"),
    icon: Settings,
    description: tr("Предпочтения, безопасность и сессии."),
  },
}
const navigation = [
  {
    title: tr("Сеть"),
    items: [
      overviewPage,
      destinations.nodes,
      ...(clusterMode ? [destinations.users] : []),
    ],
  },
  {
    title: tr("Шлюз"),
    items: [
      destinations.clients,
      destinations.exits,
      destinations.routing,
      destinations.server,
    ],
  },
  {
    title: tr("Мониторинг"),
    items: [destinations.traffic, destinations.events],
  },
  {
    title: tr("Управление"),
    items: [
      ...(clusterMode ? [destinations.cluster] : []),
      destinations.settings,
    ],
  },
]
const menu = [
  ...navigation.flatMap((group) => group.items),
  destinations.account,
]
const nodePages = [
  "clients",
  "exits",
  "routing",
  "traffic",
  "events",
  "server",
  "settings",
]
const sections: Record<string, string> = {
  dns: "DNS",
  engine: tr("Движок и ресурсы"),
  protection: tr("Защита сервера"),
  "security-log": tr("Журнал безопасности"),
  obfuscation: tr("Маскировка"),
  limits: tr("Ограничения"),
  ...Object.fromEntries(clusterSections),
  ...Object.fromEntries(gatewaySections),
  access: tr("Безопасность"),
  preferences: tr("Предпочтения"),
  sessions: tr("Сессии"),
  operations: tr("Операции"),
  ...Object.fromEntries(routingSections),
}

const subpages = Object.fromEntries(
  Object.entries({
    routing: routingSections.slice(1).map(([id]) => id),
    server: ["dns", "engine", "protection", "security-log"],
    events: ["operations"],
    cluster: clusterSections.slice(1).map(([id]) => id),
    settings: gatewaySections.slice(1).map(([id]) => id),
  }).map(([page, ids]) => [page, ids.map((id) => ({ id, name: sections[id] }))])
)

function writeRoute(page: string, id = "") {
  const hash = "#/" + page + (id ? "/" + encodeURIComponent(id) : "")
  if (location.hash !== hash) history.pushState({ netaroPage: true }, "", hash)
}

function identifyRoute() {
  const cleaned = location.hash
    ? location.hash.replace(/^#\/?/, "")
    : location.pathname.slice(panelBase.length).replace(/^\//, "")
  const [page = "", encoded = "", inner = ""] = cleaned.split("/")
  try {
    const id = decodeURIComponent(encoded)
    if (
      (id === "tls" || (id === "security" && page !== "system")) &&
      ["settings", "system", "cluster"].includes(page)
    )
      return { page: clusterMode ? "cluster" : "settings", id }
    if (clusterMode && page === "account" && id === "monitoring")
      return { page: "cluster", id: "api" }
    if (page === "security") return { page: "account", id: id || "access" }
    if (!location.hash) {
      if (page === "cluster") {
        const section = new URLSearchParams(location.search).get("section")
        return {
          page:
            section === "users"
              ? "users"
              : section === "security" || section === "sessions"
                ? "account"
                : "nodes",
          id:
            section === "sessions"
              ? "sessions"
              : section === "security"
                ? "access"
                : "",
        }
      }
      if (page === "system") {
        if (id === "security" || id === "sessions")
          return {
            page: "account",
            id: id === "sessions" ? "sessions" : "access",
          }
        if (id === "operations")
          return {
            page: "events",
            id: inner
              ? "operations/" + decodeURIComponent(inner)
              : "operations",
          }
        return { page: "settings", id }
      }
      if (page === "events" && id === "incidents")
        return { page, id: decodeURIComponent(inner) }
      if (page === "exits") {
        const history = new URLSearchParams(location.search).get("history")
        if (history) return { page: "traffic", id: history }
      }
    }
    return {
      page: menu.some((item) => item.id === page) ? page : "overview",
      id,
    }
  } catch {
    return { page: "overview", id: "" }
  }
}

function readPreference(key: string) {
  try {
    return localStorage.getItem(key)
  } catch {
    return null
  }
}

function savePreference(key: string, value: string) {
  try {
    localStorage.setItem(key, value)
  } catch {
    /* The preference stays in memory. */
  }
}

function SignIn({ status, done }: { status?: string; done: () => void }) {
  const [busy, setBusy] = useState(false)
  const [error, setError] = useState(status ?? "")
  const [visible, setVisible] = useState(false)
  const [totp, setTotp] = useState(false)
  const [passkeys, setPasskeys] = useState({
    mode: "",
    available: false,
    origin: "",
  })
  useEffect(() => {
    const controller = new AbortController()
    void fetch(sessionBase + "/api/v1/passkeys/status", {
      signal: controller.signal,
      credentials: "omit",
    })
      .then(async (response) => {
        if (response.ok && !controller.signal.aborted)
          setPasskeys(await response.json())
      })
      .catch(() => undefined)
    return () => controller.abort()
  }, [])
  async function signIn(event: FormEvent<HTMLFormElement>) {
    event.preventDefault()
    if (busy) return
    const form = new FormData(event.currentTarget)
    setBusy(true)
    setError("")
    try {
      const result = await request("session", sessionBase, {
        method: "POST",
        data: {
          password: str(form.get("password")),
          code: str(form.get("code")),
        },
        login: true,
      })
      if (result.need_code === true) {
        setTotp(true)
        return
      }
      const authenticated = await window.netaroSession?.checkSession()
      if (!authenticated)
        throw new Error(
          tr("Сервер не подтвердил сессию. Проверьте адрес панели.")
        )
      done()
    } catch (reason) {
      if (reason instanceof ApiError && reason.code === "login.code_hint") {
        setTotp(true)
        return
      }
      setError(message(reason))
    } finally {
      setBusy(false)
    }
  }

  return (
    <main className="login-screen">
      <LoginField />
      <Card className="w-full max-w-sm shadow-sm [--card-spacing:--spacing(6)]">
        <CardHeader>
          <div className="flex items-start justify-between gap-2">
            <NetaroIcon className="mb-3 size-10 rounded-lg" />
            <LanguagePicker iconOnly />
          </div>
          <h1 className="sr-only">{tr("Вход в Netaro")}</h1>
        </CardHeader>
        <CardContent className="flex flex-col gap-4">
          {passkeys.mode !== "required" && (
            <ValidatedForm className="flex flex-col gap-3" onSubmit={signIn}>
              <FieldGroup>
                <Field>
                  <FieldLabel htmlFor="password">{tr("Пароль")}</FieldLabel>
                  <InputGroup>
                    <InputGroupInput
                      id="password"
                      name="password"
                      type={visible ? "text" : "password"}
                      autoComplete="current-password"
                      required
                      disabled={busy}
                    />
                    <InputGroupAddon align="inline-end">
                      <InputGroupButton
                        type="button"
                        variant="ghost"
                        size="icon-sm"
                        aria-label={
                          visible ? tr("Скрыть пароль") : tr("Показать пароль")
                        }
                        disabled={busy}
                        onClick={() => setVisible(!visible)}
                      >
                        {visible ? <EyeOff /> : <Eye />}
                      </InputGroupButton>
                    </InputGroupAddon>
                  </InputGroup>
                </Field>
                {totp && (
                  <Field>
                    <FieldLabel htmlFor="code">{tr("Код TOTP")}</FieldLabel>
                    <Input
                      autoFocus
                      id="code"
                      name="code"
                      inputMode="numeric"
                      autoComplete="one-time-code"
                      pattern="[0-9]{6}"
                      maxLength={6}
                      required
                      readOnly={busy}
                      onChange={() => setError("")}
                    />
                  </Field>
                )}
              </FieldGroup>
              <Button
                size="lg"
                type="submit"
                disabled={busy}
                data-pending={busy}
              >
                {busy ? tr("Проверяем…") : tr("Войти")}{" "}
                {busy ? (
                  <Spinner data-icon="inline-end" />
                ) : (
                  <ArrowRight data-icon="inline-end" />
                )}
              </Button>
            </ValidatedForm>
          )}
          {passkeys.available && (
            <Button
              variant="outline"
              disabled={busy}
              onClick={asyncAction(async () => {
                setBusy(true)
                setError("")
                try {
                  await passkeySignIn()
                  done()
                } catch (reason) {
                  setError(message(reason))
                } finally {
                  setBusy(false)
                }
              })}
            >
              <Fingerprint data-icon="inline-start" />{" "}
              {tr("Войти с ключом доступа")}
            </Button>
          )}
          {passkeys.mode === "required" && !passkeys.available && (
            <Notice
              error={
                tr("Для входа с ключом доступа используйте ") + passkeys.origin
              }
            />
          )}
          {error && <Notice error={error} />}
        </CardContent>
      </Card>
    </main>
  )
}

function QuickSearch({
  open,
  onOpenChange,
  navigate,
  actions,
  routers,
  selectNode,
  activeNode,
}: {
  actions: { label: string; page: string; act: () => void }[]
  routers: PageTools["routers"]
  activeNode: string
  selectNode: (id: string) => void
  open: boolean
  onOpenChange: (open: boolean) => void
  navigate: (page: string, id?: string) => void
}) {
  const choices = [
    ...menu
      .filter((item) => clusterMode || item.id !== "users")
      .map((item) => ({ ...item, section: "" })),
    {
      id: "routing",
      section: "trace",
      name: tr("Проверка маршрута"),
      description: tr("Маршрутизация по адресу или домену."),
      icon: Search,
    },
    {
      id: "routing",
      section: "lists",
      name: tr("Списки маршрутизации"),
      description: tr("Сети, домены и источники."),
      icon: Shuffle,
    },
    ...[
      ["events", "operations"],
      ["server", "dns"],
      ["server", "engine"],
      ["server", "protection"],
      ["server", "security-log"],
      ["routing", "catalog"],
      ["routing", "sources"],
      ["routing", "addresses"],
      ["routing", "clients"],
      ...gatewaySections.slice(1).map(([id]) => ["settings", id]),
      ...(clusterMode
        ? clusterSections.slice(1).map(([id]) => ["cluster", id])
        : []),
      ["account", "access"],
      ["account", "preferences"],
      ["account", "sessions"],
    ].flatMap(([page, section]) => {
      const item = menu.find((entry) => entry.id === page)
      if (!item) return []
      const scoped =
        (clusterMode &&
          ["maintenance", "diagnostics", "security-log"].includes(section)) ||
        section === "security" ||
        section === "access"
      return [
        {
          ...item,
          section,
          name: scoped
            ? item.name + " · " + sections[section]
            : sections[section],
        },
      ]
    }),
  ]
  return (
    <CommandDialog
      open={open}
      onOpenChange={onOpenChange}
      title={tr("Перейти к разделу")}
      description={tr("Поиск по разделам Netaro")}
    >
      <Command>
        <CommandInput
          aria-label={tr("Поиск по разделам и действиям")}
          placeholder={tr("Раздел, действие или шлюз")}
        />
        <CommandList>
          <CommandEmpty>
            {tr("Ничего не найдено. Измените запрос.")}
          </CommandEmpty>
          <CommandGroup heading={tr("Быстрые действия")}>
            {actions.map((action) => (
              <CommandItem
                key={action.label}
                value={action.label}
                onSelect={() => {
                  onOpenChange(false)
                  action.act()
                }}
              >
                <Plus />
                {action.label}
                {routers.length > 1 && nodePages.includes(action.page) && (
                  <span className="ms-auto max-w-[42%] truncate text-xs text-muted-foreground">
                    {str(routers.find((row) => row.id === activeNode)?.name)}
                  </span>
                )}
              </CommandItem>
            ))}
          </CommandGroup>
          {clusterMode && routers.length > 1 && (
            <CommandGroup heading={tr("Открыть шлюз")}>
              {routers.map((router) => (
                <CommandItem
                  key={str(router.id)}
                  value={str(router.name) + " " + str(router.id)}
                  onSelect={() => selectNode(str(router.id))}
                >
                  <Server />
                  {str(router.name)}
                  {activeNode === router.id && (
                    <span className="ms-auto text-xs text-muted-foreground">
                      {tr("Выбран")}
                    </span>
                  )}
                </CommandItem>
              ))}
            </CommandGroup>
          )}
          <CommandGroup heading={tr("Разделы")}>
            {choices.map((item) => (
              <CommandItem
                key={item.id + ":" + item.section}
                value={item.name}
                keywords={[item.description]}
                onSelect={() => navigate(item.id, item.section)}
              >
                <item.icon />
                <span>{item.name}</span>
              </CommandItem>
            ))}
          </CommandGroup>
        </CommandList>
      </Command>
    </CommandDialog>
  )
}

// Only the latest editor requested in this workspace may replace a dialog.
function createDialogPreparation() {
  let pending: AbortController | undefined
  return {
    cancel: () => pending?.abort(),
    start: () => {
      pending?.abort()
      pending = new AbortController()
      return pending.signal
    },
  }
}

function MobileNavigation({
  page,
  go,
}: {
  page: string
  go: (page: string) => void
}) {
  const { setOpenMobile, openMobile } = useSidebar()
  const items = [overviewPage, destinations.clients, destinations.traffic]
  return (
    <nav
      className="fixed inset-x-0 bottom-0 z-30 grid grid-cols-4 border-t bg-background pt-1 pr-(--edge-right) pb-[calc(0.25rem+var(--edge-bottom))] pl-(--edge-left) in-data-keyboard:hidden md:hidden"
      aria-label={tr("Навигация")}
    >
      {[...items, { id: "more", name: tr("Ещё"), icon: Menu }].map((item) => {
        const more = item.id === "more"
        const active = more
          ? !items.some((entry) => entry.id === page)
          : page === item.id
        return (
          <Button
            key={item.id}
            type="button"
            variant={active ? "secondary" : "ghost"}
            className="min-w-0 flex-col gap-1 px-0 max-md:min-h-13 max-md:text-xs"
            aria-current={!more && active ? "page" : undefined}
            aria-haspopup={more ? "dialog" : undefined}
            aria-expanded={more ? openMobile : undefined}
            onClick={() => (more ? setOpenMobile(true) : go(item.id))}
          >
            <item.icon aria-hidden="true" />
            {item.name}
          </Button>
        )
      })}
    </nav>
  )
}

function Workspace({ signOut }: { signOut: () => void }) {
  const [route, setRoute] = useState(identifyRoute)
  const [preparation] = useState(createDialogPreparation)
  const [revision, setRevision] = useState(0)
  const [dialog, setDialog] = useState<{ key: number; spec?: DialogSpec }>({
    key: 0,
  })
  const { setOpenMobile, state: sidebarState } = useSidebar()
  useEffect(() => {
    if (window.innerWidth >= 768) savePreference("netaro-sidebar", sidebarState)
  }, [sidebarState])
  const [searchOpen, setSearchOpen] = useState(false)
  const [node, setNode] = useState(() => {
    const query = new URLSearchParams(location.search)
    const gateway = query.get("gateway")
    if (
      clusterMode &&
      query.get("telegram") === "1" &&
      gateway &&
      /^[a-f0-9]{64}$/.test(gateway)
    )
      return gateway
    return readPreference("netaro-console-gateway") ?? ""
  })
  const topology = useTopology(panelBase, revision)
  const routers = topologyRouters(topology.data)
  const versions = routers.map((row) => {
    const shape = object(row.shape)
    return {
      name: str(row.name) || str(row.id),
      current: versionNumber(str(shape.version)),
      latest: str(shape.availableVersion),
      url: str(shape.releaseUrl),
    }
  })
  const mixedVersions =
    routers.length > 1 &&
    new Set(versions.map((row) => row.current).filter(Boolean)).size > 1
  const incompleteVersions =
    routers.length > 1 && versions.some((row) => !row.current)

  const gateway = routers.find((router) => router.id === node) ?? routers[0]
  const gatewayId = str(gateway?.id)
  const nodeBase = clusterMode
    ? gatewayId
      ? nodeBasePath(gatewayId)
      : panelBase
    : panelBase
  const canOperateNode = !clusterMode || Boolean(gatewayId)
  const current = menu.find((item) => item.id === route.page) ?? menu[0]

  useEffect(() => preparation.cancel, [gatewayId, preparation])
  function go(page: string, id = "") {
    preparation.cancel()
    writeRoute(page, id)
    setRoute({ page, id })
    setDialog((current) => (current.spec ? { key: current.key } : current))
    setOpenMobile(false)
  }
  useTelegramBack(
    route.page === "overview" && !route.id
      ? undefined
      : () => {
          if (history.state?.netaroPage) history.back()
          else go("overview")
        }
  )
  function chooseNode(id: string) {
    preparation.cancel()
    savePreference("netaro-console-gateway", id)
    setNode(id)
  }
  function show(spec: DialogSpec) {
    preparation.cancel()
    setDialog((current) => ({ key: current.key + 1, spec }))
  }
  useEffect(() => {
    const onHash = () => {
      preparation.cancel()
      setRoute(identifyRoute())
      setOpenMobile(false)
    }
    const hotkey = (event: KeyboardEvent) => {
      if (event.key.toLowerCase() !== "k" || !(event.metaKey || event.ctrlKey))
        return
      event.preventDefault()
      if (!dialog.spec) setSearchOpen((open) => !open)
    }
    window.addEventListener("hashchange", onHash)
    window.addEventListener("popstate", onHash)
    window.addEventListener("keydown", hotkey)
    return () => {
      window.removeEventListener("hashchange", onHash)
      window.removeEventListener("popstate", onHash)
      window.removeEventListener("keydown", hotkey)
    }
  }, [dialog, setOpenMobile, preparation])

  useEffect(() => {
    document.title = current.name + " · Netaro"
  }, [current.name])

  useEffect(() => {
    window.scrollTo(0, 0)
  }, [route.page, route.id])

  const tools: PageTools = {
    chooseNode,
    base: nodeBase,
    prepareDialog: preparation.start,
    gatewayName: str(gateway?.name) || tr("Локальный шлюз"),
    id: route.id,
    revision,
    routers,
    ready: Boolean(topology.data),
    show,
    refresh: () => setRevision((value) => value + 1),
    go,
  }
  const networkActions = clusterMode
    ? [
        {
          page: "nodes",
          label: tr("Пригласить шлюз"),
          icon: Server,
          act: () => inviteNode(tools),
        },
        {
          page: "users",
          label: tr("Добавить пользователя"),
          icon: Users,
          act: () => createUser(tools)(),
        },
      ]
    : []
  const gatewayActions = canOperateNode
    ? [
        {
          page: "clients",
          label: tr("Добавить клиента"),
          icon: Laptop,
          act: () => createClient(tools),
        },
        {
          page: "exits",
          label: tr("Добавить выход"),
          icon: Globe2,
          act: () => configureExit(tools)(),
        },
      ]
    : []
  const quickActions = [...networkActions, ...gatewayActions]
  const primary = !route.id
    ? quickActions.find((action) => action.page === route.page)
    : undefined
  const objectPage =
    Boolean(route.id) &&
    (["clients", "exits", "users"].includes(route.page) ||
      (route.page === "events" && route.id !== "operations"))
  const focusKey = route.page + (objectPage ? ":" + route.id : "")
  useEffect(() => {
    const frame = requestAnimationFrame(() =>
      document.getElementById("main")?.focus({ preventScroll: true })
    )
    return () => cancelAnimationFrame(frame)
  }, [focusKey])
  const gatewayContext =
    canOperateNode &&
    (route.page === "overview" || nodePages.includes(route.page))

  function switchGateway(id: string) {
    chooseNode(id)
    if (
      (objectPage && nodePages.includes(route.page)) ||
      (route.page === "traffic" && route.id)
    )
      go(route.page)
  }

  const pageComponents = {
    clients: <ClientsPage {...tools} />,
    exits: <ExitsPage {...tools} />,
    nodes: (
      <NodesPage {...tools} clustered={clusterMode} />
    ),
    users: clusterMode ? (
      <UsersPage {...tools} />
    ) : (
      <NoGateway go={() => go("nodes")} />
    ),
    routing: <RoutingPage {...tools} />,
    traffic: <TrafficPage {...tools} />,
    events: <EventsPage {...tools} />,
    server: <ServerPage {...tools} />,
    cluster: <ClusterSettingsPage {...tools} base={sessionBase} />,
    account: <UserSettingsPage {...tools} />,
    settings: <SettingsPage {...tools} />,
  }
  const body =
    route.page === "overview" ? (
      <Overview
        topology={topology}
        nodeBase={nodeBase}
        selectedNode={gatewayId}
        chooseNode={chooseNode}
        revision={revision}
        go={go}
        refresh={tools.refresh}
      />
    ) : nodePages.includes(route.page) && !canOperateNode ? (
      topology.error ? (
        <Notice error={topology.error} retry={tools.refresh} />
      ) : topology.data ? (
        <NoGateway go={() => go("nodes")} />
      ) : (
        <Loading />
      )
    ) : (
      pageComponents[route.page as keyof typeof pageComponents]
    )

  return (
    <>
      <a
        className="sr-only focus:not-sr-only focus:fixed focus:top-2 focus:left-2 focus:z-50 focus:rounded-md focus:bg-background focus:p-3"
        href="#main"
        onClick={(event) => {
          event.preventDefault()
          document.getElementById("main")?.focus()
        }}
      >
        {tr("К содержимому")}
      </a>
      <AppSidebar
        groups={navigation}
        subpages={subpages}
        route={route}
        go={go}
        routers={routers}
        gatewayId={gatewayId}
        switchGateway={switchGateway}
        signOut={signOut}
      />
      <SidebarInset className="min-w-0 in-data-keyboard:pb-0 max-md:pb-17">
        <header className="sticky top-(--edge-top) z-20 flex min-h-14 items-center justify-between gap-2 border-b bg-background px-3 md:px-6">
          <div className="flex min-w-0 items-center gap-2">
            <Hint text={tr("Переключить боковую панель")}>
              <SidebarTrigger aria-label={tr("Переключить боковую панель")} />
            </Hint>
            <Separator
              orientation="vertical"
              className="mx-1 data-[orientation=vertical]:h-4 max-sm:hidden"
            />
            <Breadcrumb aria-label={tr("Навигация")} className="min-w-0">
              <BreadcrumbList className="flex-nowrap">
                <BreadcrumbItem className="hidden min-w-0 sm:flex">
                  <span className="max-w-56 truncate">
                    {gatewayContext
                      ? str(gateway?.name) || tr("Локальный шлюз")
                      : "Netaro"}
                  </span>
                </BreadcrumbItem>
                <BreadcrumbSeparator className="hidden sm:block" />
                <BreadcrumbItem className="min-w-0">
                  <BreadcrumbPage className="wrap-anywhere sm:truncate">
                    {current.name}
                  </BreadcrumbPage>
                </BreadcrumbItem>
              </BreadcrumbList>
            </Breadcrumb>
            {gatewayContext && object(gateway?.runtime).demo === true && (
              <Badge variant="outline">{tr("Деморежим")}</Badge>
            )}
          </div>
          <div className="flex shrink-0 items-center gap-1">
            <Hint text={tr("Обновить данные")}>
              <Button
                variant="ghost"
                size="icon"
                aria-label={tr("Обновить данные")}

                onClick={tools.refresh}
              >
                <RefreshCw />
              </Button>
            </Hint>
            <Button
              variant="outline"
              className="max-sm:size-11 max-sm:p-0"
              onClick={() => setSearchOpen(true)}
              aria-keyshortcuts="Control+k Meta+k"
            >
              <Search data-icon="inline-start" />
              <span className="max-sm:sr-only">{tr("Поиск и действия")}</span>
              <KbdGroup className="hidden sm:inline-flex">
                <Kbd>{navigator.platform.startsWith("Mac") ? "⌘" : "Ctrl"}</Kbd>
                <Kbd>K</Kbd>
              </KbdGroup>
            </Button>
          </div>
        </header>
        <section
          id="main"
          data-page={route.page}
          className="mx-auto w-full max-w-[90rem] min-w-0 px-4 py-4 outline-none data-[page=overview]:flex data-[page=overview]:grow data-[page=overview]:flex-col lg:px-6 lg:py-5"
          tabIndex={-1}
          aria-labelledby="page-title"
        >
          {versions
            .filter((row) => row.latest)
            .map(({ name, latest, url }, index) => (
              <div
                key={index}
                role="status"
                className="mb-3 rounded-lg border bg-muted/50 px-4 py-3 text-sm break-words"
              >
                {routers.length > 1 && <strong>{name} · </strong>}
                {tr("Доступна версия Netaro {0}", latest)}{" "}
                {/^https:\/\/github\.com\/[\w.-]+\/[\w.-]+\/releases\/tag\/[\w.-]+$/.test(
                  url
                ) && (
                  <a
                    className="font-medium underline underline-offset-4"
                    href={url}
                    target="_blank"
                    rel="noopener noreferrer"
                  >
                    {tr("Открыть релиз")}
                  </a>
                )}
              </div>
            ))}
          {(mixedVersions || incompleteVersions) && (
            <div
              role="status"
              className="mb-3 rounded-lg border border-amber-500/50 bg-amber-500/5 px-4 py-3 text-sm break-words"
            >
              <strong>
                {mixedVersions
                  ? tr("Версии шлюзов различаются")
                  : tr("Не все шлюзы сообщили версию")}
              </strong>
              <p>
                {versions
                  .map((row) => row.name + " · " + (row.current || "—"))
                  .join(", ")}
              </p>
              {mixedVersions && (
                <p>
                  {tr(
                    "Выберите Stable на всех шлюзах. В разделе «Обслуживание» обновляйте их поэтапно до одного релиза, проверяя связь после каждого шага."
                  )}
                </p>
              )}
            </div>
          )}

          <div
            className={
              objectPage
                ? "sr-only"
                : "mb-4 flex min-w-0 flex-wrap items-center justify-between gap-2"
            }
          >
            <div className="min-w-0">
              <h1
                id="page-title"
                className="flex items-center gap-2 font-heading text-lg font-semibold tracking-tight lg:text-xl"
              >
                {!objectPage && (
                  <current.icon
                    aria-hidden="true"
                    className="size-5 shrink-0"
                  />
                )}
                {route.page === "overview" ? tr("Обзор сети") : current.name}
              </h1>
            </div>
            {route.page === "overview" && quickActions.length > 0 && (
              <DropdownMenu>
                <DropdownMenuTrigger asChild>
                  <Button>
                    <Plus data-icon="inline-start" />
                    {tr("Добавить")} <ChevronDown data-icon="inline-end" />
                  </Button>
                </DropdownMenuTrigger>
                <DropdownMenuContent align="end" className="w-max max-w-[90vw]">
                  {networkActions.length > 0 && (
                    <DropdownMenuGroup>
                      {networkActions.map((action) => (
                        <DropdownMenuItem
                          key={action.page}
                          onClick={action.act}
                        >
                          <action.icon />
                          {action.label}
                        </DropdownMenuItem>
                      ))}
                    </DropdownMenuGroup>
                  )}
                  {networkActions.length > 0 && gatewayActions.length > 0 && (
                    <DropdownMenuSeparator />
                  )}
                  {gatewayActions.length > 0 && (
                    <DropdownMenuGroup>
                      {gatewayActions.map((action) => (
                        <DropdownMenuItem
                          key={action.page}
                          onClick={action.act}
                        >
                          <action.icon />
                          {action.label}
                          {routers.length > 1 && (
                            <span className="ms-auto max-w-36 truncate text-xs text-muted-foreground">
                              {tools.gatewayName}
                            </span>
                          )}
                        </DropdownMenuItem>
                      ))}
                    </DropdownMenuGroup>
                  )}
                </DropdownMenuContent>
              </DropdownMenu>
            )}
            {primary && (
              <Button onClick={primary.act}>
                <Plus data-icon="inline-start" />
                {primary.label}
              </Button>
            )}
          </div>
          <div
            className="flex min-w-0 grow flex-col gap-4"
            key={
              route.page +
              ":" +
              (nodePages.includes(route.page) ? nodeBase : "")
            }
          >
            {body}
          </div>
        </section>
        <MobileNavigation page={route.page} go={go} />
      </SidebarInset>
      <QuickSearch
        actions={quickActions}
        routers={routers}
        activeNode={gatewayId}
        selectNode={(id) => {
          chooseNode(id)
          go("overview")
          setSearchOpen(false)
        }}
        open={searchOpen}
        onOpenChange={setSearchOpen}
        navigate={(page, id) => {
          go(page, id)
          setSearchOpen(false)
        }}
      />
      {dialog.spec && (
        <EditorDialog
          key={dialog.key}
          spec={dialog.spec}
          close={() =>
            setDialog((current) =>
              current.key === dialog.key ? { key: current.key } : current
            )
          }
        />
      )}
    </>
  )
}

export default function App() {
  const [auth, setAuth] = useState<{
    loading: boolean
    authenticated: boolean
    error?: string
    reconnecting?: boolean
  }>({ loading: true, authenticated: false })
  useEffect(() => {
    let finished = false
    let pending = false
    let timer: number | undefined
    const reconnectDelayMs = 2500
    const bootstrapProbeTimeoutMs = 3500
    const bootstrapRetry = "netaro.console.bootstrap-retry"
    const assetPrefix = document.querySelector<HTMLMetaElement>(
      'meta[name="netaro-assets"]'
    )?.content
    const stop = () => {
      finished = true
      window.clearTimeout(timer)
    }
    const signedOut = () => {
      stop()
      setAuth({
        loading: false,
        authenticated: false,
        error: tr("Сессия истекла. Войдите снова."),
      })
    }
    const connect = async () => {
      if (finished || pending) return
      window.clearTimeout(timer)
      pending = true
      const transport = window.netaroSession
      if (!transport) {
        setAuth({ loading: false, authenticated: false, reconnecting: true })
        try {
          if (
            assetPrefix &&
            document.readyState === "complete" &&
            navigator.onLine &&
            !sessionStorage.getItem(bootstrapRetry)
          ) {
            const response = await fetch(
              assetPrefix + "js/console-session.js",
              { signal: AbortSignal.timeout(bootstrapProbeTimeoutMs) }
            )
            if (!finished && response.ok && !window.netaroSession) {
              sessionStorage.setItem(bootstrapRetry, "1")
              window.location.reload()
              return
            }
          }
        } catch {
          /* The browser may still be offline or restrict session storage. */
        } finally {
          pending = false
        }
        if (!finished) timer = window.setTimeout(connect, reconnectDelayMs)
        return
      }
      try {
        sessionStorage.removeItem(bootstrapRetry)
      } catch {
        /* Optional storage. */
      }
      try {
        const authenticated = await transport.checkSession()
        if (finished) return
        stop()
        setAuth({ loading: false, authenticated })
      } catch (error) {
        if (finished) return
        if (transport.Unavailable && error instanceof transport.Unavailable) {
          stop()
          setAuth({
            loading: false,
            authenticated: false,
            error: tr("Не удалось открыть хранилище ключа браузера."),
          })
          return
        }
        setAuth({ loading: false, authenticated: false, reconnecting: true })
        timer = window.setTimeout(connect, reconnectDelayMs)
      } finally {
        pending = false
      }
    }
    window.addEventListener("netaro-session-expired", signedOut)
    window.addEventListener("online", connect)
    void connect()
    return () => {
      stop()
      window.removeEventListener("netaro-session-expired", signedOut)
      window.removeEventListener("online", connect)
    }
  }, [])
  const signOut = asyncAction(async () => {
    await request("session", sessionBase, { method: "DELETE" })
    window.location.reload()
  })
  return (
    <>
      {auth.loading || auth.reconnecting ? (
        <div className="grid min-h-dvh place-content-center justify-items-center gap-3">
          <NetaroLogo className="w-40" />
          {auth.reconnecting ? (
            <>
              <p role="status" className="text-sm text-muted-foreground">
                {tr("Восстанавливаем связь с Netaro…")}
              </p>
              <Button
                variant="outline"
                onClick={() => window.location.reload()}
              >
                {tr("Перезагрузить страницу")}
              </Button>
            </>
          ) : (
            <Loading />
          )}
        </div>
      ) : auth.authenticated ? (
        <TooltipProvider>
          <SidebarProvider
            className="pt-(--edge-top) pr-(--edge-right) pb-(--edge-bottom) pl-(--edge-left)"
            defaultOpen={
              readPreference("netaro-sidebar")
                ? readPreference("netaro-sidebar") === "expanded"
                : window.innerWidth >= 1080
            }
          >
            <Workspace signOut={signOut} />
          </SidebarProvider>
        </TooltipProvider>
      ) : (
        <SignIn
          status={auth.error}
          done={() => setAuth({ loading: false, authenticated: true })}
        />
      )}
      <Toaster position="bottom-right" richColors />
    </>
  )
}
