import { ListMemory } from "./list-memory"
import { lazyView } from "./lazy-view"
import { panelPath } from "./panel-path"
import { post } from "./monitor-api"
import { Enrollment } from "./master-monitor"

import { useCallback, useEffect, useState } from "react"

import {
  Activity,
  Bell,
  Cpu,
  Globe2,
  Layers,
  LayoutGrid,
  Menu,
  Network,
  RefreshCw,
  Search,
  Server,
  Settings,
  Shuffle,
  Users,
  KeyRound,
  Smartphone,
} from "lucide-react"
import { toast } from "sonner"
import { AppSidebar } from "./components/app-sidebar"
import {
  SidebarInset,
  SidebarProvider,
  SidebarTrigger,
  useSidebar,
} from "@/components/ui/sidebar"
import { Button } from "@/components/ui/button"
import {
  Breadcrumb,
  BreadcrumbItem,
  BreadcrumbList,
  BreadcrumbPage,
  BreadcrumbSeparator,
} from "@/components/ui/breadcrumb"
import { Separator } from "@/components/ui/separator"
import { Hint } from "@/components/ui/hint"
import { Kbd, KbdGroup } from "@/components/ui/kbd"
import { tr } from "./locale"
import { readGateways, withRates, type Gateway } from "./master"
import { Loading, Notice, Blank, EditorDialog, type DialogSpec } from "./ui"
import {
  pageActions,
  MasterPages,
  subpages,
  MasterSettings,
} from "./master-pages"

import { settingsTitle } from "./settings-sections"
import { clusterMode, message } from "./api"
import { isDirectoryPage } from "./access-model"

const overviewPage = {
  id: "overview",
  name: tr("Обзор"),
  icon: LayoutGrid,
  description: tr("Сводка по всем шлюзам сети."),
}
const destinations = {
  users: {
    id: "users",
    name: tr("Пользователи"),
    icon: Users,
    description: tr("Пользователи и доступ их устройств."),
  },
  devices: {
    id: "devices",
    name: tr("Устройства"),
    icon: Smartphone,
    description: tr("Пользователь и устройство"),
  },
  profiles: {
    id: "profiles",
    name: tr("Профили"),
    icon: KeyRound,
    description: tr("Устройства и VPN-профили."),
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
    description: tr("Протоколы, адреса и порты шлюза."),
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
  resources: {
    id: "resources",
    name: tr("Ресурсы шлюза"),
    icon: Cpu,
    description: tr(
      "Загрузка процессора, занятая память и время ответа мастера."
    ),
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
    items: [overviewPage, destinations.nodes],
  },
  {
    title: tr("Доступ"),
    items: [destinations.users, destinations.devices, destinations.profiles],
  },
  {
    title: tr("Шлюз"),
    items: [destinations.exits, destinations.routing, destinations.server],
  },
  {
    title: tr("Мониторинг"),
    items: [destinations.traffic, destinations.resources, destinations.events],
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
  "profiles",
  "exits",
  "routing",
  "traffic",
  "resources",
  "events",
  "server",
  "settings",
]
function MobileNavigation({
  page,
  go,
}: {
  page: string
  go: (page: string) => void
}) {
  const { setOpenMobile, openMobile } = useSidebar()
  const items = [overviewPage, destinations.profiles, destinations.traffic]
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

const currentRoute = () =>
  location.hash
    .slice(2)
    .split("/")
    .map((part) => part.replace(/[^\w+-]/g, ""))
const QuickSearch = lazyView(() => import("./quick-search"), null)
function Workspace() {
  const [list, setList] = useState<Gateway[]>()
  const [error, setError] = useState("")
  const [selected, select] = useState(
    () => readPreference("netaro-gateway") ?? ""
  )
  const [memory] = useState(() => new Map<string, unknown>())
  const [dialog, setDialog] = useState<{ id: number; spec: DialogSpec }>()
  const show = useCallback((spec: DialogSpec) => {
    setDialog((previous) => ({ id: (previous?.id ?? 0) + 1, spec }))
  }, [])
  const [searchOpen, setSearchOpen] = useState(false)
  const [[page = "", id = "", row = ""], route] = useState(currentRoute)
  const [revision, reload] = useState(0)
  const refresh = useCallback(() => reload((v) => v + 1), [])
  const { setOpenMobile, state: sidebarState, isMobile } = useSidebar()
  useEffect(() => {
    if (!isMobile) savePreference("netaro-sidebar", sidebarState)
  }, [isMobile, sidebarState])

  const current = menu.find((p) => p.id === page) ?? overviewPage
  const gateway = list?.find((g) => g.ID === selected) ?? list?.[0]
  const gatewayID = gateway?.ID
  const rememberGateway =
    (list?.length ?? 0) > 1 &&
    ["users", "devices", "profiles", "server", "exits", "nodes"].includes(page)
  useEffect(() => {
    if (
      !rememberGateway ||
      !gatewayID ||
      history.state?.netaroGateway === gatewayID
    )
      return
    const [dest, key = "", selectedRow = ""] = currentRoute()
    if (dest !== page || key !== id || selectedRow !== row) return
    history.replaceState({ ...history.state, netaroGateway: gatewayID }, "")
  }, [rememberGateway, gatewayID, page, id, row])
  const gatewayOptions =
    list?.map((g) => ({ id: g.ID, name: g.Name || g.ID })) ?? []
  const directoryPage = isDirectoryPage(current.id, id, gatewayOptions.length)
  function changeSearch(open: boolean) {
    // Removing a focused input can skip focusout. React's selection tracking
    // would then retain the entire results list until another field is focused.
    const active = document.activeElement
    if (
      !open &&
      searchOpen &&
      active instanceof HTMLInputElement &&
      active.hasAttribute("cmdk-input")
    )
      active.blur()
    setSearchOpen(open)
  }
  const go = (dest: string, key = "") => {
    setOpenMobile(false)
    changeSearch(false)
    location.assign("#/" + dest + (key ? "/" + key : ""))
  }
  const quick = gateway
    ? pageActions({ g: gateway, show, refresh, go })
    : undefined
  function switchGateway(value: string, destination?: string, key?: string) {
    savePreference("netaro-gateway", value)
    select(value)
    changeSearch(false)
    if (destination) go(destination, key)
    else if (!directoryPage) go(current.id)
  }
  useEffect(() => {
    const positions = new Map<
      string,
      { top: number; key: string | undefined }
    >()
    let frame = 0
    const change = (event: HashChangeEvent) => {
      const old = new URL(event.oldURL).hash
      const hash = location.hash
      if (/^#\/(users|devices|profiles|nodes|server|exits)(\/|$)/.test(old)) {
        const active = document.activeElement
        positions.set(old, {
          top: window.scrollY,
          key:
            active instanceof HTMLElement
              ? active.dataset.accessKey
              : undefined,
        })
      }
      const restored = history.state?.netaroGateway
      if (typeof restored === "string") {
        select(restored)
        savePreference("netaro-gateway", restored)
      }
      route(currentRoute())
      cancelAnimationFrame(frame)
      const back = positions.get(hash)
      if (!back) {
        window.scrollTo(0, 0)
        return
      }
      let retries = 12
      const restore = () => {
        if (location.hash !== hash) return
        const element = back.key
          ? document.querySelector<HTMLElement>(
              '[data-access-key="' + CSS.escape(back.key) + '"]'
            )
          : null
        if (back.key && !element && retries-- > 0) {
          frame = requestAnimationFrame(restore)
          return
        }
        element?.focus({ preventScroll: true })
        window.scrollTo(0, back.top)
      }
      frame = requestAnimationFrame(restore)
    }
    const key = (e: KeyboardEvent) => {
      if (
        !e.defaultPrevented &&
        (e.metaKey || e.ctrlKey) &&
        e.key.toLowerCase() === "k"
      ) {
        if (document.querySelector('[role="dialog"], [role="alertdialog"]'))
          return
        e.preventDefault()
        setSearchOpen(true)
      }
    }
    window.addEventListener("hashchange", change)
    window.addEventListener("keydown", key)
    return () => {
      cancelAnimationFrame(frame)
      window.removeEventListener("hashchange", change)
      window.removeEventListener("keydown", key)
    }
  }, [])
  useEffect(() => {
    const controller = new AbortController()
    let timer: number
    async function poll() {
      try {
        const data = await readGateways(
          AbortSignal.any([controller.signal, AbortSignal.timeout(15000)])
        )
        if (!controller.signal.aborted) {
          setList((prev) => withRates(data, prev))
          setError("")
        }
      } catch (e) {
        if (!controller.signal.aborted) {
          setError(
            e instanceof TypeError
              ? tr("Нет связи с мастером. Повторяем подключение каждые 5 s.")
              : message(e)
          )
          setList((previous) =>
            previous?.map((g) => ({
              ...g,
              Stale: true,
              AwaitingRevision: false,
              Downloads: {},
            }))
          )
        }
      }
      if (!controller.signal.aborted) timer = window.setTimeout(poll, 5000)
    }
    void poll()
    return () => {
      controller.abort()
      clearTimeout(timer)
    }
  }, [revision])
  const updated = (mode?: "silent") => {
    refresh()
    if (mode !== "silent") toast.success(tr("Мастер принял изменение"))
  }
  return (
    <>
      <a
        className="sr-only focus:not-sr-only"
        href="#main"
        onClick={(e) => {
          e.preventDefault()
          document.getElementById("main")?.focus()
        }}
      >
        {tr("К содержимому")}
      </a>
      <AppSidebar
        groups={navigation}
        signOut={() =>
          void post("security", { action: "logout" })
            .then(() => location.replace(panelPath("/login")))
            .catch(() => toast.error(tr("Не удалось выполнить операцию")))
        }
        subpages={subpages}
        route={{ page: current.id, id }}
        go={go}
        gateways={gatewayOptions}
        gatewayId={gateway?.ID ?? ""}
        switchGateway={switchGateway}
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
                    {gateway && !directoryPage && nodePages.includes(current.id)
                      ? gateway.Name || gateway.ID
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
          </div>
          <div className="flex shrink-0 items-center gap-1">
            <Hint text={tr("Обновить данные")}>
              <Button
                variant="ghost"
                size="icon"
                aria-label={tr("Обновить данные")}
                onClick={refresh}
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
          data-page={current.id}
          className="mx-auto w-full max-w-[90rem] min-w-0 px-4 py-4 outline-none data-[page=overview]:flex data-[page=overview]:grow data-[page=overview]:flex-col lg:px-6 lg:py-5"
          tabIndex={-1}
        >
          {error && (
            <div className="mb-4">
              <Notice error={error} retry={refresh} />
            </div>
          )}
          {gateway && list ? (
            <ListMemory.Provider value={memory}>
              <MasterPages
                disconnected={!!error}
                key={
                  directoryPage
                    ? current.id
                    : [
                        gateway.ID,
                        current.id,
                        current.id === "profiles" || current.id === "exits"
                          ? ""
                          : id,
                      ].join("/")
                }
                page={current.id}
                directoryRow={row}
                title={current.name}
                icon={current.icon}
                id={id}
                g={gateway}
                list={list}
                go={go}
                switchGateway={switchGateway}
                show={show}
                refresh={updated}
              />
            </ListMemory.Provider>
          ) : list &&
            ["settings", "account", "cluster"].includes(current.id) ? (
            <>
              <h1 className="mb-4 flex items-center gap-2 font-heading text-lg font-semibold tracking-tight lg:text-xl">
                <current.icon className="size-5 shrink-0" aria-hidden="true" />
                {current.name}
              </h1>
              <MasterSettings
                page={current.id}
                id={id}
                go={go}
                title={current.name}
                refresh={updated}
                show={show}
              />
            </>
          ) : list ? (
            <>
              <Blank
                title={tr("Подключите первый шлюз")}
                description={tr(
                  "На мастере создайте приглашение командой netaro invite и передайте его агенту через netaro join."
                )}
              />
              <Enrollment show={show} />
            </>
          ) : (
            !error && <Loading />
          )}
        </section>
      </SidebarInset>
      <MobileNavigation page={current.id} go={go} />
      {searchOpen && (
        <QuickSearch
          menu={menu}
          nodePages={nodePages}
          show={show}
          open={searchOpen}
          onOpenChange={changeSearch}
          {...(gateway !== undefined && { gateway })}
          gateways={list ?? []}
          switchGateway={switchGateway}
          selectResource={(gatewayID, id) => {
            savePreference("netaro-gateway", gatewayID)
            select(gatewayID)
            go("profiles", id)
          }}
          navigate={go}
          actions={
            quick ? [...quick.networkActions, ...quick.gatewayActions] : []
          }
        />
      )}
      {dialog && (
        <EditorDialog
          key={dialog.id}
          spec={dialog.spec}
          close={() =>
            setDialog((active) => (active === dialog ? undefined : active))
          }
        />
      )}
    </>
  )
}
export default function App() {
  return (
    <SidebarProvider
      className="pt-(--edge-top) pr-(--edge-right) pb-(--edge-bottom) pl-(--edge-left)"
      defaultOpen={
        readPreference("netaro-sidebar")
          ? readPreference("netaro-sidebar") === "expanded"
          : window.innerWidth >= 1080
      }
    >
      <Workspace />
    </SidebarProvider>
  )
}
