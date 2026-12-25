import {
  Command,
  CommandDialog,
  CommandInput,
  CommandList,
  CommandEmpty,
  CommandItem,
  CommandGroup,
} from "@/components/ui/command"
import { Laptop, Users, Server, Plus, type LucideIcon } from "lucide-react"
import { searchResources } from "./access-model"
import { routingPolicies } from "./routing-default"
import { type DialogSpec } from "./ui"
import { type Gateway, section, protocolNames } from "./master"
import { ResourceDetails, subpages } from "./master-pages"
import { tr } from "./locale"
import { clusterMode, str } from "./api"
export default function QuickSearch({
  menu,
  nodePages,
  show,
  gateway,
  gateways,
  open,
  onOpenChange,
  navigate,
  actions,
  routers,
  selectNode,
  selectResource,
  activeNode,
}: {
  menu: { id: string; name: string; icon: LucideIcon; description: string }[]
  nodePages: string[]
  actions: { label: string; page: string; act: () => void }[]
  show: (spec: DialogSpec) => void
  gateways: Gateway[]
  gateway?: Gateway
  routers: { id: string; name: string }[]
  activeNode: string
  selectNode: (id: string) => void
  selectResource: (gatewayID: string, id: string) => void
  open: boolean
  onOpenChange: (open: boolean) => void
  navigate: (page: string, id?: string) => void
}) {
  const { only } = routingPolicies(gateway?.Items ?? [])
  const choices = menu.flatMap((item) => [
    { ...item, section: "" },
    ...(subpages[item.id as keyof typeof subpages] ?? []).map((t) => ({
      ...item,
      section: t.id,
      name: item.name + " · " + t.name,
    })),
  ])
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
                showCheck={false}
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
                  showCheck={false}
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
                showCheck={false}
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
          {open && gateway && (
            <CommandGroup heading={tr("Доступ")}>
              {[
                ...new Map(gateway.Accounts.map((a) => [a.User, a])).values(),
              ].map((a) => (
                <CommandItem
                  showCheck={false}
                  key={a.User}
                  value={"user " + a.User}
                  keywords={[a.Name || a.User]}
                  onSelect={() => navigate("users", a.User)}
                >
                  <Users />
                  {a.Name || a.User}
                </CommandItem>
              ))}
              {gateway.Accounts.filter((a) => a.Device).map((a) => (
                <CommandItem
                  showCheck={false}
                  key={a.Device}
                  value={"device " + a.Device}
                  keywords={[a.Name || a.User, gateway.Names?.[a.Device] || ""]}
                  onSelect={() => navigate("devices", a.Device)}
                >
                  <Laptop />
                  {gateway.Names?.[a.Device] || a.Device} · {a.Name || a.User}
                </CommandItem>
              ))}
            </CommandGroup>
          )}
          <CommandGroup heading={tr("Ресурсы")}>
            {searchResources(gateways, gateway?.ID, only).map(
              ({ node, item: r, keywords }) => (
                <CommandItem
                  showCheck={false}
                  key={node.ID + "/" + r.ID}
                  value={"resource " + r.ID}
                  keywords={[...keywords, protocolNames[r.Kind] ?? r.Kind]}
                  onSelect={() => {
                    if (node.ID !== gateway?.ID)
                      return selectResource(node.ID, r.ID)
                    const destination = section(r.Kind)
                    if (destination === "server")
                      return navigate("server", "network/" + r.ID)
                    if (destination === "profiles" || destination === "exits")
                      return navigate(destination, r.ID)
                    onOpenChange(false)
                    show({
                      title: node.Names?.[r.ID] || r.ID,
                      content: <ResourceDetails g={node} item={r} />,
                    })
                  }}
                >
                  {node.Names?.[r.ID] || r.ID} ·{" "}
                  {protocolNames[r.Kind] ?? r.Kind}
                  {r.Kind === "profile" &&
                    gateways.length > 1 &&
                    " · " + node.Name}
                </CommandItem>
              )
            )}
          </CommandGroup>
        </CommandList>
      </Command>
    </CommandDialog>
  )
}
