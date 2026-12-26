import { ChevronsUpDown, Server } from "lucide-react"
import { NetaroIcon, NetaroLogo } from "@/components/netaro"
import {
  DropdownMenu,
  DropdownMenuContent,
  DropdownMenuLabel,
  DropdownMenuRadioGroup,
  DropdownMenuRadioItem,
  DropdownMenuTrigger,
} from "@/components/ui/dropdown-menu"
import {
  SidebarMenu,
  SidebarMenuButton,
  SidebarMenuItem,
  useSidebar,
} from "@/components/ui/sidebar"
import { clusterMode, str, type RecordData } from "../api"
import { tr } from "../locale"

export type GatewayProps = {
  routers: RecordData[]
  gatewayId: string
  switchGateway: (id: string) => void
}

export function TeamSwitcher({
  routers,
  gatewayId,
  switchGateway,
}: GatewayProps) {
  const { isMobile, setOpenMobile, state } = useSidebar()
  const iconsOnly = !isMobile && state === "collapsed"
  const canSwitch = clusterMode && routers.length > 1
  const gateway = routers.find((row) => row.id === gatewayId)
  const name = str(gateway?.name) || gatewayId || tr("Сеть")
  const content = iconsOnly ? (
    <NetaroIcon className="size-8! rounded-lg" />
  ) : (
    <div className="grid min-w-0 flex-1 text-left leading-tight">
      <span className="truncate text-sm font-medium">
        <NetaroLogo className="h-[0.8em]! w-auto! max-w-full" />
      </span>
      {canSwitch && <span className="truncate text-xs">{name}</span>}
    </div>
  )
  return (
    <SidebarMenu>
      <SidebarMenuItem>
        {canSwitch ? (
          <DropdownMenu>
            <DropdownMenuTrigger asChild>
              <SidebarMenuButton
                size="lg"
                tooltip={name}
                aria-label={
                  iconsOnly ? tr("Выберите шлюз") + " · " + name : undefined
                }
                className="group-data-[collapsible=icon]:justify-center data-open:bg-sidebar-accent"
              >
                <span className="sr-only">{tr("Выберите шлюз")}</span>
                {content}
                <ChevronsUpDown className="ms-auto group-data-[collapsible=icon]:hidden" />
              </SidebarMenuButton>
            </DropdownMenuTrigger>
            <DropdownMenuContent
              side={isMobile ? "bottom" : "right"}
              align="start"
              sideOffset={4}
              className="min-w-52"
            >
              <DropdownMenuLabel>{tr("Шлюзы")}</DropdownMenuLabel>
              <DropdownMenuRadioGroup
                value={gatewayId}
                onValueChange={(id) => {
                  if (id !== gatewayId) switchGateway(id)
                  setOpenMobile(false)
                }}
              >
                {routers.map((row) => (
                  <DropdownMenuRadioItem key={str(row.id)} value={str(row.id)}>
                    <Server />
                    <span className="max-w-56 truncate">
                      {str(row.name) || str(row.id)}
                    </span>
                  </DropdownMenuRadioItem>
                ))}
              </DropdownMenuRadioGroup>
            </DropdownMenuContent>
          </DropdownMenu>
        ) : (
          <SidebarMenuButton
            asChild
            size="lg"
            className="group-data-[collapsible=icon]:justify-center"
          >
            <a
              href="#/overview"
              onClick={() => setOpenMobile(false)}
              aria-label={iconsOnly ? tr("Netaro, обзор") : undefined}
            >
              {content}
            </a>
          </SidebarMenuButton>
        )}
      </SidebarMenuItem>
    </SidebarMenu>
  )
}
