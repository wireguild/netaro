import {
  Sidebar,
  SidebarContent,
  SidebarFooter,
  SidebarHeader,
  SidebarRail,
} from "@/components/ui/sidebar"
import { NavMain, type NavigationProps } from "./nav-main"
import { NavUser } from "./nav-user"
import { TeamSwitcher, type GatewayProps } from "./team-switcher"

export function AppSidebar({
  routers,
  gatewayId,
  switchGateway,
  signOut,
  ...navigation
}: NavigationProps & GatewayProps & { signOut: () => void }) {
  return (
    <Sidebar collapsible="icon">
      <SidebarHeader>
        <TeamSwitcher
          routers={routers}
          gatewayId={gatewayId}
          switchGateway={switchGateway}
        />
      </SidebarHeader>
      <SidebarContent>
        <NavMain {...navigation} />
      </SidebarContent>
      <SidebarFooter>
        <NavUser
          active={navigation.route.page === "account"}
          settings={() => navigation.go("account")}
          signOut={signOut}
        />
      </SidebarFooter>
      <SidebarRail />
    </Sidebar>
  )
}
