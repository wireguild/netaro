import {
  Sidebar,
  SidebarContent,
  SidebarFooter,
  SidebarHeader,
  SidebarRail,
} from "@/components/ui/sidebar"
import { NavMain, type NavigationProps } from "./nav-main"
import { NavUser } from "./nav-user"
import { GatewaySwitcher, type GatewaySwitcherProps } from "./gateway-switcher"

export function AppSidebar({
  gateways,
  gatewayId,
  switchGateway,
  signOut,
  ...navigation
}: NavigationProps & GatewaySwitcherProps & { signOut: () => void }) {
  return (
    <Sidebar collapsible="icon">
      <SidebarHeader>
        <GatewaySwitcher
          gateways={gateways}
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
