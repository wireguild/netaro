import { Fragment, useState, type MouseEvent } from "react"
import { ChevronRight, type LucideIcon } from "lucide-react"
import {
  Collapsible,
  CollapsibleContent,
  CollapsibleTrigger,
} from "@/components/ui/collapsible"
import {
  SidebarSeparator,
  SidebarGroup,
  SidebarGroupLabel,
  SidebarMenu,
  SidebarMenuAction,
  SidebarMenuButton,
  SidebarMenuItem,
  SidebarMenuSub,
  SidebarMenuSubButton,
  SidebarMenuSubItem,
} from "@/components/ui/sidebar"
import { tr } from "../locale"

type Section = { id: string; name: string }
export type NavigationProps = {
  groups: { title: string; items: (Section & { icon: LucideIcon })[] }[]
  subpages: Record<string, Section[]>
  route: { page: string; id: string }
  go: (page: string, id?: string) => void
}

export function NavMain({ groups, subpages, route, go }: NavigationProps) {
  const [expanded, setExpanded] = useState("")
  const [page, setPage] = useState(route.page)
  if (page !== route.page) {
    setPage(route.page)
    if (expanded !== route.page) setExpanded("")
  }

  function follow(page: string, id = "") {
    return (event: MouseEvent<HTMLAnchorElement>) => {
      if (event.metaKey || event.ctrlKey || event.shiftKey || event.altKey)
        return
      event.preventDefault()
      go(page, id)
    }
  }
  return (
    <nav aria-label={tr("Разделы панели")}>
      {groups.map((group, index) => (
        <Fragment key={group.title}>
          {index > 0 && (
            <SidebarSeparator className="hidden group-data-[collapsible=icon]:block data-horizontal:w-auto" />
          )}
          <SidebarGroup>
            <SidebarGroupLabel>{group.title}</SidebarGroupLabel>
            <SidebarMenu>
              {group.items.map((item) => {
                const active = route.page === item.id
                const children = subpages[item.id]
                const link = (
                  <SidebarMenuButton
                    asChild
                    tooltip={item.name}
                    isActive={active}
                  >
                    <a
                      href={"#/" + item.id}
                      aria-current={active ? "page" : undefined}
                      aria-label={item.name}
                      onClick={follow(item.id)}
                    >
                      <item.icon />
                      <span>{item.name}</span>
                    </a>
                  </SidebarMenuButton>
                )
                if (!children)
                  return <SidebarMenuItem key={item.id}>{link}</SidebarMenuItem>
                return (
                  <Collapsible
                    key={item.id}
                    asChild
                    open={expanded === item.id}
                    onOpenChange={(open) => setExpanded(open ? item.id : "")}
                    className="group/collapsible"
                  >
                    <SidebarMenuItem>
                      {link}
                      <CollapsibleTrigger asChild>
                        <SidebarMenuAction
                          aria-label={tr("Разделы: {0}", item.name)}
                          className="top-1 size-6"
                        >
                          <ChevronRight className="transition-transform group-data-[state=open]/collapsible:rotate-90 motion-reduce:transition-none" />
                        </SidebarMenuAction>
                      </CollapsibleTrigger>
                      <CollapsibleContent>
                        <SidebarMenuSub className="mr-0 pr-0 pl-1.5">
                          {children.map((section) => {
                            const current =
                              active && route.id.split("/")[0] === section.id
                            return (
                              <SidebarMenuSubItem key={section.id}>
                                <SidebarMenuSubButton
                                  asChild
                                  className="h-auto min-h-7 py-1"
                                  isActive={current}
                                >
                                  <a
                                    href={"#/" + item.id + "/" + section.id}
                                    onClick={follow(item.id, section.id)}
                                    aria-current={current ? "page" : undefined}
                                  >
                                    <span className="whitespace-normal">
                                      {section.name}
                                    </span>
                                  </a>
                                </SidebarMenuSubButton>
                              </SidebarMenuSubItem>
                            )
                          })}
                        </SidebarMenuSub>
                      </CollapsibleContent>
                    </SidebarMenuItem>
                  </Collapsible>
                )
              })}
            </SidebarMenu>
          </SidebarGroup>
        </Fragment>
      ))}
    </nav>
  )
}
