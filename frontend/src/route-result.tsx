import { Ban, Globe2, Server } from "lucide-react"
import { tr } from "./locale"
import { Button } from "@/components/ui/button"
import { traceReason, type traceGroups } from "./route-trace"

export function RouteResult({
  groups,
  name,
  configureIPv6,
}: {
  groups: ReturnType<typeof traceGroups>
  name: (id: string) => string
  configureIPv6: (id: string) => void
}) {
  return (
    <div role="status" className="space-y-3">
      {groups.map(({ exit, addresses, reason, target }) => {
        const denied = exit === "deny"
        const Icon = denied ? Ban : exit === "direct" ? Globe2 : Server
        const label = denied
          ? tr("Заблокировано")
          : exit === "direct"
            ? tr("Напрямую")
            : name(exit)
        const detail = traceReason(reason, target ? name(target) : "")
        return (
          <section
            key={JSON.stringify([exit, reason, target])}
            className="overflow-hidden rounded-lg border"
          >
            <div className="flex flex-wrap items-center gap-x-2 gap-y-1 bg-muted/40 px-3 py-2">
              <Icon
                aria-hidden
                className={denied ? "size-4 text-destructive" : "size-4"}
              />
              <h3 className="text-sm font-semibold [overflow-wrap:anywhere]">
                {label}
              </h3>
              <span className="ml-auto text-xs text-muted-foreground">
                {tr("IP-адреса")} · {addresses.length}
              </span>
            </div>
            {detail && (
              <div className="flex flex-wrap items-center gap-x-3 border-t px-3 py-2 text-xs">
                <span className="[overflow-wrap:anywhere]">{detail}</span>
                {reason === "no_ipv6" && target && (
                  <Button
                    type="button"
                    variant="link"
                    className="h-auto p-0 text-xs"
                    onClick={() => configureIPv6(target)}
                  >
                    {tr("Настроить IPv6")}
                  </Button>
                )}
              </div>
            )}
            <ul className="divide-y border-t">
              {addresses.map(({ ip, rule }) => (
                <li
                  key={ip}
                  className="grid gap-1 px-3 py-2 text-xs sm:grid-cols-2 sm:gap-4"
                >
                  <div className="flex items-baseline gap-2">
                    <span className="text-muted-foreground">
                      {ip.includes(":") ? "IPv6" : "IPv4"}
                    </span>
                    <code className="[overflow-wrap:anywhere]">{ip}</code>
                  </div>
                  <div className="flex items-baseline gap-2">
                    <span className="text-muted-foreground">
                      {tr("Правило")}
                    </span>
                    {rule ? (
                      <code className="[overflow-wrap:anywhere]">{rule}</code>
                    ) : (
                      tr("По умолчанию")
                    )}
                  </div>
                </li>
              ))}
            </ul>
          </section>
        )
      })}
    </div>
  )
}
