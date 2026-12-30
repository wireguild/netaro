import { useState } from "react"
import { Check, ChevronDown } from "lucide-react"
import { Button } from "@/components/ui/button"
import {
  DropdownMenu,
  DropdownMenuContent,
  DropdownMenuItem,
  DropdownMenuTrigger,
} from "@/components/ui/dropdown-menu"
import { tr } from "./locale"
import type { RecordData } from "./api"
import type { DialogSpec } from "./ui"

export const amneziaDNS = "172.29.172.254"
const providers = [
  {
    name: "Amnezia DNS",
    note: tr("На выходе AmneziaWG или WireGuard · UDP и TCP"),
    dns: amneziaDNS,
    dnsfallback: "",
    dot: "",
    doh: "",
  },
  {
    name: "Cloudflare",
    note: tr("Без фильтрации"),
    dns: "1.1.1.1",
    dnsfallback: "1.0.0.1",
    dot: "one.one.one.one",
    doh: "cloudflare-dns.com",
  },
  {
    name: "Google Public DNS",
    note: tr("Общедоступный DNS"),
    dns: "8.8.8.8",
    dnsfallback: "8.8.4.4",
    dot: "dns.google",
    doh: "dns.google",
  },
  {
    name: "Quad9",
    note: tr("Блокирует вредоносные домены"),
    dns: "9.9.9.9",
    dnsfallback: "149.112.112.112",
    dot: "dns.quad9.net",
    doh: "dns.quad9.net",
  },
  {
    name: "AdGuard DNS",
    note: tr("Блокирует рекламу и трекеры"),
    dns: "94.140.14.14",
    dnsfallback: "94.140.15.15",
    dot: "dns.adguard-dns.com",
    doh: "dns.adguard-dns.com",
  },
  {
    name: tr("Яндекс DNS"),
    note: tr("Базовый · только UDP и TCP"),
    dns: "77.88.8.8",
    dnsfallback: "77.88.8.1",
    dot: "",
    doh: "",
  },
]
type Provider = (typeof providers)[number]
const keys = [
  "dns",
  "dnsfallback",
  "fallback",
  "dnstlsname",
  "dnsfallbacktlsname",
]

function tlsFields(provider: Provider, transport: unknown) {
  const name =
    transport === "dot" ? provider.dot : transport === "doh" ? provider.doh : ""
  return { dnstlsname: name, dnsfallbacktlsname: name }
}
function selected(values: RecordData) {
  return providers.find((p) => p.dns === values.preset)
}

export function plainDnsOnly(values: RecordData) {
  return (
    selected(values)?.dot === "" || String(values.dns).trim() === amneziaDNS
  )
}

type Action = NonNullable<DialogSpec["sectionAction"]>
function DNSPresets({ values, update, busy }: Parameters<Action["render"]>[0]) {
  const [before, save] = useState<RecordData>()
  const active = selected(values)
  const secure = values.transport === "dot" || values.transport === "doh"
  function apply(provider: Provider) {
    save(
      Object.fromEntries(
        [...keys, "preset", "presetPrimary", "presetFallback"].map((key) => [
          key,
          values[key],
        ])
      )
    )
    update({
      preset: provider.dns,
      presetPrimary: true,
      presetFallback: !!provider.dnsfallback,
      dns: provider.dns,
      dnsfallback: provider.dnsfallback,
      fallback: !!provider.dnsfallback,
      ...tlsFields(provider, values.transport),
    })
  }
  function undo() {
    if (!before) return
    const prior = selected(before)
    update({
      ...before,
      ...(prior && tlsFields(prior, values.transport)),
    })
    save(undefined)
  }
  return (
    <>
      <DropdownMenu>
        <DropdownMenuTrigger asChild>
          <Button
            type="button"
            disabled={busy}
            variant="outline"
            className="ms-auto border-primary/40 bg-primary/5 text-primary"
          >
            {tr("Популярные DNS")} <ChevronDown aria-hidden="true" />
          </Button>
        </DropdownMenuTrigger>
        <DropdownMenuContent
          align="end"
          collisionPadding={12}
          className="w-[26rem] max-w-[calc(100vw-1.5rem)]"
        >
          <p className="px-2 py-2 text-xs text-muted-foreground">
            {tr("Заменить основной и резервный DNS")}
          </p>
          {providers
            .filter((p) => p.dns !== amneziaDNS || "dnsexit" in values)
            .map((p) => (
              <DropdownMenuItem
                key={p.dns}
                data-dns={p.dns}
                textValue={p.name}
                disabled={busy || (secure && !p.dot)}
                onSelect={() => apply(p)}
                className="cursor-pointer justify-between rounded-none border-t py-2.5 text-sm"
              >
                <span className="min-w-0 font-semibold">
                  {p.name}
                  <span className="mt-0.5 block text-xs font-normal text-muted-foreground">
                    {p.note}
                  </span>
                </span>
                <span className="shrink-0 text-right font-mono text-xs leading-5">
                  {p.dns}
                  <span className="block text-muted-foreground">
                    {p.dnsfallback}
                  </span>
                </span>
              </DropdownMenuItem>
            ))}
        </DropdownMenuContent>
      </DropdownMenu>
      {active && (
        <span className="flex w-full items-center gap-1 text-sm font-medium tracking-normal normal-case">
          <Check aria-hidden="true" />
          <span role="status">
            {active.name} · {active.dot ? tr("Адреса заполнены") : active.note}
          </span>
          {before && (
            <Button
              type="button"
              disabled={busy || (secure && plainDnsOnly(before))}
              variant="link"
              className="ms-auto"
              onClick={undo}
            >
              {tr("Отменить")}
            </Button>
          )}
        </span>
      )}
    </>
  )
}

export function dnsPresets(section: string): Action {
  return {
    section,
    keys,
    render: (props) => <DNSPresets {...props} />,
    change(values, key, value) {
      const provider = selected(values)
      if (key === "transport" && provider)
        return { ...values, transport: value, ...tlsFields(provider, value) }
      if (key === "fallback" || !keys.includes(key))
        return { ...values, [key]: value }
      // Editing one server leaves the other server's preset name in place.
      const primary = key === "dns" || key === "dnstlsname"
      return {
        ...values,
        [key]: value,
        preset: undefined,
        [primary ? "presetPrimary" : "presetFallback"]: false,
        ...(key === "dns" && !!values.presetPrimary && { dnstlsname: "" }),
        ...(key === "dnsfallback" &&
          !!values.presetFallback && { dnsfallbacktlsname: "" }),
      }
    },
  }
}
