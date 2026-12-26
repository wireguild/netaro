import { useState } from "react"
import { Popover } from "radix-ui"
import { Check, ChevronsUpDown } from "lucide-react"
import { Button } from "@/components/ui/button"
import {
  Command,
  CommandInput,
  CommandList,
  CommandEmpty,
  CommandItem,
  CommandGroup,
} from "@/components/ui/command"
import type { Gateway, Item } from "./master"
import { tr } from "./locale"

export function TrafficSourcePicker({
  gateway: g,
  items,
  item,
  onChange,
}: {
  gateway: Gateway
  items: Item[]
  item: Item
  onChange: (id: string) => void
}) {
  const [open, setOpen] = useState(false)
  const [query, setQuery] = useState("")
  const accounts = new Map(g.Accounts.map((a) => [a.Device, a]))
  const label = (i: Item) => g.Names?.[i.ID] || i.ID
  function detail(i: Item) {
    if (i.Kind !== "profile")
      return [i.Endpoint || i.Address, i.Port || null]
        .filter(Boolean)
        .join(" · ")
    const a = accounts.get(i.Device)
    return [a?.Name || a?.User || i.Owner, g.Names?.[i.Device] || i.Device]
      .filter(Boolean)
      .join(" · ")
  }
  const terms = query.toLowerCase().trim().split(/\s+/)
  const matches = open
    ? items.filter((i) => {
        const text = [
          label(i),
          detail(i),
          i.Address,
          i.Address6,
          i.Endpoint,
          i.ID,
          i.Owner,
          i.Device,
          accounts.get(i.Device)?.User,
        ]
          .join(" ")
          .toLowerCase()
        return terms.every((term) => text.includes(term))
      })
    : []
  return (
    <Popover.Root
      open={open}
      onOpenChange={(v) => {
        setOpen(v)
        setQuery("")
      }}
    >
      <Popover.Trigger asChild>
        <Button
          variant="outline"
          aria-label={tr("Ресурс") + " · " + label(item)}
          className="w-full min-w-0 justify-between sm:w-[400px]"
        >
          <span className="truncate">
            {label(item)}
            {detail(item) && (
              <span className="font-normal text-muted-foreground">
                {" "}
                · {detail(item)}
              </span>
            )}
          </span>
          <ChevronsUpDown className="opacity-60" />
        </Button>
      </Popover.Trigger>
      <Popover.Portal>
        <Popover.Content
          align="start"
          sideOffset={6}
          collisionPadding={12}
          className="z-50 w-[var(--radix-popover-trigger-width)] rounded-xl border bg-popover shadow-xl"
        >
          <Command
            shouldFilter={false}
            label={tr("Ресурс")}
            className="max-h-[var(--radix-popover-content-available-height)]"
          >
            <CommandInput
              placeholder={tr("Поиск…")}
              value={query}
              onValueChange={setQuery}
            />
            <CommandList>
              <CommandEmpty>{tr("Ничего не найдено")}</CommandEmpty>
              <CommandGroup heading={matches.length + " / " + items.length}>
                {matches.map((i) => (
                  <CommandItem
                    key={i.ID}
                    value={i.ID}
                    showCheck={false}
                    onSelect={() => {
                      onChange(i.ID)
                      setOpen(false)
                      setQuery("")
                    }}
                  >
                    <div className="min-w-0 flex-1">
                      <div className="truncate font-medium">{label(i)}</div>
                      <div className="truncate text-xs text-muted-foreground">
                        {detail(i)}
                      </div>
                    </div>
                    {i.Kind === "profile" && (
                      <span className="max-w-1/3 truncate font-mono text-xs text-muted-foreground">
                        {i.Address}
                      </span>
                    )}
                    <Check className={i.ID === item.ID ? "" : "invisible"} />
                  </CommandItem>
                ))}
              </CommandGroup>
            </CommandList>
          </Command>
        </Popover.Content>
      </Popover.Portal>
    </Popover.Root>
  )
}
