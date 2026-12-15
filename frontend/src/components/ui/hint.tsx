import type { ComponentProps, ReactElement } from "react"
import { Slot } from "radix-ui"
import { Tooltip, TooltipContent, TooltipTrigger } from "./tooltip"

// Forward focus, pointer events and the ref without replacing the control's
// own data-slot or the pressed state of a ToggleGroupItem.
function Target({
  "data-state": _state,
  "data-slot": _slot,
  ...props
}: ComponentProps<typeof Slot.Root> & {
  "data-state"?: string
  "data-slot"?: string
}) {
  return <Slot.Root {...props} />
}

export function Hint({
  text,
  children,
}: {
  text: string
  children: ReactElement
}) {
  if (!text) return children
  return (
    <Tooltip delayDuration={350}>
      <TooltipTrigger asChild>
        <Target>{children}</Target>
      </TooltipTrigger>
      <TooltipContent
        sideOffset={5}
        collisionPadding={8}
        className="max-w-[min(20rem,calc(100vw-2rem))] wrap-anywhere whitespace-normal"
      >
        {text}
      </TooltipContent>
    </Tooltip>
  )
}
