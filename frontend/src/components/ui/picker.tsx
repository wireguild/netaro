import type { ComponentProps, ReactNode } from "react"
import { cn } from "cn"
import {
  Select,
  SelectContent,
  SelectGroup,
  SelectItem,
  SelectTrigger,
  SelectValue,
} from "./select"

type PickerProps = Omit<
  ComponentProps<typeof SelectTrigger>,
  "value" | "onChange" | "defaultValue"
> & {
  value: string | number
  onValueChange: (value: string) => void
  required?: boolean
  triggerValue?: ReactNode
}

// Radix reserves "" for clearing. Filters use it as an actual option.
function encode(value: string | number) {
  return ":" + value
}

export function Picker({
  value,
  onValueChange,
  disabled,
  required,
  name,
  className,
  children,
  triggerValue,
  ...trigger
}: PickerProps) {
  return (
    <>
      <Select
        disabled={disabled}
        value={encode(value)}
        onValueChange={(next) => {
          if (next && next !== encode(value)) onValueChange(next.slice(1))
        }}
      >
        <SelectTrigger
          {...trigger}
          name={name}
          value={value}
          aria-required={required}
          className={cn("max-w-full min-w-0", className)}
        >
          <SelectValue>{triggerValue}</SelectValue>
        </SelectTrigger>
        <SelectContent
          position="popper"
          align="start"
          collisionPadding={8}
          className="max-h-[min(19rem,var(--radix-select-content-available-height))] max-w-[calc(100vw-1rem)]"
        >
          <SelectGroup>{children}</SelectGroup>
        </SelectContent>
      </Select>
      {name && (
        <input type="hidden" name={name} value={value} disabled={disabled} />
      )}
    </>
  )
}

export function PickerOption({
  value,
  ...props
}: Omit<ComponentProps<typeof SelectItem>, "value"> & {
  value: string | number
}) {
  return (
    <SelectItem
      {...props}
      className="min-h-11 md:min-h-8 pr-8 wrap-anywhere whitespace-normal"
      data-value={value}
      value={encode(value)}
    />
  )
}
