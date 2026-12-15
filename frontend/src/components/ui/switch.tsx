import type { ComponentProps, ReactNode } from "react"

export function Switch({
  label,
  ...props
}: Omit<ComponentProps<"input">, "type" | "role" | "size"> & {
  label?: ReactNode
}) {
  return (
    <label className="relative inline-flex min-h-11 min-w-0 md:min-h-6 cursor-pointer touch-manipulation items-center gap-2 has-disabled:cursor-not-allowed has-disabled:opacity-60">
      <input
        {...props}
        type="checkbox"
        role="switch"
        className="peer sr-only"
      />
      <span
        aria-hidden="true"
        className="inline-flex h-4 w-8 shrink-0 rounded-full border border-input bg-muted p-px transition-colors peer-checked:border-transparent peer-checked:bg-emerald-700 peer-checked:*:translate-x-4 peer-focus-visible:outline-2 peer-focus-visible:outline-offset-2 peer-focus-visible:outline-ring"
      >
        <span className="size-3 rounded-full bg-white shadow-sm transition-transform motion-reduce:transition-none" />
      </span>
      {label != null && <span className="min-w-0 wrap-anywhere">{label}</span>}
    </label>
  )
}
