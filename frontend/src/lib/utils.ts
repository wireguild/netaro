import type { CSSProperties } from "react"
export { cn } from "cn"

export function cssVars(
  style: CSSProperties & { [key: `--${string}`]: string | number | undefined }
): CSSProperties {
  return style
}
