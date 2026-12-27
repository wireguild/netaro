import { isString } from "./json-values"
import { createContext, useContext, useLayoutEffect, useState } from "react"

// Lives only for this signed-in workspace. Never persist form data or files.
export const ListMemory = createContext<Map<string, unknown> | null>(null)

export function useListValue(key: string | undefined, initial: string) {
  return useStoredListValue(key, initial, isString)
}
export function useStoredListValue<T>(
  key: string | undefined,
  initial: T,
  valid: (value: unknown) => value is T
) {
  const memory = useContext(ListMemory)
  const [value, setValue] = useState<T>(() => {
    const saved = key ? memory?.get(key) : undefined
    return valid(saved) ? saved : initial
  })
  useLayoutEffect(() => {
    if (key) memory?.set(key, value)
  }, [key, value, memory])
  return [value, setValue] as const
}
