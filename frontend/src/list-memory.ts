import { createContext, useContext, useLayoutEffect, useState } from "react"

// Lives only for this signed-in workspace. Never persist form data or files.
export const ListMemory = createContext<Map<string, unknown> | null>(null)

export function useListValue<T>(key: string | undefined, initial: T) {
  const memory = useContext(ListMemory)
  const [value, setValue] = useState<T>(() =>
    key && memory?.has(key) ? (memory.get(key) as T) : initial
  )
  useLayoutEffect(() => {
    if (key) memory?.set(key, value)
  }, [key, value, memory])
  return [value, setValue] as const
}
