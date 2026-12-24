export function versionNumber(value: string) {
  return value.replace(/^v(?=\d)/, "")
}

export function sameVersion(current: unknown, target: string) {
  return (
    typeof current === "string" &&
    target !== "" &&
    versionNumber(current) === versionNumber(target)
  )
}

export function releaseStep(
  current: unknown,
  latest: string,
  available: unknown
) {
  if (sameVersion(current, latest)) return "installed"
  return available === true ? "install" : "stop"
}

// An existing rollout keeps its original order, even when the roster changes.
export function stagedOrder(ids: string[], first: string, planned?: string[]) {
  const order = planned ?? [first, ...ids.filter((id) => id !== first)]
  if (
    order.length < 2 ||
    new Set(order).size !== order.length ||
    order.some((id) => !id || !ids.includes(id))
  )
    return null
  return order
}

export function newerStable(current: string | undefined, target: string) {
  const stable = /^v?\d+(?:\.\d+){1,4}$/
  if (!stable.test(target)) return false
  if (!current || !stable.test(current)) return true
  const a = versionNumber(current).split(".").map(BigInt)
  const b = versionNumber(target).split(".").map(BigInt)
  for (let i = 0; i < Math.max(a.length, b.length); i++) {
    const left = a[i] ?? BigInt(0)
    const right = b[i] ?? BigInt(0)
    if (left !== right) return left < right
  }
  return false
}
