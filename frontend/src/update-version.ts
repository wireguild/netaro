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
