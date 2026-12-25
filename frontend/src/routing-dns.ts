import type { List } from "./routing-default"

export function normalizeDestination(address: string) {
  let value = address.trim()
  if (/^([0-9]{1,3}\.){3}[0-9]{1,3}$/.test(value)) value += "/32"
  else if (/^[a-f0-9:]+$/i.test(value) && value.includes(":")) value += "/128"
  return value
}

export function isDomainTarget(value: string) {
  return !!value && (!value.includes("/") || value.startsWith("regexp:"))
}

// A filtered or statically expanded list may contain only networks.
// Let the server check the actual published entries in those cases.
export function needsListDNS(
  selected: List[],
  sources?: (List & { NetworksOnly?: boolean })[]
) {
  return selected.some(
    (l) =>
      !l.Static &&
      !l.Filter &&
      sources?.some(
        (source) =>
          source.ID === l.ID &&
          source.Updated === l.Updated &&
          source.NetworksOnly === false
      )
  )
}
