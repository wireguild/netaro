export const junk = ["Jc", "Jmin", "Jmax"]
export const padding = ["S1", "S2", "S3", "S4"]
export const headers = ["H1", "H2", "H3", "H4"]
export const signatures = ["I1", "I2", "I3", "I4", "I5"]
export const timing = {
  ContentPaddingAddition: "10-100",
  RekeyAfterTime: "100-120",
  RekeyTimeout: "3-7",
  RejectAfterTime: "150-180",
  KeepaliveTimeout: "5-15",
  MaxHandshakeAttempts: "15-20",
  RandomTrailers: "on",
  DisableCookies: "on",
}
export const templates: Record<string, string> = {
  none: "",
  dns: "<r 2><b 0x010000010000000000000669636c6f756403636f6d0000010001>",
  response:
    "<r 2><b 0x818000010001000000010669636c6f756403636f6d0000010001c00c000100010000><r 2><b 0x000411fd900a00002904d0000000000000>",
  stun: "<b 0x000100002112a442><r 12>",
  quic: "<b 0xc30000000108><r 8><b 0x0800><r 7><b 0x004496><r 1174>",
  sip: "<b 0x4f5054494f4e53207369703a736572766572205349502f322e300d0a43616c6c2d49443a20><rd 12><b 0x0d0a0d0a>",
}
export function awgValues(
  item: Record<string, unknown>,
  status?: Record<string, unknown>
) {
  const raw =
    item.AWGOptions ||
    (status?.Generation === item.Generation && status?.AWGProfile)
  if (item.ImportedAWG && !raw) return null
  const options: Record<string, string> = {}
  if (!item.ImportedAWG) {
    Object.assign(options, {
      Jc: "5",
      Jmin: "10",
      Jmax: "50",
      S1: "12",
      S2: "12",
      S3: "12",
      S4: "12",
      H1: "1",
      H2: "2",
      H3: "3",
      H4: "4",
    })
    if (item.Kind === "awg3.1" || item.Kind === "awg-exit")
      Object.assign(options, timing)
    for (const name of Object.keys(options))
      if (item[name] != null && item[name] !== "")
        options[name] = String(item[name])
  }
  if (raw) {
    try {
      Object.assign(options, JSON.parse(String(raw)))
    } catch {
      return null
    }
  }
  if (item.Kind === "awg1.5") {
    delete options.S3
    delete options.S4
  }
  return options
}

export function signatureSize(raw: string) {
  let size = 0
  let offset = 0
  for (const part of raw.matchAll(
    /<(?:b 0x((?:[a-fA-F0-9]{2})+)|r[cd]? ([1-9][0-9]{0,3})|t)>/g
  )) {
    if (part.index !== offset) return NaN
    offset += part[0].length
    size += part[1] ? part[1].length / 2 : part[2] ? Number(part[2]) : 4
  }
  return offset === raw.length ? size : NaN
}

export function parameterRole(name: string) {
  return headers.includes(name) ||
    padding.includes(name) ||
    name === "HeaderProtectionKey"
    ? "server"
    : "client"
}
export function keepaliveValue(item: Record<string, unknown>) {
  return item.ClientKeepaliveMax
    ? String(item.ClientKeepalive) + "-" + String(item.ClientKeepaliveMax)
    : String(item.ClientKeepalive ?? "")
}

// Generate a form patch only. The gateway owns HeaderProtectionKey and rotates
// it when it applies a confirmed server change.
export function generateAWG(kind: string, current?: Record<string, string>) {
  const patch: Record<string, string | boolean> = {}
  if (!["awg1.5", "awg2.0", "awg3.1", "awg-exit"].includes(kind)) return patch
  const random = (low: number, high: number) =>
    low +
    Math.floor(
      (new DataView(
        crypto.getRandomValues(new Uint32Array(1)).buffer
      ).getUint32(0, true) /
        2 ** 32) *
        (high - low)
    )
  Object.assign(patch, { jc: String(random(4, 7)), jmin: "10", jmax: "50" })
  if (kind === "awg3.1" || kind === "awg-exit") {
    for (const [name, value] of Object.entries(timing)) {
      if (kind === "awg3.1" || current?.[name] !== undefined)
        patch[name.toLowerCase()] = value
    }
    if (kind === "awg-exit") return patch
    padding.forEach((name) => (patch[name.toLowerCase()] = "12"))
    headers.forEach((name, i) => (patch[name.toLowerCase()] = String(i + 1)))
    if (current) patch.rotateheader = true
    return patch
  }

  // Legacy AWG requires distinct padding and distinct handshake packet sizes.
  const sizes = [148, 92, 64]
  const pads: number[] = []
  const packetSizes = new Set<number>()
  const limits = kind === "awg1.5" ? [150, 150] : [150, 150, 64, 20]
  limits.forEach((limit, i) => {
    const start = i < 2 ? 15 : 0
    const size = sizes[i]
    const choices = Array.from(
      { length: limit - start },
      (_, j) => start + j
    ).filter(
      (n) =>
        !pads.includes(n) && (size === undefined || !packetSizes.has(n + size))
    )
    const value = choices[random(0, choices.length)]
    if (value === undefined) throw new RangeError("No valid AWG padding")
    if (size !== undefined) packetSizes.add(value + size)
    pads.push(value)
    patch["s" + (i + 1)] = String(value)
  })
  // Sort distinct endpoints so even adjacent ranges never share a boundary.
  const points = new Set<number>()
  const range = kind === "awg2.0"
  while (points.size < (range ? 8 : 4)) {
    let point = random(5, 2147483647)
    while (points.has(point)) point = point === 2147483646 ? 5 : point + 1
    points.add(point)
  }
  const numbers = [...points]
  if (range) numbers.sort((a, b) => a - b)
  headers.forEach(
    (name, i) =>
      (patch[name.toLowerCase()] = range
        ? numbers[2 * i] + "-" + numbers[2 * i + 1]
        : String(numbers[i]))
  )
  return patch
}
