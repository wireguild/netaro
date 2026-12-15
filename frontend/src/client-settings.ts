import type { RecordData } from "./api"

export function clientSettingsPatch(
  values: RecordData,
  expiryDay: string,
  originalEnabled: unknown
) {
  const { name, host, enabled, note, expires, ...submittedLimits } = values
  if (expires !== expiryDay) {
    submittedLimits.expires = expires
      ? Math.floor(new Date(String(expires) + "T23:59:59").getTime() / 1000)
      : null
  }
  return {
    name,
    host,
    // An explicit switch change overrides automatic quota/expiry suspension.
    ...(enabled === originalEnabled ? {} : { enabled }),
    policy: { note },
    limits: submittedLimits,
  }
}
