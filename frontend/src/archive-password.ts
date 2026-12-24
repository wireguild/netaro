export function validArchivePassword(password: string) {
  return (
    Array.from(password).length >= 12 &&
    new TextEncoder().encode(password).length <= 1024
  )
}
