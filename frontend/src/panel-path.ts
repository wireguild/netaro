const adminPrefix =
  document.querySelector<HTMLMetaElement>('meta[name="netaro-admin-prefix"]')
    ?.content ?? ""

export function panelPath(path: string) {
  return adminPrefix + path
}
