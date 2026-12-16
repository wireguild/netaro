export function sameVersion(current: unknown, target: string) {
  return (
    typeof current === "string" &&
    target !== "" &&
    current.replace(/^v(?=\d)/, "") === target.replace(/^v(?=\d)/, "")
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
