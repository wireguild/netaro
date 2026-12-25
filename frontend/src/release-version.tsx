import { Badge } from "@/components/ui/badge"
import { releaseLabel } from "./update-version"

export function ReleaseVersion({
  tag,
  latest,
  prerelease,
}: {
  tag?: string
  latest?: string
  prerelease?: boolean
}) {
  if (!tag) return <>—</>
  const label = releaseLabel(tag, latest, prerelease)
  return (
    <span className="inline-flex max-w-full flex-wrap items-center gap-1.5 align-middle">
      <span className="wrap-anywhere">{tag}</span>
      {label && (
        <Badge
          variant="outline"
          className={
            label === "Latest"
              ? "border-success/30 bg-success/10 text-success"
              : "border-warning/30 bg-warning/10 text-warning"
          }
        >
          {label}
        </Badge>
      )}
    </span>
  )
}
