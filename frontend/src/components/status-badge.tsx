import {
  CheckCircle2,
  Circle,
  CircleAlert,
  Clock,
  Info,
  TriangleAlert,
} from "lucide-react"
import { Badge } from "@/components/ui/badge"
import { Spinner } from "@/components/ui/spinner"

const styles = {
  good: [CheckCircle2, "secondary", "bg-success/10 text-success"],
  warn: [TriangleAlert, "secondary", "bg-warning/10 text-warning"],
  bad: [CircleAlert, "destructive", ""],
  info: [Info, "secondary", "bg-info/10 text-info"],
  neutral: [Circle, "outline", ""],
  queued: [Clock, "secondary", "bg-warning/10 text-warning"],
  busy: [
    Spinner,
    "secondary",
    "bg-info/10 text-info motion-reduce:[&>svg]:animate-none",
  ],
} as const

export type StatusTone = keyof typeof styles

export function StatusBadge({
  tone,
  children,
  role,
}: {
  tone: StatusTone
  children: React.ReactNode
  role?: "status"
}) {
  const [Icon, variant, color] = styles[tone]
  return (
    <Badge
      role={role}
      variant={variant}
      className={`h-auto min-h-5 max-w-full wrap-anywhere whitespace-normal ${color}`}
    >
      <Icon aria-hidden="true" data-icon="inline-start" />
      {children}
    </Badge>
  )
}
