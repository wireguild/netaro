import { coreMessages } from "./core-messages.ts"
import { networkMessages } from "./network-messages.ts"
import { adminMessages } from "./admin-messages.ts"
import { serverMessages } from "./server-messages.ts"

type Dictionary = Record<string, [string, string]>
export const messages: Dictionary = Object.assign(
  Object.create(null),
  networkMessages,
  adminMessages,
  coreMessages
)
export const errors: Dictionary = Object.assign(
  Object.create(null),
  serverMessages
)
