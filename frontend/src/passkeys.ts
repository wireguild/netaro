import { creationOptions, requestOptions } from "./passkey-options"
import { isRecord } from "./json-values"
import { post } from "./monitor-api"
import { tr } from "./locale"

export type KeyStatus = {
  Disabled: boolean
  Available: boolean
  Required: boolean
  Keys?: { ID: string; Name: string; Origin: string }[]
}
export async function credential(
  action: "register" | "assert",
  params: Record<string, string>,
  signal?: AbortSignal
) {
  const data: unknown = await (
    await post("passkeys", { action, ...params }, signal)
  ).json()
  if (
    !isRecord(data) ||
    typeof data.Token !== "string" ||
    !isRecord(data.Options)
  )
    throw Error(tr("Сервер вернул ответ в неожиданном формате."))
  const { Token, Options } = data
  const result =
    action === "register"
      ? await navigator.credentials.create({
          publicKey: creationOptions(Options.publicKey),
          ...(signal && { signal }),
        })
      : await navigator.credentials.get({
          publicKey: requestOptions(Options.publicKey),
          ...(signal && { signal }),
        })
  if (!(result instanceof PublicKeyCredential))
    throw Error(tr("Не удалось выполнить операцию"))
  await post(
    "passkeys",
    {
      action: action === "register" ? "save" : "verify",
      token: Token,
      credential: JSON.stringify(result.toJSON()),
    },
    signal
  )
}
