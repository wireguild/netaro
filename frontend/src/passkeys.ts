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
  const { Token, Options } = await (
    await post("passkeys", { action, ...params }, signal)
  ).json()
  const result =
    action === "register"
      ? await navigator.credentials.create({
          publicKey: PublicKeyCredential.parseCreationOptionsFromJSON(
            Options.publicKey
          ),
          signal,
        })
      : await navigator.credentials.get({
          publicKey: PublicKeyCredential.parseRequestOptionsFromJSON(
            Options.publicKey
          ),
          signal,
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
