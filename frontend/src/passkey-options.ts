import { isRecord, isString, isStringList } from "./json-values.ts"
import { tr } from "./locale.ts"

function invalid() {
  return new Error(tr("Сервер вернул ответ в неожиданном формате."))
}

function descriptors(value: unknown) {
  return (
    value === undefined ||
    (Array.isArray(value) &&
      value.every(
        (item: unknown) =>
          isRecord(item) &&
          item.type === "public-key" &&
          isString(item.id) &&
          (item.transports === undefined || isStringList(item.transports))
      ))
  )
}

// Keep browser-specific options intact. The native parsers decode binary fields
// and validate the WebAuthn dictionaries before the credential request.
function challenge(options: Record<string, unknown>) {
  if (
    !isString(options.challenge) ||
    !options.challenge ||
    (options.timeout !== undefined && !Number.isFinite(options.timeout)) ||
    (options.extensions !== undefined && !isRecord(options.extensions)) ||
    (options.hints !== undefined && !isStringList(options.hints))
  )
    throw invalid()
  return options.challenge
}

export function requestOptions(value: unknown) {
  if (
    !isRecord(value) ||
    !descriptors(value.allowCredentials) ||
    (value.rpId !== undefined && !isString(value.rpId)) ||
    (value.userVerification !== undefined && !isString(value.userVerification))
  )
    throw invalid()
  return PublicKeyCredential.parseRequestOptionsFromJSON({
    ...value,
    challenge: challenge(value),
  })
}

export function creationOptions(value: unknown) {
  if (!isRecord(value)) throw invalid()
  const { rp, user, pubKeyCredParams } = value
  if (
    !isRecord(rp) ||
    !isString(rp.name) ||
    (rp.id !== undefined && !isString(rp.id)) ||
    !isRecord(user) ||
    !isString(user.name) ||
    !isString(user.id) ||
    !isString(user.displayName) ||
    !descriptors(value.excludeCredentials) ||
    !Array.isArray(pubKeyCredParams) ||
    (value.authenticatorSelection !== undefined &&
      !isRecord(value.authenticatorSelection)) ||
    (value.attestation !== undefined && !isString(value.attestation))
  )
    throw invalid()
  const params = pubKeyCredParams.map(
    (item: unknown): PublicKeyCredentialParameters => {
      if (
        !isRecord(item) ||
        item.type !== "public-key" ||
        typeof item.alg !== "number" ||
        !Number.isInteger(item.alg)
      )
        throw invalid()
      return { type: item.type, alg: item.alg }
    }
  )
  return PublicKeyCredential.parseCreationOptionsFromJSON({
    ...value,
    challenge: challenge(value),
    rp: { ...rp, name: rp.name },
    user: {
      ...user,
      id: user.id,
      name: user.name,
      displayName: user.displayName,
    },
    pubKeyCredParams: params,
  })
}
