"use strict";

// WebAuthn step-up for signed requests from the React console.
async function passkeyAssertion(options, confirmation) {
  if (confirmation && !window.confirm(confirmation)) throw new Error("Подтверждение отменено.");
  if (!globalThis.isSecureContext || !globalThis.PublicKeyCredential?.parseRequestOptionsFromJSON) {
    throw new Error("Для ключей доступа нужен современный браузер и защищённое соединение.");
  }
  const publicKey = PublicKeyCredential.parseRequestOptionsFromJSON(options.options.publicKey);
  const credential = await navigator.credentials.get({ publicKey });
  if (!credential) throw new Error("Подтверждение отменено.");
  const assertion = credential.toJSON();
  const bytes = new TextEncoder().encode(JSON.stringify(assertion));
  const encoded = btoa(String.fromCharCode(...bytes)).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
  return options.id + "." + encoded;
}
