// Optional end-to-end smoke with a real account. Needs a freecode
// credential JSON (CPA auth file or desktop session blob).
//   FREECODE_CRED_FILE=/path/to/cred.json node smoke.mjs
import { readFile } from "node:fs/promises"
import { chatFetch, fundedModels, usage, machineIdentity } from "./freecode.mjs"

const file = process.env.FREECODE_CRED_FILE
if (!file) {
  console.error("set FREECODE_CRED_FILE to a freecode credential JSON")
  process.exit(1)
}
const cred = JSON.parse(await readFile(file, "utf8"))
const account = {
  id: "smoke",
  refresh_token: cred.refresh_token,
  dpop_private_jwk: cred.dpop_private_jwk,
  installation_id: cred.installation_id,
  email: cred.email,
}
const ident = await machineIdentity(account.installation_id)
console.log("=== models ===")
const models = await fundedModels(account)
console.log(models ? Object.keys(models).join(", ") : "(fallback static)")
console.log("=== chat (stream) ===")
const fetchFn = chatFetch(account, ident)
const res = await fetchFn(new Request("https://api.freecode.sh/chat/completions", {
  method: "POST",
  headers: { "content-type": "application/json" },
  body: JSON.stringify({ model: "freecode/free", max_tokens: 100, stream: true, messages: [{ role: "user", content: "2+2=?" }] }),
}))
console.log("HTTP", res.status)
console.log((await res.text()).slice(0, 600))
