// freecode provider for OpenCode / magpie (unofficial).
//
// Protocol notes (verified against the official desktop client 2026-12-28/30):
//   - OAuth: refresh_token grant with DPoP (P-256, ES256); the token request
//     carries resource=https://api.freecode.sh. client_id is freecode-cli.
//   - Inference: POST https://api.freecode.sh/api/workspace/inference/v1/messages
//     with the bundled engine's UA (opencode/latest/2.5.1/cli), a conversation
//     id in the engine format (ses_freecode_chat_<hex>), x-freecode-resumable: 1,
//     the machine identity, and the engine hint headers. Without the engine UA
//     or the resumable flag the gateway answers 403 desktop_client_required.
//   - Response since 2026-12-30 is an NDJSON envelope
//     (application/vnd.freecode.inference-progress):
//       {"queued":bool}... {"status":N,"headers":[[k,v],...]} <payload>
//     where payload is an Anthropic message JSON, an error JSON, or SSE frames
//     (streaming). The outer HTTP status is always 200.
//   - Models come from GET /api/workspace/funded-models?launches=1
//     (x-freecode-ember-fallback-v1: 1).
//   - Usage: GET /api/workspace/usage?view=today -> {today:{usedRatio,resetsAt},...}
//
// Accounts are stored by this plugin under
// ~/.local/state/magpie-freecode/accounts/<id>.json in the same shape the CPA
// plugin keeps (refresh_token + dpop_private_jwk + installation_id + email),
// so an existing freecode desktop session or CPA auth file can be pasted in.

import { randomBytes, randomUUID, createHash } from "node:crypto"
import { readFile, writeFile, mkdir, readdir, rename, stat } from "node:fs/promises"
import { homedir, hostname as osHostname } from "node:os"
import { join, basename } from "node:path"
import { fileURLToPath } from "node:url"

export const AUTH = "https://auth.freecode.sh"
export const API = "https://api.freecode.sh"
export const CLIENT_ID = "freecode-cli"
export const ENGINE_UA = "opencode/latest/2.5.1/cli"
export const SHELL_VERSION = "0.1.0-rc.2045"
export const DPOP_CURVE = "P-256"
const DEFAULT_MAX_TOKENS = 4096

// ---- small helpers -------------------------------------------------------

const sleep = (ms) => new Promise((r) => setTimeout(r, ms))

function newInstallation() {
  return "h1_" + randomBytes(32).toString("hex")
}

async function generateSigningKey() {
  const { publicKey, privateKey } = await crypto.subtle.generateKey(
    { name: "ECDSA", namedCurve: DPOP_CURVE }, true, ["sign"],
  )
  const jwk = await crypto.subtle.exportKey("jwk", publicKey)
  const d = (await crypto.subtle.exportKey("jwk", privateKey)).d
  return { jwk: { kty: "EC", crv: "P-256", x: jwk.x, y: jwk.y, d }, privateKey }
}

async function importSigningKey(jwk) {
  return crypto.subtle.importKey(
    "jwk", { kty: "EC", crv: "P-256", x: jwk.x, y: jwk.y, d: jwk.d, key_ops: ["sign"] },
    { name: "ECDSA", namedCurve: "P-256" }, false, ["sign"],
  )
}

async function signP256(privateKey, data) {
  const sig = await crypto.subtle.sign({ name: "ECDSA", hash: "SHA-256" }, privateKey, data)
  return Buffer.from(sig).toString("base64url")
}

const b64j = (o) => Buffer.from(JSON.stringify(o)).toString("base64url")

async function dpopProof(jwk, privateKey, method, url, ath, nonce) {
  const header = { typ: "dpop+jwt", alg: "ES256", jwk: { kty: "EC", crv: "P-256", x: jwk.x, y: jwk.y } }
  const payload = { htm: method, htu: url, iat: Math.floor(Date.now() / 1000), jti: randomUUID() }
  if (ath) payload.ath = ath
  if (nonce) payload.nonce = nonce
  const data = `${b64j(header)}.${b64j(payload)}`
  const sig = await signP256(privateKey, Buffer.from(data))
  return `${data}.${sig}`
}

async function shaB64(s) {
  return Buffer.from(await crypto.subtle.digest("SHA-256", Buffer.from(s))).toString("base64url")
}

// ---- machine identity (v1, same construction as the desktop client) -----

async function hostSnapshot() {
  const machineID = await readFile("/etc/machine-id", "utf8").then((s) => s.trim()).catch(() =>
    readFile("/var/lib/dbus/machine-id", "utf8").then((s) => s.trim()).catch(() => ""))
  let macs = []
  try {
    const names = await readdir("/sys/class/net").catch(() => [])
    for (const n of names.sort()) {
      if (n === "lo") continue
      const m = await readFile(`/sys/class/net/${n}/address`, "utf8").then((s) => s.trim().toLowerCase()).catch(() => "")
      if (m && m !== "00:00:00:00:00:00") macs.push(m)
    }
  } catch {}
  return { machineID, hostname: osHostname(), macs }
}

// ---- machine identity (v1) ------------------------------------------------
//
// Two modes, matching the CPA Go plugin byte-for-byte:
//   host:      identity of this real machine (/etc/machine-id, hostname,
//              NIC MACs) — for real servers/desktops.
//   synthetic: a plausible laptop identity deterministically derived from
//              the account's installation_id (32-hex machine-id, a
//              thinkpad/latitude/... hostname, vendor-OUI MACs), so
//              containers/VMs with obviously fake hostnames and docker
//              MACs are not rejected ("couldn't verify this device").
//              A 403 device_verification_required bumps identity_rotation,
//              which changes the seed (installation_id + "#rot=N") and
//              yields a fresh identity, then the request is retried once.

const SYNTH_BRANDS = [
  "thinkpad", "latitude", "elitebook", "ideapad", "zenbook",
  "vivobook", "aspire", "swift", "probook", "envy",
  "inspiron", "pavilion", "yoga", "surface", "gram",
]
const SYNTH_OUIS = [ // common laptop NIC vendors (Intel/Realtek/Broadcom/Apple)
  "3c:52:82", "8c:16:45", "d8:bb:c1", "a4:c3:f0",
  "00:e0:4c", "e0:d5:5e", "ac:de:48", "f0:18:98",
]

export function syntheticParts(seed) {
  const h = (part) => createHash("sha256").update(`freecode:synthetic-machine:v1:${seed}:${part}`).digest()
  const machineID = h("machine-id").subarray(0, 16).toString("hex")
  const hb = h("hostname")
  const hostname = `${SYNTH_BRANDS[hb[0] % SYNTH_BRANDS.length]}-${hb.subarray(1, 3).toString("hex")}`
  const mb = h("mac")
  const macHex = (b) => b.toString("hex").match(/.{2}/g).join(":")
  const macs = [`${SYNTH_OUIS[mb[0] % SYNTH_OUIS.length]}:${macHex(mb.subarray(1, 4))}`]
  // About half of laptops report a second interface (ethernet + wifi).
  if (mb[4] % 2 === 0) {
    macs.push(`${SYNTH_OUIS[mb[5] % SYNTH_OUIS.length]}:${macHex(mb.subarray(6, 9))}`)
    macs.sort()
  }
  return { machineID, hostname, macs }
}

export function syntheticRotationSeed(installationID, rotation) {
  return rotation > 0 ? `${installationID}#rot=${rotation}` : installationID
}

async function buildIdentity({ machineID, hostname, macs }) {
  const comp = async (name, v) => (v ? await shaB64(`freecode:machine-component:v1:${name}\x00${v}`) : "")
  const components = {}
  if (machineID) components.os_machine = await comp("os_machine", machineID)
  if (hostname) components.hostname = await comp("hostname", hostname)
  if (macs?.length) components.mac = await Promise.all(macs.slice(0, 4).map((m) => comp("mac", m)))
  // Snapshot key order must match the Go plugin / desktop client exactly.
  const platform = process.platform === "win32" ? "win32" : process.platform === "darwin" ? "darwin" : "linux"
  const arch = process.arch === "arm64" ? "arm64" : "amd64"
  const list = macs ?? []
  const snapshot = JSON.stringify({ machineId: machineID, hostname, platform, arch, macs: list })
  const f = await shaB64(`freecode:machine-fingerprint:v1\x00${snapshot}`)
  return Buffer.from(JSON.stringify({ v: 1, f, q: machineID ? "strong" : "medium", c: components })).toString("base64url")
}

export async function machineIdentity(installationID, { synthetic = false, rotation = 0 } = {}) {
  if (synthetic) {
    const part = syntheticParts(syntheticRotationSeed(installationID, rotation))
    return buildIdentity(part)
  }
  const snap = await hostSnapshot()
  return buildIdentity({ machineID: snap.machineID, hostname: snap.hostname, macs: snap.macs.slice(0, 4) })
}

export function accountShape(account) {
  return {
    ...account,
    machine_identity_mode: account.machine_identity_mode || "synthetic",
    ...(Number.isInteger(account.identity_rotation) ? { identity_rotation: account.identity_rotation } : { identity_rotation: 0 }),
  }
}

// ---- account store -------------------------------------------------------

function accountsDir() {
  return join(process.env.XDG_STATE_HOME || join(homedir(), ".local", "state"), "magpie-freecode", "accounts")
}

const accountFile = (id) => join(accountsDir(), `${id.replace(/[^a-zA-Z0-9_-]/g, "_")}.json`)

// Account singleton registry: chat / usage / fundedModels each resolve an
// account through accountForAuth; without a shared instance they would
// refresh in parallel from the same refresh_token (one wins, the others
// 400 and the token chain dies) and rotated tokens could be lost between
// calls. Cache instance per account id so renewal and write-back happen
// on one authoritative object.
const accountSingles = new Map()
export function sharedAccount(parsed) {
  if (!parsed?.id) return parsed
  const existing = accountSingles.get(parsed.id)
  if (existing) return existing
  accountSingles.set(parsed.id, parsed)
  return parsed
}

export async function saveAccount(account) {
  account.id ??= "freecode-" + randomUUID().slice(0, 8)
  const dir = accountsDir()
  await mkdir(dir, { recursive: true, mode: 0o700 })
  const file = accountFile(account.id)
  const tmp = file + ".tmp"
  await writeFile(tmp, JSON.stringify(account, null, 2), { mode: 0o600 })
  await rename(tmp, file)
  return file
}

async function loadAccount(id) {
  try {
    return JSON.parse(await readFile(accountFile(id), "utf8"))
  } catch {
    return null
  }
}

async function listAccounts() {
  try {
    const names = await readdir(accountsDir())
    const out = []
    for (const n of names) {
      if (!n.endsWith(".json") || n.endsWith(".tmp")) continue
      try {
        out.push(JSON.parse(await readFile(join(accountsDir(), n), "utf8")))
      } catch {}
    }
    return out
  } catch {
    return []
  }
}

// ---- upstream calls ------------------------------------------------------

async function refreshAccessToken(account, nonce) {
  // Returns {access, refresh (maybe rotated), expires, nonce?, err?}
  if (!account.dpop_private_jwk) return { err: "account has no dpop_private_jwk" }
  let privateKey
  try {
    privateKey = await importSigningKey(account.dpop_private_jwk)
  } catch (e) {
    return { err: `bad dpop key: ${e.message}` }
  }
  const url = `${AUTH}/api/auth/oauth2/token`
  const hts = account.installation_id ? {
    "User-Agent": `FreeCode/${SHELL_VERSION}`,
    "x-freecode-version": SHELL_VERSION,
    "x-freecode-platform": process.platform,
    "x-freecode-device-label": "Freecode desktop",
    "x-freecode-timezone": (() => {
      try { return Intl.DateTimeFormat().resolvedOptions().timeZone || "UTC" } catch { return "UTC" }
    })(),
    ...(account.installation_id ? { "x-freecode-installation": account.installation_id } : {}),
  } : {}
  const form = new URLSearchParams({
    grant_type: "refresh_token",
    refresh_token: account.refresh_token,
    client_id: CLIENT_ID,
  })
  let proof
  try {
    proof = await dpopProof(account.dpop_private_jwk, privateKey, "POST", url, undefined, nonce)
  } catch (e) {
    return { err: `dpop: ${e.message}` }
  }
  for (let attempt = 0; attempt < 2; attempt++) {
    const res = await fetch(url, {
      method: "POST",
      headers: {
        "content-type": "application/x-www-form-urlencoded", accept: "application/json",
        DPoP: proof, ...hts,
      },
      body: form.toString(), redirect: "error",
    })
    const j = await res.json().catch(() => null)
    if (res.ok && j?.access_token) {
      const out = {
        access: j.access_token,
        refresh: j.refresh_token || account.refresh_token,
        expires: j.expires_in ? Date.now() + Number(j.expires_in) * 1000 : Date.now() + 3600_000,
        nonce: res.headers.get("dpop-nonce") || undefined,
      }
      // Write back on the account object: freecode invalidates the
      // previous access token on each refresh, so any caller that
      // refreshed (e.g. fundedModels) must leave the account with the
      // freshest token or the next chat call sends a dead access token
      // and gets 401 "Sign in to continue".
      account.access_token = out.access
      if (out.refresh && out.refresh !== account.refresh_token) account.refresh_token = out.refresh
      account.expires_at = out.expires
      return out
    }
    if (res.status === 400 && j?.error === "use_dpop_nonce") {
      proof = await dpopProof(account.dpop_private_jwk, privateKey, "POST", url, undefined, j.nonce)
      continue
    }
    return { err: `${res.status} ${JSON.stringify(j).slice(0, 300)}` }
  }
  return { err: "dpop nonce retry exhausted" }
}

async function getSession(account, machineID = "") {
  let tok
  if (account.access_token && account.expires_at && Date.now() < account.expires_at - 30_000) {
    tok = { access: account.access_token, refresh: account.refresh_token, expires: account.expires_at }
  } else {
    tok = await refreshAccessToken(account)
    if (tok.err) return tok
  }
  if (!account.installation_id) return tok
  const arch = process.arch === "arm64" ? "arm64" : "x64"
  const tz = (() => { try { return Intl.DateTimeFormat().resolvedOptions().timeZone || "UTC" } catch { return "UTC" } })()
  const ath = Buffer.from(await crypto.subtle.digest("SHA-256", Buffer.from(tok.access))).toString("base64url")
  const privateKey = await importSigningKey(account.dpop_private_jwk)
  const proof = await dpopProof(account.dpop_private_jwk, privateKey, "GET", `${API}/api/auth/get-session`, ath)
  const res = await fetch(`${API}/api/auth/get-session`, {
    headers: {
      authorization: `DPoP ${tok.access}`, DPoP: proof,
      "user-agent": `FreeCode/${SHELL_VERSION}`, "x-freecode-version": SHELL_VERSION,
      "x-freecode-platform": process.platform,
      "x-freecode-architecture": arch,
      "x-freecode-device-label": "Free Code on Linux",
      "x-freecode-timezone": tz,
      "x-freecode-request-id": randomUUID(),
      "x-freecode-installation": account.installation_id,
      "x-freecode-surface": "desktop",
      ...(machineID ? { "x-freecode-machine-identity": machineID } : {}),
    },
  })
  const j = await res.json().catch(() => null)
  return { ...tok, session: j, status: res.status }
}

// ---- funded-models catalog ----------------------------------------------

export const BUILTIN_MODELS = {
  "freecode/free": { name: "Freecode DeepSeek 4.1 Flash 12-14", limit: { context: 200000, output: 32768 }, attachment: true, tool_call: true },
  "freecode/muse-ember": { name: "Freecode Muse Ember 1.1", limit: { context: 1048576, output: 16384 }, attachment: true, tool_call: true },
  "freecode/gpt-astra": { name: "Freecode GPT-6.3 Astra", limit: { context: 200000, output: 16384 }, attachment: true, tool_call: true },
  "freecode/ergo": { name: "Freecode Ergo", limit: { context: 200000, output: 16384 }, attachment: true, tool_call: true },
  "freecode/gemini-neon": { name: "Freecode Gemini Helium", limit: { context: 800000, output: 16384 }, attachment: true, tool_call: true },
}

const KNOWN_LIMITS = {
  free: { context: 200000, output: 32768 },
  "muse-ember": { context: 1048576, output: 16384 },
  "gpt-astra": { context: 200000, output: 16384 },
  ergo: { context: 200000, output: 16384 },
  "gemini-neon": { context: 800000, output: 16384 },
}

let catalogCache = { at: 0, models: null, defaultModel: "free" }
const catalogTTL = 15 * 60 * 1000

export async function fundedModels(account) {
  if (catalogCache.models && Date.now() - catalogCache.at < catalogTTL) return catalogCache.models
  try {
    const tok = await renewOnce(account)
    if (tok.err) return null
    await saveAccount(account).catch(() => {})
    const ath = Buffer.from(await crypto.subtle.digest("SHA-256", Buffer.from(tok.access))).toString("base64url")
    const privateKey = await importSigningKey(account.dpop_private_jwk)
    const proof = await dpopProof(account.dpop_private_jwk, privateKey, "GET", `${API}/api/workspace/funded-models?launches=1`, ath)
    const res = await fetch(`${API}/api/workspace/funded-models?launches=1`, {
      headers: {
        authorization: `DPoP ${tok.access}`, DPoP: proof,
        "user-agent": `FreeCode/${SHELL_VERSION}`, "x-freecode-version": SHELL_VERSION,
        "x-freecode-platform": process.platform,
        "x-freecode-device-label": "Freecode desktop",
        "x-freecode-installation": account.installation_id,
        "x-freecode-surface": "desktop", "x-freecode-ember-fallback-v1": "1",
      },
    })
    if (!res.ok) return null
    const j = await res.json().catch(() => null)
    if (!j?.models?.length || !j.models.some((m) => m.id === "free")) return null
    const out = {}
    for (const m of j.models) {
      if (!/^[a-z][a-z0-9-]{0,31}$/.test(m.id)) continue
      if (m.id === "ergo" && !j.ergoVoucher) continue
      const lim = KNOWN_LIMITS[m.id] ?? { context: 200000, output: 16384 }
      out[`freecode/${m.id}`] = { name: m.label ? `Freecode ${m.label}` : `Freecode ${m.id}`, limit: { context: lim.context, output: lim.output }, attachment: true, tool_call: true }
    }
    if (!out["freecode/free"]) return null
    catalogCache = { at: Date.now(), models: out, defaultModel: j.defaultModel || "free" }
    return out
  } catch {
    return null
  }
}

export function defaultModelList() {
  return BUILTIN_MODELS
}

// ---- payload translation: OpenAI chat.completions -> Anthropic messages --

export function toAnthropic(body) {
  const messages = Array.isArray(body?.messages) ? body.messages : []
  const system = []
  const contents = []
  const toolUseByID = new Map() // tool_use_id -> assistant message carrying it

  const attachToolResult = (toolUseID, text) => {
    const target = toolUseByID.get(toolUseID)
    if (target) {
      target.content.push({ type: "tool_result", tool_use_id: toolUseID, content: text })
      toolUseByID.delete(toolUseID)
      return
    }
    // fallback: attach to the most recent assistant turn with tool_use
    for (let i = contents.length - 1; i >= 0; i--) {
      const m = contents[i]
      if (m.role === "assistant" && m.content.some((b) => b.type === "tool_use")) {
        m.content.push({ type: "tool_result", tool_use_id: toolUseID, content: text })
        return
      }
    }
    contents.push({ role: "assistant", content: [{ type: "tool_result", tool_use_id: toolUseID, content: text }] })
  }

  for (const m of messages) {
    const role = m.role
    const content = m.content
    if (role === "system") {
      const text = typeof content === "string" ? content : Array.isArray(content) ? content.filter((c) => c?.type === "text").map((c) => c.text).join("\n") : ""
      if (text) system.push(text)
      continue
    }
    if (role === "user") {
      if (m.tool_call_id) {
        let text = ""
        if (typeof content === "string") text = content
        else if (Array.isArray(content)) text = content.filter((c) => c?.type === "text").map((c) => c.text).join("\n")
        attachToolResult(m.tool_call_id, text)
        continue
      }
      const blocks = []
      if (typeof content === "string") {
        blocks.push({ type: "text", text: content })
      } else if (Array.isArray(content)) {
        for (const c of content) {
          if (c?.type === "text") blocks.push({ type: "text", text: c.text })
          else if (c?.type === "image_url") {
            const u = c.image_url?.url || ""
            const md = u.match(/^data:image\/(\w+);base64,(.+)$/)
            blocks.push(md
              ? { type: "image", source: { type: "base64", media_type: `image/${md[1]}`, data: md[2] } }
              : { type: "image", source: { type: "url", url: u } })
          }
        }
      }
      if (blocks.length) contents.push({ role: "user", content: blocks })
      continue
    }
    if (role === "assistant") {
      const blocks = []
      if (typeof content === "string") { if (content) blocks.push({ type: "text", text: content }) }
      else if (Array.isArray(content)) for (const c of content) if (c?.type === "text") blocks.push({ type: "text", text: c.text })
      if (m.tool_calls?.length) {
        for (const tc of m.tool_calls) {
          const block = {
            type: "tool_use", id: tc.id, name: tc.function?.name || "unknown",
            input: (() => { try { return JSON.parse(tc.function?.arguments || "{}") } catch { return {} } })(),
          }
          blocks.push(block)
          if (tc.id) toolUseByID.set(tc.id, null) // placeholder; set after push
        }
        const msg = { role: "assistant", content: blocks }
        contents.push(msg)
        for (const tc of m.tool_calls) if (tc.id) toolUseByID.set(tc.id, msg)
        continue
      }
      contents.push({ role: "assistant", content: blocks.length ? blocks : [] })
      continue
    }
    if (role === "tool") {
      let text = typeof content === "string" ? content : JSON.stringify(content)
      attachToolResult(m.tool_call_id || "", text)
      continue
    }
  }
  const anthropic = {
    model: body.model,
    max_tokens: Number.isFinite(Number(body.max_tokens)) && Number(body.max_tokens) > 0 ? Number(body.max_tokens) : DEFAULT_MAX_TOKENS,
    messages: contents,
    stream: Boolean(body.stream),
  }
  if (system.length) anthropic.system = system.length === 1 ? system[0] : system
  // Prompt-cache breakpoints (opt-in, FREECODE_CACHE_BREAKPOINTS=1):
  // the gateway accepts cache_control but never reports cache fields,
  // and the real-machine build ran without them. Off by default.
  if (process.env.FREECODE_CACHE_BREAKPOINTS === "1") {
    if (typeof anthropic.system === "string" && anthropic.system) {
      anthropic.system = [{ type: "text", text: anthropic.system, cache_control: { type: "ephemeral" } }]
    }
    for (let i = contents.length - 1; i >= 0; i--) {
      const m = contents[i]
      if (m.role !== "user" || !Array.isArray(m.content) || !m.content.length) continue
      const tb = m.content.find((b) => b.type === "text")
      if (tb) { tb.cache_control = { type: "ephemeral" }; break }
    }
  }
  if (Array.isArray(body.tools) && body.tools.length) {
    anthropic.tools = body.tools.map((t) => ({
      name: t.function?.name || t.name || "tool",
      description: t.function?.description || "",
      input_schema: t.function?.parameters || { type: "object", properties: {} },
    }))
    const choice = body.tool_choice
    if (choice) {
      if (choice === "none") anthropic.tool_choice = { type: "none" }
      else if (choice === "required" || choice === "any") anthropic.tool_choice = { type: "any" }
      else if (typeof choice === "object" && choice.function?.name) anthropic.tool_choice = { type: "tool", name: choice.function.name }
      else anthropic.tool_choice = { type: "auto" }
    }
  }
  return anthropic
}

// ---- NDJSON envelope unwrap (from the Go plugin's parser) ----------------

export function parseEnvelope(body) {
  const hdr = {}
  let status = 200
  let found = false
  const payload = []
  for (const raw of String(body).split("\n")) {
    if (!found) {
      let frame = null
      try { frame = JSON.parse(raw) } catch {}
      if (frame && typeof frame === "object") {
        if ("queued" in frame) continue
        if (typeof frame.status === "number" && frame.status !== 0) {
          status = frame.status
          for (const kv of Array.isArray(frame.headers) ? frame.headers : []) {
            if (Array.isArray(kv) && kv.length >= 2) hdr[String(kv[0]).toLowerCase()] = String(kv[1])
          }
          found = true
          continue
        }
      }
      // plain non-envelope line before a status line: legacy body
      payload.push(raw)
      continue
    }
    payload.push(raw)
  }
  if (!found) return { status: 200, headers: null, payload: String(body) }
  return { status, headers: hdr, payload: payload.join("\n").replace(/\n+$/, "") }
}

// ---- Anthropic SSE -> OpenAI SSE -----------------------------------------

export function anthropicToOpenAIStream(upstreamBody) {
  const chunks = []
  let messageID = "chatcmpl-" + randomUUID()
  let toolIndex = -1
  const push = (delta, finish = null) => {
    chunks.push(`data: ${JSON.stringify({
      id: messageID, object: "chat.completion.chunk", created: Math.floor(Date.now() / 1000),
      model: "freecode", choices: [{ index: 0, delta, finish_reason: finish }],
    })}\n\n`)
  }
  for (const frame of String(upstreamBody).split("\n\n")) {
    const dataLine = frame.split("\n").find((l) => l.startsWith("data:"))
    if (!dataLine) continue
    let ev
    try { ev = JSON.parse(dataLine.slice(5).trim()) } catch { continue }
    switch (ev.type) {
      case "message_start":
        if (ev.message?.id) messageID = ev.message.id
        push({ role: "assistant", content: "" })
        break
      case "content_block_start":
        if (ev.content_block?.type === "tool_use") {
          toolIndex += 1
          push({ tool_calls: [{ index: toolIndex, id: ev.content_block.id, type: "function", function: { name: ev.content_block.name, arguments: "" } }] })
        }
        break
      case "content_block_delta":
        if (ev.delta?.type === "text_delta") push({ content: ev.delta.text })
        else if (ev.delta?.type === "input_json_delta" && toolIndex >= 0) {
          push({ tool_calls: [{ index: toolIndex, function: { arguments: ev.delta.partial_json || "" } }] })
        }
        break
      case "message_delta":
        push({}, ev.delta?.stop_reason || null)
        break
      case "message_stop":
        push({}, null)
        break
    }
  }
  chunks.push("data: [DONE]\n\n")
  return chunks.join("")
}

// ---- Anthropic message JSON -> OpenAI completion -------------------------

export function anthropicToOpenAI(upstreamBody) {
  let msg
  try { msg = JSON.parse(upstreamBody) } catch {
    return { error: { message: `upstream sent non-JSON: ${String(upstreamBody).slice(0, 300)}` } }
  }
  if (msg.type === "error" || msg.error) {
    const e = msg.error || msg
    return { error: { message: e.message || JSON.stringify(e).slice(0, 300) } }
  }
  const blocks = Array.isArray(msg.content) ? msg.content : []
  const text = blocks.filter((b) => b.type === "text").map((b) => b.text).join("")
  const toolCalls = blocks
    .filter((b) => b.type === "tool_use")
    .map((b, i) => ({
      id: b.id,
      type: "function",
      index: i,
      function: { name: b.name, arguments: JSON.stringify(b.input ?? {}) },
    }))
  const message = { role: "assistant", content: text }
  if (toolCalls.length) message.tool_calls = toolCalls
  return {
    id: msg.id || "chatcmpl-" + randomUUID(),
    object: "chat.completion",
    created: Math.floor(Date.now() / 1000),
    model: msg.model || "freecode",
    choices: [{ index: 0, message, finish_reason: msg.stop_reason || (toolCalls.length ? "tool_calls" : "stop") }],
    usage: msg.usage || { prompt_tokens: 0, completion_tokens: 0, total_tokens: 0 },
  }
}

// ---- the request bridge --------------------------------------------------

function upstreamHeaders(account, machineID, conversation, turn, fundedModelID) {
  return {
    "content-type": "application/json",
    accept: "application/json",
    "user-agent": ENGINE_UA,
    "x-freecode-account-turn": turn,
    "x-freecode-attention": "watching",
    "x-freecode-conversation": conversation,
    "x-freecode-conversation-created-at": String(Date.now()),
    "x-freecode-desktop-funded-catalog": "1",
    "x-freecode-device-label": "Freecode desktop",
    "x-freecode-ember-fallback-v1": "1",
    "x-freecode-inference-progress": "1",
    "x-freecode-installation": account.installation_id || "",
    "x-freecode-machine-identity": machineID,
    "x-freecode-platform": process.platform,
    "x-freecode-resumable": "1",
    "x-freecode-surface": "desktop",
    "x-freecode-version": SHELL_VERSION,
    "accept-encoding": "identity",
  }
}

async function renew(account) {
  const tok = await refreshAccessToken(account)
  if (tok.err) throw new Error(tok.err)
  account.access_token = tok.access
  account.expires_at = tok.expires
  if (tok.refresh !== account.refresh_token) account.refresh_token = tok.refresh
  return tok
}

// renewOnce shares one in-flight refresh across concurrent callers:
// freecode rotates tokens per refresh, and two parallel refreshes with
// the same refresh_token would race (one wins, the other 400s).
async function renewOnce(account) {
  if (!account._renewing) {
    account._renewing = (async () => {
      try { return await renew(account) } finally { delete account._renewing }
    })()
  }
  return account._renewing
}

async function doInference({ account, machineID, token, anthropic, signal }) {
  const conversation = "ses_freecode_chat_" + randomBytes(16).toString("hex")
  const turn = randomUUID()
  const url = `${API}/api/workspace/inference/v1/messages`
  const ath = Buffer.from(await crypto.subtle.digest("SHA-256", Buffer.from(token))).toString("base64url")
  const privateKey = await importSigningKey(account.dpop_private_jwk)
  const proof = await dpopProof(account.dpop_private_jwk, privateKey, "POST", url, ath)
  const res = await fetch(url, {
    method: "POST",
    headers: {
      authorization: `DPoP ${token}`, DPoP: proof,
      ...upstreamHeaders(account, machineID, conversation, turn, String(anthropic.model || "freecode/free").replace(/^freecode\//, "") || "free"),
    },
    body: JSON.stringify(anthropic),
    redirect: "error",
    signal,
  })
  const raw = Buffer.from(await res.arrayBuffer()).toString("utf8")
  return { raw, res }
}

// deviceVerificationRequired reports whether an upstream error asks the
// client to re-verify its device (the identity was judged untrustworthy).
export function deviceVerificationRequired(payload) {
  return typeof payload === "string" && (
    payload.includes("device_verification_required") ||
    payload.includes("couldn't verify this device") ||
    payload.includes("untrusted")
  )
}

// chatFetch builds the fetch OpenCode/magpie's OpenAI-compatible SDK calls.
export function chatFetch(account, machineID) {
  return async (input, init) => {
    const request = new Request(input, init)
    // The SDK lists models first; answer from the live catalog (falling
    // back to the static list) instead of treating it as a chat call.
    if (request.method === "GET" && /\/models(?:\?|$)/.test(new URL(request.url).pathname)) {
      const models = (await fundedModels(account).catch(() => null)) || BUILTIN_MODELS
      return Response.json({
        object: "list",
        data: Object.keys(models).map((id) => ({ id, object: "model", owned_by: "freecode" })),
      })
    }
    if (request.method !== "POST") return Response.json({ error: { message: "freecode: unsupported method" } }, { status: 405 })
    let body = null
    try { body = await request.json() } catch {}
    if (!body || !Array.isArray(body.messages)) return Response.json({ error: { message: "freecode: bad request body" } }, { status: 400 })

    // Always renew: freecode invalidates the previous access token on
    // every refresh, so an on-disk token (even "unexpired") can already
    // be dead. Same tokenState semantics as the Go plugin; concurrent
    // requests share one refresh via renewOnce.
    let token
    try {
      const tok = await renewOnce(account)
      token = tok.access
      await saveAccount(account)
    } catch (e) {
      return Response.json({ error: { message: `freecode: refresh failed: ${e.message}` } }, { status: 502 })
    }

    const anthropic = toAnthropic(body)
    // Device session binding: the Go plugin registers (GET get-session
    // with the machine identity) on a keepalive and after every
    // 401/403. Register before each inference so the session is bound
    // to the same synthetic identity we present. Never fatal.
    try { await getSession(account, machineID) } catch {}
    token = account.access_token || token
    let { raw, res } = await doInference({
      account, machineID, token, anthropic, signal: init?.signal ?? request.signal,
    })
    let { status, headers, payload } = parseEnvelope(raw)
    // Plain non-envelope upstream response (e.g. a JSON 403): the envelope
    // parser can't see a status line, so take status/payload from the HTTP
    // response itself. Without this, 403 device_verification_required
    // bodies were misread as success (status 200) and the synthetic
    // identity rotation below never ran.
    if (!headers && res) {
      status = res.status
      payload = String(raw)
    }
    // 403 device_verification_required: rotate the synthetic identity once
    // (fresh seed #rot=N), persist it, and retry — same recovery the CPA
    // Go plugin implements.
    if (status === 403 && deviceVerificationRequired(payload) && !account._rotated) {
      account._rotated = true
      account.identity_rotation = (Number(account.identity_rotation) || 0) + 1
      try { await saveAccount(account) } catch {}
      machineID = await machineIdentity(account.installation_id, {
        synthetic: account.machine_identity_mode !== "host",
        rotation: Number(account.identity_rotation) || 0,
      })
      const again = await doInference({
        account, machineID, token, anthropic, signal: init?.signal ?? request.signal,
      })
      raw = again.raw; res = again.res
      ;({ status, headers, payload } = parseEnvelope(raw))
    }
    delete account._rotated
    if (!headers) {
      // legacy plain response (res is the original upstream Response)
      return new Response(String(raw), { status: res?.status ?? status, headers: res?.headers })
    }
    if (status !== 200) {
      let message = ""
      try {
        const j = JSON.parse(payload)
        message = j?.error?.message || j?.message || ""
      } catch {}
      const resp = { error: { message: message || `freecode: upstream HTTP ${status}` } }
      const retry = headers["retry-after"]
      return Response.json(resp, { status, ...(retry ? { headers: { "retry-after": retry } } : {}) })
    }
    if (body.stream) {
      const sse = anthropicToOpenAIStream(payload)
      return new Response(sse, { headers: { "content-type": "text/event-stream" } })
    }
    const completion = anthropicToOpenAI(payload)
    if (completion.error) return Response.json(completion, { status: 502 })
    return Response.json(completion)
  }
}

// ---- sign-in flows -------------------------------------------------------

// deviceSignIn is the browser method: a device-code flow like the desktop
// app's "Sign in with a code instead"; the user opens the verification URL
// and approves, this polls the token endpoint.
export async function deviceSignIn() {
  const account = {
    id: "freecode-" + randomUUID().slice(0, 8),
    installation_id: newInstallation(),
    machine_identity_mode: "synthetic",
    identity_rotation: 0,
  }
      const key = await generateSigningKey()
      account.dpop_private_jwk = key.jwk
      account._priv = key.privateKey
      const form = new URLSearchParams({
        client_id: CLIENT_ID,
        scope: "openid profile email offline_access freecode:inference",
        resource: API,
      })
      const res = await fetch(`${AUTH}/api/auth/device/code`, {
        method: "POST",
        headers: { "content-type": "application/x-www-form-urlencoded", "user-agent": `FreeCode/${SHELL_VERSION}` },
        body: form.toString(),
      })
      const j = await res.json().catch(() => null)
      if (!res.ok || !j?.device_code) {
        throw new Error(`freecode device code failed: ${res.status} ${JSON.stringify(j).slice(0, 200)}`)
      }
      const url = j.verification_uri_complete || `${j.verification_uri || "https://freecode.sh/activate"}?user_code=${encodeURIComponent(j.user_code)}`
      return {
        url,
        instructions: `freecode 设备码：${j.user_code}。打开链接并用 GitHub/Google 登录批准，本窗口会自动完成。`,
        method: "auto",
        async callback() {
          const tokenURL = `${AUTH}/api/auth/oauth2/token`
          let nonce = ""
          let interval = 5000
          for (let i = 0; i < 180; i++) {
            await sleep(interval)
            let proof
            try { proof = await dpopProof(account.dpop_private_jwk, account._priv, "POST", tokenURL, undefined, nonce) } catch { return { type: "failed", error: "dpop failed" } }
            const form = new URLSearchParams({
              grant_type: "urn:ietf:params:oauth:grant-type:device_code",
              device_code: j.device_code, client_id: CLIENT_ID, resource: API,
            })
            const res = await fetch(tokenURL, {
              method: "POST",
              headers: { "content-type": "application/x-www-form-urlencoded", DPoP: proof },
              body: form.toString(),
            }).catch(() => null)
            if (!res) continue
            const tok = await res.json().catch(() => null)
            if (res.headers.get("dpop-nonce")) nonce = res.headers.get("dpop-nonce")
            if (tok?.error === "use_dpop_nonce" && tok?.nonce) {
              nonce = tok.nonce
              interval = 1000
              continue
            }
            if (tok?.error === "slow_down") { interval = 5000 * (Math.floor(i / 3) + 2); continue }
            if (res.ok && tok?.refresh_token) {
              account.refresh_token = tok.refresh_token
              account.access_token = tok.access_token
              account.expires_at = tok.expires_in ? Date.now() + tok.expires_in * 1000 : Date.now() + 3600_000
              try {
                const ident = await machineIdentity(account.installation_id, { synthetic: true })
                const who = await getSession(account, ident)
                if (who.session?.user?.email) account.email = who.session.user.email
              } catch {}
              delete account._priv
              await saveAccount(account)
              return {
                type: "success",
                access: tok.access_token || "",
                refresh: tok.refresh_token,
                expires: account.expires_at,
                ...(account.email ? { accountId: account.email } : {}),
                // Full credential so the host's saved auth (v1 metadata)
                // can rebuild this account even if our state dir is not
                // readable from the host's sandbox.
                id: account.id,
                refresh_token: account.refresh_token,
                dpop_private_jwk: account.dpop_private_jwk,
                installation_id: account.installation_id,
                email: account.email,
                machine_identity_mode: "synthetic",
                identity_rotation: 0,
              }
            }
            if (tok?.error === "authorization_pending" || tok?.error === "slow_down") continue
            if (tok?.error === "expired_token") return { type: "failed", error: "the device code expired; try again" }
            if (tok?.error) return { type: "failed", error: `freecode: ${tok.error}${tok.error_description ? ": " + tok.error_description : ""}` }
          }
          return { type: "failed", error: "the sign-in timed out" }
        },
      }
}

// ---- usage ---------------------------------------------------------------

const pct1 = (x) => {
  const v = Math.round(x * 10000) / 100
  return Number.isInteger(v) ? String(v) : v.toFixed(1)
}

export async function usage(getAuth) {
  try {
    const auth = await getAuth()
    const account = await accountForAuth(auth)
    if (!account?.refresh_token) return { plan: "Freecode", error: "未登录（not signed in）" }
    const tok = await renewOnce(account)
    if (tok.err) return { plan: "Freecode", error: tok.err }
    await saveAccount(account).catch(() => {})
    const ath = Buffer.from(await crypto.subtle.digest("SHA-256", Buffer.from(tok.access))).toString("base64url")
    const privateKey = await importSigningKey(account.dpop_private_jwk)
    const proof = await dpopProof(account.dpop_private_jwk, privateKey, "GET", `${API}/api/workspace/usage?view=today`, ath)
    const res = await fetch(`${API}/api/workspace/usage?view=today`, {
      headers: {
        authorization: `DPoP ${tok.access}`, DPoP: proof,
        "user-agent": `FreeCode/${SHELL_VERSION}`, "x-freecode-version": SHELL_VERSION,
        "x-freecode-platform": process.platform,
        "x-freecode-installation": account.installation_id,
        "x-freecode-surface": "desktop",
      },
    }).catch(() => null)
    if (!res?.ok) return { plan: "Freecode", error: `usage HTTP ${res?.status ?? "?"}` }
    const j = await res.json().catch(() => null)
    const today = j?.today || {}
    const totals = j?.totals || {}
    const ratio = typeof today.usedRatio === "number" ? today.usedRatio : 0
    const remaining = Math.max(0, Math.min(1, 1 - ratio))
    const used100 = Math.max(0, Math.min(100, Math.round(ratio * 10000) / 100))
    const remain100 = Math.max(0, Math.min(100, Math.round(remaining * 10000) / 100))
    const extra = []
    if (Number.isFinite(totals.messages) || Number.isFinite(totals.tokens)) {
      const parts = []
      if (Number.isFinite(totals.messages)) parts.push(`消息 ${totals.messages}`)
      if (Number.isFinite(totals.tokens)) parts.push(`token ${totals.tokens}`)
      if (parts.length) extra.push({ name: "今日用量", display: parts.join(" · "), aside: true })
    }
    return {
      plan: "Freecode",
      balance: `剩余 ${pct1(remaining)}%`,
      windows: [
        {
          name: "24 小时限额",
          display: `已用 ${pct1(ratio)}% · 剩余 ${pct1(remaining)}%${today.resetsAt ? ` · 重置 ${today.resetsAt.replace("T", " ").slice(0, 16)} UTC` : ""}`,
          used: used100,
          remaining: remain100,
          total: 100,
          aside: true,
          ...(typeof today.resetsAt === "string" ? { resetsAt: today.resetsAt } : {}),
        },
        ...extra,
      ],
    }
  } catch (e) {
    return { plan: "Freecode", error: String(e?.message || e).slice(0, 300) }
  }
}

// accountForAuth resolves this plugin's own account from an OpenCode/magpie
// auth handle.
//
//  - api credential: auth.key is a pasted freecode credential JSON; the
//    account gets a stable id (derived from its email) and is persisted on
//    first use so refresh-token rotations survive restarts.
//  - oauth credential: the sign-in result carried id/refresh_token/
//    dpop_private_jwk/installation_id in metadata.v1; the on-disk copy
//    (which holds any rotated refresh token) is preferred when present.
export async function accountForAuth(auth) {
  if (!auth) return null
  if (auth.type === "api" && typeof auth.key === "string") {
    let parsed
    try { parsed = JSON.parse(auth.key) } catch { return null }
    parsed = accountShape(parsed)
    if (parsed.id) {
      const saved = await loadAccount(parsed.id)
      if (saved?.refresh_token) return sharedAccount(accountShape(saved))
    }
    parsed.id ??= parsed.email
      ? "freecode-" + Buffer.from(parsed.email).toString("hex").slice(0, 16)
      : "freecode-" + randomUUID().slice(0, 8)
    try { await saveAccount(parsed) } catch {}
    return sharedAccount(parsed)
  }
  // magpie stores oauth sign-in results flattened at the top level
  // (type/access/refresh/expires + id/refresh_token/dpop_private_jwk/
  // installation_id/email/...), NOT under metadata.v1. Accept both.
  if (auth.type === "oauth" && auth.refresh_token && auth.dpop_private_jwk) {
    if (auth.id) {
      const saved = await loadAccount(auth.id)
      if (saved?.refresh_token) return sharedAccount(accountShape(saved))
    }
    return sharedAccount(accountShape({
      id: auth.id || "freecode-" + randomUUID().slice(0, 8),
      refresh_token: auth.refresh_token,
      dpop_private_jwk: auth.dpop_private_jwk,
      installation_id: auth.installation_id || "",
      email: auth.email || auth.accountId || "",
      machine_identity_mode: auth.machine_identity_mode,
      identity_rotation: auth.identity_rotation,
    }))
  }
  const meta = auth.metadata || {}
  const v1 = meta.v1 || {}
  if (v1.refresh_token && v1.dpop_private_jwk) {
    if (v1.id) {
      const saved = await loadAccount(v1.id)
      if (saved?.refresh_token) return sharedAccount(accountShape(saved))
    }
    return sharedAccount(accountShape({
      id: v1.id || "freecode-" + randomUUID().slice(0, 8),
      refresh_token: v1.refresh_token,
      dpop_private_jwk: v1.dpop_private_jwk,
      installation_id: v1.installation_id || "",
      email: v1.email || v1.accountId || "",
      machine_identity_mode: v1.machine_identity_mode,
      identity_rotation: v1.identity_rotation,
    }))
  }
  if (meta.freecode && typeof meta.freecode === "object") return sharedAccount(accountShape(meta.freecode))
  return null
}

// give the account store a way to find a stored account by email for the
// sign-in flow's account list.
export { listAccounts }