// freecode provider plugin for OpenCode 1.x and magpie's plugin host.
// The OpenCode 2.x face is opencode2.mjs (the standard bridge), which runs
// every function this module exports as a plugin.

import { deviceSignIn, chatFetch, fundedModels, defaultModelList, usage, accountForAuth, machineIdentity } from "./freecode.mjs"

export async function FreecodeAuthPlugin(input) {
  return {
    config(config) {
      config.provider ??= {}
      config.provider.freecode ??= {
        name: "freecode",
        npm: "@ai-sdk/openai-compatible",
        api: "https://api.freecode.sh",
        models: defaultModelList(),
      }
    },
    auth: {
      provider: "freecode",
      methods: [
        { type: "oauth", label: "freecode（浏览器登录，推荐）", authorize: deviceSignIn },
        { type: "api", label: "粘贴 freecode 凭证 JSON（refresh_token + dpop_private_jwk + installation_id）" },
      ],
      usage,
      async loader(getAuth) {
        const auth = await getAuth()
        const account = await accountForAuth(auth)
        if (!account?.refresh_token) return {}
        const identity = account._machine_identity || await machineIdentityFor(account)
        return { baseURL: "https://api.freecode.sh", fetch: chatFetch(account, identity) }
      },
    },
    provider: {
      id: "freecode",
      async models(provider, { auth, refresh } = {}) {
        if (!auth) return provider.models ?? defaultModelList()
        const account = await accountForAuth(auth)
        if (!account?.refresh_token) return provider.models ?? defaultModelList()
        const live = await fundedModels(account)
        return live ?? provider.models ?? defaultModelList()
      },
    },
  }
}

async function machineIdentityFor(account) {
  const cached = account._machine_identity
  if (cached) return cached
  const id = await machineIdentity(account.installation_id, {
    synthetic: account.machine_identity_mode !== "host",
    rotation: Number(account.identity_rotation) || 0,
  })
  account._machine_identity = id
  return id
}