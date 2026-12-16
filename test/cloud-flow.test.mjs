// The cloud path without a real account: a local mock of app.lingee.com
// checks the requests the plugin's hooks make and feeds back the response
// shapes the Lingee login window and web UI read.

import { test, expect, afterAll } from "bun:test"
import { LingeeAuthPlugin } from "../index.mjs"
import { finishLogin, newJar } from "../src/cloud.mjs"

const seen = []
const now = Date.now()

const catalogRow = (modelId, lingeeModelId, extra = {}) => ({
  modelId,
  lingeeModelId,
  domain: lingeeModelId.split("/")[1],
  subDomain: lingeeModelId.split("/")[3],
  scene: lingeeModelId.split("/")[4],
  modelLevel: lingeeModelId.split("/")[2],
  enabled: true,
  modelType: "LLM",
  consumptionCoefficient: 0.3,
  ...extra,
})

const catalog = {
  code: 200,
  data: [
    catalogRow("deepseek-v4.1-flash-prd", "lg:production/build/fast/default/default"),
    catalogRow("deepseek-v4.1-flash-prd", "lg:production/work_manage/fast/default/lg_harness_turn", {
      customProperties: { stream: true, enable_thinking: true, reasoning_effort: "low" },
    }),
    catalogRow("glm-5.3-high-prd", "lg:production/build/GLM-5.3/default/default", { consumptionCoefficient: 1.2 }),
    catalogRow("glm-5.3-high-prd", "lg:production/work_manage/GLM-5.3/default/lg_harness_turn", {
      consumptionCoefficient: 1.2,
      customProperties: { stream: true, tool_stream: true, reasoning_effort: "high" },
    }),
  ],
}

const server = Bun.serve({
  port: 0,
  async fetch(req) {
    const url = new URL(req.url)
    const body = await req.text()
    seen.push({
      method: req.method,
      path: url.pathname,
      search: url.search,
      headers: Object.fromEntries(req.headers.entries()),
      body,
    })
    if (url.pathname.endsWith("/chat/completions")) {
      return Response.json({ choices: [{ index: 0, message: { role: "assistant", content: "ok" } }] })
    }
    if (url.pathname.endsWith("/lingee/model-config")) return Response.json(catalog)
    if (url.pathname.endsWith("/work/user/points")) {
      return Response.json({
        totalPoints: 1000,
        usedPoints: 370,
        sharedQuota: 200,
        sharedUsed: 20,
        expireDate: now + 86400_000,
      })
    }
    if (url.pathname.endsWith("/work/auth/tenant-token")) {
      return Response.json({
        tenantUserToken: "fresh-tenant",
        tenantRefreshToken: "fresh-refresh",
        expiresAt: now + 3600_000,
      })
    }
    return Response.json({ message: "not found" }, { status: 404 })
  },
})

process.env.LINGEE_CLOUD_BASE = `http://127.0.0.1:${server.port}`

afterAll(() => {
  server.stop()
  delete process.env.LINGEE_CLOUD_BASE
})

const auth = {
  source: "cloud",
  access: "tenant-token",
  token: "kwork-token",
  refresh: "old-refresh",
  expires: now + 3600_000,
  tenantId: "ten-1",
  tenantAccountId: "acct-1",
  userId: "user-1",
  tenantName: "Acme",
  displayName: "Ada",
  username: "ada@example.com",
}

const getAuth = async () => auth

test("the cloud loader sends the tenant headers, cookie and tuned body", async () => {
  const hooks = await LingeeAuthPlugin({ client: {} })
  const loader = await hooks.auth.loader(getAuth)
  expect(loader.baseURL).toBe(`http://127.0.0.1:${server.port}/maas/proxy/v1`)

  seen.length = 0
  const res = await loader.fetch(`${loader.baseURL}/chat/completions`, {
    method: "POST",
    headers: {
      "Content-Type": "application/json",
      Authorization: "Bearer magpie",
      "x-api-key": "wrong",
      "User-Agent": "claude-cli/2.0.0",
      "x-stainless-lang": "js",
      "anthropic-version": "2023-06-01",
      "x-title": "claude-code",
      "x-app": "cli",
      Cookie: "agent=1",
      Origin: "https://example.com",
    },
    body: JSON.stringify({
      model: "lg:production/work_manage/fast/default/lg_harness_turn",
      messages: [{ role: "user", content: "hi" }],
      stream: true,
    }),
  })
  expect(res.status).toBe(200)
  // the model list was not read in this process: the first turn reads the
  // catalog for the key's defaults
  expect(seen.some((r) => r.path.endsWith("/lingee/model-config"))).toBe(true)
  const req = seen.find((r) => r.path.endsWith("/chat/completions"))
  expect(req.path).toBe("/maas/proxy/v1/chat/completions")
  // the gateway's own token is replaced by the Lingee tenant token
  expect(req.headers.authorization).toBe("Bearer tenant-token")
  expect(req.headers["x-lingee-tenant-user-token"]).toBe("tenant-token")
  expect(req.headers["x-lingee-token"]).toBe("kwork-token")
  expect(req.headers["x-lingee-tenant-id"]).toBe("ten-1")
  expect(req.headers["x-lingee-account-id"]).toBe("acct-1")
  expect(req.headers["x-lingee-user-id"]).toBe("user-1")
  expect(req.headers.cookie).toBe("kwork_token=kwork-token")
  // no agent/magpie headers reach the Lingee side
  expect(req.headers["user-agent"]).toContain("app/lingee")
  expect(req.headers["user-agent"]).not.toContain("claude")
  expect(req.headers["x-stainless-lang"]).toBeUndefined()
  expect(req.headers["anthropic-version"]).toBeUndefined()
  expect(req.headers["x-title"]).toBeUndefined()
  expect(req.headers["x-app"]).toBeUndefined()
  expect(req.headers["x-api-key"]).toBeUndefined()
  expect(req.headers.origin).toBeUndefined()
  expect(req.headers.accept).toBe("text/event-stream")
  const body = JSON.parse(req.body)
  expect(body.enable_thinking).toBe(true)
  expect(body.reasoning_effort).toBe("low")
})

test("an old desktop sign-in is rejected with a re-login error", async () => {
  const hooks = await LingeeAuthPlugin({ client: {} })
  const loader = await hooks.auth.loader(async () => ({ source: "desktop", access: "local", refresh: "" }))
  const res = await loader.fetch(`${loader.baseURL}/chat/completions`, {
    method: "POST",
    body: JSON.stringify({ messages: [] }),
  })
  expect(res.status).toBe(401)
  expect((await res.json()).error.type).toBe("lingee_signin_expired")
})

test("the cloud loader gives GLM/Kimi turns their tool streaming", async () => {
  const hooks = await LingeeAuthPlugin({ client: {} })
  const loader = await hooks.auth.loader(getAuth)
  seen.length = 0
  await loader.fetch(`${loader.baseURL}/chat/completions`, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({
      model: "lg:production/work_manage/GLM-5.3/default/lg_harness_turn",
      messages: [],
      tools: [{ type: "function", function: { name: "x", parameters: { type: "object" } } }],
    }),
  })
  const body = JSON.parse(seen.find((r) => r.path.endsWith("/chat/completions")).body)
  expect(body.reasoning_effort).toBe("high")
  expect(body.tool_stream).toBe(true)
  expect(body.enable_thinking).toBeUndefined()
})

test("a turn for a key the catalog does not list is sent as it is", async () => {
  const hooks = await LingeeAuthPlugin({ client: {} })
  const loader = await hooks.auth.loader(getAuth)
  seen.length = 0
  const body = JSON.stringify({
    model: "lg:production/work/Other/default/lg_harness_turn",
    messages: [],
    tools: [{ type: "function", function: { name: "x", parameters: { type: "object" } } }],
  })
  await loader.fetch(`${loader.baseURL}/chat/completions`, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body,
  })
  expect(seen.find((r) => r.path.endsWith("/chat/completions")).body).toBe(body)
})

test("provider.models reads the tenant catalog and maps the turn keys", async () => {
  const hooks = await LingeeAuthPlugin({ client: {} })
  seen.length = 0
  const models = await hooks.provider.models({ models: {} }, { auth })
  expect(Object.keys(models)).toEqual(["fast", "glm-5.3-high"])
  expect(models["fast"].api.id).toBe("lg:production/work_manage/fast/default/lg_harness_turn")
  expect(models["fast"].rate).toBe(0.3)
  const req = seen[0]
  expect(req.path).toBe("/maas/proxy/v1/lingee/model-config")
  expect(req.search).toBe("?env=production&tenantId=ten-1")
  expect(req.headers.authorization).toBe("Bearer tenant-token")
  expect(req.headers["x-lingee-token"]).toBe("kwork-token")
})

test("auth.usage reads /work/user/points with the kwork token", async () => {
  const hooks = await LingeeAuthPlugin({ client: {} })
  seen.length = 0
  const usage = await hooks.auth.usage(getAuth)
  expect(usage.plan).toBe("Acme")
  expect(usage.user).toBe("Ada")
  expect(usage.windows[0]).toMatchObject({ name: "订阅积分", amount: 370, limit: 1000 })
  expect(usage.windows[1]).toMatchObject({ name: "共享积分", amount: 20, limit: 200, aside: true })
  const req = seen[0]
  expect(req.path).toBe("/work/user/points")
  expect(req.headers.authorization).toBe("Bearer kwork-token")
  expect(req.headers.cookie).toBe("kwork_token=kwork-token")
})

test("finishLogin turns a login response into the magpie account", async () => {
  seen.length = 0
  const account = await finishLogin(
    {
      token: "kwork-token",
      userId: "user-1",
      displayName: "Ada",
      tenantId: "ten-1",
      tenants: [{ tenantId: "ten-1", tenantName: "Acme" }],
      tenantAccountId: "acct-1",
      expiresAt: now + 3600_000,
    },
    { username: "ada@example.com", jar: newJar() },
  )
  expect(account.type).toBe("success")
  expect(account.source).toBe("cloud")
  expect(account.access).toBe("fresh-tenant")
  expect(account.refresh).toBe("fresh-refresh")
  expect(account.expires).toBeGreaterThan(now)
  expect(account.tenantId).toBe("ten-1")
  expect(account.tenantName).toBe("Acme")
  expect(account.accountId).toBe("Ada")
  expect(account.uid).toBe("user-1")
  const req = seen.find((r) => r.path.endsWith("/work/auth/tenant-token"))
  expect(req.headers.authorization).toBe("Bearer kwork-token")
})

test("finishLogin reports MFA instead of pretending to sign in", async () => {
  const out = await finishLogin(
    { needMfa: true, mfaToken: "mfa-token", maskedTarget: "138****0000" },
    { username: "ada@example.com", jar: newJar() },
  )
  expect(out).toMatchObject({ needMfa: true, mfaToken: "mfa-token", maskedTarget: "138****0000" })
})

test("auth.refresh trades the kwork token for a fresh tenant token", async () => {
  const hooks = await LingeeAuthPlugin({ client: {} })
  seen.length = 0
  const out = await hooks.auth.refresh(auth)
  expect(out.access).toBe("fresh-tenant")
  expect(out.refresh).toBe("fresh-refresh")
  expect(out.expires).toBeGreaterThan(now)
  const req = seen[0]
  expect(req.path).toBe("/work/auth/tenant-token")
  expect(req.headers.authorization).toBe("Bearer kwork-token")
})
