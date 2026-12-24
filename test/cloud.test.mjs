import { test, expect } from "bun:test"
import crypto from "node:crypto"
import {
  normalizeUsername,
  encryptPassword,
  pickTenant,
  msOf,
  pointsUsage,
  parseTenantCatalog,
  tuneChatBody,
  maasHeaders,
  kworkHeaders,
} from "../src/cloud.mjs"
import { _internal } from "../index.mjs"

const { catalogFromCloud } = _internal

test("normalizeUsername turns phone numbers into Lingee's <cc>-<number> form", () => {
  expect(normalizeUsername("13800138000")).toBe("86-13800138000")
  expect(normalizeUsername("+86 13800138000")).toBe("86-13800138000")
  expect(normalizeUsername("86-13800138000")).toBe("86-13800138000")
  expect(normalizeUsername("+1-4155551234")).toBe("1-4155551234")
  expect(normalizeUsername(" user@example.com ")).toBe("user@example.com")
  expect(normalizeUsername("")).toBe("")
})

test("encryptPassword uses PKCS#1 v1.5 on the server's raw SPKI key", () => {
  const { publicKey } = crypto.generateKeyPairSync("rsa", {
    modulusLength: 2048,
    publicKeyEncoding: { type: "spki", format: "pem" },
  })
  const raw = publicKey.replace(/-----[^-]+-----/g, "").replace(/\s+/g, "")
  const first = encryptPassword("correct horse battery staple", raw)
  const second = encryptPassword("correct horse battery staple", raw)
  // a 2048-bit RSA block is 256 bytes; PKCS#1 v1.5 also randomizes padding
  expect(Buffer.from(first, "base64").length).toBe(256)
  expect(first).not.toBe(second)
})

test("pickTenant follows the login window's choice", () => {
  const one = { tenants: [{ tenantId: "10", tenantCode: "acme", tenantName: "Acme" }], tenantId: "10" }
  expect(pickTenant(one).tenant.tenantId).toBe("10")

  const defaultValue = {
    tenants: [
      { tenantId: "1", tenantCode: "a", tenantName: "A" },
      { tenantId: "2", tenantCode: "b", tenantName: "B" },
    ],
    defaultTenantCode: "b",
  }
  expect(pickTenant(defaultValue).tenant.tenantId).toBe("2")
  expect(pickTenant(defaultValue, "A").tenant.tenantId).toBe("1")
  expect(pickTenant(defaultValue, "nope").error).toContain("未找到")
  expect(pickTenant({ tenants: defaultValue.tenants }).error).toContain("多个租户")
})

test("msOf accepts seconds, milliseconds, numeric strings and dates", () => {
  expect(msOf(1790000000)).toBe(1790000000000)
  expect(msOf(1790000000000)).toBe(1790000000000)
  expect(msOf("1790000000")).toBe(1790000000000)
  expect(msOf("2026-11-12T00:00:00Z")).toBe(Date.parse("2026-11-12T00:00:00Z"))
  expect(msOf("not a date")).toBe(0)
  expect(msOf(null)).toBe(0)
})

test("pointsUsage turns the points endpoint into magpie windows", () => {
  const usage = pointsUsage(
    { totalPoints: 1000, usedPoints: 370, sharedQuota: 200, sharedUsed: 20, expireDate: 1790000000000 },
    { tenantName: "Acme", displayName: "Ada" },
  )
  expect(usage.plan).toBe("Acme")
  expect(usage.user).toBe("Ada")
  expect(usage.windows.length).toBe(2)
  expect(usage.windows[0]).toMatchObject({ name: "订阅积分", amount: 370, limit: 1000, unit: "积分" })
  expect(usage.windows[0].resetsAt).toBe(new Date(1790000000000).toISOString())
  expect(usage.windows[1]).toMatchObject({ name: "共享积分", amount: 20, limit: 200, aside: true })
})

test("pointsUsage reports a shape it cannot show instead of a zero window", () => {
  const usage = pointsUsage({ totalPoints: 0, usedPoints: 0, sharedQuota: 0, sharedUsed: 0 })
  expect(usage.windows).toEqual([])
  expect(typeof usage.error).toBe("string")
})

test("pointsUsage lets the shared pool take over when the subscription is spent", () => {
  // spent subscription, pool with points left: routing reads the pool
  const spent = pointsUsage({ totalPoints: 1000, usedPoints: 1000, sharedQuota: 5000, sharedUsed: 120 })
  expect(spent.windows[0]).toMatchObject({ name: "订阅积分", amount: 1000, limit: 1000, aside: true })
  expect(spent.windows[1]).toMatchObject({ name: "共享积分", amount: 120, limit: 5000 })
  expect(spent.windows[1].aside).toBeUndefined()

  // an account with the pool alone
  const alone = pointsUsage({ totalPoints: 0, usedPoints: 0, sharedQuota: 5000, sharedUsed: 120 })
  expect(alone.windows).toHaveLength(1)
  expect(alone.windows[0]).toMatchObject({ name: "共享积分", amount: 120, limit: 5000 })
  expect(alone.windows[0].aside).toBeUndefined()

  // nothing left in either pool, or the cloud says the account is out
  for (const points of [
    { totalPoints: 1000, usedPoints: 1000, sharedQuota: 5000, sharedUsed: 5000 },
    { totalPoints: 1000, usedPoints: 1000, sharedQuota: 5000, sharedUsed: 120, depleted: true },
    { totalPoints: 1000, usedPoints: 1000, sharedQuota: 5000, sharedUsed: 120, depleted: "true" },
  ]) {
    const out = pointsUsage(points)
    expect(out.windows[0].aside).toBeUndefined()
    expect(out.windows[1].aside).toBe(true)
  }

  // a subscription with points left keeps the pool beside it
  const left = pointsUsage({ totalPoints: 1000, usedPoints: 999, sharedQuota: 5000, sharedUsed: 120 })
  expect(left.windows[0].aside).toBeUndefined()
  expect(left.windows[1].aside).toBe(true)
})

// One row of the tenant catalog, as the server sends it: the key's parts
// are environment / domain / level / sub-domain / scene.
const catalogRow = (modelId, lingeeModelId, extra = {}) => {
  const [, domain, level, subDomain, scene] = lingeeModelId.split("/")
  return {
    modelId,
    lingeeModelId,
    domain,
    subDomain,
    scene,
    modelLevel: level,
    modelLevelDesc: level,
    orderNumber: 99,
    enabled: true,
    modelType: "LLM",
    consumptionCoefficient: 1,
    ...extra,
  }
}

const WINDOW = {
  contextWindowOptions: [200000, 400000, 600000, 1000000],
  contextWindowDefault: 200000,
  contextWindowMax: 1000000,
  thinkingOffSupported: false,
}
const flashCapability = JSON.stringify({
  limit: { output: 393216, context: 1000000 },
  reasoning: true,
  tool_call: true,
  attachment: true,
  modalities: { input: ["text", "image"], output: ["text"] },
  temperature: true,
})

// A slice of a real catalog read with the tenant id: the 开发 picker's
// entries, in its order. A tenant's own row ends with the tenant id.
const catalog = [
  // 快速: DeepSeek Flash at the fast tier, with the harness turn key
  catalogRow("deepseek-v4.1-flash-prd", "lg:production/build/fast/default/default", {
    orderNumber: 1,
    modelLevel: "fast",
    modelLevelDesc: "快速",
    consumptionCoefficient: 0.3,
    modelLevelProps: { rate: 0.3 },
    capability: flashCapability,
  }),
  catalogRow("deepseek-v4.1-flash-prd", "lg:production/work_manage/fast/default/lg_harness_turn", {
    orderNumber: 1,
    modelLevel: "fast",
    modelLevelDesc: "快速",
    consumptionCoefficient: 0.3,
    customProperties: { stream: true, enable_thinking: true, reasoning_effort: "low" },
  }),
  // 深度: a tier, whatever efforts its row lists
  catalogRow("glm-5.2-high-prd", "lg:production/build/deep/default/default", {
    orderNumber: 2,
    modelLevel: "deep",
    modelLevelDesc: "深度",
    consumptionCoefficient: 0.9,
    modelLevelProps: {
      rate: 0.9,
      ...WINDOW,
      reasoningEffortOptions: ["low", "high", "max"],
      reasoningEffortDefault: "high",
    },
    capability: JSON.stringify({
      limit: { output: 131072, context: 1048576 },
      reasoning: true,
      tool_call: true,
      modalities: { input: ["text"], output: ["text"] },
    }),
  }),
  // 专家: two models share the tier's key, and the tenant's chat row of the
  // tier serves another model, so the tier sends its own key
  catalogRow("glm-5.3-high-prd", "lg:production/build/expert/default/default", {
    orderNumber: 2,
    modelLevel: "expert",
    modelLevelDesc: "专家",
    consumptionCoefficient: 1.2,
    modelLevelProps: { rate: 1.2 },
    customProperties: { enable_thinking: true, thinking_budget: 4096, reasoning_effort: "high" },
  }),
  catalogRow("qwen3.6-plus-prd", "lg:production/build/expert/default/default", {
    orderNumber: 2,
    modelLevel: "expert",
    modelLevelDesc: "专家",
    consumptionCoefficient: 1.2,
    modelLevelProps: { rate: 1.2 },
  }),
  catalogRow("glm-5.3-high-prd-itwork", "lg:production/work_manage/expert/default/lg_harness_turn/kwork", {
    tenantId: "kwork",
    orderNumber: 2,
    modelLevel: "expert",
    modelLevelDesc: "专家",
  }),
  // GLM-5.4: the tenant's own row, which lists no window and no efforts
  catalogRow("glm-5.4-prd-itwork-build", "lg:production/build/GLM-5.4/default/default/kwork", {
    tenantId: "kwork",
    orderNumber: 5,
    modelLevelDesc: "GLM-5.4",
    consumptionCoefficient: 1.6,
    modelLevelProps: { rate: 1.6, thinkingOffSupported: false },
    customProperties: { reasoning_effort: "high" },
  }),
  // the shared model's chat row, which caps the level's output
  catalogRow("glm-5.4-zp-prd", "lg:production/work/GLM-5.4/default/lg_harness_turn", {
    orderNumber: 5,
    modelLevelDesc: "GLM-5.4",
    customProperties: { stream: true, max_tokens: 131072, tool_stream: true, reasoning_effort: "high" },
  }),
  // GLM-5.3, the tenant's own row, with the window and efforts the client offers
  catalogRow("glm-5.3-prd-itwork-build", "lg:production/build/GLM-5.3/default/default/kwork", {
    tenantId: "kwork",
    orderNumber: 6,
    modelLevelDesc: "GLM-5.3",
    consumptionCoefficient: 1.2,
    modelLevelProps: {
      rate: 1.2,
      ...WINDOW,
      reasoningEffortOptions: ["low", "high", "max"],
      reasoningEffortDefault: "high",
    },
    customProperties: { reasoning_effort: "high" },
  }),
  // GLM-5.3-Flash: only the row's own default names an effort
  catalogRow("glm-5.3-flash-itwork-build", "lg:production/build/GLM-5.3-Flash/default/default/kwork", {
    tenantId: "kwork",
    orderNumber: 7,
    modelLevelDesc: "GLM-5.3-Flash",
    consumptionCoefficient: 0.2,
    modelLevelProps: {
      rate: 0.2,
      ...WINDOW,
      reasoningEffortOptions: ["low", "high", "max"],
      reasoningEffortDefault: "high",
    },
  }),
  // Qwen4-Max: a shared row
  catalogRow("qwen4-max-prd", "lg:production/build/Qwen4-Max/default/default", {
    orderNumber: 10,
    modelLevelDesc: "Qwen4-Max",
    consumptionCoefficient: 1.4,
    modelLevelProps: {
      rate: 1.4,
      ...WINDOW,
      reasoningEffortOptions: ["low", "high", "xhigh"],
      reasoningEffortDefault: "high",
    },
    customProperties: { reasoning_effort: "high" },
  }),
  catalogRow("qwen4-max-prd", "lg:production/work/Qwen4-Max/default/lg_harness_turn", {
    orderNumber: 10,
    modelLevelDesc: "Qwen4-Max",
    customProperties: { stream: true, tool_stream: true, reasoning_effort: "medium" },
  }),
  // DeepSeek Flash itself
  catalogRow("deepseek-v4.1-flash-prd", "lg:production/build/DeepSeek-V4.1-Flash/default/default", {
    orderNumber: 20,
    modelLevelDesc: "DeepSeek-V4.1-Flash",
    consumptionCoefficient: 0.3,
    modelLevelProps: {
      rate: 0.3,
      ...WINDOW,
      reasoningEffortOptions: ["low", "high", "max"],
      reasoningEffortDefault: "high",
    },
    capability: flashCapability,
  }),
  catalogRow("deepseek-v4.1-flash-prd", "lg:production/work/DeepSeek-V4.1-Flash/default/lg_harness_turn", {
    orderNumber: 20,
    modelLevelDesc: "DeepSeek-V4.1-Flash",
    consumptionCoefficient: 0.3,
    customProperties: { stream: true, enable_thinking: true },
  }),
  // not the picker's: another scene, another domain, another sub-domain,
  // another model type, or switched off
  catalogRow("deepseek-v4.1-flash-prd", "lg:production/build/fast/default/lg_harness_prompt", {
    orderNumber: 1,
    modelLevel: "fast",
    modelLevelDesc: "快速",
    modelLevelProps: { rate: 0.3, ...WINDOW, reasoningEffortOptions: ["low", "high", "max"] },
    capability: flashCapability,
  }),
  catalogRow("glm-5.3-high-prd", "lg:production/work_manage/GLM-5.3/HSP_INF/lg_harness_turn", {
    orderNumber: 6,
    modelLevelDesc: "GLM-5.3",
  }),
  catalogRow("glm-5.3-high-prd", "lg:production/build/GLM-5.3/default/lg_harness_prompt", {
    orderNumber: 6,
    modelLevelDesc: "GLM-5.3",
  }),
  catalogRow("glm-5.3-max-prd", "lg:production/work_manage/ultra/default/lg_harness_turn"),
  catalogRow("seedream-5.5-prd-huoshan", "lg:production/build/fast/default/default", {
    orderNumber: 1,
    modelType: "IMAGE",
    modelLevel: "fast",
    modelLevelDesc: "快速",
  }),
  catalogRow("off-prd", "lg:production/build/Off/default/default", { enabled: false }),
  catalogRow("lg:production/build/fast/default/default", "lg:production/build/fast/default/default", {
    orderNumber: 1,
    modelLevel: "fast",
  }),
]

test("parseTenantCatalog lists the client's 开发 picker entries in its order", () => {
  const entries = parseTenantCatalog({ code: 200, data: catalog }, { tenantId: "kwork" })
  expect(entries.map((e) => e.name)).toEqual([
    "快速",
    "深度",
    "专家",
    "GLM-5.4",
    "GLM-5.3",
    "GLM-5.3-Flash",
    "Qwen4-Max",
    "DeepSeek-V4.1-Flash",
  ])

  // the tier: its own harness turn key, the rate, and what the catalog says of it
  const fast = entries[0]
  expect(fast).toMatchObject({ modelId: "deepseek-v4.1-flash-prd", level: "fast", order: 1, rate: 0.3 })
  expect(fast.turnId).toBe("lg:production/work_manage/fast/default/lg_harness_turn")
  expect(fast.turnCustom).toEqual({ stream: true, enable_thinking: true, reasoning_effort: "low" })
  expect(fast.efforts).toEqual([])
  expect(fast.context).toBe(1000000)
  expect(fast.contextOptions).toEqual([200000, 400000, 600000, 1000000])
  expect(fast.contextDefault).toBe(200000)
  expect(fast.output).toBe(393216)
  expect(fast.image).toBe(true)
  expect(fast.video).toBe(false)

  // a tier offers no efforts, whatever its row lists, and a window past 1M is cut to 1M
  const deep = entries[1]
  expect(deep.efforts).toEqual([])
  expect(deep.context).toBe(1000000)
  expect(deep.output).toBe(131072)

  // two models share the expert tier's key: one entry, sending the tier's own
  // key, because the tenant's chat row of the tier serves another model
  const expert = entries[2]
  expect(expert.modelId).toBe("glm-5.3-high-prd")
  expect(expert.turnId).toBe("lg:production/build/expert/default/default")

  // the tenant's own row lists no window and no efforts: the client offers its
  // four steps up to 1M and 低 / 高 / 极致, starting on the row's own
  const glm54 = entries[3]
  expect(glm54.turnId).toBe("lg:production/build/GLM-5.4/default/default/kwork")
  expect(glm54.turnCustom).toEqual({ reasoning_effort: "high" })
  expect(glm54).toMatchObject({ rate: 1.6, context: 1000000, contextDefault: 200000, image: false })
  expect(glm54.efforts).toEqual(["low", "high", "max"])
  expect(glm54.effortDefault).toBe("high")
  // the output cap is the one the level's chat row carries
  expect(glm54.output).toBe(131072)

  // the tenant's own row that lists them
  const glm53 = entries[4]
  expect(glm53.turnId).toBe("lg:production/build/GLM-5.3/default/default/kwork")
  expect(glm53.context).toBe(1000000)
  expect(glm53.contextOptions).toEqual([200000, 400000, 600000, 1000000])
  expect(glm53.contextDefault).toBe(200000)
  expect(glm53.efforts).toEqual(["low", "high", "max"])
  expect(glm53.effortDefault).toBe("high")
  expect(glm53.output).toBeNull()

  // only the row's own default names an effort
  expect(entries[5]).toMatchObject({ level: "GLM-5.3-Flash", effortDefault: "high" })

  // a shared row keeps the turn key of its own model
  const qwen = entries[6]
  expect(qwen.turnId).toBe("lg:production/work/Qwen4-Max/default/lg_harness_turn")
  expect(qwen.turnCustom).toEqual({ stream: true, tool_stream: true, reasoning_effort: "medium" })
  expect(qwen.efforts).toEqual(["low", "high", "xhigh"])
  expect(qwen.effortDefault).toBe("high")
  // no capability on either row: the catalog says nothing of image input
  expect(qwen).toMatchObject({ image: false, imageDeclared: false })

  const flash = entries[7]
  expect(flash.turnId).toBe("lg:production/work/DeepSeek-V4.1-Flash/default/lg_harness_turn")
  expect(flash.efforts).toEqual(["low", "high", "max"])
  expect(flash.output).toBe(393216)
  expect(flash).toMatchObject({ image: true, imageDeclared: true })

  expect(parseTenantCatalog({})).toEqual([])
  expect(parseTenantCatalog({ data: [] })).toEqual([])
})

test("parseTenantCatalog leaves another tenant's rows out", () => {
  const entries = parseTenantCatalog({ data: catalog }, { tenantId: "other" })
  expect(entries.map((e) => e.name)).toEqual(["快速", "深度", "专家", "Qwen4-Max", "DeepSeek-V4.1-Flash"])
})

test("parseTenantCatalog offers the client's four context steps up to what the capability allows", () => {
  const entry = (context) =>
    parseTenantCatalog({
      data: [
        catalogRow("m-prd", "lg:production/build/M/default/default", {
          capability: JSON.stringify({ limit: { context, output: 32768 } }),
        }),
      ],
    })[0]
  expect(entry(202752).contextOptions).toEqual([200000, 202752])
  expect(entry(202752).context).toBe(202752)
  expect(entry(202752).contextDefault).toBe(200000)
  expect(entry(983040).contextOptions).toEqual([200000, 400000, 600000, 983040])
  expect(entry(1048576).contextOptions).toEqual([200000, 400000, 600000, 1000000])
  expect(entry(undefined).contextOptions).toEqual([200000, 400000, 600000, 1000000])
})

test("catalogFromCloud builds the picker's entries with what the client offers each", () => {
  const live = catalogFromCloud({ data: catalog }, { tenantId: "kwork" })
  expect(Object.keys(live)).toEqual([
    "fast",
    "deep",
    "expert",
    "glm-5.4",
    "glm-5.3-high",
    "glm-5.3-flash",
    "qwen4-max",
    "deepseek-v4.1-flash",
  ])

  // a model the built-in table doesn't know: listed as the client names it,
  // with the window, the output cap and the efforts the client offers it
  const glm54 = live["glm-5.4"]
  expect(glm54.name).toBe("GLM-5.4")
  expect(glm54.api.id).toBe("lg:production/build/GLM-5.4/default/default/kwork")
  expect(glm54.rate).toBe(1.6)
  expect(glm54.limit).toEqual({ context: 1000000, output: 131072 })
  expect(glm54.variants).toEqual({
    low: { reasoningEffort: "low" },
    high: { reasoningEffort: "high" },
    max: { reasoningEffort: "max" },
  })
  expect(glm54.capabilities.input).toEqual({ text: true, image: false, audio: false, video: false, pdf: false })

  // the tiers go by their level and offer no efforts
  expect(live["fast"].name).toBe("快速")
  expect(live["fast"].api.id).toBe("lg:production/work_manage/fast/default/lg_harness_turn")
  expect(live["fast"].variants).toEqual({})
  expect(live["deep"].name).toBe("深度")
  expect(live["expert"].name).toBe("专家")
  expect(live["expert"].api.id).toBe("lg:production/build/expert/default/default")
  expect(live["expert"].variants).toEqual({})

  // the model's own entry; the built-in table still gives the price the
  // catalog doesn't carry, by the model or by its level
  const glm53 = live["glm-5.3-high"]
  expect(glm53.name).toBe("GLM-5.3")
  expect(glm53.api.id).toBe("lg:production/build/GLM-5.3/default/default/kwork")
  expect(glm53.limit).toEqual({ context: 1000000, output: 131072 })
  expect(glm53.rate).toBe(1.2)
  expect(glm53.cost.input).toBe(1.4)
  expect(Object.keys(glm53.variants)).toEqual(["low", "high", "max"])

  const flash = live["deepseek-v4.1-flash"]
  expect(flash.name).toBe("DeepSeek-V4.1-Flash")
  expect(flash.api.id).toBe("lg:production/work/DeepSeek-V4.1-Flash/default/lg_harness_turn")
  expect(flash.limit).toEqual({ context: 1000000, output: 393216 })
  expect(flash.capabilities.attachment).toBe(true)
  expect(Object.keys(flash.variants)).toEqual(["low", "high", "max"])
  expect(flash.cost.input).toBe(0.29754)

  expect(Object.keys(live["qwen4-max"].variants)).toEqual(["low", "high", "xhigh"])
  // no capability in the catalog: the built-in table's verified image support
  // and output cap stand in, and it carries no price
  expect(live["qwen4-max"].capabilities.input.image).toBe(true)
  expect(live["qwen4-max"].capabilities.attachment).toBe(true)
  expect(live["qwen4-max"].limit.output).toBe(131072)
  expect(live["qwen4-max"].cost.input).toBe(0)
})

test("catalogFromCloud takes image input from the catalog when it says so", () => {
  const qwen4 = (capability) =>
    catalogFromCloud({
      data: [catalogRow("qwen4-max-prd", "lg:production/build/Qwen4-Max/default/default", { capability })],
    })["qwen4-max"]

  // text only, said outright: the built-in table does not override it
  const textOnly = qwen4(JSON.stringify({ limit: { output: 32768 }, modalities: { input: ["text"] } }))
  expect(textOnly.capabilities.input.image).toBe(false)
  expect(textOnly.capabilities.attachment).toBe(false)
  expect(textOnly.limit.output).toBe(32768)

  // a capability that says nothing of image input: the verified support stands
  // in, the catalog's own limits still win
  const silent = qwen4(JSON.stringify({ limit: { output: 65536 } }))
  expect(silent.capabilities.input.image).toBe(true)
  expect(silent.limit.output).toBe(65536)

  // a model the table does not vouch for stays text only
  const other = catalogFromCloud({
    data: [catalogRow("kimi-k3-prd", "lg:production/build/Kimi-K3/default/default")],
  })["kimi-k3"]
  expect(other.capabilities.input.image).toBe(false)
})

test("catalogFromCloud names an entry by its level", () => {
  const live = catalogFromCloud({
    data: [
      catalogRow("glm-5.2-max-prd", "lg:production/build/GLM-5.2/default/default", { orderNumber: 8 }),
      catalogRow("glm-5.2-high-prd", "lg:production/build/GLM-5.2/STD_INF/default", { orderNumber: 9 }),
      catalogRow("kimi-k3.1-pro-prd", "lg:production/build/Kimi-K3.1-Pro/default/default", { orderNumber: 14 }),
      catalogRow("tencent-hy4-prd", "lg:production/build/Hy4/default/default", { orderNumber: 18 }),
    ],
  })
  // the level as the client names it, and the ids the plugin published before
  expect(Object.keys(live)).toEqual(["glm-5.2-max", "glm-5.2-max-2", "kimi-k3.1-pro", "tencent-hy4"])
  expect(live["tencent-hy4"].name).toBe("Hy4")
  expect(live["glm-5.2-max-2"].name).toBe("GLM-5.2 2")
  expect(live["kimi-k3.1-pro"].api.id).toBe("lg:production/build/Kimi-K3.1-Pro/default/default")
})

test("tuneChatBody adds the defaults of the key's own catalog row", () => {
  const turn = (body, defaults) => JSON.parse(tuneChatBody(JSON.stringify(body), "application/json", defaults))
  const tools = [{ type: "function", function: { name: "x" } }]

  // what the fast tier's chat row carries
  const fast = turn(
    { model: "lg:production/work_manage/fast/default/lg_harness_turn", messages: [{ role: "user", content: "hi" }], stream: true },
    { stream: true, enable_thinking: true, reasoning_effort: "low" },
  )
  expect(fast.enable_thinking).toBe(true)
  expect(fast.reasoning_effort).toBe("low")

  // a row's thinking budget rides along; a row that names no tool streaming adds none
  const expert = turn({ model: "lg:production/build/expert/default/default", messages: [], tools }, {
    enable_thinking: true,
    thinking_budget: 4096,
    reasoning_effort: "high",
  })
  expect(expert).toMatchObject({ enable_thinking: true, thinking_budget: 4096, reasoning_effort: "high" })
  expect(expert.tool_stream).toBeUndefined()

  // tool streaming only goes to a request that has tools
  const glm = turn({ model: "lg:production/work_manage/GLM-5.2/default/lg_harness_turn", messages: [], tools }, {
    stream: true,
    tool_stream: true,
    reasoning_effort: "high",
  })
  expect(glm.tool_stream).toBe(true)
  expect(glm.reasoning_effort).toBe("high")
  const noTools = turn({ model: "lg:production/work_manage/GLM-5.2/default/lg_harness_turn", messages: [] }, { tool_stream: true })
  expect(noTools.tool_stream).toBeUndefined()

  // a request that already names an effort (magpie's variant) keeps it
  const chosen = turn(
    { model: "lg:production/work_manage/GLM-5.3/default/lg_harness_turn", reasoning_effort: "max", messages: [] },
    { reasoning_effort: "high" },
  )
  expect(chosen.reasoning_effort).toBe("max")

  // a key the catalog does not list, and a model that is not a Lingee key
  const unlisted = JSON.stringify({ model: "lg:production/work_manage/fast/default/lg_harness_turn", messages: [] })
  expect(tuneChatBody(unlisted)).toBe(unlisted)
  const plain = JSON.stringify({ model: "deepseek-v4.1-flash-prd", messages: [] })
  expect(tuneChatBody(plain, "application/json", { reasoning_effort: "high" })).toBe(plain)
})

test("the cloud headers carry both tokens and the tenant identity", () => {
  const auth = {
    source: "cloud",
    access: "tenant-token",
    token: "kwork-token",
    tenantId: "123",
    tenantAccountId: "456",
    userId: "789",
  }
  expect(maasHeaders(auth)).toMatchObject({
    Authorization: "Bearer tenant-token",
    "X-Lingee-Tenant-User-Token": "tenant-token",
    "X-Lingee-Token": "kwork-token",
    "X-Lingee-Tenant-Id": "123",
    "X-Lingee-Account-Id": "456",
    "X-Lingee-User-Id": "789",
  })
  expect(kworkHeaders(auth)).toMatchObject({
    Authorization: "Bearer kwork-token",
    Cookie: "kwork_token=kwork-token",
  })
})
