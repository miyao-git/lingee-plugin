// Lingee cloud account: sign in without the desktop client, swap the kwork
// token for a tenant token, and read the points quota.
//
// The endpoints and payloads are the ones the Lingee login window itself
// uses (dist/renderer/windows/login.js in the app): password login RSA-
// encrypts the password with the key from /work/auth/rsa/publicKey, then
// /work/auth/login returns a kwork token; the "金蝶云授权登录" button opens
// passport.kingdee.com and trades the code it sends back through
// /work/auth/oauth2/login; /work/auth/tenant-token turns the kwork token
// into the tenant user token the MaaS proxy spends. Nothing here is stored
// except in the account magpie keeps.

import crypto from "node:crypto"

// Read at call time, so a test or a test-environment install can point the
// plugin elsewhere without reloading the module.
export function cloudBase() {
  return (process.env.LINGEE_CLOUD_BASE || "https://app.lingee.com").replace(/\/+$/, "")
}
export function authBase() {
  return `${cloudBase()}/work/auth`
}
export function maasBase() {
  return `${cloudBase()}/maas/proxy/v1`
}

// A Lingee-client-like User-Agent. The plugin never forwards the agent's or
// magpie's own User-Agent upstream.
export const LINGEE_UA =
  process.env.LINGEE_USER_AGENT ||
  "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) app/lingee/1.10.1 Chrome/128.0.0.0 Safari/537.36"

export const LINGEE_ACCEPT_LANGUAGE = "zh-CN,zh;q=0.9,en;q=0.8"

const CLIENT_HEADERS = {
  "X-Lingee-Client-Type": "desktop",
  Accept: "application/json",
}

export class CloudError extends Error {
  constructor(message, status = 0, code = "") {
    super(message)
    this.name = "CloudError"
    this.status = status
    this.code = code
  }
}

// The login window's own header: phone numbers go as "<cc>-<number>",
// emails stay as they are.
export function normalizeUsername(input) {
  const raw = String(input ?? "").trim()
  if (!raw) return ""
  if (raw.includes("@")) return raw
  const cleaned = raw.replace(/[\s()]/g, "")
  const dashed = /^\+?(\d{1,4})-(\d{3,15})$/.exec(cleaned)
  if (dashed) return `${dashed[1]}-${dashed[2]}`
  const digits = cleaned.replace(/\D/g, "")
  if (cleaned.startsWith("+")) {
    // +86 13800138000 -> 86-13800138000; other countries need the dashed
    // cc-number form because the country code length is not guessable
    if (digits.startsWith("86") && digits.length === 13) return `86-${digits.slice(2)}`
    return digits
  }
  if (digits.length === 11 && digits.startsWith("1")) return `86-${digits}`
  return cleaned
}

export function isEmail(username) {
  return /^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(String(username ?? "").trim())
}

// "deadline" can be seconds, milliseconds, a numeric string or an ISO date.
export function msOf(value) {
  if (typeof value === "number" && Number.isFinite(value) && value > 0) {
    return value < 1e12 ? Math.round(value * 1000) : Math.round(value)
  }
  if (typeof value === "string") {
    const s = value.trim()
    if (!s) return 0
    if (/^\d+$/.test(s)) return msOf(Number(s))
    const t = Date.parse(s)
    return Number.isNaN(t) ? 0 : t
  }
  return 0
}

// A tiny cookie jar: the login window sends credentials:"include", and the
// login service sets a session cookie it expects back.
export function newJar() {
  const map = new Map()
  return {
    absorb(res) {
      const list = typeof res.headers.getSetCookie === "function" ? res.headers.getSetCookie() : []
      for (const line of list) {
        const pair = String(line).split(";")[0]
        const i = pair.indexOf("=")
        if (i > 0) map.set(pair.slice(0, i).trim(), pair.slice(i + 1).trim())
      }
    },
    header() {
      return [...map].map(([k, v]) => `${k}=${v}`).join("; ")
    },
    set(name, value) {
      map.set(name, String(value))
    },
    has(name) {
      return map.has(name)
    },
  }
}

async function requestJson(jar, url, init = {}, timeoutMs = 15000) {
  const headers = new Headers(init.headers || {})
  for (const [k, v] of Object.entries(CLIENT_HEADERS)) headers.set(k, v)
  headers.set("Origin", cloudBase())
  headers.set("Referer", `${cloudBase()}/`)
  headers.set("User-Agent", LINGEE_UA)
  const cookie = jar?.header()
  if (cookie) headers.set("Cookie", cookie)
  let res
  try {
    res = await fetch(url, { ...init, headers, signal: init.signal || AbortSignal.timeout(timeoutMs) })
  } catch (e) {
    throw new CloudError(`无法连接灵基登录服务：${e?.message ?? e}`)
  }
  jar?.absorb(res)
  const text = await res.text()
  let data = {}
  try {
    data = text ? JSON.parse(text) : {}
  } catch {
    if (!res.ok) throw new CloudError(`灵基服务返回了非 JSON 响应（HTTP ${res.status}）`, res.status)
    throw new CloudError("灵基服务返回了无法解析的响应", res.status)
  }
  const code = data.error_code ?? data.code
  const failed = !res.ok || (data.error_code != null && String(data.error_code) !== "0") || data.ok === false
  if (failed) {
    const message =
      data.error_message || data.message || (res.status === 401 ? "账号或密码错误" : `请求失败（HTTP ${res.status}）`)
    throw new CloudError(message, res.status, code != null ? String(code) : "")
  }
  return data
}

export async function rsaPublicKey(jar) {
  const data = await requestJson(jar, `${authBase()}/rsa/publicKey`, { method: "GET" }, 8000)
  const key = typeof data.publicKey === "string" ? data.publicKey : ""
  if (!key) throw new CloudError("灵基登录服务没有返回 RSA 公钥")
  return key
}

// PKCS#1 v1.5, the padding JSEncrypt uses in the login window.
export function encryptPassword(password, publicKey) {
  const raw = String(publicKey).trim()
  if (raw.includes("BEGIN")) {
    return crypto
      .publicEncrypt({ key: raw, padding: crypto.constants.RSA_PKCS1_PADDING }, Buffer.from(String(password), "utf8"))
      .toString("base64")
  }
  const body = raw.replace(/\s+/g, "").match(/.{1,64}/g)?.join("\n") ?? ""
  for (const label of ["PUBLIC KEY", "RSA PUBLIC KEY"]) {
    try {
      const pem = `-----BEGIN ${label}-----\n${body}\n-----END ${label}-----`
      return crypto
        .publicEncrypt({ key: pem, padding: crypto.constants.RSA_PKCS1_PADDING }, Buffer.from(String(password), "utf8"))
        .toString("base64")
    } catch {}
  }
  throw new CloudError("无法使用灵基下发的 RSA 公钥加密密码")
}

export async function loginPassword(username, password, jar) {
  const key = await rsaPublicKey(jar)
  const encrypted = encryptPassword(password, key)
  return requestJson(
    jar,
    `${authBase()}/login`,
    {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ username, password: encrypted }),
    },
    20000,
  )
}

export async function sendLoginCode(username, jar) {
  return requestJson(
    jar,
    `${authBase()}/send-login-code`,
    {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ username }),
    },
    15000,
  )
}

export async function loginByCode(username, code, jar) {
  return requestJson(
    jar,
    `${authBase()}/login-by-code`,
    {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ username, code }),
    },
    20000,
  )
}

export async function verifyMfa(mfaToken, code, jar) {
  return requestJson(
    jar,
    `${authBase()}/login/mfa-verify`,
    {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ mfaToken, code }),
    },
    20000,
  )
}

// The login response's tenants list: explicit code/name/id, then the
// default, then the one tenant. More than one with no default needs the
// caller to name one.
export function pickTenant(login, wanted = "") {
  const list = Array.isArray(login?.tenants) ? login.tenants.filter((t) => t && (t.tenantId || t.tenantCode || t.tenantName)) : []
  const want = String(wanted ?? "").trim().toLowerCase()
  const match = (t) =>
    [t.tenantCode, t.tenantName, t.tenantId].some((v) => String(v ?? "").trim().toLowerCase() === want)
  if (want) {
    const hit = list.find(match)
    if (hit) return { tenant: hit }
    return { error: `未找到租户“${wanted}”。可选：${tenantList(list)}` }
  }
  if (login?.defaultTenantCode) {
    const hit = list.find((t) => String(t.tenantCode ?? "").trim() === String(login.defaultTenantCode).trim())
    if (hit) return { tenant: hit }
  }
  if (login?.tenantId) {
    const hit = list.find((t) => String(t.tenantId ?? "") === String(login.tenantId))
    if (hit) return { tenant: hit }
    if (list.length === 0) return { tenant: { tenantId: login.tenantId } }
  }
  if (list.length === 1) return { tenant: list[0] }
  if (list.length === 0) return { error: "登录成功，但灵基没有返回可用租户。请在灵基客户端里确认账号所属租户。" }
  return { error: `该账号属于多个租户，请填写租户代码。可选：${tenantList(list)}` }
}

function tenantList(list) {
  return list
    .map((t) => [t.tenantName, t.tenantCode, t.tenantId].filter(Boolean).join("/"))
    .filter(Boolean)
    .join("、")
}

export async function switchTenant(kworkToken, tenantId, jar) {
  return requestJson(
    jar,
    `${authBase()}/switch-tenant`,
    {
      method: "POST",
      headers: { "Content-Type": "application/json", Authorization: `Bearer ${kworkToken}` },
      body: JSON.stringify({ tenantId, setDefaultTenant: true }),
    },
    15000,
  )
}

export async function tenantToken(kworkToken, jar) {
  return requestJson(
    jar,
    `${authBase()}/tenant-token`,
    {
      method: "GET",
      headers: { Authorization: `Bearer ${kworkToken}` },
    },
    10000,
  )
}

// login response -> magpie account. `login` is what /login, /login-by-code
// or /login/mfa-verify returned; the tenant token is fetched here.
export async function finishLogin(login, { username, tenant = "", jar } = {}) {
  if (!login || typeof login !== "object") throw new CloudError("登录响应为空")
  if (login.needMfa) {
    return {
      needMfa: true,
      mfaToken: login.mfaToken || "",
      channel: login.channel || "",
      maskedTarget: login.maskedTarget || "",
      resendInterval: Number(login.resendInterval) || 0,
    }
  }
  const kworkToken = typeof login.token === "string" ? login.token : ""
  if (!kworkToken) throw new CloudError("登录成功，但响应里没有 token")
  const picked = pickTenant(login, tenant)
  if (picked.error) throw new CloudError(picked.error, 0, "TENANT_REQUIRED")
  const chosen = picked.tenant

  const explicit = String(tenant ?? "").trim()
  const mustSwitch =
    !!chosen?.tenantId &&
    (explicit
      ? String(chosen.tenantId) !== String(login.tenantId ?? "")
      : login.tenantId
        ? String(chosen.tenantId) !== String(login.tenantId)
        : Array.isArray(login.tenants) && login.tenants.length > 1)
  let userId = login.userId || ""
  if (mustSwitch) {
    const switched = await switchTenant(kworkToken, chosen.tenantId, jar)
    if (switched?.userId) userId = switched.userId
  }
  const tt = await tenantToken(kworkToken, jar)
  return cloudAccount({ login, tt, kworkToken, tenant: chosen, userId, username, jar })
}

// cloudAccount is the magpie account a finished sign-in keeps: the kwork
// token, the tenant token it was traded for, and who the login named.
function cloudAccount({ login, tt, kworkToken, tenant, userId = "", username = "", jar }) {
  const access = typeof tt.tenantUserToken === "string" ? tt.tenantUserToken : ""
  if (!access) throw new CloudError("灵基没有返回租户令牌，请稍后重试")
  jar?.set("kwork_token", kworkToken)

  const displayName = typeof login.displayName === "string" ? login.displayName : ""
  const expires = msOf(tt.expiresAt)
  const tokenExpires = msOf(login.expiresAt)
  return {
    type: "success",
    source: "cloud",
    access,
    refresh: typeof tt.tenantRefreshToken === "string" ? tt.tenantRefreshToken : "",
    // a duration (or a past instant) is not an expiry magpie can refresh on
    expires: expires > Date.now() ? expires : 0,
    token: kworkToken,
    tokenExpiresAt: tokenExpires > Date.now() ? tokenExpires : 0,
    tenantId: String(tenant?.tenantId || login.tenantId || ""),
    tenantCode: String(tenant?.tenantCode || ""),
    tenantName: String(tenant?.tenantName || ""),
    tenantAccountId: String(login.tenantAccountId || ""),
    userId: String(userId || ""),
    displayName,
    username: String(username || ""),
    accountId: displayName || String(username || "") || String(userId || ""),
    uid: login.userId ? String(login.userId) : undefined,
  }
}

// ---- Kingdee Cloud (passport) web authorization --------------------------
// What the login window's "金蝶云授权登录" does: the public config names the
// client, the page to open, the page the browser comes back to and a state;
// that page carries a code for the state, which is traded for the kwork
// token (and then the tenant token) as a password login's is. The desktop
// client gets the code through its kingdee-lingee:// protocol; here the
// browser is sent to a port of this machine instead (src/loopback.mjs).

export function publicAuthBase() {
  return `${cloudBase()}/auth/api/public`
}

export async function oauth2Config(jar) {
  const data = await requestJson(jar, `${publicAuthBase()}/oauth2/config`, { method: "GET" }, 8000)
  const cfg = {
    clientId: typeof data.clientId === "string" ? data.clientId : "",
    authorizationUri: typeof data.authorizationUri === "string" ? data.authorizationUri : "",
    redirectUri: typeof data.redirectUri === "string" ? data.redirectUri : "",
    state: typeof data.state === "string" ? data.state : "",
  }
  if (!cfg.clientId || !cfg.authorizationUri || !cfg.redirectUri || !cfg.state) {
    throw new CloudError("灵基登录服务没有返回完整的金蝶云授权配置")
  }
  return cfg
}

// The page to open. client_type rides on the callback address, as the
// desktop client's kingdee-lingee does: the callback page opens
// "<client_type>://oauth2/callback?code=…&state=…" with whatever it is given.
export function authorizeUrl(cfg, clientType) {
  const redirect = `${cfg.redirectUri}${cfg.redirectUri.includes("?") ? "&" : "?"}client_type=${clientType}`
  const q = new URLSearchParams({
    client_id: cfg.clientId,
    response_type: "code",
    redirect_uri: redirect,
    state: cfg.state,
  })
  return `${cfg.authorizationUri}?${q}`
}

export async function oauthTenants({ code, state }, jar) {
  const data = await requestJson(
    jar,
    `${authBase()}/user-tenants`,
    {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ code, state }),
    },
    15000,
  )
  return {
    items: Array.isArray(data.items) ? data.items.filter((t) => t && (t.tenantId || t.tenantCode || t.tenantName)) : [],
    defaultTenantCode: typeof data.defaultTenantCode === "string" ? data.defaultTenantCode.trim() : "",
  }
}

// The login window's choice for a browser sign-in: the one tenant, else the
// default, else it shows its tenant picker. A picker needs an answer in the
// middle of the sign-in, which magpie's "auto" method has no place for, so
// a sign-in that would need one is refused with the list instead.
export function pickOAuthTenant({ items = [], defaultTenantCode = "" } = {}) {
  if (items.length === 0) return { error: "登录成功，但灵基没有返回可用租户。请在灵基客户端里确认账号所属租户。" }
  if (items.length === 1) return { tenant: items[0] }
  const want = String(defaultTenantCode ?? "").trim()
  const hit = want ? items.find((t) => [t.tenantCode, t.tenantId].some((v) => String(v ?? "").trim() === want)) : null
  if (hit) return { tenant: hit }
  return {
    error:
      `该账号属于多个租户（${tenantList(items)}），灵基也没有给出默认租户。` +
      "请先在灵基客户端里登录一次并选好租户（那次选择会存成默认租户），再回来登录。",
  }
}

export async function oauthLogin({ code, state, tenantId, setDefaultTenant = false }, jar) {
  const body = { code, state }
  if (tenantId) body.tenantId = tenantId
  // the login window keeps a tenant picked on its picker as the default
  if (setDefaultTenant) body.setDefaultTenant = true
  return requestJson(
    jar,
    `${authBase()}/oauth2/login`,
    {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(body),
    },
    20000,
  )
}

// /oauth2/login response -> magpie account. The tenant was chosen before
// the call (user-tenants), so there is nothing to switch here.
export async function finishOAuthLogin(login, { tenant = null, jar } = {}) {
  if (!login || typeof login !== "object") throw new CloudError("登录响应为空")
  const kworkToken = typeof login.token === "string" ? login.token : ""
  if (!kworkToken) {
    if (login.needSelectTenant) {
      throw new CloudError("这个账号需要先选择租户。请在灵基客户端里登录一次并选好租户，再回来登录。", 0, "TENANT_REQUIRED")
    }
    throw new CloudError("登录成功，但响应里没有 token")
  }
  const tt = await tenantToken(kworkToken, jar)
  return cloudAccount({ login, tt, kworkToken, tenant, userId: login.userId || "", jar })
}

// ---- requests made by the account -------------------------------------

export function maasHeaders(auth) {
  const h = {}
  const tenantToken = auth?.access || auth?.tenantUserToken
  if (tenantToken) {
    h.Authorization = `Bearer ${tenantToken}`
    h["X-Lingee-Tenant-User-Token"] = tenantToken
  }
  if (auth?.token) h["X-Lingee-Token"] = auth.token
  if (auth?.tenantId) h["X-Lingee-Tenant-Id"] = auth.tenantId
  if (auth?.tenantAccountId) h["X-Lingee-Account-Id"] = auth.tenantAccountId
  if (auth?.userId) h["X-Lingee-User-Id"] = auth.userId
  return h
}

export function kworkHeaders(auth) {
  const h = { Accept: "application/json" }
  if (auth?.token) {
    h.Authorization = `Bearer ${auth.token}`
    h.Cookie = `kwork_token=${auth.token}`
  }
  return h
}

export async function fetchPoints(auth) {
  if (!auth?.token) throw new CloudError("这个账号没有云端令牌，无法读取积分", 401, "NO_TOKEN")
  const res = await fetch(`${cloudBase()}/work/user/points`, {
    headers: { ...kworkHeaders(auth), "User-Agent": LINGEE_UA },
    signal: AbortSignal.timeout(10000),
  })
  const text = await res.text()
  let data = {}
  try {
    data = text ? JSON.parse(text) : {}
  } catch {
    throw new CloudError(`积分接口返回了非 JSON 响应（HTTP ${res.status}）`, res.status)
  }
  if (!res.ok) throw new CloudError(data.message || `读取积分失败（HTTP ${res.status}）`, res.status)
  return data
}

// The web UI's points card reads exactly these five fields.
export function pointsUsage(points, auth = {}) {
  const num = (v) => {
    const n = typeof v === "number" ? v : Number(v)
    return Number.isFinite(n) && n > 0 ? n : 0
  }
  const total = num(points?.totalPoints)
  const used = num(points?.usedPoints)
  const sharedTotal = num(points?.sharedQuota)
  const sharedUsed = num(points?.sharedUsed)
  const until = msOf(points?.expireDate)
  const resetsAt = until ? new Date(until).toISOString() : undefined
  // The shared pool stays beside the subscription, out of routing (magpie
  // reads no window set aside), while the subscription has points. Once it
  // is spent, routing reads the pool instead; the subscription is still
  // shown, at 100%.
  const depleted = points?.depleted === true || points?.depleted === "true"
  const sharedActive =
    (total <= 0 || used >= total) && sharedTotal > 0 && sharedUsed < sharedTotal && !depleted
  const windows = []
  if (total > 0) {
    windows.push({
      name: "订阅积分",
      amount: used,
      limit: total,
      unit: "积分",
      ...(sharedActive ? { aside: true } : {}),
      ...(resetsAt ? { resetsAt } : {}),
    })
  }
  if (sharedTotal > 0) {
    windows.push({
      name: "共享积分",
      amount: sharedUsed,
      limit: sharedTotal,
      unit: "积分",
      ...(sharedActive ? {} : { aside: true }),
      ...(resetsAt ? { resetsAt } : {}),
    })
  }
  const out = {
    plan: String(auth.tenantName || "灵基"),
    ...(auth.displayName || auth.username ? { user: String(auth.displayName || auth.username) } : {}),
    ...(until ? { until: new Date(until).toISOString() } : {}),
    windows,
  }
  if (windows.length === 0) out.error = "灵基没有返回可用的积分额度"
  return out
}

// ---- Growth Program: daily check-in ------------------------------------
// The dashboard's own calls (dist/renderer/windows/dashboard.js):
// GET /api/discovery/growth/user/overview says whether today is signed in;
// POST /api/discovery/growth/user/sign-in claims the day's points. Both take
// the kwork token as a bearer, exactly like /work/user/points.
function growthUrl(path) {
  return `${cloudBase()}/api/discovery/growth/user${path}`
}

async function growthJson(auth, path, { method = "GET", timeoutMs = 12000 } = {}) {
  if (!auth?.token) throw new CloudError("这个账号没有云端令牌，无法读取成长计划", 401, "NO_TOKEN")
  let res
  try {
    res = await fetch(growthUrl(path), {
      method,
      headers: {
        Authorization: `Bearer ${auth.token}`,
        Accept: "application/json",
        "Accept-Language": LINGEE_ACCEPT_LANGUAGE,
        "User-Agent": LINGEE_UA,
        Cookie: `kwork_token=${auth.token}`,
      },
      signal: AbortSignal.timeout(timeoutMs),
    })
  } catch (e) {
    throw new CloudError(`无法连接灵基成长计划：${e?.message ?? e}`)
  }
  const text = await res.text()
  let data = {}
  try {
    data = text ? JSON.parse(text) : {}
  } catch {
    throw new CloudError(`成长计划返回了非 JSON 响应（HTTP ${res.status}）`, res.status)
  }
  const code = data.error_code ?? data.code
  if (!res.ok || (code != null && String(code) !== "0")) {
    const message =
      data.message || data.error_message || (res.status === 401 ? "灵基登录已过期" : `签到请求失败（HTTP ${res.status}）`)
    throw new CloudError(message, res.status, code != null ? String(code) : "")
  }
  return data.data ?? data
}

export async function fetchGrowthOverview(auth) {
  return growthJson(auth, "/overview")
}

export async function claimDailySignIn(auth) {
  return growthJson(auth, "/sign-in", { method: "POST" })
}

export async function fetchTenantCatalog(auth, env = process.env.LINGEE_ENV || "production") {
  if (!auth?.access && !auth?.token) throw new CloudError("这个账号没有云端令牌，无法读取模型目录", 401, "NO_TOKEN")
  const query = new URLSearchParams({ env: String(env) })
  // The client asks with the tenant id: the tenant's own rows then take the
  // place of the shared ones for the same level.
  if (auth?.tenantId) query.set("tenantId", String(auth.tenantId))
  const res = await fetch(`${maasBase()}/lingee/model-config?${query}`, {
    headers: {
      ...maasHeaders(auth),
      Accept: "application/json",
      "User-Agent": LINGEE_UA,
      ...(auth?.token ? { Cookie: `kwork_token=${auth.token}` } : {}),
    },
    signal: AbortSignal.timeout(12000),
  })
  const text = await res.text()
  let data = {}
  try {
    data = text ? JSON.parse(text) : {}
  } catch {
    throw new CloudError(`模型目录返回了非 JSON 响应（HTTP ${res.status}）`, res.status)
  }
  if (!res.ok || (data.code != null && Number(data.code) !== 200)) {
    throw new CloudError(data.message || `读取模型目录失败（HTTP ${res.status}）`, res.status)
  }
  return data
}

// ---- the tenant's model catalog -----------------------------------------
// The catalog lists every capability key of every model the tenant has, each
// with the domain, level and scene it serves. The desktop client's 开发 model
// picker (lingeebuild's own web UI) asks for it with the tenant id
// (?env=production&tenantId=…) and offers the rows of the "build" domain: the
// tenant's own rows, then the shared rows of the default scene, ordered by
// level (the fast / deep / expert tiers, then the models) and by the row's
// orderNumber. A row carries what the client shows for its entry: the points
// rate, the limits and modalities (capability, a JSON string), the reasoning
// efforts the user may pick (modelLevelProps) and the upstream defaults of
// the row (customProperties).

// The domains a chat turn's key may come from, best first: the harness turn
// key of the level when there is one, else the entry's own build key, which
// is what the desktop client sends. Upstream takes every one of them
// (checked with a real account); they differ only in the defaults their row
// carries.
const TURN_DOMAINS = ["work_manage", "work", "task", "work_daily_office", "manage_ling"]

const BUILD_DOMAINS = new Set(["build", "build_kd_claude"])
// The tiers the picker groups above the models. They offer no reasoning
// effort of their own, whatever their row says.
const TIER_RANK = { fast: 0, deep: 1, expert: 2 }
const EFFORTS = new Set(["low", "medium", "high", "xhigh", "max"])
// A row that lists no efforts still gets these three in the client: GLM-5.4's
// row says nothing, and its picker offers 低 / 高 / 极致.
const UNLISTED_EFFORTS = ["low", "high", "max"]
// The context windows the client offers: these four steps, up to what the
// row's capability allows (1M when it says nothing), plus that limit itself
// when it is not one of them. The picker's own choice is the lowest, 200K.
const CONTEXT_STEPS = [200000, 400000, 600000, 1000000]
const CONTEXT_CEILING = 1000000
const CONTEXT_DEFAULT = 200000

function text(value) {
  return String(value ?? "").trim()
}

function tierRank(level) {
  return Object.hasOwn(TIER_RANK, level) ? TIER_RANK[level] : 99
}

function numberOf(value) {
  const n = typeof value === "number" ? value : Number(value)
  return Number.isFinite(n) && n > 0 ? n : null
}

function objectOf(value) {
  return value && typeof value === "object" && !Array.isArray(value) ? value : null
}

// capability is a JSON string on the row, empty or null when the catalog has
// none for it.
function capabilityOf(row) {
  const raw = row?.capability
  if (typeof raw === "string" && raw.trim()) {
    try {
      return objectOf(JSON.parse(raw))
    } catch {
      return null
    }
  }
  return objectOf(raw)
}

function usableRow(row) {
  if (!row || typeof row !== "object") return false
  if (row.enabled === false || row.enabled === "false" || row.enabled === 0) return false
  if (row.modelType && row.modelType !== "LLM") return false
  const modelId = String(row.modelId ?? "")
  if (!modelId || modelId.startsWith("lg:")) return false
  return !/text2image|seedream/i.test(`${modelId} ${row.lingeeModelId ?? ""}`)
}

// The picker's rows, in the client's order: the tenant's own rows first,
// then the shared rows of the default scene. Without a tenant id (a catalog
// read without one) the rows that name a tenant or a sub-domain of their own
// stand in for the first group.
function pickerRows(usable, tenantId) {
  const build = usable.filter((r) => BUILD_DOMAINS.has(text(r.domain)))
  const tenant = text(tenantId)
  const own = build.filter((r) =>
    tenant
      ? text(r.subDomain) === tenant || text(r.tenantId) === tenant
      : !!(r.tenantId || (r.subDomain && text(r.subDomain) !== "default")),
  )
  const shared = build.filter((r) => text(r.scene) === "default" && text(r.subDomain) === "default" && !r.tenantId)
  return [...own, ...shared]
}

// The context windows the client offers for a row.
function contextSteps(cap) {
  const ceiling = Math.min(numberOf(cap?.limit?.context) ?? CONTEXT_CEILING, CONTEXT_CEILING)
  const steps = CONTEXT_STEPS.filter((step) => step <= ceiling)
  if (!steps.includes(ceiling)) steps.push(ceiling)
  return steps
}

// The reasoning efforts the client offers for a row: the ones its
// modelLevelProps lists, or, for a row that lists none, the three the client
// shows anyway (seen on GLM-5.4). A tier offers none.
function effortsOf(row, level) {
  if (tierRank(level) !== 99) return []
  const props = objectOf(row.modelLevelProps) ?? {}
  const listed = Array.isArray(props.reasoningEffortOptions)
    ? props.reasoningEffortOptions.filter((e) => EFFORTS.has(e))
    : []
  return listed.length > 0 ? listed : UNLISTED_EFFORTS
}

// The entry's default effort: the row's own upstream default when it is one
// of the offered efforts, else the one modelLevelProps names.
function effortDefaultOf(row, efforts) {
  const custom = objectOf(row.customProperties) ?? {}
  const props = objectOf(row.modelLevelProps) ?? {}
  return [custom.reasoning_effort, props.reasoningEffortDefault].find((e) => efforts.includes(e)) ?? ""
}

// The row whose key a chat turn of this entry sends: a lg_harness_turn key
// of the same model and level under the best domain, else the entry's own
// build key.
function turnRowOf(same, entry) {
  for (const domain of TURN_DOMAINS) {
    const hit = same.find(
      (r) => text(r.domain) === domain && text(r.subDomain) === "default" && text(r.scene) === "lg_harness_turn",
    )
    if (hit) return hit
  }
  return entry
}

// The output cap the level's chat rows carry, for an entry whose own row and
// chat row say nothing: a tenant's own model has no chat row of its own.
function levelTurnMaxTokens(usable, level) {
  for (const domain of TURN_DOMAINS) {
    const hit = usable.find(
      (r) =>
        text(r.modelLevel) === level &&
        text(r.domain) === domain &&
        text(r.subDomain) === "default" &&
        text(r.scene) === "lg_harness_turn",
    )
    if (hit) return numberOf(objectOf(hit.customProperties)?.max_tokens)
  }
  return null
}

function entryOf(row, usable) {
  const modelId = String(row.modelId)
  const level = text(row.modelLevel)
  const same = usable.filter((r) => String(r.modelId) === modelId && text(r.modelLevel) === level)
  const props = objectOf(row.modelLevelProps) ?? {}
  // the client reads the window and the efforts off the entry's own row
  const own = capabilityOf(row)
  const cap = own ?? same.map(capabilityOf).find(Boolean) ?? null
  const turn = turnRowOf(same, row)
  const turnCustom = objectOf(turn.customProperties) ?? {}
  const input = Array.isArray(cap?.modalities?.input) ? cap.modalities.input : []
  const steps = contextSteps(own)
  const efforts = effortsOf(row, level)
  return {
    modelId,
    level,
    name: String(row.modelLevelDesc || level || modelId),
    // the entry's own key: a tier's is the same for every model that serves it
    key: String(row.lingeeModelId || ""),
    turnId: String(turn.lingeeModelId || row.lingeeModelId || ""),
    // what the row of that key adds to a request that names nothing itself
    turnCustom,
    // 0 a chat turn's own key, 1 the build key itself
    turnRank: turn === row ? 1 : 0,
    order: numberOf(row.orderNumber),
    rate: numberOf(props.rate ?? row.consumptionCoefficient),
    // the largest window the client lets the user pick
    context: steps[steps.length - 1],
    contextOptions: steps,
    contextDefault: [...steps].reverse().find((step) => step <= CONTEXT_DEFAULT) ?? steps[0],
    output: numberOf(cap?.limit?.output) ?? numberOf(turnCustom.max_tokens) ?? levelTurnMaxTokens(usable, level),
    efforts,
    effortDefault: effortDefaultOf(row, efforts),
    image: input.includes("image") || cap?.attachment === true,
    // the catalog says nothing of image input: the built-in table may vouch for it
    imageDeclared: Array.isArray(cap?.modalities?.input) || typeof cap?.attachment === "boolean",
    video: input.includes("video"),
    reasoning: cap?.reasoning !== false,
  }
}

// The picker's order: the tiers, then the models by the row's orderNumber (a
// row without one goes last); the entry with a turn key of its own wins a
// tie, then the name.
function compareEntries(a, b) {
  if (tierRank(a.level) !== tierRank(b.level)) return tierRank(a.level) - tierRank(b.level)
  const order = (e) => e.order ?? Number.POSITIVE_INFINITY
  if (order(a) !== order(b)) return order(a) - order(b)
  if (a.turnRank !== b.turnRank) return a.turnRank - b.turnRank
  return a.name.localeCompare(b.name)
}

// The tenant catalog -> the entries the client's 开发 picker offers, in its
// order. Two models can share one entry (a tier is several models at once):
// it is kept once, with the best turn key of the two.
export function parseTenantCatalog(json, { tenantId = "" } = {}) {
  const usable = (Array.isArray(json?.data) ? json.data : []).filter(usableRow)
  const entries = pickerRows(usable, tenantId).map((r) => entryOf(r, usable))
  entries.sort(compareEntries)
  const keys = new Set()
  const models = new Set()
  return entries.filter((e) => {
    const model = `${e.modelId}/${e.level}`
    if (!e.key || keys.has(e.key) || models.has(model)) return false
    keys.add(e.key)
    models.add(model)
    return true
  })
}

// What the catalog's row for a turn's key adds to the request: its own
// customProperties (enable_thinking, thinking_budget, reasoning_effort,
// tool_stream), each only when the request does not name it. A request that
// already names an effort (magpie's variants) keeps it. `defaults` is that
// row's customProperties; a key the catalog does not list adds nothing.
export function tuneChatBody(text, contentType = "application/json", defaults = null) {
  if (typeof text !== "string" || !/json/i.test(String(contentType))) return text
  let body
  try {
    body = JSON.parse(text)
  } catch {
    return text
  }
  if (!body || typeof body !== "object" || typeof body.model !== "string" || !body.model.startsWith("lg:")) {
    return text
  }
  const row = objectOf(defaults)
  if (!row) return text
  if (typeof row.enable_thinking === "boolean" && body.enable_thinking === undefined && body.thinking === undefined) {
    body.enable_thinking = row.enable_thinking
  }
  if (Number.isFinite(row.thinking_budget) && body.thinking_budget === undefined) {
    body.thinking_budget = row.thinking_budget
  }
  if (typeof row.reasoning_effort === "string" && body.reasoning_effort === undefined) {
    body.reasoning_effort = row.reasoning_effort
  }
  // tool streaming only matters to a request that has tools
  if (
    typeof row.tool_stream === "boolean" &&
    Array.isArray(body.tools) &&
    body.tools.length > 0 &&
    body.tool_stream === undefined
  ) {
    body.tool_stream = row.tool_stream
  }
  return JSON.stringify(body)
}
