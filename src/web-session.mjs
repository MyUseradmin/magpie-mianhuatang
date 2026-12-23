import {
  API_BASE,
  AuthExpiredError,
  ORIGIN,
  PROVIDER,
  REQUEST_TIMEOUT_MS,
  cleanApiKey,
  cleanMessage,
  fingerprint,
  isAuthFailure,
  mergeCookieHeader,
  redact,
  requestApiData,
  requestJson,
  sha256Hex,
} from "./client.mjs";
import { fetchModelIds } from "./models.mjs";

const ACCESS_VERSION = 1;
const DEFAULT_QUOTA_PER_UNIT = 500_000;

export function encodeAccess(token, sid) {
  return JSON.stringify({ v: ACCESS_VERSION, token, sid });
}

export function decodeAccess(value) {
  const raw = String(value ?? "").trim();
  if (!raw) return null;
  try {
    const parsed = JSON.parse(raw);
    if (
      parsed?.v === ACCESS_VERSION &&
      typeof parsed.token === "string" &&
      parsed.token &&
      typeof parsed.sid === "string"
    ) {
      return { token: parsed.token, sid: parsed.sid };
    }
  } catch {}
  return { token: raw, sid: "" };
}

export function authBundleToRecord(bundle, { cookieHeader = "", key = "", tokenId = "" } = {}) {
  if (!bundle || typeof bundle !== "object") {
    throw new Error("棉花糖登录响应无效");
  }
  const token = String(bundle.access_token ?? "").trim();
  const type = String(bundle.token_type ?? "").trim();
  const publicId = String(bundle.user?.public_id ?? "").trim();
  const sid = String(bundle.session?.sid ?? "").trim();
  const expires = toEpochMs(bundle.access_expires_at);
  if (!token || !/^Bearer$/i.test(type) || !publicId || !sid || expires <= 0) {
    throw new Error("棉花糖登录响应缺少必要字段");
  }
  return {
    publicId,
    sid,
    token,
    expires,
    bundle,
    access: encodeAccess(token, sid),
    refresh: String(cookieHeader ?? ""),
    key,
    tokenId,
  };
}

export function authRecordFromLogin({
  bundle,
  cookieHeader,
  key,
  tokenId,
}) {
  const parsed = authBundleToRecord(bundle, { cookieHeader, key, tokenId });
  if (!key) throw new Error("棉花糖登录后没有可用的 API Key");
  return {
    key,
    access: parsed.access,
    refresh: parsed.refresh,
    expires: parsed.expires,
    accountId: accountLabel(key),
    uid: browserAccountUid(parsed.publicId, tokenId),
  };
}

export function manualAuthRecord(key) {
  const clean = cleanApiKey(key);
  if (!clean) throw new Error("棉花糖 API Key 格式无效");
  return {
    key: clean,
    accountId: accountLabel(clean),
    uid: `mht-key-${fingerprint(clean)}`,
  };
}

export function accountLabel(key) {
  return `棉花糖 · Key ${String(key).slice(-4)}`;
}

export function browserAccountUid(publicId, tokenId) {
  return `mht-${fingerprint(`${publicId}:${tokenId}`)}`;
}

function toEpochMs(value) {
  const number = Number(value);
  if (!Number.isFinite(number) || number <= 0) return 0;
  return Math.round(number > 1e12 ? number : number * 1000);
}

function responseDetail(payload) {
  for (const value of [
    payload?.message,
    payload?.error?.message,
    payload?.code,
    payload?.error?.code,
  ]) {
    if (typeof value === "string" && value.trim()) return value.trim();
  }
  return "";
}

async function refreshOnce({
  cookieHeader,
  sid,
  fetchImpl,
  signal,
  secrets,
}) {
  const headers = {
    cookie: cookieHeader,
    "cache-control": "no-store",
    origin: ORIGIN,
    referer: `${ORIGIN}/`,
  };
  if (sid) headers["x-auth-session"] = sid;
  return requestJson(fetchImpl, `${ORIGIN}/api/user/auth/refresh`, {
    method: "POST",
    headers,
    signal,
    secrets: [...secrets, cookieHeader, sid],
  });
}

export async function refreshWebSession(
  refreshCookie,
  { sid = "", fetchImpl = fetch, signal, secrets = [] } = {},
) {
  let cookieHeader = String(refreshCookie ?? "").trim();
  if (!cookieHeader) throw new AuthExpiredError();
  const extraSecrets = [...secrets, cookieHeader, sid].filter(Boolean);
  let result;
  let retried = false;
  for (;;) {
    try {
      result = await refreshOnce({
        cookieHeader,
        sid: retried ? "" : sid,
        fetchImpl,
        signal,
        secrets: extraSecrets,
      });
    } catch (error) {
      const code = String(error?.code ?? "");
      if (
        error?.status === 409 &&
        (code === "AUTH_SESSION_MISMATCH" || code === "AUTH_REFRESH_RACE") &&
        !retried
      ) {
        retried = true;
        if (code === "AUTH_REFRESH_RACE") {
          await new Promise((resolve) => setTimeout(resolve, 250));
        }
        continue;
      }
      if (isAuthFailure(error) || /^AUTH_/.test(code)) {
        throw new AuthExpiredError();
      }
      throw error;
    }
    break;
  }
  if (result.payload?.success !== true) {
    const code = String(result.payload?.code ?? "");
    if (/^AUTH_/.test(code)) throw new AuthExpiredError();
    throw new Error(
      cleanMessage(
        redact(
          responseDetail(result.payload) || "棉花糖网页登录刷新失败",
          ...extraSecrets,
        ),
        "棉花糖网页登录刷新失败",
      ),
    );
  }
  const bundle = result.payload.data;
  const parsed = authBundleToRecord(bundle, { cookieHeader });
  cookieHeader = mergeCookieHeader(cookieHeader, result.setCookies);
  return {
    access: encodeAccess(parsed.token, parsed.sid),
    refresh: cookieHeader,
    expires: parsed.expires,
    bundle: parsed.bundle,
  };
}

function addSecrets(auth, secrets = []) {
  const access = decodeAccess(auth?.access);
  return [
    ...secrets,
    auth?.key,
    auth?.refresh,
    auth?.access,
    access?.token,
    access?.sid,
  ].filter(Boolean);
}

async function saveAuthRecord(client, record) {
  if (typeof client?.auth?.set !== "function") return;
  let lastError;
  for (const wait of [0, 50, 150]) {
    if (wait) await new Promise((resolve) => setTimeout(resolve, wait));
    try {
      await client.auth.set({ path: { id: PROVIDER }, body: record });
      return;
    } catch (error) {
      lastError = error;
    }
  }
  throw Object.assign(
    new AuthExpiredError("棉花糖登录状态刷新后保存失败，请重新登录棉花糖"),
    { cause: lastError },
  );
}

async function renewInScope({
  current,
  client,
  fetchImpl,
  signal,
  secrets,
}) {
  const renew = async (stored) => {
    const base =
      stored && typeof stored === "object" ? { ...current, ...stored } : current;
    const parsed = decodeAccess(base.access);
    if (
      parsed?.token &&
      base.access !== current.access &&
      Number(base.expires) > Date.now() + 30_000
    ) {
      return { record: base, renewed: true };
    }
    const next = await refreshWebSession(base.refresh, {
      sid: parsed?.sid ?? "",
      fetchImpl,
      signal,
      secrets: addSecrets(base, secrets),
    });
    const record = {
      ...base,
      access: next.access,
      refresh: next.refresh,
      expires: next.expires,
    };
    await saveAuthRecord(client, record);
    return { record, renewed: true };
  };

  if (typeof client?.auth?.lock === "function") {
    let ran = false;
    const result = await client.auth.lock(
      { path: { id: PROVIDER } },
      async (stored) => {
        ran = true;
        if (!stored || typeof stored !== "object") {
          throw new AuthExpiredError();
        }
        return renew(stored);
      },
    );
    if (ran && result?.record) return result;
  }
  return renew(current);
}

export async function requestWithWebSession({
  current,
  path,
  method = "GET",
  body,
  fetchImpl = fetch,
  client,
  signal,
  secrets = [],
  operation = "读取棉花糖数据",
}) {
  let record = { ...current };
  const budget = { used: false, renewed: false };
  const secretValues = addSecrets(record, secrets);
  let access = decodeAccess(record.access);
  if (!access?.token || (Number(record.expires) > 0 && Number(record.expires) <= Date.now() + 5_000)) {
    if (!record.refresh) throw new AuthExpiredError();
    const renewed = await renewInScope({
      current: record,
      client,
      fetchImpl,
      signal,
      secrets: secretValues,
    });
    record = renewed.record;
    budget.used = true;
    budget.renewed = true;
    access = decodeAccess(record.access);
  }

  for (;;) {
    if (!access?.token) throw new AuthExpiredError();
    try {
      const headers = {
        authorization: `Bearer ${access.token}`,
        origin: ORIGIN,
        referer: `${ORIGIN}/`,
      };
      if (record.refresh) headers.cookie = record.refresh;
      const result = await requestApiData(fetchImpl, path, {
        method,
        body,
        signal,
        headers,
        secrets: addSecrets(record, secretValues),
      });
      return { ...result, data: result.data, current: record, renewed: budget.renewed };
    } catch (error) {
      if (signal?.aborted) throw error;
      if (!isAuthFailure(error)) throw error;
      if (budget.used) throw new AuthExpiredError();
      const renewed = await renewInScope({
        current: record,
        client,
        fetchImpl,
        signal,
        secrets: addSecrets(record, secretValues),
      });
      record = renewed.record;
      budget.used = true;
      budget.renewed = true;
      access = decodeAccess(record.access);
    }
  }
}

function tokenItems(data) {
  if (Array.isArray(data?.items)) return data.items;
  if (Array.isArray(data)) return data;
  return [];
}

export async function listTokens({
  current,
  fetchImpl,
  client,
  signal,
  secrets = [],
}) {
  const all = [];
  let record = current;
  let total = Infinity;
  for (let page = 1; page <= 10; page += 1) {
    const result = await requestWithWebSession({
      current: record,
      path: `/api/token/?p=${page}&size=100`,
      fetchImpl,
      client,
      signal,
      secrets,
      operation: "读取棉花糖 API Key 列表",
    });
    record = result.current;
    const rows = tokenItems(result.data);
    all.push(...rows);
    const reported = Number(result.data?.total);
    if (Number.isFinite(reported) && reported >= 0) total = reported;
    if (rows.length < 100 || all.length >= total) break;
  }
  return { tokens: all, current: record };
}

export function tokenUsable(token) {
  if (!token || typeof token !== "object") return false;
  const status = token.status;
  if (!(status === 1 || /^(?:enabled|active)$/i.test(String(status ?? "")))) {
    return false;
  }
  const expired = Number(token.expired_time);
  if (
    Number.isFinite(expired) &&
    expired > 0 &&
    expired <= Math.floor(Date.now() / 1000)
  ) {
    return false;
  }
  if (token.unlimited_quota !== true) {
    const remain = Number(token.remain_quota);
    if (!Number.isFinite(remain) || remain <= 0) return false;
  }
  if (String(token.allow_ips ?? "").trim()) return false;
  return true;
}

export function rankKeyTokens(tokens) {
  return (Array.isArray(tokens) ? tokens : [])
    .filter(tokenUsable)
    .map((token) => {
      const name = String(token.name ?? "");
      const unlimited = token.unlimited_quota === true ? 1 : 0;
      const unrestricted = token.model_limits_enabled === true ? 0 : 1;
      const preferredName = /magpie/i.test(name) ? 1 : 0;
      const created = Number(token.created_time) || 0;
      return {
        token,
        score: unlimited * 4 + unrestricted * 2 + preferredName,
        created,
      };
    })
    .sort((a, b) => b.score - a.score || b.created - a.created)
    .map((item) => item.token);
}

export async function resolveTokenKey({
  id,
  current,
  fetchImpl,
  client,
  signal,
  secrets = [],
}) {
  const result = await requestWithWebSession({
    current,
    path: `/api/token/${encodeURIComponent(String(id))}/key`,
    method: "POST",
    fetchImpl,
    client,
    signal,
    secrets,
    operation: "读取棉花糖 API Key",
  });
  const raw = String(result.data?.key ?? result.data ?? "").trim();
  if (!raw) throw new Error("棉花糖没有返回可用的 API Key");
  const key = raw.startsWith("sk-") ? raw : `sk-${raw}`;
  const clean = cleanApiKey(key);
  if (!clean) throw new Error("棉花糖返回的 API Key 格式无效");
  return { key: clean, current: result.current, renewed: result.renewed };
}

async function autoGroupsAvailable({
  current,
  fetchImpl,
  client,
  signal,
  secrets,
}) {
  try {
    const result = await requestWithWebSession({
      current,
      path: "/api/token/auto-groups",
      fetchImpl,
      client,
      signal,
      secrets,
      operation: "读取棉花糖自动分组",
    });
    const data = result.data;
    if (Array.isArray(data)) return { available: data.length > 0, current: result.current, renewed: result.renewed };
    if (Array.isArray(data?.auto_groups)) return { available: data.auto_groups.length > 0, current: result.current, renewed: result.renewed };
    if (Array.isArray(data?.groups)) return { available: data.groups.length > 0, current: result.current, renewed: result.renewed };
    return { available: false, current: result.current, renewed: result.renewed };
  } catch (error) {
    if (isAuthFailure(error)) throw error;
    return { available: false, current, renewed: false };
  }
}

function nextKeyName(tokens) {
  const names = new Set(
    (Array.isArray(tokens) ? tokens : [])
      .map((token) => String(token?.name ?? "").trim())
      .filter(Boolean),
  );
  if (!names.has("Magpie")) return "Magpie";
  for (let index = 2; index <= 999; index += 1) {
    const candidate = `Magpie ${index}`;
    if (!names.has(candidate)) return candidate;
  }
  return `Magpie ${Date.now()}`;
}

async function createKey({
  tokens,
  current,
  fetchImpl,
  client,
  signal,
  secrets,
}) {
  const groups = await autoGroupsAvailable({
    current,
    fetchImpl,
    client,
    signal,
    secrets,
  });
  const name = nextKeyName(tokens);
  const payload = {
    name,
    remain_quota: 0,
    expired_time: -1,
    unlimited_quota: true,
    model_limits_enabled: false,
    model_limits: "",
    allow_ips: "",
    group: groups.available ? "auto" : "",
    auto_groups: [],
    cross_group_retry: groups.available,
  };
  const created = await requestWithWebSession({
    current: groups.current,
    path: "/api/token/",
    method: "POST",
    body: payload,
    fetchImpl,
    client,
    signal,
    secrets,
    operation: "创建棉花糖 API Key",
  });
  let tokenId = created.data?.id;
  if (tokenId === undefined || tokenId === null || tokenId === "") {
    const fresh = await listTokens({
      current: created.current,
      fetchImpl,
      client,
      signal,
      secrets,
    });
    const found = fresh.tokens
      .filter((token) => String(token?.name ?? "") === name)
      .sort((a, b) => Number(b?.created_time ?? 0) - Number(a?.created_time ?? 0))[0];
    tokenId = found?.id;
  }
  if (tokenId === undefined || tokenId === null || tokenId === "") {
    throw new Error("棉花糖已创建 API Key，但没有返回 Key 编号");
  }
  const resolved = await resolveTokenKey({
    id: tokenId,
    current: created.current,
    fetchImpl,
    client,
    signal,
    secrets,
  });
  const ids = await fetchModelIds({
    key: resolved.key,
    fetchImpl,
    signal,
  });
  return {
    key: resolved.key,
    tokenId: String(tokenId),
    tokenName: name,
    current: resolved.current,
    modelIds: ids,
    renewed: groups.renewed || created.renewed || resolved.renewed,
  };
}

export async function acquireApiKey({
  mode = "auto",
  current,
  fetchImpl,
  client,
  signal,
  secrets = [],
}) {
  const listed = await listTokens({
    current,
    fetchImpl,
    client,
    signal,
    secrets,
  });
  let record = listed.current;
  if (mode !== "new") {
    const candidates = rankKeyTokens(listed.tokens).slice(0, 8);
    for (const token of candidates) {
      try {
        const resolved = await resolveTokenKey({
          id: token.id,
          current: record,
          fetchImpl,
          client,
          signal,
          secrets,
        });
        record = resolved.current;
        const ids = await fetchModelIds({
          key: resolved.key,
          fetchImpl,
          signal,
        });
        return {
          key: resolved.key,
          tokenId: String(token.id),
          tokenName: String(token.name ?? ""),
          current: record,
          modelIds: ids,
          renewed: Boolean(resolved.renewed),
        };
      } catch (error) {
        if (signal?.aborted) throw error;
        if (
          error?.status === 401 ||
          error?.status === 403 ||
          error?.code === "MODEL_CATALOG_EMPTY" ||
          error?.code === "MODEL_CATALOG_INVALID" ||
          error?.status === 400 ||
          error?.status === 404
        ) {
          continue;
        }
        throw error;
      }
    }
  }
  return createKey({
    tokens: listed.tokens,
    current: record,
    fetchImpl,
    client,
    signal,
    secrets,
  });
}

function positiveNumber(value, fallback) {
  const number = Number(value);
  return Number.isFinite(number) && number > 0 ? number : fallback;
}

function trimFixed(value, digits) {
  return value
    .toFixed(digits)
    .replace(/(\.[0-9]*?)0+$/, "$1")
    .replace(/\.$/, "");
}

export function quotaDisplay(quota, siteConfig = {}) {
  const quantity = Number(quota);
  if (!Number.isFinite(quantity) || quantity < 0) return null;
  const quotaPerUnit = positiveNumber(
    siteConfig.quota_per_unit,
    DEFAULT_QUOTA_PER_UNIT,
  );
  const displayType = String(
    siteConfig.quota_display_type || "USD",
  ).toUpperCase();
  if (displayType === "TOKENS") {
    return {
      amount: quantity,
      unit: "tokens",
      text: `${trimFixed(quantity, 0)} tokens`,
    };
  }
  let amount = quantity / quotaPerUnit;
  let symbol = "$";
  let unit = "USD";
  if (displayType === "CNY") {
    amount *= positiveNumber(siteConfig.usd_exchange_rate, 1);
    symbol = "¥";
    unit = "CNY";
  } else if (displayType === "CUSTOM") {
    amount *= positiveNumber(siteConfig.custom_currency_exchange_rate, 1);
    symbol = String(siteConfig.custom_currency_symbol ?? "").trim() || "¤";
    unit = symbol;
  }
  const text =
    unit === symbol || displayType === "CUSTOM"
      ? amount > 0 && amount < 0.0001
        ? `${symbol} <0.0001`
        : `${symbol} ${trimFixed(amount, Math.abs(amount) >= 1 ? 2 : 4)}`
      : amount > 0 && amount < 0.0001
        ? `<${symbol}0.0001`
        : `${symbol}${trimFixed(amount, Math.abs(amount) >= 1 ? 2 : 4)}`;
  return {
    amount: Math.round(amount * 1_000_000) / 1_000_000,
    unit,
    text,
  };
}

export function formatQuota(quota, siteConfig = {}) {
  return quotaDisplay(quota, siteConfig)?.text ?? "";
}

async function fetchSiteConfig(fetchImpl, signal) {
  const result = await requestApiData(fetchImpl, "/api/status", { signal });
  return result.data && typeof result.data === "object" ? result.data : {};
}

function numberOrUndefined(value) {
  const number = Number(value);
  return Number.isFinite(number) && number >= 0 ? number : undefined;
}

function optional(target, values) {
  for (const [key, value] of Object.entries(values)) {
    if (value !== undefined) target[key] = value;
  }
  return target;
}

function hasWebSession(auth) {
  return Boolean(
    (typeof auth?.refresh === "string" && auth.refresh.trim()) ||
      decodeAccess(auth?.access)?.token,
  );
}

export async function runUsage({
  auth,
  client,
  fetchImpl = fetch,
  signal,
}) {
  if (!auth) {
    return { error: "请先登录棉花糖", windows: [], signIn: "expired" };
  }
  if (!hasWebSession(auth)) {
    return {
      error: "纯 API Key 账号不读取网页余额；签到和余额需使用棉花糖网页登录",
      windows: [],
    };
  }
  const secrets = addSecrets(auth);
  try {
    const self = await requestWithWebSession({
      current: auth,
      path: "/api/user/self",
      fetchImpl,
      client,
      signal,
      secrets,
      operation: "读取棉花糖余额",
    });
    const quota = Number(self.data?.quota);
    if (!Number.isFinite(quota) || quota < 0) {
      return { error: "棉花糖账户余额响应无效", windows: [] };
    }
    const site = await fetchSiteConfig(fetchImpl, signal);
    const display = quotaDisplay(quota, site);
    if (!display) return { error: "棉花糖账户余额响应无效", windows: [] };
    return {
      balance: display.text,
      windows: [
        {
          name: "账户余额",
          unit: display.unit,
          balance: display.amount,
          balanceText: display.text,
        },
      ],
      ...(self.renewed ? { signIn: "renewed" } : {}),
    };
  } catch (error) {
    if (signal?.aborted) throw error;
    const expired = error?.signIn === "expired" || isAuthFailure(error);
    return {
      error: expired
        ? "棉花糖网页登录已失效，请在 Magpie 中重新登录棉花糖"
        : cleanMessage(
            redact(error?.message || "棉花糖额度读取失败", ...secrets),
            "棉花糖额度读取失败",
          ),
      windows: [],
      ...(expired ? { signIn: "expired" } : {}),
    };
  }
}

export function checkinDeviceKey(auth) {
  const identity = String(auth?.uid || fingerprint(auth?.key || "anonymous"));
  return `id:${sha256Hex(`mht-checkin:${identity}`).slice(0, 32)}`;
}

function captchaMessage(message) {
  return /captcha|turnstile|验证码|人机验证|verify/i.test(String(message ?? ""));
}

export async function runCheckin({
  auth,
  client,
  magpie,
  fetchImpl = fetch,
  signal,
}) {
  if (!hasWebSession(auth)) {
    if (magpie?.checkinActionRequired === true) {
      return {
        outcome: "action_required",
        message: "请使用棉花糖网页登录接入账号后再签到",
      };
    }
    return {
      outcome: "inactive",
      message: "棉花糖签到需要网页登录态",
    };
  }
  const secrets = addSecrets(auth);
  let renewed = false;
  const finish = (result) =>
    renewed && !result.signIn ? { ...result, signIn: "renewed" } : result;
  try {
    const site = await fetchSiteConfig(fetchImpl, signal);
    if (site.checkin_enabled === false) {
      return finish({ outcome: "inactive", message: "棉花糖签到暂未开放" });
    }
    const statusResult = await requestWithWebSession({
      current: auth,
      path: "/api/user/checkin",
      fetchImpl,
      client,
      signal,
      secrets,
      operation: "读取棉花糖签到状态",
    });
    renewed ||= statusResult.renewed;
    const status = statusResult.data;
    if (!status || typeof status !== "object" || Array.isArray(status)) {
      throw new Error("棉花糖签到状态响应无效");
    }
    const streak = numberOrUndefined(status.streak);
    if (status.checked_in_today === true) {
      return finish({
        outcome: "done",
        message: "棉花糖今天已签到",
        ...(streak !== undefined ? { streak } : {}),
      });
    }
    if (site.turnstile_check === true && site.turnstile_site_key) {
      return finish({
        outcome: "captcha",
        message: "棉花糖签到当前开启人机验证，请在官网手动签到",
      });
    }
    const claimResult = await requestWithWebSession({
      current: statusResult.current,
      path: "/api/user/checkin",
      method: "POST",
      body: { device_key: checkinDeviceKey(auth) },
      fetchImpl,
      client,
      signal,
      secrets,
      operation: "棉花糖签到",
    });
    renewed ||= claimResult.renewed;
    const claim = claimResult.data;
    if (!claim || typeof claim !== "object" || Array.isArray(claim)) {
      throw new Error("棉花糖签到响应无效");
    }
    const claimedStreak = numberOrUndefined(claim.streak) ?? streak;
    const awarded = Number(claim.quota_awarded);
    const reward =
      Number.isFinite(awarded) && awarded > 0
        ? formatQuota(awarded, site)
        : "";
    let message = "棉花糖签到成功";
    if (claim.block_reason === "repeat") {
      message = "已签到；同一网络或设备今日已有账号领奖，本次无奖励，连签保留";
    } else if (claim.block_reason === "budget") {
      message = "已签到；今日签到奖励已发完，本次无奖励，连签保留";
    } else if (reward) {
      message = `棉花糖签到成功，获得 ${reward}`;
    }
    return finish({
      outcome: "claimed",
      message,
      ...(claimedStreak !== undefined ? { streak: claimedStreak } : {}),
    });
  } catch (error) {
    if (signal?.aborted) throw error;
    const expired = error?.signIn === "expired" || isAuthFailure(error);
    const message = cleanMessage(
      redact(error?.message || "棉花糖签到失败", ...secrets),
      "棉花糖签到失败",
    );
    if (!expired && captchaMessage(message)) {
      return finish({
        outcome: "captcha",
        message: "棉花糖要求人机验证，请在官网手动签到",
      });
    }
    return finish({
      outcome: "failed",
      message: expired
        ? "棉花糖网页登录已失效，请在 Magpie 中重新登录棉花糖"
        : message,
      ...(expired ? { signIn: "expired" } : {}),
    });
  }
}

export const _test = {
  DEFAULT_QUOTA_PER_UNIT,
  ACCESS_VERSION,
  toEpochMs,
  responseDetail,
  tokenItems,
  nextKeyName,
};

