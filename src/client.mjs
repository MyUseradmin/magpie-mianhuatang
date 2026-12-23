import { createHash } from "node:crypto";

export const PROVIDER = "mianhuatang";
export const PROVIDER_NAME = "棉花糖";
export const ORIGIN = "https://mianhuatangai.com";
export const API_BASE = `${ORIGIN}/v1`;
export const WEBSITE = ORIGIN;
export const LOGIN_URL = `${ORIGIN}/sign-in`;
export const SDK = "@ai-sdk/openai-compatible";
export const VERSION = "0.2.2";
export const REQUEST_TIMEOUT_MS = 15_000;

export class HttpError extends Error {
  constructor(
    message,
    { status = 0, code = "", payload, setCookies = [] } = {},
  ) {
    super(message);
    this.name = "HttpError";
    this.status = status;
    this.code = code;
    this.payload = payload;
    this.setCookies = setCookies;
  }
}

export class AuthExpiredError extends Error {
  constructor(message = "棉花糖网页登录已失效，请在 Magpie 中重新登录棉花糖") {
    super(message);
    this.name = "AuthExpiredError";
    this.signIn = "expired";
  }
}

export function cleanMessage(value, fallback = "请求失败") {
  const text = String(value ?? "")
    .replace(/[\u0000-\u001f\u007f]/g, " ")
    .replace(/\s+/g, " ")
    .trim();
  return (text || fallback).slice(0, 300);
}

export function redact(text, ...secrets) {
  let value = String(text ?? "");
  const values = secrets
    .flat(Infinity)
    .filter((item) => typeof item === "string" && item.length >= 3)
    .sort((a, b) => b.length - a.length);
  for (const secret of values) value = value.split(secret).join("[redacted]");
  return value
    .replace(/(Bearer\s+)[A-Za-z0-9._~+/=-]+/gi, "$1[redacted]")
    .replace(/\bsk-[A-Za-z0-9._-]{8,}\b/gi, "[redacted]")
    .replace(
      /((?:cookie|set-cookie|authorization|access_token|refresh_token|session_sid)\s*[:=]\s*)[^\r\n,;}]+/gi,
      "$1[redacted]",
    )
    .replace(
      /(["'](?:cookie|set-cookie|authorization|access_token|refresh_token|api_?key|password|sid)["']\s*:\s*["'])[^"']*(["'])/gi,
      "$1[redacted]$2",
    );
}

export function sha256Hex(value) {
  return createHash("sha256").update(String(value)).digest("hex");
}

export function fingerprint(value, length = 24) {
  return sha256Hex(value).slice(0, length);
}

export function assertSiteUrl(raw) {
  let url;
  try {
    url = new URL(String(raw));
  } catch {
    throw new Error("棉花糖接口地址无效");
  }
  if (url.protocol !== "https:") throw new Error("棉花糖接口必须使用 HTTPS");
  if (url.hostname !== "mianhuatangai.com") {
    throw new Error("棉花糖接口主机不在允许列表中");
  }
  if (url.port) throw new Error("棉花糖接口不能指定自定义端口");
  if (url.username || url.password) {
    throw new Error("棉花糖接口不能包含账号信息");
  }
  return url;
}

export function siteUrl(path) {
  return assertSiteUrl(path.startsWith("http") ? path : `${ORIGIN}${path}`).href;
}

export function requestSignal(signal, timeoutMs = REQUEST_TIMEOUT_MS) {
  const timeout = AbortSignal.timeout(timeoutMs);
  return signal && typeof AbortSignal.any === "function"
    ? AbortSignal.any([signal, timeout])
    : signal ?? timeout;
}

export function extractSetCookies(headers) {
  if (!headers) return [];
  if (typeof headers.getSetCookie === "function") {
    const values = headers.getSetCookie();
    if (Array.isArray(values)) return values.filter(Boolean).map(String);
  }
  const raw = headers.get?.("set-cookie");
  if (!raw) return [];
  return String(raw)
    .split(/,(?=\s*[^;=,\s]+\s*=)/)
    .map((item) => item.trim())
    .filter(Boolean);
}

function safeCookiePart(value) {
  const text = String(value ?? "");
  return text && !/[\u0000-\u001f\u007f;,\\]/.test(text) ? text : "";
}

export function cookieHeaderFromBrowserCookies(
  cookies,
  siteHost = "mianhuatangai.com",
) {
  const host = String(siteHost).toLowerCase();
  const rows = (Array.isArray(cookies) ? cookies : [])
    .filter((cookie) => {
      const domain = String(cookie?.domain ?? "")
        .trim()
        .toLowerCase()
        .replace(/^\./, "");
      const name = safeCookiePart(cookie?.name);
      const value = safeCookiePart(cookie?.value);
      return (
        domain &&
        name &&
        value &&
        (host === domain || host.endsWith(`.${domain}`))
      );
    })
    .sort((a, b) => String(b.path ?? "").length - String(a.path ?? "").length);
  const seen = new Set();
  const parts = [];
  for (const cookie of rows) {
    const name = safeCookiePart(cookie.name);
    if (seen.has(name)) continue;
    seen.add(name);
    parts.push(`${name}=${safeCookiePart(cookie.value)}`);
  }
  return parts.join("; ");
}

export function parseCookieHeader(header) {
  const map = new Map();
  for (const part of String(header ?? "").split(";")) {
    const index = part.indexOf("=");
    if (index <= 0) continue;
    const name = safeCookiePart(part.slice(0, index).trim());
    const value = safeCookiePart(part.slice(index + 1).trim());
    if (name && value && !map.has(name)) map.set(name, value);
  }
  return map;
}

export function mergeCookieHeader(existing, setCookies) {
  const map = parseCookieHeader(existing);
  for (const item of Array.isArray(setCookies) ? setCookies : []) {
    const first = String(item ?? "").split(";")[0];
    const index = first.indexOf("=");
    if (index <= 0) continue;
    const name = safeCookiePart(first.slice(0, index).trim());
    const value = safeCookiePart(first.slice(index + 1).trim());
    if (!name) continue;
    const attrs = String(item).toLowerCase();
    const maxAge = attrs.match(/max-age=(-?\d+)/);
    const expired = maxAge && Number(maxAge[1]) <= 0;
    const expires = attrs.match(/expires=([^;]+)/);
    const expiresPast =
      expires && Number.isFinite(Date.parse(expires[1])) && Date.parse(expires[1]) <= Date.now();
    if (!value || expired || expiresPast) map.delete(name);
    else map.set(name, value);
  }
  return [...map].map(([name, value]) => `${name}=${value}`).join("; ");
}

async function readPayload(response) {
  let text = "";
  try {
    text = await response.text();
  } catch {
    return undefined;
  }
  if (!text.trim()) return undefined;
  try {
    return JSON.parse(text);
  } catch {
    return undefined;
  }
}

export async function requestJson(
  fetchImpl,
  url,
  {
    method = "GET",
    headers = {},
    body,
    signal,
    timeoutMs = REQUEST_TIMEOUT_MS,
    secrets = [],
  } = {},
) {
  const target = assertSiteUrl(url);
  const init = {
    method,
    redirect: "error",
    headers: {
      accept: "application/json",
      "user-agent": `magpie-mianhuatang/${VERSION}`,
      ...headers,
    },
    signal: requestSignal(signal, timeoutMs),
  };
  if (body !== undefined) {
    init.headers["content-type"] = "application/json";
    init.body = JSON.stringify(body);
  }
  let response;
  try {
    response = await fetchImpl(target.href, init);
  } catch (error) {
    if (signal?.aborted) throw error;
    throw new Error(
      cleanMessage(
        redact(error?.message || "无法连接棉花糖", ...secrets),
        "无法连接棉花糖",
      ),
    );
  }
  const payload = await readPayload(response);
  const setCookies = extractSetCookies(response.headers);
  if (!response.ok) {
    const fallback = `棉花糖接口返回 HTTP ${response.status}`;
    const detail =
      typeof payload?.message === "string"
        ? payload.message
        : typeof payload?.error?.message === "string"
          ? payload.error.message
          : "";
    throw new HttpError(
      cleanMessage(
        redact(
          `HTTP ${response.status}${detail ? `: ${detail}` : ""}`,
          ...secrets,
        ),
        fallback,
      ),
      {
        status: response.status,
        code: String(payload?.code ?? payload?.error?.code ?? ""),
        payload,
        setCookies,
      },
    );
  }
  return { status: response.status, payload, setCookies };
}

export async function requestApiData(
  fetchImpl,
  path,
  { secrets = [], ...options } = {},
) {
  const result = await requestJson(fetchImpl, siteUrl(path), options);
  if (result.payload?.success !== true) {
    const fallback = "棉花糖接口返回了无效响应";
    const message =
      typeof result.payload?.message === "string"
        ? result.payload.message
        : fallback;
    throw new HttpError(
      cleanMessage(redact(message, ...secrets), fallback),
      {
        status: result.status,
        code: String(result.payload?.code ?? ""),
        payload: result.payload,
        setCookies: result.setCookies,
      },
    );
  }
  return { ...result, data: result.payload.data };
}

export function isAuthFailure(error) {
  return (
    error?.status === 401 ||
    error?.status === 403 ||
    /^(?:AUTH_|UNAUTHORIZED$|INVALID_TOKEN$|TOKEN_EXPIRED$)/i.test(
      String(error?.code ?? ""),
    )
  );
}

export function cleanApiKey(value) {
  let key = String(value ?? "").trim();
  if (key.toLowerCase().startsWith("bearer ")) key = key.slice(7).trim();
  if (
    key.length >= 2 &&
    ((key.startsWith('"') && key.endsWith('"')) ||
      (key.startsWith("'") && key.endsWith("'")))
  ) {
    key = key.slice(1, -1).trim();
  }
  return /^sk-[A-Za-z0-9._-]{8,}$/.test(key) ? key : "";
}

