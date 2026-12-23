import { execFileSync, spawn } from "node:child_process";
import { existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync } from "node:fs";
import { homedir, tmpdir } from "node:os";
import { join } from "node:path";

import { LOGIN_URL, ORIGIN, cookieHeaderFromBrowserCookies } from "./client.mjs";

export const LOGIN_TIMEOUT_MS = 300_000;

const WINDOWS_BROWSER_PATHS = Object.freeze([
  ["Google", "Chrome", "Application", "chrome.exe"],
  ["Google", "Chrome SxS", "Application", "chrome.exe"],
  ["Microsoft", "Edge", "Application", "msedge.exe"],
  ["Chromium", "Application", "chrome.exe"],
  ["BraveSoftware", "Brave-Browser", "Application", "brave.exe"],
]);

const MAC_BROWSERS = Object.freeze([
  "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome",
  "/Applications/Microsoft Edge.app/Contents/MacOS/Microsoft Edge",
  "/Applications/Chromium.app/Contents/MacOS/Chromium",
  "/Applications/Brave Browser.app/Contents/MacOS/Brave Browser",
]);

const LINUX_BROWSERS = Object.freeze([
  "/usr/bin/google-chrome",
  "/usr/bin/google-chrome-stable",
  "/usr/bin/chromium",
  "/usr/bin/chromium-browser",
  "/usr/bin/microsoft-edge",
  "/usr/bin/microsoft-edge-stable",
  "/usr/bin/brave-browser",
]);

function pause(ms) {
  return new Promise((resolve) => setTimeout(resolve, ms));
}

export function findLoginBrowser({
  env = process.env,
  platform = process.platform,
  homeDirectory = homedir(),
  fileExists = existsSync,
} = {}) {
  const override = String(
    env.MIANHUATANG_LOGIN_BROWSER ||
      env.MAGPIE_MIANHUATANG_BROWSER ||
      env.MAGPIE_BROWSER ||
      "",
  ).trim();
  if (override) return fileExists(override) ? override : "";

  if (platform === "win32") {
    const roots = [
      env.ProgramFiles,
      env["ProgramFiles(x86)"],
      env.LOCALAPPDATA,
      join(homeDirectory, "AppData", "Local"),
    ].filter(Boolean);
    for (const root of roots) {
      for (const parts of WINDOWS_BROWSER_PATHS) {
        const file = join(String(root), ...parts);
        if (fileExists(file)) return file;
      }
    }
    return "";
  }
  if (platform === "darwin") {
    return MAC_BROWSERS.find((file) => fileExists(file)) ?? "";
  }
  return LINUX_BROWSERS.find((file) => fileExists(file)) ?? "";
}

export function loginProfileRoot({
  env = process.env,
  platform = process.platform,
  dirExists = existsSync,
} = {}) {
  const configured = String(
    env.MAGPIE_MIANHUATANG_LOGIN_PROFILE_DIR || "",
  ).trim();
  if (configured) return configured;
  if (platform === "win32" && dirExists("D:\\Codex\\.tmp")) {
    return "D:\\Codex\\.tmp";
  }
  return tmpdir();
}

export function parseDevToolsPort(text) {
  const first = String(text ?? "").split(/\r?\n/)[0]?.trim() ?? "";
  const port = Number(first);
  return Number.isInteger(port) && port > 0 ? port : 0;
}

async function openCdp(
  webSocketUrl,
  { timeoutMs = 5_000, WebSocketImpl = globalThis.WebSocket } = {},
) {
  if (typeof WebSocketImpl !== "function") {
    throw new Error("当前运行时缺少 WebSocket，无法读取浏览器登录状态");
  }
  const socket = new WebSocketImpl(webSocketUrl);
  await new Promise((resolve, reject) => {
    let settled = false;
    const finish = (fn, value) => {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      fn(value);
    };
    const timer = setTimeout(
      () => finish(reject, new Error("浏览器调试接口连接超时")),
      timeoutMs,
    );
    socket.addEventListener("open", () => finish(resolve), { once: true });
    socket.addEventListener(
      "error",
      () => finish(reject, new Error("浏览器调试接口连接失败")),
      { once: true },
    );
  });
  let nextId = 0;
  const pending = new Map();
  socket.addEventListener("message", (event) => {
    let message;
    try {
      message = JSON.parse(String(event.data));
    } catch {
      return;
    }
    const entry = message?.id ? pending.get(message.id) : null;
    if (!entry) return;
    pending.delete(message.id);
    if (message.error) {
      entry.reject(new Error(String(message.error.message || "浏览器调试请求失败")));
    } else {
      entry.resolve(message.result);
    }
  });
  socket.addEventListener("close", () => {
    for (const entry of pending.values()) {
      entry.reject(new Error("浏览器调试连接已关闭"));
    }
    pending.clear();
  });
  return {
    send(method, params = {}, { callTimeoutMs = 5_000 } = {}) {
      return new Promise((resolve, reject) => {
        const id = ++nextId;
        const timer = setTimeout(() => {
          pending.delete(id);
          reject(new Error("浏览器调试请求超时"));
        }, callTimeoutMs);
        pending.set(id, {
          resolve(value) {
            clearTimeout(timer);
            resolve(value);
          },
          reject(error) {
            clearTimeout(timer);
            reject(error);
          },
        });
        try {
          socket.send(JSON.stringify({ id, method, params }));
        } catch (error) {
          clearTimeout(timer);
          pending.delete(id);
          reject(error);
        }
      });
    },
    close() {
      try {
        socket.close();
      } catch {}
    },
  };
}

function killBrowserTree(child, platform) {
  try {
    if (platform === "win32" && child?.pid) {
      execFileSync("taskkill", ["/PID", String(child.pid), "/T", "/F"], {
        stdio: "ignore",
      });
      return;
    }
    child?.kill?.("SIGKILL");
  } catch {
    try {
      child?.kill?.();
    } catch {}
  }
}

export function isExited(child) {
  return !child || child.exitCode !== null && child.exitCode !== undefined;
}

async function removeProfile(profile) {
  for (let attempt = 0; attempt < 20; attempt += 1) {
    try {
      rmSync(profile, { recursive: true, force: true });
      return;
    } catch {
      await pause(250);
    }
  }
}

async function waitForDebugPort(profile, { signal, child, getSpawnError }) {
  const portFile = join(profile, "DevToolsActivePort");
  const deadline = Date.now() + 20_000;
  while (Date.now() < deadline) {
    if (signal?.aborted) throw new Error("读取登录状态已取消");
    const spawnError = getSpawnError();
    if (spawnError) {
      throw new Error(`浏览器启动失败：${String(spawnError.message || spawnError)}`);
    }
    if (isExited(child)) throw new Error("浏览器提前关闭");
    if (existsSync(portFile)) {
      try {
        const port = parseDevToolsPort(readFileSync(portFile, "utf8"));
        if (port) return port;
      } catch {}
    }
    await pause(120);
  }
  throw new Error("浏览器调试端口未就绪");
}

async function stopDebugBrowser(port, child, platform) {
  if (port) {
    try {
      const response = await fetch(`http://127.0.0.1:${port}/json/version`, {
        signal: AbortSignal.timeout(1_500),
      });
      if (response.ok) {
        const payload = await response.json();
        if (payload?.webSocketDebuggerUrl) {
          const cdp = await openCdp(payload.webSocketDebuggerUrl, {
            timeoutMs: 2_000,
          });
          try {
            await cdp.send("Browser.close", {}, { callTimeoutMs: 1_500 });
          } catch {} finally {
            cdp.close();
          }
        }
      }
    } catch {}
  }
  await pause(200);
  if (!isExited(child)) {
    killBrowserTree(child, platform);
    await pause(200);
  }
}

const AUTH_REFRESH_EXPRESSION = `(async () => {
  try {
    const response = await fetch("/api/user/auth/refresh", {
      method: "POST",
      credentials: "include",
      cache: "no-store",
      headers: { "cache-control": "no-store" },
    });
    let body = null;
    try {
      body = await response.json();
    } catch {}
    return { status: response.status, body };
  } catch {
    return { status: 0, body: null };
  }
})()`;

export function authBundleFromEvaluate(value) {
  if (value?.status !== 200 || value?.body?.success !== true) return null;
  const bundle = value.body?.data;
  if (!bundle || typeof bundle !== "object" || Array.isArray(bundle)) {
    return null;
  }
  return bundle;
}

async function findPageTarget(port, fetchImpl = fetch) {
  const response = await fetchImpl(`http://127.0.0.1:${port}/json/list`, {
    signal: AbortSignal.timeout(3_000),
  });
  const targets = await response.json();
  const pages = (Array.isArray(targets) ? targets : []).filter(
    (item) => item?.type === "page" && item?.webSocketDebuggerUrl,
  );
  return (
    pages.find((item) => String(item.url ?? "").startsWith(ORIGIN)) ??
    pages[0] ??
    null
  );
}

export async function createCdpLoginClient(
  port,
  {
    WebSocketImpl = globalThis.WebSocket,
    fetchImpl = fetch,
  } = {},
) {
  const target = await findPageTarget(port, fetchImpl);
  if (!target?.webSocketDebuggerUrl) {
    throw new Error("登录窗口页面尚未就绪");
  }
  const cdp = await openCdp(target.webSocketDebuggerUrl, {
    WebSocketImpl,
  });
  await cdp.send("Network.enable", {}, { callTimeoutMs: 3_000 }).catch(() => {});
  let closed = false;
  return {
    async bringToFront() {
      await cdp.send("Page.bringToFront", {}, { callTimeoutMs: 3_000 });
    },
    async refreshAuth() {
      const location = await cdp.send(
        "Runtime.evaluate",
        { expression: "location.origin", returnByValue: true },
        { callTimeoutMs: 3_000 },
      );
      if (location?.result?.value !== ORIGIN) return null;
      const evaluated = await cdp.send(
        "Runtime.evaluate",
        {
          expression: AUTH_REFRESH_EXPRESSION,
          awaitPromise: true,
          returnByValue: true,
        },
        { callTimeoutMs: 6_000 },
      );
      return authBundleFromEvaluate(evaluated?.result?.value);
    },
    async readCookies() {
      let cookies = [];
      try {
        const result = await cdp.send(
          "Network.getAllCookies",
          {},
          { callTimeoutMs: 5_000 },
        );
        cookies = Array.isArray(result?.cookies) ? result.cookies : [];
      } catch {}
      if (!cookies.length) {
        const versionResponse = await fetchImpl(
          `http://127.0.0.1:${port}/json/version`,
          { signal: AbortSignal.timeout(3_000) },
        );
        const version = await versionResponse.json();
        if (version?.webSocketDebuggerUrl) {
          const browserCdp = await openCdp(version.webSocketDebuggerUrl, {
            WebSocketImpl,
          });
          try {
            const result = await browserCdp.send(
              "Storage.getCookies",
              {},
              { callTimeoutMs: 5_000 },
            );
            cookies = Array.isArray(result?.cookies) ? result.cookies : [];
          } finally {
            browserCdp.close();
          }
        }
      }
      return cookieHeaderFromBrowserCookies(cookies);
    },
    close() {
      if (closed) return;
      closed = true;
      cdp.close();
    },
  };
}

export async function waitForLoginReady({
  createClient,
  child,
  isStopped = () => false,
  getSpawnError = () => null,
  signal,
  timeoutMs = LOGIN_TIMEOUT_MS,
  pollMs = 350,
  now = () => Date.now(),
  sleep = pause,
} = {}) {
  const deadline = now() + timeoutMs;
  let client = null;
  try {
    for (;;) {
      if (signal?.aborted || isStopped()) {
        throw new Error("棉花糖登录已取消");
      }
      const spawnError = getSpawnError();
      if (spawnError) {
        throw new Error(
          `棉花糖登录窗口启动失败：${String(spawnError.message || spawnError)}`,
        );
      }
      if (isExited(child)) {
        throw new Error(
          "登录尚未完成：登录窗口已关闭，请重新打开并完成登录",
        );
      }
      if (now() >= deadline) {
        throw new Error("等待棉花糖登录超时，请重新打开并完成登录");
      }
      try {
        if (!client) {
          client = await createClient();
          await client?.bringToFront?.().catch(() => {});
        }
        const bundle = await client.refreshAuth();
        if (bundle) {
          const cookies = await client.readCookies();
          if (cookies) return { cookies, bundle };
        }
      } catch {
        client?.close?.();
        client = null;
      }
      await sleep(pollMs);
    }
  } finally {
    client?.close?.();
  }
}

export function buildLoginArgs(profile, url = LOGIN_URL) {
  return [
    "--remote-debugging-port=0",
    "--remote-allow-origins=*",
    `--user-data-dir=${profile}`,
    "--no-first-run",
    "--no-default-browser-check",
    "--disable-sync",
    "--disable-extensions",
    "--disable-background-mode",
    "--window-size=1180,820",
    "--new-window",
    url,
  ];
}

export function launchLoginBrowser({
  url = LOGIN_URL,
  platform = process.platform,
  env = process.env,
  homeDirectory = homedir(),
  spawnProcess = spawn,
  browserExists = existsSync,
  WebSocketImpl = globalThis.WebSocket,
} = {}) {
  const executable = findLoginBrowser({
    env,
    platform,
    homeDirectory,
    fileExists: browserExists,
  });
  if (!executable) {
    throw new Error(
      "未找到 Chrome / Edge / Chromium，无法打开棉花糖登录窗口",
    );
  }
  const root = loginProfileRoot({ env, platform });
  mkdirSync(root, { recursive: true });
  const profile = mkdtempSync(join(root, "magpie-mianhuatang-login-"));
  const child = spawnProcess(executable, buildLoginArgs(profile, url), {
    stdio: "ignore",
    windowsHide: false,
  });
  let spawnError = null;
  child?.on?.("error", (error) => {
    spawnError = error;
  });
  let stopped = false;
  let stopPromise = null;
  let port = 0;

  function stop() {
    if (stopPromise) return stopPromise;
    stopped = true;
    stopPromise = (async () => {
      await stopDebugBrowser(port, child, platform);
      await removeProfile(profile);
    })();
    return stopPromise;
  }

  async function waitForLogin({
    signal,
    timeoutMs = LOGIN_TIMEOUT_MS,
    createClient,
    pollMs = 350,
  } = {}) {
    try {
      port = await waitForDebugPort(profile, {
        signal,
        child,
        getSpawnError: () => spawnError,
      });
      const clientFactory =
        createClient ??
        ((debugPort) => createCdpLoginClient(debugPort, { WebSocketImpl }));
      return await waitForLoginReady({
        createClient: () => clientFactory(port),
        child,
        isStopped: () => stopped,
        getSpawnError: () => spawnError,
        signal,
        timeoutMs,
        pollMs,
      });
    } catch (error) {
      if (signal?.aborted || stopped) {
        throw new Error("棉花糖登录已取消");
      }
      if (isExited(child)) {
        throw new Error(
          "登录尚未完成：登录窗口已关闭，请重新打开并完成登录",
        );
      }
      throw error;
    } finally {
      await stop();
    }
  }

  return {
    url,
    profile,
    stop,
    cancel: stop,
    waitForLogin,
  };
}

export const _test = {
  LINUX_BROWSERS,
  MAC_BROWSERS,
  WINDOWS_BROWSER_PATHS,
};

