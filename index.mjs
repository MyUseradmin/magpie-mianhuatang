import { launchLoginBrowser } from "./src/browser-login.mjs";
import {
  API_BASE,
  AuthExpiredError,
  LOGIN_URL,
  ORIGIN,
  PROVIDER,
  PROVIDER_NAME,
  SDK,
  VERSION,
  WEBSITE,
  cleanApiKey,
  cleanMessage,
  isAuthFailure,
  mergeCookieHeader,
  redact,
  requestJson,
} from "./src/client.mjs";
import {
  fallbackModels,
  fetchModelIds,
  modelsFromIds,
} from "./src/models.mjs";
import {
  acquireApiKey,
  authBundleToRecord,
  authRecordFromLogin,
  decodeAccess,
  manualAuthRecord,
  refreshWebSession,
  runCheckin,
  runUsage,
} from "./src/web-session.mjs";

const ICON = `${ORIGIN}/mianhuatang-logo.svg`;
const LOGIN_INSTRUCTIONS =
  "已打开独立的棉花糖登录窗口，并会自动检测登录结果。请在窗口内完成登录，无需手动关闭窗口；登录成功后会自动接入 API Key。";
const NEW_KEY_INSTRUCTIONS =
  "已打开独立的棉花糖登录窗口，并会自动检测登录结果。完成登录后无需手动关闭窗口；插件会在同一账号下新建一个 API Key 并作为独立账号加入 Magpie。";

function loginFailure(error, secrets = []) {
  const result = {
    type: "failed",
    error: cleanMessage(
      redact(error?.message || "棉花糖登录失败", ...secrets),
      "棉花糖登录失败",
    ),
  };
  if (error?.signIn) result.signIn = error.signIn;
  return result;
}

export function createMianhuatangPlugin(options = {}, context = {}) {
  const fetchImpl = options.fetchImpl ?? fetch;
  const env = options.env ?? process.env;
  const client = context.client ?? options.client;
  const magpie = context.magpie ?? options.magpie;
  const openLoginWindow =
    options.openLoginWindow ??
    (() =>
      launchLoginBrowser({
        env,
        platform: options.platform,
        homeDirectory: options.homeDirectory,
        spawnProcess: options.spawnProcess,
        browserExists: options.browserExists,
        WebSocketImpl: options.WebSocketImpl,
      }));

  async function finishLogin({ mode, bundle, cookies, signal, secrets = [] }) {
    const parsed = authBundleToRecord(bundle, { cookieHeader: cookies });
    const session = {
      access: parsed.access,
      refresh: cookies,
      expires: parsed.expires,
      bundle: parsed.bundle,
    };
    const acquired = await acquireApiKey({
      mode,
      current: {
        access: session.access,
        refresh: session.refresh,
        expires: session.expires,
      },
      fetchImpl,
      client,
      signal,
      secrets: [...secrets, cookies, session.refresh],
    });
    const record = authRecordFromLogin({
      bundle: session.bundle,
      cookieHeader: acquired.current?.refresh ?? session.refresh,
      key: acquired.key,
      tokenId: acquired.tokenId,
    });
    return {
      acquired,
      record,
      session: {
        ...session,
        access: acquired.current?.access ?? session.access,
        refresh: acquired.current?.refresh ?? session.refresh,
        expires: acquired.current?.expires ?? session.expires,
      },
    };
  }

  async function passwordAuthorize(mode, inputs, { signal } = {}) {
    const username = String(inputs?.username ?? "").trim();
    const password = String(inputs?.password ?? "");
    const baseSecrets = [username, password];
    let cookies = "";
    let bundle = null;
    let finished = null;
    try {
      if (!username || !password) {
        throw new Error("请输入棉花糖账号和密码");
      }
      let response;
      try {
        response = await requestJson(fetchImpl, `${ORIGIN}/api/user/login?turnstile=`, {
          method: "POST",
          headers: {
            origin: ORIGIN,
            referer: `${ORIGIN}/`,
          },
          body: { username, password },
          signal,
          secrets: baseSecrets,
        });
      } catch (error) {
        if (signal?.aborted) throw new Error("已取消");
        if (error?.status === 429) {
          throw new Error("棉花糖登录尝试过于频繁，请稍后重试或改用网页登录");
        }
        if ([400, 401, 403].includes(error?.status)) {
          if (/captcha|turnstile|verif(?:y|ication)|验证码|人机/i.test(error?.message ?? "")) {
            throw new Error("棉花糖登录需要额外验证，请改用网页登录方式");
          }
          throw new Error("棉花糖账号或密码错误，或账号当前不可登录");
        }
        throw error;
      }
      if (response.payload?.success !== true) {
        const message = String(response.payload?.message ?? "");
        if (/captcha|turnstile|verif(?:y|ication)|验证码|人机/i.test(message)) {
          throw new Error("棉花糖登录需要额外验证，请改用网页登录方式");
        }
        if (/two.?factor|2fa|otp|authenticator|两步|双重|验证器/i.test(message)) {
          throw new Error("该账号需要两步验证，请改用网页登录方式");
        }
        throw new Error("棉花糖账号或密码错误，或账号当前不可登录");
      }
      bundle = response.payload.data;
      cookies = mergeCookieHeader("", response.setCookies);
      if (!cookies) {
        if (bundle?.flow_token || bundle?.requires_2fa) {
          throw new Error("该账号需要两步验证，请改用网页登录方式");
        }
        throw new Error("棉花糖登录成功但未返回网页会话，请改用网页登录方式");
      }
      finished = await finishLogin({
        mode,
        bundle,
        cookies,
        signal,
        secrets: baseSecrets,
      });
      return {
        type: "success",
        ...finished.record,
        access: finished.session.access,
        refresh: finished.session.refresh,
        expires: finished.session.expires,
      };
    } catch (error) {
      return loginFailure(error, [
        ...baseSecrets,
        cookies,
        bundle?.access_token,
        bundle?.session?.sid,
        finished?.acquired?.key,
        finished?.session?.access,
        finished?.session?.refresh,
      ]);
    }
  }

  async function browserAuthorize(mode, _inputs, { signal } = {}) {
    let browser;
    try {
      browser = await openLoginWindow();
    } catch (error) {
      return loginFailure(error);
    }
    return {
      url: LOGIN_URL,
      opened: true,
      method: "auto",
      instructions: mode === "new" ? NEW_KEY_INSTRUCTIONS : LOGIN_INSTRUCTIONS,
      close: () => browser.stop(),
      cancel: () => browser.stop(),
      async callback(_code, { signal: callbackSignal = signal } = {}) {
        let cookies = "";
        let bundle = null;
        let acquired = null;
        let finished = null;
        try {
          const opened = await browser.waitForLogin({ signal: callbackSignal });
          cookies = opened.cookies;
          bundle = opened.bundle;
          finished = await finishLogin({
            mode,
            bundle,
            cookies,
            signal: callbackSignal,
            secrets: [cookies, bundle?.access_token, bundle?.session?.sid],
          });
          acquired = finished.acquired;
          return {
            type: "success",
            ...finished.record,
            access: finished.session.access,
            refresh: finished.session.refresh,
            expires: finished.session.expires,
          };
        } catch (error) {
          const access = finished?.session?.access
            ? decodeAccess(finished.session.access)
            : null;
          return loginFailure(error, [
            cookies,
            bundle?.access_token,
            bundle?.session?.sid,
            finished?.session?.refresh,
            finished?.session?.access,
            access?.token,
            acquired?.key,
            acquired?.current?.refresh,
            acquired?.current?.access,
          ]);
        } finally {
          await browser.stop?.();
        }
      },
    };
  }

  return {
    config(config) {
      config.provider ??= {};
      const provider = (config.provider[PROVIDER] ??= {});
      provider.name ??= PROVIDER_NAME;
      provider.npm ??= SDK;
      provider.api ??= API_BASE;
      provider.website ??= WEBSITE;
      if (!provider.models || Object.keys(provider.models).length === 0) {
        provider.models = fallbackModels();
      }
    },

    auth: {
      provider: PROVIDER,
      icon: ICON,
      maxConcurrency: 4,
      maxAccounts: 16,
      rotating: true,
      keepAlive: false,
      refreshLead: 60_000,
      methods: [
        {
          type: "api",
          label: "棉花糖账号密码登录（自动接入 API Key）",
          labels: {
            zh: "棉花糖账号密码登录（自动接入 API Key）",
            en: "Mianhuatang username and password (auto-apply API Key)",
          },
          prompts: [
            {
              type: "text",
              key: "username",
              message: "棉花糖账号（用户名）",
              messages: {
                zh: "棉花糖账号（用户名）",
                en: "Mianhuatang username",
              },
              placeholder: "用户名",
            },
            {
              type: "password",
              key: "password",
              message: "棉花糖密码（仅用于本次登录，不会保存）",
              messages: {
                zh: "棉花糖密码（仅用于本次登录，不会保存）",
                en: "Mianhuatang password (used only for this sign-in, never stored)",
              },
              placeholder: "密码",
            },
          ],
          authorize(inputs, context = {}) {
            return passwordAuthorize("auto", inputs, context);
          },
        },
        {
          type: "api",
          label: "棉花糖账号密码登录（新建额外 API Key）",
          labels: {
            zh: "棉花糖账号密码登录（新建额外 API Key）",
            en: "Mianhuatang username and password (create another API Key)",
          },
          prompts: [
            {
              type: "text",
              key: "username",
              message: "棉花糖账号（用户名）",
              messages: {
                zh: "棉花糖账号（用户名）",
                en: "Mianhuatang username",
              },
              placeholder: "用户名",
            },
            {
              type: "password",
              key: "password",
              message: "棉花糖密码（仅用于本次登录，不会保存）",
              messages: {
                zh: "棉花糖密码（仅用于本次登录，不会保存）",
                en: "Mianhuatang password (used only for this sign-in, never stored)",
              },
              placeholder: "密码",
            },
          ],
          authorize(inputs, context = {}) {
            return passwordAuthorize("new", inputs, context);
          },
        },
        {
          type: "oauth",
          label: "棉花糖网页登录（自动接入 API Key）",
          labels: {
            zh: "棉花糖网页登录（自动接入 API Key）",
            en: "Sign in to Mianhuatang (auto-apply API Key)",
          },
          authorize(inputs, context) {
            return browserAuthorize("auto", inputs, context);
          },
        },
        {
          type: "oauth",
          label: "棉花糖网页登录（新建额外 API Key）",
          labels: {
            zh: "棉花糖网页登录（新建额外 API Key）",
            en: "Sign in to Mianhuatang (create another API Key)",
          },
          authorize(inputs, context) {
            return browserAuthorize("new", inputs, context);
          },
        },
        {
          type: "api",
          label: "棉花糖 API Key（可重复添加多个）",
          labels: {
            zh: "棉花糖 API Key（可重复添加多个）",
            en: "Mianhuatang API Key (add multiple)",
          },
          placeholder: "粘贴棉花糖 API Key（sk-...）",
          prompts: [
            {
              type: "password",
              key: "apiKey",
              message: "棉花糖 API Key（sk-...）",
              messages: {
                zh: "粘贴棉花糖 API Key（sk-...）；可重复添加多个不同 Key",
                en: "Paste a Mianhuatang API Key (sk-...). Repeat to add more keys.",
              },
              placeholder: "sk-...",
            },
          ],
          async authorize(inputs, { signal } = {}) {
            const raw =
              inputs?.apiKey ?? inputs?.key ?? inputs?.value ?? "";
            let key = "";
            try {
              key = cleanApiKey(raw);
              if (!key) throw new Error("棉花糖 API Key 格式无效，应以 sk- 开头");
              await fetchModelIds({ key, fetchImpl, signal });
              return { type: "success", ...manualAuthRecord(key) };
            } catch (error) {
              if (signal?.aborted) return loginFailure(new Error("已取消"), [raw, key]);
              if (error?.status === 401 || error?.status === 403) {
                return loginFailure(new Error("棉花糖 API Key 无效或已停用"), [
                  raw,
                  key,
                ]);
              }
              if (error?.code === "MODEL_CATALOG_EMPTY") {
                return loginFailure(
                  new Error("该棉花糖 API Key 当前没有可用模型"),
                  [raw, key],
                );
              }
              return loginFailure(error, [raw, key]);
            }
          },
        },
      ],
      async refresh(auth) {
        if (typeof auth?.refresh !== "string" || !auth.refresh.trim()) {
          return undefined;
        }
        const access = decodeAccess(auth.access);
        const next = await refreshWebSession(auth.refresh, {
          sid: access?.sid ?? "",
          fetchImpl,
          secrets: [auth.key, auth.refresh, auth.access, access?.token],
        });
        return {
          access: next.access,
          refresh: next.refresh,
          expires: next.expires,
        };
      },
      async loader(getAuth) {
        const auth = await getAuth().catch(() => undefined);
        if (!auth?.key) return {};
        return {
          baseURL: API_BASE,
          apiKey: auth.key,
          headers: { "user-agent": `magpie-mianhuatang/${VERSION}` },
        };
      },
      async usage(getAuth, _provider, usageOptions = {}) {
        const auth = await getAuth().catch(() => undefined);
        return runUsage({
          auth,
          client,
          fetchImpl,
          signal: usageOptions?.signal,
        });
      },
      async checkin(getAuth) {
        const auth = await getAuth().catch(() => undefined);
        return runCheckin({
          auth,
          client,
          magpie,
          fetchImpl,
        });
      },
    },

    provider: {
      id: PROVIDER,
      async models(_provider, { auth, signal } = {}) {
        if (!auth?.key) return fallbackModels();
        try {
          const ids = await fetchModelIds({
            key: auth.key,
            fetchImpl,
            signal,
          });
          return modelsFromIds(ids);
        } catch (error) {
          if (signal?.aborted) throw error;
          if (isAuthFailure(error)) {
            error.signIn = "expired";
            throw error;
          }
          const why = cleanMessage(
            redact(error?.message || "棉花糖模型目录读取失败", auth.key),
            "棉花糖模型目录读取失败",
          );
          return fallbackModels(why);
        }
      },
    },
  };
}

export const MianhuatangAuthPlugin = async (ctx = {}, options = {}) =>
  createMianhuatangPlugin(options, ctx);

export default async function MianhuatangPlugin(ctx = {}, options = {}) {
  return createMianhuatangPlugin(options, ctx);
}

export const _test = {
  ICON,
  AuthExpiredError,
};

