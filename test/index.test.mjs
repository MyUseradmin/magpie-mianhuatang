import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import test from "node:test";

import { createMianhuatangPlugin } from "../index.mjs";
import {
  authBundleFromEvaluate,
  buildLoginArgs,
  findLoginBrowser,
  loginProfileRoot,
  parseDevToolsPort,
  waitForLoginReady,
} from "../src/browser-login.mjs";
import {
  API_BASE,
  ORIGIN,
  assertSiteUrl,
  cleanApiKey,
  cookieHeaderFromBrowserCookies,
  mergeCookieHeader,
  redact,
} from "../src/client.mjs";
import {
  fallbackModels,
  fetchModelIds,
  modelsFromIds,
} from "../src/models.mjs";
import {
  acquireApiKey,
  authRecordFromLogin,
  checkinDeviceKey,
  decodeAccess,
  encodeAccess,
  formatQuota,
  manualAuthRecord,
  quotaDisplay,
  rankKeyTokens,
  refreshWebSession,
  runCheckin,
  runUsage,
  tokenUsable,
} from "../src/web-session.mjs";

const FAKE_KEY = "sk-" + "test_fake_alpha_0001";
const FAKE_KEY_TWO = "sk-" + "test_fake_beta_0002";
const FAKE_ACCESS = "fake_access_token_alpha";
const FAKE_ACCESS_TWO = "fake_access_token_beta";
const FAKE_COOKIE = "session=fake_cookie_alpha";

function jsonResponse(body, { status = 200, setCookies = [], headers = {} } = {}) {
  const responseHeaders = new Headers({
    "content-type": "application/json; charset=utf-8",
    ...headers,
  });
  for (const cookie of setCookies) responseHeaders.append("set-cookie", cookie);
  return new Response(JSON.stringify(body), { status, headers: responseHeaders });
}

function makeFetch(handler) {
  const calls = [];
  const fetchImpl = async (url, init = {}) => {
    const parsed = new URL(String(url));
    const call = {
      url: parsed.href,
      origin: parsed.origin,
      path: `${parsed.pathname}${parsed.search}`,
      method: init.method ?? "GET",
      headers: init.headers ?? {},
      body:
        typeof init.body === "string" && init.body
          ? JSON.parse(init.body)
          : undefined,
      redirect: init.redirect,
    };
    calls.push(call);
    return handler(call, calls, init);
  };
  fetchImpl.calls = calls;
  return fetchImpl;
}

function fakeBundle({
  token = FAKE_ACCESS,
  sid = "sid_fake_alpha",
  expiresIn = 3600,
  quota = 1_250_000,
  publicId = "public_fake_user_123",
} = {}) {
  return {
    success: true,
    data: {
      access_token: token,
      token_type: "Bearer",
      access_expires_at: Math.floor(Date.now() / 1000) + expiresIn,
      user: {
        public_id: publicId,
        username: "fake_login_name",
        role: 1,
        quota,
        used_quota: 250_000,
      },
      session: {
        sid,
        current: true,
        login_method: "password",
        ip: "127.0.0.1",
        user_agent: "test",
        created_at: 1,
        last_active_at: 2,
        expires_at: 9_999_999_999,
      },
    },
  };
}

function fakeWebAuth(overrides = {}) {
  return {
    key: FAKE_KEY,
    access: encodeAccess(FAKE_ACCESS, "sid_fake_alpha"),
    refresh: FAKE_COOKIE,
    expires: Date.now() + 3_600_000,
    accountId: "棉花糖 · Key 0001",
    uid: "mht-fake-account-uid",
    ...overrides,
  };
}

function modelResponse(ids = ["gpt-6-sol", "claude-opus-5"]) {
  return jsonResponse({ object: "list", data: ids.map((id) => ({ id })) });
}

test("package metadata exposes the current Magpie manifest", () => {
  const pkg = JSON.parse(
    readFileSync(new URL("../package.json", import.meta.url), "utf8"),
  );
  assert.equal(pkg.name, "magpie-mianhuatang");
  assert.equal(pkg.version, "0.2.2");
  assert.equal(pkg.type, "module");
  assert.equal(pkg.main, "./index.mjs");
  assert.equal(pkg.magpie.name, "棉花糖");
  assert.equal(pkg.magpie.maxAccounts, 16);
  assert.equal(pkg.magpie.maxConcurrency, 4);
  assert.equal(pkg.magpie.icon, `${ORIGIN}/mianhuatang-logo.svg`);
});

test("config fills defaults idempotently and preserves existing fields", () => {
  const plugin = createMianhuatangPlugin({
    fetchImpl: () => {
      throw new Error("config must not fetch");
    },
  });
  const config = { provider: { mianhuatang: { name: "自定义名称" } } };
  plugin.config(config);
  const models = config.provider.mianhuatang.models;
  assert.equal(config.provider.mianhuatang.name, "自定义名称");
  assert.equal(config.provider.mianhuatang.npm, "@ai-sdk/openai-compatible");
  assert.equal(config.provider.mianhuatang.api, API_BASE);
  assert.equal(config.provider.mianhuatang.website, ORIGIN);
  assert.deepEqual(Object.keys(models).sort(), [
    "claude-haiku-5-5",
    "claude-opus-5-5",
    "claude-sonnet-5-5",
  ]);
  plugin.config(config);
  assert.equal(config.provider.mianhuatang.models, models);
});

test("auth declares rotating multi-key capability and five sign-in methods", () => {
  const plugin = createMianhuatangPlugin({ fetchImpl: fetch });
  assert.equal(plugin.auth.provider, "mianhuatang");
  assert.equal(plugin.auth.rotating, true);
  assert.equal(plugin.auth.maxAccounts, 16);
  assert.equal(plugin.auth.maxConcurrency, 4);
  assert.deepEqual(
    plugin.auth.methods.map((method) => method.type),
    ["api", "api", "oauth", "oauth", "api"],
  );
  assert.match(plugin.auth.methods[0].label, /账号密码登录.*自动接入/);
  assert.match(plugin.auth.methods[1].label, /账号密码登录.*新建额外/);
  assert.match(plugin.auth.methods[4].label, /可重复添加多个/);
  assert.deepEqual(
    plugin.auth.methods[0].prompts.map((prompt) => prompt.type),
    ["text", "password"],
  );
});

test("manual API keys are validated and remain distinct for multi-key use", async () => {
  const fetchImpl = makeFetch((call) => {
    assert.equal(call.path, "/v1/models");
    if (call.headers.authorization === `Bearer ${FAKE_KEY}`) {
      return modelResponse();
    }
    return jsonResponse({ error: { message: "Invalid token" } }, { status: 401 });
  });
  const plugin = createMianhuatangPlugin({ fetchImpl });
  const method = plugin.auth.methods.find((item) =>
    item.label.includes("可重复添加多个"),
  );

  const first = await method.authorize({ apiKey: `  ${FAKE_KEY}  ` }, {});
  const second = await method.authorize({ apiKey: FAKE_KEY_TWO }, {});
  assert.equal(first.type, "success");
  assert.equal(first.key, FAKE_KEY);
  assert.equal(first.accountId, "棉花糖 · Key 0001");
  assert.match(first.uid, /^mht-key-[0-9a-f]{24}$/);
  assert.notEqual(first.uid, second.uid);

  const invalidKey = "sk-test-invalid-0003";
  const invalid = await method.authorize({ apiKey: invalidKey }, {});
  assert.equal(invalid.type, "failed");
  assert.match(invalid.error, /无效或已停用/);
  assert.doesNotMatch(invalid.error, /sk-test-invalid/);
});

test("password login applies an existing usable key without opening a browser", async () => {
  const fetchImpl = makeFetch((call) => {
    if (call.path === "/api/user/login?turnstile=") {
      assert.equal(call.method, "POST");
      assert.equal(call.headers.origin, ORIGIN);
      assert.equal(call.headers.referer, `${ORIGIN}/`);
      assert.deepEqual(call.body, {
        username: "fake_account_name",
        password: "not_a_real_password_0001",
      });
      return jsonResponse(fakeBundle(), {
        setCookies: ["session=fake_password_cookie; Path=/; HttpOnly; SameSite=Lax"],
      });
    }
    if (call.path === "/api/token/?p=1&size=100") {
      return jsonResponse({
        success: true,
        data: {
          items: [
            {
              id: 7,
              name: "Existing Key",
              status: 1,
              unlimited_quota: true,
              expired_time: -1,
              created_time: 10,
            },
          ],
          total: 1,
        },
      });
    }
    if (call.path === "/api/token/7/key") {
      return jsonResponse({
        success: true,
        data: { key: "fake_resolved_key_00000007" },
      });
    }
    if (call.path === "/v1/models") return modelResponse();
    throw new Error(`unexpected request ${call.method} ${call.path}`);
  });
  const plugin = createMianhuatangPlugin({
    fetchImpl,
    openLoginWindow: () => {
      throw new Error("browser must not open for password login");
    },
  });
  const result = await plugin.auth.methods[0].authorize(
    {
      username: "fake_account_name",
      password: "not_a_real_password_0001",
    },
    {},
  );
  assert.equal(result.type, "success");
  assert.equal(result.key, "sk-" + "fake_resolved_key_00000007");
  assert.equal(result.accountId, "棉花糖 · Key 0007");
  assert.equal(result.refresh, "session=fake_password_cookie");
  assert.equal(decodeAccess(result.access).token, FAKE_ACCESS);
  assert.equal(decodeAccess(result.access).sid, "sid_fake_alpha");
  assert.match(result.uid, /^mht-[0-9a-f]{24}$/);
});

test("password login can create another API key for the same account", async () => {
  let createdId = 20;
  const names = ["Magpie"];
  const fetchImpl = makeFetch((call) => {
    if (call.path === "/api/user/login?turnstile=") {
      return jsonResponse(fakeBundle(), {
        setCookies: ["session=fake_password_cookie_new; Path=/; HttpOnly"],
      });
    }
    if (call.path === "/api/token/?p=1&size=100") {
      return jsonResponse({
        success: true,
        data: {
          items: names.map((name, index) => ({
            id: index === 0 ? 8 : 20 + index,
            name,
            status: 1,
            unlimited_quota: true,
            expired_time: -1,
            created_time: index,
          })),
          total: names.length,
        },
      });
    }
    if (call.path === "/api/token/auto-groups") {
      return jsonResponse({ success: true, data: [] });
    }
    if (call.path === "/api/token/") {
      createdId += 1;
      assert.equal(call.body.name, `Magpie ${createdId - 19}`);
      names.push(call.body.name);
      return jsonResponse({
        success: true,
        data: { id: createdId, name: call.body.name },
      });
    }
    if (call.path === `/api/token/${createdId}/key`) {
      return jsonResponse({
        success: true,
        data: { key: `fake_password_extra_key_${createdId}` },
      });
    }
    if (call.path === "/v1/models") return modelResponse(["gpt-6-sol"]);
    throw new Error(`unexpected request ${call.method} ${call.path}`);
  });
  const plugin = createMianhuatangPlugin({ fetchImpl });
  const result = await plugin.auth.methods[1].authorize(
    {
      username: "fake_account_name",
      password: "not_a_real_password_0002",
    },
    {},
  );
  assert.equal(result.type, "success");
  assert.equal(result.key, "sk-fake_password_extra_key_21");
  assert.equal(
    fetchImpl.calls.some((call) => call.path === "/api/token/8/key"),
    false,
  );
});

test("password login failures are safe and do not reveal credentials", async () => {
  const username = "fake_account_name";
  const password = "not_a_real_password_0003";
  const cases = [
    {
      response: () =>
        jsonResponse(
          {
            success: false,
            message: "Username or password is incorrect, or user has been banned",
          },
          { status: 200 },
        ),
      expected: /账号或密码错误/,
    },
    {
      response: () =>
        jsonResponse(
          { success: false, message: "captcha required" },
          { status: 200 },
        ),
      expected: /额外验证/,
    },
    {
      response: () =>
        jsonResponse(
          {
            success: true,
            data: { flow_token: "fake_two_factor_flow" },
          },
          { status: 200 },
        ),
      expected: /两步验证/,
    },
  ];
  for (const item of cases) {
    const plugin = createMianhuatangPlugin({
      fetchImpl: makeFetch(() => item.response()),
    });
    const result = await plugin.auth.methods[0].authorize(
      { username, password },
      {},
    );
    assert.equal(result.type, "failed");
    assert.match(result.error, item.expected);
    assert.doesNotMatch(result.error, new RegExp(`${username}|${password}`));
  }

  let called = false;
  const plugin = createMianhuatangPlugin({
    fetchImpl: async () => {
      called = true;
      throw new Error("must not fetch without credentials");
    },
  });
  const missing = await plugin.auth.methods[0].authorize(
    { username: "", password: "" },
    {},
  );
  assert.equal(missing.type, "failed");
  assert.match(missing.error, /请输入棉花糖账号和密码/);
  assert.equal(called, false);
});

test("browser login reuses a usable key, refreshes cookies and stores hashed identity", async () => {
  let stops = 0;
  const fetchImpl = makeFetch((call) => {
    if (call.path === "/api/token/?p=1&size=100") {
      return jsonResponse({
        success: true,
        data: {
          items: [
            {
              id: 7,
              name: "Existing Key",
              status: 1,
              unlimited_quota: true,
              expired_time: -1,
              created_time: 10,
            },
          ],
          total: 1,
        },
      });
    }
    if (call.path === "/api/token/7/key") {
      assert.equal(call.method, "POST");
      return jsonResponse({
        success: true,
        data: { key: "fake_resolved_key_00000007" },
      });
    }
    if (call.path === "/v1/models") return modelResponse();
    throw new Error(`unexpected request ${call.method} ${call.path}`);
  });
  const plugin = createMianhuatangPlugin({
    fetchImpl,
    openLoginWindow: () => ({
      waitForLogin: async () => ({
        cookies: "session=fake_cookie_beta",
        bundle: fakeBundle().data,
      }),
      stop: async () => {
        stops += 1;
      },
    }),
  });
  const browserMethod = plugin.auth.methods.find(
    (method) => method.type === "oauth" && !method.label.includes("新建"),
  );
  const pending = await browserMethod.authorize({}, {});
  assert.equal(pending.opened, true);
  assert.equal(pending.url, `${ORIGIN}/sign-in`);
  assert.match(pending.instructions, /无需手动关闭窗口/);
  assert.equal(typeof pending.cancel, "function");
  assert.equal(typeof pending.close, "function");
  const result = await pending.callback(undefined, {});

  assert.equal(result.type, "success");
  assert.equal(result.key, "sk-fake_resolved_key_00000007");
  assert.equal(result.accountId, "棉花糖 · Key 0007");
  assert.match(result.uid, /^mht-[0-9a-f]{24}$/);
  assert.equal(result.refresh, "session=fake_cookie_beta");
  assert.equal(decodeAccess(result.access).token, FAKE_ACCESS);
  assert.equal(decodeAccess(result.access).sid, "sid_fake_alpha");
  assert.ok(result.expires > Date.now() + 3_000_000);
  assert.doesNotMatch(
    JSON.stringify({ accountId: result.accountId, uid: result.uid }),
    /fake_login_name|public_fake_user_123/,
  );
  assert.equal(stops, 1);
  assert.equal(
    fetchImpl.calls.some((call) => call.path === "/api/token/"),
    false,
  );
});

test("browser login creates a Magpie key when no usable key exists", async () => {
  const fetchImpl = makeFetch((call) => {
    if (call.path === "/api/token/?p=1&size=100") {
      return jsonResponse({
        success: true,
        data: {
          items: [
            {
              id: 1,
              name: "disabled",
              status: 2,
              unlimited_quota: true,
              expired_time: -1,
            },
            {
              id: 2,
              name: "expired",
              status: 1,
              unlimited_quota: true,
              expired_time: 1,
            },
          ],
          total: 2,
        },
      });
    }
    if (call.path === "/api/token/auto-groups") {
      return jsonResponse({ success: true, data: { auto_groups: ["default"] } });
    }
    if (call.path === "/api/token/") {
      assert.equal(call.method, "POST");
      assert.deepEqual(call.body, {
        name: "Magpie",
        remain_quota: 0,
        expired_time: -1,
        unlimited_quota: true,
        model_limits_enabled: false,
        model_limits: "",
        allow_ips: "",
        group: "auto",
        auto_groups: [],
        cross_group_retry: true,
      });
      return jsonResponse({ success: true, data: { id: 11, name: "Magpie" } });
    }
    if (call.path === "/api/token/11/key") {
      return jsonResponse({
        success: true,
        data: { key: "fake_resolved_key_00000011" },
      });
    }
    if (call.path === "/v1/models") return modelResponse(["gpt-6-sol"]);
    throw new Error(`unexpected request ${call.method} ${call.path}`);
  });
  const plugin = createMianhuatangPlugin({
    fetchImpl,
    openLoginWindow: () => ({
      waitForLogin: async () => ({
        cookies: FAKE_COOKIE,
        bundle: fakeBundle().data,
      }),
      stop: async () => {},
    }),
  });
  const browserMethod = plugin.auth.methods.find(
    (method) => method.type === "oauth" && !method.label.includes("新建"),
  );
  const pending = await browserMethod.authorize({}, {});
  const result = await pending.callback(undefined, {});
  assert.equal(result.type, "success");
  assert.equal(result.key, "sk-fake_resolved_key_00000011");
  assert.match(result.uid, /^mht-[0-9a-f]{24}$/);
  assert.equal(
    fetchImpl.calls.some((call) => call.path === "/api/token/1/key"),
    false,
  );
  assert.equal(
    fetchImpl.calls.some((call) => call.path === "/api/token/2/key"),
    false,
  );
});

test("new-key login always creates another key and produces a distinct account uid", async () => {
  let createdId = 20;
  const names = ["Magpie"];
  const fetchImpl = makeFetch((call) => {
    if (call.path === "/api/token/?p=1&size=100") {
      return jsonResponse({
        success: true,
        data: {
          items: names.map((name, index) => ({
            id: index === 0 ? 8 : 20 + index,
            name,
            status: 1,
            unlimited_quota: true,
            expired_time: -1,
            created_time: index,
          })),
          total: names.length,
        },
      });
    }
    if (call.path === "/api/token/auto-groups") {
      return jsonResponse({ success: true, data: [] });
    }
    if (call.path === "/api/token/") {
      createdId += 1;
      assert.equal(call.body.name, `Magpie ${createdId - 19}`);
      names.push(call.body.name);
      assert.equal(call.body.group, "");
      assert.equal(call.body.cross_group_retry, false);
      return jsonResponse({
        success: true,
        data: { id: createdId, name: call.body.name },
      });
    }
    if (call.path === `/api/token/${createdId}/key`) {
      return jsonResponse({
        success: true,
        data: { key: `fake_extra_key_${String(createdId).padStart(8, "0")}` },
      });
    }
    if (call.path === "/v1/models") return modelResponse(["gpt-6-sol"]);
    throw new Error(`unexpected request ${call.method} ${call.path}`);
  });
  const plugin = createMianhuatangPlugin({
    fetchImpl,
    openLoginWindow: () => ({
      waitForLogin: async () => ({
        cookies: FAKE_COOKIE,
        bundle: fakeBundle().data,
      }),
      stop: async () => {},
    }),
  });
  const newKeyMethod = plugin.auth.methods.find(
    (method) => method.type === "oauth" && method.label.includes("新建"),
  );
  const first = await (
    await newKeyMethod.authorize({}, {})
  ).callback(undefined, {});
  const second = await (
    await newKeyMethod.authorize({}, {})
  ).callback(undefined, {});
  assert.equal(first.type, "success");
  assert.equal(second.type, "success");
  assert.notEqual(first.uid, second.uid);
  assert.notEqual(first.key, second.key);
  assert.equal(
    fetchImpl.calls.some((call) => call.path === "/api/token/8/key"),
    false,
  );
});

test("browser login failure redacts cookies and key-like secrets", async () => {
  const leakedKey = "sk-test-leak-99999999";
  const fetchImpl = makeFetch((call) => {
    if (call.path === "/api/token/?p=1&size=100") {
      return jsonResponse({ success: true, data: { items: [], total: 0 } });
    }
    if (call.path === "/api/token/auto-groups") {
      return jsonResponse({ success: true, data: [] });
    }
    return jsonResponse(
      {
        success: false,
        message: `upstream failed ${FAKE_COOKIE} ${leakedKey}`,
      },
      { status: 500 },
    );
  });
  const plugin = createMianhuatangPlugin({
    fetchImpl,
    openLoginWindow: () => ({
      waitForLogin: async () => ({
        cookies: FAKE_COOKIE,
        bundle: fakeBundle().data,
      }),
      stop: async () => {},
    }),
  });
  const browserMethod = plugin.auth.methods.find(
    (method) => method.type === "oauth" && !method.label.includes("新建"),
  );
  const result = await (
    await browserMethod.authorize({}, {})
  ).callback(undefined, {});
  assert.equal(result.type, "failed");
  assert.doesNotMatch(result.error, /fake_cookie_alpha|sk-test-leak/);
});

test("auth.refresh sends cookies, updates rotated cookies and retries mismatch once", async () => {
  let refreshCalls = 0;
  const fetchImpl = makeFetch((call) => {
    if (call.path !== "/api/user/auth/refresh") {
      throw new Error(`unexpected ${call.path}`);
    }
    refreshCalls += 1;
    assert.equal(call.headers.cookie, FAKE_COOKIE);
    if (refreshCalls === 1) {
      assert.equal(call.headers["x-auth-session"], "sid_fake_alpha");
      return jsonResponse(
        { success: false, code: "AUTH_SESSION_MISMATCH", message: "mismatch" },
        { status: 409 },
      );
    }
    assert.equal(call.headers["x-auth-session"], undefined);
    return jsonResponse(fakeBundle({ token: FAKE_ACCESS_TWO }), {
      setCookies: ["session=fake_cookie_rotated; Path=/; HttpOnly"],
    });
  });
  const plugin = createMianhuatangPlugin({ fetchImpl });
  const next = await plugin.auth.refresh(fakeWebAuth());

  assert.equal(refreshCalls, 2);
  assert.equal(decodeAccess(next.access).token, FAKE_ACCESS_TWO);
  assert.equal(next.refresh, "session=fake_cookie_rotated");
  assert.ok(next.expires > Date.now() + 3_000_000);
  assert.equal(await plugin.auth.refresh(manualAuthRecord(FAKE_KEY)), undefined);
});

test("auth.refresh maps HTTP 401 to expired sign-in", async () => {
  const fetchImpl = makeFetch(() =>
    jsonResponse(
      { success: false, code: "AUTH_UNAUTHORIZED", message: "invalid" },
      { status: 401 },
    ),
  );
  const plugin = createMianhuatangPlugin({ fetchImpl });
  await assert.rejects(
    () => plugin.auth.refresh(fakeWebAuth()),
    (error) => error?.signIn === "expired",
  );
});

test("loader returns the fixed API base, key and versioned user agent", async () => {
  const plugin = createMianhuatangPlugin({ fetchImpl: fetch });
  const config = await plugin.auth.loader(async () => fakeWebAuth());
  assert.equal(config.baseURL, API_BASE);
  assert.equal(config.apiKey, FAKE_KEY);
  assert.match(config.headers["user-agent"], /magpie-mianhuatang\/0\.2\.2/);
  assert.deepEqual(await plugin.auth.loader(async () => ({})), {});
});

test("provider.models reads live models, filters non-chat ids and preserves capabilities", async () => {
  const fetchImpl = makeFetch((call) => {
    assert.equal(call.path, "/v1/models");
    assert.equal(call.headers.authorization, `Bearer ${FAKE_KEY}`);
    return jsonResponse({
      data: [
        { id: "gpt-6-sol" },
        { id: "gpt-6-sol" },
        { id: "gpt-image-2.5-flare" },
        { id: "claude-opus-5" },
        { id: "" },
        "qwen3.8-max-0902",
      ],
    });
  });
  const plugin = createMianhuatangPlugin({ fetchImpl });
  const models = await plugin.provider.models({}, { auth: fakeWebAuth() });
  assert.deepEqual(Object.keys(models).sort(), [
    "claude-opus-5",
    "gpt-6-sol",
    "qwen3.8-max-0902",
  ]);
  assert.equal(models["gpt-6-sol"].capabilities.reasoning, true);
  assert.equal(models["gpt-6-sol"].capabilities.toolcall, true);
  assert.equal(models["gpt-6-sol"].capabilities.input.image, true);
  assert.equal(models["gpt-6-sol"].limit.context, 0);
  assert.equal(models["gpt-6-sol"].cost.input, 0);
  assert.equal(models[Symbol.for("magpie.fellBack")], undefined);
});

test("provider.models exposes 401/403 as expired sign-in without fallback", async () => {
  const fetchImpl = makeFetch((call) => {
    if (call.path === "/v1/models") {
      return jsonResponse(
        { error: { message: "Invalid token" } },
        { status: 401 },
      );
    }
    throw new Error(`unexpected request: ${call.path}`);
  });
  const plugin = createMianhuatangPlugin({ fetchImpl });
  await assert.rejects(
    () => plugin.provider.models({}, { auth: fakeWebAuth() }),
    (error) => error?.signIn === "expired" && error?.status === 401,
  );
  assert.equal(fetchImpl.calls.length, 1);
});

test("provider.models falls back only to the verified three-model snapshot", async () => {
  const fetchImpl = makeFetch((call) => {
    if (call.path === "/v1/models") {
      return jsonResponse({ error: { message: "busy" } }, { status: 500 });
    }
    throw new Error(`unexpected request: ${call.path}`);
  });
  const plugin = createMianhuatangPlugin({ fetchImpl });
  const liveFallback = await plugin.provider.models(
    {},
    { auth: fakeWebAuth() },
  );
  assert.deepEqual(Object.keys(liveFallback).sort(), [
    "claude-haiku-5-5",
    "claude-opus-5-5",
    "claude-sonnet-5-5",
  ]);
  assert.equal(liveFallback[Symbol.for("magpie.fellBack")], true);
  assert.match(
    liveFallback[Symbol.for("magpie.fellBackWhy")],
    /HTTP 500.*busy/i,
  );
  const noAuth = await plugin.provider.models({}, { auth: undefined });
  assert.deepEqual(Object.keys(noAuth).sort(), [
    "claude-haiku-5-5",
    "claude-opus-5-5",
    "claude-sonnet-5-5",
  ]);
  assert.equal(noAuth[Symbol.for("magpie.fellBack")], undefined);
  assert.equal(
    fetchImpl.calls.some((call) => call.path === "/api/pricing"),
    false,
  );
});

test("tokenUsable rejects disabled, expired, exhausted and IP-restricted keys", () => {
  const base = {
    status: 1,
    expired_time: -1,
    unlimited_quota: true,
    allow_ips: "",
  };
  assert.equal(tokenUsable(base), true);
  assert.equal(tokenUsable({ ...base, status: 2 }), false);
  assert.equal(tokenUsable({ ...base, expired_time: 1 }), false);
  assert.equal(
    tokenUsable({ ...base, unlimited_quota: false, remain_quota: 0 }),
    false,
  );
  assert.equal(tokenUsable({ ...base, allow_ips: "203.0.113.10" }), false);
  assert.equal(
    tokenUsable({ ...base, unlimited_quota: false, remain_quota: 10 }),
    true,
  );
});

test("rankKeyTokens prefers unrestricted Magpie keys and newest tokens", () => {
  const ranked = rankKeyTokens([
    {
      id: 1,
      name: "limited",
      status: 1,
      unlimited_quota: false,
      remain_quota: 10,
      expired_time: -1,
      created_time: 9,
    },
    {
      id: 2,
      name: "Magpie",
      status: 1,
      unlimited_quota: true,
      expired_time: -1,
      created_time: 1,
      allow_ips: "",
    },
    {
      id: 3,
      name: "other",
      status: 1,
      unlimited_quota: true,
      expired_time: -1,
      created_time: 5,
      allow_ips: "",
    },
    { id: 4, name: "disabled", status: 2, unlimited_quota: true },
  ]);
  assert.deepEqual(ranked.map((token) => token.id), [2, 3, 1]);
});

test("acquireApiKey skips unusable model catalogs and creates a numbered key", async () => {
  const fetchImpl = makeFetch((call) => {
    if (call.path === "/api/token/?p=1&size=100") {
      return jsonResponse({
        success: true,
        data: {
          items: [
            {
              id: 1,
              name: "Magpie",
              status: 1,
              unlimited_quota: true,
              expired_time: -1,
            },
            {
              id: 2,
              name: "Magpie 2",
              status: 1,
              unlimited_quota: true,
              expired_time: -1,
            },
          ],
          total: 2,
        },
      });
    }
    if (call.path === "/api/token/2/key") {
      return jsonResponse({
        success: true,
        data: { key: "fake_resolved_key_00000002" },
      });
    }
    if (call.path === "/api/token/1/key") {
      return jsonResponse({
        success: true,
        data: { key: "fake_resolved_key_00000001" },
      });
    }
    if (call.path === "/v1/models") {
      if (call.headers.authorization === "Bearer sk-fake_resolved_key_00000003") {
        return modelResponse(["gpt-6-sol"]);
      }
      return jsonResponse({ object: "list", data: [] });
    }
    if (call.path === "/api/token/auto-groups") {
      return jsonResponse({ success: true, data: [] });
    }
    if (call.path === "/api/token/") {
      assert.equal(call.body.name, "Magpie 3");
      return jsonResponse({ success: true, data: { id: 3 } });
    }
    if (call.path === "/api/token/3/key") {
      return jsonResponse({
        success: true,
        data: { key: "fake_resolved_key_00000003" },
      });
    }
    throw new Error(`unexpected ${call.method} ${call.path}`);
  });
  const result = await acquireApiKey({
    mode: "auto",
    current: fakeWebAuth(),
    fetchImpl,
  });
  assert.equal(result.key, "sk-fake_resolved_key_00000003");
  assert.equal(result.tokenId, "3");
  assert.ok(fetchImpl.calls.length > 5);
});

test("formatQuota follows the site display configuration and rejects invalid values", () => {
  assert.equal(formatQuota(1_250_000, { quota_per_unit: 500_000 }), "$2.5");
  assert.equal(
    formatQuota(1_250_000, {
      quota_per_unit: 500_000,
      quota_display_type: "CNY",
      usd_exchange_rate: 7.3,
    }),
    "¥18.25",
  );
  assert.equal(
    formatQuota(1_250_000, {
      quota_per_unit: 500_000,
      quota_display_type: "CUSTOM",
      custom_currency_symbol: "€",
      custom_currency_exchange_rate: 2,
    }),
    "€ 5",
  );
  assert.equal(
    formatQuota(1_250_000, {
      quota_per_unit: 500_000,
      quota_display_type: "TOKENS",
    }),
    "1250000 tokens",
  );
  assert.equal(formatQuota(50_000, { quota_per_unit: 500_000 }), "$0.1");
  assert.equal(formatQuota(-1, {}), "");
  assert.equal(formatQuota("bad", {}), "");
  assert.deepEqual(
    quotaDisplay(1_250_000, { quota_per_unit: 500_000 }),
    { amount: 2.5, unit: "USD", text: "$2.5" },
  );
  assert.deepEqual(
    quotaDisplay(1_250_000, {
      quota_per_unit: 500_000,
      quota_display_type: "CNY",
      usd_exchange_rate: 7.3,
    }),
    { amount: 18.25, unit: "CNY", text: "¥18.25" },
  );
});

test("usage reads balance from /api/user/self and converts using /api/status", async () => {
  const fetchImpl = makeFetch((call) => {
    if (call.path === "/api/user/self") {
      assert.equal(call.headers.authorization, `Bearer ${FAKE_ACCESS}`);
      assert.equal(call.headers.cookie, FAKE_COOKIE);
      return jsonResponse({ success: true, data: { quota: 1_250_000 } });
    }
    if (call.path === "/api/status") {
      return jsonResponse({
        success: true,
        data: { quota_per_unit: 500_000, quota_display_type: "USD" },
      });
    }
    throw new Error(`unexpected ${call.path}`);
  });
  const plugin = createMianhuatangPlugin({ fetchImpl });
  const usage = await plugin.auth.usage(async () => fakeWebAuth());
  assert.equal(usage.balance, "$2.5");
  assert.deepEqual(usage.windows, [
    {
      name: "账户余额",
      unit: "USD",
      balance: 2.5,
      balanceText: "$2.5",
    },
  ]);
  assert.equal(usage.error, undefined);
});

test("usage refreshes an expired access token once and reports renewal", async () => {
  let selfCalls = 0;
  const fetchImpl = makeFetch((call) => {
    if (call.path === "/api/user/self") {
      selfCalls += 1;
      if (selfCalls === 1) {
        assert.equal(call.headers.authorization, `Bearer ${FAKE_ACCESS}`);
        return jsonResponse(
          { success: false, code: "AUTH_UNAUTHORIZED", message: "expired" },
          { status: 401 },
        );
      }
      assert.equal(call.headers.authorization, `Bearer ${FAKE_ACCESS_TWO}`);
      return jsonResponse({ success: true, data: { quota: 500_000 } });
    }
    if (call.path === "/api/user/auth/refresh") {
      assert.equal(call.headers.cookie, FAKE_COOKIE);
      return jsonResponse(fakeBundle({ token: FAKE_ACCESS_TWO }), {
        setCookies: ["session=fake_cookie_renewed; Path=/"],
      });
    }
    if (call.path === "/api/status") {
      return jsonResponse({
        success: true,
        data: { quota_per_unit: 500_000, quota_display_type: "USD" },
      });
    }
    throw new Error(`unexpected ${call.path}`);
  });
  const usage = await runUsage({
    auth: fakeWebAuth(),
    fetchImpl,
  });
  assert.equal(usage.balance, "$1");
  assert.equal(usage.windows[0].balance, 1);
  assert.equal(usage.windows[0].balanceText, "$1");
  assert.equal(usage.windows[0].unit, "USD");
  assert.equal(usage.signIn, "renewed");
  assert.equal(selfCalls, 2);
});

test("usage returns safe errors for invalid balance, manual keys and expired sign-in", async () => {
  const invalid = await runUsage({
    auth: fakeWebAuth(),
    fetchImpl: makeFetch((call) => {
      if (call.path === "/api/user/self") {
        return jsonResponse({ success: true, data: { quota: "bad" } });
      }
      throw new Error(`unexpected ${call.path}`);
    }),
  });
  assert.match(invalid.error, /余额响应无效/);

  const manual = await runUsage({
    auth: manualAuthRecord(FAKE_KEY),
    fetchImpl: async () => {
      throw new Error("manual key must not fetch balance");
    },
  });
  assert.match(manual.error, /纯 API Key/);

  const expired = await runUsage({
    auth: fakeWebAuth(),
    fetchImpl: makeFetch(() =>
      jsonResponse(
        { success: false, code: "AUTH_UNAUTHORIZED", message: "expired" },
        { status: 401 },
      ),
    ),
  });
  assert.equal(expired.signIn, "expired");
  assert.match(expired.error, /登录已失效/);
});

test("checkin claims daily reward with a stable device key and reports reward", async () => {
  let posted;
  const fetchImpl = makeFetch((call) => {
    if (call.path === "/api/status") {
      return jsonResponse({
        success: true,
        data: { checkin_enabled: true, turnstile_check: false, quota_per_unit: 500_000 },
      });
    }
    if (call.path === "/api/user/checkin" && call.method === "GET") {
      assert.equal(call.headers.authorization, `Bearer ${FAKE_ACCESS}`);
      return jsonResponse({
        success: true,
        data: {
          checked_in_today: false,
          streak: 2,
          rewards: [1, 2, 3],
          cycle_day: 3,
        },
      });
    }
    if (call.path === "/api/user/checkin" && call.method === "POST") {
      posted = call.body;
      return jsonResponse({
        success: true,
        data: { quota_awarded: 50_000, block_reason: "", streak: 3 },
      });
    }
    throw new Error(`unexpected ${call.method} ${call.path}`);
  });
  const plugin = createMianhuatangPlugin({ fetchImpl });
  const result = await plugin.auth.checkin(async () => fakeWebAuth());

  assert.equal(result.outcome, "claimed");
  assert.equal(result.streak, 3);
  assert.match(result.message, /\$0\.1/);
  assert.match(posted.device_key, /^id:[0-9a-f]{32}$/);
  assert.equal(posted.device_key, checkinDeviceKey(fakeWebAuth()));
});

test("checkin reports already checked in without posting", async () => {
  const fetchImpl = makeFetch((call) => {
    if (call.path === "/api/status") {
      return jsonResponse({
        success: true,
        data: { checkin_enabled: true, turnstile_check: false },
      });
    }
    assert.equal(call.method, "GET");
    return jsonResponse({
      success: true,
      data: { checked_in_today: true, streak: 5 },
    });
  });
  const result = await runCheckin({ auth: fakeWebAuth(), fetchImpl });
  assert.equal(result.outcome, "done");
  assert.equal(result.streak, 5);
  assert.equal(fetchImpl.calls.filter((call) => call.method === "POST").length, 0);
});

test("checkin treats repeat and exhausted budget as successful claims", async () => {
  for (const [reason, expected] of [
    ["repeat", /同一网络或设备/],
    ["budget", /今日签到奖励已发完/],
  ]) {
    const fetchImpl = makeFetch((call) => {
      if (call.path === "/api/status") {
        return jsonResponse({
          success: true,
          data: { checkin_enabled: true, turnstile_check: false },
        });
      }
      if (call.method === "GET") {
        return jsonResponse({
          success: true,
          data: { checked_in_today: false, streak: 1 },
        });
      }
      return jsonResponse({
        success: true,
        data: { quota_awarded: 0, block_reason: reason, streak: 2 },
      });
    });
    const result = await runCheckin({ auth: fakeWebAuth(), fetchImpl });
    assert.equal(result.outcome, "claimed");
    assert.match(result.message, expected);
    assert.equal(result.streak, 2);
  }
});

test("checkin refuses to bypass Turnstile and reports captcha", async () => {
  const fetchImpl = makeFetch((call) => {
    if (call.path === "/api/status") {
      return jsonResponse({
        success: true,
        data: {
          checkin_enabled: true,
          turnstile_check: true,
          turnstile_site_key: "fake_turnstile_site_key",
        },
      });
    }
    if (call.path === "/api/user/checkin") {
      return jsonResponse({
        success: true,
        data: { checked_in_today: false, streak: 0 },
      });
    }
    throw new Error(`unexpected ${call.path}`);
  });
  const result = await runCheckin({ auth: fakeWebAuth(), fetchImpl });
  assert.equal(result.outcome, "captcha");
  assert.equal(fetchImpl.calls.filter((call) => call.method === "POST").length, 0);
});

test("checkin reports inactive for disabled check-in and manual API keys", async () => {
  const disabled = await runCheckin({
    auth: fakeWebAuth(),
    fetchImpl: makeFetch(() =>
      jsonResponse({
        success: true,
        data: { checkin_enabled: false },
      }),
    ),
  });
  assert.equal(disabled.outcome, "inactive");

  const manual = await runCheckin({
    auth: manualAuthRecord(FAKE_KEY),
    fetchImpl: async () => {
      throw new Error("manual key must not fetch checkin");
    },
    magpie: { checkinActionRequired: true },
  });
  assert.equal(manual.outcome, "action_required");
});

test("checkin refreshes an expired access token in account scope and saves it", async () => {
  let record = fakeWebAuth();
  let saved = null;
  let selfCalls = 0;
  const client = {
    auth: {
      lock: async (_path, callback) => callback(record),
      set: async ({ body }) => {
        saved = body;
        record = body;
      },
    },
  };
  const fetchImpl = makeFetch((call) => {
    if (call.path === "/api/status") {
      return jsonResponse({
        success: true,
        data: { checkin_enabled: true, turnstile_check: false },
      });
    }
    if (call.path === "/api/user/checkin" && call.method === "GET") {
      selfCalls += 1;
      if (selfCalls === 1) {
        return jsonResponse(
          { success: false, code: "AUTH_UNAUTHORIZED", message: "expired" },
          { status: 401 },
        );
      }
      assert.equal(call.headers.authorization, `Bearer ${FAKE_ACCESS_TWO}`);
      return jsonResponse({
        success: true,
        data: { checked_in_today: true, streak: 4 },
      });
    }
    if (call.path === "/api/user/auth/refresh") {
      return jsonResponse(fakeBundle({ token: FAKE_ACCESS_TWO }), {
        setCookies: ["session=fake_cookie_renewed; Path=/"],
      });
    }
    throw new Error(`unexpected ${call.method} ${call.path}`);
  });
  const result = await runCheckin({
    auth: record,
    fetchImpl,
    client,
  });
  assert.equal(result.outcome, "done");
  assert.equal(result.signIn, "renewed");
  assert.ok(saved);
  assert.equal(decodeAccess(saved.access).token, FAKE_ACCESS_TWO);
  assert.equal(saved.refresh, "session=fake_cookie_renewed");
});

test("checkin returns failed and expired when session refresh fails", async () => {
  const result = await runCheckin({
    auth: fakeWebAuth(),
    fetchImpl: makeFetch((call) => {
      if (call.path === "/api/status") {
        return jsonResponse({
          success: true,
          data: { checkin_enabled: true, turnstile_check: false },
        });
      }
      return jsonResponse(
        { success: false, code: "AUTH_UNAUTHORIZED", message: "expired" },
        { status: 401 },
      );
    }),
  });
  assert.equal(result.outcome, "failed");
  assert.equal(result.signIn, "expired");
  assert.match(result.message, /登录已失效/);
});

test("cookie helpers filter domains, remove expired cookies and avoid duplicates", () => {
  const header = cookieHeaderFromBrowserCookies([
    {
      name: "root",
      value: "one",
      domain: "mianhuatangai.com",
      path: "/",
    },
    {
      name: "sub",
      value: "two",
      domain: ".mianhuatangai.com",
      path: "/console",
    },
    { name: "evil", value: "no", domain: "evil.example", path: "/" },
    { name: "bad", value: "line\nbreak", domain: "mianhuatangai.com" },
  ]);
  assert.equal(header, "sub=two; root=one");
  assert.equal(
    mergeCookieHeader("a=1; b=2; c=3", [
      "b=changed; Path=/; HttpOnly",
      "c=gone; Max-Age=0",
      "d=new; Path=/; SameSite=Lax",
    ]),
    "a=1; b=changed; d=new",
  );
  assert.equal(
    mergeCookieHeader("old=value", [
      "old=expired; Expires=Thu, 01 Jan 1970 00:00:00 GMT",
    ]),
    "",
  );
});

test("redaction removes explicit secrets, bearer tokens, keys and JSON tokens", () => {
  const leakedKey = "sk-test-secret-12345678";
  const text = redact(
    `cookie=${FAKE_COOKIE}; Bearer ${FAKE_ACCESS}; key ${leakedKey}; {"access_token":"fake_json_token"}`,
    FAKE_COOKIE,
    FAKE_ACCESS,
  );
  assert.doesNotMatch(text, /fake_cookie_alpha|fake_access_token|sk-test-secret|fake_json_token/);
  assert.match(text, /\[redacted\]/);
});

test("site URL validation is strict HTTPS and host allowlisted", () => {
  assert.equal(
    assertSiteUrl(`${ORIGIN}/api/status`).hostname,
    "mianhuatangai.com",
  );
  for (const url of [
    "http://mianhuatangai.com/api/status",
    "https://evil.example/api/status",
    "https://mianhuatangai.com:444/api/status",
    "https://user:" + "not-a-real-password" + "@mianhuatangai.com/api/status",
  ]) {
    assert.throws(() => assertSiteUrl(url));
  }
});

test("requests disable redirects and model catalog helpers handle valid fixtures", async () => {
  const fetchImpl = makeFetch((call) => {
    assert.equal(call.redirect, "error");
    return jsonResponse({ object: "list", data: [{ id: "claude-opus-5" }] });
  });
  assert.deepEqual(
    await fetchModelIds({ key: FAKE_KEY, fetchImpl }),
    ["claude-opus-5"],
  );
  assert.equal(
    modelsFromIds(["gpt-6-sol"])[
      Symbol.for("magpie.fellBack")
    ],
    undefined,
  );
  assert.equal(
    modelsFromIds([], "fallback reason")[Symbol.for("magpie.fellBack")],
    true,
  );
  assert.equal(fallbackModels("why")[Symbol.for("magpie.fellBack")], true);
});

test("login polling waits before authentication and completes without closing the window", async () => {
  let probes = 0;
  let clock = 0;
  let closed = 0;
  const client = {
    bringToFront: async () => {},
    refreshAuth: async () => {
      probes += 1;
      return probes >= 3 ? fakeBundle().data : null;
    },
    readCookies: async () => "session=fake_cookie_ready",
    close: () => {
      closed += 1;
    },
  };
  const result = await waitForLoginReady({
    createClient: async () => client,
    child: { exitCode: null },
    now: () => clock,
    sleep: async (ms) => {
      clock += ms;
    },
    pollMs: 5,
    timeoutMs: 100,
  });
  assert.equal(result.cookies, "session=fake_cookie_ready");
  assert.equal(result.bundle.access_token, FAKE_ACCESS);
  assert.equal(probes, 3);
  assert.equal(closed, 1);
});

test("login polling stays pending without a session instead of reporting failure", async () => {
  let probes = 0;
  let clock = 0;
  let closed = 0;
  const client = {
    bringToFront: async () => {},
    refreshAuth: async () => {
      probes += 1;
      return null;
    },
    readCookies: async () => "",
    close: () => {
      closed += 1;
    },
  };
  await assert.rejects(
    () =>
      waitForLoginReady({
        createClient: async () => client,
        child: { exitCode: null },
        now: () => clock,
        sleep: async (ms) => {
          clock += ms;
        },
        pollMs: 5,
        timeoutMs: 30,
      }),
    (error) =>
      /等待棉花糖登录超时/.test(error.message) &&
      !/窗口已关闭|取消/.test(error.message),
  );
  assert.ok(probes >= 5);
  assert.equal(closed, 1);
});

test("login polling explains a prematurely closed window as not completed", async () => {
  let created = 0;
  await assert.rejects(
    () =>
      waitForLoginReady({
        createClient: async () => {
          created += 1;
          return {};
        },
        child: { exitCode: 1 },
        timeoutMs: 100,
      }),
    /登录尚未完成：登录窗口已关闭/,
  );
  assert.equal(created, 0);
});

test("cancelled login stops before polling or creating a client", async () => {
  const controller = new AbortController();
  controller.abort();
  let created = 0;
  await assert.rejects(
    () =>
      waitForLoginReady({
        createClient: async () => {
          created += 1;
          return {};
        },
        child: { exitCode: null },
        signal: controller.signal,
        timeoutMs: 1_000,
      }),
    /棉花糖登录已取消/,
  );
  assert.equal(created, 0);
});

test("login browser args use a loopback debugging port and evaluate refresh payloads", () => {
  const args = buildLoginArgs("D:\\Codex\\.tmp\\fake-profile");
  assert.ok(args.includes("--remote-debugging-port=0"));
  assert.ok(args.includes("--user-data-dir=D:\\Codex\\.tmp\\fake-profile"));
  assert.ok(args.includes(`${ORIGIN}/sign-in`));
  assert.equal(args.includes("--headless=new"), false);
  assert.equal(
    authBundleFromEvaluate({ status: 200, body: fakeBundle() }).access_token,
    FAKE_ACCESS,
  );
  assert.equal(
    authBundleFromEvaluate({
      status: 401,
      body: { success: false, code: "AUTH_UNAUTHORIZED" },
    }),
    null,
  );
  assert.equal(
    authBundleFromEvaluate({ status: 200, body: { success: true, data: [] } }),
    null,
  );
});

test("browser discovery and temp directory respect explicit overrides", () => {
  const edge = "C:\\Program Files (x86)\\Microsoft\\Edge\\Application\\msedge.exe";
  const found = findLoginBrowser({
    env: {
      ProgramFiles: "C:\\Program Files",
      "ProgramFiles(x86)": "C:\\Program Files (x86)",
      LOCALAPPDATA: "C:\\Users\\fake\\AppData\\Local",
    },
    platform: "win32",
    homeDirectory: "C:\\Users\\fake",
    fileExists: (file) => file === edge,
  });
  assert.equal(found, edge);
  assert.equal(
    findLoginBrowser({
      env: { MIANHUATANG_LOGIN_BROWSER: "/custom/browser" },
      platform: "linux",
      fileExists: (file) => file === "/custom/browser",
    }),
    "/custom/browser",
  );
  assert.equal(
    loginProfileRoot({
      env: { MAGPIE_MIANHUATANG_LOGIN_PROFILE_DIR: "D:\\Codex\\.tmp\\custom" },
      platform: "win32",
      dirExists: () => true,
    }),
    "D:\\Codex\\.tmp\\custom",
  );
  assert.equal(parseDevToolsPort("9222\n/devtools/browser/fake"), 9222);
  assert.equal(parseDevToolsPort("invalid"), 0);
});

test("auth record builders use key suffix and hashed identities only", () => {
  const record = authRecordFromLogin({
    bundle: fakeBundle().data,
    cookieHeader: FAKE_COOKIE,
    key: FAKE_KEY,
    tokenId: "7",
  });
  assert.equal(record.accountId, "棉花糖 · Key 0001");
  assert.match(record.uid, /^mht-[0-9a-f]{24}$/);
  assert.equal(record.refresh, FAKE_COOKIE);
  assert.ok(!record.uid.includes("public_fake_user_123"));
  assert.equal(cleanApiKey(` ${FAKE_KEY} `), FAKE_KEY);
  assert.equal(cleanApiKey(`Bearer ${FAKE_KEY}`), FAKE_KEY);
  assert.equal(cleanApiKey("not-a-key"), "");
});

test("refreshWebSession rejects missing cookies and invalid bundles", async () => {
  await assert.rejects(
    () => refreshWebSession("", { fetchImpl: fetch }),
    (error) => error?.signIn === "expired",
  );
  await assert.rejects(
    () =>
      refreshWebSession(FAKE_COOKIE, {
        fetchImpl: async () =>
          jsonResponse({ success: true, data: { access_token: "" } }),
      }),
    /缺少必要字段/,
  );
});

