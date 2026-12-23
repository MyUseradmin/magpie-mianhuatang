# magpie-mianhuatang

Magpie 的棉花糖供应商插件。上游对话接口为 `https://mianhuatangai.com/v1`，网页接口固定在 `https://mianhuatangai.com`。

## 结构

- `index.mjs`：注册 `config`、`auth` 与 `provider`，只做装配和参数校验。
- `src/client.mjs`：固定域名、HTTPS 校验、超时、Cookie 合并、错误归类与统一脱敏。
- `src/web-session.mjs`：网页会话刷新、API Key 复用/创建、余额换算和签到。
- `src/models.mjs`：动态模型目录、已核验的三模型回退与能力摘要。
- `src/browser-login.mjs`：独立浏览器配置登录、本机回环调试通道实时检测会话、自动关窗并清理临时目录。
- `test/index.test.mjs`：`node --test` 契约测试，只使用假响应。

## 约定

- 不写入真实 API Key、Cookie 或账号标识；测试夹具只用明显假值。
- 账号密码只用于当次登录请求并立即丢弃，不得写入 auth 记录、Cookie 状态、日志或错误文案。
- 不修改网站上游协议，不绕过验证码或 Turnstile；需要验证时返回 `captcha` 并提示官网手动操作。
- 网页地址固定为 HTTPS、精确主机 `mianhuatangai.com`，拒绝重定向、自定义端口和 userinfo。
- 动态模型目录遇到 `401/403` 必须暴露登录失效；其他失败只回退已核验的 3 个模型快照，并设置 `magpie.fellBack`，不得把公开定价目录当作账号可用模型。
- 多个 API Key 通过不同账号条目实现；同一网站账号的 UID 含网站公开 ID 与令牌编号摘要，不保存原始用户名、邮箱或令牌编号。
- 余额只按 `/api/status` 和 `/api/user/self` 的实际字段换算；缺失或不合法时返回错误，不补零猜测。
- `auth.usage` 除顶层 `balance` 外必须返回 `windows` 中的“账户余额”窗口（`balance`、`balanceText`、`unit`），否则 Magpie 资源看板不会显示额度卡片。
- 新逻辑先写测试；交付前运行 `npm run check` 和 `npm test`。

