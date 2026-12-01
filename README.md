# Any Router 多账号自动签到

[![GitHub Actions](https://github.com/millylee/anyrouter-check-in/workflows/PR%20Quality%20Checks/badge.svg)](https://github.com/millylee/anyrouter-check-in/actions)
[![codecov](https://codecov.io/gh/millylee/anyrouter-check-in/branch/main/graph/badge.svg)](https://codecov.io/gh/millylee/anyrouter-check-in)
[![pre-commit.ci status](https://results.pre-commit.ci/badge/github/millylee/anyrouter-check-in/main.svg)](https://results.pre-commit.ci/latest/github/millylee/anyrouter-check-in/main)
[![Python Version](https://img.shields.io/badge/python-3.11%2B-blue)](https://www.python.org/downloads/)
[![Code style: ruff](https://img.shields.io/badge/code%20style-ruff-000000.svg)](https://github.com/astral-sh/ruff)
[![License](https://img.shields.io/github/license/millylee/anyrouter-check-in)](LICENSE)

多平台多账号自动签到，理论上支持所有 NewAPI、OneAPI 平台，目前内置支持 Any Router 与 Agent Router，其它可根据文档进行摸索配置。

推荐搭配使用[Auo](https://github.com/millylee/auo)，支持任意 Claude Code Token 切换的工具。

**维护开源不易，如果本项目帮助到了你，请帮忙点个 Star，谢谢!**

用于 Claude Code 中转站 Any Router 网站多账号每日签到，一次 $25，限时注册即送 100 美金，[点击这里注册](https://anyrouter.top/register?aff=gSsN)。业界良心，支持 Claude Sonnet 4.5、GPT-5-Codex、Claude Code 百万上下文（使用 `/model sonnet[1m]` 开启），`gemini-2.5-pro` 模型。

## 功能特性

- ✅ 多平台（兼容 NewAPI v1.0+ Bearer 鉴权与旧版 NewAPI / OneAPI）
- ✅ 单个/多账号自动签到
- ✅ 多种机器人通知（可选）
- ✅ 绕过 WAF 限制
- ✅ 支持直连 `/api/user/login` 登录（自动登出临时会话）与浏览器回退登录
- ✅ 从 CookieCloud 自动同步登录 Cookie（兼容 `new_api_refresh` 与旧版 `session`）

## 使用方法

### 1. Fork 本仓库

点击右上角的 "Fork" 按钮，将本仓库 fork 到你的账户。

### 2. 获取账号信息

对于每个需要签到的账号，你需要获取：(可借助 [在线 Secrets 配置生成器](https://millylee.github.io/anyrouter-check-in/))

1. **Cookies**: 用于身份验证
2. **API User**: 用于请求头的 new-api-user 参数（自己配置其它平台时该值需要注意匹配）

#### 获取 Cookies：

1. 打开浏览器，访问 https://anyrouter.top/
2. 登录你的账户
3. 打开开发者工具 (F12)
4. 切换到 "Application" 或 "存储" 选项卡
5. 找到 "Cookies" 选项
6. 复制所有 cookies

#### 获取 API User：

按照下方图片教程操作获得。

### 3. 设置 GitHub Environment Secret

1. 在你 fork 的仓库中，点击 "Settings" 选项卡
2. 在左侧菜单中找到 "Environments" -> "New environment"
3. 新建一个名为 `production` 的环境
4. 点击新建的 `production` 环境进入环境配置页
5. 点击 "Add environment secret" 创建 secret：
   - Name: `ANYROUTER_ACCOUNTS`
   - Value: 你的多账号配置数据

### 4. 多账号配置格式

支持单个与多个账号配置，可选 `name`、`provider`、`cookiecloud` 等字段。按登录方式提供以下常见配置示例：

**1) 用户名 / 邮箱密码登录（推荐，无需 `api_user`）**

```json
[
  {
    "name": "AnyRouter 主账号",
    "username": "your_username",
    "password": "account1_password"
  },
  {
    "name": "备用账号",
    "provider": "agentrouter",
    "email": "account2@example.com",
    "password": "account2_password"
  }
]
```

**2) Cookie / Bearer Token 登录**

```json
[
  {
    "name": "AnyRouter (Refresh Cookie)",
    "cookies": {
      "new_api_refresh": "你的new_api_refresh值"
    }
  },
  {
    "name": "AnyRouter (Bearer Token)",
    "access_token": "your_bearer_token"
  },
  {
    "name": "旧版 Session 站点",
    "provider": "agentrouter",
    "cookies": {
      "session": "你的session值"
    },
    "api_user": "你的api_user值"
  }
]
```

**3) 混合保底配置（推荐高可用：前一种方式失败自动依次回退）**

单个账号或多个账号都可以在同一条配置里同时填入多种认证方式，脚本按 **CookieCloud → 用户名/邮箱+密码 → `access_token` → 静态 `cookies`** 的顺序自动逐个尝试，直到签到成功：

```json
[
  {
    "name": "AnyRouter 主账号（CookieCloud + 密码 + 静态 Cookie 多重保底）",
    "cookiecloud": true,
    "username": "your_username",
    "password": "your_password",
    "cookies": {
      "new_api_refresh": "备用的new_api_refresh值"
    }
  },
  {
    "name": "AnyRouter 账号2（密码 + Token 保底）",
    "username": "account2_username",
    "password": "account2_password",
    "access_token": "备用的bearer_token"
  },
  {
    "name": "旧版 Session 站点（密码 + session 保底）",
    "provider": "agentrouter",
    "email": "account@example.com",
    "password": "your_password",
    "cookies": {
      "session": "你的session值"
    },
    "api_user": "你的api_user值"
  }
]
```

**4) CookieCloud 自动同步（需同时配置 `COOKIE_CLOUD_HOST`、`COOKIE_CLOUD_UUID`、`COOKIE_CLOUD_PASSWORD`）**

```json
[
  {
    "name": "AnyRouter CookieCloud + 密码保底（无需 api_user）",
    "cookiecloud": true,
    "username": "your_username",
    "password": "your_password"
  },
  {
    "name": "不走 CookieCloud 的账号密码登录",
    "username": "your_username2",
    "password": "your_password2",
    "cookiecloud": false
  },
  {
    "name": "AgentRouter 开启 CookieCloud（旧版 session 站点需 api_user）",
    "provider": "agentrouter",
    "api_user": "67890",
    "cookiecloud": true
  }
]
```

**字段说明**：

- `username` / `email` + `password`：**推荐方式**，无需填写 `api_user`。对于 `anyrouter` 等 New API v1.0+ 平台，脚本会先获取 WAF Cookies，再直连 `POST /api/user/login?turnstile=` 获取短期 Bearer `access_token` 完成签到，并在结束后自动调用 `POST /api/user/auth/logout` 释放临时会话；遇到 Turnstile 或二次验证时自动回退至浏览器登录。
- `access_token` (可选)：直接使用 Bearer Token 鉴权（无需 `api_user`）。
- `cookies`：Cookie 鉴权方式。New API v1.0+ 平台支持 `{"new_api_refresh": "..."}`（签到前自动调用 `/api/user/auth/refresh` 换取 Bearer Token，无需 `api_user`）；旧版 NewAPI / OneAPI 平台使用 `{"session": "..."}`。
- `api_user`：**仅旧版 `session` Cookie 鉴权（如 `agentrouter` 或旧版 NewAPI / OneAPI 站点，需要 `new-api-user` 请求头）时必填**；AnyRouter（New API v1.0+ Bearer 鉴权）所有方式（包括 CookieCloud、账号密码、`access_token`、`new_api_refresh`）均无需填写。
- `provider` (可选)：指定使用的服务商，默认为 `anyrouter`。
- `name` (可选)：自定义账号显示名称，用于通知和日志中标识账号。
- `cookiecloud` (可选)：布尔值，是否对该账号启用 CookieCloud 同步；配置 `COOKIE_CLOUD_*` 后默认仅对 `anyrouter` 开启。多账号同域名时，显式设置 `"cookiecloud": true` 的账号优先；CookieCloud 同步失败或 Cookie 过期时会自动回退到同账号配置的其他认证方式。

**默认值说明**：

- 如果未提供 `provider` 字段，默认使用 `anyrouter`（向后兼容）
- 如果未提供 `name` 字段，会使用 `Account 1`、`Account 2` 等默认名称
- `anyrouter` 与 `agentrouter` 配置已内置，无需填写

> **提示**：AnyRouter 已升级至 New API v1.0+，旧版 `session` Cookie 与 `new-api-user` 请求头已不再作为面板鉴权凭据，推荐优先使用 `username`（或 `email`）+ `password` 配置。

如果使用旧版 `session` cookies 登录（如 `agentrouter` 或其他旧版 NewAPI 平台），可按以下方式获取 `session` 与 `api_user` 的值：

通过 F12 工具，切到 Application 面板，拿到 session 的值，最好重新登录下，该值 1 个月有效期，但有可能提前失效，失效后报 401 错误，到时请再重新获取。

![获取 cookies](./assets/request-session.png)

通过 F12 工具，切到 Network 面板，可以过滤下，只要 Fetch/XHR，找到带 `New-Api-User`，这个值正常是 5 位数，如果是负数或者个位数，正常是未登录。

![获取 api_user](./assets/request-api-user.png)

### 5. 启用 GitHub Actions

1. 在你的仓库中，点击 "Actions" 选项卡
2. 如果提示启用 Actions，请点击启用
3. 找到 "AnyRouter 自动签到" workflow
4. 点击 "Enable workflow"

### 6. 测试运行

你可以手动触发一次签到来测试：

1. 在 "Actions" 选项卡中，点击 "AnyRouter 自动签到"
2. 点击 "Run workflow" 按钮
3. 确认运行

![运行结果](./assets/check-in.png)

## 执行时间

- 脚本每 6 小时执行一次（1. action 无法准确触发，基本延时 1~1.5h；2. 目前观测到 anyrouter 的签到是每 24h 而不是零点就可签到）
- 你也可以随时手动触发签到

## 注意事项

- 请确保每个账号的 cookies 和 API User 都是正确的
- 可以在 Actions 页面查看详细的运行日志
- 支持部分账号失败，只要有账号成功签到，整个任务就不会失败
- 报 401 错误，请重新获取 cookies，理论 1 个月失效，但有 Bug，详见 [#6](https://github.com/millylee/anyrouter-check-in/issues/6)
- 请求 200，但出现 Error 1040（08004）：Too many connections，官方数据库问题，目前已修复，但遇到几次了，详见 [#7](https://github.com/millylee/anyrouter-check-in/issues/7)

## 配置示例

### CookieCloud 自动同步登录 Cookie

在浏览器中安装 [CookieCloud](https://github.com/easychen/CookieCloud) 扩展，登录站点并将对应域名的 Cookie 同步到你的 CookieCloud 服务。在 `.env` 或开发配置 `.dev.env` 中填写：

```dotenv
COOKIE_CLOUD_HOST=http://192.168.31.131:8765
COOKIE_CLOUD_UUID=your_uuid
COOKIE_CLOUD_PASSWORD=your_password
ANYROUTER_ACCOUNTS=[{"name":"主账号","cookiecloud":true,"username":"your_username","password":"your_password"}]
```

运行 `uv run checkin.py` 时，脚本先请求 CookieCloud 的 `/get/{uuid}`，在本地解密数据，再将最新认证 Cookie 写入该账号的 `cookiecloud_cookies`（保留账号原有的静态 `cookies`、`username`/`password`、`access_token` 作为保底方式）：

- 对于 `auth_mode: "bearer"` 的平台（如 `anyrouter`），提取 `Path=/api/user/auth` 下的 `new_api_refresh` Cookie，并在签到前调用 `POST /api/user/auth/refresh` 换取短期 Bearer `access_token`，**无需填写 `api_user`**。
- 对于 `auth_mode: "session"` 的旧版平台（如 `agentrouter`），提取根路径 `/` 下的 `session` Cookie，仍需填写 `api_user`。

> **注意（Refresh Token 轮换）**：New API v1.0 的 `/api/user/auth/refresh` 每次刷新都会轮换 `new_api_refresh` Cookie，与浏览器共用同一会话时可能导致浏览器端原会话失效。建议同时配置 `username`/`email` + `password` 作为保底，或直接为该账号设置 `"cookiecloud": false` 走账号密码登录。

同步成功的账号优先尝试 CookieCloud Cookie；若 CookieCloud 拉取失败（如服务返回 502 / 超时 / 缺少有效 Cookie）或同步到的 Cookie 刷新失败，脚本**不会中止运行**，仅记录告警并自动依次回退到该账号配置的其他认证方式（账号密码 → `access_token` → 静态 `cookies`）。

需要将更新后的账号配置保存到本地 `.env` 时，可单独运行同步命令：

```bash
uv run python scripts/sync_cookiecloud.py --env-file .dev.env --write-env .env
```

该命令只更新目标文件中的 `ANYROUTER_ACCOUNTS`，保留其他配置，不启动浏览器或执行签到。省略 `--write-env` 可检查拉取、解密和注入流程，日志只显示账号数量。

- 配置 CookieCloud 后默认同步 `anyrouter` 账号；账号设置 `"cookiecloud": false` 可关闭同步，其他 provider 设置 `"cookiecloud": true` 可开启同步，域名取自 `PROVIDERS`。
- 同一服务域名只同步一个账号，防止将同一浏览器 session 分配给多个账号。多账号同域名时，显式设置了 `"cookiecloud": true` 的账号会优先被选中，其他账号无需额外配置即可继续走各自的认证方式。
- 同步会过滤过期 Cookie；签到主流程中遇到拉取失败或缺少 Cookie 仅发送告警并继续执行其他认证方式，命令行工具 `scripts/sync_cookiecloud.py` 仍保持严格模式失败退出。
- 环境变量优先于 dotenv 文件；签到脚本先加载 `.env`，再从 `.dev.env` 补充缺少的配置。这两个文件均已加入 Git 忽略规则。

GitHub Actions 使用时，在 `production` 的 Environment secrets 中添加 `COOKIE_CLOUD_HOST`、`COOKIE_CLOUD_UUID`、`COOKIE_CLOUD_PASSWORD` 和 `ANYROUTER_ACCOUNTS`。工作流会在当次运行中更新账号配置；本地地址 `192.168.31.131` 需要同局域网的 self-hosted runner，GitHub 托管 runner 则需要可访问的 CookieCloud 地址。

### 基础配置（向后兼容）

假设你有两个账号需要签到，不指定 provider 时默认使用 anyrouter：

```json
[
  {
    "cookies": {
      "session": "abc123session"
    },
    "api_user": "user123"
  },
  {
    "cookies": {
      "session": "xyz789session"
    },
    "api_user": "user456"
  }
]
```

### 多服务商配置

如果你需要同时使用多个服务商（如 anyrouter 和 agentrouter）：

```json
[
  {
    "name": "AnyRouter 主账号",
    "provider": "anyrouter",
    "cookies": {
      "session": "abc123session"
    },
    "api_user": "user123"
  },
  {
    "name": "AgentRouter 备用",
    "provider": "agentrouter",
    "cookies": {
      "session": "xyz789session"
    },
    "api_user": "user456"
  }
]
```

## 自定义 Provider 配置（可选）

默认情况下，`anyrouter`、`agentrouter` 已内置配置，无需额外设置。如果你需要使用其他服务商，可以通过环境变量 `PROVIDERS` 配置：

### 基础配置（仅域名）

大多数情况下，只需提供 `domain` 即可，其他路径会自动使用默认值：

```json
{
  "customrouter": {
    "domain": "https://custom.example.com"
  }
}
```

### 完整配置（自定义路径）

如果服务商使用了不同的 API 路径、请求头或需要 WAF 绕过，可以额外指定：

```json
{
  "customrouter": {
    "domain": "https://custom.example.com",
    "login_path": "/auth/login",
    "sign_in_path": "/api/checkin",
    "user_info_path": "/api/profile",
    "api_user_key": "New-Api-User",
    "bypass_method": "waf_cookies",
    "waf_cookie_names": ["acw_tc", "cdn_sec_tc", "acw_sc__v2"]
  }
}
```

**关于 `bypass_method`**：

- 不设置或设置为 `null`：直接使用用户提供的 cookies 进行请求（适合无 WAF 保护的网站）
- 设置为 `"waf_cookies"`：使用 CloakBrowser 打开浏览器获取 WAF cookies 后再进行请求（适合有 WAF 保护的网站）

> 注：`anyrouter` 和 `agentrouter` 已内置默认配置，无需在 `PROVIDERS` 中配置

### 在 GitHub Actions 中配置

1. 进入你的仓库 Settings -> Environments -> production
2. 添加新的 secret：
   - Name: `PROVIDERS`
   - Value: 你的 provider 配置（JSON 格式）

**字段说明**：

- `domain` (必需)：服务商的域名
- `login_path` (可选)：登录页面路径，默认为 `/login`（`anyrouter` 内置为 `/sign-in`）
- `login_api_path` (可选)：直连账号密码登录接口路径（如 `/api/user/login?turnstile=`）；配置后优先通过 HTTP 接口登录，需要交互验证时自动回退浏览器登录
- `refresh_path` (可选)：Refresh Cookie 换取 Bearer Token 的接口路径（如 `/api/user/auth/refresh`）
- `logout_path` (可选)：登出释放临时会话的接口路径（如 `/api/user/auth/logout`）
- `sign_in_path` (可选)：签到 API 路径，默认为 `/api/user/sign_in`（`anyrouter` 内置为 `/api/user/checkin`；设为 `null` 表示查询用户信息自动签到）
- `user_info_path` (可选)：用户信息 API 路径，默认为 `/api/user/self`
- `api_user_key` (可选)：API 用户标识请求头名称，默认为 `new-api-user`（仅 `session` 鉴权模式或无 Bearer Token 时发送）
- `auth_mode` (可选)：鉴权模式，默认为 `"session"`
  - `"bearer"`：New API v1.0+ 模式，使用 `Authorization: Bearer <token>` 鉴权，不再发送 `new-api-user`
  - `"session"`：旧版 NewAPI / OneAPI 模式，使用 `session` Cookie 与 `api_user_key` 请求头鉴权
- `bypass_method` (可选)：WAF 绕过方法
  - `"waf_cookies"`：使用 CloakBrowser 打开浏览器获取 WAF cookies 后再执行签到
  - 不设置或 `null`：直接使用用户 cookies 执行签到（适合无 WAF 保护的网站）
- `waf_cookie_names` (可选)：绕过 WAF 所需 cookie 的名称列表，`bypass_method` 为 `waf_cookies` 时必须设置
- `use_proxy` (可选)：是否对该平台启用代理（依赖 `CHECKIN_PROXY_URL`），默认为 `false`
- `persist_profile` (可选)：浏览器登录时是否持久化用户目录，默认为 `false`

**配置示例**（完整）：

```json
{
  "customrouter": {
    "domain": "https://custom.example.com",
    "login_path": "/sign-in",
    "login_api_path": "/api/user/login?turnstile=",
    "refresh_path": "/api/user/auth/refresh",
    "logout_path": "/api/user/auth/logout",
    "sign_in_path": "/api/user/checkin",
    "user_info_path": "/api/user/self",
    "auth_mode": "bearer",
    "bypass_method": "waf_cookies",
    "waf_cookie_names": ["acw_tc", "cdn_sec_tc", "acw_sc__v2"]
  }
}
```

**内置配置说明**：

- `anyrouter`：
  - `auth_mode: "bearer"`
  - `login_path: "/sign-in"`
  - `login_api_path: "/api/user/login?turnstile="`
  - `refresh_path: "/api/user/auth/refresh"`
  - `logout_path: "/api/user/auth/logout"`
  - `sign_in_path: "/api/user/checkin"`
  - `bypass_method: "waf_cookies"`（获取 `acw_tc`、`cdn_sec_tc`、`acw_sc__v2`）
  - `persist_profile: true`
- `agentrouter`：
  - `auth_mode: "session"`
  - `login_path: "/login"`
  - `sign_in_path: null`（查询用户信息时自动签到）
  - `bypass_method: "waf_cookies"`（获取 `acw_tc`）
  - `use_proxy: true`
  - `persist_profile: false`

**重要提示**：

- `PROVIDERS` 是可选的，不配置则使用内置的 `anyrouter` 和 `agentrouter`
- 自定义的 provider 配置会覆盖同名的默认配置

## 代理配置（可选）

内置的 `agentrouter` 默认 `use_proxy: true`。如果你的运行环境访问该平台不稳定，可以在 GitHub Actions 中配置 mihomo 订阅代理。

在仓库 Settings -> Environments -> production -> Environment secrets 中添加：

- `PROXY_SUBSCRIPTION_URL`：Clash/Mihomo 订阅链接。设置后，workflow 会运行 `scripts/setup_mihomo_proxy.sh`，启动本地代理并写入 `CHECKIN_PROXY_URL`。

本地运行时也可以直接使用已有代理：

```bash
CHECKIN_PROXY_URL=http://127.0.0.1:7890
PROVIDERS={"agentrouter":{"use_proxy":true}}
```

如果使用订阅脚本，默认会用 `https://www.google.com/generate_204` 测试代理连通性；也可以通过 `PROXY_TEST_URL` 覆盖。

## 开启通知

脚本支持多种通知方式，可以通过配置以下环境变量开启，如果 `webhook` 有要求安全设置，例如钉钉，可以在新建机器人时选择自定义关键词，填写 `AnyRouter`。

### 邮箱通知(STMP)

- `EMAIL_USER`: 发件人邮箱地址/STMP 登录地址
- `EMAIL_PASS`: 发件人邮箱密码/授权码
- `EMAIL_SENDER`: 邮件显示的发件人地址(可选，默认: EMAIL_USER)
- `CUSTOM_SMTP_SERVER`: 自定义发件人 SMTP 服务器(可选)
- `EMAIL_TO`: 收件人邮箱地址

### 钉钉机器人

- `DINGDING_WEBHOOK`: 钉钉机器人的 Webhook 地址

### 飞书机器人

- `FEISHU_WEBHOOK`: 飞书机器人的 Webhook 地址

### 企业微信机器人

- `WEIXIN_WEBHOOK`: 企业微信机器人的 Webhook 地址

### PushPlus 推送

- `PUSHPLUS_TOKEN`: PushPlus 的 Token

### Server 酱

- `SERVERPUSHKEY`: Server 酱的 SendKey

### Telegram Bot

- `TELEGRAM_BOT_TOKEN`: Telegram Bot 的 Token
- `TELEGRAM_CHAT_ID`: Telegram Chat ID

### Gotify 推送

- `GOTIFY_URL`: Gotify 服务的 URL 地址（例如: https://your-gotify-server/message）
- `GOTIFY_TOKEN`: Gotify 应用的访问令牌
- `GOTIFY_PRIORITY`: Gotify 消息优先级 (1-10, 默认为 9)

### Bark 推送

- `BARK_KEY`: Bark 应用的 Key（APP 打开时即可看到）
- `BARK_SERVER`: 自建 Bark 服务器地址 (可选，默认: https://api.day.app)

配置步骤：

1. 在仓库的 Settings -> Environments -> production -> Environment secrets 中添加上述环境变量
2. 每个通知方式都是独立的，可以只配置你需要的推送方式
3. 如果某个通知方式配置不正确或未配置，脚本会自动跳过该通知方式

## 故障排除

如果签到失败，请检查：

1. 账号配置格式是否正确（JSON 必须合法，且包含 `username`/`email` + `password`、`access_token` 或 `cookies`）
2. **HTTP 401/403（认证失效）**：AnyRouter 已升级至 New API v1.0+ 的 Bearer 鉴权，旧版 `session` Cookie 已失效；请改用 `username`/`email` + `password` 登录，或重新登录同步 `new_api_refresh` Cookie
3. **HTTP 404（签到接口不存在）**：AnyRouter 签到接口已变更为 `/api/user/checkin`；若在 `PROVIDERS` 中覆盖过 `anyrouter` 的 `sign_in_path`，请同步更新或移除该覆盖项
4. 旧版 `session` 模式平台（如 `agentrouter`）的 `cookies` 与 `api_user` 是否正确且未过期
5. 开启 `DEBUG_MODE=true` 或查看 Actions 运行日志与调试截图获取详细错误信息

## 本地开发环境设置

如果你需要在本地测试或开发，请按照以下步骤设置：

```bash
# 安装所有依赖
uv sync --dev

# 安装 CloakBrowser 浏览器
uv run python -m cloakbrowser install
# 如需使用本地浏览器，可设置 CLOAKBROWSER_BINARY_PATH=/path/to/browser

# 创建 .env 文件并配置（注意：JSON 必须是单行格式）
# 示例：
# ANYROUTER_ACCOUNTS=[{"name":"账号1","email":"your@email.com","password":"your_password"}]
# PROVIDERS={"agentrouter":{"domain":"https://agentrouter.org"}}
# PROXY_SUBSCRIPTION_URL=https://example.com/sub?token=xxx
# CHECKIN_PROXY_URL=http://127.0.0.1:7890

# 运行签到脚本
uv run checkin.py
```

## 测试

```bash
uv sync --dev

# 浏览器相关测试或本地登录可安装 CloakBrowser，或设置 CLOAKBROWSER_BINARY_PATH 指向本地浏览器
uv run python -m cloakbrowser install

# 运行测试
uv run pytest tests/

# 查看测试覆盖率
uv run pytest tests/ --cov=. --cov-report=html
```

## 贡献指南

欢迎贡献代码！在提交 Pull Request 之前，请阅读[贡献指南](CONTRIBUTING.md)。

### 代码质量

本项目使用以下工具确保代码质量：

- **Ruff**: 代码风格检查和格式化
- **MyPy**: 静态类型检查
- **Bandit**: 安全漏洞扫描
- **Pytest**: 自动化测试
- **pre-commit**: Git 提交前自动检查

所有 Pull Request 会自动运行以下检查：

- ✅ 代码风格检查（Ruff Lint & Format）
- ✅ 类型检查（MyPy）
- ✅ 安全扫描（Bandit）
- ✅ 测试运行（Pytest）
- ✅ 测试覆盖率报告（Codecov）

### 本地开发

```bash
# 安装开发依赖
uv sync --dev

# 安装 pre-commit 钩子
uv run pre-commit install

# 运行代码检查
uv run ruff check .
uv run ruff format .
uv run mypy .
uv run bandit -r . -c pyproject.toml

# 运行测试
uv run pytest tests/ --cov=.
```

## 免责声明

本脚本仅用于学习和研究目的，使用前请确保遵守相关网站的使用条款.
