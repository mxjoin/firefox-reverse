# 环境代理认证修复与链式代理（Multi-Hop Proxy）设计方案

本文档定义 Firefox Reverse 独立环境与主进程受管代理的两项核心改造方案：

1. **修复单跳代理运行时凭据丢失问题**：补齐 `proxy.json` 到 Gecko 有效 `nsIProxyInfo` 的认证注入链路（覆盖 SOCKS5 RFC 1929 用户名／密码认证与 HTTP/HTTPS 代理静默认证），落实冷启动零竞态与 Fail-Closed（失败不回落直连）保证。
2. **新增链式代理（Chained Proxy）能力**：在不依赖外部 Node 进程或第三方转发软件、不侵入 Gecko C++ Socket 状态机的前提下，支持单环境最多 5 跳异构代理串联，且**第 1 跳至第 N 跳均支持 `socks5`、`http`、`https`（含第 2 跳及之后的隧道内 TLS 加密代理）与 `socks4`（SOCKS4a）**，并补齐侧边栏可视化代理配置界面。

---

## 1. 背景、根因与范围边界

### 1.1 现存问题根因（对齐 `v0.27.2` / `811e777` 基线）

当前环境代理配置同步路径为：

```text
~/.firefox-reverse/environments/<id>/proxy.json
  → EnvironmentBackend._syncProfileRuntimeConfig()
  → <profile>/frx/proxy.json
  → EnvironmentPrefs.profileUserJs() 写入 frx.proxy.config.path 与 network.proxy.* 基础 prefs
  → [断层：没有任何父进程运行时模块读取 proxy.json 并向 Necko 注入凭据]
  → Gecko nsIProtocolProxyService 生成的 nsIProxyInfo 中 username / password 为空
```

除独立环境外，主浏览器受管配置（`EnvironmentCurrentProcess.sys.mjs` 管理的 `.current-process/proxy.json`）走同一 `proxyUserPrefs()` 路径，同样存在认证丢失问题；同时仓库尚缺 `validateProxy()` 写入前校验及侧边栏 `EnvironmentPane.jsx` 的代理可视化编辑页签。

### 1.2 本次范围与明确排除项

| 类别 | 本次范围决议 |
|---|---|
| **单跳代理认证** | 支持 `socks5`（RFC 1929 账密及无认证模式）、`http` / `https`（`Proxy-Authorization: Basic` 静默认证，不弹 407 交互框）；`socks4` 仅支持无密码模式（配置密码时明确报错拒绝） |
| **适用进程范围** | 独立环境浏览器进程 + 显式启用受管代理（`enabled: true`）的当前主进程（`current-process`） |
| **链式代理（多跳）** | 支持 2～5 跳串联（活跃跳数 `=== 1` 时自动短路为单跳直连，零中继开销）；**第 1..N 跳全部支持 `socks5`、`http`、`https`（含隧道内嵌套 TLS 校验）与 `socks4`（SOCKS4a）** |
| **侧边栏 UI 与工具** | 在 `EnvironmentPane.jsx` 新增「代理」页签（支持直连 / 单级 / 链式可视化编辑），同步更新 `Tools.sys.mjs` 与 `settings/proxy.example.json` |
| **`rules` 分流规则** | **本次暂不实现规则分流**。保持专注：当 `rules` 非空时，`validateProxy()` 在保存／导入阶段明确报错提示“当前版本暂不支持 rules 分流规则”；运行期若检测到非空 `rules` 且代理启用，按非法配置进入 Fail-Closed，绝不静默丢弃 |
| **外部依赖与 C++ 边界** | 不依赖目标机安装 Node.js 或 Clash/proxychains；不修改 Gecko C++ `nsSocketTransport2` / `nsSOCKSIOLayer` |

---

## 2. 总体架构与模块划分

全部新增运行时逻辑位于 `additions/browser/components/agent-sidebar/`，通过现有补丁流水线（`scripts/apply-patches.sh` → `scripts/sync-additions.py`）打包进 `browser/omni.ja` 与静态组件表。

```text
                      ┌─────────────────────────────────────────┐
                      │  UI (EnvironmentPane.jsx「代理」页签)    │
                      │  Agent Tools (env_write_config 等)       │
                      └───────────────────┬─────────────────────┘
                                          │ validateProxy() + normalizeProxy()
                                          ▼
                      ┌─────────────────────────────────────────┐
                      │  <env>/proxy.json → <profile>/frx/      │
                      │  user.js (静态 prefs + Fail-Closed 托底) │
                      └───────────────────┬─────────────────────┘
                                          │ 父进程启动 (profile-after-change)
                                          ▼
               ┌───────────────────────────────────────────────────────┐
               │         EnvironmentProxyRuntime.sys.mjs               │
               │  • 同步注册 nsIProtocolProxyChannelFilter             │
               │  • _readyPromise 异步读盘屏障（冷启动首包零竞态）      │
               │  • Fail-Closed 黑洞兜底 & 环境级 connectionIsolationKey│
               └───────────┬───────────────────────────────┬───────────┘
        单跳 (single / 1跳)│                               │ 多跳 (chain, 活跃跳数 >= 2)
                           ▼                               ▼
        ┌──────────────────────────────────┐   ┌──────────────────────────────────────┐
        │ ProxyService.newProxyInfoWithAuth│   │ EnvironmentProxyChainRelay.sys.mjs   │
        │ • SOCKS5: username + password    │   │ • 127.0.0.1:<随机端口> (loopbackOnly) │
        │ • HTTP/S: Proxy-Authorization    │   │ • 内存一次性 128-bit 随机 SOCKS5 令牌 │
        │ • 保留 flags=1 (远端 DNS)        │   │ • 递归前缀令牌支持第 2..N 跳 HTTPS    │
        └──────────────────────────────────┘   │ • C++ nsIAsyncStreamCopier2 双向转发  │
                                               └──────────────────────────────────────┘
```

### 2.1 新增与修改文件清单

| 文件路径 | 变更类型 | 职责说明 |
|---|---|---|
| `additions/browser/components/agent-sidebar/modules/EnvironmentPrefs.sys.mjs` | 修改 | 扩展 `defaultProxy()`，新增 `normalizeProxy()`、`validateProxy()`；更新 `proxyUserPrefs()` 为链式模式生成 Fail-Closed 静态托底 prefs 与 WebRTC 防泄漏 prefs |
| `additions/browser/components/agent-sidebar/modules/EnvironmentProxyRuntime.sys.mjs` | **新增** | 父进程代理生命周期管理、路径归属核验、`_readyPromise` 就绪屏障、`nsIProtocolProxyChannelFilter` 认证注入、Fail-Closed 阻断与脱敏诊断 |
| `additions/browser/components/agent-sidebar/modules/EnvironmentProxyChainRelay.sys.mjs` | **新增** | 父进程内建多跳回环中继：本机一次性认证入口、逐跳 `SOCKS5` / `SOCKS4a` / `HTTP CONNECT` 握手、任意跳 `HTTPS`（NSS TLS-in-Tunnel）合成、C++ 线程流转发与逐跳错误定位 |
| `additions/browser/components/agent-sidebar/components.conf` | **新增** | 以 `ProcessSelector.MAIN_PROCESS_ONLY` 注册 `profile-after-change` 启动项，确保早于扩展与首窗口发起任何网络请求 |
| `additions/browser/components/agent-sidebar/agent-sidebar.manifest` | 修改 | 增加 `browser-before-ui-startup`（幂等兜底）与 `browser-quit-application-granted`（注销 filter、关闭回环端口、擦除内存凭据） |
| `additions/browser/components/agent-sidebar/moz.build` | 修改 | 按严格不区分大小写字母序登记新增 `.sys.mjs`，并挂载 `XPCOM_MANIFESTS += ["components.conf"]` |
| `additions/browser/components/agent-sidebar/modules/EnvironmentBackend.sys.mjs` | 修改 | 在 `_writeConfig`、`_importEnvironment`、`_syncProfileRuntimeConfig` 接入 `validateProxy()` |
| `additions/browser/components/agent-sidebar/modules/EnvironmentCurrentProcess.sys.mjs` | 修改 | 主进程写入 `proxy` 配置时接入 `validateProxy()`，写入受管标记 pref `frx.proxy.managed` |
| `additions/browser/components/agent-sidebar/content/EnvironmentPane.jsx` (+ `agent-panel.css`) | 修改 | 新增「代理」可视化配置页签（直连 / 单级 / 链式多跳增删排序、密码显隐、远端 DNS 与禁止回落直连开关）及 JSON 页签配置类型切换 |
| `additions/browser/components/agent-sidebar/modules/Tools.sys.mjs` | 修改 | 更新 `env_read_config` / `env_write_config` / `env_write_current_process_config` 的代理 schema 说明 |
| `settings/proxy.example.json` | 修改 | 更新单跳认证与链式代理完整示例，移除未实现的 `rules` 示例以免误导 |

---

## 3. 配置 Schema 与校验契约

### 3.1 `proxy.json` 结构（向后兼容 `schemaVersion: 1`）

不强制升级 `schemaVersion`，原有仅含 `default` 的单跳配置无需迁移即可直接工作；新增可选 `mode`、`chain`、`chain_options`：

```json
{
  "schemaVersion": 1,
  "enabled": true,
  "mode": "chain",
  "default": {
    "type": "direct",
    "host": "",
    "port": 0,
    "username": "",
    "password": "",
    "remote_dns": true
  },
  "chain": [
    {
      "id": "hop-1",
      "name": "前置加密代理",
      "enabled": true,
      "type": "https",
      "host": "entry.example.invalid",
      "port": 443,
      "username": "<ENTRY_USER>",
      "password": "<ENTRY_PASS>"
    },
    {
      "id": "hop-2",
      "name": "中转加密代理",
      "enabled": true,
      "type": "https",
      "host": "transit.example.invalid",
      "port": 8443,
      "username": "<TRANSIT_USER>",
      "password": "<TRANSIT_PASS>"
    },
    {
      "id": "hop-3",
      "name": "落地住宅 SOCKS5",
      "enabled": true,
      "type": "socks5",
      "host": "exit.example.invalid",
      "port": 46043,
      "username": "<EXIT_USER>",
      "password": "<EXIT_PASS>",
      "remote_dns": true
    }
  ],
  "chain_options": {
    "connect_timeout_ms": 15000,
    "handshake_timeout_ms": 15000
  },
  "rules": [],
  "fallback_on_failure": false,
  "no_proxy_for": ["localhost", "127.0.0.1", "::1"],
  "dns": {
    "socks_remote_dns": true
  },
  "webrtc": {
    "prevent_local_ip_leak": true,
    "proxy_only_if_behind_proxy": true
  }
}
```

### 3.2 `normalizeProxy()` 与 `validateProxy()` 规则

1. **模式归一化**：
   - `mode` 缺省时：若 `Array.isArray(proxy.chain)` 且存在活跃跳点而 `default.type === "direct"`，自动识别为 `"chain"`；否则默认为 `"single"`。
   - `mode === "chain"` 且过滤 `hop.enabled !== false` 后：
     - **活跃跳数 `=== 1`**：运行期自动退化为单跳直连该节点（直接走 `newProxyInfoWithAuth`，不启动本机回环中继）。
     - **活跃跳数 `2..5`**：启动父进程回环中继 `EnvironmentProxyChainRelay`。
2. **前置强校验（`validateProxy` 拒绝保存非法配置）**：
   - `rules`：必须为空数组或缺省；非空时抛出明确错误（`"proxy rules routing is not supported in this version; leave rules empty"`）。
   - 跳数上限：`mode === "chain"` 且 `enabled === true` 时，活跃跳数必须在 `1..5` 之间（`0` 跳或 `> 5` 跳均报错）；相邻两跳若 `type + host(小写规范化) + port` 完全一致，判定为自环错误并拒绝。
   - 节点合法性：每个启用的单跳或链式节点 `type` 必须属于 `["socks5", "socks", "socks4", "http", "https", "ssl"]`（单跳另支持 `"direct" | "system" | "pac" | "wpad"`）；`host` 非空且不含空白／控制字符／URI scheme；`port` 为 `1..65535` 整数。
   - 凭据合法性：
     - `username` / `password` 为 `null` 或 `undefined` 时归一化为 `""`；
     - `socks4` 若配置了非空 `password`，明确报错（SOCKS4 协议不支持密码认证，禁止静默丢弃密码）；
     - `socks5` 若配置了账密，UTF-8 字节长度均不得超过 **255 字节**（RFC 1929 单字节长度字段硬上限），且若 `password` 非空但 `username` 为空也必须明确报错（RFC 1929 `ULEN` 为 `1..255`）。
   - 超时范围：`connect_timeout_ms` 与 `handshake_timeout_ms` 限制在 `1000..120000` ms（默认 `15000` ms）。

---

## 4. 启动生命周期、单跳认证与 Fail-Closed 机制

### 4.1 父进程零竞态启动与配置归属核验

1. **最早时机挂载**：
   - `components.conf` 注册 XPCOM 启动项到 `profile-after-change`（`ProcessSelector.MAIN_PROCESS_ONLY`）。此时 Firefox 刚读完目标 profile 的 `user.js` 与 `prefs.js`，早于 `addons-startup`、`final-ui-startup`、会话恢复与命令行首屏 URL 导航。
   - `agent-sidebar.manifest` 同时登记 `browser-before-ui-startup`（幂等调用 `init()`）和 `browser-quit-application-granted`（调用 `shutdown()`）。
2. **防环境变量跨进程误继承**：
   - 与 `EnvironmentControl.sys.mjs` 一致，子进程可能继承宿主的 `MOZ_FRX_*` 环境变量。`EnvironmentProxyRuntime` 解析配置文件路径时：
     - 先取当前进程实际 `ProfD`；
     - 若 `MOZ_FRX_ENV_ID` 存在且 `ProfD` 归一化路径以 `/<envId>/profile` 结尾，才信任该环境的 `MOZ_FRX_PROXY_CONFIG` / `<ProfD>/frx/proxy.json`；
     - 否则仅读取当前 profile 自身 `Services.prefs.getStringPref("frx.proxy.config.path", "")`，杜绝主浏览器或非目标进程读错其他环境的 `proxy.json`。
3. **同步注册拦截器 + `_readyPromise` 屏障**：
   - 只要检测到当前 profile 配置了 `frx.proxy.config.path`（或 `frx.proxy.managed === true`），`init()` **在同一同步调用栈内**立即执行 `ProxyService.registerChannelFilter(this, 0)`，并启动异步 `this._readyPromise = this._loadAndPrepareConfig()`。
   - 任何在读盘或本机回环 socket 绑定完成前进入 `applyFilter(channel, defaultProxyInfo, callback)` 的请求，都会等待 `_readyPromise` settle 后再执行路由并调用 `callback.onProxyFilterResult(result)`。
   - `applyFilter` 全程用 `try / catch` 包裹，保证**无论任何异常都必定调用一次 `callback.onProxyFilterResult(...)`**，绝不挂死 Necko channel。

### 4.2 单跳代理凭据注入细节

1. **匹配与 Override 优先级**：
   - 与 `EnvironmentPrefs.proxyUserPrefs()` 严格一致：按请求 URI scheme（`http` vs `https`/`wss` vs 其他）解析当前生效槽位（`proxy.http`、`proxy.ssl || proxy.https`、`proxy.socks` 覆盖 `proxy.default`）。
   - **严禁串凭据**：若 `proxy.socks` 等 override 覆盖了不同于 `proxy.default` 的 `host:port`，仅使用该 override 自身声明的 `username`/`password`，绝不把 `proxy.default` 的密码套到另一个上游地址上。
   - **尊重外部／扩展代理**：若 `defaultProxyInfo` 指向了非本环境配置的第三方上游（例如用户在环境内另装了代理扩展且已改写上游），保持该 `nsIProxyInfo` 不变，不覆盖其凭据。
2. **构造含认证 `nsIProxyInfo`**：
   - **SOCKS5**（`info.type === "socks"` 且配置版本为 5，含非空凭据）：
     ```js
     ProxyService.newProxyInfoWithAuth(
       "socks",
       upstream.host,
       upstream.port,
       upstream.username,
       upstream.password,
       info.proxyAuthorizationHeader || "",
       isolationKey,
       remoteDns ? Ci.nsIProxyInfo.TRANSPARENT_PROXY_RESOLVES_HOST : (info.flags & ~Ci.nsIProxyInfo.TRANSPARENT_PROXY_RESOLVES_HOST),
       info.failoverTimeout,
       sanitizedFailoverProxy
     );
     ```
   - **HTTP / HTTPS 单跳代理**（`info.type === "http"` 或 `"https"`，含非空凭据）：
     将 `${username}:${password}` 按 UTF-8 字节编码为 Base64，生成 `Basic <base64>` 写入 `proxyAuthorizationHeader`（同时传入 `username`、`password` 与 `isolationKey`），实现无弹窗静默认证。
   - **连接池隔离**：`isolationKey` 取原 `info.connectionIsolationKey` 与 `frx:${scopeId}` 的组合，确保环境隔离。
   - **递归清洗 `failoverProxy`**：遍历 `info.failoverProxy` 链表，对匹配受管上游的节点同样补齐对应凭据；当 `fallback_on_failure === false` 时，将链表中任何 `type === "direct"` 的回退节点截断为 `null`。

### 4.3 双层 Fail-Closed（静态 `user.js` + 动态 Filter）

当 `proxy.enabled === true` 且 `fallback_on_failure === false` 时，保证在任何异常场景下**绝不回落直连（DIRECT）**（显式匹配的 `no_proxy_for` 绕过项除外）：

1. **静态 `user.js` 托底**：
   - 单跳模式：写入真实上游 `host:port` 与 `network.proxy.failover_direct = false`；同时写入 `frx.proxy.managed = true` 与 `frx.proxy.failover_direct = false`。
   - 链式模式（活跃跳数 `>= 2`）：`proxyUserPrefs()` 写入 `network.proxy.type = 1`、`network.proxy.socks = "127.0.0.1"`、`network.proxy.socks_port = 9`（RFC 863 Discard 关闭端口）、`network.proxy.socks_version = 5`、`network.proxy.socks_remote_dns = true`、`network.proxy.failover_direct = false` 以及全套 `media.peerconnection.ice.proxy_only*` WebRTC 防泄漏项。即使 JS 模块极端故障未运行，所有非绕过流量也会撞上 `127.0.0.1:9` 拒绝连接，同时 WebRTC 仍受 `proxy_only` 约束不泄漏本地网卡候选地址。
2. **动态 Filter Fail-Closed**：
   - 若 `proxy.json` 读取失败、JSON 解析报错、`validateProxy()` 不通过、或链式本机中继监听失败：
     - 先判定请求 URI 是否属于 `no_proxy_for`（默认含 `localhost,127.0.0.1,::1`，确保本机 Marionette 与调试回环不受损）；
     - 对所有非绕过请求，统一返回不可达黑洞代理 `ProxyService.newProxyInfo("socks", "127.0.0.1", 9, "", "", Ci.nsIProxyInfo.TRANSPARENT_PROXY_RESOLVES_HOST, 1, null)`，并在内存诊断对象和脱敏控制台错误中记录失败原因（不含任何账密）。

---

## 5. 链式代理与任意跳 `HTTPS`（隧道内 TLS）详细设计

### 5.1 为什么采用父进程内建回环中继 + C++ NSS 递归前缀合成

1. **Gecko 单跳限制**：Necko 的 `nsSocketTransport2` 每个连接仅支持单个 `mProxyInfo`，`failoverProxy` 只是故障备选而非嵌套串联。
2. **第 2..N 跳 `HTTPS` 代理的核心难点**：
   - 第 1 跳为 `https` 代理时，可直接调用 `nsISocketTransportService.createTransport(["ssl"], hop0.host, hop0.port, null, null)`；
   - 但当**第 2 跳或更后跳也是 TLS 加密的 `https` 代理**（如 `SOCKS5 -> HTTPS` 或 `HTTPS -> HTTPS -> SOCKS5`）时，TLS 握手必须发生在**前序跳已经打通的隧道内部**，且必须针对 `hop[t].host` 发送正确的 **SNI** 并基于当前 profile 的证书库（`cert9.db`）完成 **X.509 证书链和主机名校验**。
   - Gecko 内部的 `nsITLSSocketControl.proxyStartSSL()` 标记为 `[noscript]`（JS 不可调用），而在 JS 里手写 TLS 既不现实也不安全。
3. **本方案解法：Prefix-Token Loopback Composition（递归前缀回环合成）**：
   利用 Gecko 自身“**在任意 SOCKS5 代理之上原生叠加 C++ NSS TLS（`createTransport(["ssl"], host, port, socksProxyInfo, null)`）**”的成熟能力，把前 `t` 跳隧道封装为同一本机回环 `nsIServerSocket` 上的一个**受限一次性前缀令牌**，从而让 Firefox 原生 C++ NSS 引擎直接在隧道内完成第 `t + 1` 跳 `HTTPS` 代理的 TLS 握手与证书校验。

### 5.2 本机回环入口与防盗用安全设计

`EnvironmentProxyChainRelay` 启动时：

1. 使用 `Cc["@mozilla.org/network/server-socket;1"].createInstance(Ci.nsIServerSocket)` 调用 `init(-1, true, -1)`：
   - `port = -1`：由操作系统分配空闲临时端口 `relayPort`；
   - `loopbackOnly = true`：严格绑定 `127.0.0.1`，局域网不可达。
2. 生成仅存于当前父进程内存的 CSPRNG 128-bit（32 hex 字符）随机凭据：
   - 用户名：`relayUser`；
   - 全链密码：`fullChainPass`（供 `EnvironmentProxyRuntime.applyFilter` 注入浏览器的业务请求，代表走完 `hop[0 .. N-1]` 全链）；
   - 前缀密码表：`prefixRoutes: Map<prefixPass, { depth: t, allowedHost: hop[t].host, allowedPort: hop[t].port }>`——仅为每个 `t >= 1` 且 `hop[t].type === "https"` 的跳点生成专属 128-bit 随机令牌。
3. **入口鉴权与防环路铁律**：
   - 本机入口仅接受 SOCKS5 `0x02`（用户名／密码）认证方法；
   - 使用**常数时间比较**核对 `(username, password)`：
     - 匹配 `fullChainPass` → 允许请求任意目标 `targetHost:targetPort`，走完整 `depth = N`；
     - 匹配某个 `prefixPass` → **强制校验请求的 `CONNECT` 目标必须严格等于 `hop[t].host:hop[t].port`**，且只走前序 `depth = t`（`t < N`）；深度严格递减（`N → t_k → ... → t_1 → 0`），数学上**绝对不可能形成无限递归死循环**；
     - 其他任何未授权连接（如本机其他进程试探该端口）立即回复认证失败 `0x01 0x01` 并关闭 socket。

### 5.3 `establishTunnel(depth, targetHost, targetPort)` 隧道建立算法

设活跃代理链为 `hops[0 .. N-1]`。要建立经过前 `depth` 跳（`1 <= depth <= N`）到达 `(targetHost, targetPort)` 的连接：

1. 在 `0 .. depth - 1` 范围内从后往前查找**最后一个 `type === "https"` 的跳点下标 `t`**（若不存在则 `t = -1`）：
   - **情形 1：`t === -1`（前 `depth` 跳均无 `https`，全为 `socks5` / `http` / `socks4`）**
     - 直接调用 `sts.createTransport([], hops[0].host, hops[0].port, null, null)` 建立单条原始 TCP 连接（`proxyInfo = null` 直接绕过 `nsIProtocolProxyService`，不会再次触发 `applyFilter`）；
     - 在同一连接流上串行执行 `i = 0 .. depth - 1` 的明文代理握手（每跳目标为下一跳 `hops[i+1]`，最后一跳目标为 `targetHost:targetPort`）。**零额外回环跳数**。
   - **情形 2：`t === 0`（仅第 1 跳是 `https`，第 `2 .. depth` 跳为 `socks5` / `http` / `socks4`）**
     - 直接调用 `sts.createTransport(["ssl"], hops[0].host, hops[0].port, null, null)`，由 C++ NSS 直接对第 1 跳完成 TLS 握手与证书校验；
     - 若 `transport.tlsSocketControl?.setNPNList` 可用，设置 ALPN 为 `["http/1.1"]`，确保支持 H2 的网关代理使用标准 HTTP/1.1 `CONNECT` 帧格式；
     - 在该解密流上先执行 `hops[0]` 的 `HTTP CONNECT -> next`，再串行执行 `i = 1 .. depth - 1` 的明文代理握手。**零额外回环跳数**。
   - **情形 3：`t >= 1`（第 `t + 1` 跳是隧道内 `https` 加密代理！）**
     - 构造指向本机中继的 `prefixProxyInfo`（携带 `relayUser` 与目标锁定的 `prefixPass[t]`，开启 `TRANSPARENT_PROXY_RESOLVES_HOST`）；
     - 调用 `sts.createTransport(["ssl"], hops[t].host, hops[t].port, prefixProxyInfo, null)`（同样限制 ALPN `["http/1.1"]`）：
       1. Necko 自动通过 `prefixProxyInfo` 触发中继建立前 `t` 跳隧道 `establishTunnel(t, hops[t].host, hops[t].port)` 并由 C++ `nsIAsyncStreamCopier2` 桥接字节流；
       2. Necko C++ NSS 在该隧道之上直接与 `hops[t].host` 完成 TLS 1.2/1.3 握手（**SNI = `hops[t].host`，严格校验证书链与域名，完全复用当前环境 profile 的 `cert9.db`**；若 `hops[t]` 证书伪造或域名不匹配，NSS 直接中止连接，Fail-Closed）；
     - 在得到的 `hops[t]` 解密流上执行 `hops[t]` 的 `HTTP CONNECT -> next`（带 `hops[t]` 的 `Proxy-Authorization`），再串行执行 `i = t + 1 .. depth - 1` 的明文代理握手直达 `targetHost:targetPort`。

```mermaid
sequenceDiagram
    participant Gecko as 浏览器请求 (HTTPS 目标站点)
    participant Relay as 本机中继 (127.0.0.1:relayPort)
    participant NSS as Gecko C++ NSS ("ssl" Transport)
    participant Hop1 as 第 1 跳 (SOCKS5 / HTTP / HTTPS)
    participant Hop2 as 第 2 跳 (HTTPS 加密代理)
    participant Site as 目标网站 (site.example:443)

    Gecko->>Relay: SOCKS5 (fullChainPass) CONNECT site.example:443 (ATYP=DOMAIN)
    Relay->>NSS: createTransport(["ssl"], hop2.host, hop2.port, prefixProxyInfo[1])
    NSS->>Relay: SOCKS5 (prefixPass[1]) CONNECT hop2.host:hop2.port
    Relay->>Hop1: 第 1 跳握手 + CONNECT hop2.host:hop2.port
    Hop1->>Hop2: 建立到 Hop2 的 TCP 隧道
    Relay-->>NSS: 前缀隧道就绪 (C++ AsyncStreamCopier 桥接)
    NSS->>Hop2: 隧道内原生 NSS TLS 握手 (SNI=hop2.host + 证书校验)
    Relay->>NSS: 在解密流发送 Hop2 HTTP CONNECT site.example:443 (+ Basic Auth)
    Hop2->>Site: 建立到目标网站的 TCP 连接
    Hop2-->>Relay: HTTP/1.1 200 Connection Established
    Relay-->>Gecko: SOCKS5 0x00 成功 (C++ AsyncStreamCopier 桥接全链)
    Gecko->>Site: 端到端目标网站 TLS 握手与业务流量
```

### 5.4 逐跳协议状态机与远端 DNS 保真

1. **全程禁止本地预解析域名（防 DNS 泄漏）**：
   - 浏览器连本机中继时固定带 `TRANSPARENT_PROXY_RESOLVES_HOST`（`flags = 1`），因此本机入口拿到的目标地址保持原始域名（`ATYP = 0x03`）。
   - 第 `i` 跳连接第 `i + 1` 跳（或最终目标）时，只要目标不是 IPv4/IPv6 字面量，一律原样传递域名字符串（SOCKS5 用 `ATYP = 0x03 DOMAINNAME`，SOCKS4a 用 `0.0.0.1 + hostname\0`，HTTP/HTTPS 用 `CONNECT host:port HTTP/1.1`），由下一跳远端解析。
2. **协议握手细节与粘包保护**：
   - **SOCKS5 跳点**：
     - 无凭据时提供 `[0x05, 0x01, 0x00]`；有凭据时提供 `[0x05, 0x02, 0x00, 0x02]`（兼容服务端免密或要求 RFC 1929 密码认证）；
     - 若服务端选择 `0x02` 而当前跳未配凭据，或返回 `0xFF`，立即中止并记录 `stage: "auth_negotiation"`；
     - RFC 1929 子协商返回非 `0x00` 时立即中止并记录 `stage: "auth_rejected"`；
     - `CONNECT` 响应按 `ATYP`（`0x01` 4 字节、`0x04` 16 字节、`0x03` `1+len` 字节 + 2 字节端口）精确消费完握手包边界，不多读半个隧道应用层字节。
   - **HTTP / HTTPS `CONNECT` 跳点**：
     - 发送 `CONNECT <authority> HTTP/1.1\r\nHost: <authority>\r\nProxy-Connection: keep-alive\r\n`（IPv6 字面量格式化为 `[ipv6]:port`；有账密时附带 UTF-8 Base64 `Proxy-Authorization: Basic ...`）；
     - 循环读取响应头直至 `\r\n\r\n`（头部上限 16 KiB，超出即判定协议异常断开）；
     - 状态码 `407` 记为 `stage: "auth_rejected"`，其他非 `200` 记为 `stage: "connect_rejected"`；
     - **预读回灌（Leftover Bytes Replay）**：若在读取 `200` 响应头末尾 `\r\n\r\n` 的同一 TCP 分片里已附带了上游发来的后续字节，必须在启动双向拷贝前先将该剩余缓冲区完整写入下游输出流，防止 TLS `ServerHello` 等首包字节丢失。
   - **SOCKS4 / SOCKS4a 跳点**：
     - IPv4 字面量发标准 8 字节头 + `USERID\0`；域名发 SOCKS4a（`0.0.0.1` + `USERID\0` + `domain\0`）；遇到 IPv6 字面量目标明确报错 `stage: "ipv6_unsupported_by_socks4"`。
3. **C++ 线程数据面转发与资源回收**：
   - 握手完成后使用 `@mozilla.org/network/async-stream-copier;1`（`nsIAsyncStreamCopier2`）在 Necko Socket Transport 线程双向直接拷贝 `nsIAsyncInputStream` ↔ `nsIAsyncOutputStream`，**后续业务流量完全不经过 JS 主线程**。
   - 维护活跃会话集合 `activeSessions`：任一方向流结束或报错时关闭对向 transport；环境退出（`quitGranted`）或停用中继时，先关闭 `nsIServerSocket`，再遍历销毁全部 `activeSessions` 并清空内存密钥。

### 5.5 逐跳脱敏诊断信息

`EnvironmentProxyRuntime.getDiagnostics()` 返回只读脱敏快照（可供自测、侧边栏状态提示或排障读取，**绝不含 `username`、`password`、完整含认证 URL 或内存令牌**）：

```json
{
  "managed": true,
  "scopeId": "us-environment",
  "enabled": true,
  "mode": "chain",
  "effectiveHopCount": 3,
  "relayListening": true,
  "failClosed": true,
  "lastSuccessAt": "2026-12-11T05:30:00.000Z",
  "lastError": {
    "at": "2026-12-11T05:29:10.000Z",
    "hopIndex": 1,
    "hopId": "hop-2",
    "hopType": "https",
    "endpoint": "transit.example.invalid:8443",
    "stage": "tls_or_connect",
    "reason": "proxy_auth_rejected_407"
  }
}
```

---

## 6. 侧边栏「代理」UI 与 Agent 工具交互设计

### 6.1 `EnvironmentPane.jsx` 改造

1. **页签栏扩展**：环境详情区页签由 `指纹 | 导入 | JSON` 升级为 `指纹 | 代理 | 导入 | JSON`。
2. **「代理」表单页签**：
   - **模式切换**：`直连（不启用代理）` / `单级代理` / `链式代理（多跳串联）`。
   - **单级代理视图**：协议选择（`SOCKS5` / `HTTP` / `HTTPS` / `SOCKS4` / `系统代理` / `PAC`）、主机、端口、用户名、密码（`type="password"` +「显示/隐藏」切换）、远端 DNS 开关。
   - **链式代理视图**：
     - 按流量顺序展示跳点卡片：`第 1 跳（入口）` → `第 2 跳（中转）` → … → `第 N 跳（落地出口）`；
     - 支持**添加跳点（上限 5 跳）**、**上移／下移调整顺序**、**单跳启用开关**、**删除跳点**；
     - 每跳支持选择 `SOCKS5` / `HTTP` / `HTTPS` / `SOCKS4`，填写备注名称、主机、端口、用户名、密码（`SOCKS4` 选中时自动禁用密码框并提示协议不支持密码）；
   - **安全与绕过设置**：
     - `禁止失败回退直连（Fail-Closed）`（新建/开启代理时建议勾选）；
     - `远端 DNS 解析（防本地 DNS 泄漏）`；
     - `绕过代理列表（no_proxy_for，逗号分隔）`。
   - **保存与生效提示**：
     - 保存时调用 `writeConfig({ id, type: "proxy", config })`（主进程调用 `writeCurrentProcessConfig({ type: "proxy", config })`）；
     - 前端与后端共用同一套校验提示；若目标环境正在运行，提示“代理配置已保存，重开环境后生效”（保持进程级确定性初始化，避免运行中热切导致 keep-alive 旧连接池混用新旧出口）。
3. **「JSON」页签**：顶部增加 `fingerprint.json` / `proxy.json` 切换按钮，方便高级用户直接审阅或粘贴完整代理配置。

### 6.2 Agent 工具层同步

更新 `Tools.sys.mjs` 中 `env_read_config`、`env_write_config`、`env_read_current_process_config`、`env_write_current_process_config` 的工具说明，明确告知模型：
- `type: "proxy"` 支持 `mode: "single" | "chain"` 及 `chain` 数组（1～5 跳，每跳支持 `socks5 | http | https | socks4`）；
- `rules` 当前版本不支持，必须留空数组 `[]`。

---

## 7. 分阶段实施路线与验收测试矩阵

为严格满足交接报告的可审计要求并稳妥落地链式代理，实现按**两个递进阶段**推进：

### 阶段 1：单跳代理认证修复、生命周期与 Fail-Closed 基线
1. 完成 `EnvironmentPrefs.sys.mjs`（`normalizeProxy` / `validateProxy` / `proxyUserPrefs` 更新）。
2. 完成 `EnvironmentProxyRuntime.sys.mjs`、`components.conf`、`agent-sidebar.manifest`、`moz.build` 挂载，以及 `EnvironmentBackend` / `EnvironmentCurrentProcess` 写入校验集成。
3. 编写并通过离线单测 `dev/selftest-environment-proxy.mjs`（接入 `scripts/selftest-agent-tools.sh`）及 `dev/selftest-mozbuild.mjs` 启动分类检查。

### 阶段 2：链式代理（含第 2..N 跳 `HTTPS` 隧道内 TLS）、侧边栏 UI 与端到端验收
1. 完成 `EnvironmentProxyChainRelay.sys.mjs` 并接入 `EnvironmentProxyRuntime.sys.mjs`。
2. 完成 `EnvironmentPane.jsx`「代理」可视化页签、`agent-panel.css`、`Tools.sys.mjs` 与 `settings/proxy.example.json` 更新，执行 `npm run build` 验证前端打包。
3. 编写多跳协议离线自测 `dev/selftest-proxy-chain.mjs` 与真实浏览器进程端到端验收脚本 `scripts/verify-environment-proxy.mjs`。

### 7.1 自动化回归与真实验收矩阵（必须全部通过）

测试统一使用**本地可控代理集群 fixture**（Node 原生实现的 RFC 1928/1929 SOCKS5、HTTP CONNECT、带自签 CA / 测试证书的 TLS HTTPS 代理，以及目标 HTTP/HTTPS 服务），目标站点使用 `.test` 域名（如 `target.frx-proxy.test`）以避免命中 `localhost` 绕过列表造成假阳性：

| 类别 | 用例 | 核心验收断言 |
|---|---|---|
| **单跳认证** | 正确凭据（SOCKS5 / HTTP / HTTPS） | `nsIProxyInfo` 含认证；测试代理服务端确认收到正确 RFC 1929 / Basic 凭据；HTTP 与 HTTPS 页面均返回预期响应 |
| **生命周期** | 冷启动首包 & 连续重启 3 轮 | 不注入任何外部脚本；`-url https://target.frx-proxy.test/...` 冷启动首包即带认证成功；完全关闭重开连续 3 轮稳定通过 |
| **环境隔离** | 双环境同上游不同凭据并发 | 环境 A、B 指向同一 SOCKS5 端口但账密不同，并发请求与重启后服务端观测到的账密与各自环境 100% 对应，零串号 |
| **Fail-Closed** | 错密码 / 缺认证 / 上游离线 / JSON 损坏 / 非空 `rules` | `fallback_on_failure=false` 时全部确定性失败，目标源站连接计数为 `0`（零直连泄漏），不弹阻塞式认证框 |
| **兼容性** | 无认证 SOCKS5 / 关闭代理 / `no_proxy_for` / 第三方上游 | 无账密 SOCKS5 正常连通；`enabled=false` 时不拦截；`localhost` 照常直连；非受管上游不被篡改凭据 |
| **远端 DNS** | 单跳与多跳域名传递 | 本地不发起 `target.frx-proxy.test` DNS 查询；SOCKS5 服务端断言收到 `ATYP=0x03 (DOMAINNAME)`；多跳中第 1 跳仅看到第 2 跳域名，仅出口跳看到目标域名 |
| **链式多跳** | 异构协议组合（2～3 跳） | `SOCKS5(auth) → SOCKS5(auth)`、`HTTP(auth) → SOCKS5(auth)`、`SOCKS5(auth) → HTTP(auth)` 全部端到端打通 HTTP/HTTPS/WebSocket |
| **隧道内 TLS** | **第 2..N 跳 `HTTPS` 加密代理** | **`SOCKS5(auth) → HTTPS(TLS+auth)`** 与 **`HTTPS(TLS+auth) → HTTPS(TLS+auth) → SOCKS5(auth)`**（配合导入环境 profile `cert9.db` 的测试根证书）握手成功；当第 2 跳 `HTTPS` 代理证书域名不匹配或根证书不受信任时，**严格阻断且源站连接计数为 `0`** |
| **防盗用与安全** | 本机回环端口鉴权 & 日志审计 | 外部客户端无令牌或错令牌连接 `127.0.0.1:<relayPort>` 立即被拒（`0x01`）；进程输出、异常栈与诊断快照中检索不到任何明文密码字符串 |
