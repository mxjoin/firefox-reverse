/* dev/selftest-environment-proxy.mjs — 代理配置校验、单跳认证注入、启动竞态屏障、Fail-Closed 与代理 UI 自测。 */
import assert from "node:assert/strict";
import fs from "node:fs/promises";
import os from "node:os";
import path from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";
import { build } from "esbuild";
import React from "react";
import { renderToStaticMarkup } from "react-dom/server";

import {
  FAIL_CLOSED_PROXY_HOST,
  FAIL_CLOSED_PROXY_PORT,
  defaultProxy,
  isHostBypassedByNoProxy,
  normalizeProxy,
  proxyUserPrefs,
  resolveSingleUpstreamForScheme,
  validateProxy,
} from "../modules/EnvironmentPrefs.sys.mjs";
import { EnvironmentProxyController } from "../modules/EnvironmentProxyRuntime.sys.mjs";
import { encodeBasicProxyAuth } from "../modules/EnvironmentProxyChainRelay.sys.mjs";

function createFakeProxyService() {
  const filters = [];
  return {
    filters,
    registerChannelFilter(filter, position) {
      filters.push({ filter, position });
      filters.sort((a, b) => a.position - b.position);
    },
    unregisterChannelFilter(filter) {
      const idx = filters.findIndex(item => item.filter === filter);
      if (idx >= 0) {
        filters.splice(idx, 1);
      }
    },
    newProxyInfo(type, host, port, proxyAuthorizationHeader, connectionIsolationKey, flags, failoverTimeout, failoverProxy) {
      return {
        type,
        host,
        port,
        username: "",
        password: "",
        proxyAuthorizationHeader: proxyAuthorizationHeader || "",
        connectionIsolationKey: connectionIsolationKey || "",
        flags: flags || 0,
        failoverTimeout: failoverTimeout || 30,
        failoverProxy: failoverProxy || null,
      };
    },
    newProxyInfoWithAuth(
      type,
      host,
      port,
      username,
      password,
      proxyAuthorizationHeader,
      connectionIsolationKey,
      flags,
      failoverTimeout,
      failoverProxy
    ) {
      return {
        type,
        host,
        port,
        username: username || "",
        password: password || "",
        proxyAuthorizationHeader: proxyAuthorizationHeader || "",
        connectionIsolationKey: connectionIsolationKey || "",
        flags: flags || 0,
        failoverTimeout: failoverTimeout || 30,
        failoverProxy: failoverProxy || null,
      };
    },
  };
}

function makeChannel(rawUrl) {
  const u = new URL(rawUrl);
  return {
    URI: {
      scheme: u.protocol.replace(/:$/, ""),
      asciiHost: u.hostname,
      host: u.hostname,
      port: u.port ? Number(u.port) : -1,
    },
  };
}

function applyFilterAsync(filter, channel, defaultProxyInfo) {
  return new Promise(resolve => {
    filter.applyFilter(channel, defaultProxyInfo, {
      onProxyFilterResult(result) {
        resolve(result);
      },
    });
  });
}

// ── 1. Schema 校验、归一化与静态 user.js Fail-Closed ──
{
  const def = defaultProxy();
  const normDef = validateProxy(def);
  assert.equal(normDef.enabled, false);
  assert.equal(normDef.mode, "single");
  assert.equal(normDef.effectiveMode, "disabled");

  // 非空 rules 明确报错，拒绝静默忽略
  assert.throws(
    () => validateProxy({
      ...defaultProxy(),
      enabled: true,
      rules: [{ match: { host: "*.example.com" }, proxy: { type: "direct" } }],
    }),
    /proxy rules routing is not supported/
  );

  // SOCKS4 禁止配置密码
  assert.throws(
    () => validateProxy({
      enabled: true,
      mode: "single",
      default: { type: "socks4", host: "127.0.0.1", port: 1080, username: "u", password: "secret" },
    }),
    /SOCKS4 does not support password/
  );

  // SOCKS5 配置了密码但缺用户名，或超过 255 UTF-8 字节
  assert.throws(
    () => validateProxy({
      enabled: true,
      mode: "single",
      default: { type: "socks5", host: "127.0.0.1", port: 1080, username: "", password: "secret" },
    }),
    /requires a non-empty username/
  );
  assert.throws(
    () => validateProxy({
      enabled: true,
      mode: "single",
      default: { type: "socks5", host: "127.0.0.1", port: 1080, username: "a".repeat(256), password: "p" },
    }),
    /255 UTF-8 bytes/
  );

  // HTTP Basic 认证用户名不能含冒号或换行
  assert.throws(
    () => validateProxy({
      enabled: true,
      mode: "single",
      default: { type: "http", host: "127.0.0.1", port: 8080, username: "bad:user", password: "p" },
    }),
    /cannot contain ":"/
  );

  // Host 含 URI scheme / 凭据时明确拒绝
  assert.throws(
    () => validateProxy({
      enabled: true,
      mode: "single",
      default: { type: "socks5", host: "socks5://user:pass@1.2.3.4", port: 1080 },
    }),
    /invalid proxy host/
  );

  // 链式代理：0 跳、超过 5 跳、相邻自环均拒绝
  assert.throws(
    () => validateProxy({ enabled: true, mode: "chain", chain: [] }),
    /at least 1 enabled hop/
  );
  assert.throws(
    () => validateProxy({
      enabled: true,
      mode: "chain",
      chain: Array.from({ length: 6 }, (_, i) => ({ type: "socks5", host: `10.0.0.${i + 1}`, port: 1080 })),
    }),
    /at most 5 enabled hops/
  );
  assert.throws(
    () => validateProxy({
      enabled: true,
      mode: "chain",
      chain: [
        { type: "socks5", host: "10.0.0.1", port: 1080 },
        { type: "socks", host: "10.0.0.1", port: 1080 },
      ],
    }),
    /self-loop/
  );

  // 链式代理只有 1 个启用跳时自动退化为单跳直连
  const oneHopChain = validateProxy({
    enabled: true,
    mode: "chain",
    chain: [
      { id: "h1", enabled: false, type: "http", host: "127.0.0.1", port: 7890 },
      { id: "h2", enabled: true, type: "socks5", host: "proxy.example.test", port: 46043, username: "u1", password: "p1" },
    ],
    fallback_on_failure: false,
  });
  assert.equal(oneHopChain.effectiveMode, "single");
  assert.equal(oneHopChain.singleEndpoint.host, "proxy.example.test");

  // 链式代理 >= 2 跳时，静态 user.js 输出 127.0.0.1:9 Fail-Closed 占位与 WebRTC 防泄漏项
  const twoHopPrefs = proxyUserPrefs(
    {
      enabled: true,
      mode: "chain",
      chain: [
        { type: "https", host: "entry.example.test", port: 443 },
        { type: "socks5", host: "exit.example.test", port: 1080 },
      ],
      fallback_on_failure: false,
    },
    { webrtc: { enabled: true } }
  ).join("\n");
  assert.match(twoHopPrefs, /user_pref\("frx\.proxy\.managed", true\);/);
  assert.match(twoHopPrefs, /user_pref\("frx\.proxy\.mode", "chain"\);/);
  assert.match(twoHopPrefs, /user_pref\("network\.proxy\.type", 1\);/);
  assert.match(twoHopPrefs, new RegExp(`user_pref\\("network\\.proxy\\.socks", "${FAIL_CLOSED_PROXY_HOST}"\\);`));
  assert.match(twoHopPrefs, new RegExp(`user_pref\\("network\\.proxy\\.socks_port", ${FAIL_CLOSED_PROXY_PORT}\\);`));
  assert.match(twoHopPrefs, /user_pref\("network\.proxy\.failover_direct", false\);/);
  assert.match(twoHopPrefs, /user_pref\("media\.peerconnection\.ice\.proxy_only", true\);/);

  // no_proxy_for 匹配规则（含域名后缀、端口、CIDR、<local>、IPv6）
  const bypass = ["localhost", "127.0.0.1", "::1", ".internal.test", "192.168.10.0/24", "10.0.0.5:8080", "<local>"];
  assert.equal(isHostBypassedByNoProxy("localhost", 443, bypass), true);
  assert.equal(isHostBypassedByNoProxy("[::1]", 443, bypass), true);
  assert.equal(isHostBypassedByNoProxy("api.internal.test", 443, bypass), true);
  assert.equal(isHostBypassedByNoProxy("192.168.10.99", 443, bypass), true);
  assert.equal(isHostBypassedByNoProxy("192.168.11.1", 443, bypass), false);
  assert.equal(isHostBypassedByNoProxy("10.0.0.5", 8080, bypass), true);
  assert.equal(isHostBypassedByNoProxy("10.0.0.5", 443, bypass), false);
  assert.equal(isHostBypassedByNoProxy("intranet", 80, bypass), true);
  assert.equal(isHostBypassedByNoProxy("api.ipify.org", 443, bypass), false);
}

// ── 2. 冷启动首包屏障、SOCKS5/HTTP/HTTPS 认证注入、override 优先级、多环境隔离与日志脱敏 ──
{
  const secretPass = "S3cr3t_DoNotLeak_9981!";
  const proxyService = createFakeProxyService();
  const loggedErrors = [];
  let releaseConfigRead;
  const delayedRead = new Promise(resolve => {
    releaseConfigRead = resolve;
  });

  const controller = new EnvironmentProxyController({
    proxyService,
    getProfilePath: () => "/Users/test/.firefox-reverse/environments/us-environment/profile",
    getEnv: name => {
      if (name === "MOZ_FRX_ENV_ID") return "us-environment";
      if (name === "MOZ_FRX_PROXY_CONFIG") {
        return "/Users/test/.firefox-reverse/environments/us-environment/profile/frx/proxy.json";
      }
      return "";
    },
    getStringPref: (name, fb) => (name === "frx.environment.id" ? "us-environment" : fb),
    getBoolPref: (_name, fb) => fb,
    getIntPref: (_name, fb) => fb,
    readJSON: () => delayedRead,
    onLogError: msg => loggedErrors.push(msg),
  });

  // 同步注册：readJSON 尚未返回前，filter 已挂载到 proxyService，且首包请求会等待 _readyPromise
  const initPromise = controller.init();
  assert.equal(proxyService.filters.length, 1, "filter must be registered synchronously before async config read completes");
  // 重复调用 init() 严格幂等
  assert.equal(controller.init(), initPromise);
  assert.equal(proxyService.filters.length, 1);

  const rawDefaultInfo = proxyService.newProxyInfo(
    "socks",
    "proxy.example.invalid",
    46043,
    "",
    "",
    1,
    30,
    proxyService.newProxyInfo("direct", "", -1, "", "", 0, 0, null)
  );
  let resolvedEarly = false;
  const firstRequestPromise = applyFilterAsync(
    proxyService.filters[0].filter,
    makeChannel("https://api.ipify.org/?format=json"),
    rawDefaultInfo
  ).then(res => {
    resolvedEarly = true;
    return res;
  });

  await new Promise(r => setTimeout(r, 15));
  assert.equal(resolvedEarly, false, "cold-start request must wait for config barrier instead of leaking unauthenticated");

  releaseConfigRead({
    schemaVersion: 1,
    enabled: true,
    default: {
      type: "socks5",
      host: "proxy.example.invalid",
      port: 46043,
      username: "alice",
      password: secretPass,
      remote_dns: true,
    },
    rules: [],
    fallback_on_failure: false,
    no_proxy_for: ["localhost", "127.0.0.1", "::1"],
    dns: { socks_remote_dns: true },
  });

  await initPromise;
  const effectiveInfo = await firstRequestPromise;
  assert.equal(effectiveInfo.type, "socks");
  assert.equal(effectiveInfo.host, "proxy.example.invalid");
  assert.equal(effectiveInfo.port, 46043);
  assert.equal(effectiveInfo.username, "alice");
  assert.equal(effectiveInfo.password, secretPass);
  assert.equal(effectiveInfo.flags, 1, "remote DNS flag preserved");
  assert.equal(effectiveInfo.connectionIsolationKey, "frx:us-environment");
  assert.equal(effectiveInfo.failoverProxy, null, "direct failover stripped when fallback_on_failure=false");

  // 显式 no_proxy_for 绕过项不受影响
  const localDirect = proxyService.newProxyInfo("direct", "", -1, "", "", 0, 0, null);
  const bypassResult = await applyFilterAsync(
    proxyService.filters[0].filter,
    makeChannel("http://127.0.0.1:2829/"),
    localDirect
  );
  assert.equal(bypassResult, localDirect);

  // 第三方扩展已选中的不相关代理：绝不篡改其 host/port 或注入本环境密码，仅在禁止回退时剥除末尾 direct
  const extProxy = proxyService.newProxyInfoWithAuth(
    "socks",
    "ext-proxy.other.test",
    9050,
    "ext-user",
    "ext-pass",
    "",
    "ext-key",
    1,
    30,
    localDirect
  );
  const extResult = await applyFilterAsync(
    proxyService.filters[0].filter,
    makeChannel("https://target.frx-proxy.test/"),
    extProxy
  );
  assert.equal(extResult.host, "ext-proxy.other.test");
  assert.equal(extResult.username, "ext-user");
  assert.equal(extResult.password, "ext-pass");
  assert.equal(extResult.failoverProxy, null, "trailing direct failover stripped");

  // 诊断快照与日志中绝不含明文密码
  const diagJson = JSON.stringify(controller.getDiagnostics());
  assert.equal(diagJson.includes(secretPass), false);
  assert.equal(loggedErrors.some(line => line.includes(secretPass)), false);

  // 关闭时注销 filter
  controller.shutdown();
  assert.equal(proxyService.filters.length, 0);
}

// ── 3. 无认证 SOCKS5、单跳 HTTPS TLS 代理升级、override 独立凭据隔离、防继承环境变量污染 ──
{
  const proxyService = createFakeProxyService();
  let activeConfig = {
    schemaVersion: 1,
    enabled: true,
    mode: "single",
    default: {
      type: "https",
      host: "secure-proxy.example.test",
      port: 8443,
      username: "bob",
      password: "bob-https-password",
    },
    fallback_on_failure: false,
    no_proxy_for: ["localhost", "127.0.0.1"],
  };

  // 主浏览器 profile 不在 /<envId>/profile 下：即使继承了 MOZ_FRX_ENV_ID，也只认自己的 frx.proxy.config.path
  const mainController = new EnvironmentProxyController({
    proxyService,
    getProfilePath: () => "/Users/test/Library/Application Support/Firefox Reverse/Profiles/default",
    getEnv: name => {
      if (name === "MOZ_FRX_ENV_ID") return "hijack-env";
      if (name === "MOZ_FRX_PROXY_CONFIG") return "/tmp/hijack-proxy.json";
      return "";
    },
    getStringPref: (name, fb) => (name === "frx.proxy.config.path" ? "/Users/test/.current-process/proxy.json" : fb),
    getBoolPref: (name, fb) => (name === "frx.proxy.managed" ? true : fb),
    readJSON: async configPath => {
      assert.equal(configPath, "/Users/test/.current-process/proxy.json");
      return activeConfig;
    },
  });
  await mainController.init();
  assert.equal(mainController.getDiagnostics().scopeId, "current-process");

  // network.proxy.ssl 静态 pref 生成的初始对象 type="http"，filter 必须将其升级为真正的 TLS type="https" 并附加 Basic 头
  const initialFromSslPref = proxyService.newProxyInfo("http", "secure-proxy.example.test", 8443, "", "", 0, 30, null);
  const httpsProxyRes = await applyFilterAsync(
    proxyService.filters[0].filter,
    makeChannel("http://plain-site.frx-proxy.test/path"),
    initialFromSslPref
  );
  assert.equal(httpsProxyRes.type, "https");
  assert.equal(httpsProxyRes.proxyAuthorizationHeader, encodeBasicProxyAuth("bob", "bob-https-password"));
  assert.equal(httpsProxyRes.connectionIsolationKey, "frx:current-process");

  // proxy.socks override 覆盖了不同 host:port 且无密码时，绝不能误套 default 的密码
  activeConfig = {
    schemaVersion: 1,
    enabled: true,
    default: { type: "socks5", host: "default.example.test", port: 1080, username: "defUser", password: "defPassword" },
    socks: { host: "override-noauth.example.test", port: 2080 },
    fallback_on_failure: false,
  };
  await mainController.reload();
  const normOverride = normalizeProxy(activeConfig);
  const resolvedOverride = resolveSingleUpstreamForScheme(normOverride, "https");
  assert.equal(resolvedOverride.host, "override-noauth.example.test");
  assert.equal(resolvedOverride.username, "");
  assert.equal(resolvedOverride.password, "");

  const ovInput = proxyService.newProxyInfo("socks", "override-noauth.example.test", 2080, "", "", 1, 30, null);
  const ovRes = await applyFilterAsync(
    proxyService.filters[0].filter,
    makeChannel("https://target.frx-proxy.test/"),
    ovInput
  );
  assert.equal(ovRes.host, "override-noauth.example.test");
  assert.equal(ovRes.username, "");
  assert.equal(ovRes.password, "");
  mainController.shutdown();
}

// ── 4. 配置损坏 / 读取失败 / 非空 rules 时严格 Fail-Closed，且 EnvironmentBackend 不把损坏文件覆盖成直连 ──
{
  const proxyService = createFakeProxyService();
  const logs = [];
  const brokenController = new EnvironmentProxyController({
    proxyService,
    getProfilePath: () => "/envs/broken-env/profile",
    getEnv: name => (name === "MOZ_FRX_ENV_ID" ? "broken-env" : ""),
    getStringPref: (name, fb) => (name === "frx.proxy.config.path" ? "/envs/broken-env/profile/frx/proxy.json" : fb),
    getBoolPref: (name, fb) => (name === "frx.proxy.managed" ? true : fb),
    getIntPref: (name, fb) => (name === "network.proxy.type" ? 1 : fb),
    readJSON: async () => {
      throw new SyntaxError("Unexpected token in JSON");
    },
    onLogError: msg => logs.push(msg),
  });
  await brokenController.init();
  assert.equal(brokenController.getDiagnostics().status, "error");
  assert.equal(brokenController.getDiagnostics().failClosed, true);
  assert.equal(logs.length, 1);

  const blockedRes = await applyFilterAsync(
    proxyService.filters[0].filter,
    makeChannel("https://api.ipify.org/"),
    null
  );
  assert.equal(blockedRes.type, "socks");
  assert.equal(blockedRes.host, FAIL_CLOSED_PROXY_HOST);
  assert.equal(blockedRes.port, FAIL_CLOSED_PROXY_PORT);
  assert.equal(blockedRes.failoverProxy, null);

  // Marionette 回环仍按默认 no_proxies_on 放行
  const localDirect = proxyService.newProxyInfo("direct", "", -1, "", "", 0, 0, null);
  const localAllowed = await applyFilterAsync(
    proxyService.filters[0].filter,
    makeChannel("http://127.0.0.1:2829/"),
    localDirect
  );
  assert.equal(localAllowed, localDirect);
  brokenController.shutdown();

  // EnvironmentBackend 在磁盘 proxy.json 损坏时必须抛错拒绝启动，不能偷偷覆盖成 defaultProxy() 直连
  const tmpRoot = await fs.mkdtemp(path.join(os.tmpdir(), "frx-proxy-corrupt-"));
  globalThis.PathUtils = {
    homeDir: os.homedir(),
    join: (...parts) => path.join(...parts),
    parent: p => path.dirname(p),
  };
  globalThis.IOUtils = {
    async makeDirectory(p, opts = {}) {
      await fs.mkdir(p, { recursive: !!opts.createAncestors || !!opts.ignoreExisting });
    },
    async exists(p) {
      try {
        await fs.access(p);
        return true;
      } catch {
        return false;
      }
    },
    async readJSON(p) {
      return JSON.parse(await fs.readFile(p, "utf8"));
    },
    async readUTF8(p) {
      return fs.readFile(p, "utf8");
    },
    async writeJSON(p, data) {
      await fs.mkdir(path.dirname(p), { recursive: true });
      await fs.writeFile(p, JSON.stringify(data, null, 2));
    },
    async writeUTF8(p, data) {
      await fs.mkdir(path.dirname(p), { recursive: true });
      await fs.writeFile(p, data, "utf8");
    },
    async remove(p, opts = {}) {
      await fs.rm(p, { recursive: !!opts.recursive, force: !!opts.ignoreAbsent });
    },
    async getChildren(p) {
      return (await fs.readdir(p)).map(name => path.join(p, name));
    },
  };
  globalThis.Services = {
    env: { get: () => "" },
    appinfo: { OS: "Darwin", version: "153.0" },
    prefs: {
      getIntPref: (_n, fb) => fb,
      getStringPref: (_n, fb) => fb,
      getBoolPref: (_n, fb) => fb,
    },
    dirsvc: { get: () => { throw new Error("unavailable"); } },
  };
  try {
    const { EnvironmentBackend } = await import("../modules/EnvironmentBackend.sys.mjs");
    const backend = new EnvironmentBackend({ root: tmpRoot });
    const created = await backend.create({ name: "Corrupt Proxy Guard" });
    const envObj = await backend._loadEnv(created.environment.id);
    await fs.writeFile(envObj.proxyPath, "{ broken json !!!", "utf8");
    await assert.rejects(
      () => backend._syncProfileRuntimeConfig(envObj),
      /proxy configuration is missing or invalid/
    );
  } finally {
    await fs.rm(tmpRoot, { recursive: true, force: true });
  }
}

// ── 5. 侧边栏 ProxyForm 与 summarizeProxy 脱敏渲染检查 ──
{
  const sidebarDir = fileURLToPath(new URL("../", import.meta.url));
  const uiTmpDir = await fs.mkdtemp(path.join(sidebarDir, "node_modules/.proxy-ui-test-"));
  try {
    const outfile = path.join(uiTmpDir, "EnvironmentPane.mjs");
    await build({
      absWorkingDir: sidebarDir,
      entryPoints: ["content/EnvironmentPane.jsx"],
      bundle: true,
      format: "esm",
      platform: "browser",
      external: ["react", "react-dom"],
      outfile,
    });
    const { ProxyForm, summarizeProxy } = await import(pathToFileURL(outfile).href);

    const secret = "NeverShowInSummary_7749";
    const singleSummary = summarizeProxy({
      enabled: true,
      mode: "single",
      default: { type: "socks5", host: "us.proxy.test", port: 46043, username: "userA", password: secret },
    });
    assert.equal(singleSummary, "SOCKS5 us.proxy.test:46043 · 含认证");
    assert.equal(singleSummary.includes(secret), false);

    const chainConfig = {
      enabled: true,
      mode: "chain",
      chain: [
        { id: "h1", enabled: true, type: "https", host: "entry.proxy.test", port: 443, username: "u1", password: secret },
        { id: "h2", enabled: true, type: "https", host: "mid.proxy.test", port: 8443, username: "u2", password: secret },
        { id: "h3", enabled: true, type: "socks5", host: "exit.proxy.test", port: 1080, username: "u3", password: secret },
      ],
      fallback_on_failure: false,
      no_proxy_for: ["localhost", "127.0.0.1", "::1"],
    };
    const chainSummary = summarizeProxy(chainConfig);
    assert.equal(chainSummary, "链式 3 跳（HTTPS → HTTPS → SOCKS5）");
    assert.equal(chainSummary.includes(secret), false);

    const html = renderToStaticMarkup(React.createElement(ProxyForm, { proxy: chainConfig, setProxy: () => {} }));
    assert.match(html, /第 1 跳 · 入口/);
    assert.match(html, /第 2 跳 · 中转/);
    assert.match(html, /第 3 跳 · 落地出口/);
    assert.match(html, /type="password"/);
  } finally {
    await fs.rm(uiTmpDir, { recursive: true, force: true });
  }
}

console.log("Environment proxy validation, cold-start barrier, auth injection, fail-closed, and UI selftest: OK");
