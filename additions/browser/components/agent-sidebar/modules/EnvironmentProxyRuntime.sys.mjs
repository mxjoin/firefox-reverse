/* EnvironmentProxyRuntime.sys.mjs — 父进程受管环境代理认证与链式代理运行时。
 *
 * 解决的问题：
 * 1. Gecko 静态 network.proxy.* user.js 偏好不携带 SOCKS5 / HTTP(S) 代理用户名与密码；
 *    本模块在父进程最早的 profile-after-change 阶段同步注册 nsIProtocolProxyChannelFilter，
 *    并用 _readyPromise 挡住异步读盘期间的首包请求，消除冷启动认证竞态。
 * 2. 单跳代理（含 1 跳链自动退化）直接调用 nsIProtocolProxyService.newProxyInfoWithAuth 注入凭据、
 *    远端 DNS 标志与环境级 connectionIsolationKey，同时按 fallback_on_failure=false 剥离 direct 回退。
 * 3. 多跳链式代理（2..5 跳）在父进程内拉起 EnvironmentProxyChainRelay 本机一次性鉴权入口。
 * 4. 配置读取失败、JSON 损坏、schema 校验拒绝（如非空 rules）或中继异常时，对非 no_proxy_for 目标
 *    严格返回本机关闭端口黑洞代理（Fail-Closed），绝不静默退化为直连，也绝不在日志中输出密码。 */

import { nowISO, safe } from "./EnvironmentCommon.sys.mjs";
import {
  FAIL_CLOSED_PROXY_HOST,
  FAIL_CLOSED_PROXY_PORT,
  canonicalProxyType,
  isHostBypassedByNoProxy,
  normalizeProxyHost,
  parseNoProxyList,
  resolveSingleUpstreamForScheme,
  validateProxy,
} from "./EnvironmentPrefs.sys.mjs";
import { EnvironmentProxyChainRelay, encodeBasicProxyAuth } from "./EnvironmentProxyChainRelay.sys.mjs";

const TRANSPARENT_PROXY_RESOLVES_HOST = 1;
const DEFAULT_FAILOVER_TIMEOUT_SEC = 30;
const PROXYABLE_SCHEMES = new Set(["http", "https", "ws", "wss"]);

function normalizedSlashPath(rawPath) {
  return String(rawPath || "").replace(/\\/g, "/").replace(/\/+$/, "");
}

function defaultPortForScheme(scheme) {
  if (scheme === "http" || scheme === "ws") {
    return 80;
  }
  if (scheme === "https" || scheme === "wss") {
    return 443;
  }
  return 0;
}

function extractChannelTarget(channel) {
  const uri = channel?.URI || channel?.originalURI || null;
  if (!uri) {
    return { scheme: "", host: "", port: 0 };
  }
  const scheme = String(safe(() => uri.scheme, "") || "").toLowerCase();
  const host = normalizeProxyHost(safe(() => uri.asciiHost || uri.host, ""));
  const rawPort = Number(safe(() => uri.port, -1));
  const port = Number.isInteger(rawPort) && rawPort > 0 ? rawPort : defaultPortForScheme(scheme);
  return { scheme, host, port };
}

function mergeIsolationKey(existingKey, scopeKey) {
  const existing = String(existingKey || "").trim();
  if (!existing) {
    return scopeKey;
  }
  if (existing === scopeKey || existing.startsWith(`${scopeKey}:`)) {
    return existing;
  }
  return `${scopeKey}:${existing}`;
}

function geckoProxyTypeForEndpoint(endpointType) {
  if (endpointType === "socks5") {
    return "socks";
  }
  if (endpointType === "socks4") {
    return "socks4";
  }
  if (endpointType === "https") {
    return "https";
  }
  return "http";
}

function proxyInfoMatchesEndpoint(info, endpoint) {
  if (!info || !endpoint || !endpoint.host || !endpoint.port) {
    return false;
  }
  if (normalizeProxyHost(info.host).toLowerCase() !== endpoint.host.toLowerCase()) {
    return false;
  }
  if (Number(info.port) !== Number(endpoint.port)) {
    return false;
  }
  const infoType = String(info.type || "").toLowerCase();
  if (endpoint.type === "socks5") {
    return infoType === "socks";
  }
  if (endpoint.type === "socks4") {
    return infoType === "socks4" || infoType === "socks";
  }
  if (endpoint.type === "https") {
    // network.proxy.ssl 静态 pref 生成的初始 nsIProxyInfo.type 是 "http"，需允许匹配并升级为 "https"
    return infoType === "https" || infoType === "http";
  }
  if (endpoint.type === "http") {
    return infoType === "http";
  }
  return false;
}

function isFailClosedPlaceholder(info, relayPort = 0) {
  if (!info) {
    return true;
  }
  const t = String(info.type || "").toLowerCase();
  if (t === "direct") {
    return true;
  }
  const h = normalizeProxyHost(info.host);
  const p = Number(info.port);
  if (t === "socks" && h === FAIL_CLOSED_PROXY_HOST && (p === FAIL_CLOSED_PROXY_PORT || (relayPort > 0 && p === relayPort))) {
    return true;
  }
  return false;
}

export class EnvironmentProxyController {
  constructor(deps = {}) {
    this._deps = deps;
    this._filterPosition = Number.isInteger(deps.filterPosition) ? deps.filterPosition : 0;
    this._registered = false;
    this._shuttingDown = false;
    this._readyPromise = null;
    this._relay = null;
    this._target = null;
    this._state = {
      status: "uninitialized",
      managed: false,
      scopeId: "",
      configPath: "",
      normalized: null,
      errorReason: "",
      updatedAt: null,
    };
    this._filter = {
      QueryInterface:
        typeof ChromeUtils !== "undefined" && typeof ChromeUtils.generateQI === "function"
          ? ChromeUtils.generateQI(["nsIProtocolProxyChannelFilter"])
          : () => this._filter,
      applyFilter: (channel, defaultProxyInfo, callback) => {
        this._handleApplyFilter(channel, defaultProxyInfo, callback);
      },
    };
  }

  _isMainProcess() {
    if (typeof this._deps.isMainProcess === "function") {
      return Boolean(this._deps.isMainProcess());
    }
    if (typeof Services === "undefined" || !Services.appinfo) {
      return true;
    }
    if (
      typeof Ci !== "undefined" &&
      Ci.nsIXULRuntime?.PROCESS_TYPE_DEFAULT !== undefined &&
      Services.appinfo.processType !== undefined
    ) {
      return Services.appinfo.processType === Ci.nsIXULRuntime.PROCESS_TYPE_DEFAULT;
    }
    return true;
  }

  _getProxyService() {
    if (this._deps.proxyService) {
      return this._deps.proxyService;
    }
    return Cc["@mozilla.org/network/protocol-proxy-service;1"].getService(Ci.nsIProtocolProxyService);
  }

  _getEnv(name) {
    if (typeof this._deps.getEnv === "function") {
      return String(this._deps.getEnv(name) || "");
    }
    return safe(() => Services.env.get(name), "") || "";
  }

  _getStringPref(name, fallback = "") {
    if (typeof this._deps.getStringPref === "function") {
      return String(this._deps.getStringPref(name, fallback) ?? fallback);
    }
    return safe(() => Services.prefs.getStringPref(name, fallback), fallback);
  }

  _getIntPref(name, fallback = 0) {
    if (typeof this._deps.getIntPref === "function") {
      return Number(this._deps.getIntPref(name, fallback) ?? fallback);
    }
    return safe(() => Services.prefs.getIntPref(name, fallback), fallback);
  }

  _getBoolPref(name, fallback = false) {
    if (typeof this._deps.getBoolPref === "function") {
      return Boolean(this._deps.getBoolPref(name, fallback));
    }
    return safe(() => Services.prefs.getBoolPref(name, fallback), fallback);
  }

  _getProfilePath() {
    if (typeof this._deps.getProfilePath === "function") {
      return String(this._deps.getProfilePath() || "");
    }
    return safe(() => Services.dirsvc.get("ProfD", Ci.nsIFile).path, "") || "";
  }

  async _readConfigJSON(path) {
    if (typeof this._deps.readJSON === "function") {
      return this._deps.readJSON(path);
    }
    return IOUtils.readJSON(path);
  }

  _createChainRelay(options) {
    if (typeof this._deps.createChainRelay === "function") {
      return this._deps.createChainRelay(options);
    }
    return new EnvironmentProxyChainRelay(options);
  }

  _logRedactedError(reason) {
    const scope = this._state.scopeId || "unknown";
    const msg = `[FirefoxReverse ProxyRuntime] scope=${scope} status=fail-closed reason=${reason}`;
    if (typeof this._deps.onLogError === "function") {
      this._deps.onLogError(msg);
      return;
    }
    safe(() => Cu.reportError(msg));
  }

  resolveManagedTarget() {
    const profilePath = this._getProfilePath();
    const normProfile = normalizedSlashPath(profilePath);
    const envIdEnv = (this._getEnv("MOZ_FRX_ENV_ID") || this._getEnv("FRX_ENV_ID")).trim();
    const envIdPref = this._getStringPref("frx.environment.id", "").trim();
    const prefConfigPath = this._getStringPref("frx.proxy.config.path", "").trim();
    const managedPref = this._getBoolPref("frx.proxy.managed", false);

    // 只有当前 profile 路径确实属于 MOZ_FRX_ENV_ID 对应的环境目录时，才信任继承来的环境变量。
    if (envIdEnv && normProfile.endsWith(`/${envIdEnv}/profile`)) {
      const envConfigPath = this._getEnv("MOZ_FRX_PROXY_CONFIG").trim();
      const normEnvConfig = normalizedSlashPath(envConfigPath);
      const validEnvConfig =
        envConfigPath &&
        (normEnvConfig.includes(`/${envIdEnv}/`) || (prefConfigPath && normEnvConfig === normalizedSlashPath(prefConfigPath)))
          ? envConfigPath
          : "";
      const fallbackRuntimePath =
        profilePath && typeof PathUtils !== "undefined" && typeof PathUtils.join === "function"
          ? PathUtils.join(profilePath, "frx", "proxy.json")
          : "";
      const finalPath = validEnvConfig || prefConfigPath || fallbackRuntimePath;
      return {
        managed: Boolean(finalPath),
        isEnvironmentProcess: true,
        scopeId: envIdEnv,
        configPath: finalPath,
        managedPref,
      };
    }

    if (prefConfigPath || managedPref || envIdPref) {
      return {
        managed: true,
        isEnvironmentProcess: Boolean(envIdPref),
        scopeId: envIdPref || "current-process",
        configPath: prefConfigPath,
        managedPref,
      };
    }

    return {
      managed: false,
      isEnvironmentProcess: false,
      scopeId: "",
      configPath: "",
      managedPref: false,
    };
  }

  init() {
    if (!this._isMainProcess()) {
      return null;
    }
    if (this._registered && this._readyPromise) {
      return this._readyPromise;
    }
    this._shuttingDown = false;
    const target = this.resolveManagedTarget();
    this._target = target;
    if (!target.managed) {
      this._state = {
        status: "unmanaged",
        managed: false,
        scopeId: "",
        configPath: "",
        normalized: null,
        errorReason: "",
        updatedAt: nowISO(),
      };
      return Promise.resolve(this.getDiagnostics());
    }

    this._ensureFilterRegistered();
    this._readyPromise = this._loadAndActivate(target);
    return this._readyPromise;
  }

  async reload() {
    if (!this._isMainProcess()) {
      return null;
    }
    this._shuttingDown = false;
    const target = this.resolveManagedTarget();
    this._target = target;
    if (!target.managed) {
      this._stopRelay();
      this._unregisterFilter();
      this._state = {
        status: "unmanaged",
        managed: false,
        scopeId: "",
        configPath: "",
        normalized: null,
        errorReason: "",
        updatedAt: nowISO(),
      };
      this._readyPromise = null;
      return this.getDiagnostics();
    }
    this._ensureFilterRegistered();
    const loadPromise = this._loadAndActivate(target);
    this._readyPromise = loadPromise;
    return loadPromise;
  }

  shutdown() {
    this._shuttingDown = true;
    this._stopRelay();
    this._unregisterFilter();
    this._readyPromise = null;
    this._state = {
      status: "shutdown",
      managed: false,
      scopeId: this._state.scopeId,
      configPath: "",
      normalized: null,
      errorReason: "",
      updatedAt: nowISO(),
    };
  }

  _ensureFilterRegistered() {
    if (this._registered) {
      return;
    }
    const proxyService = this._getProxyService();
    proxyService.registerChannelFilter(this._filter, this._filterPosition);
    this._registered = true;
  }

  _unregisterFilter() {
    if (!this._registered) {
      return;
    }
    try {
      const proxyService = this._getProxyService();
      proxyService.unregisterChannelFilter(this._filter);
    } catch {
      /* ignore shutdown race */
    }
    this._registered = false;
  }

  _stopRelay() {
    if (!this._relay) {
      return;
    }
    const prev = this._relay;
    this._relay = null;
    safe(() => prev.stop());
  }

  async _loadAndActivate(target) {
    if (!target.configPath) {
      this._stopRelay();
      this._state = {
        status: "error",
        managed: true,
        scopeId: target.scopeId,
        configPath: "",
        normalized: null,
        errorReason: "missing_proxy_config_path",
        updatedAt: nowISO(),
      };
      this._logRedactedError("missing_proxy_config_path");
      return this.getDiagnostics();
    }

    let rawConfig;
    try {
      rawConfig = await this._readConfigJSON(target.configPath);
    } catch {
      this._stopRelay();
      this._state = {
        status: "error",
        managed: true,
        scopeId: target.scopeId,
        configPath: target.configPath,
        normalized: null,
        errorReason: "proxy_config_read_or_json_parse_failed",
        updatedAt: nowISO(),
      };
      this._logRedactedError("proxy_config_read_or_json_parse_failed");
      return this.getDiagnostics();
    }

    let normalized;
    try {
      normalized = validateProxy(rawConfig);
    } catch (err) {
      this._stopRelay();
      const reason = sanitizeDiagnosticReason(err?.message || "proxy_config_validation_failed");
      this._state = {
        status: "error",
        managed: true,
        scopeId: target.scopeId,
        configPath: target.configPath,
        normalized: null,
        errorReason: reason,
        updatedAt: nowISO(),
      };
      this._logRedactedError(reason);
      return this.getDiagnostics();
    }

    if (this._shuttingDown) {
      return this.getDiagnostics();
    }

    let nextRelay = null;
    if (normalized.enabled && normalized.effectiveMode === "chain") {
      try {
        nextRelay = this._createChainRelay({
          hops: normalized.activeHops,
          chainOptions: normalized.chainOptions,
          scopeId: target.scopeId,
        });
        nextRelay.start();
      } catch (err) {
        safe(() => nextRelay?.stop());
        this._stopRelay();
        const reason = sanitizeDiagnosticReason(err?.message || "chain_relay_start_failed");
        this._state = {
          status: "error",
          managed: true,
          scopeId: target.scopeId,
          configPath: target.configPath,
          normalized,
          errorReason: reason,
          updatedAt: nowISO(),
        };
        this._logRedactedError(reason);
        return this.getDiagnostics();
      }
    }

    const oldRelay = this._relay;
    this._relay = nextRelay;
    if (oldRelay) {
      safe(() => oldRelay.stop());
    }

    this._state = {
      status: "ready",
      managed: true,
      scopeId: target.scopeId,
      configPath: target.configPath,
      normalized,
      errorReason: "",
      updatedAt: nowISO(),
    };
    return this.getDiagnostics();
  }

  _handleApplyFilter(channel, defaultProxyInfo, callback) {
    const deliver = info => {
      try {
        callback.onProxyFilterResult(info);
      } catch {
        /* Gecko callback already closed */
      }
    };

    const pending = this._readyPromise;
    if (!pending || this._state.status === "ready" || this._state.status === "error" || this._state.status === "unmanaged") {
      try {
        deliver(this._computeProxyInfo(channel, defaultProxyInfo));
      } catch {
        deliver(this._buildFailClosedProxyInfo());
      }
      return;
    }

    Promise.resolve(pending).then(
      () => {
        try {
          deliver(this._computeProxyInfo(channel, defaultProxyInfo));
        } catch {
          deliver(this._buildFailClosedProxyInfo());
        }
      },
      () => {
        deliver(this._buildFailClosedProxyInfo());
      }
    );
  }

  _buildFailClosedProxyInfo() {
    const proxyService = this._getProxyService();
    const isolationKey = `frx:${this._state.scopeId || "fail-closed"}:blocked`;
    if (typeof proxyService.newProxyInfoWithAuth === "function") {
      return proxyService.newProxyInfoWithAuth(
        "socks",
        FAIL_CLOSED_PROXY_HOST,
        FAIL_CLOSED_PROXY_PORT,
        "",
        "",
        "",
        isolationKey,
        TRANSPARENT_PROXY_RESOLVES_HOST,
        1,
        null
      );
    }
    return proxyService.newProxyInfo(
      "socks",
      FAIL_CLOSED_PROXY_HOST,
      FAIL_CLOSED_PROXY_PORT,
      "",
      isolationKey,
      TRANSPARENT_PROXY_RESOLVES_HOST,
      1,
      null
    );
  }

  _fallbackBypassList() {
    if (this._state.normalized?.noProxyFor) {
      return this._state.normalized.noProxyFor;
    }
    return parseNoProxyList(this._getStringPref("network.proxy.no_proxies_on", "localhost,127.0.0.1,::1"));
  }

  _shouldFailClosedOnError() {
    if (this._state.normalized) {
      return this._state.normalized.enabled && !this._state.normalized.fallbackOnFailure;
    }
    // 配置文件无法解析时：只要该 profile 处于受管代理模式（或 network.proxy.type=1，或显式关闭了 failover_direct），一律 Fail-Closed。
    if (this._target?.managedPref) {
      return true;
    }
    if (this._getIntPref("network.proxy.type", 0) === 1) {
      return true;
    }
    if (this._getBoolPref("network.proxy.failover_direct", true) === false) {
      return true;
    }
    return Boolean(this._target?.isEnvironmentProcess);
  }

  _computeProxyInfo(channel, defaultProxyInfo) {
    const { scheme, host, port } = extractChannelTarget(channel);
    if (scheme && !PROXYABLE_SCHEMES.has(scheme) && !defaultProxyInfo) {
      return defaultProxyInfo;
    }

    if (this._state.status === "unmanaged" || this._state.status === "shutdown") {
      return defaultProxyInfo;
    }

    if (this._state.status === "error") {
      if (host && isHostBypassedByNoProxy(host, port, this._fallbackBypassList())) {
        return defaultProxyInfo;
      }
      if (this._shouldFailClosedOnError()) {
        return this._buildFailClosedProxyInfo();
      }
      return defaultProxyInfo;
    }

    const normalized = this._state.normalized;
    if (!normalized || !normalized.enabled || normalized.effectiveMode === "disabled" || normalized.effectiveMode === "direct") {
      return defaultProxyInfo;
    }

    if (host && isHostBypassedByNoProxy(host, port, normalized.noProxyFor)) {
      return defaultProxyInfo;
    }

    const scopeKey = `frx:${this._state.scopeId || "environment"}`;
    const proxyService = this._getProxyService();

    if (normalized.effectiveMode === "system" || normalized.effectiveMode === "wpad" || normalized.effectiveMode === "pac") {
      return normalized.fallbackOnFailure ? defaultProxyInfo : this._stripDirectFailover(defaultProxyInfo, proxyService, scopeKey);
    }

    if (normalized.effectiveMode === "chain") {
      const relay = this._relay;
      if (!relay || !relay.isListening) {
        return normalized.fallbackOnFailure ? defaultProxyInfo : this._buildFailClosedProxyInfo();
      }
      if (defaultProxyInfo && !isFailClosedPlaceholder(defaultProxyInfo, relay.port)) {
        // 已有其他高优先级扩展／策略显式指定了不同代理：保留其选择，仅在禁止回退时剥除末尾 direct
        return normalized.fallbackOnFailure ? defaultProxyInfo : this._stripDirectFailover(defaultProxyInfo, proxyService, scopeKey);
      }
      const failoverTimeout = defaultProxyInfo?.failoverTimeout || DEFAULT_FAILOVER_TIMEOUT_SEC;
      return proxyService.newProxyInfoWithAuth(
        "socks",
        "127.0.0.1",
        relay.port,
        relay.relayUsername,
        relay.relayPassword,
        "",
        relay.isolationKey,
        TRANSPARENT_PROXY_RESOLVES_HOST,
        failoverTimeout,
        null
      );
    }

    // effectiveMode === "single"（含 1 跳链自动短路）
    const expected = resolveSingleUpstreamForScheme(normalized, scheme || "https");
    if (!expected) {
      return defaultProxyInfo;
    }

    const managedCandidates = this._collectManagedCandidates(normalized);

    // 若传入了非空代理链，检查其中是否有受管节点或第三方节点
    if (defaultProxyInfo && String(defaultProxyInfo.type || "").toLowerCase() !== "direct") {
      if (isFailClosedPlaceholder(defaultProxyInfo, 0) && expected.host !== FAIL_CLOSED_PROXY_HOST) {
        return this._buildAuthenticatedProxyInfo(proxyService, expected, defaultProxyInfo, scopeKey, null);
      }
      return this._rewriteProxyChain(proxyService, defaultProxyInfo, expected, managedCandidates, normalized.fallbackOnFailure, scopeKey);
    }

    // defaultProxyInfo 为空或 direct，但上面已确认目标不在 no_proxy_for 绕过名单内：补建受管代理，防止漏为直连
    return this._buildAuthenticatedProxyInfo(proxyService, expected, defaultProxyInfo, scopeKey, null);
  }

  _collectManagedCandidates(normalized) {
    const list = [];
    const pushCandidate = ep => {
      if (ep && ep.host && ep.port) {
        list.push({
          ...ep,
          type: canonicalProxyType(ep.type),
          remote_dns: ep.remote_dns !== false && normalized.remoteDns,
        });
      }
    };
    pushCandidate(normalized.overrides?.http);
    pushCandidate(normalized.overrides?.ssl);
    pushCandidate(normalized.overrides?.socks);
    pushCandidate(normalized.singleEndpoint);
    return list;
  }

  _findMatchingCandidate(info, primaryExpected, candidates) {
    if (proxyInfoMatchesEndpoint(info, primaryExpected)) {
      return primaryExpected;
    }
    for (const candidate of candidates) {
      if (proxyInfoMatchesEndpoint(info, candidate)) {
        return candidate;
      }
    }
    return null;
  }

  _rewriteProxyChain(proxyService, info, primaryExpected, candidates, fallbackOnFailure, scopeKey) {
    if (!info) {
      return null;
    }
    const infoType = String(info.type || "").toLowerCase();
    if (infoType === "direct") {
      return fallbackOnFailure ? info : null;
    }

    const nextFailover = this._rewriteProxyChain(
      proxyService,
      info.failoverProxy || null,
      primaryExpected,
      candidates,
      fallbackOnFailure,
      scopeKey
    );

    const matched = this._findMatchingCandidate(info, primaryExpected, candidates);
    if (matched) {
      return this._buildAuthenticatedProxyInfo(proxyService, matched, info, scopeKey, nextFailover);
    }

    // 非受管节点（如第三方扩展代理）：保持其自身类型、地址与认证不变；仅在 failover 子链变化时重建引用
    if (nextFailover === (info.failoverProxy || null)) {
      return info;
    }
    return proxyService.newProxyInfoWithAuth(
      info.type,
      info.host,
      info.port,
      info.username || "",
      info.password || "",
      info.proxyAuthorizationHeader || "",
      info.connectionIsolationKey || "",
      info.flags || 0,
      info.failoverTimeout || DEFAULT_FAILOVER_TIMEOUT_SEC,
      nextFailover
    );
  }

  _stripDirectFailover(info, proxyService, scopeKey) {
    return this._rewriteProxyChain(proxyService, info, null, [], false, scopeKey);
  }

  _buildAuthenticatedProxyInfo(proxyService, endpoint, baseInfo, scopeKey, failoverProxy) {
    const geckoType = geckoProxyTypeForEndpoint(endpoint.type);
    const baseFlags = Number(baseInfo?.flags) || 0;
    let flags = baseFlags;
    if (geckoType === "socks" || geckoType === "socks4") {
      flags = endpoint.remote_dns !== false
        ? baseFlags | TRANSPARENT_PROXY_RESOLVES_HOST
        : baseFlags & ~TRANSPARENT_PROXY_RESOLVES_HOST;
    }

    const username = endpoint.type === "socks4" ? endpoint.username || "" : endpoint.username || "";
    const password = endpoint.type === "socks4" ? "" : endpoint.password || "";
    let authHeader = baseInfo?.proxyAuthorizationHeader || "";
    if ((geckoType === "http" || geckoType === "https") && username.length > 0) {
      authHeader = encodeBasicProxyAuth(username, password);
    }

    const isolationKey = mergeIsolationKey(baseInfo?.connectionIsolationKey, scopeKey);
    const failoverTimeout = Number(baseInfo?.failoverTimeout) > 0
      ? Number(baseInfo.failoverTimeout)
      : DEFAULT_FAILOVER_TIMEOUT_SEC;

    return proxyService.newProxyInfoWithAuth(
      geckoType,
      endpoint.host,
      endpoint.port,
      username,
      password,
      authHeader,
      isolationKey,
      flags,
      failoverTimeout,
      failoverProxy
    );
  }

  getDiagnostics() {
    const normalized = this._state.normalized;
    return {
      status: this._state.status,
      managed: this._state.managed,
      filterRegistered: this._registered,
      scopeId: this._state.scopeId,
      enabled: Boolean(normalized?.enabled),
      mode: normalized?.mode || "single",
      effectiveMode: normalized?.effectiveMode || "disabled",
      effectiveHopCount: normalized?.mode === "chain" ? normalized.activeHops.length : normalized?.enabled ? 1 : 0,
      failClosed: this._state.status === "error" ? this._shouldFailClosedOnError() : Boolean(normalized?.enabled && !normalized?.fallbackOnFailure),
      errorReason: this._state.errorReason || null,
      relay: this._relay ? this._relay.getDiagnostics() : null,
      updatedAt: this._state.updatedAt,
    };
  }
}

function sanitizeDiagnosticReason(message) {
  return String(message || "invalid_proxy_config")
    .replace(/[\r\n\t]+/g, " ")
    .trim()
    .slice(0, 160);
}

const defaultController = new EnvironmentProxyController();

export class EnvironmentProxyStartup {
  constructor() {
    this.QueryInterface =
      typeof ChromeUtils !== "undefined" && typeof ChromeUtils.generateQI === "function"
        ? ChromeUtils.generateQI(["nsIObserver"])
        : () => this;
  }

  observe(_subject, topic) {
    if (topic === "profile-after-change") {
      void defaultController.init();
    }
  }
}

export const EnvironmentProxyRuntime = {
  beforeUIStartup() {
    return defaultController.init();
  },

  quitGranted() {
    defaultController.shutdown();
  },

  init() {
    return defaultController.init();
  },

  reload() {
    return defaultController.reload();
  },

  shutdown() {
    defaultController.shutdown();
  },

  getDiagnostics() {
    return defaultController.getDiagnostics();
  },
};
