/* EnvironmentPrefs.sys.mjs — 把指纹和代理配置翻译成 Firefox pref：环境 profile 的 user.js，以及主浏览器
 * user.js 里由我们托管的那一段。只生成文本，写文件由调用方负责。 */

import { NATIVE_CONSISTENCY_MODE, isNativeFingerprint, nativeRenderingPrefs } from "./NativeFingerprintPolicy.sys.mjs";
import {
  SCHEMA_VERSION,
  clampInt,
  configBool,
  configInt,
  configString,
  envDisplayName,
  field,
  processLabelFor,
  processSlotLabel,
  safe,
} from "./EnvironmentCommon.sys.mjs";

export const USERJS_BLOCK_START = "// >>> Firefox Reverse current-process fingerprint prefs";
export const USERJS_BLOCK_END = "// <<< Firefox Reverse current-process fingerprint prefs";
export const MAX_PROXY_CHAIN_HOPS = 5;
export const FAIL_CLOSED_PROXY_HOST = "127.0.0.1";
export const FAIL_CLOSED_PROXY_PORT = 9;
export const PROXY_HOP_TYPES = Object.freeze(["socks5", "http", "https", "socks4"]);
const AUTOMATION_STEALTH_PREFS = {
  "remote.prefs.recommended": false,
  "frx.hideRemoteControlCue": true,
  "browser.chrome.disableRemoteControlCueForTests": true,
  "browser.privatebrowsing.autostart": false,
  "browser.startup.couldRestoreSession.count": -1,
  "browser.sessionstore.resume_from_crash": false,
  "places.history.enabled": true,
  "dom.storage.enabled": true,
  "browser.cache.disk.enable": true,
  "browser.cache.memory.enable": true,
  "privacy.sanitize.sanitizeOnShutdown": false,
  "privacy.clearOnShutdown.history": false,
  "privacy.clearOnShutdown.formdata": false,
  "privacy.clearOnShutdown.downloads": false,
  "privacy.clearOnShutdown.cookies": false,
  "privacy.clearOnShutdown.cache": false,
  "privacy.clearOnShutdown.sessions": false,
  "privacy.clearOnShutdown_v2.historyFormDataAndDownloads": false,
  "privacy.clearOnShutdown_v2.browsingHistoryAndDownloads": false,
  "privacy.clearOnShutdown_v2.cookiesAndStorage": false,
  "privacy.clearOnShutdown_v2.cache": false,
  "dom.permissions.testing.enabled": false,
  "media.navigator.permission.disabled": false,
  "media.navigator.streams.fake": false,
};
// Firefox 153 出厂值；运行时优先读默认分支，读不到才用这里的值。
const FIREFOX_TLS_DEFAULTS = {
  "security.tls.version.min": 3,
  "security.tls.version.max": 4,
  "network.http.http3.enable": true,
  "network.http.http3.enable_0rtt": true,
  "security.tls.enable_0rtt_data": true,
  "security.ssl.enable_alpn": true,
  "security.tls.ech.grease_probability": 100,
  "security.tls.ech.grease_http3": true,
  "security.tls.grease_http3_enable": false,
  "security.tls.enable_kyber": true,
};

function pushUserPref(lines, name, value) {
  if (value == null) {
    return;
  }
  if (typeof value === "number") {
    if (!Number.isFinite(value)) {
      return;
    }
    lines.push(`user_pref(${JSON.stringify(name)}, ${Number.isInteger(value) ? value : JSON.stringify(String(value))});`);
    return;
  }
  if (typeof value === "boolean") {
    lines.push(`user_pref(${JSON.stringify(name)}, ${value ? "true" : "false"});`);
    return;
  }
  lines.push(`user_pref(${JSON.stringify(name)}, ${JSON.stringify(String(value))});`);
}

function pushUserPrefs(lines, prefs) {
  for (const [name, value] of Object.entries(prefs || {})) {
    pushUserPref(lines, name, value);
  }
}

function userPrefNames(lines) {
  const out = new Set();
  for (const line of lines || []) {
    const m = String(line).match(/user_pref\("([^"]+)"/);
    if (m) {
      out.add(m[1]);
    }
  }
  return out;
}

const UTF8_ENCODER = new TextEncoder();
const ENDPOINT_PROXY_TYPES = new Set(["socks5", "socks4", "http", "https"]);
const SINGLE_NON_ENDPOINT_TYPES = new Set(["direct", "system", "wpad", "pac"]);

export function normalizeProxyHost(rawHost) {
  const trimmed = String(rawHost ?? "").trim();
  if (trimmed.startsWith("[") && trimmed.endsWith("]") && trimmed.slice(1, -1).includes(":")) {
    return trimmed.slice(1, -1).trim();
  }
  return trimmed;
}

export function canonicalProxyType(rawType, version = null) {
  const lower = String(rawType ?? "direct").trim().toLowerCase();
  if (lower === "socks") {
    return Number(version) === 4 ? "socks4" : "socks5";
  }
  if (lower === "socks5" || lower === "socks4" || lower === "direct" || lower === "system" || lower === "pac") {
    return lower;
  }
  if (lower === "http" || lower === "manual") {
    return "http";
  }
  if (lower === "https" || lower === "ssl") {
    return "https";
  }
  if (lower === "wpad" || lower === "auto-detect") {
    return "wpad";
  }
  return lower;
}

export function parseNoProxyList(rawNoProxy) {
  if (rawNoProxy == null) {
    return ["localhost", "127.0.0.1", "::1"];
  }
  const items = Array.isArray(rawNoProxy) ? rawNoProxy : String(rawNoProxy).split(",");
  return items.map(item => String(item ?? "").trim()).filter(Boolean);
}

function parseIpv4Int(host) {
  const parts = String(host).split(".");
  if (parts.length !== 4) {
    return null;
  }
  let acc = 0;
  for (const part of parts) {
    if (!/^\d{1,3}$/.test(part)) {
      return null;
    }
    const n = Number(part);
    if (n < 0 || n > 255) {
      return null;
    }
    acc = ((acc << 8) | n) >>> 0;
  }
  return acc;
}

export function isHostBypassedByNoProxy(rawHost, rawPort, noProxyList) {
  const host = normalizeProxyHost(rawHost).toLowerCase();
  if (!host) {
    return false;
  }
  const port = Number(rawPort) || 0;
  const list = Array.isArray(noProxyList) ? noProxyList : parseNoProxyList(noProxyList);
  const hostIpv4 = parseIpv4Int(host);
  const isIpLiteral = hostIpv4 !== null || host.includes(":");

  for (const rawEntry of list) {
    const entry = String(rawEntry ?? "").trim().toLowerCase();
    if (!entry) {
      continue;
    }
    if (entry === "*") {
      return true;
    }
    if (entry === "<local>") {
      if (!isIpLiteral && !host.includes(".")) {
        return true;
      }
      continue;
    }
    if (entry.includes("/") && hostIpv4 !== null) {
      const [cidrHost, prefixStr] = entry.split("/");
      const cidrIp = parseIpv4Int(cidrHost);
      const prefix = Number(prefixStr);
      if (cidrIp !== null && Number.isInteger(prefix) && prefix >= 0 && prefix <= 32) {
        const mask = prefix === 0 ? 0 : (~0 << (32 - prefix)) >>> 0;
        if ((hostIpv4 & mask) === (cidrIp & mask)) {
          return true;
        }
      }
      continue;
    }
    let pattern = entry;
    let entryPort = 0;
    if (pattern.startsWith("[")) {
      const closeIdx = pattern.indexOf("]");
      if (closeIdx > 0) {
        const rest = pattern.slice(closeIdx + 1);
        pattern = pattern.slice(1, closeIdx);
        if (rest.startsWith(":")) {
          entryPort = Number(rest.slice(1)) || 0;
        }
      }
    } else if (pattern.split(":").length === 2) {
      const [hPart, pPart] = pattern.split(":");
      if (/^\d+$/.test(pPart)) {
        pattern = hPart;
        entryPort = Number(pPart) || 0;
      }
    }
    if (entryPort && port && entryPort !== port) {
      continue;
    }
    if (entryPort && !port) {
      continue;
    }
    if (pattern.startsWith("*.")) {
      pattern = pattern.slice(1);
    }
    if (pattern.startsWith(".")) {
      const suffix = pattern.slice(1);
      if (host === suffix || host.endsWith("." + suffix)) {
        return true;
      }
    } else if (host === pattern) {
      return true;
    }
  }
  return false;
}

export function defaultProxy() {
  return {
    schemaVersion: SCHEMA_VERSION,
    enabled: false,
    mode: "single",
    default: {
      type: "direct",
      host: "",
      port: 0,
      username: "",
      password: "",
      remote_dns: true,
    },
    chain: [],
    chain_options: {
      connect_timeout_ms: 15000,
      handshake_timeout_ms: 15000,
    },
    rules: [],
    fallback_on_failure: true,
    no_proxy_for: ["localhost", "127.0.0.1", "::1"],
    dns: {
      socks_remote_dns: true,
    },
    webrtc: {
      prevent_local_ip_leak: true,
      proxy_only_if_behind_proxy: true,
    },
  };
}

function normalizeEndpointObject(raw, fallbackType = "direct", index = null) {
  const obj = raw && typeof raw === "object" && !Array.isArray(raw) ? raw : {};
  const type = canonicalProxyType(obj.type ?? fallbackType, obj.version);
  const host = normalizeProxyHost(obj.host);
  const port = clampInt(obj.port, 0, 65535, 0);
  const username = obj.username == null ? "" : String(obj.username);
  const password = obj.password == null ? "" : String(obj.password);
  const remoteDns = obj.remote_dns !== false;
  const out = {
    type,
    host,
    port,
    username,
    password,
    remote_dns: remoteDns,
  };
  if (index !== null) {
    out.id = String(obj.id || `hop-${index + 1}`).trim() || `hop-${index + 1}`;
    out.name = String(obj.name ?? "").trim();
    out.enabled = obj.enabled !== false;
  } else {
    if (obj.applyToHttps === false) {
      out.applyToHttps = false;
    }
    if (obj.pacUrl || obj.url) {
      out.pacUrl = String(obj.pacUrl || obj.url || "").trim();
    }
  }
  return out;
}

export function normalizeProxy(proxy = {}) {
  const src = proxy && typeof proxy === "object" && !Array.isArray(proxy) ? proxy : {};
  const enabled = src.enabled === true;
  const defRaw = src.default && typeof src.default === "object" && !Array.isArray(src.default)
    ? src.default
    : { type: src.type || "direct" };
  const def = normalizeEndpointObject(defRaw, src.type || "direct", null);
  const rawChain = Array.isArray(src.chain) ? src.chain : [];
  const chain = rawChain
    .filter(item => item && typeof item === "object" && !Array.isArray(item))
    .map((item, idx) => normalizeEndpointObject(item, "socks5", idx));
  const activeHops = chain.filter(hop => hop.enabled !== false);

  let mode = String(src.mode ?? "").trim().toLowerCase();
  if (mode !== "chain" && mode !== "single") {
    mode = activeHops.length > 0 && def.type === "direct" ? "chain" : "single";
  }

  const globalRemoteDns = src.dns?.socks_remote_dns !== false && src.chain_options?.remote_dns !== false;
  const fallbackOnFailure = src.fallback_on_failure !== false;
  const noProxyFor = parseNoProxyList(src.no_proxy_for);
  const chainOptions = {
    connect_timeout_ms: clampInt(src.chain_options?.connect_timeout_ms, 1000, 120000, 15000),
    handshake_timeout_ms: clampInt(src.chain_options?.handshake_timeout_ms, 1000, 120000, 15000),
  };

  const normalizeOverride = (rawOverride, defaultKind) => {
    if (!rawOverride || typeof rawOverride !== "object" || Array.isArray(rawOverride)) {
      return null;
    }
    const normalized = normalizeEndpointObject(rawOverride, defaultKind, null);
    return normalized.host || normalized.port ? normalized : null;
  };

  const overrides = {
    http: normalizeOverride(src.http, "http"),
    ssl: normalizeOverride(src.ssl || src.https, src.https && !src.ssl ? (src.https.type || "http") : "http"),
    socks: normalizeOverride(src.socks, Number(src.socks?.version) === 4 ? "socks4" : "socks5"),
  };

  let effectiveMode = "disabled";
  let singleEndpoint = def;
  let singleOverrides = overrides;
  if (enabled) {
    if (mode === "chain") {
      if (activeHops.length === 1) {
        effectiveMode = "single";
        singleEndpoint = activeHops[0];
        singleOverrides = { http: null, ssl: null, socks: null };
      } else {
        effectiveMode = "chain";
      }
    } else if (SINGLE_NON_ENDPOINT_TYPES.has(def.type) && !overrides.http && !overrides.ssl && !overrides.socks) {
      effectiveMode = def.type;
    } else {
      effectiveMode = "single";
    }
  }

  const remoteDns =
    (mode === "chain"
      ? activeHops.every(hop => hop.remote_dns !== false)
      : singleEndpoint.remote_dns !== false) && globalRemoteDns;

  return {
    enabled,
    mode,
    effectiveMode,
    default: def,
    singleEndpoint,
    overrides: singleOverrides,
    chain,
    activeHops,
    chainOptions,
    remoteDns,
    fallbackOnFailure,
    noProxyFor,
    rules: Array.isArray(src.rules) ? src.rules : [],
  };
}

export function resolveSingleUpstreamForScheme(normalized, rawScheme = "https") {
  if (!normalized || !normalized.enabled || normalized.effectiveMode !== "single") {
    return null;
  }
  const scheme = String(rawScheme || "https").replace(/:$/, "").toLowerCase();
  const base = normalized.singleEndpoint;
  const ov = normalized.overrides || {};
  const isHttpLike = scheme === "http" || scheme === "ws";
  const isHttpsLike = scheme === "https" || scheme === "wss";

  let chosen = null;
  if (isHttpLike && ov.http?.host && ov.http?.port) {
    chosen = ov.http;
  } else if (isHttpsLike && ov.ssl?.host && ov.ssl?.port) {
    chosen = ov.ssl;
  } else if (ov.socks?.host && ov.socks?.port && (base.type === "direct" || base.type === "socks5" || base.type === "socks4" || (base.type === "http" && isHttpsLike && base.applyToHttps === false))) {
    chosen = ov.socks;
  } else if (base.type === "http") {
    if (isHttpsLike && base.applyToHttps === false) {
      chosen = null;
    } else if (base.host && base.port) {
      chosen = base;
    }
  } else if (ENDPOINT_PROXY_TYPES.has(base.type) && base.host && base.port) {
    chosen = base;
  }

  if (!chosen) {
    return null;
  }
  return {
    ...chosen,
    remote_dns: chosen.remote_dns !== false && normalized.remoteDns,
  };
}

function validateHostAndPort(rawObj, type, label, requireEndpoint) {
  const rawHost = rawObj?.host;
  const host = normalizeProxyHost(rawHost);
  const rawPort = rawObj?.port;
  const hasAnyEndpointField = Boolean(host) || (rawPort !== undefined && rawPort !== null && rawPort !== "" && Number(rawPort) !== 0);

  if (!requireEndpoint && !hasAnyEndpointField) {
    return;
  }
  if (!host) {
    throw new Error(`${label}: proxy host is required`);
  }
  if (/[\s\x00-\x1f\x7f/@]/.test(host) || host.includes("://")) {
    throw new Error(`${label}: invalid proxy host "${host}" (must be hostname or IP without scheme or credentials)`);
  }
  const portNum = typeof rawPort === "number" ? rawPort : Number(String(rawPort ?? "").trim());
  if (!Number.isInteger(portNum) || portNum < 1 || portNum > 65535) {
    throw new Error(`${label}: proxy port must be an integer between 1 and 65535`);
  }
  if (rawObj?.username != null && typeof rawObj.username !== "string") {
    throw new Error(`${label}: proxy username must be a string`);
  }
  if (rawObj?.password != null && typeof rawObj.password !== "string") {
    throw new Error(`${label}: proxy password must be a string`);
  }
  const username = rawObj?.username == null ? "" : rawObj.username;
  const password = rawObj?.password == null ? "" : rawObj.password;
  if (type === "socks4") {
    if (password.length > 0) {
      throw new Error(`${label}: SOCKS4 does not support password authentication; use SOCKS5 instead`);
    }
  } else if (type === "socks5") {
    if (password.length > 0 && username.length === 0) {
      throw new Error(`${label}: SOCKS5 password authentication requires a non-empty username (RFC 1929)`);
    }
    if (UTF8_ENCODER.encode(username).length > 255 || UTF8_ENCODER.encode(password).length > 255) {
      throw new Error(`${label}: SOCKS5 username and password must each be at most 255 UTF-8 bytes (RFC 1929)`);
    }
  } else if (type === "http" || type === "https") {
    if (/[\r\n]/.test(username) || /[\r\n]/.test(password)) {
      throw new Error(`${label}: HTTP/HTTPS proxy credentials must not contain CR/LF characters`);
    }
    if (username.includes(":")) {
      throw new Error(`${label}: HTTP/HTTPS Basic proxy username cannot contain ":" (RFC 7617)`);
    }
    if (password.length > 0 && username.length === 0) {
      throw new Error(`${label}: proxy password requires a non-empty username`);
    }
  }
}

export function validateProxy(proxy) {
  if (!proxy || typeof proxy !== "object" || Array.isArray(proxy)) {
    throw new Error("proxy configuration must be a JSON object");
  }
  if (proxy.enabled !== undefined && typeof proxy.enabled !== "boolean") {
    throw new Error("proxy.enabled must be a boolean");
  }
  if (proxy.fallback_on_failure !== undefined && typeof proxy.fallback_on_failure !== "boolean") {
    throw new Error("proxy.fallback_on_failure must be a boolean");
  }
  if (proxy.rules !== undefined) {
    if (!Array.isArray(proxy.rules)) {
      throw new Error("proxy.rules must be an array");
    }
    if (proxy.rules.length > 0) {
      throw new Error("proxy rules routing is not supported in this version; leave rules empty ([])");
    }
  }
  if (proxy.mode !== undefined) {
    const rawMode = String(proxy.mode).trim().toLowerCase();
    if (rawMode !== "single" && rawMode !== "chain") {
      throw new Error(`unsupported proxy mode: "${proxy.mode}" (expected "single" or "chain")`);
    }
  }
  if (proxy.chain !== undefined && !Array.isArray(proxy.chain)) {
    throw new Error("proxy.chain must be an array");
  }
  if (proxy.chain_options !== undefined) {
    if (!proxy.chain_options || typeof proxy.chain_options !== "object" || Array.isArray(proxy.chain_options)) {
      throw new Error("proxy.chain_options must be an object");
    }
    for (const key of ["connect_timeout_ms", "handshake_timeout_ms"]) {
      if (proxy.chain_options[key] !== undefined) {
        const v = Number(proxy.chain_options[key]);
        if (!Number.isFinite(v) || v < 1000 || v > 120000) {
          throw new Error(`proxy.chain_options.${key} must be between 1000 and 120000 ms`);
        }
      }
    }
  }

  const enabled = proxy.enabled === true;
  const normalized = normalizeProxy(proxy);

  if (Array.isArray(proxy.chain)) {
    for (let i = 0; i < proxy.chain.length; i++) {
      const hop = proxy.chain[i];
      const label = `proxy.chain[${i}]`;
      if (!hop || typeof hop !== "object" || Array.isArray(hop)) {
        throw new Error(`${label} must be an object`);
      }
      if (hop.enabled !== undefined && typeof hop.enabled !== "boolean") {
        throw new Error(`${label}.enabled must be a boolean`);
      }
      const hopActive = hop.enabled !== false;
      const hopType = canonicalProxyType(hop.type ?? "socks5", hop.version);
      if (!ENDPOINT_PROXY_TYPES.has(hopType)) {
        throw new Error(`${label}: unsupported chain hop type "${hop.type}" (supported: socks5, http, https, socks4)`);
      }
      validateHostAndPort(hop, hopType, label, enabled && normalized.mode === "chain" && hopActive);
    }
  }

  if (normalized.mode === "chain") {
    if (enabled && normalized.activeHops.length === 0) {
      throw new Error("proxy chain mode requires at least 1 enabled hop when proxy is enabled");
    }
    if (normalized.activeHops.length > MAX_PROXY_CHAIN_HOPS) {
      throw new Error(`proxy chain supports at most ${MAX_PROXY_CHAIN_HOPS} enabled hops`);
    }
    for (let i = 1; i < normalized.activeHops.length; i++) {
      const prev = normalized.activeHops[i - 1];
      const curr = normalized.activeHops[i];
      if (
        prev.type === curr.type &&
        prev.host.toLowerCase() === curr.host.toLowerCase() &&
        prev.port === curr.port
      ) {
        throw new Error(`proxy.chain: adjacent duplicate hop ${curr.type}://${curr.host}:${curr.port} would create a self-loop`);
      }
    }
  } else {
    const defRaw = proxy.default && typeof proxy.default === "object" && !Array.isArray(proxy.default)
      ? proxy.default
      : { type: proxy.type || "direct" };
    const defType = canonicalProxyType(defRaw.type ?? "direct", defRaw.version);
    if (!ENDPOINT_PROXY_TYPES.has(defType) && !SINGLE_NON_ENDPOINT_TYPES.has(defType)) {
      throw new Error(`proxy.default: unsupported proxy type "${defRaw.type}"`);
    }
    if (defType === "pac" && enabled) {
      const pacUrl = String(defRaw.pacUrl || defRaw.url || "").trim();
      if (!pacUrl) {
        throw new Error("proxy.default: PAC mode requires a non-empty pacUrl");
      }
    }
    const hasOverride = Boolean(normalized.overrides.http || normalized.overrides.ssl || normalized.overrides.socks);
    if (ENDPOINT_PROXY_TYPES.has(defType)) {
      validateHostAndPort(defRaw, defType, "proxy.default", enabled && !hasOverride);
    }
    for (const [slot, rawOverride, fallbackKind] of [
      ["proxy.http", proxy.http, "http"],
      ["proxy.ssl", proxy.ssl || proxy.https, "http"],
      ["proxy.socks", proxy.socks, Number(proxy.socks?.version) === 4 ? "socks4" : "socks5"],
    ]) {
      if (rawOverride !== undefined && rawOverride !== null) {
        if (typeof rawOverride !== "object" || Array.isArray(rawOverride)) {
          throw new Error(`${slot} must be an object`);
        }
        const ovType = canonicalProxyType(rawOverride.type ?? fallbackKind, rawOverride.version);
        if (!ENDPOINT_PROXY_TYPES.has(ovType)) {
          throw new Error(`${slot}: unsupported proxy type "${rawOverride.type}"`);
        }
        validateHostAndPort(rawOverride, ovType, slot, false);
      }
    }
  }

  return normalized;
}

export function fingerprintUserPrefs(fingerprint = {}, resetNative = false) {
  const lines = [];
  const native = isNativeFingerprint(fingerprint);
  if (native || resetNative) {
    const renderingConfig = native ? fingerprint : { enabled: false, consistency: { mode: NATIVE_CONSISTENCY_MODE, version: 1 } };
    const defaults = {};
    const branch = safe(() => Services.prefs.getDefaultBranch(""), null);
    for (const [key, value] of Object.entries(nativeRenderingPrefs(renderingConfig))) {
      defaults[key] = safe(() => typeof value === "boolean" ? branch.getBoolPref(key) : typeof value === "number" ? branch.getIntPref(key) : branch.getStringPref(key), value);
    }
    for (const [key, value] of Object.entries(nativeRenderingPrefs(renderingConfig, defaults))) pushUserPref(lines, key, value);
    // 原生一致：TLS/QUIC 握手保持 Firefox 出厂值，否则和 Firefox UA 对不上。写复位值而不是不写：
    // 旧版本写进 prefs.js 的偏离值（关 0-RTT、开 QUIC GREASE）只删 user.js 行不会失效。
    for (const [key, fallback] of Object.entries(FIREFOX_TLS_DEFAULTS)) {
      pushUserPref(lines, key, safe(() => (typeof fallback === "boolean" ? branch.getBoolPref(key) : branch.getIntPref(key)), fallback));
    }
  }
  if (!fingerprint || fingerprint.enabled === false) {
    return lines;
  }

  const webgl = fingerprint.webgl || {};
  if (!native && webgl.enabled !== false) {
    const unmaskedVendor = configString(webgl, "unmaskedVendor", "");
    const unmaskedRenderer = configString(webgl, "unmaskedRenderer", "");
    if (unmaskedVendor) {
      pushUserPref(lines, "webgl.override-unmasked-vendor", unmaskedVendor);
    }
    if (unmaskedRenderer) {
      pushUserPref(lines, "webgl.override-unmasked-renderer", unmaskedRenderer);
    }
    pushUserPref(lines, "webgl.sanitize-unmasked-renderer", configBool(webgl, "sanitizeUnmaskedRenderer", true));
    pushUserPref(lines, "webgl.power-preference-override", configInt(webgl, "powerPreferenceOverride", 0, 2, 0));
  }

  const audio = fingerprint.audio || {};
  if (!native && audio.enabled !== false) {
    const sampleRate = configInt(audio, "sampleRate", 8000, 192000, 0);
    if (sampleRate) {
      pushUserPref(lines, "media.cubeb.force_sample_rate", sampleRate);
    }
  }

  const fonts = fingerprint.fonts || {};
  if (!native && fonts.enabled !== false) {
    pushUserPref(lines, "layout.css.font-visibility", configInt(fonts, "visibility", 1, 3, 3));
  }

  const webrtc = fingerprint.webrtc || {};
  if (webrtc.enabled === false || configString(webrtc, "mode", "") === "disabled") {
    pushUserPref(lines, "media.peerconnection.enabled", false);
  } else {
    const mode = configString(webrtc, "mode", "default_address_only");
    pushUserPref(lines, "media.peerconnection.enabled", true);
    pushUserPref(lines, "media.peerconnection.ice.no_host", configBool(webrtc, "noHost", true));
    pushUserPref(lines, "media.peerconnection.ice.default_address_only", configBool(webrtc, "defaultAddressOnly", true));
    pushUserPref(lines, "media.peerconnection.ice.obfuscate_host_addresses", configBool(webrtc, "obfuscateHostAddresses", true));
    pushUserPref(lines, "media.peerconnection.ice.proxy_only", configBool(webrtc, "proxyOnly", mode === "proxy_only"));
    pushUserPref(lines, "media.peerconnection.ice.proxy_only_if_behind_proxy", configBool(webrtc, "proxyOnlyIfBehindProxy", true));
    pushUserPref(lines, "media.peerconnection.ice.relay_only", configBool(webrtc, "relayOnly", mode === "relay_only"));
  }

  const tls = fingerprint.tls || {};
  if (!native && tls.enabled !== false) {
    pushUserPref(lines, "security.tls.version.min", configInt(tls, "minVersion", 1, 4, 3));
    pushUserPref(lines, "security.tls.version.max", configInt(tls, "maxVersion", 1, 4, 4));
    pushUserPref(lines, "network.http.http3.enable", configBool(tls, "http3", true));
    pushUserPref(lines, "network.http.http3.enable_0rtt", configBool(tls, "zeroRtt", false));
    pushUserPref(lines, "security.tls.enable_0rtt_data", configBool(tls, "zeroRtt", false));
    pushUserPref(lines, "security.ssl.enable_alpn", configBool(tls, "alpn", true));
    pushUserPref(lines, "security.tls.ech.grease_probability", configInt(tls, "echGreaseProbability", 0, 100, 100));
    pushUserPref(lines, "security.tls.ech.grease_http3", configBool(tls, "echGrease", true));
    // QUIC 传输层 GREASE 与 ECH GREASE 是两回事，单独开关，默认同 Firefox（关）。
    pushUserPref(lines, "security.tls.grease_http3_enable", configBool(tls, "http3Grease", false));
    pushUserPref(lines, "security.tls.enable_kyber", configBool(tls, "kyber", true));
  }

  const protection = fingerprint.protection || {};
  if (Object.keys(protection).length) {
    pushUserPref(lines, "privacy.resistFingerprinting", configBool(protection, "resistFingerprinting", false));
    pushUserPref(lines, "privacy.fingerprintingProtection", configBool(protection, "fingerprintingProtection", false));
  }
  return lines;
}

export function proxyUserPrefs(proxy = {}, fingerprint = {}) {
  const lines = [];
  const normalized = normalizeProxy(proxy);
  const noProxy = normalized.noProxyFor.join(",");

  pushUserPref(lines, "network.proxy.no_proxies_on", noProxy);

  if (!normalized.enabled || normalized.effectiveMode === "disabled" || normalized.effectiveMode === "direct") {
    pushUserPref(lines, "frx.proxy.managed", false);
    pushUserPref(lines, "network.proxy.type", 0);
    return lines;
  }
  if (normalized.effectiveMode === "system") {
    pushUserPref(lines, "frx.proxy.managed", true);
    pushUserPref(lines, "frx.proxy.mode", "system");
    pushUserPref(lines, "network.proxy.type", 5);
    return lines;
  }
  if (normalized.effectiveMode === "wpad") {
    pushUserPref(lines, "frx.proxy.managed", true);
    pushUserPref(lines, "frx.proxy.mode", "wpad");
    pushUserPref(lines, "network.proxy.type", 4);
    pushUserPref(lines, "network.proxy.system_wpad", true);
    return lines;
  }
  if (normalized.effectiveMode === "pac") {
    pushUserPref(lines, "frx.proxy.managed", true);
    pushUserPref(lines, "frx.proxy.mode", "pac");
    pushUserPref(lines, "network.proxy.type", 2);
    pushUserPref(lines, "network.proxy.autoconfig_url", String(normalized.default.pacUrl || ""));
    return lines;
  }

  pushUserPref(lines, "frx.proxy.managed", true);
  pushUserPref(lines, "frx.proxy.mode", normalized.effectiveMode);
  pushUserPref(lines, "network.proxy.type", 1);

  if (normalized.effectiveMode === "chain") {
    // 静态 Fail-Closed 托底：运行时 channel filter 就绪前（或配置异常时）将非绕过流量导向本机关闭端口 9，
    // 配合 failover_direct=false 杜绝裸连泄漏，同时让 WebRTC proxy_only 识别当前处于代理保护下。
    pushUserPref(lines, "network.proxy.socks", FAIL_CLOSED_PROXY_HOST);
    pushUserPref(lines, "network.proxy.socks_port", FAIL_CLOSED_PROXY_PORT);
    pushUserPref(lines, "network.proxy.socks_version", 5);
    pushUserPref(lines, "network.proxy.socks_remote_dns", normalized.remoteDns);
    pushUserPref(lines, "network.proxy.socks5_remote_dns", normalized.remoteDns);
  } else {
    const endpoint = normalized.singleEndpoint;
    const type = endpoint.type;
    const host = endpoint.host;
    const port = endpoint.port;

    const setHostPort = (kind, value) => {
      if (!value || typeof value !== "object") {
        return;
      }
      const h = normalizeProxyHost(value.host);
      const p = clampInt(value.port, 0, 65535, 0);
      if (h) {
        pushUserPref(lines, `network.proxy.${kind}`, h);
      }
      if (p) {
        pushUserPref(lines, `network.proxy.${kind}_port`, p);
      }
    };

    if (type === "http") {
      if (host) {
        pushUserPref(lines, "network.proxy.http", host);
      }
      if (port) {
        pushUserPref(lines, "network.proxy.http_port", port);
      }
      if (endpoint.applyToHttps !== false) {
        if (host) {
          pushUserPref(lines, "network.proxy.ssl", host);
        }
        if (port) {
          pushUserPref(lines, "network.proxy.ssl_port", port);
        }
      }
    } else if (type === "https") {
      // Gecko 的 network.proxy.ssl 只是 HTTPS 目标的明文 HTTP 代理槽位；此处同步填满 http/ssl 防止 http:// 裸连，
      // 运行时由 EnvironmentProxyRuntime channel filter 统一替换为真正的 TLS "https" nsIProxyInfo。
      if (host) {
        pushUserPref(lines, "network.proxy.http", host);
        pushUserPref(lines, "network.proxy.ssl", host);
      }
      if (port) {
        pushUserPref(lines, "network.proxy.http_port", port);
        pushUserPref(lines, "network.proxy.ssl_port", port);
      }
    } else if (type === "socks4" || type === "socks5") {
      if (host) {
        pushUserPref(lines, "network.proxy.socks", host);
      }
      if (port) {
        pushUserPref(lines, "network.proxy.socks_port", port);
      }
      pushUserPref(lines, "network.proxy.socks_version", type === "socks4" ? 4 : 5);
    }

    if (normalized.mode === "single") {
      setHostPort("http", proxy.http);
      setHostPort("ssl", proxy.ssl || proxy.https);
      setHostPort("socks", proxy.socks);
      if (proxy.socks?.version) {
        pushUserPref(lines, "network.proxy.socks_version", clampInt(proxy.socks.version, 4, 5, 5));
      }
    }
    pushUserPref(lines, "network.proxy.socks_remote_dns", normalized.remoteDns);
    pushUserPref(lines, "network.proxy.socks5_remote_dns", normalized.remoteDns);
  }

  if (proxy.fallback_on_failure === false) {
    pushUserPref(lines, "network.proxy.failover_direct", false);
  }

  const webrtc = fingerprint.webrtc || {};
  const consistency = fingerprint.proxyConsistency || {};
  if (configBool(consistency, "bindWebrtcToProxy", true) && webrtc.enabled !== false) {
    pushUserPref(lines, "media.peerconnection.ice.proxy_only_if_behind_proxy", true);
    pushUserPref(lines, "media.peerconnection.ice.proxy_only", configBool(webrtc, "proxyOnly", true));
    pushUserPref(lines, "media.peerconnection.ice.no_host", true);
    pushUserPref(lines, "media.peerconnection.ice.default_address_only", true);
  }

  return lines;
}

// 环境总以 -marionette 启动：指纹覆盖关闭时 C++ 不接管 navigator.webdriver，会回落成 true 暴露自动化。
// 交给引擎的配置在关闭时只保留"隐藏 webdriver"，其余仍是原生——和 AUTOMATION_STEALTH_PREFS 一样属于自动化隐藏。
export function engineFingerprintFor(fingerprint) {
  return fingerprint && fingerprint.enabled === false
    ? { enabled: true, navigator: { webdriver: field(false) } }
    : fingerprint;
}

// paths 是该环境的目录布局（EnvironmentStore.paths(env.id)）；env 为空时只生成通用部分。
export function profileUserJs(env, paths, port = null, runtimeConfig = {}) {
  const p = env ? paths : null;
  const lines = [
    'user_pref("browser.shell.checkDefaultBrowser", false);',
    'user_pref("datareporting.policy.dataSubmissionEnabled", false);',
    'user_pref("toolkit.telemetry.reportingpolicy.firstRun", false);',
    'user_pref("browser.tabs.warnOnClose", false);',
    'user_pref("browser.startup.page", 0);',
    'user_pref("frx.hideRemoteControlCue", true);',
    'user_pref("sidebar.position_start", false);',
    'user_pref("sidebar.revamp", true);',
    'user_pref("sidebar.verticalTabs", false);',
    'user_pref("sidebar.visibility", "always-show");',
    'user_pref("frx.forceHorizontalTabs", true);',
    'user_pref("sidebar.main.tools", "agent");',
    'user_pref("sidebar.newTool.migration.agent", "{\\"alreadyShown\\":true}");',
    'user_pref("browser.ml.chat.enabled", false);',
  ];
  pushUserPrefs(lines, AUTOMATION_STEALTH_PREFS);
  if (p) {
    lines.push(`user_pref("frx.fingerprint.config.path", ${JSON.stringify(p.runtimeFingerprintPath)});`);
    const engineFingerprint = runtimeConfig.engineFingerprint || engineFingerprintFor(runtimeConfig.fingerprint);
    lines.push(`user_pref("frx.fingerprint.config.json", ${JSON.stringify(isNativeFingerprint(engineFingerprint) ? "" : JSON.stringify(engineFingerprint || {}))});`);
    lines.push(`user_pref("frx.proxy.config.path", ${JSON.stringify(p.runtimeProxyPath)});`);
    lines.push(`user_pref("frx.environment.id", ${JSON.stringify(env.id)});`);
    lines.push(`user_pref("frx.environment.name", ${JSON.stringify(envDisplayName(env))});`);
    lines.push(`user_pref("frx.process.label", ${JSON.stringify(port != null ? processSlotLabel(port) : processLabelFor(env))});`);
  }
  if (port != null) {
    lines.push(`user_pref("marionette.port", ${Number(port) | 0});`);
  }
  lines.push(...fingerprintUserPrefs(runtimeConfig.fingerprint || {}, env?.nativeRenderingManaged === true));
  lines.push(...proxyUserPrefs(runtimeConfig.proxy || {}, runtimeConfig.fingerprint || {}));
  return lines.join("\n") + "\n";
}

function managedBlockPattern() {
  const escape = s => s.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
  return new RegExp(`${escape(USERJS_BLOCK_START)}[\\s\\S]*?${escape(USERJS_BLOCK_END)}\\n?`, "g");
}

// 主浏览器 user.js：换成新的托管块，同名的手写 pref 行一并去掉（以托管块为准）。返回新文本，以及上一版
// 托管块写过、这一版不再写的 pref（如旧版本无条件写入的 network.proxy.type=0）：user.js 删行不会撤销
// prefs.js 里已保存的值，调用方要显式清掉，回到默认值。
export function mergeManagedUserJs(oldText, prefLines) {
  const names = userPrefNames(prefLines);
  const dropped = new Set();
  for (const match of oldText.matchAll(managedBlockPattern())) {
    for (const name of userPrefNames(String(match[0]).split(/\r?\n/))) {
      if (!names.has(name)) {
        dropped.add(name);
      }
    }
  }
  const kept = oldText
    .replace(managedBlockPattern(), "")
    .split(/\r?\n/)
    .filter(line => {
      const m = String(line).match(/user_pref\("([^"]+)"/);
      return !m || !names.has(m[1]);
    })
    .join("\n")
    .replace(/\s+$/g, "");
  const block = [USERJS_BLOCK_START, ...prefLines, USERJS_BLOCK_END].join("\n");
  return { text: (kept ? kept + "\n\n" : "") + block + "\n", dropped };
}

// 去掉主浏览器 user.js 的托管块，以及其余位置上同名的 pref 行。返回新文本和应清掉运行值的 pref
// （alwaysClear 加上托管块里出现过的全部 pref）。
export function stripManagedUserJs(oldText, alwaysClear = []) {
  const names = new Set(alwaysClear);
  for (const match of oldText.matchAll(managedBlockPattern())) {
    for (const name of userPrefNames(String(match[0]).split(/\r?\n/))) {
      names.add(name);
    }
  }
  const next = oldText
    .replace(managedBlockPattern(), "")
    .split(/\r?\n/)
    .filter(line => {
      const m = String(line).match(/user_pref\("([^"]+)"/);
      return !m || !names.has(m[1]);
    })
    .join("\n")
    .replace(/\s+$/g, "");
  return { text: next ? next + "\n" : "", names };
}
