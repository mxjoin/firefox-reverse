/* EnvironmentProxyChainRelay.sys.mjs — 父进程内建多跳链式代理本机回环中继。
 *
 * 设计要点（见 docs/proxy-auth-and-chain.md 第 5 节）：
 * 1. 仅在活跃代理跳数 >= 2 时启动，绑定 127.0.0.1:<随机端口>（loopbackOnly=true）。
 * 2. 每次启动在内存中生成一次性 128-bit 随机 SOCKS5 账密（以及为第 2..N 跳中的 HTTPS 节点生成目标锁定的
 *    前缀令牌），常数时间鉴权，防止本机其他进程盗用代理链，且绝不落盘或写入环境变量。
 * 3. 第 1..N 跳全部支持 socks5 / http / https / socks4(4a)；第 2..N 跳为 https 时通过前缀回环合成直接复用
 *    Gecko C++ NSS ("ssl" socket transport) 完成隧道内 TLS 握手、SNI 与当前 profile cert9.db 证书校验。
 * 4. 握手完成后交由 C++ nsIAsyncStreamCopier2 在 Socket Transport 线程双向转发数据流。 */

import { cancelTimeout, nowISO, randHex, safe, scheduleTimeout } from "./EnvironmentCommon.sys.mjs";
import { normalizeProxyHost } from "./EnvironmentPrefs.sys.mjs";

const UTF8_ENCODER = new TextEncoder();
const UTF8_DECODER = new TextDecoder("utf-8", { fatal: false });
const BASE64_ALPHABET = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
const MAX_HTTP_CONNECT_HEADER_BYTES = 16384;
const COPIER_CHUNK_SIZE = 32768;

export function encodeBase64Bytes(bytes) {
  let out = "";
  const len = bytes.length;
  for (let i = 0; i < len; i += 3) {
    const b0 = bytes[i];
    const b1 = i + 1 < len ? bytes[i + 1] : 0;
    const b2 = i + 2 < len ? bytes[i + 2] : 0;
    const triple = (b0 << 16) | (b1 << 8) | b2;
    out += BASE64_ALPHABET[(triple >> 18) & 0x3f];
    out += BASE64_ALPHABET[(triple >> 12) & 0x3f];
    out += i + 1 < len ? BASE64_ALPHABET[(triple >> 6) & 0x3f] : "=";
    out += i + 2 < len ? BASE64_ALPHABET[triple & 0x3f] : "=";
  }
  return out;
}

export function encodeBasicProxyAuth(username, password) {
  const raw = UTF8_ENCODER.encode(`${String(username ?? "")}:${String(password ?? "")}`);
  return `Basic ${encodeBase64Bytes(raw)}`;
}

export function constantTimeEqualBytes(a, b) {
  const left = a instanceof Uint8Array ? a : UTF8_ENCODER.encode(String(a ?? ""));
  const right = b instanceof Uint8Array ? b : UTF8_ENCODER.encode(String(b ?? ""));
  const maxLen = Math.max(left.length, right.length);
  let diff = left.length ^ right.length;
  for (let i = 0; i < maxLen; i++) {
    diff |= (left[i] || 0) ^ (right[i] || 0);
  }
  return diff === 0;
}

function concatBytes(chunks, totalLength) {
  const out = new Uint8Array(totalLength);
  let offset = 0;
  for (const chunk of chunks) {
    out.set(chunk, offset);
    offset += chunk.length;
  }
  return out;
}

export function parseIpv4Bytes(rawHost) {
  const host = normalizeProxyHost(rawHost);
  const parts = host.split(".");
  if (parts.length !== 4) {
    return null;
  }
  const out = new Uint8Array(4);
  for (let i = 0; i < 4; i++) {
    const part = parts[i];
    if (!/^\d{1,3}$/.test(part) || (part.length > 1 && part.startsWith("0"))) {
      return null;
    }
    const n = Number(part);
    if (n < 0 || n > 255) {
      return null;
    }
    out[i] = n;
  }
  return out;
}

export function parseIpv6Bytes(rawHost) {
  const host = normalizeProxyHost(rawHost);
  if (!host.includes(":")) {
    return null;
  }
  let working = host;
  let ipv4Tail = null;
  const lastColon = working.lastIndexOf(":");
  if (lastColon >= 0 && working.slice(lastColon + 1).includes(".")) {
    ipv4Tail = parseIpv4Bytes(working.slice(lastColon + 1));
    if (!ipv4Tail) {
      return null;
    }
    const hi = ((ipv4Tail[0] << 8) | ipv4Tail[1]).toString(16);
    const lo = ((ipv4Tail[2] << 8) | ipv4Tail[3]).toString(16);
    working = `${working.slice(0, lastColon)}:${hi}:${lo}`;
  }

  const doubleParts = working.split("::");
  if (doubleParts.length > 2) {
    return null;
  }
  const parseSide = side => {
    if (!side) {
      return [];
    }
    const groups = side.split(":");
    const nums = [];
    for (const g of groups) {
      if (!/^[0-9a-fA-F]{1,4}$/.test(g)) {
        return null;
      }
      nums.push(Number.parseInt(g, 16));
    }
    return nums;
  };

  const head = parseSide(doubleParts[0]);
  if (!head) {
    return null;
  }
  let groups;
  if (doubleParts.length === 2) {
    const tail = parseSide(doubleParts[1]);
    if (!tail || head.length + tail.length > 7) {
      return null;
    }
    const zeros = new Array(8 - head.length - tail.length).fill(0);
    groups = [...head, ...zeros, ...tail];
  } else {
    if (head.length !== 8) {
      return null;
    }
    groups = head;
  }

  const out = new Uint8Array(16);
  for (let i = 0; i < 8; i++) {
    out[i * 2] = (groups[i] >> 8) & 0xff;
    out[i * 2 + 1] = groups[i] & 0xff;
  }
  return out;
}

function formatIpv6Bytes(bytes) {
  const groups = [];
  for (let i = 0; i < 16; i += 2) {
    groups.push(((bytes[i] << 8) | bytes[i + 1]).toString(16));
  }
  return groups.join(":");
}

export function classifyHostAddress(rawHost) {
  const host = normalizeProxyHost(rawHost);
  const ipv4 = parseIpv4Bytes(host);
  if (ipv4) {
    return { kind: "ipv4", host, bytes: ipv4 };
  }
  const ipv6 = parseIpv6Bytes(host);
  if (ipv6) {
    return { kind: "ipv6", host, bytes: ipv6 };
  }
  return { kind: "domain", host, bytes: null };
}

export class ProxyHopError extends Error {
  constructor(hopIndex, hop, stage, reason, socksReply = 0x01) {
    const endpoint = hop ? `${hop.host}:${hop.port}` : "unknown";
    super(`chain hop[${hopIndex}] (${hop?.type || "unknown"} ${endpoint}) failed at ${stage}: ${reason}`);
    this.name = "ProxyHopError";
    this.hopIndex = hopIndex;
    this.hopId = hop?.id || `hop-${hopIndex + 1}`;
    this.hopType = hop?.type || "unknown";
    this.endpoint = endpoint;
    this.stage = stage;
    this.reason = reason;
    this.socksReply = socksReply;
  }
}

function isWouldBlockError(err) {
  if (!err) {
    return false;
  }
  if (typeof Cr !== "undefined" && err.result === Cr.NS_BASE_STREAM_WOULD_BLOCK) {
    return true;
  }
  const text = String(err.name || err.message || err);
  return text.includes("NS_BASE_STREAM_WOULD_BLOCK");
}

function createDeadlineTimer(ms, onExpire) {
  if (!ms || ms <= 0) {
    return { cancel() {} };
  }
  const id = scheduleTimeout(onExpire, ms);
  return {
    cancel() {
      cancelTimeout(id);
    },
  };
}

class XpcomStreamConnection {
  constructor(transport, rawInput, rawOutput, binaryInput, thread) {
    this._transport = transport;
    this._rawInput = rawInput;
    this._rawOutput = rawOutput;
    this._binaryInput = binaryInput;
    this._thread = thread;
    this._buffer = new Uint8Array(0);
    this._closed = false;
  }

  get transport() {
    return this._transport;
  }

  get rawInput() {
    return this._rawInput;
  }

  get rawOutput() {
    return this._rawOutput;
  }

  unshiftLeftover(bytes) {
    if (!bytes || bytes.length === 0) {
      return;
    }
    if (this._buffer.length === 0) {
      this._buffer = bytes instanceof Uint8Array ? bytes : new Uint8Array(bytes);
      return;
    }
    this._buffer = concatBytes([bytes, this._buffer], bytes.length + this._buffer.length);
  }

  drainLeftover() {
    const out = this._buffer;
    this._buffer = new Uint8Array(0);
    return out;
  }

  _consumeFromBuffer(count) {
    const out = this._buffer.subarray(0, count);
    const copy = new Uint8Array(out.length);
    copy.set(out);
    this._buffer = this._buffer.subarray(count);
    return copy;
  }

  _pullAvailableOnce() {
    let avail = 0;
    try {
      avail = this._rawInput.available();
    } catch (err) {
      if (isWouldBlockError(err)) {
        return "would_block";
      }
      throw err;
    }
    if (avail <= 0) {
      return "none";
    }
    const arr = this._binaryInput.readByteArray(avail);
    const chunk = new Uint8Array(arr);
    if (this._buffer.length === 0) {
      this._buffer = chunk;
    } else {
      this._buffer = concatBytes([this._buffer, chunk], this._buffer.length + chunk.length);
    }
    return "data";
  }

  _waitReadable(timeoutMs) {
    return new Promise((resolve, reject) => {
      if (this._closed) {
        reject(new Error("stream_closed"));
        return;
      }
      let settled = false;
      const timer = createDeadlineTimer(timeoutMs, () => {
        if (settled) {
          return;
        }
        settled = true;
        this.close();
        reject(new Error("handshake_read_timeout"));
      });
      try {
        this._rawInput.asyncWait(
          {
            onInputStreamReady: () => {
              if (settled) {
                return;
              }
              settled = true;
              timer.cancel();
              try {
                const state = this._pullAvailableOnce();
                if (state === "none") {
                  reject(new Error("stream_eof"));
                  return;
                }
                resolve();
              } catch (err) {
                reject(err);
              }
            },
          },
          0,
          0,
          this._thread
        );
      } catch (err) {
        settled = true;
        timer.cancel();
        reject(err);
      }
    });
  }

  async readExact(length, timeoutMs = 15000) {
    if (length <= 0) {
      return new Uint8Array(0);
    }
    const deadline = Date.now() + Math.max(100, timeoutMs);
    while (this._buffer.length < length) {
      const state = this._pullAvailableOnce();
      if (state === "data" && this._buffer.length >= length) {
        break;
      }
      const remaining = deadline - Date.now();
      if (remaining <= 0) {
        this.close();
        throw new Error("handshake_read_timeout");
      }
      await this._waitReadable(remaining);
    }
    return this._consumeFromBuffer(length);
  }

  async readUntilDoubleCRLF(maxBytes = MAX_HTTP_CONNECT_HEADER_BYTES, timeoutMs = 15000) {
    const deadline = Date.now() + Math.max(100, timeoutMs);
    while (true) {
      const idx = findDoubleCRLF(this._buffer);
      if (idx >= 0) {
        const headerEnd = idx + 4;
        const headerBytes = this._buffer.subarray(0, headerEnd);
        const copy = new Uint8Array(headerBytes.length);
        copy.set(headerBytes);
        this._buffer = this._buffer.subarray(headerEnd);
        return copy;
      }
      if (this._buffer.length > maxBytes) {
        this.close();
        throw new Error("http_connect_headers_too_large");
      }
      const state = this._pullAvailableOnce();
      if (state === "data") {
        continue;
      }
      const remaining = deadline - Date.now();
      if (remaining <= 0) {
        this.close();
        throw new Error("handshake_read_timeout");
      }
      await this._waitReadable(remaining);
    }
  }

  async writeAll(bytes, timeoutMs = 15000) {
    const data = bytes instanceof Uint8Array ? bytes : new Uint8Array(bytes);
    if (data.length === 0) {
      return;
    }
    const deadline = Date.now() + Math.max(100, timeoutMs);
    let offset = 0;
    while (offset < data.length) {
      if (this._closed) {
        throw new Error("stream_closed");
      }
      const slice = data.subarray(offset, Math.min(data.length, offset + 16384));
      let binaryStr = "";
      for (let i = 0; i < slice.length; i++) {
        binaryStr += String.fromCharCode(slice[i]);
      }
      try {
        const written = this._rawOutput.write(binaryStr, binaryStr.length);
        if (written > 0) {
          offset += written;
          continue;
        }
      } catch (err) {
        if (!isWouldBlockError(err)) {
          throw err;
        }
      }
      const remaining = deadline - Date.now();
      if (remaining <= 0) {
        this.close();
        throw new Error("handshake_write_timeout");
      }
      await new Promise((resolve, reject) => {
        let settled = false;
        const timer = createDeadlineTimer(remaining, () => {
          if (settled) {
            return;
          }
          settled = true;
          this.close();
          reject(new Error("handshake_write_timeout"));
        });
        try {
          this._rawOutput.asyncWait(
            {
              onOutputStreamReady: () => {
                if (settled) {
                  return;
                }
                settled = true;
                timer.cancel();
                resolve();
              },
            },
            0,
            0,
            this._thread
          );
        } catch (err) {
          settled = true;
          timer.cancel();
          reject(err);
        }
      });
    }
  }

  close() {
    if (this._closed) {
      return;
    }
    this._closed = true;
    safe(() => this._rawInput.asyncWait(null, 0, 0, null));
    safe(() => this._rawOutput.asyncWait(null, 0, 0, null));
    safe(() => this._rawInput.close());
    safe(() => this._rawOutput.close());
    safe(() => {
      const abortCode = typeof Cr !== "undefined" ? Cr.NS_BINDING_ABORTED : 0x804b0002;
      this._transport.close(abortCode);
    });
  }
}

export function findDoubleCRLF(buf) {
  for (let i = 0; i + 3 < buf.length; i++) {
    if (buf[i] === 0x0d && buf[i + 1] === 0x0a && buf[i + 2] === 0x0d && buf[i + 3] === 0x0a) {
      return i;
    }
  }
  return -1;
}

export function createXpcomSocketAdapter() {
  const sts = Cc["@mozilla.org/network/socket-transport-service;1"].getService(Ci.nsISocketTransportService);
  const proxyService = Cc["@mozilla.org/network/protocol-proxy-service;1"].getService(Ci.nsIProtocolProxyService);
  const socketEventTarget = safe(() => sts.QueryInterface(Ci.nsIEventTarget), null) || Services.tm.currentThread;

  function wrapTransport(transport) {
    const rawInput = transport.openInputStream(0, 0, 0).QueryInterface(Ci.nsIAsyncInputStream);
    const rawOutput = transport.openOutputStream(0, 0, 0).QueryInterface(Ci.nsIAsyncOutputStream);
    const binaryInput = Cc["@mozilla.org/binaryinputstream;1"].createInstance(Ci.nsIBinaryInputStream);
    binaryInput.setInputStream(rawInput);
    return new XpcomStreamConnection(transport, rawInput, rawOutput, binaryInput, Services.tm.currentThread);
  }

  return {
    listen(onConnection) {
      const serverSocket = Cc["@mozilla.org/network/server-socket;1"].createInstance(Ci.nsIServerSocket);
      serverSocket.init(-1, true, -1);
      serverSocket.asyncListen({
        onSocketAccepted(_serv, clientTransport) {
          let conn;
          try {
            conn = wrapTransport(clientTransport);
          } catch {
            safe(() => clientTransport.close(Cr.NS_BINDING_ABORTED));
            return;
          }
          onConnection(conn);
        },
        onStopListening() {},
      });
      return {
        port: serverSocket.port,
        close() {
          safe(() => serverSocket.close());
        },
      };
    },

    async connect({ host, port, tls = false, proxyAuth = null, connectTimeoutMs = 15000, handshakeTimeoutMs = 15000 }) {
      let proxyInfo = null;
      if (proxyAuth) {
        proxyInfo = proxyService.newProxyInfoWithAuth(
          "socks",
          proxyAuth.host,
          proxyAuth.port,
          proxyAuth.username,
          proxyAuth.password,
          "",
          proxyAuth.isolationKey || "",
          Ci.nsIProxyInfo.TRANSPARENT_PROXY_RESOLVES_HOST,
          proxyAuth.timeoutSec || 30,
          null
        );
      }
      const socketTypes = tls ? ["ssl"] : [];
      const transport = sts.createTransport(socketTypes, host, port, proxyInfo, null);
      safe(() => transport.setTimeout(Ci.nsISocketTransport.TIMEOUT_CONNECT, Math.max(1, Math.ceil(connectTimeoutMs / 1000))));
      safe(() => transport.setTimeout(Ci.nsISocketTransport.TIMEOUT_READ_WRITE, Math.max(30, Math.ceil((connectTimeoutMs + handshakeTimeoutMs) / 1000) * 4)));
      return wrapTransport(transport);
    },

    bridgeConnections(clientConn, upstreamConn, onClosed) {
      let finished = false;
      const cleanup = () => {
        if (finished) {
          return;
        }
        finished = true;
        clientConn.close();
        upstreamConn.close();
        if (typeof onClosed === "function") {
          onClosed();
        }
      };

      const startCopier = (src, dst) => {
        const copier = Cc["@mozilla.org/network/async-stream-copier;1"].createInstance(Ci.nsIAsyncStreamCopier2);
        copier.init(src, dst, socketEventTarget, COPIER_CHUNK_SIZE, true, true);
        copier.asyncCopy(
          {
            onStartRequest() {},
            onStopRequest() {
              cleanup();
            },
          },
          null
        );
        return copier;
      };

      try {
        startCopier(clientConn.rawInput, upstreamConn.rawOutput);
        startCopier(upstreamConn.rawInput, clientConn.rawOutput);
      } catch {
        cleanup();
      }
      return { close: cleanup };
    },
  };
}

export class EnvironmentProxyChainRelay {
  constructor({
    hops = [],
    chainOptions = {},
    scopeId = "environment",
    adapter = null,
  } = {}) {
    if (!Array.isArray(hops) || hops.length < 2) {
      throw new Error("EnvironmentProxyChainRelay requires at least 2 active hops");
    }
    this._hops = hops.map((hop, idx) => ({
      id: hop.id || `hop-${idx + 1}`,
      name: hop.name || "",
      type: hop.type,
      host: normalizeProxyHost(hop.host),
      port: Number(hop.port),
      username: hop.username == null ? "" : String(hop.username),
      password: hop.password == null ? "" : String(hop.password),
      remote_dns: hop.remote_dns !== false,
    }));
    this._connectTimeoutMs = Math.max(1000, Number(chainOptions.connect_timeout_ms) || 15000);
    this._handshakeTimeoutMs = Math.max(1000, Number(chainOptions.handshake_timeout_ms) || 15000);
    this._scopeId = String(scopeId || "environment");
    this._isolationKey = `frx:${this._scopeId}:chain`;
    this._adapter = adapter || createXpcomSocketAdapter();

    this._server = null;
    this._port = 0;
    this._stopped = false;
    this._relayUser = "";
    this._relayUserBytes = new Uint8Array(0);
    this._fullChainPass = "";
    this._fullChainPassBytes = new Uint8Array(0);
    this._prefixTokensByHopIndex = new Map();
    this._prefixRoutes = [];
    this._activeHandles = new Set();
    this._lastSuccessAt = null;
    this._lastError = null;
    this._recentSubHopError = null;
  }

  get port() {
    return this._port;
  }

  get relayUsername() {
    return this._relayUser;
  }

  get relayPassword() {
    return this._fullChainPass;
  }

  get isolationKey() {
    return this._isolationKey;
  }

  get isListening() {
    return Boolean(this._server) && !this._stopped && this._port > 0;
  }

  start() {
    if (this.isListening) {
      return {
        host: "127.0.0.1",
        port: this._port,
        username: this._relayUser,
        password: this._fullChainPass,
        isolationKey: this._isolationKey,
      };
    }
    this._stopped = false;
    this._relayUser = `frx_${randHex(16)}`;
    this._relayUserBytes = UTF8_ENCODER.encode(this._relayUser);
    this._fullChainPass = randHex(16);
    this._fullChainPassBytes = UTF8_ENCODER.encode(this._fullChainPass);
    this._prefixTokensByHopIndex.clear();
    this._prefixRoutes = [];

    for (let i = 1; i < this._hops.length; i++) {
      if (this._hops[i].type === "https") {
        const token = randHex(16);
        this._prefixTokensByHopIndex.set(i, token);
        this._prefixRoutes.push({
          depth: i,
          allowedHost: this._hops[i].host,
          allowedPort: this._hops[i].port,
          tokenBytes: UTF8_ENCODER.encode(token),
        });
      }
    }

    this._server = this._adapter.listen(conn => {
      void this._handleClientSession(conn);
    });
    this._port = this._server.port;
    return {
      host: "127.0.0.1",
      port: this._port,
      username: this._relayUser,
      password: this._fullChainPass,
      isolationKey: this._isolationKey,
    };
  }

  stop() {
    this._stopped = true;
    if (this._server) {
      safe(() => this._server.close());
      this._server = null;
    }
    this._port = 0;
    for (const handle of this._activeHandles) {
      safe(() => handle.close());
    }
    this._activeHandles.clear();
    // 擦除内存一次性令牌
    this._relayUser = "";
    this._relayUserBytes = new Uint8Array(0);
    this._fullChainPass = "";
    this._fullChainPassBytes = new Uint8Array(0);
    this._prefixTokensByHopIndex.clear();
    this._prefixRoutes = [];
  }

  getDiagnostics() {
    return {
      listening: this.isListening,
      hopCount: this._hops.length,
      hops: this._hops.map((hop, index) => ({
        index,
        id: hop.id,
        type: hop.type,
        endpoint: `${hop.host}:${hop.port}`,
        authConfigured: Boolean(hop.username),
      })),
      lastSuccessAt: this._lastSuccessAt,
      lastError: this._lastError ? { ...this._lastError } : null,
    };
  }

  _recordHopError(err) {
    const entry = err instanceof ProxyHopError
      ? {
          at: nowISO(),
          hopIndex: err.hopIndex,
          hopId: err.hopId,
          hopType: err.hopType,
          endpoint: err.endpoint,
          stage: err.stage,
          reason: err.reason,
        }
      : {
          at: nowISO(),
          hopIndex: -1,
          hopId: "relay",
          hopType: "relay",
          endpoint: "127.0.0.1",
          stage: "relay",
          reason: String(err?.message || err || "unknown_error").slice(0, 120),
        };
    this._lastError = entry;
  }

  _authenticateLocalToken(userBytes, passBytes) {
    const userOk = constantTimeEqualBytes(userBytes, this._relayUserBytes);
    let matchedRoute = null;
    if (constantTimeEqualBytes(passBytes, this._fullChainPassBytes) && userOk) {
      matchedRoute = { kind: "full", depth: this._hops.length };
    }
    for (const route of this._prefixRoutes) {
      const tokenOk = constantTimeEqualBytes(passBytes, route.tokenBytes);
      if (userOk && tokenOk && !matchedRoute) {
        matchedRoute = {
          kind: "prefix",
          depth: route.depth,
          allowedHost: route.allowedHost,
          allowedPort: route.allowedPort,
        };
      }
    }
    return matchedRoute;
  }

  async _handleClientSession(clientConn) {
    if (this._stopped) {
      clientConn.close();
      return;
    }
    this._activeHandles.add(clientConn);
    let upstreamConn = null;
    try {
      const greetHead = await clientConn.readExact(2, this._handshakeTimeoutMs);
      if (greetHead[0] !== 0x05 || greetHead[1] < 1) {
        clientConn.close();
        return;
      }
      const methods = await clientConn.readExact(greetHead[1], this._handshakeTimeoutMs);
      let supportsUserPass = false;
      for (let i = 0; i < methods.length; i++) {
        if (methods[i] === 0x02) {
          supportsUserPass = true;
        }
      }
      if (!supportsUserPass) {
        await safe(() => clientConn.writeAll(Uint8Array.from([0x05, 0xff]), 2000));
        this._lastError = {
          at: nowISO(),
          hopIndex: -1,
          hopId: "local-ingress",
          hopType: "socks5",
          endpoint: "127.0.0.1",
          stage: "local_auth",
          reason: "client_missing_rfc1929_auth_method",
        };
        clientConn.close();
        return;
      }
      await clientConn.writeAll(Uint8Array.from([0x05, 0x02]), this._handshakeTimeoutMs);

      const authHead = await clientConn.readExact(2, this._handshakeTimeoutMs);
      if (authHead[0] !== 0x01 || authHead[1] < 1) {
        await safe(() => clientConn.writeAll(Uint8Array.from([0x01, 0x01]), 2000));
        clientConn.close();
        return;
      }
      const userBytes = await clientConn.readExact(authHead[1], this._handshakeTimeoutMs);
      const plenArr = await clientConn.readExact(1, this._handshakeTimeoutMs);
      const passBytes = plenArr[0] > 0 ? await clientConn.readExact(plenArr[0], this._handshakeTimeoutMs) : new Uint8Array(0);
      const route = this._authenticateLocalToken(userBytes, passBytes);
      if (!route) {
        await safe(() => clientConn.writeAll(Uint8Array.from([0x01, 0x01]), 2000));
        this._lastError = {
          at: nowISO(),
          hopIndex: -1,
          hopId: "local-ingress",
          hopType: "socks5",
          endpoint: "127.0.0.1",
          stage: "local_auth",
          reason: "unauthorized_local_client_rejected",
        };
        clientConn.close();
        return;
      }
      await clientConn.writeAll(Uint8Array.from([0x01, 0x00]), this._handshakeTimeoutMs);

      const cmdHead = await clientConn.readExact(4, this._handshakeTimeoutMs);
      if (cmdHead[0] !== 0x05) {
        clientConn.close();
        return;
      }
      if (cmdHead[1] !== 0x01) {
        await safe(() => clientConn.writeAll(Uint8Array.from([0x05, 0x07, 0x00, 0x01, 0, 0, 0, 0, 0, 0]), 2000));
        clientConn.close();
        return;
      }

      const atyp = cmdHead[3];
      let targetHost = "";
      if (atyp === 0x01) {
        const ip4 = await clientConn.readExact(4, this._handshakeTimeoutMs);
        targetHost = `${ip4[0]}.${ip4[1]}.${ip4[2]}.${ip4[3]}`;
      } else if (atyp === 0x03) {
        const dlen = (await clientConn.readExact(1, this._handshakeTimeoutMs))[0];
        if (dlen < 1) {
          await safe(() => clientConn.writeAll(Uint8Array.from([0x05, 0x01, 0x00, 0x01, 0, 0, 0, 0, 0, 0]), 2000));
          clientConn.close();
          return;
        }
        const domainBytes = await clientConn.readExact(dlen, this._handshakeTimeoutMs);
        targetHost = UTF8_DECODER.decode(domainBytes);
      } else if (atyp === 0x04) {
        const ip6 = await clientConn.readExact(16, this._handshakeTimeoutMs);
        targetHost = formatIpv6Bytes(ip6);
      } else {
        await safe(() => clientConn.writeAll(Uint8Array.from([0x05, 0x08, 0x00, 0x01, 0, 0, 0, 0, 0, 0]), 2000));
        clientConn.close();
        return;
      }
      const portBytes = await clientConn.readExact(2, this._handshakeTimeoutMs);
      const targetPort = (portBytes[0] << 8) | portBytes[1];
      if (!targetHost || targetPort <= 0) {
        await safe(() => clientConn.writeAll(Uint8Array.from([0x05, 0x01, 0x00, 0x01, 0, 0, 0, 0, 0, 0]), 2000));
        clientConn.close();
        return;
      }

      if (route.kind === "prefix") {
        if (
          normalizeProxyHost(targetHost).toLowerCase() !== route.allowedHost.toLowerCase() ||
          targetPort !== route.allowedPort
        ) {
          await safe(() => clientConn.writeAll(Uint8Array.from([0x05, 0x02, 0x00, 0x01, 0, 0, 0, 0, 0, 0]), 2000));
          clientConn.close();
          return;
        }
      }

      try {
        upstreamConn = await this.establishTunnel(route.depth, targetHost, targetPort);
      } catch (err) {
        if (route.kind === "prefix" && err instanceof ProxyHopError) {
          this._recentSubHopError = { at: Date.now(), error: err };
        }
        this._recordHopError(err);
        const replyCode = err instanceof ProxyHopError ? err.socksReply : 0x01;
        await safe(() => clientConn.writeAll(Uint8Array.from([0x05, replyCode, 0x00, 0x01, 0, 0, 0, 0, 0, 0]), 2000));
        clientConn.close();
        return;
      }

      this._activeHandles.add(upstreamConn);
      await clientConn.writeAll(Uint8Array.from([0x05, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0]), this._handshakeTimeoutMs);

      const upstreamLeftover = upstreamConn.drainLeftover();
      if (upstreamLeftover.length > 0) {
        await clientConn.writeAll(upstreamLeftover, this._handshakeTimeoutMs);
      }
      const clientLeftover = clientConn.drainLeftover();
      if (clientLeftover.length > 0) {
        await upstreamConn.writeAll(clientLeftover, this._handshakeTimeoutMs);
      }

      if (route.kind === "full") {
        this._lastSuccessAt = nowISO();
      }

      const bridgeHandle = this._adapter.bridgeConnections(clientConn, upstreamConn, () => {
        this._activeHandles.delete(clientConn);
        this._activeHandles.delete(upstreamConn);
        this._activeHandles.delete(bridgeHandle);
      });
      this._activeHandles.add(bridgeHandle);
    } catch {
      if (upstreamConn) {
        upstreamConn.close();
        this._activeHandles.delete(upstreamConn);
      }
      clientConn.close();
      this._activeHandles.delete(clientConn);
    }
  }

  async establishTunnel(depth, targetHost, targetPort) {
    if (depth < 1 || depth > this._hops.length) {
      throw new Error(`invalid tunnel depth: ${depth}`);
    }
    let lastHttpsIndex = -1;
    for (let i = depth - 1; i >= 0; i--) {
      if (this._hops[i].type === "https") {
        lastHttpsIndex = i;
        break;
      }
    }

    let conn = null;
    try {
      if (lastHttpsIndex === -1) {
        const entry = this._hops[0];
        try {
          conn = await this._adapter.connect({
            host: entry.host,
            port: entry.port,
            tls: false,
            proxyAuth: null,
            connectTimeoutMs: this._connectTimeoutMs,
            handshakeTimeoutMs: this._handshakeTimeoutMs,
          });
        } catch (err) {
          throw new ProxyHopError(0, entry, "connect", sanitizeErrorReason(err), 0x05);
        }
        for (let i = 0; i < depth; i++) {
          const next = i + 1 < depth ? this._hops[i + 1] : { host: targetHost, port: targetPort };
          await this._negotiateHop(conn, this._hops[i], i, next.host, next.port);
        }
        return conn;
      }

      if (lastHttpsIndex === 0) {
        const entry = this._hops[0];
        try {
          conn = await this._adapter.connect({
            host: entry.host,
            port: entry.port,
            tls: true,
            proxyAuth: null,
            connectTimeoutMs: this._connectTimeoutMs,
            handshakeTimeoutMs: this._handshakeTimeoutMs,
          });
        } catch (err) {
          throw new ProxyHopError(0, entry, "tls_connect", sanitizeErrorReason(err), 0x05);
        }
        const firstTarget = 1 < depth ? this._hops[1] : { host: targetHost, port: targetPort };
        await this._negotiateHttpConnect(conn, entry, 0, firstTarget.host, firstTarget.port);
        for (let i = 1; i < depth; i++) {
          const next = i + 1 < depth ? this._hops[i + 1] : { host: targetHost, port: targetPort };
          await this._negotiateHop(conn, this._hops[i], i, next.host, next.port);
        }
        return conn;
      }

      // lastHttpsIndex >= 1：第 2..N 跳中的 HTTPS 加密代理，通过前缀令牌让 Gecko C++ NSS 在前序隧道之上完成 TLS 握手与证书校验
      const httpsHop = this._hops[lastHttpsIndex];
      const prefixToken = this._prefixTokensByHopIndex.get(lastHttpsIndex);
      if (!prefixToken || !this.isListening) {
        throw new ProxyHopError(lastHttpsIndex, httpsHop, "prefix_setup", "relay_not_ready", 0x01);
      }
      const attemptStartedAt = Date.now();
      try {
        conn = await this._adapter.connect({
          host: httpsHop.host,
          port: httpsHop.port,
          tls: true,
          proxyAuth: {
            host: "127.0.0.1",
            port: this._port,
            username: this._relayUser,
            password: prefixToken,
            isolationKey: `${this._isolationKey}:prefix:${lastHttpsIndex}`,
            timeoutSec: Math.max(5, Math.ceil(((this._connectTimeoutMs + this._handshakeTimeoutMs) * (lastHttpsIndex + 1)) / 1000)),
          },
          connectTimeoutMs: this._connectTimeoutMs * (lastHttpsIndex + 1),
          handshakeTimeoutMs: this._handshakeTimeoutMs,
        });
        const nextAfterHttps = lastHttpsIndex + 1 < depth
          ? this._hops[lastHttpsIndex + 1]
          : { host: targetHost, port: targetPort };
        await this._negotiateHttpConnect(conn, httpsHop, lastHttpsIndex, nextAfterHttps.host, nextAfterHttps.port);
      } catch (err) {
        if (
          this._recentSubHopError &&
          this._recentSubHopError.at >= attemptStartedAt &&
          this._recentSubHopError.error.hopIndex < lastHttpsIndex
        ) {
          const subErr = this._recentSubHopError.error;
          this._recentSubHopError = null;
          throw subErr;
        }
        if (err instanceof ProxyHopError) {
          throw err;
        }
        throw new ProxyHopError(lastHttpsIndex, httpsHop, "tls_or_connect", sanitizeErrorReason(err), 0x05);
      }

      for (let i = lastHttpsIndex + 1; i < depth; i++) {
        const next = i + 1 < depth ? this._hops[i + 1] : { host: targetHost, port: targetPort };
        await this._negotiateHop(conn, this._hops[i], i, next.host, next.port);
      }
      return conn;
    } catch (err) {
      if (conn) {
        conn.close();
      }
      throw err;
    }
  }

  async _negotiateHop(conn, hop, hopIndex, nextHost, nextPort) {
    if (hop.type === "socks5") {
      return this._negotiateSocks5(conn, hop, hopIndex, nextHost, nextPort);
    }
    if (hop.type === "socks4") {
      return this._negotiateSocks4a(conn, hop, hopIndex, nextHost, nextPort);
    }
    if (hop.type === "http" || hop.type === "https") {
      return this._negotiateHttpConnect(conn, hop, hopIndex, nextHost, nextPort);
    }
    throw new ProxyHopError(hopIndex, hop, "config", `unsupported_hop_type_${hop.type}`, 0x01);
  }

  async _negotiateSocks5(conn, hop, hopIndex, nextHost, nextPort) {
    const hasAuth = hop.username.length > 0;
    const greeting = hasAuth ? Uint8Array.from([0x05, 0x02, 0x00, 0x02]) : Uint8Array.from([0x05, 0x01, 0x00]);
    try {
      await conn.writeAll(greeting, this._handshakeTimeoutMs);
    } catch (err) {
      throw new ProxyHopError(hopIndex, hop, "connect", sanitizeErrorReason(err), 0x05);
    }

    let methodReply;
    try {
      methodReply = await conn.readExact(2, this._handshakeTimeoutMs);
    } catch (err) {
      throw new ProxyHopError(hopIndex, hop, "greeting", sanitizeErrorReason(err), 0x05);
    }
    if (methodReply[0] !== 0x05) {
      throw new ProxyHopError(hopIndex, hop, "greeting", `unexpected_socks_version_${methodReply[0]}`, 0x01);
    }
    const chosenMethod = methodReply[1];
    if (chosenMethod === 0x02) {
      if (!hasAuth) {
        throw new ProxyHopError(hopIndex, hop, "auth_negotiation", "socks5_auth_required_but_unconfigured", 0x02);
      }
      const uBytes = UTF8_ENCODER.encode(hop.username);
      const pBytes = UTF8_ENCODER.encode(hop.password);
      if (uBytes.length < 1 || uBytes.length > 255 || pBytes.length > 255) {
        throw new ProxyHopError(hopIndex, hop, "auth_negotiation", "socks5_credentials_length_invalid", 0x01);
      }
      const authPacket = new Uint8Array(3 + uBytes.length + pBytes.length);
      authPacket[0] = 0x01;
      authPacket[1] = uBytes.length;
      authPacket.set(uBytes, 2);
      authPacket[2 + uBytes.length] = pBytes.length;
      authPacket.set(pBytes, 3 + uBytes.length);
      try {
        await conn.writeAll(authPacket, this._handshakeTimeoutMs);
        const authReply = await conn.readExact(2, this._handshakeTimeoutMs);
        if ((authReply[0] !== 0x01 && authReply[0] !== 0x05) || authReply[1] !== 0x00) {
          throw new ProxyHopError(hopIndex, hop, "auth_rejected", "socks5_credentials_rejected", 0x02);
        }
      } catch (err) {
        if (err instanceof ProxyHopError) {
          throw err;
        }
        throw new ProxyHopError(hopIndex, hop, "auth_rejected", sanitizeErrorReason(err), 0x02);
      }
    } else if (chosenMethod !== 0x00) {
      throw new ProxyHopError(hopIndex, hop, "auth_negotiation", `socks5_method_rejected_0x${chosenMethod.toString(16)}`, 0x02);
    }

    const classified = classifyHostAddress(nextHost);
    let addrPart;
    if (classified.kind === "ipv4") {
      addrPart = new Uint8Array(5);
      addrPart[0] = 0x01;
      addrPart.set(classified.bytes, 1);
    } else if (classified.kind === "ipv6") {
      addrPart = new Uint8Array(17);
      addrPart[0] = 0x04;
      addrPart.set(classified.bytes, 1);
    } else {
      const domainBytes = UTF8_ENCODER.encode(classified.host);
      if (domainBytes.length < 1 || domainBytes.length > 255) {
        throw new ProxyHopError(hopIndex, hop, "connect_cmd", "invalid_target_domain_length", 0x04);
      }
      addrPart = new Uint8Array(2 + domainBytes.length);
      addrPart[0] = 0x03;
      addrPart[1] = domainBytes.length;
      addrPart.set(domainBytes, 2);
    }

    const req = new Uint8Array(3 + addrPart.length + 2);
    req[0] = 0x05;
    req[1] = 0x01;
    req[2] = 0x00;
    req.set(addrPart, 3);
    req[req.length - 2] = (nextPort >> 8) & 0xff;
    req[req.length - 1] = nextPort & 0xff;

    let cmdReply;
    try {
      await conn.writeAll(req, this._handshakeTimeoutMs);
      cmdReply = await conn.readExact(4, this._handshakeTimeoutMs);
    } catch (err) {
      throw new ProxyHopError(hopIndex, hop, "connect_cmd", sanitizeErrorReason(err), 0x04);
    }
    if (cmdReply[0] !== 0x05) {
      throw new ProxyHopError(hopIndex, hop, "connect_cmd", `unexpected_reply_version_${cmdReply[0]}`, 0x01);
    }
    if (cmdReply[1] !== 0x00) {
      const code = cmdReply[1];
      throw new ProxyHopError(hopIndex, hop, "connect_cmd", `socks5_connect_reply_0x${code.toString(16)}`, code <= 0x08 ? code : 0x01);
    }

    const bndAtyp = cmdReply[3];
    try {
      if (bndAtyp === 0x01) {
        await conn.readExact(6, this._handshakeTimeoutMs);
      } else if (bndAtyp === 0x04) {
        await conn.readExact(18, this._handshakeTimeoutMs);
      } else if (bndAtyp === 0x03) {
        const bLen = (await conn.readExact(1, this._handshakeTimeoutMs))[0];
        await conn.readExact(bLen + 2, this._handshakeTimeoutMs);
      } else {
        throw new ProxyHopError(hopIndex, hop, "connect_cmd", `invalid_bnd_atyp_${bndAtyp}`, 0x01);
      }
    } catch (err) {
      if (err instanceof ProxyHopError) {
        throw err;
      }
      throw new ProxyHopError(hopIndex, hop, "connect_cmd", sanitizeErrorReason(err), 0x01);
    }
  }

  async _negotiateSocks4a(conn, hop, hopIndex, nextHost, nextPort) {
    const classified = classifyHostAddress(nextHost);
    if (classified.kind === "ipv6") {
      throw new ProxyHopError(hopIndex, hop, "connect_cmd", "socks4_does_not_support_ipv6", 0x08);
    }
    const userBytes = UTF8_ENCODER.encode(hop.username);
    let packet;
    if (classified.kind === "ipv4") {
      packet = new Uint8Array(8 + userBytes.length + 1);
      packet[0] = 0x04;
      packet[1] = 0x01;
      packet[2] = (nextPort >> 8) & 0xff;
      packet[3] = nextPort & 0xff;
      packet.set(classified.bytes, 4);
      packet.set(userBytes, 8);
      packet[8 + userBytes.length] = 0x00;
    } else {
      const domainBytes = UTF8_ENCODER.encode(classified.host);
      packet = new Uint8Array(8 + userBytes.length + 1 + domainBytes.length + 1);
      packet[0] = 0x04;
      packet[1] = 0x01;
      packet[2] = (nextPort >> 8) & 0xff;
      packet[3] = nextPort & 0xff;
      packet[4] = 0x00;
      packet[5] = 0x00;
      packet[6] = 0x00;
      packet[7] = 0x01;
      packet.set(userBytes, 8);
      packet[8 + userBytes.length] = 0x00;
      packet.set(domainBytes, 9 + userBytes.length);
      packet[packet.length - 1] = 0x00;
    }

    let reply;
    try {
      await conn.writeAll(packet, this._handshakeTimeoutMs);
      reply = await conn.readExact(8, this._handshakeTimeoutMs);
    } catch (err) {
      throw new ProxyHopError(hopIndex, hop, "connect_cmd", sanitizeErrorReason(err), 0x05);
    }
    if ((reply[0] !== 0x00 && reply[0] !== 0x04) || reply[1] !== 0x5a) {
      throw new ProxyHopError(hopIndex, hop, "connect_cmd", `socks4_reply_0x${reply[1].toString(16)}`, 0x05);
    }
  }

  async _negotiateHttpConnect(conn, hop, hopIndex, nextHost, nextPort) {
    const cleanHost = normalizeProxyHost(nextHost);
    const authority = cleanHost.includes(":") ? `[${cleanHost}]:${nextPort}` : `${cleanHost}:${nextPort}`;
    const lines = [
      `CONNECT ${authority} HTTP/1.1`,
      `Host: ${authority}`,
      "Proxy-Connection: keep-alive",
    ];
    if (hop.username.length > 0) {
      lines.push(`Proxy-Authorization: ${encodeBasicProxyAuth(hop.username, hop.password)}`);
    }
    const requestBytes = UTF8_ENCODER.encode(lines.join("\r\n") + "\r\n\r\n");

    let headerBytes;
    try {
      await conn.writeAll(requestBytes, this._handshakeTimeoutMs);
      headerBytes = await conn.readUntilDoubleCRLF(MAX_HTTP_CONNECT_HEADER_BYTES, this._handshakeTimeoutMs);
    } catch (err) {
      const stage = hop.type === "https" ? "tls_or_connect" : "connect_cmd";
      throw new ProxyHopError(hopIndex, hop, stage, sanitizeErrorReason(err), 0x05);
    }

    const headerText = UTF8_DECODER.decode(headerBytes);
    const firstLine = headerText.split("\r\n", 1)[0] || "";
    const m = firstLine.match(/^HTTP\/1\.[01]\s+(\d{3})(?:\s|$)/i);
    const status = m ? Number(m[1]) : 0;
    if (status === 200) {
      return;
    }
    if (status === 407) {
      throw new ProxyHopError(hopIndex, hop, "auth_rejected", "proxy_auth_rejected_407", 0x02);
    }
    throw new ProxyHopError(hopIndex, hop, "connect_cmd", `http_connect_status_${status || "invalid"}`, 0x04);
  }
}

function sanitizeErrorReason(err) {
  const raw = String(err?.name && err.name !== "Error" ? `${err.name}:${err.message || ""}` : err?.message || err || "unknown");
  return raw.replace(/[\r\n\t]+/g, " ").trim().slice(0, 120) || "unknown";
}
