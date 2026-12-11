/* dev/selftest-proxy-chain.mjs — 多跳链式代理（含第 2..N 跳隧道内 HTTPS TLS 代理）真实 TCP/TLS 端到端协议自测。 */
import assert from "node:assert/strict";
import crypto from "node:crypto";
import http from "node:http";
import net from "node:net";
import tls from "node:tls";

import {
  EnvironmentProxyChainRelay,
  encodeBasicProxyAuth,
  findDoubleCRLF,
} from "../modules/EnvironmentProxyChainRelay.sys.mjs";
import { EnvironmentProxyController } from "../modules/EnvironmentProxyRuntime.sys.mjs";

// ── 纯 Node crypto 生成带 SAN 的测试自签 X.509 v3 证书（无外部 openssl 依赖，跨平台确定可用） ──
function makeSelfSignedCert(cn, dnsNames) {
  const derLen = n =>
    n < 128 ? Buffer.from([n]) : n < 256 ? Buffer.from([0x81, n]) : Buffer.from([0x82, (n >> 8) & 0xff, n & 0xff]);
  const tlv = (tag, body) => Buffer.concat([Buffer.from([tag]), derLen(body.length), body]);
  const seq = (...items) => tlv(0x30, Buffer.concat(items));
  const set = (...items) => tlv(0x31, Buffer.concat(items));
  const oid = bytes => tlv(0x06, Buffer.from(bytes));
  const utf8 = s => tlv(0x0c, Buffer.from(s, "utf8"));
  const utctime = s => tlv(0x17, Buffer.from(s, "ascii"));
  const intBuf = b => tlv(0x02, b[0] & 0x80 ? Buffer.concat([Buffer.from([0]), b]) : b);
  const bitStr = b => tlv(0x03, Buffer.concat([Buffer.from([0]), b]));

  const { privateKey, publicKey } = crypto.generateKeyPairSync("ec", { namedCurve: "prime256v1" });
  const spki = publicKey.export({ type: "spki", format: "der" });
  const algEcdsaSha256 = seq(oid([0x2a, 0x86, 0x48, 0xce, 0x3d, 0x04, 0x03, 0x02]));
  const name = seq(set(seq(oid([0x55, 0x04, 0x03]), utf8(cn))));
  const validity = seq(utctime("250101000000Z"), utctime("350101000000Z"));
  const sanExt = seq(oid([0x55, 0x1d, 0x11]), tlv(0x04, seq(...dnsNames.map(d => tlv(0x82, Buffer.from(d, "ascii"))))));
  const bcExt = seq(
    oid([0x55, 0x1d, 0x13]),
    tlv(0x01, Buffer.from([0xff])),
    tlv(0x04, seq(tlv(0x01, Buffer.from([0xff]))))
  );
  const exts = tlv(0xa3, seq(bcExt, sanExt));
  const tbs = seq(
    tlv(0xa0, intBuf(Buffer.from([2]))),
    intBuf(crypto.randomBytes(12)),
    algEcdsaSha256,
    name,
    validity,
    name,
    spki,
    exts
  );
  const sig = crypto.sign("sha256", tbs, privateKey);
  const certDer = seq(tbs, algEcdsaSha256, bitStr(sig));
  const certPem =
    "-----BEGIN CERTIFICATE-----\n" +
    certDer.toString("base64").match(/.{1,64}/g).join("\n") +
    "\n-----END CERTIFICATE-----\n";
  return {
    key: privateKey.export({ type: "pkcs8", format: "pem" }),
    cert: certPem,
  };
}

function listenServer(server) {
  return new Promise((resolve, reject) => {
    server.once("error", reject);
    server.listen(0, "127.0.0.1", () => resolve(server.address().port));
  });
}

// ── Node Socket 包装为与 XpcomStreamConnection 完全相同的异步流契约 ──
class NodeStreamConnection {
  constructor(socket) {
    this.socket = socket;
    this._buffer = Buffer.alloc(0);
    this._ended = false;
    this._error = null;
    this._waiters = [];

    this._onData = chunk => {
      this._buffer = this._buffer.length === 0 ? chunk : Buffer.concat([this._buffer, chunk]);
      this._wake();
    };
    this._onEnd = () => {
      this._ended = true;
      this._wake();
    };
    this._onError = err => {
      this._error = err;
      this._wake();
    };

    socket.on("data", this._onData);
    socket.on("end", this._onEnd);
    socket.on("close", this._onEnd);
    socket.on("error", this._onError);
  }

  detach() {
    this.socket.off("data", this._onData);
    this.socket.off("end", this._onEnd);
    this.socket.off("close", this._onEnd);
    this.socket.off("error", this._onError);
    return this.drainLeftover();
  }

  _wake() {
    const waiters = this._waiters.splice(0);
    for (const w of waiters) {
      w();
    }
  }

  unshiftLeftover(bytes) {
    if (!bytes || bytes.length === 0) {
      return;
    }
    const b = Buffer.from(bytes);
    this._buffer = this._buffer.length === 0 ? b : Buffer.concat([b, this._buffer]);
  }

  drainLeftover() {
    const out = new Uint8Array(this._buffer);
    this._buffer = Buffer.alloc(0);
    return out;
  }

  async _waitChunk(timeoutMs) {
    if (this._error) {
      throw this._error;
    }
    if (this._ended) {
      throw new Error("stream_eof");
    }
    await new Promise((resolve, reject) => {
      const timer = setTimeout(() => {
        this.close();
        reject(new Error("handshake_read_timeout"));
      }, timeoutMs);
      this._waiters.push(() => {
        clearTimeout(timer);
        if (this._error) {
          reject(this._error);
        } else {
          resolve();
        }
      });
    });
  }

  async readExact(length, timeoutMs = 10000) {
    while (this._buffer.length < length) {
      await this._waitChunk(timeoutMs);
    }
    const out = new Uint8Array(this._buffer.subarray(0, length));
    this._buffer = this._buffer.subarray(length);
    return out;
  }

  async readUntilDoubleCRLF(maxBytes = 16384, timeoutMs = 10000) {
    while (true) {
      const idx = findDoubleCRLF(this._buffer);
      if (idx >= 0) {
        const end = idx + 4;
        const out = new Uint8Array(this._buffer.subarray(0, end));
        this._buffer = this._buffer.subarray(end);
        return out;
      }
      if (this._buffer.length > maxBytes) {
        this.close();
        throw new Error("http_connect_headers_too_large");
      }
      await this._waitChunk(timeoutMs);
    }
  }

  writeAll(bytes, timeoutMs = 10000) {
    return new Promise((resolve, reject) => {
      if (this._error) {
        reject(this._error);
        return;
      }
      const timer = setTimeout(() => {
        this.close();
        reject(new Error("handshake_write_timeout"));
      }, timeoutMs);
      this.socket.write(Buffer.from(bytes), err => {
        clearTimeout(timer);
        if (err) reject(err);
        else resolve();
      });
    });
  }

  close() {
    if (!this.socket.destroyed) {
      this.socket.destroy();
    }
  }
}

// ── 模拟 Gecko nsISocketTransportService（支持本地虚拟 .test 域名表、SOCKS5 前缀代理与严格 CA/SNI TLS 校验） ──
function createNodeGeckoAdapter({ hostMap, trustedCAs }) {
  async function dialRawTcp(host, port, timeoutMs) {
    const mappedHost = hostMap.get(host.toLowerCase()) || host;
    if (mappedHost.endsWith(".test")) {
      throw new Error(`unexpected_local_dns_resolution_for_${host}`);
    }
    return new Promise((resolve, reject) => {
      const sock = net.connect({ host: mappedHost, port });
      const timer = setTimeout(() => {
        sock.destroy();
        reject(new Error("tcp_connect_timeout"));
      }, timeoutMs);
      sock.once("connect", () => {
        clearTimeout(timer);
        resolve(sock);
      });
      sock.once("error", err => {
        clearTimeout(timer);
        reject(err);
      });
    });
  }

  async function dialSocks5WithAuth(proxyAuth, targetHost, targetPort, timeoutMs) {
    const rawSock = await dialRawTcp(proxyAuth.host, proxyAuth.port, timeoutMs);
    const conn = new NodeStreamConnection(rawSock);
    await conn.writeAll(Uint8Array.from([0x05, 0x01, 0x02]), timeoutMs);
    const m = await conn.readExact(2, timeoutMs);
    if (m[0] !== 0x05 || m[1] !== 0x02) {
      conn.close();
      throw new Error("proxy_socks5_method_failed");
    }
    const u = Buffer.from(proxyAuth.username, "utf8");
    const p = Buffer.from(proxyAuth.password, "utf8");
    await conn.writeAll(Buffer.concat([Buffer.from([0x01, u.length]), u, Buffer.from([p.length]), p]), timeoutMs);
    const a = await conn.readExact(2, timeoutMs);
    if (a[1] !== 0x00) {
      conn.close();
      throw new Error("proxy_socks5_auth_failed");
    }
    const d = Buffer.from(targetHost, "utf8");
    const req = Buffer.concat([
      Buffer.from([0x05, 0x01, 0x00, 0x03, d.length]),
      d,
      Buffer.from([(targetPort >> 8) & 0xff, targetPort & 0xff]),
    ]);
    await conn.writeAll(req, timeoutMs);
    const rep = await conn.readExact(4, timeoutMs);
    if (rep[1] !== 0x00) {
      conn.close();
      throw new Error(`proxy_socks5_connect_failed_0x${rep[1].toString(16)}`);
    }
    if (rep[3] === 0x01) await conn.readExact(6, timeoutMs);
    else if (rep[3] === 0x04) await conn.readExact(18, timeoutMs);
    else if (rep[3] === 0x03) {
      const bl = (await conn.readExact(1, timeoutMs))[0];
      await conn.readExact(bl + 2, timeoutMs);
    }
    // 取出握手阶段残留（如有）并还原干净底层 socket 给 TLS 升级或后续使用
    const leftover = conn.drainLeftover();
    rawSock.removeAllListeners("data");
    rawSock.removeAllListeners("end");
    rawSock.removeAllListeners("close");
    rawSock.removeAllListeners("error");
    if (leftover.length > 0) {
      rawSock.unshift(Buffer.from(leftover));
    }
    return rawSock;
  }

  return {
    listen(onConnection) {
      const srv = net.createServer(sock => {
        onConnection(new NodeStreamConnection(sock));
      });
      // 同步绑定不可用于 Node listen(0)，但此处在 async pre-listen 或 listen 包装里先拿到随机端口：
      // Node 的 server.listen(0, "127.0.0.1") 在同一事件循环立即分配 address() 不一定同步完成；
      // 我们在测试里用预绑定或同步 fd 技巧？Node net.Server._handle 可在 listen 前同步 bind，或者直接下面支持 async/sync。
      throw new Error("use createAsyncNodeGeckoAdapter");
    },
    dialRawTcp,
    dialSocks5WithAuth,
  };
}

// 支持同步返回 port 的预分配监听器池（模拟 XPCOM nsIServerSocket.init(-1, true, -1) 同步拿到 port 的行为）
async function createPreparedNodeAdapter({ hostMap, trustedCAs, poolSize = 6 }) {
  const base = createNodeGeckoAdapter({ hostMap, trustedCAs });
  const pool = [];
  for (let i = 0; i < poolSize; i++) {
    let handler = null;
    const srv = net.createServer(sock => {
      if (handler) handler(new NodeStreamConnection(sock));
      else sock.destroy();
    });
    const port = await listenServer(srv);
    pool.push({
      srv,
      port,
      setHandler(fn) {
        handler = fn;
      },
    });
  }

  return {
    listen(onConnection) {
      const slot = pool.shift();
      assert.ok(slot, "test listener pool exhausted");
      slot.setHandler(onConnection);
      return {
        port: slot.port,
        close() {
          slot.setHandler(null);
          slot.srv.close();
        },
      };
    },

    async connect({ host, port, tls: useTls = false, proxyAuth = null, connectTimeoutMs = 10000 }) {
      const rawSocket = proxyAuth
        ? await base.dialSocks5WithAuth(proxyAuth, host, port, connectTimeoutMs)
        : await base.dialRawTcp(host, port, connectTimeoutMs);

      if (!useTls) {
        return new NodeStreamConnection(rawSocket);
      }

      const tlsSocket = await new Promise((resolve, reject) => {
        const secure = tls.connect({
          socket: rawSocket,
          ca: trustedCAs,
          servername: host,
          rejectUnauthorized: true,
        });
        const timer = setTimeout(() => {
          secure.destroy();
          reject(new Error("tls_handshake_timeout"));
        }, connectTimeoutMs);
        secure.once("secureConnect", () => {
          clearTimeout(timer);
          resolve(secure);
        });
        secure.once("error", err => {
          clearTimeout(timer);
          rawSocket.destroy();
          reject(err);
        });
      });
      return new NodeStreamConnection(tlsSocket);
    },

    bridgeConnections(clientConn, upstreamConn, onClosed) {
      let closed = false;
      const done = () => {
        if (closed) return;
        closed = true;
        clientConn.close();
        upstreamConn.close();
        if (onClosed) onClosed();
      };
      const cLeft = clientConn.detach();
      const uLeft = upstreamConn.detach();
      if (cLeft.length) upstreamConn.socket.write(Buffer.from(cLeft));
      if (uLeft.length) clientConn.socket.write(Buffer.from(uLeft));
      clientConn.socket.pipe(upstreamConn.socket);
      upstreamConn.socket.pipe(clientConn.socket);
      clientConn.socket.once("close", done);
      upstreamConn.socket.once("close", done);
      clientConn.socket.once("error", done);
      upstreamConn.socket.once("error", done);
      return { close: done };
    },

    async closePool() {
      for (const slot of pool) {
        slot.srv.close();
      }
    },
  };
}

// ── 可控测试代理服务器 Fixture（SOCKS5 RFC1929 / SOCKS4a / HTTP CONNECT / HTTPS TLS CONNECT） ──
async function startSocks5Fixture({ validUsers, upstreamHostMap }) {
  const logs = [];
  const srv = net.createServer(async sock => {
    const conn = new NodeStreamConnection(sock);
    try {
      const h = await conn.readExact(2);
      assert.equal(h[0], 0x05);
      const methods = await conn.readExact(h[1]);
      const requireAuth = validUsers && validUsers.size > 0;
      if (requireAuth) {
        if (!methods.includes(0x02)) {
          await conn.writeAll(Uint8Array.from([0x05, 0xff]));
          conn.close();
          return;
        }
        await conn.writeAll(Uint8Array.from([0x05, 0x02]));
        const ah = await conn.readExact(2);
        const user = Buffer.from(await conn.readExact(ah[1])).toString("utf8");
        const plen = (await conn.readExact(1))[0];
        const pass = Buffer.from(await conn.readExact(plen)).toString("utf8");
        if (validUsers.get(user) !== pass) {
          logs.push({ authOk: false, user });
          await conn.writeAll(Uint8Array.from([0x01, 0x01]));
          conn.close();
          return;
        }
        await conn.writeAll(Uint8Array.from([0x01, 0x00]));
        const ch = await conn.readExact(4);
        let atypName = "other";
        let dstHost = "";
        if (ch[3] === 0x03) {
          atypName = "domain";
          const dl = (await conn.readExact(1))[0];
          dstHost = Buffer.from(await conn.readExact(dl)).toString("utf8");
        } else if (ch[3] === 0x01) {
          atypName = "ipv4";
          const ip = await conn.readExact(4);
          dstHost = `${ip[0]}.${ip[1]}.${ip[2]}.${ip[3]}`;
        }
        const pb = await conn.readExact(2);
        const dstPort = (pb[0] << 8) | pb[1];
        logs.push({ authOk: true, user, atyp: atypName, dstHost, dstPort });
        await dialAndPipeSocks(conn, sock, dstHost, dstPort, upstreamHostMap);
      } else {
        await conn.writeAll(Uint8Array.from([0x05, 0x00]));
        const ch = await conn.readExact(4);
        const dl = (await conn.readExact(1))[0];
        const dstHost = Buffer.from(await conn.readExact(dl)).toString("utf8");
        const pb = await conn.readExact(2);
        const dstPort = (pb[0] << 8) | pb[1];
        logs.push({ authOk: true, user: "", atyp: ch[3] === 0x03 ? "domain" : "other", dstHost, dstPort });
        await dialAndPipeSocks(conn, sock, dstHost, dstPort, upstreamHostMap);
      }
    } catch {
      conn.close();
    }
  });
  const port = await listenServer(srv);
  return { port, logs, close: () => srv.close() };
}

async function dialAndPipeSocks(conn, clientSock, dstHost, dstPort, upstreamHostMap) {
  const realHost = upstreamHostMap.get(dstHost.toLowerCase()) || dstHost;
  try {
    const out = await new Promise((resolve, reject) => {
      const s = net.connect({ host: realHost, port: dstPort }, () => resolve(s));
      s.once("error", reject);
    });
    await conn.writeAll(Uint8Array.from([0x05, 0x00, 0x00, 0x01, 127, 0, 0, 1, 0, 0]));
    const left = conn.detach();
    if (left.length) out.write(Buffer.from(left));
    clientSock.pipe(out);
    out.pipe(clientSock);
    clientSock.on("error", () => out.destroy());
    out.on("error", () => clientSock.destroy());
  } catch {
    await conn.writeAll(Uint8Array.from([0x05, 0x05, 0x00, 0x01, 0, 0, 0, 0, 0, 0])).catch(() => {});
    conn.close();
  }
}

async function startSocks4aFixture({ upstreamHostMap }) {
  const logs = [];
  const srv = net.createServer(async sock => {
    const conn = new NodeStreamConnection(sock);
    try {
      const head = await conn.readExact(8);
      assert.equal(head[0], 0x04);
      assert.equal(head[1], 0x01);
      const dstPort = (head[2] << 8) | head[3];
      const is4a = head[4] === 0 && head[5] === 0 && head[6] === 0 && head[7] !== 0;
      const readCString = async () => {
        const bytes = [];
        while (true) {
          const b = (await conn.readExact(1))[0];
          if (b === 0) break;
          bytes.push(b);
        }
        return Buffer.from(bytes).toString("utf8");
      };
      const user = await readCString();
      const dstHost = is4a ? await readCString() : `${head[4]}.${head[5]}.${head[6]}.${head[7]}`;
      logs.push({ is4a, user, dstHost, dstPort });
      const realHost = upstreamHostMap.get(dstHost.toLowerCase()) || dstHost;
      const out = await new Promise((resolve, reject) => {
        const s = net.connect({ host: realHost, port: dstPort }, () => resolve(s));
        s.once("error", reject);
      });
      await conn.writeAll(Uint8Array.from([0x00, 0x5a, 0, 0, 0, 0, 0, 0]));
      const left = conn.detach();
      if (left.length) out.write(Buffer.from(left));
      sock.pipe(out);
      out.pipe(sock);
    } catch {
      await conn.writeAll(Uint8Array.from([0x00, 0x5b, 0, 0, 0, 0, 0, 0])).catch(() => {});
      conn.close();
    }
  });
  const port = await listenServer(srv);
  return { port, logs, close: () => srv.close() };
}

async function startHttpConnectFixture({ tlsCreds = null, validUsers, upstreamHostMap }) {
  const logs = [];
  const onStream = async sock => {
    const sni = sock.servername || null;
    const conn = new NodeStreamConnection(sock);
    try {
      const hdrBytes = await conn.readUntilDoubleCRLF();
      const hdrText = Buffer.from(hdrBytes).toString("utf8");
      const lines = hdrText.split("\r\n");
      const m = lines[0].match(/^CONNECT\s+([^\s]+)\s+HTTP\/1\.[01]$/i);
      if (!m) {
        conn.close();
        return;
      }
      const authority = m[1];
      const colonIdx = authority.lastIndexOf(":");
      const dstHost = authority.slice(0, colonIdx).replace(/^\[|\]$/g, "");
      const dstPort = Number(authority.slice(colonIdx + 1));
      const authLine = lines.find(l => /^Proxy-Authorization:/i.test(l)) || "";
      const authVal = authLine.split(":", 2)[1]?.trim() || "";

      if (validUsers && validUsers.size > 0) {
        let matchedUser = null;
        for (const [u, p] of validUsers.entries()) {
          if (authVal === encodeBasicProxyAuth(u, p)) {
            matchedUser = u;
            break;
          }
        }
        if (!matchedUser) {
          logs.push({ authOk: false, sni, dstHost, dstPort });
          await conn.writeAll(Buffer.from("HTTP/1.1 407 Proxy Authentication Required\r\nProxy-Authenticate: Basic\r\n\r\n"));
          conn.close();
          return;
        }
        logs.push({ authOk: true, user: matchedUser, sni, dstHost, dstPort });
      } else {
        logs.push({ authOk: true, user: "", sni, dstHost, dstPort });
      }

      const realHost = upstreamHostMap.get(dstHost.toLowerCase()) || dstHost;
      const out = await new Promise((resolve, reject) => {
        const s = net.connect({ host: realHost, port: dstPort }, () => resolve(s));
        s.once("error", reject);
      });

      // 如果上游一连上立刻发首包（banner-first）或测试粘包回灌：等微拍看有没有首包一起合并进 200 响应同一 TCP 分片
      await conn.writeAll(Buffer.from("HTTP/1.1 200 Connection Established\r\n\r\n"));
      const left = conn.detach();
      if (left.length) out.write(Buffer.from(left));
      sock.pipe(out);
      out.pipe(sock);
      sock.on("error", () => out.destroy());
      out.on("error", () => sock.destroy());
    } catch {
      conn.close();
    }
  };

  const srv = tlsCreds ? tls.createServer(tlsCreds, onStream) : net.createServer(onStream);
  const port = await listenServer(srv);
  return { port, logs, close: () => srv.close() };
}

// ── 模拟浏览器通过本机 Relay (127.0.0.1:relayPort) 发起 HTTP 请求（目标地址以 SOCKS5 ATYP=0x03 域名发送） ──
async function browserFetchViaLocalSocks5(relayInfo, targetHost, targetPort, pathAndQuery, payloadBuffer = null) {
  const sock = await new Promise((resolve, reject) => {
    const s = net.connect({ host: relayInfo.host, port: relayInfo.port }, () => resolve(s));
    s.once("error", reject);
  });
  const conn = new NodeStreamConnection(sock);
  try {
    await conn.writeAll(Uint8Array.from([0x05, 0x01, 0x02]));
    const greet = await conn.readExact(2);
    if (greet[0] !== 0x05 || greet[1] !== 0x02) {
      throw new Error(`relay_greeting_failed_${greet[1]}`);
    }
    const u = Buffer.from(relayInfo.username, "utf8");
    const p = Buffer.from(relayInfo.password, "utf8");
    await conn.writeAll(Buffer.concat([Buffer.from([0x01, u.length]), u, Buffer.from([p.length]), p]));
    const auth = await conn.readExact(2);
    if (auth[1] !== 0x00) {
      throw new Error("relay_local_auth_rejected");
    }
    const d = Buffer.from(targetHost, "utf8");
    await conn.writeAll(
      Buffer.concat([
        Buffer.from([0x05, 0x01, 0x00, 0x03, d.length]),
        d,
        Buffer.from([(targetPort >> 8) & 0xff, targetPort & 0xff]),
      ])
    );
    const rep = await conn.readExact(4);
    if (rep[1] !== 0x00) {
      throw new Error(`relay_socks_connect_failed_0x${rep[1].toString(16)}`);
    }
    await conn.readExact(6); // IPv4 BND.ADDR + BND.PORT

    const method = payloadBuffer ? "POST" : "GET";
    const headers = [
      `${method} ${pathAndQuery} HTTP/1.1`,
      `Host: ${targetHost}:${targetPort}`,
      "Connection: close",
      ...(payloadBuffer ? [`Content-Length: ${payloadBuffer.length}`] : []),
      "",
      "",
    ].join("\r\n");
    await conn.writeAll(Buffer.from(headers, "utf8"));
    if (payloadBuffer) {
      await conn.writeAll(payloadBuffer);
    }

    const chunks = [Buffer.from(conn.detach())];
    await new Promise((resolve, reject) => {
      sock.on("data", c => chunks.push(c));
      sock.on("end", resolve);
      sock.on("close", resolve);
      sock.on("error", reject);
    });
    const rawResp = Buffer.concat(chunks);
    const sep = findDoubleCRLF(rawResp);
    assert.ok(sep > 0, "valid HTTP response from origin");
    return {
      statusLine: rawResp.subarray(0, sep).toString("utf8").split("\r\n")[0],
      body: rawResp.subarray(sep + 4),
    };
  } finally {
    conn.close();
  }
}

// ── 启动完整测试代理集群与目标源站 ──
let originHits = 0;
const originServer = http.createServer((req, res) => {
  originHits += 1;
  const chunks = [];
  req.on("data", c => chunks.push(c));
  req.on("end", () => {
    const body = Buffer.concat(chunks);
    if (req.url === "/echo-binary") {
      res.writeHead(200, { "Content-Type": "application/octet-stream", "Content-Length": body.length });
      res.end(body);
      return;
    }
    const digest = crypto.createHash("sha256").update(body).digest("hex");
    const jsonBuf = Buffer.from(JSON.stringify({ ok: true, host: req.headers.host, url: req.url, sha256: digest }), "utf8");
    res.writeHead(200, { "Content-Type": "application/json", "Content-Length": jsonBuf.length });
    res.end(jsonBuf);
  });
});
const originPort = await listenServer(originServer);

const hop1TlsCert = makeSelfSignedCert("hop1-tls.chain.test", ["hop1-tls.chain.test"]);
const hop2TlsCert = makeSelfSignedCert("hop2-tls.chain.test", ["hop2-tls.chain.test"]);
const untrustedCert = makeSelfSignedCert("hop2-tls.chain.test", ["hop2-tls.chain.test"]);

// 上游代理内部的远端 DNS 映射（注意：浏览器侧 adapter 的 hostMap 不含 target.frx-proxy.test，若本地误解析会直接抛错！）
const proxySideDns = new Map([
  ["hop1-tls.chain.test", "127.0.0.1"],
  ["hop2-tls.chain.test", "127.0.0.1"],
  ["wrong-host.chain.test", "127.0.0.1"],
  ["hop2-socks.chain.test", "127.0.0.1"],
  ["hop2-http.chain.test", "127.0.0.1"],
  ["hop3-socks.chain.test", "127.0.0.1"],
  ["target.frx-proxy.test", "127.0.0.1"],
]);

// 浏览器父进程侧仅允许解析第 1 跳域名（绝不允许本地解析第 2/3 跳或目标网站 target.frx-proxy.test！）
const browserEntryOnlyDns = new Map([
  ["hop1-socks.entry.test", "127.0.0.1"],
  ["hop1-http.entry.test", "127.0.0.1"],
  ["hop1-tls.chain.test", "127.0.0.1"],
  ["hop1-socks4.entry.test", "127.0.0.1"],
]);

const socksHop1 = await startSocks5Fixture({
  validUsers: new Map([
    ["u_hop1", "Pass_Hop1_Secret!"],
    ["envA_h1", "Pass_EnvA_1!"],
    ["envB_h1", "Pass_EnvB_1!"],
  ]),
  upstreamHostMap: proxySideDns,
});
const socksHop2 = await startSocks5Fixture({
  validUsers: new Map([
    ["u_hop2", "Pass_Hop2_Secret!"],
    ["envA_h2", "Pass_EnvA_2!"],
    ["envB_h2", "Pass_EnvB_2!"],
  ]),
  upstreamHostMap: proxySideDns,
});
const socksHop3 = await startSocks5Fixture({
  validUsers: new Map([["u_hop3", "Pass_Hop3_Secret!"]]),
  upstreamHostMap: proxySideDns,
});
const socks4Hop1 = await startSocks4aFixture({ upstreamHostMap: proxySideDns });
const httpHop1 = await startHttpConnectFixture({
  validUsers: new Map([["http_u1", "Pass_Http1_Secret!"]]),
  upstreamHostMap: proxySideDns,
});
const httpHop2 = await startHttpConnectFixture({
  validUsers: new Map([["http_u2", "Pass_Http2_Secret!"]]),
  upstreamHostMap: proxySideDns,
});
const httpsHop1 = await startHttpConnectFixture({
  tlsCreds: hop1TlsCert,
  validUsers: new Map([["tls_u1", "Pass_Tls1_Secret!"]]),
  upstreamHostMap: proxySideDns,
});
const httpsHop2 = await startHttpConnectFixture({
  tlsCreds: hop2TlsCert,
  validUsers: new Map([["tls_u2", "Pass_Tls2_Secret!"]]),
  upstreamHostMap: proxySideDns,
});
const httpsHop2Untrusted = await startHttpConnectFixture({
  tlsCreds: untrustedCert,
  validUsers: new Map([["tls_u2", "Pass_Tls2_Secret!"]]),
  upstreamHostMap: proxySideDns,
});

const trustedCAs = [hop1TlsCert.cert, hop2TlsCert.cert];
const allSecrets = [
  "Pass_Hop1_Secret!",
  "Pass_Hop2_Secret!",
  "Pass_Hop3_Secret!",
  "Pass_Http1_Secret!",
  "Pass_Http2_Secret!",
  "Pass_Tls1_Secret!",
  "Pass_Tls2_Secret!",
  "Pass_EnvA_1!",
  "Pass_EnvA_2!",
  "Pass_EnvB_1!",
  "Pass_EnvB_2!",
];

const adapter = await createPreparedNodeAdapter({
  hostMap: browserEntryOnlyDns,
  trustedCAs,
  poolSize: 16,
});

try {
  // ── 用例 1：2 跳 SOCKS5(auth) -> SOCKS5(auth) + 远端 DNS ATYP=0x03 保真 + 256 KiB 二进制流传输 ──
  {
    socksHop1.logs.length = 0;
    socksHop2.logs.length = 0;
    const relay = new EnvironmentProxyChainRelay({
      scopeId: "chain-s5-s5",
      adapter,
      hops: [
        { id: "h1", type: "socks5", host: "hop1-socks.entry.test", port: socksHop1.port, username: "u_hop1", password: "Pass_Hop1_Secret!" },
        { id: "h2", type: "socks5", host: "hop2-socks.chain.test", port: socksHop2.port, username: "u_hop2", password: "Pass_Hop2_Secret!" },
      ],
    });
    const entry = relay.start();
    try {
      const resp = await browserFetchViaLocalSocks5(entry, "target.frx-proxy.test", originPort, "/ip");
      const json = JSON.parse(resp.body.toString("utf8"));
      assert.equal(json.ok, true);
      assert.equal(json.host, `target.frx-proxy.test:${originPort}`);

      // 验证远端 DNS 逐跳隔离：第 1 跳只看到第 2 跳域名（ATYP=domain），第 2 跳才看到目标网站域名（ATYP=domain）
      assert.equal(socksHop1.logs.length, 1);
      assert.equal(socksHop1.logs[0].atyp, "domain");
      assert.equal(socksHop1.logs[0].dstHost, "hop2-socks.chain.test");
      assert.equal(socksHop2.logs.length, 1);
      assert.equal(socksHop2.logs[0].atyp, "domain");
      assert.equal(socksHop2.logs[0].dstHost, "target.frx-proxy.test");

      // 256 KiB 二进制回显完整性
      const bigPayload = crypto.randomBytes(256 * 1024);
      const bigResp = await browserFetchViaLocalSocks5(entry, "target.frx-proxy.test", originPort, "/echo-binary", bigPayload);
      assert.equal(Buffer.compare(bigResp.body, bigPayload), 0, "256 KiB binary stream matches byte-for-byte");
    } finally {
      relay.stop();
    }
  }

  // ── 用例 2：异构混合 HTTP(auth) -> SOCKS5(auth)、SOCKS5(auth) -> HTTP(auth) 与 SOCKS4a -> SOCKS5(auth) ──
  for (const hops of [
    [
      { id: "h1", type: "http", host: "hop1-http.entry.test", port: httpHop1.port, username: "http_u1", password: "Pass_Http1_Secret!" },
      { id: "h2", type: "socks5", host: "hop2-socks.chain.test", port: socksHop2.port, username: "u_hop2", password: "Pass_Hop2_Secret!" },
    ],
    [
      { id: "h1", type: "socks5", host: "hop1-socks.entry.test", port: socksHop1.port, username: "u_hop1", password: "Pass_Hop1_Secret!" },
      { id: "h2", type: "http", host: "hop2-http.chain.test", port: httpHop2.port, username: "http_u2", password: "Pass_Http2_Secret!" },
    ],
    [
      { id: "h1", type: "socks4", host: "hop1-socks4.entry.test", port: socks4Hop1.port, username: "s4user", password: "" },
      { id: "h2", type: "socks5", host: "hop2-socks.chain.test", port: socksHop2.port, username: "u_hop2", password: "Pass_Hop2_Secret!" },
    ],
  ]) {
    const relay = new EnvironmentProxyChainRelay({ scopeId: "chain-mixed", adapter, hops });
    const entry = relay.start();
    try {
      const resp = await browserFetchViaLocalSocks5(entry, "target.frx-proxy.test", originPort, "/mixed");
      assert.equal(JSON.parse(resp.body.toString("utf8")).ok, true);
    } finally {
      relay.stop();
    }
  }
  assert.equal(socks4Hop1.logs[0].is4a, true, "SOCKS4 hop uses SOCKS4a remote domain framing");
  assert.equal(socks4Hop1.logs[0].dstHost, "hop2-socks.chain.test");

  // ── 用例 3：第 2 跳为隧道内 TLS 加密的 HTTPS 代理（SOCKS5 -> HTTPS）与 3 跳双层嵌套 TLS（HTTPS -> HTTPS -> SOCKS5） ──
  {
    httpsHop1.logs.length = 0;
    httpsHop2.logs.length = 0;
    socksHop3.logs.length = 0;

    // 3a: SOCKS5(auth) -> HTTPS(TLS + auth)
    const relay2 = new EnvironmentProxyChainRelay({
      scopeId: "chain-s5-https",
      adapter,
      hops: [
        { id: "h1", type: "socks5", host: "hop1-socks.entry.test", port: socksHop1.port, username: "u_hop1", password: "Pass_Hop1_Secret!" },
        { id: "h2", type: "https", host: "hop2-tls.chain.test", port: httpsHop2.port, username: "tls_u2", password: "Pass_Tls2_Secret!" },
      ],
    });
    const entry2 = relay2.start();
    try {
      const resp = await browserFetchViaLocalSocks5(entry2, "target.frx-proxy.test", originPort, "/tls-in-tunnel-2hop");
      assert.equal(JSON.parse(resp.body.toString("utf8")).url, "/tls-in-tunnel-2hop");
      assert.equal(httpsHop2.logs.at(-1).sni, "hop2-tls.chain.test", "2nd hop HTTPS proxy received exact SNI inside tunnel");
      assert.equal(httpsHop2.logs.at(-1).user, "tls_u2");
      assert.equal(httpsHop2.logs.at(-1).dstHost, "target.frx-proxy.test");
    } finally {
      relay2.stop();
    }

    // 3b: HTTPS(TLS + auth) -> HTTPS(TLS + auth) -> SOCKS5(auth)（3 跳双层嵌套 TLS 隧道）
    const relay3 = new EnvironmentProxyChainRelay({
      scopeId: "chain-https-https-s5",
      adapter,
      hops: [
        { id: "h1", type: "https", host: "hop1-tls.chain.test", port: httpsHop1.port, username: "tls_u1", password: "Pass_Tls1_Secret!" },
        { id: "h2", type: "https", host: "hop2-tls.chain.test", port: httpsHop2.port, username: "tls_u2", password: "Pass_Tls2_Secret!" },
        { id: "h3", type: "socks5", host: "hop3-socks.chain.test", port: socksHop3.port, username: "u_hop3", password: "Pass_Hop3_Secret!" },
      ],
    });
    const entry3 = relay3.start();
    try {
      const resp = await browserFetchViaLocalSocks5(entry3, "target.frx-proxy.test", originPort, "/double-nested-tls-3hop");
      assert.equal(JSON.parse(resp.body.toString("utf8")).url, "/double-nested-tls-3hop");
      assert.equal(httpsHop1.logs.at(-1).sni, "hop1-tls.chain.test");
      assert.equal(httpsHop1.logs.at(-1).dstHost, "hop2-tls.chain.test");
      assert.equal(httpsHop2.logs.at(-1).sni, "hop2-tls.chain.test");
      assert.equal(httpsHop2.logs.at(-1).dstHost, "hop3-socks.chain.test");
      assert.equal(socksHop3.logs.at(-1).dstHost, "target.frx-proxy.test");
    } finally {
      relay3.stop();
    }
  }

  // ── 用例 4：第 2 跳 HTTPS 证书域名不匹配 / 不受信任 CA / 逐跳错密码 — 严格 Fail-Closed（源站命中 0 次）与精确跳点归因 ──
  {
    const hitsBefore = originHits;

    // 4a: 第 2 跳 HTTPS 证书域名不匹配（wrong-host.chain.test 连接只签发给 hop2-tls.chain.test 的端口）
    const badHostRelay = new EnvironmentProxyChainRelay({
      scopeId: "bad-tls-host",
      adapter,
      hops: [
        { id: "h1", type: "socks5", host: "hop1-socks.entry.test", port: socksHop1.port, username: "u_hop1", password: "Pass_Hop1_Secret!" },
        { id: "h2", type: "https", host: "wrong-host.chain.test", port: httpsHop2.port, username: "tls_u2", password: "Pass_Tls2_Secret!" },
      ],
    });
    const badHostEntry = badHostRelay.start();
    try {
      await assert.rejects(() => browserFetchViaLocalSocks5(badHostEntry, "target.frx-proxy.test", originPort, "/must-not-reach"));
      assert.equal(originHits, hitsBefore, "certificate hostname mismatch must fail closed with zero origin hits");
      assert.equal(badHostRelay.getDiagnostics().lastError.hopIndex, 1);
      assert.equal(badHostRelay.getDiagnostics().lastError.hopType, "https");
    } finally {
      badHostRelay.stop();
    }

    // 4b: 第 2 跳 HTTPS 证书根 CA 不受信任
    const untrustedRelay = new EnvironmentProxyChainRelay({
      scopeId: "untrusted-tls-ca",
      adapter,
      hops: [
        { id: "h1", type: "socks5", host: "hop1-socks.entry.test", port: socksHop1.port, username: "u_hop1", password: "Pass_Hop1_Secret!" },
        { id: "h2", type: "https", host: "hop2-tls.chain.test", port: httpsHop2Untrusted.port, username: "tls_u2", password: "Pass_Tls2_Secret!" },
      ],
    });
    const untrustedEntry = untrustedRelay.start();
    try {
      await assert.rejects(() => browserFetchViaLocalSocks5(untrustedEntry, "target.frx-proxy.test", originPort, "/must-not-reach"));
      assert.equal(originHits, hitsBefore, "untrusted CA on 2nd hop must fail closed");
      assert.equal(untrustedRelay.getDiagnostics().lastError.hopIndex, 1);
    } finally {
      untrustedRelay.stop();
    }

    // 4c: 在 SOCKS5 -> HTTPS 链中，第 1 跳密码错误：lastError 必须精确归因到 hopIndex=0 而非被第 2 跳掩盖
    const hop0AuthFailRelay = new EnvironmentProxyChainRelay({
      scopeId: "hop0-bad-pass",
      adapter,
      hops: [
        { id: "h1", type: "socks5", host: "hop1-socks.entry.test", port: socksHop1.port, username: "u_hop1", password: "WRONG_PASSWORD_1" },
        { id: "h2", type: "https", host: "hop2-tls.chain.test", port: httpsHop2.port, username: "tls_u2", password: "Pass_Tls2_Secret!" },
      ],
    });
    const hop0FailEntry = hop0AuthFailRelay.start();
    try {
      await assert.rejects(() => browserFetchViaLocalSocks5(hop0FailEntry, "target.frx-proxy.test", originPort, "/must-not-reach"));
      assert.equal(originHits, hitsBefore);
      assert.equal(hop0AuthFailRelay.getDiagnostics().lastError.hopIndex, 0, "root-cause error on hop 0 preserved");
      assert.equal(hop0AuthFailRelay.getDiagnostics().lastError.stage, "auth_rejected");
    } finally {
      hop0AuthFailRelay.stop();
    }

    // 4d: 第 2 跳 HTTPS 代理 407 密码错误：精确归因到 hopIndex=1, stage=auth_rejected
    const hop1AuthFailRelay = new EnvironmentProxyChainRelay({
      scopeId: "hop1-bad-pass",
      adapter,
      hops: [
        { id: "h1", type: "socks5", host: "hop1-socks.entry.test", port: socksHop1.port, username: "u_hop1", password: "Pass_Hop1_Secret!" },
        { id: "h2", type: "https", host: "hop2-tls.chain.test", port: httpsHop2.port, username: "tls_u2", password: "WRONG_PASSWORD_2" },
      ],
    });
    const hop1FailEntry = hop1AuthFailRelay.start();
    try {
      await assert.rejects(() => browserFetchViaLocalSocks5(hop1FailEntry, "target.frx-proxy.test", originPort, "/must-not-reach"));
      assert.equal(originHits, hitsBefore);
      assert.equal(hop1AuthFailRelay.getDiagnostics().lastError.hopIndex, 1);
      assert.equal(hop1AuthFailRelay.getDiagnostics().lastError.stage, "auth_rejected");
      const diagStr = JSON.stringify(hop1AuthFailRelay.getDiagnostics());
      for (const s of [...allSecrets, "WRONG_PASSWORD_1", "WRONG_PASSWORD_2"]) {
        assert.equal(diagStr.includes(s), false, "no password ever appears in diagnostics");
      }
    } finally {
      hop1AuthFailRelay.stop();
    }
  }

  // ── 用例 5：本机回环入口防盗用鉴权 & 前缀令牌目标锁定（防止越权连接其他主机） ──
  {
    const hitsBefore = originHits;
    const relay = new EnvironmentProxyChainRelay({
      scopeId: "local-security",
      adapter,
      hops: [
        { id: "h1", type: "socks5", host: "hop1-socks.entry.test", port: socksHop1.port, username: "u_hop1", password: "Pass_Hop1_Secret!" },
        { id: "h2", type: "https", host: "hop2-tls.chain.test", port: httpsHop2.port, username: "tls_u2", password: "Pass_Tls2_Secret!" },
      ],
    });
    const entry = relay.start();
    try {
      // 5a: 不带认证方法（仅 0x00）连接本机中继 -> 收到 0x05 0xff 拒绝
      const noAuthSock = await new Promise((res, rej) => {
        const s = net.connect({ host: "127.0.0.1", port: entry.port }, () => res(s));
        s.once("error", rej);
      });
      const noAuthConn = new NodeStreamConnection(noAuthSock);
      await noAuthConn.writeAll(Uint8Array.from([0x05, 0x01, 0x00]));
      const noAuthReply = await noAuthConn.readExact(2);
      assert.deepEqual([...noAuthReply], [0x05, 0xff]);
      noAuthConn.close();

      // 5b: 错本机令牌 -> 收到 0x01 0x01 拒绝
      await assert.rejects(
        () => browserFetchViaLocalSocks5({ ...entry, password: "forged_local_password" }, "target.frx-proxy.test", originPort, "/x"),
        /relay_local_auth_rejected/
      );

      // 5c: 即使拿到内部 prefixToken[1]，试图连接非锁定的 target.frx-proxy.test 也会被 0x02 ruleset 拒绝
      const internalPrefixToken = relay._prefixTokensByHopIndex.get(1);
      assert.ok(internalPrefixToken);
      await assert.rejects(
        () => browserFetchViaLocalSocks5({ ...entry, password: internalPrefixToken }, "target.frx-proxy.test", originPort, "/x"),
        /0x2/
      );
      assert.equal(originHits, hitsBefore);
    } finally {
      relay.stop();
    }
  }

  // ── 用例 6：双环境同上游不同凭据并发运行 — 凭据与会话严格隔离、零串号 ──
  {
    socksHop1.logs.length = 0;
    socksHop2.logs.length = 0;
    const makeEnvController = (envId, u1, p1, u2, p2) => {
      const fakeProxySvc = {
        filters: [],
        registerChannelFilter(f) { this.filters.push(f); },
        unregisterChannelFilter() { this.filters.length = 0; },
        newProxyInfoWithAuth(type, host, port, username, password, hdr, iso, flags, timeout, failover) {
          return { type, host, port, username, password, hdr, connectionIsolationKey: iso, flags, timeout, failover };
        },
      };
      const ctrl = new EnvironmentProxyController({
        proxyService: fakeProxySvc,
        getProfilePath: () => `/envs/${envId}/profile`,
        getEnv: name => (name === "MOZ_FRX_ENV_ID" ? envId : ""),
        getStringPref: (name, fb) => (name === "frx.proxy.config.path" ? `/envs/${envId}/profile/frx/proxy.json` : fb),
        createChainRelay: opts => new EnvironmentProxyChainRelay({ ...opts, adapter }),
        readJSON: async () => ({
          schemaVersion: 1,
          enabled: true,
          mode: "chain",
          chain: [
            { id: "h1", type: "socks5", host: "hop1-socks.entry.test", port: socksHop1.port, username: u1, password: p1 },
            { id: "h2", type: "socks5", host: "hop2-socks.chain.test", port: socksHop2.port, username: u2, password: p2 },
          ],
          fallback_on_failure: false,
        }),
      });
      return { ctrl, fakeProxySvc };
    };

    const envA = makeEnvController("env-A", "envA_h1", "Pass_EnvA_1!", "envA_h2", "Pass_EnvA_2!");
    const envB = makeEnvController("env-B", "envB_h1", "Pass_EnvB_1!", "envB_h2", "Pass_EnvB_2!");
    await Promise.all([envA.ctrl.init(), envB.ctrl.init()]);

    try {
      const getRelayInfo = async pkg =>
        new Promise(resolve => {
          pkg.fakeProxySvc.filters[0].applyFilter(
            { URI: { scheme: "https", asciiHost: "target.frx-proxy.test", port: originPort } },
            null,
            { onProxyFilterResult: resolve }
          );
        });

      const infoA = await getRelayInfo(envA);
      const infoB = await getRelayInfo(envB);
      assert.notEqual(infoA.port, infoB.port, "each environment runs its own isolated loopback relay");
      assert.notEqual(infoA.password, infoB.password);
      assert.equal(infoA.connectionIsolationKey, "frx:env-A:chain");
      assert.equal(infoB.connectionIsolationKey, "frx:env-B:chain");

      const tasks = [];
      for (let i = 0; i < 6; i++) {
        tasks.push(browserFetchViaLocalSocks5(infoA, "target.frx-proxy.test", originPort, `/a-${i}`));
        tasks.push(browserFetchViaLocalSocks5(infoB, "target.frx-proxy.test", originPort, `/b-${i}`));
      }
      const results = await Promise.all(tasks);
      assert.equal(results.length, 12);
      assert.equal(socksHop1.logs.filter(l => l.user === "envA_h1").length, 6);
      assert.equal(socksHop1.logs.filter(l => l.user === "envB_h1").length, 6);
      assert.equal(socksHop2.logs.filter(l => l.user === "envA_h2").length, 6);
      assert.equal(socksHop2.logs.filter(l => l.user === "envB_h2").length, 6);
    } finally {
      envA.ctrl.shutdown();
      envB.ctrl.shutdown();
    }
  }
} finally {
  await adapter.closePool();
  socksHop1.close();
  socksHop2.close();
  socksHop3.close();
  socks4Hop1.close();
  httpHop1.close();
  httpHop2.close();
  httpsHop1.close();
  httpsHop2.close();
  httpsHop2Untrusted.close();
  originServer.close();
}

console.log("Multi-hop chained proxy (SOCKS5/HTTP/SOCKS4a/tunnel-nested HTTPS TLS, cert validation, anti-hijack, multi-env isolation) selftest: OK");
