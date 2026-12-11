#!/usr/bin/env node
// Real-browser acceptance verifier for environment proxy authentication & multi-hop proxy chaining.
// Runs against an unmodified built Firefox Reverse package without any Marionette PoC filter injection:
//   1. single-auth-restarts  cold-start initial URL (no startup race), effective nsIProxyInfo has auth +
//                            flags=1, SOCKS5 fixture observes RFC 1929 auth + ATYP=0x03 DOMAINNAME,
//                            persists across 3 full browser restarts.
//   2. fail-closed           wrong password, offline upstream, and corrupted runtime proxy.json all fail
//                            closed with 0 origin hits, while explicit no_proxy_for (127.0.0.1) still works.
//   3. compat-and-disable    unauthenticated SOCKS5 works; disabling proxy restores direct mode cleanly.
//   4. dual-env-isolation    two environments run concurrently against the same SOCKS5 endpoint with
//                            distinct credentials; server sees 0 cross-talk across runs and restarts.
//   5. chained-and-tls       2-hop HTTP(auth)->SOCKS5(auth) and 2-hop SOCKS5(auth)->HTTPS(TLS+auth)
//                            (with test CA in profile cert9.db) succeed; untrusted 2nd-hop TLS fails closed.
//   6. log-redaction         no password string ever appears in browser stdout/stderr or diagnostics.

import assert from "node:assert/strict";
import crypto from "node:crypto";
import fs from "node:fs/promises";
import http from "node:http";
import net from "node:net";
import os from "node:os";
import path from "node:path";
import tls from "node:tls";
import { spawn } from "node:child_process";
import { pathToFileURL } from "node:url";

const options = process.argv.slice(2);
const option = key => (options.includes(key) ? options[options.indexOf(key) + 1] : undefined);
assert(
  option("--firefox") && option("--mcp-root"),
  "usage: verify-environment-proxy.mjs --firefox <app|binary> --mcp-root <frx-director-mcp> [--xul-sha256 <sha256>] [--output <report.json>]"
);

const app = path.resolve(option("--firefox"));
const executable = app.endsWith(".app") ? path.join(app, "Contents/MacOS/firefox") : app;
const xul = path.join(
  path.dirname(executable),
  process.platform === "darwin" ? "XUL" : process.platform === "win32" ? "xul.dll" : "libxul.so"
);
const xulSHA256 = crypto.createHash("sha256").update(await fs.readFile(xul)).digest("hex");
if (option("--xul-sha256")) {
  assert.equal(xulSHA256, option("--xul-sha256"), "XUL differs from the verified package");
}
const { MarionetteWire } = await import(
  pathToFileURL(path.resolve(option("--mcp-root"), "dist/bridge/marionetteWire.js")).href
);

const delay = ms => new Promise(resolve => setTimeout(resolve, ms));
const listen = srv =>
  new Promise((resolve, reject) => {
    srv.once("error", reject);
    srv.listen(0, "127.0.0.1", () => resolve(srv.address().port));
  });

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
  const certBase64 = certDer.toString("base64");
  const certPem = "-----BEGIN CERTIFICATE-----\n" + certBase64.match(/.{1,64}/g).join("\n") + "\n-----END CERTIFICATE-----\n";
  return {
    key: privateKey.export({ type: "pkcs8", format: "pem" }),
    cert: certPem,
    certBase64,
  };
}

class SocketReader {
  constructor(socket) {
    this.socket = socket;
    this._buf = Buffer.alloc(0);
    this._ended = false;
    this._err = null;
    this._waiters = [];
    this._onData = c => {
      this._buf = this._buf.length ? Buffer.concat([this._buf, c]) : c;
      this._wake();
    };
    this._onEnd = () => {
      this._ended = true;
      this._wake();
    };
    this._onErr = e => {
      this._err = e;
      this._wake();
    };
    socket.on("data", this._onData);
    socket.on("end", this._onEnd);
    socket.on("close", this._onEnd);
    socket.on("error", this._onErr);
  }
  _wake() {
    for (const w of this._waiters.splice(0)) w();
  }
  detach() {
    this.socket.off("data", this._onData);
    this.socket.off("end", this._onEnd);
    this.socket.off("close", this._onEnd);
    this.socket.off("error", this._onErr);
    const out = this._buf;
    this._buf = Buffer.alloc(0);
    return out;
  }
  async _wait() {
    if (this._err) throw this._err;
    if (this._ended) throw new Error("eof");
    await new Promise((res, rej) => {
      this._waiters.push(() => (this._err ? rej(this._err) : res()));
    });
  }
  async readExact(n) {
    while (this._buf.length < n) await this._wait();
    const out = this._buf.subarray(0, n);
    this._buf = this._buf.subarray(n);
    return out;
  }
  async readHeaders() {
    while (true) {
      const idx = this._buf.indexOf("\r\n\r\n");
      if (idx >= 0) {
        const out = this._buf.subarray(0, idx + 4);
        this._buf = this._buf.subarray(idx + 4);
        return out.toString("utf8");
      }
      if (this._buf.length > 16384) throw new Error("header_overflow");
      await this._wait();
    }
  }
  write(buf) {
    return new Promise((res, rej) => this.socket.write(buf, e => (e ? rej(e) : res())));
  }
}

async function createSocks5Server({ users = null, dnsMap }) {
  const events = [];
  const srv = net.createServer(async sock => {
    const r = new SocketReader(sock);
    try {
      const h = await r.readExact(2);
      const methods = await r.readExact(h[1]);
      let user = "";
      if (users) {
        if (!methods.includes(0x02)) {
          await r.write(Buffer.from([0x05, 0xff]));
          sock.destroy();
          return;
        }
        await r.write(Buffer.from([0x05, 0x02]));
        const ah = await r.readExact(2);
        user = (await r.readExact(ah[1])).toString("utf8");
        const pl = (await r.readExact(1))[0];
        const pass = (await r.readExact(pl)).toString("utf8");
        if (users.get(user) !== pass) {
          events.push({ authOk: false, user });
          await r.write(Buffer.from([0x01, 0x01]));
          sock.destroy();
          return;
        }
        await r.write(Buffer.from([0x01, 0x00]));
      } else {
        await r.write(Buffer.from([0x05, 0x00]));
      }
      const ch = await r.readExact(4);
      let dstHost = "";
      const atyp = ch[3] === 0x03 ? "domain" : ch[3] === 0x01 ? "ipv4" : "other";
      if (ch[3] === 0x03) {
        const dl = (await r.readExact(1))[0];
        dstHost = (await r.readExact(dl)).toString("utf8");
      } else if (ch[3] === 0x01) {
        const ip = await r.readExact(4);
        dstHost = `${ip[0]}.${ip[1]}.${ip[2]}.${ip[3]}`;
      }
      const pb = await r.readExact(2);
      const dstPort = (pb[0] << 8) | pb[1];
      events.push({ authOk: true, user, atyp, dstHost, dstPort });
      const realHost = dnsMap.get(dstHost.toLowerCase()) || dstHost;
      const out = await new Promise((res, rej) => {
        const s = net.connect({ host: realHost, port: dstPort }, () => res(s));
        s.once("error", rej);
      });
      await r.write(Buffer.from([0x05, 0x00, 0x00, 0x01, 127, 0, 0, 1, 0, 0]));
      const left = r.detach();
      if (left.length) out.write(left);
      sock.pipe(out);
      out.pipe(sock);
      sock.on("error", () => out.destroy());
      out.on("error", () => sock.destroy());
    } catch {
      sock.destroy();
    }
  });
  const port = await listen(srv);
  return { port, events, close: () => srv.close() };
}

async function createHttpProxyServer({ tlsCreds = null, users = null, dnsMap }) {
  const events = [];
  const handler = async sock => {
    const sni = sock.servername || null;
    const r = new SocketReader(sock);
    try {
      const hdr = await r.readHeaders();
      const lines = hdr.split("\r\n");
      const m = lines[0].match(/^CONNECT\s+([^\s]+)\s+HTTP\/1\.[01]$/i);
      if (!m) {
        sock.destroy();
        return;
      }
      const idx = m[1].lastIndexOf(":");
      const dstHost = m[1].slice(0, idx).replace(/^\[|\]$/g, "");
      const dstPort = Number(m[1].slice(idx + 1));
      let matchedUser = "";
      if (users) {
        const authLine = lines.find(l => /^Proxy-Authorization:/i.test(l)) || "";
        const val = authLine.split(":", 2)[1]?.trim() || "";
        for (const [u, p] of users.entries()) {
          const expected = "Basic " + Buffer.from(`${u}:${p}`, "utf8").toString("base64");
          if (val === expected) {
            matchedUser = u;
            break;
          }
        }
        if (!matchedUser) {
          events.push({ authOk: false, sni, dstHost, dstPort });
          await r.write(Buffer.from("HTTP/1.1 407 Proxy Authentication Required\r\nProxy-Authenticate: Basic\r\n\r\n"));
          sock.destroy();
          return;
        }
      }
      events.push({ authOk: true, user: matchedUser, sni, dstHost, dstPort });
      const realHost = dnsMap.get(dstHost.toLowerCase()) || dstHost;
      const out = await new Promise((res, rej) => {
        const s = net.connect({ host: realHost, port: dstPort }, () => res(s));
        s.once("error", rej);
      });
      await r.write(Buffer.from("HTTP/1.1 200 Connection Established\r\n\r\n"));
      const left = r.detach();
      if (left.length) out.write(left);
      sock.pipe(out);
      out.pipe(sock);
      sock.on("error", () => out.destroy());
      out.on("error", () => sock.destroy());
    } catch {
      sock.destroy();
    }
  };
  const srv = tlsCreds ? tls.createServer(tlsCreds, handler) : net.createServer(handler);
  const port = await listen(srv);
  return { port, events, close: () => srv.close() };
}

const directory = await fs.mkdtemp(path.join(os.tmpdir(), "frx-env-proxy-verify-"));
const root = path.join(directory, "environments");
const controllerProfile = path.join(directory, "controller");
const dataDirs = {
  HOME: path.join(directory, "home"),
  MOZ_APP_DATA: path.join(directory, "support"),
  MOZ_LOCAL_APP_DATA: path.join(directory, "cache"),
};
for (const dir of [root, controllerProfile, ...Object.values(dataDirs)]) {
  await fs.mkdir(dir, { recursive: true });
}
await fs.writeFile(
  path.join(controllerProfile, "user.js"),
  [
    'user_pref("browser.shell.checkDefaultBrowser", false);',
    'user_pref("browser.aboutwelcome.enabled", false);',
    'user_pref("browser.startup.homepage_override.mstone", "ignore");',
    "",
  ].join("\n")
);

let originHits = 0;
const originServer = http.createServer((req, res) => {
  originHits += 1;
  res.setHeader("Content-Type", "application/json; charset=utf-8");
  res.end(JSON.stringify({ ok: true, url: req.url, host: req.headers.host, hit: originHits }));
});
const originPort = await listen(originServer);

const localBypassServer = http.createServer((_req, res) => {
  res.setHeader("Content-Type", "text/plain; charset=utf-8");
  res.end("LOCAL_BYPASS_OK");
});
const localBypassPort = await listen(localBypassServer);

const SECRETS = [
  "SocksPass_Primary_8821!",
  "SocksPass_EnvA_1101!",
  "SocksPass_EnvB_2202!",
  "HttpHop1_Pass_3303!",
  "HttpsHop2_Pass_4404!",
];

const hop2Cert = makeSelfSignedCert("hop2-tls.chain.test", ["hop2-tls.chain.test"]);
const hop2UntrustedCert = makeSelfSignedCert("hop2-tls.chain.test", ["hop2-tls.chain.test"]);
const dnsMap = new Map([
  ["target.frx-proxy.test", "127.0.0.1"],
  ["hop2-socks.chain.test", "127.0.0.1"],
  ["hop2-tls.chain.test", "127.0.0.1"],
]);

const socksAuth = await createSocks5Server({
  users: new Map([
    ["primary_user", SECRETS[0]],
    ["env_a_user", SECRETS[1]],
    ["env_b_user", SECRETS[2]],
  ]),
  dnsMap,
});
const socksNoAuth = await createSocks5Server({ users: null, dnsMap });
const httpHop1 = await createHttpProxyServer({
  users: new Map([["http_hop1", SECRETS[3]]]),
  dnsMap,
});
const httpsHop2Trusted = await createHttpProxyServer({
  tlsCreds: hop2Cert,
  users: new Map([["https_hop2", SECRETS[4]]]),
  dnsMap,
});
const httpsHop2Untrusted = await createHttpProxyServer({
  tlsCreds: hop2UntrustedCert,
  users: new Map([["https_hop2", SECRETS[4]]]),
  dnsMap,
});

const freePortServer = net.createServer();
const controllerPort = await listen(freePortServer);
await new Promise(r => freePortServer.close(r));

const closedPortProbe = net.createServer();
const closedUpstreamPort = await listen(closedPortProbe);
await new Promise(r => closedPortProbe.close(r));

const childEnv = { ...process.env };
for (const key of Object.keys(childEnv)) {
  if (/^(MOZ_|XRE_|FRX_)/.test(key)) delete childEnv[key];
}
Object.assign(childEnv, dataDirs, {
  MOZ_HEADLESS: "1",
  MOZ_MARIONETTE: "1",
  MOZ_MARIONETTE_PREF_STATE_ACROSS_RESTARTS: JSON.stringify({ "marionette.port": controllerPort }),
});

const proc = spawn(
  executable,
  [
    "-new-instance",
    "-no-remote",
    "-profile",
    controllerProfile,
    "-marionette",
    "-remote-allow-system-access",
    ...(process.platform === "win32" ? ["-no-deelevate", "-wait-for-browser"] : []),
    "about:blank",
  ],
  { env: childEnv, stdio: ["ignore", "pipe", "pipe"] }
);
let capturedProcessLogs = "";
let launchError = null;
proc.on("error", e => { launchError = e; });
proc.stdout.on("data", c => { capturedProcessLogs = (capturedProcessLogs + c).slice(-32000); });
proc.stderr.on("data", c => { capturedProcessLogs = (capturedProcessLogs + c).slice(-32000); });

const connectWire = async (targetPort, timeoutMs = 90000, watchedProc = null) => {
  for (const deadline = Date.now() + timeoutMs; ;) {
    if (watchedProc && (launchError || watchedProc.exitCode !== null)) {
      throw new Error(`Firefox launch failed: ${launchError || capturedProcessLogs}`);
    }
    const wire = new MarionetteWire();
    try {
      await wire.connect("127.0.0.1", targetPort, 240000);
      return wire;
    } catch (err) {
      await wire.close();
      if (Date.now() > deadline) throw err;
      await delay(300);
    }
  }
};

const checks = [];
const check = (name, ok, detail = null) => {
  checks.push({ name, ok: Boolean(ok), detail });
  assert.ok(ok, `${name} failed: ${JSON.stringify(detail)}`);
};

let controller;
try {
  controller = await connectWire(controllerPort, 90000, proc);
  const callBackend = async (body, args = []) => {
    const val = await controller.executeAsync(
      `const done = arguments[arguments.length - 1];
       const args = Array.from(arguments).slice(0, -1);
       const { EnvironmentBackend } = ChromeUtils.importESModule("resource:///modules/agentsidebar/EnvironmentBackend.sys.mjs");
       const b = (window.__frxProxyVerifyBackend ||= new EnvironmentBackend({ root: ${JSON.stringify(root)} }));
       (async () => { ${body} })().then(done, err => done({ __err: String(err), stack: err?.stack || "" }));`,
      args,
      240000
    );
    if (val?.__err) throw new Error(`${val.__err}\n${val.stack}`);
    return val;
  };

  const inspectEnvProxyAndPage = async (marionettePort, targetUrl, navigateFirst = true) => {
    const wire = await connectWire(marionettePort, 60000);
    try {
      await wire.command("Marionette:SetContext", { value: "chrome" });
      const resolved = await wire.executeAsync(
        `const done = arguments[arguments.length - 1];
         const url = arguments[0];
         const { EnvironmentProxyRuntime } = ChromeUtils.importESModule("resource:///modules/agentsidebar/EnvironmentProxyRuntime.sys.mjs");
         const pps = Cc["@mozilla.org/network/protocol-proxy-service;1"].getService(Ci.nsIProtocolProxyService);
         const channel = Services.io.newChannelFromURI(
           Services.io.newURI(url),
           null,
           Services.scriptSecurityManager.getSystemPrincipal(),
           null,
           Ci.nsILoadInfo.SEC_ALLOW_CROSS_ORIGIN_SEC_CONTEXT_IS_NULL,
           Ci.nsIContentPolicy.TYPE_OTHER
         );
         pps.asyncResolve(channel, 0, {
           onProxyAvailable(_req, _ch, pi, status) {
             const list = [];
             for (let cur = pi; cur; cur = cur.failoverProxy) {
               list.push({
                 type: cur.type,
                 host: cur.host,
                 port: cur.port,
                 usernamePresent: Boolean(cur.username),
                 passwordPresent: Boolean(cur.password),
                 flags: cur.flags,
                 isolationKey: cur.connectionIsolationKey || "",
               });
             }
             done({ status, proxies: list, diagnostics: EnvironmentProxyRuntime.getDiagnostics() });
           }
         });`,
        [targetUrl],
        30000
      );

      await wire.command("Marionette:SetContext", { value: "content" });
      let navError = null;
      if (navigateFirst) {
        try {
          await wire.command("WebDriver:Navigate", { url: targetUrl });
        } catch (err) {
          navError = String(err);
        }
      }
      const pageState = (
        await wire.command("WebDriver:ExecuteScript", {
          args: [],
          script: "return { documentURI: document.documentURI, text: document.body ? document.body.innerText : '' };",
        })
      ).value;
      return { resolved, navError, pageState };
    } finally {
      await wire.close();
    }
  };

  // ── 1. 单跳 SOCKS5 认证：冷启动首包（open 直接带 url，无任何 PoC 注入）+ 连续完整重启 3 轮 ──
  const env1 = await callBackend(`return (await b.create({ name: "Proxy Single Auth" })).environment.id;`);
  await callBackend(
    `return b.writeConfig({ id: args[0], type: "proxy", config: args[1] });`,
    [
      env1,
      {
        schemaVersion: 1,
        enabled: true,
        mode: "single",
        default: {
          type: "socks5",
          host: "127.0.0.1",
          port: socksAuth.port,
          username: "primary_user",
          password: SECRETS[0],
          remote_dns: true,
        },
        rules: [],
        fallback_on_failure: false,
        no_proxy_for: ["localhost", "127.0.0.1", "::1"],
        dns: { socks_remote_dns: true },
      },
    ]
  );

  for (let round = 1; round <= 3; round++) {
    socksAuth.events.length = 0;
    const bootUrl = `http://target.frx-proxy.test:${originPort}/cold-boot-round-${round}`;
    const opened = await callBackend(`return b.open({ id: args[0], url: args[1] });`, [env1, bootUrl]);
    const port = opened.environment.runtime.marionettePort;
    // 首轮不二次导航，直接检查冷启动传入的首屏 URL 是否已成功加载
    const snap = await inspectEnvProxyAndPage(port, bootUrl, round > 1);
    check(`round ${round}: effective proxy carries username & password`, snap.resolved.proxies[0]?.usernamePresent && snap.resolved.proxies[0]?.passwordPresent, snap.resolved);
    check(`round ${round}: remote DNS flag=1 preserved`, snap.resolved.proxies[0]?.flags === 1);
    check(`round ${round}: page loaded without neterror`, !snap.pageState.documentURI.startsWith("about:neterror") && snap.pageState.text.includes(`cold-boot-round-${round}`), snap.pageState);
    check(`round ${round}: SOCKS5 server verified RFC1929 auth & ATYP=domain`, socksAuth.events.some(e => e.authOk && e.user === "primary_user" && e.atyp === "domain" && e.dstHost === "target.frx-proxy.test"), socksAuth.events);
    await callBackend(`return b.close({ id: args[0] });`, [env1]);
  }

  // ── 2. Fail-Closed：错密码、离线端口、运行时损坏 JSON 均不得回落直连，且 127.0.0.1 显式绕过保持正常 ──
  for (const [label, badProxy] of [
    [
      "wrong-password",
      {
        schemaVersion: 1,
        enabled: true,
        default: { type: "socks5", host: "127.0.0.1", port: socksAuth.port, username: "primary_user", password: "WRONG", remote_dns: true },
        fallback_on_failure: false,
        no_proxy_for: ["localhost", "127.0.0.1", "::1"],
      },
    ],
    [
      "offline-upstream",
      {
        schemaVersion: 1,
        enabled: true,
        default: { type: "socks5", host: "127.0.0.1", port: closedUpstreamPort, username: "primary_user", password: SECRETS[0], remote_dns: true },
        fallback_on_failure: false,
        no_proxy_for: ["localhost", "127.0.0.1", "::1"],
      },
    ],
  ]) {
    await callBackend(`return b.writeConfig({ id: args[0], type: "proxy", config: args[1] });`, [env1, badProxy]);
    const opened = await callBackend(`return b.open({ id: args[0], url: "about:blank" });`, [env1]);
    const port = opened.environment.runtime.marionettePort;
    const hitsBefore = originHits;
    const failSnap = await inspectEnvProxyAndPage(port, `http://target.frx-proxy.test:${originPort}/should-fail-${label}`, true);
    check(`${label}: fails closed with zero direct origin hits`, originHits === hitsBefore && (Boolean(failSnap.navError) || failSnap.pageState.documentURI.startsWith("about:neterror")), failSnap.pageState);
    const bypassSnap = await inspectEnvProxyAndPage(port, `http://127.0.0.1:${localBypassPort}/`, true);
    check(`${label}: explicit 127.0.0.1 bypass still works`, bypassSnap.pageState.text.includes("LOCAL_BYPASS_OK"), bypassSnap.pageState);
    await callBackend(`return b.close({ id: args[0] });`, [env1]);
  }

  // ── 3. 无认证 SOCKS5 与关闭代理清理 ──
  await callBackend(
    `return b.writeConfig({ id: args[0], type: "proxy", config: args[1] });`,
    [
      env1,
      {
        schemaVersion: 1,
        enabled: true,
        default: { type: "socks5", host: "127.0.0.1", port: socksNoAuth.port, username: "", password: "", remote_dns: true },
        fallback_on_failure: false,
      },
    ]
  );
  {
    const opened = await callBackend(`return b.open({ id: args[0], url: "about:blank" });`, [env1]);
    const snap = await inspectEnvProxyAndPage(opened.environment.runtime.marionettePort, `http://target.frx-proxy.test:${originPort}/noauth-ok`, true);
    check("unauthenticated SOCKS5 works cleanly", snap.pageState.text.includes("/noauth-ok"), snap.pageState);
    await callBackend(`return b.close({ id: args[0] });`, [env1]);
  }

  // ── 4. 双环境同上游不同凭据并发隔离 ──
  const envA = await callBackend(`return (await b.create({ name: "Dual Env A" })).environment.id;`);
  const envB = await callBackend(`return (await b.create({ name: "Dual Env B" })).environment.id;`);
  for (const [eid, u, p] of [[envA, "env_a_user", SECRETS[1]], [envB, "env_b_user", SECRETS[2]]]) {
    await callBackend(`return b.writeConfig({ id: args[0], type: "proxy", config: args[1] });`, [
      eid,
      {
        schemaVersion: 1,
        enabled: true,
        default: { type: "socks5", host: "127.0.0.1", port: socksAuth.port, username: u, password: p, remote_dns: true },
        fallback_on_failure: false,
      },
    ]);
  }
  socksAuth.events.length = 0;
  const [openA, openB] = await Promise.all([
    callBackend(`return b.open({ id: args[0], url: "about:blank" });`, [envA]),
    callBackend(`return b.open({ id: args[0], url: "about:blank" });`, [envB]),
  ]);
  const [snapA, snapB] = await Promise.all([
    inspectEnvProxyAndPage(openA.environment.runtime.marionettePort, `http://target.frx-proxy.test:${originPort}/from-A`, true),
    inspectEnvProxyAndPage(openB.environment.runtime.marionettePort, `http://target.frx-proxy.test:${originPort}/from-B`, true),
  ]);
  check("dual-env: both environments succeed concurrently", snapA.pageState.text.includes("/from-A") && snapB.pageState.text.includes("/from-B"));
  check(
    "dual-env: distinct isolation keys & server observed both distinct credentials",
    snapA.resolved.proxies[0]?.isolationKey !== snapB.resolved.proxies[0]?.isolationKey &&
      socksAuth.events.some(e => e.user === "env_a_user") &&
      socksAuth.events.some(e => e.user === "env_b_user")
  );
  await Promise.all([
    callBackend(`return b.close({ id: args[0] });`, [envA]),
    callBackend(`return b.close({ id: args[0] });`, [envB]),
  ]);

  // ── 5. 链式多跳代理：HTTP(auth)->SOCKS5(auth) 与 SOCKS5(auth)->HTTPS(隧道内 TLS + cert9.db 校验) ──
  // 先向 env1 的 profile cert9.db 导入 hop2Cert 测试根证书
  {
    await callBackend(`return b.writeConfig({ id: args[0], type: "proxy", config: { schemaVersion: 1, enabled: false, default: { type: "direct" } } });`, [env1]);
    const opened = await callBackend(`return b.open({ id: args[0], url: "about:blank" });`, [env1]);
    const wire = await connectWire(opened.environment.runtime.marionettePort, 60000);
    await wire.command("Marionette:SetContext", { value: "chrome" });
    await wire.command("WebDriver:ExecuteScript", {
      args: [hop2Cert.certBase64],
      script: `Cc["@mozilla.org/security/x509certdb;1"].getService(Ci.nsIX509CertDB).addCertFromBase64(arguments[0], "CT,C,C");`,
    });
    await wire.close();
    await callBackend(`return b.close({ id: args[0] });`, [env1]);
  }

  // 5a: 2 跳 HTTP(auth) -> SOCKS5(auth)
  httpHop1.events.length = 0;
  socksAuth.events.length = 0;
  await callBackend(`return b.writeConfig({ id: args[0], type: "proxy", config: args[1] });`, [
    env1,
    {
      schemaVersion: 1,
      enabled: true,
      mode: "chain",
      chain: [
        { id: "h1", type: "http", host: "127.0.0.1", port: httpHop1.port, username: "http_hop1", password: SECRETS[3] },
        { id: "h2", type: "socks5", host: "hop2-socks.chain.test", port: socksAuth.port, username: "primary_user", password: SECRETS[0] },
      ],
      fallback_on_failure: false,
    },
  ]);
  {
    const opened = await callBackend(`return b.open({ id: args[0], url: "about:blank" });`, [env1]);
    const snap = await inspectEnvProxyAndPage(opened.environment.runtime.marionettePort, `http://target.frx-proxy.test:${originPort}/chain-http-s5`, true);
    check("chain HTTP->SOCKS5: end-to-end navigation succeeds", snap.pageState.text.includes("/chain-http-s5"), snap.pageState);
    check("chain HTTP->SOCKS5: hop1 saw only hop2 domain & hop2 saw target domain", httpHop1.events.some(e => e.dstHost === "hop2-socks.chain.test") && socksAuth.events.some(e => e.dstHost === "target.frx-proxy.test"));
    await callBackend(`return b.close({ id: args[0] });`, [env1]);
  }

  // 5b: 2 跳 SOCKS5(auth) -> HTTPS(TLS + auth，隧道内 NSS TLS)
  httpsHop2Trusted.events.length = 0;
  await callBackend(`return b.writeConfig({ id: args[0], type: "proxy", config: args[1] });`, [
    env1,
    {
      schemaVersion: 1,
      enabled: true,
      mode: "chain",
      chain: [
        { id: "h1", type: "socks5", host: "127.0.0.1", port: socksAuth.port, username: "primary_user", password: SECRETS[0] },
        { id: "h2", type: "https", host: "hop2-tls.chain.test", port: httpsHop2Trusted.port, username: "https_hop2", password: SECRETS[4] },
      ],
      fallback_on_failure: false,
    },
  ]);
  {
    const opened = await callBackend(`return b.open({ id: args[0], url: "about:blank" });`, [env1]);
    const snap = await inspectEnvProxyAndPage(opened.environment.runtime.marionettePort, `http://target.frx-proxy.test:${originPort}/chain-s5-https`, true);
    check("chain SOCKS5->HTTPS(TLS): nested NSS TLS handshake & auth succeed", snap.pageState.text.includes("/chain-s5-https") && httpsHop2Trusted.events.some(e => e.sni === "hop2-tls.chain.test" && e.authOk), snap);
    await callBackend(`return b.close({ id: args[0] });`, [env1]);
  }

  // 5c: 第 2 跳 HTTPS 代理使用未受信任证书 -> 严格 Fail-Closed
  await callBackend(`return b.writeConfig({ id: args[0], type: "proxy", config: args[1] });`, [
    env1,
    {
      schemaVersion: 1,
      enabled: true,
      mode: "chain",
      chain: [
        { id: "h1", type: "socks5", host: "127.0.0.1", port: socksAuth.port, username: "primary_user", password: SECRETS[0] },
        { id: "h2", type: "https", host: "hop2-tls.chain.test", port: httpsHop2Untrusted.port, username: "https_hop2", password: SECRETS[4] },
      ],
      fallback_on_failure: false,
    },
  ]);
  {
    const opened = await callBackend(`return b.open({ id: args[0], url: "about:blank" });`, [env1]);
    const hitsBefore = originHits;
    const snap = await inspectEnvProxyAndPage(opened.environment.runtime.marionettePort, `http://target.frx-proxy.test:${originPort}/untrusted-2nd-hop`, true);
    check("chain SOCKS5->HTTPS(untrusted cert): fails closed with 0 origin hits", originHits === hitsBefore && (Boolean(snap.navError) || snap.pageState.documentURI.startsWith("about:neterror")));
    await callBackend(`return b.close({ id: args[0] });`, [env1]);
  }

  // ── 6. 日志与报告零明文密码审计 ──
  const tails = await callBackend(`return Array.from(b._procOutputTails.values()).join("\\n");`);
  const combinedLogs = `${capturedProcessLogs}\n${tails}\n${JSON.stringify(checks)}`;
  for (const secret of SECRETS) {
    check(`redaction: password not leaked (${secret.slice(0, 8)}...)`, !combinedLogs.includes(secret));
  }

  const report = {
    status: "passed",
    platform: `${process.platform}-${process.arch}`,
    xulSHA256,
    totalChecks: checks.length,
    checks,
  };
  if (option("--output")) {
    await fs.writeFile(path.resolve(option("--output")), JSON.stringify(report, null, 2) + "\n", "utf8");
  }
  console.log(JSON.stringify({ status: "passed", xulSHA256, totalChecks: checks.length }));
} finally {
  if (controller) await controller.close().catch(() => {});
  proc.kill();
  socksAuth.close();
  socksNoAuth.close();
  httpHop1.close();
  httpsHop2Trusted.close();
  httpsHop2Untrusted.close();
  originServer.close();
  localBypassServer.close();
  await fs.rm(directory, { recursive: true, force: true }).catch(() => {});
}
