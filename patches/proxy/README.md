# patches/proxy/

环境级与当前主进程受管代理（含 SOCKS5 / HTTP / HTTPS 单跳静默认证、Fail-Closed 阻断与 1～5 跳链式多跳代理，支持第 2..N 跳隧道内 `HTTPS` 加密代理）完全由 `additions/browser/components/agent-sidebar/` 下的父进程特权模块实现，无需侵入修改 Gecko C++ Socket 状态机：

- `modules/EnvironmentPrefs.sys.mjs` — `proxy.json` 校验（`validateProxy`）、归一化与 `user.js` Fail-Closed 静态托底
- `modules/EnvironmentProxyRuntime.sys.mjs` — `profile-after-change` 父进程启动、冷启动 `_readyPromise` 屏障与 `nsIProtocolProxyChannelFilter` 认证注入
- `modules/EnvironmentProxyChainRelay.sys.mjs` — 本机一次性鉴权回环中继、任意跳 `HTTPS`（C++ NSS 隧道内 TLS）递归前缀合成与 `nsIAsyncStreamCopier2` 数据面转发

完整设计方案与配置说明见：
- [../../docs/proxy-auth-and-chain.md](../../docs/proxy-auth-and-chain.md)
- [../../settings/proxy.example.json](../../settings/proxy.example.json)
