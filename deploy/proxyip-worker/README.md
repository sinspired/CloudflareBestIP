# CloudflareBestIP ProxyIP Worker

本目录提供纯 API 的 Cloudflare Workers Module Worker，不提供网页前端。`/check` 的探测核心直接复用 ToiCF 的 TLSClientMini，并采用 CMLiu 的证书 SAN/CN 主机名检查和探测流程；项目自己的 DNS 输入、API Token、结果字段和 Go 客户端接口保持不变。

## 检测实现

探测链路按 CMLiu 的方式执行：

1. 使用 `cloudflare:sockets` 的 `connect({ hostname, port })` 建立到候选 IP:PORT 的原始 TCP Socket。
2. 使用内嵌 `TLSClientMini` 在 Worker 用户态完成 TLS 握手，在 ClientHello 中发送指定 SNI；不调用 `node:tls`，也不调用 `Socket.startTls()`。
3. 读取叶子证书，必须成功解析，并检查 SAN（没有 DNS SAN 时回退 subject.CN）是否匹配 SNI；解析失败或名称不匹配直接判定该探针失败。此处不验证 CA 链、签名、证书有效期、CT 或 OCSP，因此是主机名匹配，不等于完整的公钥基础设施（PKI）信任验证。
4. 通过同一 TLS 会话发送 HTTP/1.1 请求，分别访问 `ipv4.090227.xyz` 与 `ipv6.090227.xyz`，要求 HTTP 200、合法 JSON，并且出口地址是公网 IPv4 / IPv6。
5. 至少一个探针返回符合对应地址族的有效公网出口 IP，候选才会标记为可用；两个探针的失败阶段、耗时、HTTP 状态和错误都保存在 `probe_results` 中。

`tls-client.js` 包含 ToiCF 的 TLSClientMini 核心；`worker-api.js` 通过 ES module 导入它。GUI 的“复制 Worker 源码”使用 `cmd/gui/frontend/public/worker-api.js`，该文件是把相同 TLSClient 源码内嵌后的单文件版本，不依赖额外文件。两种入口由同一构建步骤生成，避免检测逻辑分叉。

## 并发和超时

- 每个 Worker `/check` 请求最多接收 12 个候选。
- 每个 Worker 实例最多并发探测 3 个候选；每个候选并行测试 IPv4、IPv6 两个出口，因此最多同时持有 6 条探测 Socket。
- Go 客户端每次请求提交 3 个候选，最多并发 10 个 Worker 请求，理论上最多 30 个候选在途。
- TCP、TLS、HTTP 写入和每次 HTTP 读取分别受 `PROBE_TIMEOUT_MS` 限制，默认 5000ms（与 ToiCF 的默认超时一致）；响应读取默认最多 64 KiB。

这是有界并发，不会像直接 `Promise.all` 143 个候选那样在单个 Worker 调用里同时创建数百条出站连接。它仍比旧版逐批串行更快，并避免触发 Workers 的并发 Socket 和 CPU 资源限制。

## API

- `GET /health` 或 `GET /`：服务健康状态和能力版本。当前返回 `api_version: 4`、`tls_transport: cloudflare:sockets + TLSClientMini (CMLiu-compatible)`、`probe_concurrency: 3`、`check_batch_limit: 12`。
- `GET /resolve?proxyip=域名或IP[:端口]`：解析单个目标。
- `POST /resolve-batch`：批量解析，最多 15 个输入。
- `GET /check?proxyip=IP:PORT`：检测单个候选。
- `POST /check`：批量检测，最多 12 个候选。

批量解析：

```json
{
  "targets": ["proxy.example.com:443", "1.1.1.1:443"]
}
```

批量检测：

```json
{
  "proxyips": ["1.1.1.1:443", "[2606:4700:4700::1111]:443"]
}
```

`/check` 只接受公网 IPv4 `IP:PORT` 或 IPv6 `[IP]:PORT` 字面量。域名由 `/resolve` 或 `/resolve-batch` 通过 Cloudflare DNS over HTTPS 展开 A、AAAA、TXT 记录。

结果保留 `candidate`、`success`、`proxyIP`、`portRemote`、`inferred_stack`、`supports_ipv4`、`supports_ipv6`、`dual_stack`、`responseTime`、`colo`、`timeStamp`、`probe_results`、`message` 和 `runtime_error`。`responseTime` 是成功探针的 TCP 建连耗时均值，只统计完成整条探测链路的 IPv4 / IPv6 探针，不把另一地址族的超时叠加进去；它表示 Worker 到中转地址的建连时间，不是用户本机延迟。`colo` 是 Worker 实际执行检测的 Cloudflare POP，不是出口 IP 的地理位置。Worker 平台拒绝连接、TLS 模块能力缺失等环境故障会返回 `runtime_error`，不会被伪装成明确无效。

## 部署

要求 Node.js 20+、Cloudflare 账号和 Wrangler CLI。先登录：

```bash
npx wrangler login
```

Windows PowerShell：

```powershell
.\deploy.ps1
.\deploy.ps1 -WorkerName cloudflarebestip-proxyip-api
```

macOS / Linux：

```bash
./deploy.sh
./deploy.sh cloudflarebestip-proxyip-api
```

部署后先检查：

```powershell
Invoke-RestMethod "https://你的Worker域名/health" | Format-List api_version,tls_transport,probe_concurrency,check_batch_limit
```

必须看到 `api_version: 4` 和 `tls_transport: cloudflare:sockets + TLSClientMini (CMLiu-compatible)`。如果还是 v2 或旧版本号，说明线上仍是旧 Worker。

## Token

默认不启用鉴权。需要鉴权时：

```bash
npx wrangler secret put API_TOKEN
```

支持 `Authorization: Bearer`、`X-API-Token` 和 `?token=`。不要把 Token 提交到 Git。

## 限制

- 需要部署为支持 `cloudflare:sockets` 的 Cloudflare Workers Module Worker，不能作为静态 Snippet 使用。
- Cloudflare 平台会限制对其自身 IP 网段、私网及部分保留地址的出站连接。平台限制错误属于“异常/无法判断”，不等于候选 ProxyIP 无效。
- 检测依赖 `ipv4.090227.xyz` 和 `ipv6.090227.xyz` 两个探针目标的可达性及响应格式。
- 本实现只确认 ProxyIP 对这两个探针的真实 TCP/TLS/HTTP 转发能力，不代表所有目标域名、所有网络环境都能访问。

## 上游来源与许可

- TLSClientMini：复制自 <https://github.com/ToiCF/CF-Workers-CheckProxyIP> 的 `Check_Proxy.js`，上游采用 GPL-3.0；对应文本见 `GPL-3.0.txt`。
- 证书 SAN/CN 校验及 `/check` 探测行为：参考 <https://github.com/cmliu/CF-Workers-CheckProxyIP>。其 README 的 License 段落与仓库当前 `LICENSE` 文件不一致；本项目按实际 `LICENSE` 文件中的 GPL-3.0 标注，并保留完整许可文本。
- Cloudflare TCP Socket 文档：<https://developers.cloudflare.com/workers/runtime-apis/tcp-sockets/>。
