# CloudflareBestIP ProxyIP Worker

本目录提供可独立部署的 Cloudflare Workers Module Worker。探测实现由 CloudflareBestIP 自己维护，部署时不下载、不导入 CMLiu 或 ToiCF 仓库中的代码，也不依赖其它 Worker 文件。

## 检测方式

`worker-api.js` 使用 Cloudflare Workers 提供的 Node.js `tls.connect()` 建立候选 IP 的真实 TCP/TLS 连接：

1. 直接连接候选 IP 和端口，不通过本机或用户侧代理。
2. 在 TLS 握手时显式设置 `servername`，确保 SNI 使用探测域名，而不是候选 IP。不要配置 `ALPNProtocols`：当前 Workers TLS 实现不支持该选项；默认使用 HTTP/1.1。
3. 通过 TLS 连接发送 HTTP/1.1 请求，读取出口探针返回的 JSON。
4. 分别访问 `ipv4.090227.xyz` 和 `ipv6.090227.xyz`，根据实际返回的出口 IP 判断 IPv4、IPv6 或双栈能力。

只有 TCP、TLS 和 HTTP 探测链路成功，并且响应中包含有效出口 IP，才会将对应协议族标记为支持。单纯 TCP 端口可连接不等于 ProxyIP 有效。

每个候选会并行执行两个出口探测；单个 Worker 请求最多并发检测 3 个候选，避免一次性打开过多 Socket。`/check` 每批最多接收 12 个候选。

## API

- `GET /health`：健康检查和能力信息（`GET /` 也返回相同服务信息，供客户端自动识别协议）。
- 检测 API 的客户端网络路径：优先系统代理，其次环境变量代理，最后直连；此规则只用于客户端请求检测 API，不会改变 Worker 服务端对候选的直连探测。
- `GET /resolve?proxyip=域名或IP[:端口]`：解析单个目标，返回候选数组。
- `POST /resolve-batch`：批量解析，最多 15 个目标。
- `GET /check?proxyip=IP:PORT`：检测单个候选。
- `POST /check`：批量检测，最多 12 个候选。

批量解析请求：

```json
{
  "targets": ["proxy.example.com:443", "1.1.1.1:443"]
}
```

批量检测请求：

```json
{
  "proxyips": ["1.1.1.1:443", "[2606:4700:4700::1111]:443"]
}
```

`/check` 仅接受公网 IPv4 `IP:PORT` 或 IPv6 `[IP]:PORT` 字面量。域名先由 `/resolve` 或 `/resolve-batch` 通过 Cloudflare DNS over HTTPS 展开 A、AAAA、TXT 记录，再对 IP 候选执行检测。私网、回环、链路本地和文档保留地址不会进入 Socket 探测。

单条 `/check` 返回一个结果对象，批量 `/check` 返回结果数组。结果字段包含 `candidate`、`success`、`proxyIP`、`portRemote`、`inferred_stack`、`supports_ipv4`、`supports_ipv6`、`dual_stack`、`responseTime`、`colo`、`timeStamp`、`probe_results`、`message`。若 Worker 运行时本身不支持某项 TLS 能力，会额外返回 `runtime_error`，客户端将其标记为检测异常，而不是候选无效。

## 部署

要求 Node.js 20+、Cloudflare 账号和 Wrangler CLI。Worker 使用 `node:tls`，`compatibility_date` 必须不早于 `2026-08-04`，以启用 Cloudflare Workers 的 Node.js TLS API。当前 `wrangler.toml` 已满足该要求。部署脚本固定使用 Wrangler 4，避免不同机器解析到不兼容的主版本。先登录：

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

部署入口为 `worker-api.js`，`wrangler.toml` 已配置为 Module Worker。部署脚本只调用 Wrangler，不访问任何第三方源码仓库。

## 可选 API Token

默认不启用鉴权。若希望限制调用者，在本目录执行：

```bash
npx wrangler secret put API_TOKEN
```

Worker 支持 `Authorization: Bearer`、`X-API-Token` 和 `?token=`。CloudflareBestIP 使用 Authorization Header。GUI 的「自动」模式留空时使用内置 Wasmer API；填写自定义 API 根地址时，会自动识别协议。「手动」模式要求填写地址，但同样自动识别协议。切换模式不会清空地址。客户端会并发探测 `/health`、`/` 和兼容协议入口，优先识别本项目 Worker，再识别 ToiCF 或 CMLiu 兼容接口。识别为本项目 Worker 后，使用 POST `/resolve-batch` 和 POST `/check`。

不要将 Token 提交到 Git 仓库或写入 `wrangler.toml`。

## 部署和验证注意事项

- 必须部署为 Cloudflare Workers Module Worker，不能部署成 Snippet；Snippets 不支持这里使用的出站 TCP Socket 能力。
- API-only 只表示 Worker 不提供 HTML 页面，不代表绕过 Cloudflare WAF 或 Managed Challenge。若 API 请求被 Cloudflare 安全层拦截，需要在自己的域名和 Zone 中检查对应安全策略。
- 建议为自用 API 启用 Token，并在 Cloudflare 配置 Rate Limiting。批量数量限制不能替代边缘限流。
- 当前兼容日期晚于 `2026-08-04`，Workers 默认启用 Node.js 兼容接口；`node:tls` 负责建立 TCP/TLS 连接和发送 SNI。部署后仍应使用真实 Cloudflare Edge 验证 IPv4、IPv6 和 SNI 行为，不能只以本地 Wrangler 结果代替。
- TCP Socket 对 Cloudflare 自身 IP 段、私网地址等存在平台级限制；候选被平台拒绝时会在 `probe_results` 中记录对应错误。

## 参考

实现时参考了以下项目的检测流程和接口行为；本目录没有复制或在部署时下载这些项目的 Worker 源码：

- <https://github.com/cmliu/CF-Workers-CheckProxyIP>
- <https://github.com/ToiCF/CF-Workers-CheckProxyIP>
- Cloudflare TCP Sockets 文档：<https://developers.cloudflare.com/workers/runtime-apis/tcp-sockets/>
