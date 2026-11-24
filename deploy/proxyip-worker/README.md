# CloudflareBestIP API-only ProxyIP Worker

本目录提供 CloudflareBestIP 专用的 API-only Worker 部署包。默认以 **CMLiu 当前 `CF-Workers-CheckProxyIP`** 为探测核心，保留其真实 TCP Socket + TLS + HTTP 探测和 IPv4 / IPv6 出口判断；`worker-api.js` 是本仓库维护的 API 网关层，隐藏上游 HTML 页面，只开放应用实际需要的 JSON API，并增加可选 Token 校验、CORS、方法与批量数量限制。

上游核心：<https://github.com/cmliu/CF-Workers-CheckProxyIP>
兼容协议：<https://github.com/ToiCF/CF-Workers-CheckProxyIP>
许可证信息存在上游文档冲突：CMLiu 仓库当前 `LICENSE` 文件及 GitHub 仓库元数据显示 GPL-3.0，但 README 的项目结构说明仍写着 MIT。部署时脚本从指定 revision 下载 CMLiu 原始 `_worker.js` 到 `_worker.upstream.js`；本项目按上游 `LICENSE` 文件保留 GPL-3.0 声明，并在 `THIRD_PARTY_NOTICES.md` 记录该冲突。若要重新分发独立的 CMLiu 源文件，应先向上游维护者确认适用许可证。CloudflareBestIP 的 `worker-api.js` 是本仓库独立维护的 API 网关代码。

## 1. 为什么要 API-only

CloudflareBestIP 不需要第三方 Worker 的网页 UI。GUI 直接调用 JSON API，因此部署入口只开放：

- `GET /health`：API 服务健康检查，不执行候选检测。
- `GET /resolve?proxyip=...`：解析单个 IP / 域名。
- `POST /resolve-batch`：批量 DNS / TXT 展开，最多 15 个输入。
- `GET /check?proxyip=...` 或 `POST /check`：真实 ProxyIP 检测，批量最多 12 个候选。

`/` 返回 JSON 状态，不提供 HTML。其它路径返回 JSON 404。`/check` 仅接收 `IPv4:PORT` 或 `[IPv6]:PORT` 形式的公网 IP 字面量；不会把任意主机名直接交给 TCP 探测，域名应先经 `/resolve` 或 `/resolve-batch` 展开。回环、私网、链路本地、文档保留地址、组播和其它非全球可路由地址会被拒绝。该限制用于避免公开接口被当作任意内网探测器，但不能取代 API Token 与 Cloudflare Rate Limiting。

API-only 不是绕过 Cloudflare 安全盾的方法。它的作用是缩小公开功能面、减少网页依赖；请求仍经过 Cloudflare 的安全层。`workers.dev` 请求会经过 Cloudflare 管理的 Browser Integrity Check，应用会发送描述性 User-Agent，但不能保证所有账号策略下都不触发拦截。生产环境建议绑定自有 Custom Domain；如仍遇 403，应在自己的 Zone 中仅对本 API 主机/路径制定合适的安全规则，不要全站关闭防护。

## 2. 部署要求

- Node.js 20+
- Cloudflare 账号
- Wrangler CLI（通过 `npx wrangler` 调用）
- 部署成 **Cloudflare Workers Module Worker**，不能粘贴到 Snippets。

先登录：

```bash
npx wrangler login
```

### Windows PowerShell

在本目录执行：

```powershell
.\deploy.ps1
```

固定 revision 和 Worker 名称：

```powershell
.\deploy.ps1 -Revision main -WorkerName cloudflarebestip-proxyip-api
```

### macOS / Linux

```bash
./deploy.sh main cloudflarebestip-proxyip-api
```

脚本下载上游 CMLiu `_worker.js` 为 `_worker.upstream.js`，然后使用本仓库的 `worker-api.js` 网关入口部署。`_worker.upstream.js` 是构建时下载的第三方依赖，不应手工编辑；需要可重复构建时，请将 `Revision` 固定到已审核的 Git commit。

## 3. 可选 API Token

默认不启用鉴权。若希望限制只有自己的 GUI 可以调用，在本目录执行：

```bash
npx wrangler secret put API_TOKEN
```

输入足够长的随机 Token。然后在 GUI 的「访问令牌」中填写相同内容。网关支持 `Authorization: Bearer`、`X-API-Token` 和 `?token=`；CloudflareBestIP 使用 Authorization Header，并保留旧版 query Token 兼容。

不要把 Token 提交到 Git 仓库或写进 `wrangler.toml`。

## 4. 在 CloudflareBestIP 中配置

复制 Wrangler 输出的 Worker 根地址，例如：

```text
https://cloudflarebestip-proxyip-api.<你的子域>.workers.dev
```

GUI「ProxyIP → Worker 地址」填写根地址；「API 协议」选“自动识别”即可，根地址默认走 CMLiu 协议。也可以手动选择 CMLiu。

如果使用 ToiCF 的部署服务，协议选择“自动识别”或“ToiCF API”，地址支持：

```text
https://example.workers.dev
https://example.workers.dev/probe
https://example.workers.dev/probe?candidate=1.1.1.1:443
```

程序会提取 `/probe` 路由并丢弃 README 示例中的 `candidate` 查询参数，候选统一通过 POST JSON 批量提交。ToiCF API 没有 `/resolve-batch`，域名会由本机 DNS 查询 A / AAAA；如需 Worker 侧 DoH / TXT 展开，使用 CMLiu API。

## 5. 探测行为与结果语义

CMLiu API 使用 `cloudflare:sockets` 连接候选 ProxyIP，再对 `ipv4.090227.xyz` / `ipv6.090227.xyz` 进行真实 TLS / HTTP 出口探测。Trace 可以用于辅助观察，但不作为 ProxyIP 可用的主要条件。

ToiCF 兼容 API 使用 `/probe`，目标为 `api.db-ip.com` 与 `api.ip.sb`，返回 TCP / TLS / HTTP 分阶段时间。统一表格中的耗时字段采用 TCP 建连时间，以便与 CMLiu 的 `responseTime`（平均 TCP 建连耗时）保持可比；ToiCF 的 TLS / HTTP 耗时仍保留在每个探针详情中。

`success` / `ok` 只表示对应 Worker 执行环境实际完成至少一个探测目标的真实 HTTP 验证。若响应包含 `connect() is not available in Snippets`，说明部署环境无法调用 TCP Socket；该结果被识别为 **Worker 运行环境不支持 Sockets**，不会当作候选 IP 测试失败。请部署成 Module Worker 后再测。

## 6. Cloudflare 验证与 403 排查

常见错误要区分：

- `connect() is not available in Snippets`：部署形态 / 运行时能力错误，不是 WAF，也不是候选失败。请改为 Wrangler Module Worker 部署。
- HTTP 403 / `cf-mitigated: challenge` / 1010：请求在 Worker 执行前后受到 Cloudflare 安全策略限制。API-only 不能自动绕过；可使用自有 Custom Domain，并仅为该 API 路径配置必要规则。
- HTTP 429：服务限流或上游额度限制，减少并发 / 批量，稍后重试。
- `missing candidate`：API 路径或请求协议不匹配。CMLiu 使用 `/check` + `proxyip/proxyips`；ToiCF 使用 `/probe` + `candidate/candidates`。

Cloudflare 文档：
- <https://developers.cloudflare.com/workers/configuration/routing/workers-dev/>（workers.dev 与 Browser Integrity Check）
- <https://developers.cloudflare.com/workers/configuration/routing/custom-domains/>（Custom Domains）

## 7. 许可证与源码

完整的第三方来源、许可证和再分发说明见 [`THIRD_PARTY_NOTICES.md`](./THIRD_PARTY_NOTICES.md)，本目录包含 GPL-3.0 正文副本；CMLiu 仓库 README 与 LICENSE 的标注冲突也已在其中说明。

- `worker-api.js`：CloudflareBestIP 仓库维护的 API 网关代码，遵循仓库根目录许可证。
- `_worker.upstream.js`：由部署脚本下载的 CMLiu 上游代码；其 `LICENSE` 文件标 GPL-3.0，但 README 有 MIT 文字冲突，详见 `THIRD_PARTY_NOTICES.md`。
- ToiCF 兼容仅在 CloudflareBestIP Go 客户端实现 API 适配，不会在此部署包中复制 ToiCF 的 GPL-3.0 源码。

CMLiu 上游源码：<https://github.com/cmliu/CF-Workers-CheckProxyIP/blob/main/_worker.js>
ToiCF 上游源码：<https://github.com/ToiCF/CF-Workers-CheckProxyIP/blob/main/Check_Proxy.js>

### 生产环境防护建议

- 若 `workers.dev` 遇到 HTTP 403 / 1010，改用自己 Zone 下的 Custom Domain / Worker Route。Cloudflare 对 `workers.dev` 的 BIC 是托管区域策略，不能通过你自己的 Zone 规则关闭。
- 仅对 API 主机与 `/check`、`/resolve`、`/resolve-batch` 路径配置需要的 BIC / WAF 策略；不要对整个站点关闭安全检查。
- 为公开 API 配置 Cloudflare Rate Limiting 规则，限制 `/check` 与 `/resolve-batch` 的请求频率。网关内置批量和请求体限制，但不替代边缘速率限制。
- 若 API 仅供自己使用，建议启用 `API_TOKEN`，并关闭不必要的公开入口。
