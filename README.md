# CloudflareBestIP

[![Go](https://img.shields.io/github/go-mod/go-version/sinspired/CloudflareBestIP?logo=go)](https://github.com/sinspired/CloudflareBestIP/blob/main/go.mod)
[![Release](https://img.shields.io/github/v/release/sinspired/CloudflareBestIP?display_name=tag&logo=github)](https://github.com/sinspired/CloudflareBestIP/releases/latest)
[![Build](https://github.com/sinspired/CloudflareBestIP/actions/workflows/create_release.yml/badge.svg)](https://github.com/sinspired/CloudflareBestIP/actions/workflows/create_release.yml)

CloudflareBestIP 是一个使用 Go 编写的 Cloudflare IP 优选与代理检测工具，提供桌面 GUI、CLI，以及 Android 和 iOS 应用。

不只检测 IP 是否能连接，还可以测试延迟、下载速度、Cloudflare CDN 连通性、出口 IP 和网络属性；也可以通过 Worker 筛选 ProxyIP，并使用 Mihomo 对 EdgeTunnel 节点进行真实代理验证，检测 YouTube、Netflix、Disney+、TikTok、ChatGPT、Gemini、Muse 解锁状态，裂变产生更多优选节点。

> [!TIP]
> 真实代理检测只提供基本功能，更多需求或连现在的逻辑都搞不定的话请使用 [Subs Free](https://github.com/sinspired/subs-free)

![preview](./docs/img/preview.png)

## 功能

### CDN IP 优选

- 使用内置 IP 地址库，支持导入本地 TXT、ZIP、CIDR 文件或填写自定义下载地址。
- IP 地址库按网段盲扫、精品线路、三网优选、社区优选和自定义分类组织。网段盲扫是 Cloudflare 官方 IPv4 + IPv6 的专用入口；运营商 CIDR 单独列出并单项选择。三网优选只代表第三方在电信/联通/移动测试环境中的表现，不等于 CN2 / CMIN2 等 ASN 认证。
- 精品线路：覆盖 CMIN2、CMI、CN2、联通 9929 / 10099，以及 DMIT、搬瓦工、Aeza、ByteVirt 等上游明确列出的 VPS 扫描附件。
- 运营商线路 CIDR 按用户选择的单个 ASN 来源获取公告前缀，按前缀抽样并经过同一 Go 扫描器的 TCP / TLS / HTTP / Cloudflare 特征及下载速度验证。AS4809 只标注 CN2 网络，不凭 ASN 推断 GIA / GIA-E。
- 支持国家筛选、延迟和速度门槛、并发控制及结果数量限制。
- 可设置自有域名作为 TLS SNI；默认 HTTP Host 与 SNI 相同，探测路径为 `/`。EdgeTunnel 节点的 `host` 或 `path` 不同时，可在高级选项中分别填写 HTTP Host 和传输路径。
- 自定义域名探测会直连候选 IP:端口，并检查 Cloudflare 响应。带 `CF-Ray` 的根路径 404 代表请求已到达 Cloudflare 边缘；需要验证具体隧道路径时，应填写订阅节点中的 `path`。
- 可复制或导出 `IP:端口#备注`，也可下载包含完整检测数据的 CSV。

### ProxyIP 筛选

使用内置 API 服务，也可填写自定义 Worker 根地址；自定义地址优先，留空时使用所选服务。建议自行部署 Worker，减少公共接口占用。

CDN 结果可单独检测 ProxyIP，并按可用、无效、官方 IP 和异常 / 未检测筛选。

自建 Worker 使用真实 TCP/TLS/HTTP 探测，IPv4 或 IPv6 任一探针通过即判为可用；证书只检查主机名，不验证完整 CA 信任链。Worker 部署方法见 [`deploy/proxyip-worker/README.md`](deploy/proxyip-worker/README.md)。

### Mihomo / EdgeTunnel 真实代理检测

支持粘贴 VLESS 等节点 URI、订阅链接、Base64 订阅，以及 Clash / Mihomo YAML。可分别执行：

- **原节点检测**：验证原始节点的代理链路。
- **ProxyIP 注入**：在 EdgeTunnel 节点 Path 中注入 ProxyIP。每个候选地址分别生成注入任务，独立验证 Cloudflare Trace 与 Google 204。同一 EdgeTunnel 参数组使用一个代表节点，组内其他 Server 可作为兜底入口。
- **Server 替换**：替换客户端连接的 Server 地址，验证候选入口是否可用。

结果重点显示代理测活、Cloudflare CDN 和平台可用性；详细状态与失败原因可在卡片详情中查看。支持 ChatGPT / OpenAI、Google、YouTube、Netflix、Disney+、Gemini 和 TikTok，并可选测速。

**ProxyIP 是回退中转地址，Server 是客户端连接入口。** Cloudflare 官方 CDN IP 可作为 Server 候选，不作为 ProxyIP 候选。

## 本地数据目录

桌面版所有运行数据统一存放在项目/程序目录下的 `data/`：

| 目录                        | 内容                                                    |
| --------------------------- | ------------------------------------------------------- |
| `data/ip-lists/`            | 各内置 IP 库下载文件、CIDR、ASN 证据 sidecar 与解压列表 |
| `data/cache/sources/`       | TG CSV、GitHub 共享上游原始文件缓存                     |
| `data/cache/locations.json` | Cloudflare 机房位置数据库缓存                           |
| `data/results/cdn/`         | CDN / CN2 / CMIN2 等扫描结果                            |
| `data/results/unqualified/` | 未达标结果                                              |
| `data/results/proxyip/`     | ProxyIP 结果                                            |
| `data/results/mihomo/`      | Mihomo / EdgeTunnel 检测结果                            |
| `data/results/exports/`     | 应用生成的导出文件                                      |
| `data/tmp/`                 | 下载、解压和合并过程中的临时文件                        |

## CN2 / CMIN2 候选与 ProxyIP 来源

CN2（AS4809）与 CMIN2（AS58807）的 CIDR 网段按当前 BGP 公告更新。选择 CN2 / CMIN2 时，程序也会复用社区优选列表，对唯一 IP 使用 64 个 Go worker 在本地进行起源 ASN 最长前缀匹配，不逐个发起网络探测；只有 IP 自身起源 ASN 精确命中目标网络时才进入对应补充候选。

ProxyIP 默认组合会从所有已注册 ProxyIP 来源复用缓存与统一解析器，按来源轮询、去重后最多取 1500 条；单个来源不可用不阻断其他来源。

## 下载

前往 [GitHub Releases](https://github.com/sinspired/CloudflareBestIP/releases/latest) 下载最新版本。Release 标题使用版本号，文件按平台和架构区分。

iOS 默认发布包不能直接安装，需自行签名侧载；也可根据系统版本选择巨魔、常规侧载或越狱环境中的安装方式。说明见 [iOS 安装指南](docs/ios-signing.md)。

## 自动更新

- **Windows / macOS / Linux 桌面版**：启动后检查更新，之后每 6 小时检查一次。只有发现新版本时才打开 Wails 更新窗口；下载、校验和安装由更新器完成，应用会在准备好后提示重启。
- **Android**：启动后检查更新，之后每 24 小时检查一次。发现新版本时显示提醒并提供通用 APK 下载链接，安装需要用户确认。

## 快速使用

### 桌面 GUI

1. 从 Releases 下载对应系统和架构的 GUI 安装包或免安装包。
2. 打开程序，在 **CDN IP** 页面选择内置地址库，或导入自己的 IP 文件。
3. 设置端口、并发数、延迟和下载速度要求，然后开始检测。
4. 在结果中查看 IP、机房、ISP、延迟和速度；按需复制 TXT 或下载 CSV。

支持的常见输入格式：

```text
104.16.0.1
104.16.0.1:443
104.16.0.1:443#备注
104.16.0.0/24
```

ZIP 文件可以包含多个 TXT / CIDR 文件。单独 IP、`IP:端口`、带 `#备注` 的地址和 CIDR 均可作为候选输入。

### ProxyIP

在 **ProxyIP** 页面选择 API 服务，也可填写自定义 Worker 根地址；自定义地址优先，留空时使用下拉框所选服务。程序会自动识别本项目 Worker、ToiCF、CMLiu、OTC 新接口或旧版 OTC `?ip=` 协议。API 服务右侧的 info 图标可查看接口来源。自建 Worker 时，按照 [`Worker 部署说明`](deploy/proxyip-worker/README.md) 操作。

### Mihomo / EdgeTunnel

在 **Mihomo** 页面粘贴你有权使用的节点 URI 或订阅内容，选择原节点、ProxyIP 注入或 Server 替换模式，再开始检测。ProxyIP 注入与 Server 替换的作用位置不同，请按实际用途选择。

### CLI

下载与当前系统和 CPU 架构匹配的 `CloudflareBestIP-cli_*` 文件，在终端运行。常用参数可通过 `-h` 查看。

```powershell
# Windows x64：检测内置地址库
.\CloudflareBestIP-cli_windows_x86_64.exe -file all -num 10

# 检测指定 IP
.\CloudflareBestIP-cli_windows_x86_64.exe -ip "1.1.1.1,1.0.0.1" -port 443
```

Linux x64 对应文件名为 `CloudflareBestIP-cli_linux_amd64`，运行前执行 `chmod +x`。ARM64 和 macOS 请下载相应架构的 CLI 文件。

CLI 默认输出 `result.csv`。ASN / ISP 信息可使用 `-api`、`-proxycheck-key`、`-iplocate-key`、`-ipdata-key` 配置相应服务的 API Key；完整参数列表以 `CloudflareBestIP-cli -h` 为准。

## 内置 IP 地址库与数据来源

内置地址库会从上游获取候选数据。第三方列表的测试地区、运营商、筛选条件和更新时间各不相同，可能失效。

| 来源          | 内容                                                                              | 上游 / 维护者                                                                         |
| ------------- | --------------------------------------------------------------------------------- | ------------------------------------------------------------------------------------- |
| CMliu         | 中转 IP 总包和汇总列表                                                            | [cmliu](https://github.com/cmliu)                                                     |
| IPDB          | Proxy IP、Best Proxy、Best CF、Cloudflare IPv4 / IPv6 候选                        | [ymyuuu/IPDB](https://github.com/ymyuuu/IPDB)                                         |
| SVIP-S        | 高速优选和全部可用列表；测试环境为中国陕西移动                                    | [svip-s/cloudflare_ip](https://github.com/svip-s/cloudflare_ip)                       |
| LancelotRar   | 电信线路扫描 Top 100                                                              | [LancelotRar/best-cf-ips](https://github.com/LancelotRar/best-cf-ips)                 |
| CleanIP       | 电信、联通、移动等社区候选聚合                                                    | [CleanIP](https://cleanip.io/cf-best-ip)                                              |
| Hubbylei      | 独立 Cloudflare 优选 IP 清单                                                      | [hubbylei/bestcf](https://github.com/hubbylei/bestcf)                                 |
| Ahang         | Cloudflare 优选 IP:端口列表，含上游地区/测速注释                                  | [ahang39/router](https://github.com/ahang39/router)                                   |
| OTC + DanFeng | 汇总 OTC 与 DanFeng 社区的日常优选、扫描附件和 ProxyIP 数据（频道以导出记录为准） | tg 频道                                                                               |
| CFnew         | Cloudflare 官方网段中的社区 ProxyIP 实测；日本 / 香港 / 新加坡分区                | [byJoey/cfnew-ipdb](https://github.com/byJoey/cfnew-ipdb)                             |
| Cloudflare    | 官方 IPv4 / IPv6 地址段                                                           | [IPv4](https://www.cloudflare.com/ips-v4) · [IPv6](https://www.cloudflare.com/ips-v6) |

Cloudflare 机房代码和位置数据参考 [LufsX 的 Cloudflare 数据中心 IATA 列表](https://github.com/LufsX/Cloudflare-Data-Center-IATA-Code-list)，并以 Cloudflare 的 [Locations 数据](https://speed.cloudflare.com/locations) 作为来源之一。IP 的 ASN、ISP 和网络类型信息默认通过无需 API Key 的 [IP Info](https://ip-info.com/docs) 与 [NoToolkit IP→ASN](https://api.notoolkit.com/try/ip) 查询，并以 [SeeIP](https://seeip.org/) 和 [ipapi.is 匿名接口](https://ipapi.is/free-tier.html) 补充；配置 API Key 后，还可使用 [ipapi.is](https://ipapi.is/)、[proxycheck.io](https://proxycheck.io/)、[iplocate.io](https://iplocate.io/) 和 [ipdata.co](https://ipdata.co/) 获取更完整的 VPN、代理及机房分类。免费数据的覆盖范围以各服务实际返回字段为准。

## 从源码构建

### 环境要求

- Go **1.27.4**（以 `go.mod` 为准）
- [Wails v3.1.0](https://wails.io/)
- Node.js 22 和 pnpm 12
- 对应平台的原生构建工具链；Android / iOS 还需要相应 SDK、NDK、JDK 或 Xcode

安装 Wails CLI：

```bash
go install github.com/wailsapp/wails/v3/cmd/wails3@latest
```

在项目根目录构建：

```bash
# CLI
wails3 task build:cli

# 当前操作系统的桌面 GUI
wails3 task build
```

构建任务会安装前端依赖、生成 Wails bindings 并构建前端。程序和安装包统一输出到 `bin/`。

Windows 安装包示例：

```powershell
wails3 task windows:package GUI_VERSION=v2.0.0 ARCH=amd64
```

Android 发布包需要配置固定签名文件和 GitHub Actions Secrets，步骤见 [`docs/android-signing.md`](docs/android-signing.md)。各平台高级构建任务见根目录 `Taskfile.yml` 和 `build/*/Taskfile.yml`。

## 鸣谢

感谢以下项目和维护者提供 IP 数据、探测实现或基础组件：

- **IP 数据**：[CMliu](https://github.com/cmliu)、[ymyuuu/IPDB](https://github.com/ymyuuu/IPDB)、[SVIP-S](https://github.com/svip-s/cloudflare_ip)、[LancelotRar](https://github.com/LancelotRar/best-cf-ips)、[CleanIP](https://cleanip.io/cf-best-ip) 和 [Cloudflare](https://www.cloudflare.com/)。
- **实际使用的 OTC 分享 API**：服务节点为 [`llllllll.loc.cc`](https://llllllll.loc.cc)、[`proxyip.otc.xyz.ci`](https://proxyip.otc.xyz.ci)、[`proxyip.otc.kz.ci`](https://proxyip.otc.kz.ci) 和 [`proxyip.otc.pvf.cc`](https://proxyip.otc.pvf.cc)，相关分享与维护信息见 [OTC Telegram 频道](https://t.me/otcfxq)。目前未找到能够确认属于该 API 服务的公开 GitHub 源码仓库，因此不将其他第三方仓库误标为其源码。
- **兼容的 ProxyIP API**：[CMLiu / CF-Workers-CheckProxyIP](https://github.com/cmliu/CF-Workers-CheckProxyIP)（[Telegram 频道](https://t.me/CMLiussss_channel)）、[ToiCF / CF-Workers-CheckProxyIP](https://github.com/ToiCF/CF-Workers-CheckProxyIP)（[Telegram 频道](https://t.me/Enkelte_notif)）。项目兼容其公开 API 协议；自建 Worker 复用 ToiCF 的 TLSClientMini，并参考 CMLiu 的证书 SAN/CN 检查与真实 TCP/TLS/HTTP 探测方式。API 路由、DNS 输入、并发调度和结果适配由本项目维护。
- **机房位置数据**：[LufsX / Cloudflare-Data-Center-IATA-Code-list](https://github.com/LufsX/Cloudflare-Data-Center-IATA-Code-list)。
- **代理协议实现**：[Mihomo](https://github.com/MetaCubeX/mihomo)；桌面及移动应用框架：[Wails](https://github.com/wailsapp/wails)。
- [OTC](https://t.me/otcjlq) 、 [DanFeng](https://t.me/danfeng_chat) 频道
- [RIPEstat Announced Prefixes API](https://stat.ripe.net/docs/data-api/api-endpoints/announced-prefixes/)：按 ASN 获取当前公告的 BGP 前缀，用于动态 CIDR 候选库。
- [PeeringDB AS58807](https://www.peeringdb.com/asn/58807)、[AS4809](https://www.peeringdb.com/asn/4809)、[AS9929](https://www.peeringdb.com/asn/9929)、[AS10099](https://www.peeringdb.com/asn/10099)：核对 CMIN2、CN2、联通 CUII / CUG 的 ASN 网络名称；ASN 不用于证明 GIA/GIA-E 的实际路由质量。
- [AS906 / DMIT 的 BGP 概况](https://pikonetwork.com/asn/AS906)：辅助核对 DMIT 网络公告信息。
- [Cloudflare 官方 IPv4 / IPv6 地址范围](https://www.cloudflare.com/ips/)：官方 Cloudflare CIDR 来源。

## CDN 地址库与线路来源

CDN 来源分为官方网段盲扫、运营商 CIDR、精品线路 IP:端口、三网优选样本、社区优选和自定义来源。官方网段盲扫只包含 Cloudflare 官方 IPv4 + IPv6 CIDR；运营商网段在列表下方按 ASN 独立展示，用户每次单选一个运营商网段，避免一次性展开全部运营商网段。精品线路、三网优选和社区来源均为单项选择，并各提供一个“检测本分类全部”预设；预设只合并当前分类，不跨类合并。自定义分类支持勾选本地文件、HTTP(S) 链接和手动 IP；手动 IP 固定列在列表顶部。HTTP(S) 地址支持批量添加，并允许省略协议、使用 Markdown 链接或尖括号格式。

### Go 原生逐跳线路检测

线路检测由程序直接完成，无需安装或调用系统的 `ping`、`tracert`、`traceroute` 等外部命令。

自动精品线路扫描最多同时检测 32 个目标，所有检测任务共用每秒 150 个探测包的上限（不是每个目标各 150 个）。每个目标按网络跳点顺序逐一检测，每跳最多采集 3 个样本，最多检测 32 跳。候选排序使用抽样线路检测，最多并行 12 个目标，同样受每秒 150 个探测包的全局上限约束。

线路结果用于识别路径中能够观测到的运营商网络节点，不代表整条连接都由该运营商承载。部分路由器或网络可能不回应探测，因此未检测到线路不等于线路一定不存在。命中一个跳点可作为线路线索，命中多个跳点则是更强的证据；RIPE 复核仅作辅助参考。

默认运行日志只输出逐跳检测汇总，避免大量 IP 的逐目标诊断挤满日志。需要提交故障日志时，可在启动程序前设置环境变量 `CLOUDFLAREBESTIP_TRACE_DEBUG=1`，即可保留并输出每个目标的探测后端、TTL 响应、错误和耗时明细。Windows PowerShell 示例：`$env:CLOUDFLAREBESTIP_TRACE_DEBUG="1"; .\CloudflareBestIP.exe`。

### 线路与 CIDR 参考项目

- [Raymond520888/ip-Batch-Track](https://github.com/Raymond520888/ip-Batch-Track)：参考其运营商线路与 ASN 映射。
- [ipverse/as-ip-blocks](https://github.com/ipverse/as-ip-blocks)：当前运营商 CIDR 的主要聚合前缀来源。
- [RouteViews ASN API](https://api.routeviews.org/docs/)：独立的路由观测补充来源；匿名请求需限制为每秒 1 次，且只覆盖其参与的部分全球采集视图。
- [nxtrace/NTrace-core](https://github.com/nxtrace/NTrace-core)：路由跟踪与网络测量工具。
- [Medium1992/MikroTik_IPlist](https://github.com/Medium1992/MikroTik_IPlist)：RouterOS 地址列表/路由脚本项目。

第三方代码和数据仍分别适用其上游许可证及使用条款。Worker 上游代码的许可证说明见 [`deploy/proxyip-worker/THIRD_PARTY_NOTICES.md`](deploy/proxyip-worker/THIRD_PARTY_NOTICES.md)。

## 反馈与许可

- 问题反馈与功能建议：[GitHub Issues](https://github.com/sinspired/CloudflareBestIP/issues)
- 项目讨论与更新：[GitHub Releases](https://github.com/sinspired/CloudflareBestIP/releases)
  第三方代码和数据分别适用其上游许可证及使用条款；Worker 上游代码的具体说明见 [`THIRD_PARTY_NOTICES.md`](deploy/proxyip-worker/THIRD_PARTY_NOTICES.md)。

本工具用于网络连通性测试和学习研究。请仅检测你拥有或获准使用的 IP、Worker 和代理节点，并遵守所在地法律法规及相关服务条款。
