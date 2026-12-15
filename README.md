# CloudflareBestIP

[![Go](https://img.shields.io/github/go-mod/go-version/sinspired/CloudflareBestIP?logo=go)](https://github.com/sinspired/CloudflareBestIP/blob/main/go.mod)
[![Release](https://img.shields.io/github/v/release/sinspired/CloudflareBestIP?display_name=tag&logo=github)](https://github.com/sinspired/CloudflareBestIP/releases/latest)
[![Build](https://github.com/sinspired/CloudflareBestIP/actions/workflows/create_release.yml/badge.svg)](https://github.com/sinspired/CloudflareBestIP/actions/workflows/create_release.yml)

CloudflareBestIP 是一个使用 Go 编写的 Cloudflare IP 优选与代理检测工具，提供桌面 GUI、CLI，以及 Android 和 iOS 构建包。

它不只检测 IP 是否能连接，还可以测试延迟、下载速度、Cloudflare CDN 连通性、出口 IP 和网络属性；也可以通过 Worker 筛选 ProxyIP，并使用 Mihomo 对 EdgeTunnel 节点进行真实代理验证。真实代理检测只提供基本功能，更多需求或目前都搞不定的话请使用 [Subs Free](https://github.com/sinspired/subs-free)

![preview](./docs/img/preview.png)


## CDN 地址库与线路来源

CDN 来源分为官方网段、运营商 CIDR、精品线路 IP:端口、三网优化样本和社区优选。运营商网段从 IPVerse ASN IPv4 / IPv6 聚合文件、RIPEstat 公告前缀和 RouteViews ASN API 并发获取；多源合并去重后再按每前缀样本数和总候选上限抽样。RouteViews 匿名 API 按每秒一次限流，且其采集点只是全球路由视图的一部分；用户提供的 `ip-Batch-Track` 硬编码前缀只作为补充种子，不代表完整 ASN 地址空间。

TG-Proxy-Fetcher（[skfoa/tg-proxy-fetcher](https://github.com/skfoa/tg-proxy-fetcher)）聚合 OTC 与 DanFeng 社区来源。CN2 / CMIN2 优化线路只读取 `data/scan_ips.csv`、`data/cf_ips.csv` 中逐行入口 `asn` 精确命中的候选，以及 GitHub Contents API 实际列出的 `AS4809_*.txt` / `AS58807_*.txt` 专属扫描附件；不把混合 `scan_ips.txt` 当作精品线路来源，也不猜测专属文件名。选择线路时还会对社区优选缓存做 64 worker 本地起源 ASN 预筛，不逐 IP 发网络请求。普通 Cloudflare Anycast IP 通常起源于 AS13335；它的起源 ASN 不等于本机到它的路径 ASN。ProxyIP 的 `proxyip.csv` / `exit_asn` 仍属于独立流程，出口 ASN 不当作 CDN 入口 ASN。

多来源下载支持并发：同一个上游文件使用共享缓存，不同文件独立缓存；运营商网段综合扫描最多并发检查 4 个上游，每个 ASN 并发请求 IPVerse IPv4 / IPv6、RIPEstat 与 RouteViews（RouteViews 自身执行全局 1 请求/秒节流）。CN2 / CMIN2 优化线路不使用 CleanIP 的“电信/移动”标签，也不使用 TG 的混合 `scan_ips.txt` 存活池冒充目标线路；只接受 TG 结构化 CSV 中逐行入口 `asn` 精确命中，以及上游目录 API 确认存在的 `AS4809_*.txt` / `AS58807_*.txt` 专属附件。选择 CN2 / CMIN2 时，程序还会准备全部内置社区 CDN 候选缓存（新鲜文件直接复用，最多 4 个来源并发更新），随后用本机缓存的 BGP 最长前缀对社区候选执行 64 worker 的纯本地 ASN 起源筛选；每个来源最多读取 100,000 个 IP（最终联网测速仍受全局候选上限控制），只把真实起源 ASN 为 AS4809 / AS58807 的 IP 放入对应线路候选，并排除 Cloudflare 官方 AS13335 Anycast 地址。该筛选不运行 traceroute、不打开命令行窗口，也不证明访问路径经过某 ASN。BGP 前缀缓存独立维护，24 小时内复用，更新失败最多使用 7 天内有效旧缓存。普通社区优选保留 Hubbylei、Ahang、CleanIP 等通用候选，由本机重新测速。ProxyIP Tab 默认组合复用所有内置 ProxyIP 兼容 IP 库，按来源轮询去重，最多预取 1500 个端点。所有下载列表、缓存、结果和临时文件统一进入项目 `data/` 分类目录；旧版根目录文件会在首次运行时迁移。完整文件结构、线路映射和来源扩展约定见 [`docs/ip-library-sources.md`](docs/ip-library-sources.md)。

### 线路与 CIDR 参考项目

- [Raymond520888/ip-Batch-Track](https://github.com/Raymond520888/ip-Batch-Track)：参考其运营商线路与 ASN 映射；其中的静态前缀仅作为补充种子，不替代实时 BGP 公告数据。
- [ipverse/as-ip-blocks](https://github.com/ipverse/as-ip-blocks)：当前运营商 CIDR 的主要聚合前缀来源。
- [RouteViews ASN API](https://api.routeviews.org/docs/)：独立的路由观测补充来源；匿名请求需限制为每秒 1 次，且只覆盖其参与的部分全球采集视图。
- [nxtrace/NTrace-core](https://github.com/nxtrace/NTrace-core)：路由跟踪与网络测量工具，可供未来路径分析参考，不作为 CIDR 数据源。
- [Medium1992/MikroTik_IPlist](https://github.com/Medium1992/MikroTik_IPlist)：RouterOS 地址列表/路由脚本项目，可供未来导入格式扩展参考，当前不直接作为 CIDR 输入。


## 功能

### CDN IP 优选

- 使用内置 IP 地址库，也支持导入本地 TXT、ZIP、CIDR 文件或填写自定义下载地址。
- IP 地址库按官方网段、运营商网段、精品线路、三网优化、社区优选五类组织；分类之间分别记住上次选择，单次任务仍采用单一来源或明确的综合来源。三网优化只代表第三方在电信/联通/移动测试环境中的表现，不等于 CN2 / CMIN2 等 ASN 认证。
- 精品线路从 `skfoa/tg-proxy-fetcher` 获取；覆盖 CMIN2、CMI、CN2、联通 9929 / 10099，以及 DMIT、搬瓦工、Aeza、ByteVirt 等上游明确列出的 VPS 扫描附件。线路候选按结构化 CSV 入口 ASN 筛选；对应的机房附件只有上游实际生成时才可下载。没有匹配数据时来源会降级显示，不把普通 Cloudflare Anycast 候选冒充精品线路。
- 线路 CIDR 并发从 IPVerse ASN 聚合文件与 RIPEstat 获取公告前缀，按前缀抽样并经过同一 Go 扫描器的 TCP / TLS / HTTP / Cloudflare 特征及下载速度验证。AS4809 只标注 CN2 网络，不凭 ASN 推断 GIA / GIA-E；AS25820 标注 IT7 网络并说明与 BandwagonHost 的关联。
- GitHub 数据下载优先使用系统代理；GitHub Proxy 回退使用 `Proxy:nil` 绕过系统代理。数据文件上限 50 MiB，下载验证成功后才替换旧缓存。
- 并发检测 TCP 连通性、TLS / HTTP 响应、延迟和下载速度。
- 显示 Cloudflare 官方公布的 CDN 网段归属、机房位置、国家地区、ASN、ISP / Company 和网络类型等信息。Cloudflare ASN 所有权与官方 CDN 网段是两种不同信息。
- 支持国家筛选、延迟和速度门槛、并发控制及结果数量限制。
- 可设置自有域名作为 TLS SNI；默认 HTTP Host 与 SNI 相同，探测路径为 `/`。EdgeTunnel 节点的 `host` 或 `path` 不同时，可在高级选项中分别填写 HTTP Host 和传输路径。
- 自定义域名探测会直连候选 IP:端口，并检查 Cloudflare 响应。带 `CF-Ray` 的根路径 404 代表请求已到达 Cloudflare 边缘，不代表 EdgeTunnel 应用路径可用；需要验证具体隧道路径时，应填写订阅节点中的 `path`。
- 可复制或导出 `IP:端口#备注`，也可下载包含完整检测数据的 CSV。

### Worker ProxyIP 筛选

通过 Cloudflare Worker 或 OTC 检测服务检查 ProxyIP 候选。内置「OTC 运营商」地址库直接读取 TG-Proxy-Fetcher 的 `data/proxyip.csv`，按结构化字段 `net_type=isp` 提取运营商原生宽带，再转换为统一 IP:端口；不再依赖可能未生成的 `data/proxyip/〖ISP_运营商原生宽带〗.txt` 附件。自动模式使用内置服务，也可填写自定义 API 地址；自定义地址优先。手动模式必须填写 API 地址，程序会自动识别接口协议。

支持本项目 Worker、ToiCF、CMLiu、OTC 分享接口及旧版 OTC / Wasmer API。检测以接口返回的有效性字段为准，HTTP 200 不代表候选可用。域名会由程序解析，无需手动填写 IP。超时、临时错误或响应格式异常会标记为“异常 / 未检测”，不会直接判为无效。

CDN 结果可单独检测 ProxyIP，并按可用、无效、官方 IP 和异常 / 未检测筛选。只有命中 Cloudflare 官方 CDN 网段才会跳过；ASN 显示为 Cloudflare 不代表地址属于官方网段。本机 Cloudflare Trace 最多 48 路并发，只检查可达性，不测速。

ProxyIP 预筛不等于代理端到端验证。客户端访问检测 API 时会依次尝试系统代理、环境代理和直连；远程 Worker 仍独立探测候选地址。自建 Worker 使用真实 TCP/TLS/HTTP 探测，IPv4 或 IPv6 任一探针通过即判为可用；证书只检查主机名，不验证完整 CA 信任链。Worker 需部署为 **Workers Module Worker**，不能部署为 Snippets。部署方法见 [`deploy/proxyip-worker/README.md`](deploy/proxyip-worker/README.md)。

### Mihomo / EdgeTunnel 真实代理检测

支持粘贴 VLESS 等节点 URI、订阅链接、Base64 订阅，以及 Clash / Mihomo YAML。可分别执行：

- **原节点检测**：验证原始节点的代理链路。
- **ProxyIP 注入**：在 EdgeTunnel 节点 Path 中注入 ProxyIP，检查 Worker 出口及 Cloudflare CDN 访问情况。
- **Server 替换**：替换客户端连接的 Server 地址，验证候选入口是否可用。

CDN 扫描设置提供「下载测速」开关：关闭后仍执行 TCP / TLS / HTTP 连通性检测，但跳过下载采样，保留未测速结果，便于大批量候选先筛选再决定是否测速；「扫描后自动检测 ProxyIP」可独立关闭，关闭后扫描结束不会自动请求远程 API，仍可在结果区手动触发。两个开关默认开启，关闭状态会保存；旧版设置文件首次升级时会迁移为开启。

结果重点显示代理测活、Cloudflare CDN 和平台可用性；详细状态与失败原因可在卡片详情中查看。支持 ChatGPT / OpenAI、Google、YouTube、Netflix、Disney+、Gemini 和 TikTok，并可选测速。

**ProxyIP 是回退中转地址，Server 是客户端连接入口。** Cloudflare 官方 CDN IP 可作为 Server 候选，不应作为 ProxyIP 候选。ASN 组织名称不能代替官方网段判断。平台标签仅表示检测端点返回的地区和可访问性，不保证账号权益或全部功能可用。

## 本地数据目录

桌面版所有运行数据统一存放在项目/程序目录下的 `data/`：

| 目录 | 内容 |
|---|---|
| `data/ip-lists/` | 各内置 IP 库下载文件、CIDR、ASN 证据 sidecar 与解压列表 |
| `data/cache/sources/` | TG CSV、GitHub 共享上游原始文件缓存 |
| `data/cache/locations.json` | Cloudflare 机房位置数据库缓存 |
| `data/results/cdn/` | CDN / CN2 / CMIN2 等扫描结果 |
| `data/results/unqualified/` | 未达标结果 |
| `data/results/proxyip/` | ProxyIP 结果 |
| `data/results/mihomo/` | Mihomo / EdgeTunnel 检测结果 |
| `data/results/exports/` | 应用生成的导出文件 |
| `data/tmp/` | 下载、解压和合并过程中的临时文件 |

旧版直接写在项目根目录的 `ip_*.txt`、`result*.csv`、位置数据库和共享 CSV 缓存会在新版首次启动时迁移到对应目录；已有 `data/` 中较新的文件优先保留。`data/` 已加入 `.gitignore`，不会混入源码提交。

## CN2 / CMIN2 候选与 ProxyIP 来源

CN2（AS4809）与 CMIN2（AS58807）的 CIDR 网段按当前 BGP 公告更新；扫描这些网段产生的是地址候选，不保证每个地址都提供 Cloudflare 服务。选择 CN2 / CMIN2 时，程序也会复用社区优选列表，对唯一 IP 使用 64 个 Go worker 在本地进行起源 ASN 最长前缀匹配，不逐个发起网络探测；只有 IP 自身起源 ASN 精确命中目标网络时才进入对应补充候选。Cloudflare 官方 Anycast 地址通常属于 AS13335，即使用户访问它的路径经过 CN2 / CMIN2，也不会变成 AS4809 / AS58807 起源地址。要判断访问路径经过哪个 ASN，需要独立 traceroute / Looking Glass / AS_PATH 测量，不能由目标 IP 的归属 ASN 推断。普通 CDN 扫描不自动启动 traceroute。

ProxyIP 默认组合会从所有已注册 ProxyIP 来源复用缓存与统一解析器，按来源轮询、去重后最多取 1500 条；单个来源不可用不阻断其他来源。

## 下载

前往 [GitHub Releases](https://github.com/sinspired/CloudflareBestIP/releases/latest) 下载最新版本。Release 标题使用版本号，文件按平台和架构区分。

| 平台          | 文件                                       | 说明                                                              |
| ------------- | ------------------------------------------ | ----------------------------------------------------------------- |
| Windows x64   | `CloudflareBestIP-windows-amd64-setup.exe` | 安装版                                                            |
| Windows x64   | `CloudflareBestIP-windows-amd64.exe`       | 免安装 GUI                                                        |
| Windows ARM64 | `CloudflareBestIP-windows-arm64-setup.exe` | 安装版                                                            |
| Windows ARM64 | `CloudflareBestIP-windows-arm64.exe`       | 免安装 GUI                                                        |
| macOS         | `CloudflareBestIP-macos-*.app.zip`         | Intel / Apple Silicon，当前发布包未进行 Developer ID 签名和公证   |
| Linux         | `CloudflareBestIP-linux-*.deb`             | Debian / Ubuntu 等发行版安装包                                    |
| Linux         | `CloudflareBestIP-linux-*.tar.gz`          | 通用压缩包；桌面环境需要 GTK 4 和 WebKitGTK 6.0                   |
| Android       | `CloudflareBestIP-android-universal.apk`   | 通用 APK，可直接安装                                              |
| Android       | `CloudflareBestIP-android-universal.aab`   | Android App Bundle，用于应用商店发布                              |
| iOS           | `CloudflareBestIP-ios-device-unsigned.ipa` | 设备版 IPA；默认未提供可直接安装的签名，需自行侧载或使用兼容方案 |
| CLI           | `CloudflareBestIP-cli_*`                   | Windows、Linux、macOS 多架构命令行程序                            |

Windows 免安装版仍需要 WebView2 Runtime。安装版默认安装到 `%LOCALAPPDATA%\Programs\Cloudflare Best IP` 子目录。Linux 压缩包需要系统提供 GTK 4 和 WebKitGTK 6.0。macOS 首次运行可能受到 Gatekeeper 提示；当前发布包没有 Developer ID 签名和公证。Android APK 可直接安装，AAB 主要用于应用商店。iOS 默认发布包不能直接安装，需自行签名侧载；也可根据系统版本选择巨魔、常规侧载或越狱环境中的安装方式。说明见 [iOS 安装指南](docs/ios-signing.md)。

Release 中的 `checksums-cli.txt` 和 `checksums-platform.txt` 可用于校验下载文件。

## 自动更新

- **Windows / macOS / Linux 桌面版**：启动后检查更新，之后每 6 小时检查一次。只有发现新版本时才打开 Wails 更新窗口；下载、校验和安装由更新器完成，应用会在准备好后提示重启。
- **Android**：启动后检查更新，之后每 24 小时检查一次。发现新版本时显示提醒并提供通用 APK 下载链接，安装需要用户确认。
- **Linux DEB**：建议通过系统包管理器更新；Linux tar.gz、Windows 免安装版和 macOS 应用包需要放在当前用户可写的目录中。Windows 新版安装包采用当前用户安装范围，以支持免管理员权限更新；此前安装在 Program Files 的旧版需要重新安装一次用户级安装包。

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

### Worker ProxyIP

在 **ProxyIP** 页面选择「自动」或「手动」。自动模式可从内置 Wasmer API 和 OTC 分享的四个服务节点中选择；自定义 API 地址优先于下拉选择，留空才使用所选服务。手动模式必须填写自定义 API 根地址，程序会自动识别本项目 Worker、ToiCF、CMLiu、OTC 新接口或旧版 OTC `?ip=` 协议。OTC 新接口会分别显示反代检测结果与是否同时为有效优选。CDN 测速完成后，也可在结果区单独执行 ProxyIP 检测。需要自建 Worker 时，按照 [`Worker 部署说明`](deploy/proxyip-worker/README.md) 操作。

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

内置地址库会从上游获取候选数据。第三方列表的测试地区、运营商、筛选条件和更新时间各不相同，不能代表你的本地网络表现；建议把它们作为候选来源，再用本机网络复测。

| 来源        | 内容                                                       | 上游 / 维护者                                                                         |
| ----------- | ---------------------------------------------------------- | ------------------------------------------------------------------------------------- |
| CMliu       | 中转 IP 总包和汇总列表                                     | [cmliu](https://github.com/cmliu)                                                     |
| IPDB        | Proxy IP、Best Proxy、Best CF、Cloudflare IPv4 / IPv6 候选 | [ymyuuu/IPDB](https://github.com/ymyuuu/IPDB)                                         |
| SVIP-S      | 高速优选和全部可用列表；测试环境为中国陕西移动             | [svip-s/cloudflare_ip](https://github.com/svip-s/cloudflare_ip)                       |
| LancelotRar | 电信线路扫描 Top 100                                       | [LancelotRar/best-cf-ips](https://github.com/LancelotRar/best-cf-ips)                 |
| CleanIP     | 电信、联通、移动等社区候选聚合                             | [CleanIP](https://cleanip.io/cf-best-ip)                                              |
| Hubbylei    | 独立 Cloudflare 优选 IP 清单                               | [hubbylei/bestcf](https://github.com/hubbylei/bestcf)                                |
| Ahang       | Cloudflare 优选 IP:端口列表，含上游地区/测速注释            | [ahang39/router](https://github.com/ahang39/router)                                  |
| TG-Proxy-Fetcher（OTC + DanFeng） | 独立社区仓库（非 OTC 官方仓库），汇总 OTC 与 DanFeng 社区的日常优选、扫描附件和 ProxyIP 数据（频道以导出记录为准） | [skfoa/tg-proxy-fetcher](https://github.com/skfoa/tg-proxy-fetcher) |
| CFnew       | Cloudflare 官方网段中的社区 ProxyIP 实测；日本 / 香港 / 新加坡分区 | [byJoey/cfnew-ipdb](https://github.com/byJoey/cfnew-ipdb)                         |
| Cloudflare  | 官方 IPv4 / IPv6 地址段                                    | [IPv4](https://www.cloudflare.com/ips-v4) · [IPv6](https://www.cloudflare.com/ips-v6) |

地址库分类、TG-Proxy-Fetcher 实际使用文件、入口 ASN 筛选、共享缓存及后续增加其他优化线路仓库的方法见 [IP 地址库分类与数据来源](docs/ip-library-sources.md)。社区候选均由本机 Go 扫描器重新检测；ProxyIP 候选仍走现有 Worker / Mihomo 验证流程。线路标签用于筛选候选，不代表路由质量保证。

Cloudflare 机房代码和位置数据参考 [LufsX 的 Cloudflare 数据中心 IATA 列表](https://github.com/LufsX/Cloudflare-Data-Center-IATA-Code-list)，并以 Cloudflare 的 [Locations 数据](https://speed.cloudflare.com/locations) 作为来源之一。IP 的 ASN、ISP 和网络类型信息默认通过无需 API Key 的 [IP Info](https://ip-info.com/docs) 与 [NoToolkit IP→ASN](https://api.notoolkit.com/try/ip) 查询，并以 [SeeIP](https://seeip.org/) 和 [ipapi.is 匿名接口](https://ipapi.is/free-tier.html) 补充；配置 API Key 后，还可使用 [ipapi.is](https://ipapi.is/)、[proxycheck.io](https://proxycheck.io/)、[iplocate.io](https://iplocate.io/) 和 [ipdata.co](https://ipdata.co/) 获取更完整的 VPN、代理及机房分类。免费数据的覆盖范围以各服务实际返回字段为准。

## 从源码构建

### 环境要求

- Go **1.27.4**（以 `go.mod` 为准）
- [Wails v3.1.0](https://wails.io/)
- Node.js 22 和 pnpm 10
- 对应平台的原生构建工具链；Android / iOS 还需要相应 SDK、NDK、JDK 或 Xcode

安装 Wails CLI：

```bash
go install github.com/wailsapp/wails/v3/cmd/wails3@v3.1.0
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

第三方代码和数据仍分别适用其上游许可证及使用条款。Worker 上游代码的许可证说明见 [`deploy/proxyip-worker/THIRD_PARTY_NOTICES.md`](deploy/proxyip-worker/THIRD_PARTY_NOTICES.md)。

## 反馈与许可

- 问题反馈与功能建议：[GitHub Issues](https://github.com/sinspired/CloudflareBestIP/issues)
- 项目讨论与更新：[GitHub Releases](https://github.com/sinspired/CloudflareBestIP/releases)
  第三方代码和数据分别适用其上游许可证及使用条款；Worker 上游代码的具体说明见 [`THIRD_PARTY_NOTICES.md`](deploy/proxyip-worker/THIRD_PARTY_NOTICES.md)。

本工具用于网络连通性测试和学习研究。请仅检测你拥有或获准使用的 IP、Worker 和代理节点，并遵守所在地法律法规及相关服务条款。

## 外部数据源与方法参考

- [skfoa/tg-proxy-fetcher](https://github.com/skfoa/tg-proxy-fetcher)：独立社区采集项目，聚合 OTC 与 DanFeng 频道，并输出日常优选、结构化扫描 CSV、可选 per-AS TXT 和 ProxyIP 数据；本项目只请求已确认存在的可选文件，不动态猜测 ASN 文件名。
- [RIPEstat Announced Prefixes API](https://stat.ripe.net/docs/data-api/api-endpoints/announced-prefixes/)：按 ASN 获取当前公告的 BGP 前缀，用于动态 CIDR 候选库。
- [PeeringDB AS58807](https://www.peeringdb.com/asn/58807)、[AS4809](https://www.peeringdb.com/asn/4809)、[AS9929](https://www.peeringdb.com/asn/9929)、[AS10099](https://www.peeringdb.com/asn/10099)：核对 CMIN2、CN2、联通 CUII / CUG 的 ASN 网络名称；ASN 不用于证明 GIA/GIA-E 的实际路由质量。
- [AS906 / DMIT 的 BGP 概况](https://pikonetwork.com/asn/AS906)：辅助核对 DMIT 网络公告信息。
- [Cloudflare 官方 IPv4 / IPv6 地址范围](https://www.cloudflare.com/ips/)：官方 Cloudflare CIDR 来源。
