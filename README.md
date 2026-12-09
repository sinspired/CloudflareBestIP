# CloudflareBestIP

[![Go](https://img.shields.io/github/go-mod/go-version/sinspired/CloudflareBestIP?logo=go)](https://github.com/sinspired/CloudflareBestIP/blob/main/go.mod)
[![Release](https://img.shields.io/github/v/release/sinspired/CloudflareBestIP?display_name=tag&logo=github)](https://github.com/sinspired/CloudflareBestIP/releases/latest)
[![Build](https://github.com/sinspired/CloudflareBestIP/actions/workflows/create_release.yml/badge.svg)](https://github.com/sinspired/CloudflareBestIP/actions/workflows/create_release.yml)

CloudflareBestIP 是一个使用 Go 编写的 Cloudflare IP 优选与代理检测工具，提供桌面 GUI、CLI，以及 Android 和 iOS 构建包。

它不只检测 IP 是否能连接，还可以测试延迟、下载速度、Cloudflare CDN 连通性、出口 IP 和网络属性；也可以通过 Worker 筛选 ProxyIP，并使用 Mihomo 对 EdgeTunnel 节点进行真实代理验证。

## 📸 预览

### 💻 桌面端
![desktop](./docs/img/gui.png)

### 📱 移动端

![mobile](./docs/img/mobile.png)

## 功能

### CDN IP 优选

- 使用内置 IP 地址库，也支持导入本地 TXT、ZIP、CIDR 文件或填写自定义下载地址。
- 并发检测 TCP 连通性、TLS / HTTP 响应、延迟和下载速度。
- 显示 Cloudflare 官方公布的 CDN 网段归属、机房位置、国家地区、ASN、ISP / Company 和网络类型等信息。Cloudflare ASN 所有权与官方 CDN 网段是两种不同信息。
- 支持国家筛选、延迟和速度门槛、并发控制及结果数量限制。
- 可设置自有域名作为 TLS SNI；默认 HTTP Host 与 SNI 相同，探测路径为 `/`。EdgeTunnel 节点的 `host` 或 `path` 不同时，可在高级选项中分别填写 HTTP Host 和传输路径。
- 自定义域名探测会直连候选 IP:端口，并检查 Cloudflare 响应。带 `CF-Ray` 的根路径 404 代表请求已到达 Cloudflare 边缘，不代表 EdgeTunnel 应用路径可用；需要验证具体隧道路径时，应填写订阅节点中的 `path`。
- 可复制或导出 `IP:端口#备注`，也可下载包含完整检测数据的 CSV。

### Worker ProxyIP 筛选

通过独立 Cloudflare Worker 或 OTC 公开 API 检查 ProxyIP 候选地址。检测服务只有两种操作模式：**自动**使用内置 Wasmer OTC API；**手动**填写一个 API 根地址，由程序并发识别本项目 Worker、ToiCF、CMLiu 兼容接口或通用 OTC `?ip=` 协议。已失效或未经验证的公共 API 不作为内置选项。CDN 结果可单独检测 ProxyIP 能力，并按可用、无效、跳过（官方 IP）和异常 / 未检测筛选和排序。只有命中 Cloudflare 公布的官方 CDN CIDR 才跳过；ASN 组织归属未知或显示为 Cloudflare，都不能替代 CIDR 匹配，也不会阻止实际探测。

ProxyIP 预筛选不等于 EdgeTunnel 端到端验证。客户端访问 ProxyIP 检测 API 时，依次尝试系统代理、环境变量代理和直连；如果通过代理访问，会在日志中明确提示。这只影响 API 请求，不改变远端 Worker 对候选 IP 的直连探测。CDN、DNS 和 Mihomo 检测不共用这条代理链路。

自建 Worker 使用 `cloudflare:sockets` 建立候选 IP 的原始 TCP 连接，并通过内嵌 TLSClientMini 在用户态完成带 SNI 的 TLS 握手；要求叶子证书可解析且 SAN/CN 与探针域名匹配、探针返回 HTTP 200 和有效公网出口 IP。这里检查证书主机名，但不验证 CA 链、签名或有效期；这不等于完整 PKI 信任验证。IPv4 或 IPv6 任一探针通过即判定候选可用。ASN、网络组织和出口位置属于补充情报，不参与有效性判定。只执行 TCP/TLS 与 IPv4 / IPv6 出口探测，不包含 ChatGPT / Claude 专项检测。ChatGPT 等解锁检测仅保留在 Mihomo 节点检测中。Worker 应部署为 **Workers Module Worker**，不能部署成 Snippets。项目提供独立 API-only Worker 和部署脚本，详见 [`deploy/proxyip-worker/README.md`](deploy/proxyip-worker/README.md)。

### Mihomo / EdgeTunnel 真实代理检测

支持粘贴 VLESS 等节点 URI、订阅链接、Base64 订阅，以及 Clash / Mihomo YAML。可分别执行：

- **原节点检测**：验证原始节点的代理链路。
- **ProxyIP 注入**：在 EdgeTunnel 节点 Path 中注入 ProxyIP，检查 Worker 出口及 Cloudflare CDN 访问情况。
- **Server 替换**：替换客户端连接的 Server 地址，验证候选入口是否可用。

检测结果以代理链路、Cloudflare CDN 和服务解锁结论为主，详细请求状态和错误信息收纳在检测详情中。支持 ChatGPT / OpenAI、Google、YouTube、Netflix、Disney+、Gemini、TikTok 等目标，并可选测速。

**ProxyIP 和 Server 不是同一个位置：** ProxyIP 是 Worker 访问 Cloudflare CDN 时使用的回退地址；Server 是客户端连接的入口地址。Cloudflare 官方公布的 CDN IP 可以作为 Server 候选，但不应作为 ProxyIP 中转候选；ProxyIP 候选应使用非 Cloudflare 官方 CDN 地址。ASN 组织归属（例如某个 ASN 注册组织显示为 Cloudflare）与是否属于 Cloudflare 官方 CDN 前缀分别判断。解锁标签反映检测端点返回的地区和可访问性信号，不保证账号登录、订阅权益或每项产品功能均可使用。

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
| iOS           | `CloudflareBestIP-ios-device*.ipa`         | 是否可直接安装取决于发布包是否已使用有效 Apple 证书和描述文件签名 |
| CLI           | `CloudflareBestIP-cli_*`                   | Windows、Linux、macOS 多架构命令行程序                            |

Windows 免安装版仍需要 WebView2 Runtime。Linux 压缩包需要系统提供 GTK 4 和 WebKitGTK 6.0。macOS 首次运行可能受到 Gatekeeper 提示；当前发布包没有 Developer ID 签名和公证。Android APK 可直接安装，AAB 主要用于应用商店。iOS 设备安装需要有效签名和匹配的描述文件。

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

在 **ProxyIP** 页面选择「自动」或「手动」。自动模式使用内置 Wasmer API；手动模式填写 API 根地址，程序会识别本项目 Worker、ToiCF、CMLiu 兼容接口或通用 OTC 格式。地址留空时仍使用内置 Wasmer API。CDN 测速完成后，也可在结果区单独执行 ProxyIP 检测。需要自建 Worker 时，按照 [`Worker 部署说明`](deploy/proxyip-worker/README.md) 操作。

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
| Cloudflare  | 官方 IPv4 / IPv6 地址段                                    | [IPv4](https://www.cloudflare.com/ips-v4) · [IPv6](https://www.cloudflare.com/ips-v6) |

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
- **ProxyIP 检测实现**：[CMLiu / CF-Workers-CheckProxyIP](https://github.com/cmliu/CF-Workers-CheckProxyIP) 和 [ToiCF / CF-Workers-CheckProxyIP](https://github.com/ToiCF/CF-Workers-CheckProxyIP)。自建 Worker 复用 ToiCF 的 TLSClientMini，并按 CMLiu 的方式检查证书 SAN/CN 和执行真实 TCP/TLS/HTTP 探测；项目自行维护 API 路由、DNS 输入、并发调度和结果适配。
- **机房位置数据**：[LufsX / Cloudflare-Data-Center-IATA-Code-list](https://github.com/LufsX/Cloudflare-Data-Center-IATA-Code-list)。
- **代理协议实现**：[Mihomo](https://github.com/MetaCubeX/mihomo)；桌面及移动应用框架：[Wails](https://github.com/wailsapp/wails)。

第三方代码和数据仍分别适用其上游许可证及使用条款。Worker 上游代码的许可证说明见 [`deploy/proxyip-worker/THIRD_PARTY_NOTICES.md`](deploy/proxyip-worker/THIRD_PARTY_NOTICES.md)。

## 反馈与许可

- 问题反馈与功能建议：[GitHub Issues](https://github.com/sinspired/CloudflareBestIP/issues)
- 项目讨论与更新：[GitHub Releases](https://github.com/sinspired/CloudflareBestIP/releases)
  第三方代码和数据分别适用其上游许可证及使用条款；Worker 上游代码的具体说明见 [`THIRD_PARTY_NOTICES.md`](deploy/proxyip-worker/THIRD_PARTY_NOTICES.md)。

本工具用于网络连通性测试和学习研究。请仅检测你拥有或获准使用的 IP、Worker 和代理节点，并遵守所在地法律法规及相关服务条款。

## v11 CDN 多维筛选

基于 `CloudflareBestIP_ui-mihomo-proxyip-fixes-v10.zip` 增加 CDN 检测结果的多维筛选。筛选菜单采用与 ProxyIP Tab 一致的分标签结构，包含：

- 地区
- 网络类型
- ProxyIP 状态（可用、无效、官方 IP 跳过、未检测 / 异常）
- IP 属性（原生、广播、未知）
- Cloudflare 官方网段归属（官方、非官方、未知）
- 测速结果（达标、未达标、未测速）
- TLS（TLS、非 TLS）

不同筛选维度之间使用 AND 关系，同一维度内多选使用 OR 关系。筛选按钮计数汇总已选条件数量，单个标签页可独立清除对应条件。CDN 扫描不提供流媒体或 AI 解锁检测，因此没有增加无实际数据来源的“解锁”筛选项。
