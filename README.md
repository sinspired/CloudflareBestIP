> License: GPL-3.0-only. See [LICENSE](LICENSE).

# CloudflareBestIP

[![Go Version](https://img.shields.io/github/go-mod/go-version/sinspired/CloudflareBestIP?logo=go&label=Go)](https://github.com/sinspired/CloudflareBestIP)
[![Release Version](https://img.shields.io/github/v/release/sinspired/CloudflareBestIP?display_name=tag&logo=github&label=Release)](https://github.com/sinspired/CloudflareBestIP/releases/latest)
[![GitHub repo size](https://img.shields.io/github/repo-size/sinspired/CloudflareBestIP?logo=github)
](https://github.com/sinspired/CloudflareBestIP)
[![GitHub last commit](https://img.shields.io/github/last-commit/sinspired/CloudflareBestIP?logo=github&label=最后提交：)](https://github.com/sinspired/CloudflareBestIP)

[![build and release](https://github.com/sinspired/CloudflareBestIP/actions/workflows/create_release.yml/badge.svg)](https://github.com/sinspired/CloudflareBestIP/actions/workflows/create_release.yml)

CloudflareBestIP 采用go编写的小工具。能够自动下载知名的几个ip库，自适应识别文件格式进行测速优选。

如设置了domain和token，优选ip结果可直接上传到云端，实现自动化更新。


支持跨平台编译。

## 📸 预览

![preview](./docs/img/gui.png)

# 安装与构建

项目同时提供命令行版和 Wails 桌面版，共用同一套测速引擎。需要 Go 1.27.4、Wails v3.1.0、Node.js 和 pnpm。

构建 CLI（会自动创建 `bin/`）：

```powershell
wails3 task build:cli
```

或者

```powershell
go build -trimpath -buildvcs=false -ldflags="-w -s" -o ./bin/cloudflarebestip.exe ./cmd/cli
```

构建并运行桌面版：

```powershell
wails3 task run:desktop
```

单独构建 Windows 桌面程序：

```powershell
wails3 task build:desktop
```

构建 Windows GUI 与 NSIS 安装包（可传入语义化版本）：

```powershell
wails3 task build:windows GUI_VERSION=v1.2.3
wails3 task package:windows GUI_VERSION=v1.2.3
```

构建 Android Debug APK（默认 arm64，Windows / Linux / macOS 均可交叉编译）：

```powershell
wails3 task build:android ARCH=arm64 GUI_VERSION=v1.2.3
```

构建 Android Release APK 或 AAB：

```powershell
wails3 task package:android ARCH=arm64 GUI_VERSION=v1.2.3
wails3 task bundle:android ARCH=arm64 GUI_VERSION=v1.2.3
```

GitHub Actions 发布 Android 正式包前，需要配置四项 Android 签名 Secrets，生成方法见 [Android 发布签名](docs/android-signing.md)。

Windows 构建需要安装 Android SDK、JDK 和 NDK，并配置 `ANDROID_HOME` / `ANDROID_SDK_ROOT`、`ANDROID_NDK_HOME`。NDK 使用 `windows-x86_64` 工具链；`ARCH=arm64` 面向实体设备，`ARCH=amd64` 面向 x86_64 模拟器。Android 使用 NDK 启用 CGO，通过系统 Bionic/netd 解析 DNS，以保留系统 Private DNS、VPN DNS 和网络配置；Manifest 声明 `INTERNET` 与 `ACCESS_NETWORK_STATE`，时区从 `persist.sys.timezone` 读取，并通过 `time/tzdata` 提供时区数据库。Go 链接参数启用 16 KB page-size 兼容。

所有本地程序与安装包统一输出到 `bin/`；`build/` 仅保存平台构建资源和脚本。

也可以直接生成前端绑定并构建：

```powershell
cd cmd/gui
wails3 generate bindings -clean
cd frontend
pnpm install
pnpm run build
```

## ProxyIP Worker 筛选

ProxyIP 与普通 CDN IP 测速是两种不同任务。ProxyIP 模式支持 CMLiu 与 ToiCF 两种 API 协议：**CMLiu 为默认主方案**，ToiCF `/probe` 为兼容方案。程序会识别粘贴的完整 `/probe?candidate=...` 测试 URL，并清除 README 示例候选参数，改为 POST 批量提交真正的候选地址。

- CMLiu：调用 `POST /resolve-batch`（每批最多 15 个输入）和 `POST /check`（每批最多 12 个候选）；DNS / TXT 展开由 Worker 执行。
- ToiCF：调用 `POST /probe`，每批最多 8 个候选；API 本身没有 `/resolve-batch`，域名仅使用本机 DNS 的 A / AAAA 记录展开，不支持 TXT 记录。
- 两种协议都执行真实 TCP / TLS / HTTP 探测。`/cdn-cgi/trace` 只能作为辅助观测，不能单独作为 ProxyIP 可用性的通过标准。
- 如果 API 返回 `connect() is not available in Snippets`，程序会标记为 Worker 运行环境不支持 TCP Sockets，不会误报为候选 IP 失效。必须部署为 Cloudflare Workers Module Worker，不能部署成 Snippets。
- 默认预填 CMLiu 社区探针；公共服务可能被 WAF、BIC、Access 或限流策略阻止。遇到 403/1010 时，建议部署本仓库的 API-only Worker 并使用自有 Custom Domain。API-only 不是绕过 Cloudflare 安全盾的方法。
- `deploy/proxyip-worker/` 提供本仓库维护的 API 网关源码、源码复制入口，以及 Windows PowerShell / macOS / Linux 部署脚本。部署脚本下载 CMLiu 上游探测核心（其 `LICENSE` 标为 GPL-3.0，但 README 仍写 MIT，许可证声明冲突见第三方说明），使用本仓库 `worker-api.js` 隐藏网页 UI，只暴露 `/health`、`/resolve`、`/resolve-batch`、`/check` JSON API，并支持可选 `API_TOKEN`、CORS 和批量限制。
- ToiCF 兼容资料：<https://github.com/ToiCF/CF-Workers-CheckProxyIP>；CMLiu 主方案：<https://github.com/cmliu/CF-Workers-CheckProxyIP>。

Worker 预筛选不等于真实 EdgeTunnel 代理验证。端到端验证仍需提供有权使用的 EdgeTunnel 节点订阅/URI，再由 Mihomo 对原始节点或注入 ProxyIP 的节点变体执行连接和媒体检测。

## Stage 9 Android WebView 与交互优化

- IP 地址库、结果筛选、ProxyIP 来源和 Worker 配置下拉框统一使用自绘列表，避免旧版 Android WebView 调用简陋的系统 Spinner；支持触摸滚动、键盘方向键、Home/End 和标签点击打开。
- Android 复制优先尝试 Clipboard API，失败后调用原生 ClipboardManager，最后回退到隐藏 textarea + `execCommand("copy")`。
- 日志继续使用固定容量环形缓冲区，最多保留 10,000 行、日志抽屉最多渲染最近 1,200 行；进度期间只对任务级错误、停止和完成显示单条短暂通知，逐 IP / 单地址库错误留在完整日志中。
- GitHub 下载内置 18 个代理候选地址，由项目内的 `internal/githubproxy` 并发校验内容哈希、测速并缓存可用代理；IP 库文件、位置数据库及 Mihomo GitHub 订阅在官方地址失败后自动回退，非 GitHub 域名保持原请求路径。
- 主题切换同步调用 `application.Mobile.SetStatusBar()`，调整 Android 状态栏图标明暗和背景色；复制文本优先调用 Go 绑定的原生 `CopyToClipboard(text) bool` 并检查真实返回值，再回退 Clipboard API 和传统 WebView 复制方式；各阶段写入可见调试日志。
- IP 地址库的手动路径/下载 URL 输入放入“高级”折叠区，日常使用只需选择地址库或浏览文件。
- 全局移除按钮和控件焦点 outline，旧 WebView 的 Flexbox gap 使用运行时检测与 margin 降级。

## Stage 8 修复记录

- 运行日志增加“复制日志”按钮；复制范围是本次完整日志（最多保留 10,000 行），不受界面仅显示最近 1,200 行的限制。
- IP 库下载请求优先协商 HTTP/2，并使用与当前 Edge/Chromium 主版本一致的导航请求头；成功和失败日志均显示 HTTP 协议版本，便于判断是否仍被 Cloudflare 安全策略拦截。
- CleanIP `IP:port#运营商/地区备注` 格式增加回归测试；解析时仅使用 `#` 前的 IP 和端口，备注不会影响候选地址。
- Windows Android 构建在没有 `cygpath` 时也会把 `D:\...` / `C:\...` SDK、NDK 路径转换为 Git Bash 可访问的 `/d/...` 路径；同时支持 `ANDROID_NDK_HOME` 和 `ANDROID_NDK_ROOT`。

## Stage 6 修复记录

- 修复下载测速在采样超时后丢弃已下载字节、导致测速速度被记为 0 的回归；超时/主动停止时保留部分样本，其他读取错误记录具体原因。
- 下载测速请求增加同源 Referer/Origin 与浏览器 Fetch 请求头；HTTP 403 会记录 CF-Ray 和精简响应信息，区分远端安全策略拒绝与实际下载速度不足。
- 下载采样时长从响应头到达后开始计时，单次采样最多 10 秒；连接错误产生的部分样本仅供诊断，不计入达标结果。
- CleanIP 元数据下载尝试使用系统代理和浏览器导航请求头；若遇到需要 JavaScript/浏览器验证的 Cloudflare Challenge，Go 原生 HTTP 客户端仍无法完成验证，可先在浏览器下载 TXT 后从 GUI 选择本地文件。
- 结果页同时显示未达标与失败节点，低于 1 MB/s 的速度保留 4 位小数。
- Wails bindings 生成不再强制设置 `GOOS`，使用宿主 Go 工具链；Android 的 `GOOS=android` 和 NDK 仅用于 `.so` 编译。
- 通过 `app.SetIcon` 设置 Windows 原生应用图标，复用当前项目 Logo。

## IP 地址库

GUI 的“IP 地址库”下拉框会列出程序内置来源，也可以通过“浏览文件”选择本地 TXT / ZIP 文件，或在输入框填写本地路径、HTTP(S) 下载地址。自定义远程地址会先下载到临时目录并验证文件内容；内置库仅按来源名触发下载更新，本地文件即使与内置库同名，也不会被远程文件覆盖。

当前内置来源共 13 个：

- **CMliu**：`txt.zip`（分端口、分地区的 ZIP）和 `cm.txt`（`all.txt` 汇总列表）。
- **IPDB**：Proxy、Best Proxy、Best CF，以及 Cloudflare IPv4 / IPv6 候选。
- **Cloudflare 官方网段**：IPv4、IPv6 CIDR，仅作为完整地址范围，不是预先测过的优选 IP。
- **SVIP-S**：高速优选、全部可用两种列表；上游测试环境为中国陕西移动。
- **LancelotRar**：电信线路独立扫描 Top 100 列表。
- **CleanIP**：第三方电信、联通、移动候选聚合。

社区优选结果依赖上游测试地区和运营商，不代表本机实际延迟或下载速度；建议选择少量候选做本地复测。来源可能调整或停止服务，GUI 允许直接填写新的 HTTP(S) 地址，无需等待程序发版。

# 参数说明

**CloudflareBestIP** 可以接受以下参数：

- -ip 直接检测ip地址
- -file IP地址文件名称(_.txt或_.zip) (default "txt.zip")
- -outfile 输出文件名称(自动设置) (default "result.csv")
- -port 默认端口 (default 443)
- -num 测速结果数量 (default 6)
- -dlall 对所有延迟合格的 IP 执行下载测速
- -speedlimit 最低下载速度(MB/s) (default 5)
- -max 延迟检测最大并发数 (default 200)
- -speedtest 下载测速协程数量,设为0禁用测速 (default 1)
- -tcplimit TCP 平均延迟上限(ms) (default 2000)
- -httplimit HTTP 延迟上限(ms) (default 9999)
- -iplib 为true时检查ip库中的文件并依次下载 (default false)
- -mulnum 多协程测速造成测速不准，可进行倍数补偿 (default 1)
- -tls 是否启用TLS (default true)
- -url 测速文件地址 (default "speed.cloudflare.com/\_\_down?bytes=200000000")
- -country 国家代码(US,SG,JP,DE...)，以逗号分隔，留空时检测所有
- -not 排除的国家代码(US,SG,JP,DE...)
- -domain 上传地址，默认为空,用Text2KV项目建立的简易文件存储storage.example.com (default "")
- -token 上传地址的Text2KV项目token(default "")
- -api ipapi.is API Key，支持逗号分隔多个 Key (default "")
- -cidr-samples 每个 CIDR 随机抽样的 IP 数量 (default 64)
- -losslimit TCP 丢包率上限 (default 0.5)
- -gpt 检测 IP 是否可用于 ChatGPT (default false)

命令行键入 `-h` 获取帮助，例如 `bin/CloudflareBestIP-cli.exe -h`。

# 运行

在终端中运行以下命令来启动程序：

### 不带参数运行

Linux

```shell
./bin/CloudflareBestIP-cli
```

Windows

```pwsh
./bin/CloudflareBestIP-cli.exe
```

默认参数会检测网络情况（请关闭代理），之后会自动下载默认ip库并自动测速

### 设置参数

```pwsh
./BestipTest.exe -tcplimit=300 -httplimit=300 -speedlimit=5 -tls=true -port=443 -iplib=false -max=1000 -speedtest=5 -file="txt.zip" -outfile="result_源文件名.csv" -num=10 -dlall=false -countries="US,Sg,DE" -not="HK" -domain="" -token="" -api=""
```

请替换参数值以符合您的实际需求。

**注意：**

`-domain="x.xxx.com"` 和 `-token="password"`,当优选结果 >0 时会提示是否上传优选ip结果到云端，需要输入域名和token。可以参考<https://github.com/sinspired/CF-Workers-TEXT2KV> 自行搭建文件存储服务

`api` 请自行至 <https://ipapi.is/> 申请，用于获取优选IP的ASN信息

**文件格式：**

支持txt格式和zip格式，部分zip文件程序可以自动解压、合并、去重。支持的ip格式如下：

- 单行ip的txt文件，程序按照指定的端口进行检测
- `ip:port` 格式的txt文件，程序会识别ip和端口号；也支持 `ip:port#备注`，会忽略 `#` 后面的注释
- CIDR 格式的ip文件
- 如果是从FOFA等网站下载的文件，可以把文件名设置为`ASN-Tls-PORT.txt`，把多个文件打包成一个`zip`文件,程序可以直接识别解压，然后根据文件名的tls状态和端口号检测。Tls 的值为0或1，对应false/true。
- 使用参数 `-ip=""` 检测 `ip` 或 `ip:port` 格式的ip，多个IP使用 `,` 分割

**命名规范：**

`-file` 参数应遵循以下命名规范

- txt文件，可命名为 ip*filename.txt，程序会识别"*"切出filename，以便设置输出文件名 result_filename.csv
- zip文件，直接filename.zip
- -outfile，建议使用 `result_"源文件名".csv` 格式

**输出结果：**

优化了命令行界面输出，可以直观查看程序执行情况，优选ip结果存入 `result_"源文件名".csv` 中。

关于 ASN 信息 ，可自行至 https://ipapi.is/ 申请api，程序默认会判断优选 iP 的iso及company信息，会对IP类型进行简单判断。比如“商宽”、“机房”等。

如顺利获取 asn 信息，理想的 IP 国家格式将被设置为：`US-Uni商务-CF-209242丨FileName`，未获取到 asn 信息会回退为 `US`

# 最新发行版下载

[![Release Detail](https://img.shields.io/github/v/release/sinspired/CloudflareBestIP?sort=date&display_name=release&logo=github&label=Release)](https://github.com/sinspired/CloudflareBestIP/releases/latest)

## 桌面端结果导出

桌面端检测完成后，结果区默认显示并导出全部通过 TCP/HTTP 检测的有效节点；测速提前结束时，尚未完成下载测速的存活节点也会保留，并标记为“未测速”。可以切换为“达标优选”只导出达到最低速度阈值的节点。

- **复制 TXT / 下载 TXT**：输出 `IP:端口#名称`。名称使用短标签标记 IP/机房国家、机房、`TLS/NoTLS`、原生/广播、网络类型、速度和延迟；完整 Company / ASN 仍保留在结果表格与 CSV 中，避免导入 EdgeTunnel 时备注过长。
- **下载 CSV**：输出完整结构化数据，包含 IP、端口、TLS、位置、ISP / Company、ASN、IP 属性、TCP/HTTP 延迟、下载速度、测速状态、是否达标及对应的 EdgeTunnel 导入行，适合归档或二次处理。
- **复制日志**：复制本次运行的完整日志，不受界面只保留最近若干行的显示限制。

底部状态栏统一显示当前检测阶段、进度、完成数量和存活节点数；日志与结果区使用独立滚动区域。

Mihomo 实测使用项目内的轻量订阅解析与 HTTP 检测实现，并直接复用项目已经依赖的 Mihomo `adapter.ParseProxy`；不再直接依赖 `github.com/sinspired/subs-check-pro/v3`。

# 鸣谢及相关仓库

[cmliu](https://github.com/cmliu)、[ToiCF](https://github.com/ToiCF)

部分逻辑参考相关仓库

[cmliu/CF-Workers-CheckProxyIP](https://github.com/cmliu/CF-Workers-CheckProxyIP)、[ToiCF/CF-Workers-CheckProxyIP](ToiCF/CF-Workers-CheckProxyIP)

### 📣 使用交流，功能讨论，issue 反馈，新版本通知

- > Telegram 群组：[subs-check性能版](https://t.me/subs_check_pro)⁠
- > Telegram 频道：[关注频道](https://t.me/sinspired_ai)⁠

# 免责声明

本工具仅供学习和研究使用，不鼓励或支持任何非法活动。使用者应自行承担风险并遵守相关法律法规。
