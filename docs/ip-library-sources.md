# IP 地址库分类与数据来源

## 分类与使用方式

CDN 地址库分为五类，名称保持简短，说明文字展示实际扫描方法：

- `official-cidr`：Cloudflare 官方 IPv4 / IPv6 CIDR 网段。
- `line-cidr` / `line-cidr-bundle`：运营商与机房 BGP CIDR 网段，只进行 CIDR 抽样，不混入预筛 IP:端口 候选。
- `optimized-line` / `optimized-line-bundle`：精品线路 IP:端口 候选，包括 CMIN2、CMI、CN2、联通线路，以及 DMIT、搬瓦工、Aeza、ByteVirt 等 VPS 扫描附件；不是 CIDR 盲扫。
- `tri-network-cdn`：三网优化样本，例如 WeTest、UOUIN、CleanIP、SVIP、Lancelot。来源按电信/联通/移动某个测试环境或多个环境整理；它描述的是上游测试表现，不是 IP 起源 ASN 或本机路径证明。
- `community-cdn`：通用社区优选和多线路扫描池，例如 TG-Proxy-Fetcher 日常优选/扫描池、Hubbylei、Ahang、IPDB 等。
- `proxyip-community`：ProxyIP 候选，沿用现有 Worker / ProxyIP 检测和 Mihomo 验证链路，不进入 CDN 入口列表。

前端外部分类固定为「官方网段」「运营商网段」「精品线路」「三网优化」「社区优选」。点选分类后，来源下拉列表只显示该分类的单选来源；列表内保留搜索，不显示重复的快速筛选标签。每个分类独立记住最后选择的来源，切换到其他分类再切回时恢复上次选择。选择按钮在该分类尚未选择时显示「选择来源」，选中后直接显示来源名称；不会再单独展示一张“当前已选”卡片。

「运营商网段」里的 CMIN2 / CN2 / DMIT / 搬瓦工是对应网络公告的 BGP CIDR 前缀；「精品线路」里的同名来源则是 TG-Proxy-Fetcher（汇总 OTC + DanFeng）按入口 ASN 或实际机房附件整理的 IP:端口 候选。两类同名来源用途不同，故必须分开放置。选择“运营商网段综合”时只合并 CIDR 来源；选择“优选线路综合”时合并各线路的预筛 IP:端口 来源。CN2 / CMIN2 不再把 CleanIP 的“电信/移动”标签加入线路池；CleanIP 只保留在社区优选中供独立测速。

### 按来源类型自动推荐扫描参数

选择来源后会按来源的格式和规模类型设置建议值。以下是初始推荐值，不是硬性限制；用户手动修改的字段会优先保留，且按字段持久化，不会被切换来源覆盖。点击「恢复推荐参数」才会清除手动覆盖并重新套用当前来源的整组建议。空的手动覆盖清单也会保存，避免把上一轮自动推荐误认为用户手动修改。

| 来源类型 | 延迟并发 | 测速并发 | 优选数量 | 候选 IP 上限 | 每前缀抽样上限 | 下载测速 |
| --- | ---: | ---: | ---: | ---: | ---: | --- |
| Cloudflare 官方 IPv4 CIDR | 1,200 | 8 | 200 | 65,000 | 65,000 | 默认关闭 |
| Cloudflare 官方 IPv6 CIDR | 1,200 | 8 | 200 | 120,000 | 100,000 | 默认关闭 |
| 运营商 CIDR（单项或综合） | 1,200 | 8 | 200 | 120,000 | 100,000 | 默认关闭 |
| TG-Proxy-Fetcher 单条优化线路 | 800 | 10 | 100 | 5,000 | 不适用 | 默认开启 |
| TG-Proxy-Fetcher 多线路综合 | 900 | 12 | 150 | 10,000 | 不适用 | 默认开启 |
| TG-Proxy-Fetcher 日常优选 | 650 | 10 | 80 | 1,000 | 不适用 | 默认开启 |
| TG-Proxy-Fetcher 扫描池 / 大型社区池 | 800 | 10 | 120 | 10,000 | 不适用 | 默认开启 |
| 其他社区来源 | 700 | 10 | 100 | 5,000 | 不适用 | 默认开启 |
| 全部来源（跨分类） | 1,200 | 8 | 200 | 120,000 | 每个 CIDR 前缀最多 2 个 | 默认关闭 |

CIDR 的地址空间规模与实际候选数不是同一个概念。扫描器会从所有可获取的前缀中按“每前缀抽样数”和“候选 IP 上限”抽样，不会逐个枚举整个网段。当前项目内 Cloudflare 官方 IPv4 列表包含 15 个官方前缀，合并重叠后地址空间约 1,524,736 个 IPv4 地址；因此 65,000 是候选抽样上限，不是完整地址数量。IPv6 地址空间更大，默认候选上限提高到 120,000。实际扫描时会在日志输出下载到的 CIDR 前缀数、去重后的 IPv4 / IPv6 地址空间估算、该来源候选预算和每前缀抽样上限。

社区优选通常已有上游预筛，默认使用 1,000 / 5,000 / 10,000 档候选上限，避免无意义扩大候选池。运营商 CIDR 和官方网段盲扫成功率通常较低，因此默认使用更高候选上限，并关闭下载测速以先提高连通性筛选覆盖；用户可以随时打开下载测速。单个运营商网段可使用完整 120,000 候选预算；“运营商网段综合”会将 120,000 的总预算平均分配到 13 组来源，避免某个网络独占。全部来源模式为了兼顾社区预筛候选，每个 CIDR 前缀最多抽样 2 个。预设不改变端口、SNI、延迟阈值、国家过滤等其他参数。

## 新增独立社区候选源（round12）

在原有 IPDB、SVIP、WeTest、UOUIN、Lancelot 和 CleanIP 之外，社区优选分类新增两个直接读取上游 GitHub Raw 的来源，不经过 BestCF 导航镜像：

| 应用来源 | 上游原始文件 | 当前核验格式 | 刷新策略 | 证据边界 |
| --- | --- | --- | --- | --- |
| Hubbylei 优选 IP | `hubbylei/bestcf:bestcf.txt` | 纯 IP；本次读取到 10 条 | 本地缓存 1 小时 | 通用 Cloudflare 候选；扫描时使用应用默认端口并由本机重测，不提供 CN2 / CMIN2 ASN 证据。 |
| Ahang 路由优选 | `ahang39/router:all.txt` | `IP:端口#地区\|延迟\|速度`；本次读取到的记录包含注释字段 | 本地缓存 12 小时 | 通用优选候选；上游测速注释只保留为注释，不当成本机测量值，也不作为精确 ASN 证明。 |

两项均单独登记为 `community-cdn`，不会混入 `optimized-line` 或 ProxyIP。它们与原有数据源按 IP:端口 去重，随后仍走现有 TCP/TLS/HTTP 和下载测速流程。由于源清单可能随上游更新而增减，“本次读取到的行数”是核验快照，不是固定数量承诺。上游：<https://github.com/hubbylei/bestcf>、<https://github.com/ahang39/router>。

## 优化线路：TG-Proxy-Fetcher（OTC + DanFeng）

上游仓库：[skfoa/tg-proxy-fetcher](https://github.com/skfoa/tg-proxy-fetcher)。它是独立的社区自动采集项目，不是 OTC 官方仓库。上游 README 当前列出 `@otcfxq`（OTC）和 `@danfeng_chat`（DanFeng）；用户提供的历史/本地 CSV 样例还出现 `@otcjlq`。因此程序不依赖固定频道名，保留文件中的 `channel` 原值，仅用 `asn` / `ip` / `port` 字段筛选。因此，应用中的“OTC + DanFeng”是**同一仓库汇总的两个社区来源**，不是两个独立仓库或两个独立下载器。

### 本项目实际使用的文件

| 上游文件 | 应用用途 | 格式与筛选 |
| --- | --- | --- |
| `data/cf_ips.txt` / `data/cf_ips.csv` | 日常优选候选 | TXT 为 `IP:端口`；CSV 为结构化候选，含 `ip`、`port`、入口 `asn` 等字段，可按线路补充日常优选候选。 |
| `data/scan_ips.txt` / `data/scan_ips.csv` | 扫描附件汇总池 | TXT 为混合 `IP:端口` 候选；CSV 为结构化扫描记录，含入口 `asn` 与出口 `exit_asn` 等字段。 |
| `data/scan_ips/AS{ASN}_{ISP}.txt` | 按网络拆分附件 | 独立 TXT，每行 `IP:端口`。CN2 / CMIN2 通过 GitHub Contents API 读取目录清单，再按 `AS4809_` / `AS58807_` 前缀动态发现真实存在的文件；不猜测文件名。 |
| `data/proxyip.csv` | ProxyIP 结构化来源 | 含 `net_type`、入口 `asn` 与出口 `exit_asn`；OTC 运营商来源按 `net_type=isp` 筛选，出口线路来源按 `exit_asn` 筛选，两者不能混用。 |

**上游运行模式限制：** 当前 README 区分免登录 Web 模式与官方 API / MTProto 模式。Web 模式可填充日常 `cf_ips.*`；附件扫描池 `scan_ips.*`、按 ASN 拆分的 `scan_ips/AS*.txt` 以及 ProxyIP 附件池，需要上游配置官方 API 模式。也就是说，某个文件路径存在不代表每次上游运行都一定有内容；空文件/空表按“当前无数据”处理，不再通过 GitHub Proxy 对相同空文件反复重试。<https://github.com/skfoa/tg-proxy-fetcher>。

上游 README 将 `scan_ips.csv` 定义为扫描测速优选数据表，并列出入口 IP、端口、入口 `asn` 和真实出口 `exit_asn` 等字段。`asn` 表示候选入口 IP 的网络归属；`exit_asn` 表示穿透测试得到的真实出口网络。本项目的 CDN“优化线路”必须按入口 `asn` 筛选；ProxyIP 出口类目才使用 `exit_asn`。<https://github.com/skfoa/tg-proxy-fetcher>。

### 线路选项与共用文件的关系

当前优化线路不是每条线路都保证有独立文件，而是优先并发检查两份共享结构化文件，再按入口网络字段筛选：`data/scan_ips.csv`（扫描附件候选）和 `data/cf_ips.csv`（日常优选候选）。两份 CSV 使用不同的缓存身份，多个线路选项之间分别共享对应缓存；同一条线路还可以合并经确认存在的可选 ASN TXT 附件。

| 应用选项 | 入口筛选值 | 结构化文件 | 已确认存在的可选分组 TXT |
| --- | --- | --- | --- |
| CMIN2 | `AS58807` | `scan_ips.csv` + `cf_ips.csv` | 动态发现 `AS58807_*.txt`（如上游官方 API 模式已生成） |
| CMI | `AS58453` | 同上 | 当前目录快照未列出专用文件 |
| CN2 | `AS4809` | 同上 | 动态发现 `AS4809_*.txt`（如上游官方 API 模式已生成） |
| 联通 9929 | `AS9929` | 同上 | 当前目录快照未列出专用文件 |
| 联通 10099 | `AS10099` | 同上 | 当前目录快照未列出专用文件 |
| 搬瓦工相关 | `AS25820` | 同上 | `scan_ips/AS25820_BandwagonHost.txt` |
| DMIT | `AS906` | 同上 | `scan_ips/AS906_DMIT.txt` |

程序按每个文件的仓库与相对路径生成独立缓存身份，`scan_ips.csv`、`cf_ips.csv`、DMIT、Bandwagon、Aeza、ByteVirt TXT 与动态发现的 ASN 分组 TXT 各自缓存，不会串源。CN2 / CMIN2 每次在目录索引缓存过期后刷新 GitHub Contents API，筛选 `AS4809_*.txt` 或 `AS58807_*.txt`，只下载目录实际列出的文件；最多下载 12 个，且只允许同一仓库 `data/scan_ips/` 下的 Raw URL。多个同 ASN 文件以轮询方式合并，避免一个大型服务商文件独占候选上限。若目录 API 没有相应文件或上游尚未通过官方 API 模式生成附件，则记录明确日志并把该来源显示为暂无预筛候选；不使用混合存活扫描池冒充精品线路，也不猜测缺失文件。

**CN2 / CMIN2 的候选补充（round14–15 历史方案，round16 已收敛）：** round14 曾将 TG `data/scan_ips.txt` 的存活节点作为混合池兜底；round15 又加入 GitHub Contents API 动态发现 `data/scan_ips/AS{ASN}_{ISP}.txt` 专属附件。CMIN2 查找 `AS58807_*.txt`，CN2 查找 `AS4809_*.txt`；只有目录 API 确认存在时才下载，不猜文件名。round16 保留 CSV 逐行入口 `asn` 和真实存在的同 ASN 专属附件，但正式移除混合 `scan_ips.txt` 兜底；专属附件文件名仍只是上游分组声明，不代表本机 traceroute 的路径实测。

**ASN 专属扫描附件动态发现（round15 历史方案，round16 移除混合 fallback）：** 用户 round13 日志确认 CleanIP 的电信/移动分组虽然增加了 Cloudflare Anycast 候选，却没有提供 CN2 / CMIN2 路径证明，因此正式移出优化线路补充。代码通过 TG 仓库目录 API `https://api.github.com/repos/skfoa/tg-proxy-fetcher/contents/data/scan_ips?ref=main&per_page=100` 发现真实存在的 `AS58807_*.txt` / `AS4809_*.txt` 文件，最多并发下载 12 个，并限制 Raw URL 必须位于 `skfoa/tg-proxy-fetcher/main/data/scan_ips/`。round15 曾在专属文件缺失时退回混合存活池；round16 已正式删除这项 fallback。ASN 专属文件的证据以独立 `asnGroupFiles` sidecar 保存，来源说明明确是“文件名分组声明”；只有 CSV `asn` 字段才进入 CSV 专属清单，混合 `scan_ips.txt` 永不继承目标 ASN。

本机 TCP/HTTP 初筛后，最多选取最快的 12 个唯一 IP 运行系统 traceroute。每个响应 hop IP 用本地 AS4809 / AS58807 BGP CIDR 最长前缀索引识别其网络归属；只有实际观测到目标 ASN 的 hop，才将该 IP 标记为 `routeTargetHit` 并在下载测速、结果摘要与 CSV 中优先排序。这里是“逐跳 IP 起源 ASN 提示”，不是完整 AS_PATH、回程路由或 CN2 GIA / CMIN2 产品质量的证明。未命中也不等于路径一定未经过目标 ASN，因为中间路由器可能不回应、MPLS 可能隐藏跳点，或本地 BGP 缓存可能不完整。结果 CSV 新增 traceroute 状态、逐跳 ASN 序列、目标 ASN 命中、是否到达和跳数列；未抽测的候选显示“未探测”。ASN 专属文件名声明、结构化 CSV 逐行 `asn` 与本机 traceroute 跳点命中分别保存/展示，不互相冒充。

round12 的独立 BGP 冷启动能力仍保留，用于路线证据/Traceroute ASN 索引准备；不再用 AS4809 / AS58807 的起源前缀去过滤 CleanIP 的 Cloudflare 地址。选择 CN2 / CMIN2 时仍会同时确保存储 AS4809 与 AS58807 BGP CIDR 缓存，24 小时内复用，更新失败最多回退到最近 7 天内有效缓存；这些缓存不能代替逐跳 AS_PATH，也不把 CleanIP 运营商标签变成精确 ASN 证据。


**ASN 证据归属（round10 起）：** 合并后的 IP:端口 文件旁保存 `.evidence.json`，以候选文件 SHA-256 绑定本次结构化 CSV 实际命中的 IP 列表。只有 CSV `asn` 字段匹配的 IP 会获得入口 ASN 来源标记；分组 TXT 没有逐条 ASN 字段，只作为候选参加原有检测，不会继承同一来源的 `CSVASN` 标签。候选文件和 sidecar 哈希不一致、sidecar 缺失或版本不识别时，精确 ASN 标记失效，但候选仍可测速。扫描结果再将上游 CSV ASN、IP 情报 ASN 和本地 BGP 最长前缀 ASN 对照；不同来源不一致或有多起源歧义时不自动标注单一 ASN。

如果共享 CSV 下载成功，但筛选结果为 0，应用只提示“当前汇总表没有该线路的预筛候选”。这不表示该运营商网段没有可扫描地址；需要盲扫时，应切换到「运营商网段」中的对应 CIDR 来源。两类数据用途不同，不会在优化线路下载失败时自动把 CIDR 混进预筛列表。 若当前运行的是某个优化线路单项（如 CMIN2 / CN2）且共享表成功读取但没有匹配记录，应用会在任务结束后询问是否切换到对应 CIDR 网段盲扫。确认后会应用该 CIDR 档推荐参数，并保留用户手动覆盖；拒绝后，该优化线路在本次应用会话内暂时禁用，重启后恢复可选。若是网络下载失败、CSV 解析失败或上游超时，不会误触发 CIDR 自动询问。

上游 README 还列出 Akile、Aliyun、Tencent 等云厂商扫描附件，并给出 Aeza、ByteVirt 的具体 ASN 分组文件示例。本轮已将 Aeza（AS210644）与 ByteVirt（AS212336）纳入精品线路；Akile、Aliyun、Tencent 目前只作为上游提及的附件类型记录，后续需先核实稳定原始文件路径和表头，再注册独立来源。VPS 来源只表示机房候选，不会自动冠以 CN2 / CMIN2 等运营商线路名称。

上游 README 说明：免登录 Web 模式可抓取频道正文中的日常优选（`cf_ips.*`），但不能自动下载频道附件；`scan_ips.*` 与 `scan_ips/AS*.txt` 扫描附件池需要上游启用官方 API / MTProto 模式。应用无法替上游生成缺失数据；若 `scan_ips.csv` 为空或没有对应入口 ASN，程序会继续检查 `cf_ips.csv` 和已确认存在的可选 TXT。仍没有候选时，应使用运营商 CIDR 数据源，而不是反复请求不存在的单 AS 文件。<https://github.com/skfoa/tg-proxy-fetcher>。

### 新增优化线路仓库的扩展约定

未来加入其他优选仓库时，每个来源应显式注册以下信息：

1. **仓库与文件**：维护者/仓库 URL、稳定的原始文件 URL、格式（TXT / CSV / ZIP）和刷新周期。
2. **筛选规则**：整份文件直接导入，或从结构化字段按入口 ASN / 标签筛选；不要默认某仓库会提供 `ASxxxx_*.txt`。
3. **共享缓存身份**：同一文件派生的多个线路选项填写相同 `SharedSourceID`；不同仓库或不同文件使用不同 ID，避免重复下载，也避免缓存串源。
4. **解析与验证**：CSV 必须校验表头和必要字段；TXT 必须校验 IP:端口格式；只有格式确实不同才增加独立解析器。
5. **来源命名**：应用名称保持用户熟悉的线路名；副说明只交代来源、格式和大致规模，不把 ASN 文件名或内部字段暴露为主要名称。

新的仓库应先确认 README 中真实存在、可稳定读取的输出文件，再加入来源注册表与测试。目录索引/API 只能是有明确必要时的辅助发现机制，不能成为单条线路的必经请求。

### ProxyIP 的出口 ASN 与独立社区数据

TG-Proxy-Fetcher 的 `data/proxyip.csv` 同时记录入口 `asn` 与实际出站侧 `exit_asn` 等字段。ProxyIP 出口线路标签必须从 `exit_asn` 生成，候选地址仍取 `ip:port`；不能用 `asn` 字段筛选后再把结果标成“CMIN2 出口”或“CN2 出口”。

`xgonce/Cloudflare_IP` 的 `result.csv` 是另一类社区 ProxyIP 来源，程序使用 `cf-meta-ip` 和 `端口` 列，不使用原始 `IP` 列作为被测候选，也不将其归入 CN2 / CMIN2 / 9929。上游项目说明该数据约每 6 小时更新。

### 线路映射与可参考项目

- [Raymond520888/ip-Batch-Track](https://github.com/Raymond520888/ip-Batch-Track)：用户提供的 `RouteRules` 给出了线路标签和目标 ASN 的映射，可作为应用的线路名称/ASN 配置参考：AS4809（CN2 网络归属）、AS4812（电信 CN2）、AS4134（电信 163）、AS9929（联通 CUII/A 网）、AS58807（CMIN2）、AS58453（CMI）。这些标签是网络归属映射，不代表最终用户到目标 IP 的完整路由质量。
- 原项目 `HardcodedPrefixes` 只作为候选核验的参考，不直接照搬为当前 BGP 证明。当前代码只保留 AS4134 `202.97.0.0/16`、AS4837 `219.158.0.0/16`、AS9808 `221.183.0.0/16`、AS9929 `218.105.0.0/16` 及经较新路由快照收窄的 AS58807 `223.120.128.0/17` 少量种子；旧 AS58807 `223.120.0.0/16` 过宽，AS4809 `59.43.0.0/16` 仅来自旧 IRR route object，不再作为当前 BGP origin 证明。真正 CIDR 列表仍优先由 IPVerse / RIPEstat / RouteViews 动态合并，缓存版本不符时不参与 ASN 判定。
- [ipverse/as-ip-blocks](https://github.com/ipverse/as-ip-blocks)：适合作为主要 CIDR 文件源，提供每个 ASN 的 `ipv4-aggregated.txt`、`ipv6-aggregated.txt` 和 `aggregated.json`。应用直接并发下载 IPv4 / IPv6 raw 文件，不依赖 GitHub Contents API；该仓库只保留近 90 天仍有公告的 AS 目录，因此某个家族文件 404 时由 RIPEstat 和补充种子兜底。
- [nxtrace/NTrace-core](https://github.com/nxtrace/NTrace-core)：定位是路由跟踪与网络测量工具，可参考其路由路径与 IP 注释能力，不是 ASN 前缀清单提供者。其 ASN / 线路标签表用于结果标注参考；本项目单独维护线路映射，不把它当作 CIDR 来源，也不会仅凭 ASN 推断 GIA / GIA-E 等产品质量。若未来直接复用代码，需先评估许可证兼容性。
- [Medium1992/MikroTik_IPlist](https://github.com/Medium1992/MikroTik_IPlist)：汇集 iplist.opencck.org、MetaCubeX ASN / GeoIP 等源并生成 RouterOS `.rsc` 地址列表/路由脚本。可作为另一条潜在 ASN 数据支线；其输出不是纯 CIDR/TXT，且当前未逐一核实目标 ASN 的文件是否存在，因此本版先记录为待验证来源，不对每个 ASN 盲目请求可能不存在的脚本文件。
- [yu-929/Selected-by-Monte-Carlo](https://github.com/yu-929/Selected-by-Monte-Carlo)：用户提供的候选项目。本次执行环境未能读取该仓库的 README / 数据文件，因此不把它写成已接入的数据源；后续取得其文件结构和许可信息后，再判断它提供的是 CIDR 清单、采样算法还是已优选 IP 列表。

## 动态 ASN / BGP CIDR 盲扫

除 TG-Proxy-Fetcher 预筛选的 `IP:端口` 候选外，IP 库还提供动态 BGP 前缀来源。每个目标 ASN 会合并四类信息：IPVerse 每日更新的 ASN 聚合 IPv4 / IPv6 文件、RIPEstat Announced Prefixes API（`min_peers_seeing=1`）、RouteViews ASN API，以及 `ip-Batch-Track` 提供的少量人工补充种子。IPVerse、RIPEstat 与 RouteViews 请求并发进行；RouteViews 匿名 API 全局限制为每秒最多一次，因此多个 ASN 会排队访问该服务，而不影响另外两类来源的并发。成功结果合并去重后缓存 24 小时；某一方不可用时保留其他来源的有效数据，并在日志中显示局部失败。一次选择多个运营商来源时，最多并发检查 4 个地址库。IPVerse：<https://github.com/ipverse/as-ip-blocks>；RIPEstat：<https://stat.ripe.net/docs/data-api/api-endpoints/announced-prefixes/>；RouteViews API：<https://api.routeviews.org/docs/>。ASN 网络名称参考 [PeeringDB AS58807](https://www.peeringdb.com/asn/58807)、[AS4809](https://www.peeringdb.com/asn/4809)、[AS9929](https://www.peeringdb.com/asn/9929)、[AS10099](https://www.peeringdb.com/asn/10099)；DMIT 的 AS906 公告信息可参阅 [RIPE RIS 汇总](https://pikonetwork.com/asn/AS906)。这些注册和路由信息用于确认网络归属，不作为线路产品或真实去回程质量证明。

| IP 库 | ASN | 标签含义与限制 |
| --- | --- | --- |
| `CMIN2 网段` | AS58807 | China Mobile International / CMIN2 网络归属候选。 |
| `CMI 网段` | AS58453 | CMI 网络，与 AS58807 CMIN2 分开。 |
| `CN2 网段` | AS4809 | CN2 网络归属；不能仅凭 ASN 区分 GIA / GIA-E。 |
| `联通 9929 网段` | AS9929 | CUII 网络归属候选。 |
| `联通 10099 网段` | AS10099 | CUG 网络，与 AS9929 分开。 |
| `DMIT 网段` | AS906 | DMIT 网络地址候选，不保证所有地址运行 Cloudflare 入口。 |
| `电信 CN2（AS4812）` | AS4812 | 用户提供的路线配置中定义为电信 CN2，与 AS4809 分开维护。 |
| `电信 163 骨干网` | AS4134 | 用户提供的路线配置中定义为电信 163 骨干网。 |
| `联通 169 骨干网` | AS4837 | 补充的联通骨干网 ASN。 |
| `移动骨干网` | AS9808 | 与 CMIN2 / CMI 国际线路分开维护。 |
| `IT7 / 搬瓦工关联网段` | AS25820 | IT7 Networks；与 BandwagonHost 有关联，但 ASN 归属不证明每个前缀均属于某个搬瓦工实例。 |

BGP 前缀只用于产生候选地址，不能证明某个地址提供 Cloudflare CDN / EdgeTunnel 入口，也不能证明 CN2 GIA、GIA-E 的产品路由或去回程质量。程序会过滤特殊用途、文档、共享、基准测试和保留地址段，再按每前缀抽样上限与总候选上限随机取样。「运营商网段综合」只合并当前注册的 13 组运营商/机房/教育科研网络 CIDR 来源；「优选线路综合」只合并 TG-Proxy-Fetcher 已整理的 IP:端口 来源。两种综合项不再混合。多 CIDR 来源会均分候选预算并轮询去重，实际每前缀抽样数会受到前缀数和总候选预算限制。之后仍使用原有 Go 扫描器执行 TCP / TLS / HTTP / Cloudflare 特征检测和下载测速。注意：列出完整 CIDR 前缀不等于逐个枚举该前缀内所有地址；采样数与总候选数仍可在高级设置中调整。

扫描结果的 ASN 补标通过本地 BGP CIDR 缓存进行最长前缀匹配。若相同地址 / 前缀同时出现在不同 ASN 数据源中，会标记为歧义而不自动赋予单一 ASN。缓存未下载或无效时不猜测 ASN；可选中对应 BGP 来源刷新其前缀缓存。识别到以下 ASN 时会附加线路标记：AS4134 电信 163、AS4812 电信 CN2、AS4809 电信 CN2（AS4809）、AS9929 联通 CUII、AS10099 联通 CUG、AS9808 移动 CMNET、AS58453 移动 CMI、AS58807 移动 CMIN2、AS4538 教育网 CERNET、AS7497 科技网 CSTNET、AS906 DMIT、AS25820 IT7 / 搬瓦工相关。ASN 仅说明网络归属，不能单独证明路由路径或套餐质量。

## 下载与缓存策略

- GitHub 原始地址优先使用系统代理请求。
- 原始 GitHub 地址失败后，才选择内置 GitHub Proxy；代理探测与代理请求均使用 `Proxy: nil`，不再经过系统代理，避免系统代理配置影响回退代理。
- 元数据和 IP 库文件最大接受 50 MiB。CSV 解析按记录逐行进行，ASN 候选数量受扫描候选上限约束。
- 下载内容通过状态码、文件头 / IP 格式等校验后才原子替换缓存；更新失败时保留上一次有效缓存并继续扫描。

## 运营商线路与 ProxyIP

OTC ProxyIP 按 `net_type` 分成独立来源：`isp`（运营商原生网络，可能含家宽/住宅，也可能是其他 ISP 接入，不保证每条都是纯住宅）、`business`（商业企业专线）、`government`（政务公共网络）和 `education`（高校教育科研）。每个来源按 `data/proxyip.csv` → 对应分类 TXT → 对应分类 JSON 依次尝试，读取 `ip` + `port` 后生成统一 IP:端口缓存；CSV 使用 `net_type` 精确过滤，分类附件则按上游文件类别并校验内容。404 或空文件会继续尝试下一格式，不再把单个过期 TXT 路径当作唯一来源。`isp` 不等于“纯住宅”，`business` 也不等于 CN2/CMIN2。

- CMIN2：常用网络标识 AS58807。
- CN2：常用网络标识 AS4809；ASN 归属不能单独证明流量走 GIA。
- 联通 9929 / CUII：AS9929；AS10099 是不同的联通网络，不应混称为 9929。

ProxyIP 候选走现有 ProxyIP Worker 检测和 Mihomo 实际节点验证。CDN 入口扫描与 ProxyIP 验证的协议目标不同，但都由应用内 Go 服务协调，不会启动额外 CMD / PowerShell 窗口。

## 筛选与显示

- CDN IP 库：外部固定分为「官方网段」「运营商网段」「精品线路」「三网优化」「社区优选」；展开下拉框后只显示搜索框和当前分类来源列表。当前来源直接显示在选择按钮上，未选时显示「选择来源」；标题与来源数量同一行，样式与 ProxyIP 来源标签一致。CIDR 来源副标题提示“BGP 网段按前缀抽样”，优化线路副标题提示“TG-Proxy-Fetcher CSV 预筛 IP:端口”。
- ProxyIP 候选：仅显示 ProxyIP / Mihomo 来源；外部标签筛选后同步刷新一个平铺下拉框并单选，不另设分类 / optgroup；标签包括 OTC、出口 ASN、CMIN2、CMI、CN2、9929、DMIT、搬瓦工、xgonce、cf-meta-ip、CFnew、IPDB 及来源自身提供的其他标签。
- 每个模式均单选来源；需要合并多组线路数据时选择明确的“精品线路综合扫描”，不通过多选控件隐式组合。来源说明展示其真实用途、字段含义、提供商和缓存周期。

## 重要边界

- CDN ASN 标签描述上游记录的入口网络归属；ProxyIP 出口标签描述 TG-Proxy-Fetcher 数据的 `exit_asn`，两者不能互换。它们都不能证明 CN2 GIA / CMIN2 的完整去回程路由质量。
- 某个候选能通过 TCP / TLS / HTTP 不代表它一定是最优 IP；最终以当前网络实际扫描结果、延迟、丢包、下载速度和 EdgeTunnel 节点验证为准。
- TG-Proxy-Fetcher 社区数据是候选池，不是官方 Cloudflare 地址段；本地重新检测才是筛选可用 IP 的关键。

## EdgeTunnel 候选用途边界

本项目筛选结果最终用于 EdgeTunnel 的 `server` 或 `PROXYIP`，两者必须分开处理：

- `server`：Cloudflare 节点入口候选。CDN 扫描结果按 `IP:端口#备注` 输出，可用于 EdgeTunnel「优选订阅生成」中的自定义订阅地址；来源标签、上游测速值只作参考，最终以当前运行设备的连通性、延迟和下载测速为准。
- `PROXYIP`：反向代理出口候选。必须进入现有 ProxyIP Worker 检测或 Mihomo ProxyIP 检测链路，并以实际检测成功为准；不能因为某个地址出现在 CDN 优选名单中，就自动认定它是可用 ProxyIP。
- VPS Looking Glass 地址、NTrace 路由目的域名和 traceroute 探测点只用于线路测量。除非另有证据证明该地址提供 EdgeTunnel 所需的代理服务，否则不能直接加入 `server` 或 `PROXYIP` 候选池。

WeTest、UOUIN、CleanIP、SVIP 与 Lancelot 来源归入 `tri-network-cdn`，只作为 `server` 入口候选。它们来自一个或多个运营商测试环境，不标记为 CN2、GIA、CMIN2、9929 或其他具体线路产品；上游测速环境与本机不同，必须本地复测。公开镜像地址和原始来源说明分别记录在来源注册表的 `URLs` 与 `SourceURL` 字段中。

### 线路测量参考目标与最终候选的区别

`internal/engine/line_targets.go` 中的固定 IP 是线路测量参考目的地，来源包括 vpslog 的 VPS Looking Glass 清单、DediOne 公布的双线路测试 IP，以及 HKIX 列出的 AS10099 对等点。它们只用于描述/比较路径时作为目的地，不是 Cloudflare CDN 候选，也不代表提供 ProxyIP 服务。显式线路测试由 Go 原生 UDP TTL/HopLimit + ICMP 实现，不调用 Windows `tracert`、Unix `traceroute` 或任何外部进程；原始 ICMP Socket 可能需要管理员/root 或 `CAP_NET_RAW` 权限。


## round16：社区来源本地 ASN 预筛与统一数据目录

round16 对 round14–15 的混合存活池方案作了收敛：**CN2 / CMIN2 不再使用 `scan_ips.txt` 混合存活池兜底**。两条线路仅使用 TG 结构化 CSV 的逐行入口 `asn` 命中，以及 GitHub 目录 API 确认存在的 `AS4809_*.txt` / `AS58807_*.txt` 上游专属附件。没有专属候选时明确返回“当前预筛来源无记录”，不以混合网络 IP 填充候选。

选择 CN2 / CMIN2 时，程序先检查所有注册的 `community-cdn` 源：缓存未过期则复用，缺失或过期的源最多 4 路并发更新；随后使用本地 BGP 起源前缀索引，以 64 个 Go worker 对社区列表中的唯一 IP 做最长前缀匹配。该分类阶段不访问网络，不发起 ping、TCP、HTTP 或 traceroute。仅当 IP 的 BGP 起源 ASN 精确等于 AS4809 / AS58807，且不属于 Cloudflare 官方 Anycast 地址段，才会附加进对应线路候选。相同 IP 的多个端口会全部保留。

这一判定只回答“候选 IP 地址本身由哪个 ASN 起源”，不回答“从用户本机到该 IP 的路由经过哪个 ASN”。例如社区优选中的 Cloudflare Anycast 地址若属于 AS13335，即使本机路径经过 CN2，也不会因为路径经过 AS4809 就被错误改标成 CN2 IP。路径经过关系需要单独的 Looking Glass / traceroute / AS_PATH 证据，不由目标地址的 BGP 起源 ASN 推断。

BGP 前缀缓存同时刷新 AS4809 与 AS58807，用于最长前缀匹配和 MOAS 冲突识别；AS58807 的人工回退种子已缩窄为 `223.120.128.0/17`，不再使用过宽的 `223.120.0.0/16`；AS4809 不使用旧 IRR route object 作为当前 BGP 前缀证明，只依赖动态公告源。

ProxyIP Tab 默认组合现从所有注册 `proxyip` 模式的内置 IP 库取候选，复用 `checkIPLib` 下载缓存与统一 `readProxyIPFile` 解析器；最多 4 个源并发获取，按来源轮询合并去重，默认最多 1500 个端点。独立来源选择和 EdgeTunnel 示例入口保持不变。

运行数据统一迁移至 `data/`：IP 列表在 `data/ip-lists/`，共享源缓存和位置数据库在 `data/cache/sources/`、`data/cache/`，CDN / 未达标 / ProxyIP / Mihomo 结果分别位于 `data/results/` 子目录，临时文件位于 `data/tmp/`。首次启动会迁移旧版根目录的 IP 列表、ASN sidecar、共享 CSV、位置数据库和结果 CSV；新文件优先于旧副本。

自动路径探测已从普通 CDN 扫描流程移除。用户主动运行独立线路测试时，使用 Go 原生 UDP TTL/HopLimit 与 ICMP/ICMPv6 Socket；不调用任何平台的系统 traceroute 命令。

### round16 预筛、证据缓存与数据目录修正

- 用户提出对社区优选候选做高并发 ASN 预筛。程序现在先复用社区 CDN IP 库缓存，再用 64 个 Go worker 对唯一 IP 做本地 BGP 最长前缀匹配；这个分类阶段不对每个 IP 发起网络请求。它识别的是**候选 IP 自身的 BGP 起源 ASN**，不是从当前用户到该 IP 的转发路径 ASN。
- Cloudflare 官方 Anycast 地址通常由 AS13335 起源。它们即使在当前运营商网络中经 CN2 / CMIN2 到达，也不会因此变成 AS4809 / AS58807 起源地址；因此不会被 origin-ASN 预筛加入精确 CMIN2 / CN2 IP 池。若目标是判断本机到 Cloudflare Anycast 的路径是否经过 CN2 / CMIN2，需要独立的线路测量 / AS_PATH 证据，不能用目标地址归属推断。
- CN2 / CMIN2 CIDR 缓存使用 `bgp-origin-v2` 版本 sidecar；缺少或版本不符的旧缓存不参与最长前缀匹配。尤其旧版本 CMIN2 文件可能包含过宽的 `223.120.0.0/16` 或不属于 AS58807 的前缀，必须重新从当前动态公告源建立缓存。CIDR parser 也会跳过私网、特殊用途和保留前缀。
- CN2 / CMIN2 不再回退到混合 `scan_ips.txt`。上游没有逐条 `asn` 命中或真实存在的对应 ASN 附件时，显示无精确来源候选；不会用 AS13335 社区 Anycast 填充。
- ProxyIP 默认组合使用所有 `Modes` 含 `proxyip` 的已注册库，复用现有缓存和 parser；最多 4 个来源并发读取，按来源轮询、去重，最多 1500 条候选。
- 运行数据统一进入 `data/` 分类目录，首次运行迁移原根目录缓存与结果；普通扫描不自动运行 traceroute，也不弹出 CMD / PowerShell 窗口。独立线路测试由用户主动发起，并使用 Go 原生 UDP TTL/HopLimit 与 ICMP Socket；不启动 Windows、Linux、macOS 的系统 traceroute 命令，也不存在隐藏命令行窗口。原始 ICMP Socket 可能需要管理员/root 或 `CAP_NET_RAW` 权限。


## round18：OTC 运营商 ProxyIP、分类和 VPS 来源

- OTC `运营商原生宽带` 不再下载可能不存在的 `data/proxyip/〖ISP_运营商原生宽带〗.txt`，改为读取上游 `data/proxyip.csv`，校验 `ip`、`port`、`net_type` 表头后筛选 `net_type=isp`。`business`、`education`、`government`、`banking` 与 `datacenter` 不会混入该列表。下载解析后生成 IP:端口 缓存，并使用独立缓存版本号，旧 TXT 缓存不会被误复用。
- 新增精品线路 VPS 来源 Aeza（AS210644）和 ByteVirt（AS212336），对应上游文档明确列出的 `AS210644_Aeza.txt` 与 `AS212336_ByteVirt.txt`。这两项是上游 API 模式可能生成的扫描附件，不保证每次都有候选；不存在时显示为次级/暂无候选。上游还提及 Akile、Aliyun、Tencent 扫描附件，但本轮未假设其稳定路径，待确认真实地址和格式后再接入。
- WeTest、UOUIN、CleanIP、SVIP 与 Lancelot 移入独立「三网优化」分类；它表示特定运营商测试环境的候选表现，不证明 IP 的起源 ASN，也不证明用户本机流量经过 CN2 / CMIN2。
- ProxyIP 的标签筛选与来源下拉框保持同步；切换筛选后，已不属于当前结果的旧选项不会继续留在下拉列表中，必要时回到默认组合。切换到 ProxyIP 模式时会重新渲染筛选项和下拉列表。
- 分类按钮进一步缩小；选中来源的说明改为短句，详细来源说明保留在悬停提示中。暂无上游预筛候选的精品线路来源排序下移并降低视觉强调，不隐藏其真实状态。


## round18.1：OTC 分类回退、VPS ASN 扫描来源与纯 Go 路径探测

### OTC ProxyIP 分类

- `isp` 显示为“运营商原生网络（家宽/住宅候选）”，描述明确注明也可能是一般 ISP / 商宽接入，不保证纯住宅。
- `business`、`government`、`education` 分别进入商业企业专线、政务公共网络、高校教育科研来源。四者均支持 ProxyIP 和 Mihomo，但保持来源独立。
- 每一类按上游 CSV、同类 TXT、同类 JSON 的顺序回退。CSV 精确按 `net_type` 过滤；JSON 读取 `proxy` 或 `ip` + `port`；分类专属 JSON 缺少 `net_type` 时，仅因其 URL 自身已按类别隔离才允许读取；TXT 读取 IP:端口。遇到 404、无效格式、空类别或 HTML 错误页会记录失败并尝试下一个 URL。
- ProxyIP 标签筛选与原生下拉列表同步。筛选条件变化后，如果原选中项不再属于过滤结果，自动切换到当前结果首项或默认组合，并同步保存状态；切换到 ProxyIP 模式时会刷新标签和下拉选项。

### 精品线路内 VPS 候选

在 DMIT、搬瓦工、Aeza、ByteVirt 之外，增加用户本地 `tg-proxy-fetcher/data/scan_ips/` 目录中实际列出的 VPS ASN 附件：DigitalOcean、AWS（AS14618/AS16509）、OVH、Hetzner、Vultr、Contabo（AS141995/AS51167）、HostHatch、Linode/Akamai、Tencent Cloud、Oracle Cloud、netcup、UpCloud、xTom Japan、Sakura Internet、Hostkey、M247。各来源复用 `scan_ips.csv` / `cf_ips.csv`，按入口 ASN 筛选，并可附加对应 `AS{ASN}_*.txt`；附件不存在时跳过，不伪造候选。VPS 厂商标签只描述机房来源，不自动等同 CN2、CMIN2 或其他精品线路。

### Go 原生路径探测（不调用系统命令）

- 删除 Windows / 其他平台 `tracert`、`traceroute` 的 `exec.Command` 实现和平台 wrapper 文件。
- 改为 Go 原生 UDP + IPv4 TTL / IPv6 HopLimit，并用 Go 原始 ICMP / ICMPv6 Socket 接收 Time Exceeded / Destination Unreachable 报文；按 UDP 源端口、目标端口和目标 IP 匹配引用报文，过滤与本次探测无关的 ICMP。
- 取消时关闭 Go Socket；对无原始 ICMP 权限的环境返回可读错误，不会回退到任何外部程序。Windows、Linux、macOS 均走同一 Go 网络实现。
- AS 路径标记只代表本机实际收到的逐跳 IP，再由本地 BGP 最长前缀索引推断该跳的 origin ASN；它不是完整 AS_PATH、回程路径或商业产品等级证明。没有收到 hop 响应时不能据此断言路径未经过某 ASN。
- `golang.org/x/net` 因直接使用 `icmp`、`ipv4`、`ipv6` 包而改为 go.mod 直接依赖。

### 验证边界

- `gofmt`、静态差异与无 `exec.Command` 检查在源码中执行。
- 当前容器只有 Go 1.23.2，项目要求 Go 1.27.4，且工具链下载 DNS 不通；未声称 Go 测试或 Windows Wails 编译通过。
- 上游 raw 文件抽查确认 `proxyip.csv`、ISP TXT、GOV JSON，以及 DMIT、Hetzner、DigitalOcean、AWS、OVH、Vultr、Aeza、ByteVirt、netcup、Sakura 等附件在核查时可访问；其内容随上游更新，最终以应用下载日志为准。

### round18.2：OTC 分类、VPS 附件与 ProxyIP 排序补充

- OTC 的 `net_type=isp` 统一称为“运营商原生网络 / 家宽住宅候选”，不等同于纯住宅；上游可能包含一般 ISP 接入或运营商企业接入。`business` 为商业企业专线，`government` 为政务公共网络，`education` 为高校教育科研，四类在 ProxyIP / Mihomo 下分开选择。
- `proxyip.csv` 是首选源；对应分类的 TXT、JSON 是回退。CSV 读取 `ip`、`port`、`net_type`，不会把 `exit_asn` 当成入口 ASN；JSON 从 `proxy` 或 `ip + port` 读取；分类文件名已隔离类别的 JSON 即使没有 `net_type` 字段也可读取。
- 精品线路综合在已有 DMIT、Bandwagon、Aeza、ByteVirt 之外，扩展 TG 上游真实 `scan_ips/AS{ASN}_{ISP}.txt` 清单中的 VPS ASN 文件。它们代表供应商机房候选，不代表网络承诺 CN2/CMIN2；仍按结构化 CSV 逐行入口 ASN 筛选并在本机测速。
- ProxyIP 来源展示和默认组合排序优先运营商 ISP、DMIT、Bandwagon；普通 OTC / BIZ / GOV / EDU 候选次之；暂时无预筛记录的 CMIN2 / CMI / CN2 / 9929 / 10099 出口来源保留可选，但排在次级位置。默认组合仍按来源轮询、去重，避免单一大来源占满候选上限。
- 所有显式路径探测统一使用 Go UDP TTL/HopLimit + Raw ICMP/ICMPv6，不调用 shell、cmd、PowerShell、`tracert`、`traceroute` 或隐藏子进程。若系统不给应用原始 ICMP Socket 权限，功能明确报错，不会退回外部程序。
