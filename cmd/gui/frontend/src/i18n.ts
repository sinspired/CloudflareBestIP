export type AppLocale = "zh-CN" | "en";
export type LanguagePreference = "auto" | AppLocale;

const STORAGE_KEY = "cfbestip.language-preference.v1";

const EN: Record<string, string> = {
  // App shell and appearance
  "网络检测工具": "Network diagnostics",
  "窗口标题栏": "Window title bar",
  "窗口控制": "Window controls",
  "当前应用版本": "Current app version",
  "最小化": "Minimize",
  "最大化": "Maximize",
  "还原": "Restore",
  "关闭": "Close",
  "访问 Cloudflare Best IP GitHub 仓库": "Visit the Cloudflare Best IP GitHub repository",
  "GitHub 仓库": "GitHub repository",
  "切换主题": "Toggle theme",
  "外观、字体与配色": "Appearance, font and colors",
  "外观与配色": "Appearance and colors",
  "外观与主题": "Appearance and theme",
  "外观模式": "Appearance",
  "跟随系统": "System",
  "浅色": "Light",
  "深色": "Dark",
  "字体大小": "Font size",
  "重置": "Reset",
  "减小字体": "Decrease font size",
  "增大字体": "Increase font size",
  "字体大小缩放比例": "Font scale",
  "常用字体大小": "Font size presets",
  "记住窗口大小": "Remember window size",
  "预设配色": "Preset colors",
  // Theme preset names
  "海盐": "Sea Salt",
  "雾青": "Mist Green",
  "陶土": "Terracotta",
  "松针": "Pine Green",
  "翡翠": "Emerald",
  "电青": "Electric Teal",
  "紫罗兰": "Violet",
  "莓果": "Berry",
  "玫焰": "Rose Flare",
  "青柠": "Lime",
  "矩阵": "Matrix",
  "中国红": "Chinese Red",
  "自定义颜色": "Custom color",
  "颜色饱和度和明度": "Color saturation and brightness",
  "色相": "Hue",
  "手动输入 HEX 颜色值": "Enter a HEX color",
  "语言": "Language",
  "自动": "Auto",
  "简体中文": "Chinese (Simplified)",
  "工作区视图": "Workspace view",
  "Wasmer · 内置 OTC API": "Wasmer · built-in OTC API",
  "添加本地文件": "Add local file",
  "添加自定义": "Add custom",
  "添加自定义来源": "Add custom source",
  "文件正常": "File available",
  "文件不存在": "File not found",
  "尚未检查": "Not checked",
  "复制链接": "Copy link",
  "复制": "Copy",
  "粘贴": "Paste",
  "手动 IP 文本操作": "Manual IP text actions",
  "订阅链接文本操作": "Subscription URL text actions",
  "文本已复制。": "Text copied.",
  "无法读取剪贴板，请检查系统剪贴板权限。": "Unable to read the clipboard. Check clipboard permissions.",
  "剪贴板中没有可粘贴的文本。": "There is no text to paste in the clipboard.",
  "复制所选内容": "Copy selected items",
  "分享所选内容": "Share selected items",
  "已复制所选内容。": "Selected items copied.",
  "已复制分享内容，可发送给他人。": "Share content copied. You can now send it to someone.",
  "所选内容仅包含本地文件，无法分享。": "The selection only contains local files, which cannot be shared.",
  "编辑手动 IP": "Edit manual IPs",
  "编辑 IP 列表": "Edit IP list",
  "编辑手动 IP 列表": "Edit manual IP list",
  "修改当前列表中的 IP；保存只影响这个列表。": "Edit the IPs in this list. Saving only affects this list.",
  "手动 IP 可追加到默认列表或命名列表；文件和链接也可一起添加。": "Manual IPs can be added to the default list or a named list. Files and links can be added as well.",
  "修改或删除当前列表中的 IP、IP:端口；保存不会影响其他列表。": "Edit or remove IPs or IP:port entries in this list. Other lists are not affected.",
  "支持 IP、IP:端口、IPv6；选择已有列表可继续追加，也可新建列表。添加后自动选中目标列表；其他手动 IP 列表保留但不自动勾选，文件和链接选择不受影响。": "Supports IP, IP:port and IPv6. Choose an existing list to append, or create a new list. The target list is selected after adding; other manual IP lists are kept but unchecked, and file/URL selections are unchanged.",
  "默认": "Default",
  "保存到": "Save to",
  "当前目标列表": "Current target list",
  "选择列表": "Select list",
  "新建列表": "New list",
  "保存": "Save",
  "请填写列表名称。": "Enter a list name.",
  "已有同名列表，请使用其他名称。": "A list with this name already exists. Choose another name.",
  "三个检测页共用此来源库。": "This source library is shared by all three test tabs.",
  "支持 IP、IP:端口和 IPv6。": "Supports IP, IP:port and IPv6.",
  "重命名所选列表": "Rename selected list",
  "添加手动 IP": "Add manual IPs",
  "保存列表修改": "Save list changes",
  "列表名称": "List name",
  "添加到列表": "Add to list",
  "默认列表": "Default list",
  "手动 IP（默认列表）": "Manual IP (default list)",
  "未命名手动 IP 列表": "Unnamed manual IP list",
  "新建命名列表…": "Create named list…",
  "例如：本周新增 IP": "e.g. New IPs this week",
  "手动 IP 列表": "Manual IP lists",
  "未命名列表": "Unnamed list",
  "新列表名称": "New list name",
  "编辑 IP 候选": "Edit IP candidates",
  "添加 IP 候选": "Add IP candidates",
  "请填写新列表名称。": "Enter a name for the new list.",
  "所选手动 IP 列表不存在，请重新选择。": "The selected manual IP list no longer exists. Choose another list.",
  "手动 IP 列表已清空。": "Manual IP list cleared.",
  "复制路径": "Copy path",
  "分享链接": "Share link",
  "编辑链接": "Edit link",
  "更多操作": "More actions",
  "更换路径": "Change path",
  "编辑订阅链接": "Edit subscription URL",
  "更新后会同步应用到当前自定义来源。": "The updated URL will replace the current custom source.",
  "修改链接地址后保存；原有勾选状态会保留。": "Update the URL and save. Its current selection state will be preserved.",
  "复制链接失败。": "Could not copy the link.",
  "链接已复制，可发送给他人。": "Link copied. You can now send it to someone.",
  "订阅链接已复制。": "Subscription URL copied.",
  "文件路径已复制。": "File path copied.",
  "复制失败。": "Copy failed.",
  "请选择有效的本地文件路径。": "Choose a valid local file path.",
  "文件路径已更新。": "File path updated.",
  "该文件已在列表中，已合并重复来源。": "That file is already listed. Duplicate source merged.",
  "更换文件失败。": "Could not change the file.",
  "请输入有效的 HTTP(S) 链接。": "Enter a valid HTTP(S) URL.",
  "订阅链接已更新。": "Subscription URL updated.",
  "该链接已存在，已合并重复来源。": "That URL already exists. Duplicate source merged.",
  "文件不存在时，可在来源列表中更换路径。": "If the file is missing, you can change its path from the source list.",
  "选择 IP 地址文件": "Choose an IP address file",
  "自定义来源": "Custom sources",
  "自定义": "Custom",
  "已选择": "Selected",
  "手动 IP": "Manual IP",
  "编辑": "Edit",
  "添加来源": "Add source",
  "仅扫描已勾选项目。": "Only checked items will be scanned.",
  "使用下方“直接检测 IP”输入框中的地址": "Uses the addresses in the Direct IP field below.",
  "还没有来源。添加本地文件或 HTTP(S) 链接后，会显示在这里。": "No sources yet. Add a local file or HTTP(S) URL to see it here.",
  "从设备选择 TXT、CSV、ZIP 或其他 IP 地址列表文件。": "Choose a TXT, CSV, ZIP or other IP list file from this device.",
  "网段盲扫": "CIDR blind scan",
  "网段盲扫、精品线路、三网优选、社区优选、自定义": "CIDR blind scan, premium routes, carrier offers, community and custom",
  "Cloudflare 官方 IPv4 + IPv6 网段 · 官方盲扫": "Cloudflare official IPv4 + IPv6 ranges · official blind scan",
  "仅扫描 Cloudflare 官方 IPv4 + IPv6 网段；运营商网段可在下方单独选择。": "Scans only Cloudflare's official IPv4 + IPv6 ranges. Select one carrier range below.",
  "官方网段盲扫仅扫描 Cloudflare 官方 IPv4 + IPv6；运营商网段可在下方逐项选择。": "The official range scan covers only Cloudflare IPv4 + IPv6. Select one carrier range below.",
  "官方网段盲扫（IPv4 + IPv6）": "Official range scan (IPv4 + IPv6)",
  "官方 IPv4 网段": "Official IPv4 ranges",
  "官方 IPv6 网段": "Official IPv6 ranges",
  "本分类合并扫描": "Merge this category",
  "检测本分类全部": "Scan all in this category",
  "三网优选": "Three-carrier picks",
  "快捷来源": "Quick sources",
  "候选来源": "Candidate sources",
  "快捷来源已启用；关闭后可选择下方来源。": "Quick sources are active. Turn them off to choose a source below.",
  "当前没有优选 IP；可选择其他来源。": "No optimized IPs are currently available. Choose another source.",
  "选择自定义来源": "Choose custom sources",
  "搜索手动 IP、文件或链接…": "Search manual IPs, files or URLs…",
  "快捷来源开启时，下方分类不可选。": "Categories below are disabled while a quick source is active.",
  "按标签选择内置来源，或在自定义中多选。": "Choose a built-in source by tag, or select multiple items in Custom.",
  "默认使用优选 IP；关闭快捷按钮后可选择其他来源。": "Uses optimized IPs by default. Turn off the quick button to choose other sources.",
  "Server 地址来自快捷来源或所选地址库；自定义地址在添加自定义中管理。": "Server addresses come from quick sources or the selected library. Manage custom addresses in Add custom.",
  "最多测试 50 个候选；可合并快捷来源，或选择内置库和自定义来源。": "Tests up to 50 candidates. Combine quick sources or choose built-in and custom sources.",
  "默认内置候选": "Default built-in candidates",
  "上次 CDN 扫描结果": "Last CDN scan results",
  "内置来源": "Built-in sources",
  "没有匹配的自定义文件或链接。": "No matching custom files or URLs.",
  "尚无自定义来源，可通过 + 添加文件、链接或手动 IP。": "No custom sources yet. Use + to add a file, URL or manual IP.",
  "在添加自定义中编辑 IP 或 IP:端口": "Edit IPs or IP:port values in Add custom.",
  "在添加自定义中编辑": "Edit in Add custom",
  "已输入": "Entered",
  "候选": "candidates",
  "支持一行一个链接，也支持空格、逗号或分号分隔。": "Enter one URL per line, or separate URLs with spaces, commas or semicolons.",
  "支持批量粘贴多个地址；每行一个，也可用空格、逗号或分号分隔。": "Paste multiple URLs at once. Use one per line, or separate them with spaces, commas or semicolons.",
  "可选 · 可与所选来源合并": "Optional · merged with selected sources",
  "https://example.com/ips.txt\nhttps://example.org/list.csv\nexample.net/ips.txt\n192.0.2.10:8443/list.txt": "https://example.com/ips.txt\nhttps://example.org/list.csv\nexample.net/ips.txt\n192.0.2.10:8443/list.txt",
  "缺少 http:// 或 https:// 时默认使用 HTTPS；支持 Markdown 链接和尖括号包裹的 URL。": "HTTPS is assumed when the scheme is omitted. Markdown links and angle-bracketed URLs are supported.",
  "本地文件": "Local file",
  "链接": "Links",
  "HTTP(S) 链接": "HTTP(S) URL",
  "选择文件": "Choose file",
  "添加链接": "Add URL",
  "增加新的自定义": "Add another custom source",
  "个来源": "sources",
  "个自定义来源": "custom sources",
  "已选": "Selected ",
  "已添加": "Added ",
  "扫描时只读取勾选项，并按 IP:端口去重。": "Only checked sources are scanned; IP:port candidates are deduplicated.",
  "请在列表中勾选需要扫描的文件或链接。": "Check the files or URLs you want to scan in the list.",
  "请至少选择一个 IP 库、勾选自定义来源，或输入需要直接检测的 IP。": "Select an IP library, check a custom source, or enter an IP to test directly.",
  "还没有自定义来源。点击下方按钮添加本地文件或 HTTP(S) 链接。": "No custom sources yet. Add a local file or HTTP(S) URL below.",
  "请在自定义分类中管理本地文件和 HTTP(S) 链接。": "Manage local files and HTTP(S) URLs in the Custom category.",
  "已切换到「": "Switched to “",
  "已添加 / 选中": "Added / selected",
  "添加的来源会保存到本机配置；扫描时仅使用“自定义”列表中勾选的项目。": "Sources are saved in this device's settings. Only checked items in the Custom list are scanned.",
  "选择类型添加；来源保存在本机。": "Choose a type. Sources are saved locally.",
  "输入 IP 候选": "Enter IP candidates",
  "支持 IP、IP:端口、IPv6；可批量粘贴。": "Supports IP, IP:port and IPv6. Multiple entries are supported.",
  "只扫描勾选的手动 IP。": "Only selected manual IPs are scanned.",
  "加入当前模式": "Add to current mode",
  "支持 TXT、CSV、ZIP、CIDR 等地址列表。": "Supports TXT, CSV, ZIP and CIDR lists.",
  "从设备中选择文件": "Choose a file from this device",
  "批量添加链接": "Add URLs in bulk",
  "省略协议时默认 HTTPS。": "HTTPS is assumed when the scheme is omitted.",
  "保留匹配项": "keep matches",
  "排除匹配项（优先）": "exclusions take priority",
  "编辑并添加 IP 或 IP:端口": "Edit and add IP or IP:port values",
  "代码用逗号分隔，命中即保留。": "Comma-separated country or data center codes; matching entries are kept.",
  "命中即排除；与保留冲突时优先排除。": "Matching entries are excluded; exclusions take priority.",
  "选择 TXT、ZIP、LIST 等 IP 地址文件": "Choose an IP address file such as TXT, ZIP or LIST",
  "请输入 HTTP(S) 链接。": "Enter an HTTP(S) URL.",
  "仅支持 HTTP(S) 链接。": "Only HTTP(S) URLs are supported.",
  "当前网段盲扫包含 Cloudflare 官方 IPv6 网段，IPv6 已自动开启并锁定。": "The CIDR blind scan includes Cloudflare's official IPv6 ranges, so IPv6 is enabled and locked.",
  "心理诊所": "Myths and facts",
  // Theme preset tooltips
  "海盐 · #3A76A8": "Sea Salt · #3A76A8",
  "雾青 · #96A7A2": "Mist Green · #96A7A2",
  "陶土 · #A36F55": "Terracotta · #A36F55",
  "松针 · #3D7A62": "Pine Green · #3D7A62",
  "翡翠 · #078B70": "Emerald · #078B70",
  "电青 · #00B8AD": "Electric Teal · #00B8AD",
  "紫罗兰 · #7652B5": "Violet · #7652B5",
  "莓果 · #A93466": "Berry · #A93466",
  "玫焰 · #FE0166": "Rose Flare · #FE0166",
  "青柠 · #B4D600": "Lime · #B4D600",
  "矩阵 · #00C853": "Matrix · #00C853",
  "中国红 · #C62836": "Chinese Red · #C62836",
  "自建 Worker 启用鉴权时填写": "Required when authentication is enabled on your Worker",
  "切换到卡片模式": "Switch to card view",
  "粘贴一个或多个订阅链接、VLESS / VMess / Trojan / SS / Hysteria2 节点，或 Mihomo YAML": "Paste subscription URLs, VLESS / VMess / Trojan / SS / Hysteria2 nodes, or Mihomo YAML",
  "编辑数据格式": "Edit data format",
  "ProxyIP 来源标签筛选": "Filter ProxyIP source tags",
  "搜索 ProxyIP 来源": "Search ProxyIP sources",
  "搜索名称或线路标签…": "Search names or route tags…",
  "清空手动候选": "Clear manual candidates",
  "每行一个 IP、[IPv6]、域名或 host:port": "One IP, [IPv6], domain or host:port per line",
  "每行一个地址，例如 104.16.184.241:443": "One address per line, e.g. 104.16.184.241:443",
  "官方网段、运营商网段、精品线路、三网优选、社区优选": "Official, carrier, premium, carrier-offer and community sources",
  "搜索来源名称、线路或运营商": "Search source, route or carrier",
  "搜索名称或线路：CMIN2、CN2、DMIT、搬瓦工、OTC…": "Search names or routes: CMIN2, CN2, DMIT, Bandwagon, OTC…",
  "IP 地址来源列表": "IP source list",
  "每行一个文件路径或 HTTP(S) 地址，例如：\nhttps://example.com/ip-a.txt\nhttps://example.com/ip-b.txt\nD:\\IP\\custom.txt": "One file path or HTTP(S) URL per line, e.g.:\nhttps://example.com/ip-a.txt\nhttps://example.com/ip-b.txt\nD:\\IP\\custom.txt",
  "已添加的自定义文件和网络地址": "Added custom files and network URLs",
  "1.1.1.1:443, 1.0.0.1 或每行一个 IP": "1.1.1.1:443, 1.0.0.1, or one IP per line",
  "留空时与 SNI 相同": "Leave empty to use the SNI value",
  "/ 或 EdgeTunnel 的 path": "/ or an EdgeTunnel path",
  "多个端口用逗号或空格分隔，如 5000, 3001": "Separate ports with commas or spaces, e.g. 5000, 3001",
  "已添加的自定义 HTTPS 端口": "Added custom HTTPS ports",
  "测速统计": "Speed test statistics",
  "结果视图": "Result view",
  "配置": "Configuration",
  "检测结果": "Results",
  "返回检测": "Back to scanner",
  "返回检测界面": "Back to scanner",
  "帮助中心": "Help center",
  "打开帮助中心": "Open help center",
  "帮助中心栏目": "Help topics",
  "永远年轻，永远勇敢小白": "Stay curious. Stay bold.",
  "网络环境提醒": "Network environment notice",
  "扫描前提醒": "BEFORE SCANNING",
  "运营商网段扫描提醒": "Carrier range scan notice",
  "网海茫茫，抽样寻针；扫描耗时，未必有获。": "A vast net, a needle sought by sampling; scans take time, with no guarantee of success.",
  "网络有界，运营有规；宽带运营商或目标运营商，可能限速、封禁。": "Networks have limits and operators have policies; your broadband ISP or the target operator may throttle or block scans.",
  "继续即表示你已了解风险，并愿意自行承担后果。": "By continuing, you confirm that you understand and accept the risks.",
  "取消扫描": "Cancel scan",
  "确认并继续": "Confirm and continue",
  "VPS / 机房网段": "VPS / data-center ranges",
  "Cloudflare 官方 IPv4 地址段，按设置抽样。": "Cloudflare official IPv4 ranges, sampled as configured.",
  "Cloudflare 官方 IPv6 地址段，按设置抽样。": "Cloudflare official IPv6 ranges, sampled as configured.",
  "移动国际 CMIN2（AS58807）网络，按设置抽样。": "China Mobile International CMIN2 (AS58807) network, sampled as configured.",
  "移动国际 CMI（AS58453）网络，按设置抽样。": "China Mobile International CMI (AS58453) network, sampled as configured.",
  "中国电信 CN2（AS4809）网络，按设置抽样。": "China Telecom CN2 (AS4809) network, sampled as configured.",
  "中国联通 CUII（AS9929）网络，按设置抽样。": "China Unicom CUII (AS9929) network, sampled as configured.",
  "中国联通 CUG（AS10099）网络，按设置抽样。": "China Unicom CUG (AS10099) network, sampled as configured.",
  "DMIT（AS906）托管网络，按设置抽样。": "DMIT (AS906) hosting network, sampled as configured.",
  "搬瓦工相关 IT7 网络（AS25820），按设置抽样。": "IT7 network associated with BandwagonHost (AS25820), sampled as configured.",
  "Zenlayer（AS4229）多地区内容网络，按设置抽样。": "Zenlayer (AS4229) multi-region content network, sampled as configured.",
  "Vultr（AS20473）云主机网络，按设置抽样。": "Vultr (AS20473) cloud hosting network, sampled as configured.",
  "OVHcloud（AS16276）多地区托管网络，按设置抽样。": "OVHcloud (AS16276) multi-region hosting network, sampled as configured.",
  "Hetzner（AS24940）欧洲托管网络，按设置抽样。": "Hetzner (AS24940) European hosting network, sampled as configured.",
  "DigitalOcean（AS14061）多地区云主机网络，按设置抽样。": "DigitalOcean (AS14061) multi-region cloud hosting network, sampled as configured.",
  "HostHatch（AS63473）托管网络，按设置抽样。": "HostHatch (AS63473) hosting network, sampled as configured.",
  "中国电信上海网络（AS4812），按设置抽样。": "China Telecom Shanghai network (AS4812), sampled as configured.",
  "中国电信 163 骨干网络（AS4134），按设置抽样。": "China Telecom 163 backbone network (AS4134), sampled as configured.",
  "中国联通 169 骨干网络（AS4837），按设置抽样。": "China Unicom 169 backbone network (AS4837), sampled as configured.",
  "中国移动骨干网络（AS9808），按设置抽样。": "China Mobile backbone network (AS9808), sampled as configured.",
  "中国教育网 CERNET（AS4538），按设置抽样。": "CERNET (AS4538), sampled as configured.",
  "中国科技网 CSTNET（AS7497），按设置抽样。": "CSTNET (AS7497), sampled as configured.",
  "Cloudflare 官方 IPv4 + IPv6 网段，按设置抽样。": "Cloudflare official IPv4 + IPv6 ranges, sampled as configured.",
  "Cloudflare 官方 IPv4 地址段，按设置抽样": "Cloudflare official IPv4 ranges, sampled as configured.",
  "Cloudflare 官方 IPv6 地址段，按设置抽样": "Cloudflare official IPv6 ranges, sampled as configured.",
  "DMIT（AS906）托管网络，按设置抽样": "DMIT (AS906) hosting network, sampled as configured.",
  "搬瓦工相关 IT7 网络（AS25820），按设置抽样": "IT7 network associated with BandwagonHost (AS25820), sampled as configured.",
  "Zenlayer（AS4229）多地区内容网络，按设置抽样": "Zenlayer (AS4229) multi-region content network, sampled as configured.",
  "Vultr（AS20473）云主机网络，按设置抽样": "Vultr (AS20473) cloud hosting network, sampled as configured.",
  "OVHcloud（AS16276）多地区托管网络，按设置抽样": "OVHcloud (AS16276) multi-region hosting network, sampled as configured.",
  "Hetzner（AS24940）欧洲托管网络，按设置抽样": "Hetzner (AS24940) European hosting network, sampled as configured.",
  "DigitalOcean（AS14061）多地区云主机网络，按设置抽样": "DigitalOcean (AS14061) multi-region cloud hosting network, sampled as configured.",
  "HostHatch（AS63473）托管网络，按设置抽样": "HostHatch (AS63473) hosting network, sampled as configured.",
  "移动国际 · CMIN2 · AS58807，按设置抽样": "China Mobile International · CMIN2 · AS58807, sampled as configured.",
  "移动国际 · CMI · AS58453，按设置抽样": "China Mobile International · CMI · AS58453, sampled as configured.",
  "中国电信 · CN2 · AS4809，按设置抽样": "China Telecom · CN2 · AS4809, sampled as configured.",
  "中国联通 · CUII · AS9929，按设置抽样": "China Unicom · CUII · AS9929, sampled as configured.",
  "中国联通 · CUG · AS10099，按设置抽样": "China Unicom · CUG · AS10099, sampled as configured.",
  "中国电信上海 · AS4812，按设置抽样": "China Telecom Shanghai · AS4812, sampled as configured.",
  "中国电信 163 骨干 · AS4134，按设置抽样": "China Telecom 163 backbone · AS4134, sampled as configured.",
  "中国联通 169 骨干 · AS4837，按设置抽样": "China Unicom 169 backbone · AS4837, sampled as configured.",
  "中国移动骨干 · AS9808，按设置抽样": "China Mobile backbone · AS9808, sampled as configured.",
  "中国教育网 CERNET · AS4538，按设置抽样": "CERNET · AS4538, sampled as configured.",
  "中国科技网 CSTNET · AS7497，按设置抽样": "CSTNET · AS7497, sampled as configured.",
  "DMIT · AS906": "DMIT · AS906",
  "搬瓦工 / IT7 · AS25820": "Bandwagon / IT7 · AS25820",
  "Zenlayer · AS4229": "Zenlayer · AS4229",
  "Vultr · AS20473": "Vultr · AS20473",
  "OVHcloud · AS16276": "OVHcloud · AS16276",
  "Hetzner · AS24940": "Hetzner · AS24940",
  "DigitalOcean · AS14061": "DigitalOcean · AS14061",
  "HostHatch · AS63473": "HostHatch · AS63473",
  "DMIT · AS906 公告网段": "DMIT · AS906 announced ranges",
  "IT7 Networks · AS25820 · 搬瓦工相关": "IT7 Networks · AS25820 · associated with BandwagonHost",
  "Zenlayer Premium Content · AS4229": "Zenlayer Premium Content · AS4229",
  "AS906 公告前缀；作为 DMIT 网络地址候选盲扫，不保证每个地址提供 Cloudflare 服务。抽样盲扫，大海捞针；小扫怡情，大嫂伤身！": "AS906 announced prefixes used as DMIT network candidates. Not every address provides Cloudflare service.",
  "DMIT 网络 AS906 公告地址段，不代表每个地址都可用": "DMIT AS906 announced ranges; not every address is usable.",
  "IT7 Networks（AS25820）公告地址段，与 BandwagonHost 有关联，但不代表全部实例": "IT7 Networks (AS25820) announced ranges, associated with BandwagonHost but not representing every instance.",
  "Zenlayer Premium Content 网络（AS4229）公告地址段，偏内容互联网络候选": "Zenlayer Premium Content (AS4229) announced ranges, focused on content connectivity.",
  "Vultr / AS20473 公告前缀，也可能包含客户自有路由": "Vultr / AS20473 announced prefixes may also include customer-owned routes.",
  "OVHcloud（AS16276）多地区托管网络公告前缀": "OVHcloud (AS16276) announced hosting-network prefixes across multiple regions.",
  "Hetzner（AS24940）公告前缀，以欧洲机房网络为主": "Hetzner (AS24940) announced prefixes, primarily covering European data centers.",
  "DigitalOcean（AS14061）多地区云主机网络公告前缀": "DigitalOcean (AS14061) announced cloud-hosting prefixes across multiple regions.",
  "HostHatch（AS63473）机房网络公告前缀": "HostHatch (AS63473) announced data-center prefixes.",
  "已取消运营商网段盲扫；本次检测未启动，已有结果保持不变。": "Carrier CIDR blind scan cancelled. This scan was not started, and existing results are unchanged.",
  "已启用，待填写": "Enabled; waiting for input",
  "更新已准备就绪": "Update is ready",
  "更新已停止": "Update stopped",
  "网络提醒": "NETWORK NOTICE",
  "继续检测": "Continue scan",
  "检测到可能的 VPN / TUN 网络环境。": "A possible VPN / TUN network has been detected.",
  "CDN 探测使用直连。VPN/TUN 仍可能接管流量，导致出口或线路结果不准确。": "CDN probes connect directly. A VPN/TUN may still route the traffic and affect exit or route results.",
  "VPN/TUN 可能接管节点连接，影响延迟和出口检测。": "A VPN/TUN may route node connections and affect latency and exit checks.",
  "远程 ProxyIP 检测已完成；本机 CDN 辅助检测和线路追踪仍可能经过 VPN/TUN。": "The remote ProxyIP check is complete. Local CDN checks and route tracing may still pass through the VPN/TUN.",
  "当前使用移动数据网络，检测会消耗流量。": "Mobile data is in use. Running checks will consume cellular data.",
  "已启用下载测速，流量消耗可能明显增加。": "Download speed testing is enabled and may use significantly more data.",
  "是否仍要继续检测？": "Continue with the checks?",
  "已取消检测，尚未开始候选探测。": "Scan cancelled before candidate probing began.",
  "已取消 Mihomo 检测，尚未开始节点探测。": "Mihomo check cancelled before node probes began.",
  "已跳过本机 CDN 辅助检测和线路检测；远程 ProxyIP 检测结果仍会保留。": "Local CDN and route checks were skipped. Remote ProxyIP results are kept.",
  "线路识别数据准备跳过：": "Route-identification data preparation skipped: ",
  "线路识别数据准备未完成：": "Route-identification data preparation incomplete: ",
  "本机线路检测未启动：": "Local route check was not started: ",
  "线路等级": "Route tier",
  "线路": "Route",
  "Server 速度": "Server speed",
  "取消当前": "Clear current selection",
  "全选当前": "Select all current items",
  "取消选择当前筛选结果": "Clear selection of filtered results",
  "选择当前筛选结果": "Select filtered results",
  "手动输入": "Manual input",
  "选择手动 IP": "Select manual IPs",
  "点击编辑添加 IP 或 IP:端口": "Edit to add IPs or IP:port values",
  "ProxyIP Server 兜底通过": "ProxyIP Server fallback passed",
  "线路检测中": "Route detection in progress",
  "部分可用": "Partially available",
  "单跳线索（1 个 TTL）": "Single-hop evidence (1 TTL)",
  "多跳证据（≥2 个 TTL）": "Multi-hop evidence (≥2 TTLs)",
  "RIPE 吻合": "RIPE match",
  "RIPE 部分吻合": "Partial RIPE match",
  "RIPE 冲突": "RIPE conflict",
  "未复核": "Not rechecked",
  "普通线路": "Standard route",
  "测速成功": "Speed test passed",
  "按地区、Host、出口网络类型、线路、媒体解锁、测速结果及协议筛选": "Filter by region, Host, exit network, route, media availability, speed-test result and protocol",
  "搜索代理协议": "Search proxy protocols",
  "搜索线路名称或 ASN（如 CN2、AS4809）": "Search route name or ASN (e.g. CN2, AS4809)",
  "搜索媒体或解锁状态": "Search media or unlock status",
  "线路 / ASN": "Route / ASN",
  "证据数量": "Evidence count",
  "RIPE 复核": "RIPE verification",
  "未知协议": "Unknown protocol",
  "未探测": "Not probed",
  "精品线路等级": "Premium route tier",
  "精品线路证据": "Premium route evidence",
  "命中 TTL 数": "Matched TTLs",
  "响应 IP 数": "Responding IPs",
  "RIPE 吻合 TTL 数": "RIPE-matched TTLs",
  "线路位置（估算）": "Estimated route location",
  "OTC 分享": "OTC share",
  "测速源": "Speed-test source",
  "自定义测速地址": "Custom speed-test URL",
  "多跳": "Multi-hop",
  "单跳线索": "Single-hop evidence",
  "IP 未获取": "IP unavailable",
  "多网出口": "Multiple network exits",
  "路径未完成": "Incomplete path",
  "未命中": "No match",
  "部分吻合": "Partial match",
  "复核冲突": "Verification conflict",
  "非公网跳点": "Non-public hop",
  "未独立复核": "Not independently verified",
  "接入侧附近": "Near access edge",
  "中途承载": "Transit",
  "多个位置": "Multiple locations",
  "位置不确定": "Location uncertain",
  "线路路径": "Route path",
  "线路识别数据暂不可用": "Route identification data is temporarily unavailable",
  "线路待检测": "Route detection pending",
  "代理协议": "Proxy protocol",
  "节点检测状态": "Node check status",
  "下载测速成功": "Download speed test passed",
  "测活": "Liveness",
  "Trace 观察 IP": "Trace-observed IP",
  "命中精品线路": "Premium route detected",
  "有效优选": "Qualified result",
  "官方边缘 IP": "Official edge IP",
  "TCP 可达": "TCP reachable",
  "反代未验证": "Reverse proxy not verified",
  "线路证据": "Route evidence",
  "Server 网络类型": "Server network type",
  "ProxyIP 国家代码": "ProxyIP country code",
  "ProxyIP 网络类型": "ProxyIP network type",
  "非Cloudflare出口IP": "Non-Cloudflare exit IP",
  "非Cloudflare出口国家": "Non-Cloudflare exit country",
  "非Cloudflare出口国家代码": "Non-Cloudflare exit country code",
  "非Cloudflare出口网络类型": "Non-Cloudflare exit network type",
  "非Cloudflare出口ASN": "Non-Cloudflare exit ASN",
  "非Cloudflare出口网络组织": "Non-Cloudflare exit organization",
  "非Cloudflare出口情报来源": "Non-Cloudflare exit data source",
  "非CF IP回显服务": "Non-CF IP echo service",
  "Cloudflare观察IP": "Cloudflare-observed IP",
  "Cloudflare国家": "Cloudflare country",
  "Cloudflare国家代码": "Cloudflare country code",
  "Cloudflare网络类型": "Cloudflare network type",
  "Cloudflare网络组织": "Cloudflare organization",
  "Cloudflare情报来源": "Cloudflare data source",
  "Server 下载测速状态": "Server download test status",
  "Server 速度MB/s": "Server speed (MB/s)",
  "运营商": "Carrier",
  "搜索文件名、路径或链接…": "Search file name, path or URL…",
  "搜索自定义来源名称、路径或链接": "Search custom source name, path or URL",
  "未选择来源": "No source selected",
  "优选 IP": "Optimized IPs",
  "上次 ProxyIP 结果": "Previous ProxyIP results",
  "测速已取消": "Speed test cancelled",
  "测速通过": "Speed test passed",
  "没有生成 Mihomo YAML。": "No Mihomo YAML was generated.",
  "节点识别摘要": "Node identification summary",
  "展开节点来源说明": "Expand node source details",
  "节点来源识别说明": "Node source identification details",
  "收起节点来源说明": "Collapse node source details",
  "已删除解析节点；文本模式保留原始输入。": "Parsed nodes deleted; the original input is preserved in text mode.",
  "查看完整参数 / 复制": "View full parameters / copy",

  "API 服务": "API service",
  "接口来源信息": "API source information",
  "复制源码": "Copy source",
  "自建部署": "Self-hosted deployment",
  "选择服务；自定义 API 优先。": "Choose a service. A custom API takes priority.",
  "自定义地址优先；留空使用所选服务。": "Custom API takes priority. Leave empty to use the selected service.",
  "填写 Worker 根地址。": "Enter the Worker base URL.",
  "CMliu 中转 IP 总包": "CMliu relay IP package",
  "CMliu 全部 IP 列表": "CMliu full IP list",
  "Hubbylei 优选": "Hubbylei Selected",
  "Ahang 优选": "Ahang Selected",
  "OTC 分享：": "OTC sources:",
  "OTC 优选": "OTC Selected",
  "OTC 扫描": "OTC Scaned",
  "SVIP · 陕西移动优选": "SVIP · Shaanxi Mobile Selected",
  "SVIP · 陕西移动全量": "SVIP · Shaanxi Mobile Full",
  "WeTest · 三网实测": "WeTest · Three-carrier real test",
  "UOUIN 麒麟 · 三网实测": "UOUIN Qilin · Three-carrier real test",
  "Lancelot · 电信 Top 100": "Lancelot · China Telecom Top 100",
  "CleanIP · 三网测速候选": "CleanIP · Three-carrier speed test candidates",
  "三网测速样本。": "Three-carrier speed test samples.",
  "兼容实现：": "Compatible implementations:",
  "兼容实现": "Compatible implementations",
  "复制 Worker 源码": "Copy Worker source",
  "自定义 API": "Custom API",
  "中国移动国际 · CMIN2 · AS58807 IP": "China Mobile International · CMIN2 · AS58807 IPs",
  "中国移动国际 · CMI · AS58453 IP": "China Mobile International · CMI · AS58453 IPs",
  "中国电信 · CN2 · AS4809 IP": "China Telecom · CN2 · AS4809 IPs",
  "中国联通 · CUII · AS9929 IP": "China Unicom · CUII · AS9929 IPs",
  "中国联通 · CUG · AS10099 IP": "China Unicom · CUG · AS10099 IPs",
  "DMIT · AS906 IP": "DMIT · AS906 IPs",
  "BandwagonHost / IT7 · AS25820 IP": "BandwagonHost / IT7 · AS25820 IPs",
  "Aeza · AS210644 IP": "Aeza · AS210644 IPs",
  "ByteVirt · AS212336 IP": "ByteVirt · AS212336 IPs",
  "DigitalOcean · AS14061 IP": "DigitalOcean · AS14061 IPs",
  "Amazon AWS · AS14618 IP": "Amazon AWS · AS14618 IPs",
  "Amazon AWS · AS16509 IP": "Amazon AWS · AS16509 IPs",
  "OVH · AS16276 IP": "OVH · AS16276 IPs",
  "Hetzner · AS24940 IP": "Hetzner · AS24940 IPs",
  "Vultr · AS20473 IP": "Vultr · AS20473 IPs",
  "移动国际、电信、联通及云服务商 IP。": "China Mobile International, China Telecom, China Unicom and cloud-provider IPs.",
  "自建说明": "Self-hosting guide",
  "直接检测订阅节点，不修改配置。": "Test subscription nodes without changing their configuration.",
  "为符合条件的节点注入 ProxyIP 出口，再进行实测。": "Inject ProxyIP exits into eligible nodes, then test them.",
  "替换节点 Server 入口，生成候选组合后实测。": "Replace node Server endpoints and test the generated variants.",
  "本轮暂无预筛候选": "No pre-screened candidates this round",
  "候选较少": "Few candidates",
  "移动国际 CMIN2 · AS58807 · 预筛候选，建议自建 API": "China Mobile International CMIN2 · AS58807 · pre-screened; self-host API recommended",
  "移动国际 CMI · AS58453 · 预筛候选，建议自建 API": "China Mobile International CMI · AS58453 · pre-screened; self-host API recommended",
  "直接检测原节点，不修改配置。": "Test original nodes without modifying the config.",
  "注入 ProxyIP 出口后检测。": "Inject ProxyIP egress, then test.",
  "替换入口 IP，生成组合检测。": "Replace entry IPs and test the combinations.",
  "端口、阈值、测速与 API": "Ports, thresholds, speed test and APIs",
  "ProxyIP 仅限 EdgeTunnel 共享参数组或官方 CDN Server；Server 替换支持手动节点。": "ProxyIP requires an EdgeTunnel shared parameter group or an official CDN Server. Server replacement also supports manual nodes.",
  "最多 50 个候选；可用快捷来源或自定义来源。": "Up to 50 candidates. Use presets or custom sources.",
  "移动国际 · AS58807 · 预筛入口候选": "China Mobile International · AS58807 · pre-screened entry candidates",
  "移动国际 · AS58453 · 预筛入口候选": "China Mobile International · AS58453 · pre-screened entry candidates",
  "电信 CN2 · AS4809 · 不区分 GIA 产品": "China Telecom CN2 · AS4809 · does not identify GIA products",
  "联通 CUII · AS9929 · 入口候选": "China Unicom CUII · AS9929 · entry candidates",
  "联通 CUG · AS10099 · 入口候选": "China Unicom CUG · AS10099 · entry candidates",
  "DMIT · AS906 · 机房 IP 候选": "DMIT · AS906 · data-center IP candidates",
  "搬瓦工 / IT7 · AS25820 · 机房 IP 候选": "Bandwagon / IT7 · AS25820 · data-center IP candidates",
  "Aeza · AS210644 · 机房 IP 候选": "Aeza · AS210644 · data-center IP candidates",
  "ByteVirt · AS212336 · 机房 IP 候选": "ByteVirt · AS212336 · data-center IP candidates",
  "DigitalOcean · AS14061 · 机房 IP 候选": "DigitalOcean · AS14061 · data-center IP candidates",
  "AWS · AS14618 · 机房 IP 候选": "AWS · AS14618 · data-center IP candidates",
  "AWS · AS16509 · 机房 IP 候选": "AWS · AS16509 · data-center IP candidates",
  "OVH · AS16276 · 机房 IP 候选": "OVH · AS16276 · data-center IP candidates",
  "Hetzner · AS24940 · 机房 IP 候选": "Hetzner · AS24940 · data-center IP candidates",
  "Vultr · AS20473 · 机房 IP 候选": "Vultr · AS20473 · data-center IP candidates",
  "电信 CN2 · AS4809 · ASN 不区分 GIA 产品": "China Telecom CN2 · AS4809 · ASN does not identify GIA products",
  "联通 CUII · AS9929 · 本机复测": "China Unicom CUII · AS9929 · test locally",
  "联通 CUG · AS10099 · 本机复测": "China Unicom CUG · AS10099 · test locally",
  "DMIT 机房 · AS906 · 非线路认证": "DMIT hosting · AS906 · not route certification",
  "搬瓦工 / IT7 机房 · AS25820 · 非线路认证": "Bandwagon / IT7 hosting · AS25820 · not route certification",
  "HTTP Host / 传输路径": "HTTP Host / transport path",
  "留空使用原配置；SNI、Host、Path 可分别覆盖。": "Leave empty to keep the original settings. SNI, Host and Path can be overridden separately.",
  "移动国际 CMIN2（AS58807）入口候选 · OTC 预筛，本机复测": "China Mobile International CMIN2 (AS58807) entry candidates · OTC pre-screened, retest locally",
  "运营商入口预筛 + VPS 机房候选": "Carrier entry pre-screening + VPS data-center candidates",
  "移动国际 CMI（AS58453）入口候选 · OTC 预筛，本机复测": "China Mobile International CMI (AS58453) entry candidates · OTC pre-screened, retest locally",
  "电信 CN2（AS4809）入口候选 · OTC 预筛，本机复测": "China Telecom CN2 (AS4809) entry candidates · OTC pre-screened, retest locally",
  "联通 CUII（AS9929）入口候选 · OTC 预筛，本机复测": "China Unicom CUII (AS9929) entry candidates · OTC pre-screened, retest locally",
  "联通 CUG（AS10099）入口候选 · OTC 预筛，本机复测": "China Unicom CUG (AS10099) entry candidates · OTC pre-screened, retest locally",
  "DMIT（AS906）机房 IP:端口候选 · 上游分组，本机复测": "DMIT (AS906) data-center IP:port candidates · upstream grouped, retest locally",
  "BandwagonHost / IT7（AS25820）机房候选 · 上游分组，本机复测": "BandwagonHost / IT7 (AS25820) data-center candidates · upstream grouped, retest locally",
  "合并移动国际、电信 CN2、联通入口及 VPS 机房候选；实际线路以本机探测为准。": "Combines China Mobile International, China Telecom CN2, China Unicom entry and VPS data-center candidates. Verify routes locally.",
  "CMIN2（AS58807）移动国际入口候选；本机复测不代表完整去回程。": "China Mobile International CMIN2 (AS58807) entry candidates. Local tests do not prove the full return route.",
  "CMI（AS58453）移动国际入口候选；本机复测不代表完整去回程。": "China Mobile International CMI (AS58453) entry candidates. Local tests do not prove the full return route.",
  "CN2（AS4809）电信入口候选；ASN 归属不区分 GIA 产品。": "China Telecom CN2 (AS4809) candidates. ASN ownership does not distinguish GIA products.",
  "联通 CUII（AS9929）入口候选；实际路由以本机探测为准。": "China Unicom CUII (AS9929) candidates. Verify the actual route locally.",
  "联通 CUG（AS10099）入口候选；实际路由以本机探测为准。": "China Unicom CUG (AS10099) candidates. Verify the actual route locally.",
  "DMIT（AS906）机房候选；表示上游机房来源，不等同精品线路。": "DMIT (AS906) data-center candidates. They identify the upstream host, not premium routing.",
  "BandwagonHost / IT7（AS25820）机房候选；实际线路以本机探测为准。": "BandwagonHost / IT7 (AS25820) data-center candidates. Verify routes locally.",
  "VPS 机房扫描附件；代表上游机房来源，不等同精品线路。": "VPS data-center candidates. They indicate the upstream host, not premium routing.",
  "IP 信息补充地区、ASN 和网络类型；API Key 可提高分类精度。": "IP data adds region, ASN and network type. API keys improve classification.",

  // Main modes and workspace
  "全局检测模式": "Scan mode",
  "检测模式": "Mode",
  "CDN IP 测速": "CDN IP speed test",
  "ProxyIP 检测": "ProxyIP check",
  "Mihomo 实测": "Mihomo test",
  "切换到 CDN IP 测速": "Switch to CDN IP speed test",
  "切换到 ProxyIP 检测": "Switch to ProxyIP check",
  "切换到 Mihomo 实测": "Switch to Mihomo test",
  "配置模式": "Configuration mode",
  "手动": "Manual",
  "自动模式使用下方选择的 API；手动填写的 API 地址始终优先。": "Automatic mode uses the API selected below. A custom API URL always takes precedence.",
  "自动 API 服务": "Automatic API service",
  "OTC 分享 · llllllll.loc.cc": "OTC · llllllll.loc.cc",
  "OTC 分享 · proxyip.otc.xyz.ci": "OTC · proxyip.otc.xyz.ci",
  "OTC 分享 · proxyip.otc.kz.ci": "OTC · proxyip.otc.kz.ci",
  "OTC 分享 · proxyip.otc.pvf.cc": "OTC · proxyip.otc.pvf.cc",
  "OTC 检测 · cfproxy.xyz": "OTC check · cfproxy.xyz",
  "OTC 分享 API 支持分别返回反代有效性与是否同时属于优选；服务节点可按实际可用情况切换。": "The OTC API reports proxy validity and preferred-IP status separately. Switch service endpoints if needed.",
  "自定义 API 地址": "Custom API URL",
  "建议自建 Worker，并填写此处 API，减少公共接口占用。": "Self-host a Worker and enter its API URL here to reduce use of shared services.",
  "优先级最高": "Highest priority",
  "填写 API 根地址即可，支持域名或 IP；无需手动填写协议，未指定时自动补为 https://。此处地址优先于自动 API 下拉选择；留空才使用所选服务。支持自动识别 CloudflareBestIP Worker、CMLiu、ToiCF、OTC 等协议。": "Enter an API base URL using a domain or IP. The scheme defaults to HTTPS. This URL takes priority over the selected automatic service. Leave it empty to use the selected service. CloudflareBestIP Worker, CMLiu, ToiCF and OTC APIs are detected automatically.",
  "自建 Worker 部署说明": "Deploy your own Worker",
  "接口来源": "API sources",
  "实际使用的 OTC 分享服务：": "OTC services:",
  "OTC Telegram 频道": "OTC Telegram channel",
  "兼容的检测接口：": "Compatible check APIs:",
  "Telegram 频道": "Telegram channel",
  "自建 Worker 的检测实现参考 ToiCF 的 TLSClient 与 CMLiu 的证书 SAN/CN 检查。": "The Worker implementation references ToiCF TLSClient and CMLiu certificate SAN/CN checks.",
  "复制 Worker 源码 - 自行部署": "Copy Worker source · deploy it yourself",
  "高级设置": "Advanced settings",
  "访问令牌": "Access token",
  "可选": "Optional",
  "Mihomo 订阅 / 节点配置": "Mihomo subscription / node configuration",
  "可输入代理节点或订阅链接；解析后可通过末尾的 + 继续添加。": "Enter proxy nodes or subscription URLs. After parsing, use + to add more.",
  "解析订阅": "Parse subscription",
  "支持代理节点和订阅链接混合输入。": "Proxy nodes and subscription URLs can be mixed.",
  "编辑代理节点": "Edit proxy nodes",
  "直接修改节点原始数据；保存前会重新解析校验": "Edit the node data directly. It will be parsed and validated before saving.",
  "原始 URI": "Raw URI",
  "编辑 Mihomo YAML 节点配置；保存前会重新解析并校验。": "Edit Mihomo YAML node configuration. It will be parsed and validated before saving.",
  "取消": "Cancel",
  "保存修改": "Save changes",
  "检测方式": "Test mode",
  "原节点检测": "Original nodes",
  "直接检测订阅节点": "Test subscription nodes directly",
  "ProxyIP 注入": "ProxyIP injection",
  "替换 Worker 回退出口，裂变节点": "Replace the Worker fallback exit and create node variants",
  "Server 替换": "Server replacement",
  "替换客户端连接入口,裂变节点": "Replace the client connection endpoint and create node variants",
  "ProxyIP 仅允许 EdgeTunnel 共享参数组或 Server 命中 Cloudflare 官方 CDN 网段的节点；Server 替换对手动输入节点开放。": "ProxyIP is available for shared EdgeTunnel profiles or nodes whose Server is in Cloudflare's official CDN ranges. Server replacement is also available for manually entered nodes.",
  "媒体解锁检测": "Media availability checks",
  "下载测速（流量消耗较大）": "Download speed test (uses significant bandwidth)",
  "测速并发数": "Speed-test concurrency",
  "下载测速并发": "Download test concurrency",
  "线路检测并发": "Route detection concurrency",
  "ProxyIP 检测并发": "ProxyIP check concurrency",
  "控制本地 Trace 和 IPv4/IPv6 探测的候选并发；默认 128，最高 512。第二阶段每个候选会并行发起两路连接。": "Controls candidate concurrency for local Trace and IPv4/IPv6 probes. Default: 128; maximum: 512. Each candidate launches two parallel connections in the second stage.",
  "运营商信息查询并发": "IP information lookup concurrency",
  "运营商信息查询并发无效：请输入 1–64 之间的整数。": "Invalid IP information lookup concurrency. Enter an integer between 1 and 64.",
  "同时执行下载测速的任务数；并发越高，瞬时带宽占用越大。": "Number of download tests running at once. Higher concurrency increases peak bandwidth usage.",
  "同时执行逐跳探测的 IP 数量；默认 64，最高 256。并发越高，对本机网络和路由器的压力越大。": "Number of IPs traced at once. Default: 64; maximum: 256. Higher concurrency increases load on your network and router.",
  "控制 CDN、ProxyIP 和 Mihomo 的 IP 情报查询并发；ipapi.is Key 仍按每批最多 100 个 IP 批量请求。默认 12，最高 64。并发越高通常越快，但更容易触发第三方接口限流。": "Controls IP intelligence lookup concurrency for CDN, ProxyIP and Mihomo. With an ipapi.is key, requests remain batched at up to 100 IPs per batch. Default: 12; maximum: 64. Higher concurrency is usually faster but more likely to trigger third-party API rate limits.",
  "更高并发会增加网络负载": "Higher concurrency increases network load",
  "下载速度（Server）": "Download speed (Server)",
  "Server 下载速度": "Server download speed",
  "Server 下载测速": "Server download test",
  "检测到旧版或不适合自动测速的测速地址，已自动切换到内置多源测速库。": "An outdated or unsuitable speed-test URL was detected. The built-in multi-source speed-test pool is now selected.",
  "CacheFly · 300 MB": "CacheFly · 300 MB",
  "自定义地址": "Custom URL",
  "测速 URL": "Speed test URL",
  "测活并发数": "Liveness concurrency",
  "下载测速并发数": "Download concurrency",
  "代理拨号超时": "Proxy dial timeout",
  "测速总超时": "Speed test timeout",
  "下载阶段超时": "Download phase timeout",
  "单节点下载上限": "Per-node download limit",
  "OTC 频道": "OTC channel",
  "填写 Worker 根地址 ·": "Enter the Worker base URL ·",
  "· 自定义地址优先；留空使用所选服务。": "· The custom URL takes priority; leave empty to use the selected service.",
  "媒体平台解锁检测": "Media platform availability checks",
  "随机测速库（默认）": "Random speed-test pool (default)",
  "CacheFly · 100 MB": "CacheFly · 100 MB",
  "Hetzner · 100 MB": "Hetzner · 100 MB",
  "Tele2 · 100 MB": "Tele2 · 100 MB",
  "Vultr · 100 MB": "Vultr · 100 MB",
  "使用优选 IP（0）": "Use optimized IPs (0)",
  "使用上次 ProxyIP 结果（0）": "Use previous ProxyIP results (0)",
  "自定义手动 IP、本地文件和链接均通过「添加自定义来源」管理。": "Manage custom manual IPs, local files and URLs through “Add custom source”.",
  "这是最后一层 Server 回退地址池。先尝试订阅中相同身份组的其他 Server；这些入口均无法通过 Google 204 时，才测试这里的候选。留空时自动使用上次 CDN 优选结果中排名靠前的最多 12 个 IP。原 SNI、Host、Path、UUID 和传输方式保持不变。": "This is the final Server fallback pool. Other Servers in the same subscription identity group are tried first. These candidates are tested only when none of those endpoints pass Google 204. When empty, up to 12 top-ranked IPs from the previous CDN scan are used. The original SNI, Host, Path, UUID and transport are preserved.",
  "测速": "Speed test",
  "传输路径": "Transport path",
  "每行一个，也支持空格、逗号或分号分隔。": "One per line; spaces, commas or semicolons are also supported.",
  "候选来源快捷预设": "Candidate source quick presets",
  "搜索候选来源": "Search candidate sources",
  "搜索自定义来源": "Search custom sources",
  "自定义候选来源": "Custom candidate sources",
  "留空与 SNI 相同": "Leave empty to use the SNI value",
  "/ 或 EdgeTunnel path": "/ or an EdgeTunnel path",
  "自定义来源类型": "Custom source type",
  "ProxyIP 候选来源": "ProxyIP candidate sources",
  "按标签筛选内置候选；「自定义」可多选手动 IP、文件和链接。": "Filter built-in candidates by tag. Custom supports multiple manual IPs, files and links.",
  "全部来源（自动合并去重）": "All ProxyIP sources (merge and deduplicate)",
  "追加优选 IP": "Add preferred IPs",
  "追加 ProxyIP": "Add ProxyIP",
  "候选地址": "Candidate addresses",
  "替换模式必填": "Required for replacement mode",
  "开始时自动读取所选地址库；手动粘贴的 IP 优先使用。": "Selected address libraries are loaded when the scan starts. Pasted IPs take priority.",
  "替换模式需要导入或粘贴候选地址。": "Import or paste candidate addresses for replacement mode.",
  "Server 兜底候选": "Server fallback candidates",
  "可选 · 最多 12 个": "Optional · up to 12",
  "这是独立的 Server 地址池，不会注入为 ProxyIP。仅当 ProxyIP 的 Cloudflare Trace 通过、但当前 Server 的 Google 204 失败时，才并发测试这些地址，并选择 Google 204 最快通过的入口；原 SNI、Host、Path、UUID 和传输方式保持不变。留空时仍会尝试订阅中同 Host + UUID / 密码身份组的其他 Server。": "This is a separate Server pool, not a ProxyIP pool. These addresses are tested concurrently only when ProxyIP passes Cloudflare Trace but the current Server fails Google 204. The fastest working Server is selected. SNI, Host, Path, UUID and transport remain unchanged. If empty, other Servers in the same Host + UUID/password group are tried.",
  "默认候选无需手动导入。": "Default candidates are loaded automatically.",
  "IP 地址库": "IP libraries",
  "· 正在加载来源": "· Loading sources",
  "选择来源": "Select sources",
  "运营商网段执行 CIDR 抽样；优化线路使用 OTC 预筛 IP:端口；社区优选使用已整理的候选 IP。": "Carrier ranges use CIDR sampling; optimized routes use OTC pre-screened IP:port candidates; community lists use curated IPs.",
  "添加": "Add",
  "直接检测 IP": "Test IPs directly",
  "高级：HTTP Host / 传输路径覆盖": "Advanced: HTTP Host / transport path override",
  "自有域名 SNI": "Custom SNI domain",
  "探测路径": "Probe path",
  "SNI 用于 TLS serverName；HTTP Host 与请求路径可单独覆盖。适用于需要自定义域名、Host 或 EdgeTunnel 传输路径的场景。": "SNI is used as the TLS server name. HTTP Host and request path can be overridden separately. Use this for custom domains, Host headers or EdgeTunnel transport paths.",
  "检测参数": "Test parameters",
  "扫描端口": "Scan ports",
  "按需选择默认端口": "Choose default ports as needed",
  "仅作用于未指定端口的地址。": "Applies only to addresses without a port.",
  "HTTPS 端口启用 TLS 时才进行 TLS 探测。": "HTTPS ports use TLS when TLS probing is enabled.",
  "按 TLS 探测": "Probe with TLS",
  "例如 5000, 3001": "For example: 5000, 3001",
  "检测阈值": "Thresholds",
  "超过阈值将筛除": "Results above these limits are filtered",
  "测速文件": "Speed test file",
  "可使用自建 Worker": "A self-hosted Worker can be used",
  "不填协议时按端口选择 HTTP / HTTPS；测速连接固定到当前 IP:端口。": "Without a scheme, HTTP or HTTPS is selected by port. Tests connect to the current IP:port.",
  "IP 信息 API": "IP information APIs",
  "补充地区、ASN 和网络类型": "Enrich location, ASN and network type",
  "ipapi.is Key": "ipapi.is key",
  "proxycheck.io Key": "proxycheck.io key",
  "iplocate.io Key": "iplocate.io key",
  "ipdata.co Key": "ipdata.co key",
  "连接参数": "Connection overrides",
  "可选覆盖": "Optional overrides",
  "选中来源后推荐参数会自动匹配；手动设置始终优先": "Recommended settings are applied for the selected source. Manual values always take priority.",
  "推荐参数": "Recommended settings",
  "延迟并发": "Latency concurrency",
  "候选 IP 上限": "Candidate IP limit",
  "0 不限": "0 = unlimited",
  "0 = 不限制": "0 = unlimited",
  "TCP 采样": "TCP samples",
  "测速并发": "Speed test concurrency",
  "最低速度": "Minimum speed",
  "优选数量": "Preferred count",
  "测速轮数": "Speed test rounds",
  "测速补偿系数": "Speed compensation factor",
  "TLS 检测": "TLS check",
  "下载测速": "Download speed test",
  "全部有效 IP 测速": "DL-test all valid IPs",
  "检测精品线路": "Detect premium routes",
  "开启后会对 CDN 与 ProxyIP 结果逐跳探测，识别 CMIN2、联通 9929、CN2。需要系统允许 ICMP；部分系统需要管理员权限，且会增加检测耗时。未命中不代表路径一定不经过。": "When enabled, CDN and ProxyIP results are tracerouted hop by hop to identify CMIN2, Unicom 9929 and CN2. ICMP must be permitted; some systems require administrator privileges. This adds scan time. No match does not prove the route avoids these networks.",
  "精品线路": "Premium route",
  "未发现": "Not observed",
  "路径未识别": "Route not identified",
  "待检测": "Pending",
  "线路数据未就绪": "Route data unavailable",
  "探测已取消": "Trace cancelled",
  "BGP 前缀数据未就绪，暂时无法判断精品线路": "BGP prefix data is not ready; premium routes cannot be determined yet.",
  "已完成逐跳探测，但未观察到可确认的精品线路 ASN": "Traceroute completed, but no verifiable premium-route ASN was observed.",
  "逐跳路由未能完成识别": "The hop-by-hop route could not be identified.",
  "普通出境": "Standard egress",
  "普通国际出口": "Standard international egress",
  "常规经转节点": "Standard transit hop",
  "无响应 (*)": "No reply (*)",
  "未获跳点信息": "Hop unavailable",
  "抵达目标": "Target reached",
  "未抵达目标": "Target not reached",
  "路径未完整 · 未抵达目标": "Incomplete trace · target not reached",
  "探测超时 · 未抵达目标": "Trace timed out · target not reached",
  "未收到可识别的路由响应": "No identifiable route replies received",
  "目标已抵达，未观测到目标线路": "Target reached; no target route observed",
  "精品": "Premium",
  "移动精品": "CMCC Premium",
  "联通精品": "CU Premium",
  "电信精品": "CT Premium",
  "广电精品": "CBN Premium",
  "多网精品": "Multi-ISP Premium",
  "普通出口": "Standard egress",
  "标准出口": "Standard egress",
  "标准出口（非 CF 回显）": "Standard egress (non-CF echo)",
  "移动出口": "CMCC Egress",
  "联通出口": "CU Egress",
  "电信出口": "CT Egress",
  "广电出口": "CBN Egress",
  "广电": "CBN",
  "教育网": "CERNET",
  "科技网": "CSTNET",
  "多网": "Multi-ISP",
  "出口": "Egress",
  "常规路由": "Standard route",
  "已核对": "Verified",
  "部分核对": "Partial",
  "核对有异": "Mismatch",
  "非公网": "Non-public",
  "未核对": "Unverified",
  "达上限未抵达": "Max hops reached · unreached",
  "已取消": "Cancelled",
  "超时 · 未抵达": "Timed out · unreached",
  "中国移动": "China Mobile",
  "中国联通": "China Unicom",
  "中国电信": "China Telecom",
  "精品线路检测": "Premium route detection",
  "开始检测精品线路：": "Starting premium-route detection: ",
  "精品线路检测完成：命中 ": "Premium-route detection complete: found ",
  "个 ProxyIP 结果地址（不区分官方/第三方来源）。": " ProxyIP result addresses (official and third-party).",
  "启用 IPv6": "Enable IPv6",
  "CDN 未开启下载测速，自动复用全部可用 IP；开启测速后仅复用达标结果。": "CDN speed testing is disabled, so all available IPs are reused automatically. When speed testing is enabled, only qualified results are reused.",
  "内置 Wasmer OTC API：中转地址是被测 IP；出口 IP 是探针观察到的公网地址。线路信息显示在各条可用结果中。": "Built-in Wasmer OTC API: The relay endpoint is the tested IP; the exit IP is the public address observed by the probe. Route information is shown in each available result.",
  "开启后允许所选 IP 地址库中的 IPv6 候选参与扫描；关闭时过滤 IPv6。官方 IPv6 网段会自动开启并锁定。": "When enabled, IPv6 candidates from selected libraries are included. When disabled, IPv6 is filtered out. Official IPv6 ranges enable and lock this option automatically.",
  "高级参数": "Advanced parameters",
  "筛选条件、测速地址及 API": "Filters, speed test URL and API",
  "检测端口": "Test ports",
  "多选；仅作用于未指定端口的地址（手动输入、导入、内置 IP 库及官方 CIDR）。": "Select multiple ports. Applies only to addresses without an explicit port (manual entries, imports, built-in libraries and official CIDRs).",
  "默认 443；已指定端口的地址保持原样。HTTPS 端口使用 TLS（受上方 TLS 检测开关控制）。": "Defaults to 443. Explicit ports are preserved. HTTPS ports use TLS, controlled by the TLS check above.",
  "自定义 HTTPS 端口": "Custom HTTPS ports",
  "自定义端口范围": "Custom port range",
  "闭区间 · HTTPS/TLS 探测": "Inclusive range · HTTPS/TLS probing",
  "起始端口": "Start port",
  "结束端口": "End port",
  "至": "to",
  "范围包含起始和结束端口，端口须为 1–65535 且起始不大于结束。所有未指定端口的 IP 都会扫描此范围；IP 数量和端口范围越大，耗时越长。单次任务最多约 100 万个 IP:端口探测组合，超出时请缩小范围或降低候选 IP 数。": "The range includes both endpoints. Ports must be 1–65535, with the start not greater than the end. All IPs without an explicit port will be scanned across this range; more IPs and a wider range take longer. A task is limited to about 1 million IP:port probe combinations. Reduce the range or candidate IP count if it exceeds the limit.",
  "默认按 HTTPS（TLS）探测，受上方 TLS 开关控制，例如 5000、3001": "Probed as HTTPS (TLS), subject to the TLS option above. Examples: 5000, 3001.",
  "TCP 延迟上限": "TCP latency limit",
  "HTTP 延迟上限": "HTTP latency limit",
  "保留国家 / 数据中心": "Include country / data center",
  "支持国家代码和数据中心代码，多个代码用逗号分隔，命中任一项即可保留。": "Country and data center codes are supported. Separate multiple codes with commas; a match on any code is retained.",
  "排除国家 / 数据中心": "Exclude country / data center",
  "支持国家代码和数据中心代码；命中任一项即排除。保留与排除同时设置时，排除优先。": "Country and data center codes are supported. Any match is excluded. Exclusions take priority over inclusions.",
  "TCP 丢包率上限": "TCP packet loss limit",
  "测速文件地址": "Speed test file URL",
  "可填写自己的 Worker 下载测速 URL；不写协议时会按候选端口自动使用 HTTP / HTTPS，显式填写协议时需与端口类型匹配。HTTP 端口需要支持 HTTP 的测速地址。测速连接会固定到当前候选 IP:端口。": "Enter your own Worker download-test URL. If the scheme is omitted, HTTP or HTTPS is selected based on the candidate port. An explicit scheme must match the port type. HTTP ports require an HTTP-compatible URL. The connection is pinned to the current candidate IP:port.",
  "CIDR 随机抽样数": "CIDR random samples",
  "内置 CIDR 库每前缀随机抽样数": "Built-in CIDR library samples per prefix",
  "IP Info 提供地区和基础网络类型，NoToolkit 补充 ASN 及注册国家；SeeIP、ipapi.is 匿名接口作为补充。免费数据不提供完整的 VPN、代理风险识别，配置 API Key 可获取更详细的分类。全部达标 IP 均会查询；达标不足 20 个时，按 TCP 延迟优先补充至 20 个候选。未开启下载测速时，查询延迟排名前 100 个候选。": "IP Info provides location and basic network type; NoToolkit adds ASN and registered country. SeeIP and ipapi.is are used as supplementary sources. Free data does not fully identify VPN or proxy risks. Add API keys for more detailed classification. All qualified IPs are queried; if fewer than 20 qualify, the fastest TCP candidates are added up to 20. Without download testing, the top 100 candidates by latency are queried.",

  // Results and filters
  "检测目标": "Targets",
  "IP × 端口": "IP × port",
  "可用": "Available",
  "通过连接检测": "Connectivity passed",
  "达标": "Qualified",
  "达上限": "Limit reached",
  "达到速度阈值": "Meets speed threshold",
  "本次耗时": "Elapsed",
  "等待运行": "Waiting",
  "TXT 格式：IP:端口#名称；备注包含地区、机房、速度和延迟。": "TXT format: IP:port#name. Notes include region, data center, speed and latency.",
  "待命": "Idle",
  "0 条结果": "0 results",
  "卡片": "Cards",
  "列表": "List",
  "默认顺序": "Default order",
  "IP 地址": "IP address",
  "地理位置": "Location",
  "IP 类型": "IP type",
  "TCP 延迟": "TCP latency",
  "HTTP 延迟": "HTTP latency",
  "下载速度": "Download speed",
  "导出": "Export",
  "复制 TXT": "Copy TXT",
  "复制 URI": "Copy URI",
  "复制入口": "Copy endpoint",
  "已选 0 项": "0 selected",
  "全选": "Select all",
  "复制选中 YAML": "Copy selected YAML",
  "复制选中 URI": "Copy selected URI",
  "等待开始检测": "Waiting for scan",
  "配置完成后，点击底部的开始按钮，检测结果会显示在这里。": "After configuring the scan, select Start at the bottom. Results will appear here.",
  "IP:端口": "IP:port",
  "地区 / 机房": "Region / data center",
  "网络类型": "Network type",
  "归属": "Organization",
  "速度": "Speed",
  "状态": "Status",
  "完成检测后显示结果": "Results will appear after the scan",
  "运行日志": "Run log",
  "没有新日志": "No new logs",
  "复制日志": "Copy log",
  "清空": "Clear",
  "运行信息将在这里显示": "Run information will appear here",
  "Server 地址": "Server address",
  "选择地址库并配置参数": "Select an IP library and configure parameters",
  "日志": "Logs",
  "开始检测": "Start",
  "停止": "Stop",
  "打开运行日志": "Open run log",
  "关闭运行日志": "Close run log",
  "关闭日志": "Close log",
  "打开完整日志": "Open full log",
  "关闭通知": "Dismiss notification",
  "复制本次运行的完整日志": "Copy the full log for this run",
  "清空日志": "Clear log",
  "切换结果视图": "Switch result view",
  "卡片视图": "Card view",
  "列表视图": "List view",
  "设置当前视图显示的信息": "Choose visible columns",
  "选择显示的信息": "Choose visible information",
  "检测结果排序": "Sort results",
  "排序字段": "Sort by",
  "筛选检测结果": "Filter results",
  "选择导出范围": "Choose export scope",
  "按条件筛选": "Filter by criteria",
  "结果筛选条件": "Result filters",
  "复制与下载": "Copy and download",
  "复制为 vless://、vmess:// 等客户端分享链接": "Copy as client share links such as vless:// or vmess://",
  "仅复制入口 IP:端口，不含节点协议参数": "Copy endpoint IP:port only, without node protocol parameters",
  "复制入口 IP:端口": "Copy endpoint IP:port",
  "下载 TXT": "Download TXT",
  "下载 CSV": "Download CSV",
  "国家 / 地区": "Country / region",
  "地区": "Region",
  "IP 能力": "IP capabilities",
  "解锁": "Availability",
  "网段归属": "IP range ownership",
  "测速结果": "Speed test result",
  "清除": "Clear",
  "搜索国家或地区": "Search countries or regions",
  "搜索网络类型": "Search network types",
  "搜索检测状态": "Search check status",
  "搜索 IPv4 / IPv6 能力": "Search IPv4 / IPv6 capabilities",
  "搜索 IP 属性": "Search IP attributes",
  "搜索网段归属": "Search IP range ownership",
  "搜索测速结果": "Search speed test results",
  "搜索 TLS 状态": "Search TLS status",
  "搜索选项": "Search options",
  "未获取 / 未分类": "Unavailable / unclassified",
  "无效": "Invalid",
  "异常 / 未检测": "Error / not checked",
  "官方 IP（跳过）": "Official IP (skipped)",
  "双栈 IPv4 + IPv6": "Dual stack IPv4 + IPv6",
  "仅 IPv4": "IPv4 only",
  "仅 IPv6": "IPv6 only",
  "未知 / 未获取": "Unknown / unavailable",
  "未检测 / 异常": "Not checked / error",
  "原生 IP": "Native IP",
  "广播 IP": "Broadcast IP",
  "Cloudflare 官方网段": "Cloudflare official ranges",
  "非官方网段": "Non-official range",
  "未达标": "Not qualified",
  "未测速": "Not tested",
  "非 TLS": "No TLS",
  "当前没有可筛选的数据。": "No filterable data is currently available.",
  "未检测": "Not checked",
  "已关闭": "Disabled",
  "未检测（已关闭）": "Not checked (disabled)",
  "未检测（任务已取消）": "Not checked (task cancelled)",
  "节点测活未通过": "Node liveness failed",
  "节点": "Node",
  "未检测（测活未通过）": "Not checked (liveness failed)",
  "代理 WebSocket 传输未建立": "Proxy WebSocket transport was not established",
  "未检测到登录态": "No logged-in session detected",
  "无法判定": "Inconclusive",
  "部分通过": "Partially passed",
  "测活通过": "Liveness passed",
  "节点测活通过": "Liveness passed",
  "检测通过": "Check passed",
  "服务不可用": "Service unavailable",
  "代理连接失败": "Proxy connection failed",
  "触发人机验证": "Bot verification triggered",
  "地区受限": "Region restricted",
  "状态待复核": "Status needs review",
  "检测异常": "Check error",
  "检测失败": "Check failed",
  "节点测活失败": "Node liveness failed",
  "配置错误": "Configuration error",
  "未完成": "Incomplete",
  "节点配置无法建立代理客户端": "The node configuration could not create a proxy client",
  "任务未完成或已取消": "Task incomplete or cancelled",
  "尚未执行测活": "Liveness check not run",
  "Cloudflare 可达": "Cloudflare reachable",
  "Cloudflare Trace / CDN 连通性检测通过": "Cloudflare Trace / CDN connectivity passed",
  "Cloudflare 未通过": "Cloudflare check failed",
  "收到 Cloudflare 响应，但 Trace 未通过": "Cloudflare responded, but Trace did not pass",
  "Cloudflare 未验证": "Cloudflare not verified",
  "尚未取得 Cloudflare 有效响应": "No valid Cloudflare response received",
  "ChatGPT 客户端可用": "ChatGPT client available",
  "OpenAI Cookie 与客户端地区信号均通过": "OpenAI cookie and client region signals passed",
  "ChatGPT 网页可用": "ChatGPT web available",
  "OpenAI Cookie / 客户端地区信号至少一项通过": "At least one OpenAI cookie or client region signal passed",
  "ChatGPT 地区受限": "ChatGPT region restricted",
  "OpenAI Cookie 与客户端地区信号均明确未通过": "OpenAI cookie and client region signals both failed",
  "ChatGPT 待确认": "ChatGPT pending",
  "OpenAI 检测未获得足够的地区判定结果": "OpenAI did not return enough information to determine region availability",
  "YouTube 受限": "YouTube restricted",
  " · Premium 不支持": " · Premium unsupported",
  "YouTube 待确认": "YouTube pending",
  "Netflix 解锁": "Netflix available",
  "Netflix 受限": "Netflix restricted",
  "Netflix 待确认": "Netflix pending",
  "Disney+ IP 受限": "Disney+ IP restricted",
  "Disney+ 待确认": "Disney+ pending",
  "地区不支持": "Region unsupported",
  "Gemini 不支持": "Gemini unsupported",
  "疑似": "Suspected",
  "Gemini 疑似可用": "Gemini possibly available",
  "Gemini 待确认": "Gemini pending",
  "Gemini 可用": "Gemini available",
  "Gemini 受限": "Gemini restricted",
  "TikTok 待确认": "TikTok pending",
  "Muse AI 可用": "Muse AI available",
  "Muse AI 受限": "Muse AI restricted",
  "Muse AI 验证中": "Muse AI verification required",
  "Muse AI 待确认": "Muse AI pending",
  "未获取": "Unavailable",
  "未知": "Unknown",
  "ProxyIP 状态": "ProxyIP status",
  "拖动调整本列和右侧列宽；双击恢复本列默认宽度": "Drag to resize this and columns to the right. Double-click to reset this column.",
  "拖动调整列宽；双击恢复本列默认宽度": "Drag to resize the column. Double-click to reset its default width.",
  "拖动表头分隔线调整列宽；双击分隔线恢复默认宽度。": "Drag a table header divider to resize. Double-click it to restore the default width.",

  // Data types and help page
  "任播网络": "Anycast",
  "机房": "Data center",
  "机房商宽": "Data center / business broadband",
  "商宽机房": "Business broadband / data center",
  "机房 / 商宽": "Data center / business broadband",
  "机房、商宽": "Data center / business broadband",
  "机房宽带": "Data-center broadband",
  "商业宽带": "Business broadband",
  "企业宽带": "Business broadband",
  "家宽": "Residential broadband",
  "家宽 / 住宅": "Residential broadband",
  "移动网络": "Mobile network",
  "VPN 出口": "VPN exit",
  "公开代理": "Public proxy",
  "Tor 出口": "Tor exit",
  "卫星网络": "Satellite network",
  "住宅": "Residential",
  "商宽": "Business broadband",
  "政府": "Government",
  "银行": "Banking",
  "军事": "Military",
  "教育": "Education",
  "移动": "Mobile",
  "住宅拨号": "Residential dial-up",
  "代理": "Proxy",
  "vpn 出口": "VPN exit",
  "tor 出口": "Tor exit",
  "卫星": "Satellite",
  "任播": "Anycast",
  "政务": "Government",
  "金融": "Finance",
  "军用": "Military",
  "CF官方": "Cloudflare official",
  "非CF": "Non-Cloudflare",
  "非ProxyIP": "Non-ProxyIP",
  "官方IP": "Official IP",
  "ProxyIP未测": "ProxyIP not tested",
  "原生": "Native",
  "广播": "Broadcast",
  "端口": "Port",
  "Cloudflare 官方 IP": "Cloudflare official IP",
  "数据中心": "Data center",
  "城市": "City",
  "线路标记": "Route tags",
  "检测数据源": "Data source",
  "TCP延迟(ms)": "TCP latency (ms)",
  "HTTP延迟(ms)": "HTTP latency (ms)",
  "下载速度(MB/s)": "Download speed (MB/s)",
  "测速状态": "Speed test status",
  "优选达标": "Preferred / qualified",
  "EdgeTunnel 导入行": "EdgeTunnel import row",
  "是": "Yes",
  "否": "No",

  "项目与结果说明": "Project and result guide",
  "常见误区 · 理性看待网络标签": "Common misconceptions · Understand network labels",
  "测量原理 · 指标解读 · 数据边界": "Measurement methods · Metrics · Limitations",
  "工具负责客观测量，好不好用由你的日常体验决定。": "The tool measures objectively. Your day-to-day experience determines whether a route works for you.",
  "项目与检测结果": "Project and test results",
  "这是一个用于网络连通性与速度筛选的工具。了解每一项结果是如何测出来的，能帮你更准确地判断它是否符合当前的使用需求。": "This tool evaluates network connectivity and speed. Understanding how each result is measured helps you decide whether it meets your needs.",
  "先了解这款工具": "About this tool",
  "它能测出什么，以及不代表什么": "What it measures—and what it does not",
  "这款工具能做什么？": "What does this tool do?",
  "筛选可用候选，不替体验下绝对结论": "Filter viable candidates without making absolute claims about user experience",
  "定位：": "Purpose:",
  "按设定的条件测量连通性、时延与吞吐，帮你缩小候选范围，不对线路或服务商做绝对评分。": "It measures connectivity, latency and throughput using your settings to narrow down candidates. It does not assign absolute ratings to routes or providers.",
  "从当前设备发起测量，检查连通性、延迟与可选的下载速度。": "Measurements run from this device to check connectivity, latency and optional download speed.",
  "借助所选远端接口，预筛可用于中转回退的候选地址。": "Selected remote APIs pre-screen candidates that may be used as relay fallbacks.",
  "通过实际代理链路连接指定平台，确认可用状态。": "The tool connects to selected platforms through the actual proxy path to check availability.",
  "记住：": "Remember:",
  "单次检测通过，代表当前配置在当下可连通；全天各时段是否稳定，仍以实际使用为准。": "A successful test means the current configuration is reachable at that moment. Stability throughout the day must be judged through actual use.",
  "分清三类数据的来源": "Understand the three data sources",
  "本机实测、远端探测与静态查库各有限度": "Local tests, remote probes and static databases each have limitations",
  "边界：": "Scope:",
  "同一张结果表里的字段来源并不相同，阅读前先分清是谁在哪里测的。": "Fields in the same results table may come from different sources. Check where and how each value was measured.",
  "本机实测：": "Local measurement:",
  "CDN 延迟与下载速度直接反映你当前宽带到目标端的表现。": "CDN latency and download speed reflect the performance between your current network and the target.",
  "远端探测：": "Remote probe:",
  "ProxyIP 结果由远端 Worker / API 返回，探测点的网络环境与你本地未必一致。": "ProxyIP results are returned by a remote Worker or API. Its network environment may differ from yours.",
  "数据库信息：": "Database information:",
  "ASN、地区和网络类型由外部库匹配得出，属于登记与估算信息。": "ASN, location and network type are matched from external databases and are registration or estimation data.",
  "不同测量位置的结果不能直接画等号，远端显示可用，仍需放回本地链路中验证。": "Results from different measurement locations are not directly comparable. A remote pass still needs to be verified on your local route.",
  "指标与结果解读": "Metrics and results",
  "把不同维度的数字分开看": "Interpret each metric separately",
  "可用、达标与各项指标": "Availability, qualification and metrics",
  "连得上、响应快、吞吐高属于不同维度": "Reachability, response time and throughput measure different things",
  "说明：": "Explanation:",
  "“可用”指通过基础连通检查；“达标”指同时满足你设定的速度或时延阈值。": "Available means the basic connectivity check passed. Qualified means the configured speed or latency thresholds were also met.",
  "TCP 是建立连接耗时（非 ICMP Ping）；HTTP 是应用层请求往返耗时。": "TCP measures connection setup time (not ICMP ping). HTTP measures application-layer request round-trip time.",
  "POP / 机房：": "POP / data center:",
  "实际应答本次请求的 Cloudflare 边缘节点代号。因 Anycast 路由由运营商策略决定，数据库显示的 IP 国家可能与 POP 所在城市不同。": "The Cloudflare edge location that answered this request. Anycast routing depends on carrier policy, so the IP country in databases may differ from the POP city.",
  "下载速度：": "Download speed:",
  "关闭下载测速时显示的“未测速”仅表示跳过该步骤，不代表速度为 0。": "“Not tested” when speed testing is disabled means the step was skipped, not that speed is zero.",
  "够用即可。把筛选阈值调得过高往往只会大幅减少候选数量，体感未必同步提升。": "Set thresholds to practical levels. Excessively strict limits can reduce the candidate pool without improving real-world experience.",
  "IP 归属与运营商信息": "IP ownership and carrier information",
  "不同数据库口径与更新频率存在差异": "Databases use different definitions and update schedules",
  "ASN 是网络自治系统编号；地区、ISP 与网络类型均来自外部库记录，同一个 IP 在不同库显示不一致属于正常现象。": "ASN is an Autonomous System Number. Location, ISP and network type come from external databases, so different databases may report different values for the same IP.",
  "地址段常因运营商转租或重新分配而变动，外部数据库的更新通常存在一定滞后。": "Address ranges can change through leasing or reassignment, and external databases may not update immediately.",
  "未开启下载测速时，最多查询前 100 个低 TCP 延迟可用 IP；开启下载测速且达标满 20 个时查询全部达标 IP，不足 20 个则查询全部可用 IP。": "Without speed testing, up to the 100 lowest-latency available IPs are queried. With speed testing, all qualified IPs are queried when at least 20 qualify; otherwise all available IPs are queried.",
  "归属显示 Cloudflare ASN 与是否属于 Cloudflare 官方 CDN 网段，是两套独立的判断逻辑。": "A Cloudflare ASN match and membership in Cloudflare's official CDN ranges are determined independently.",
  "这些信息只作网络归属参考，不能单独证明线路质量或平台风控表现。": "This information is only a reference for network ownership. It cannot establish route quality or platform risk by itself.",
  "参考：": "References:",
  "MaxMind：IP 网络数据": "MaxMind: IP network data",
  "GeoIP 准确性说明": "GeoIP accuracy guidance",
  "下载测速与目标端资源消耗": "Download testing and target-side resource usage",
  "测速数据由被测 IP 背后的服务器回传": "Speed test data is returned by the server behind the tested IP",
  "测速不是本地空算数字，程序会直连目标端拉取真实文件，消耗的是对方的出口带宽与流量额度。": "A speed test is not a local estimate. The app downloads a real file from the target, using the target's outbound bandwidth and traffic quota.",
  "IP 地址本身不会被“测坏”，但背后的边缘节点或共享服务器承受着实际的连接与带宽压力。": "The IP itself is not damaged by testing, but the edge node or shared server behind it handles real connection and bandwidth load.",
  "默认测速请求约 200 MB 样本，单轮最多采样 10 秒，实际传输量取决于实时网速与结束时机。": "The default test requests an approximately 200 MB sample and runs for up to 10 seconds per round. Actual transfer depends on speed and when the test ends.",
  "测速目标数、轮数越多且并发越高，短时出站流量越集中，共享节点可能会因此影响正常业务。": "More targets, rounds and concurrent tests concentrate outbound traffic and may affect other users on shared nodes.",
  "建议：": "Recommendation:",
  "先以 TCP / TLS / HTTP 做连通性初筛；确需测速时，挑选少量候选并以较低并发与轮数完成即可。": "First screen connectivity with TCP, TLS and HTTP. If speed testing is needed, test a small number of candidates with low concurrency and few rounds.",
  "ProxyIP 检测怎么看？": "How should ProxyIP results be read?",
  "中转候选、出口地址与本地速度是不同环节": "Relay candidates, exit addresses and local speed are separate stages",
  "检测通过表示远端接口按其规则验证该候选可作回退中转，并不直接等同于你本机连接速度更快。": "A pass means the remote API considers the candidate suitable as a relay fallback. It does not mean your local connection will be faster.",
  "候选 IP 是中转入口，出口 IP 是服务端对外呈现的地址，两者的 ASN 归属各自独立。": "The candidate IP is the relay endpoint. The exit IP is the address exposed by the server. Their ASN ownership is independent.",
  "Cloudflare 官方 CDN 网段会被自动过滤，它们不属于需要寻找的 ProxyIP 目标。": "Cloudflare's official CDN ranges are filtered automatically and are not ProxyIP targets.",
  "请求超时或中断会标为异常或未检测，不会直接混入无效结果中。": "Timed-out or interrupted requests are marked as errors or not checked, rather than being counted as invalid.",
  "远端初筛完成后，仍需写入自己的配置并在本地网络中实际试用。": "After remote screening, add the candidate to your configuration and test it on your own network.",
  "Mihomo / EdgeTunnel 实测": "Mihomo / EdgeTunnel tests",
  "真实代理链路检测，贴近日常访问路径": "Test the actual proxy path used in everyday browsing",
  "结果反映当前设备经所选节点配置访问特定测试端点时的连通状态。": "Results show whether this device can reach selected test endpoints through the chosen node configuration.",
  "原节点：": "Original node:",
  "直接按原始配置测试；": "Test with the original configuration.",
  "ProxyIP 注入 / Server 替换：": "ProxyIP injection / Server replacement:",
  "按对应方式调整入口后实测。": "Adjust the endpoint accordingly, then test it.",
  "平台检测通过仅代表测试端点当时可正常访问，不验证账号权限、订阅套餐或全部地区片库。": "A platform check only confirms that the test endpoint was accessible at that moment. It does not verify account permissions, subscription plans or every regional catalog.",
  "单一服务未通过不代表整个节点完全不可用，多半只是该平台对当前出口有限制。": "A failure on one service does not mean the entire node is unusable. The platform may simply restrict the current exit.",
  "Mihomo：流量规则": "Mihomo: traffic rules",
  "Mihomo：DNS 规则与上游配置": "Mihomo: DNS rules and upstream configuration",
  "Mihomo：规则配置": "Mihomo: rule configuration",
  "Mihomo：代理组": "Mihomo: proxy groups",
  "数据的时效性与局限": "Data freshness and limitations",
  "网络路由和平台策略都在动态变化": "Routes and platform policies change over time",
  "无论是数据库记录还是单次测速结果，都只反映测试当下的客观切片。": "Database records and individual speed tests are snapshots of conditions at the time of testing.",
  "第三方查询接口可能因限流或维护短暂无响应，未取到字段不代表对应属性不存在。": "Third-party APIs may be unavailable due to rate limits or maintenance. A missing field does not mean the attribute does not exist.",
  "IP 地址会被回收或重分配，运营商拥堵情况与平台风控规则也会随时调整。": "IP addresses can be reclaimed or reassigned. Carrier congestion and platform risk policies can also change.",
  "把测量结果当作当下的参考依据即可，不必作为长期凭证或服务商优劣的绝对标尺。": "Treat measurements as a current reference, not a permanent guarantee or an absolute ranking of providers.",
  "当我们理解不了复杂的逻辑，就会为简单而迷惑性的概念而焦虑": "When complex systems are hard to understand, simple but misleading concepts can create needless anxiety.",
  "六个常见焦虑的事实对照": "Six common concerns, examined",
  "客观了解边界，减少无谓内耗": "Understand the limits and avoid unnecessary worry",
  "给我“家宽”！！！！": "I want a residential IP!",
  "第三方数据库的分类标签，不是平台的准入凭证": "Third-party labels do not determine platform access",
  "事实：": "Fact:",
  "Ping0、IPpure 等网站显示的“住宅 / 家宽”，是第三方根据 WHOIS 注册信息和路由特征推算出的分类。不同数据库经常给出不同结果，主流平台也不会凭某个查询站的标签决定是否放行。": "Labels such as residential or home broadband on sites like Ping0 and IPpure are third-party classifications based on WHOIS registration and routing. Databases often disagree, and major platforms do not rely on a single site's label.",
  "标签不等于独享：": "A label does not mean exclusive use:",
  "即使来源确实是家庭宽带，如果被多人同时作为出口使用，同样可能因为高并发或异常行为触发风控。": "Even a genuine residential connection may trigger risk controls if many users share it or traffic looks abnormal.",
  "平台看综合信号：": "Platforms evaluate multiple signals:",
  "AI 与流媒体服务通常结合 ASN 归属、近期滥用记录、账号地区和会话环境来做判断，而非只认单一属性标签。": "AI and streaming services often consider ASN ownership, recent abuse reports, account region and session context rather than one network label.",
  "非家宽也能正常用：": "Non-residential networks can work too:",
  "低滥用率的企业宽带、教育网或规范的商业线路，在正常使用下同样可以稳定访问大多数服务。": "Business broadband, education networks and well-managed commercial routes with low abuse rates can also access most services reliably.",
  "平常心看待：": "Keep it in perspective:",
  "你常用的软件能正常打开、很少频繁弹窗验证，就已经是足够好用的线路。": "If your everyday apps open normally and rarely trigger repeated verification, the route may already be good enough.",
  "MaxMind：IP 地理数据准确性": "MaxMind: IP geolocation accuracy",
  "Netflix：VPN / Proxy 提示": "Netflix: VPN / proxy notices",
  "只有不使用 DNS，才能根除“DNS 泄露”": "Does avoiding DNS eliminate all DNS leaks?",
  "分流规则下的正常解析，常被测速页误判": "Normal DNS routing is often misinterpreted by test sites",
  "DNS 检测网页会生成随机域名，再记录哪台 DNS 服务器发起了查询。在启用了分流规则的客户端中，国内域名走本地 DNS、海外域名走代理 DNS 是正常设计，看到本地运营商 DNS 往往是分流正常工作的表现。": "DNS test sites generate random domains and record which resolver queries them. With split routing, local domains may use local DNS while overseas domains use proxy DNS. Seeing your carrier's resolver can be normal.",
  "关于平台风控：": "About platform risk controls:",
  "网站主要依据你建立连接时的出口 IP 与会话状态做判断，通常无法直接读取你本地客户端向哪个递归 DNS 询问过地址。": "Websites primarily evaluate your exit IP and session when a connection is established. They generally cannot directly see which recursive DNS resolver your local client queried.",
  "关于行踪顾虑：": "About privacy concerns:",
  "公开检测页只是回显“本次测试请求由哪台解析器应答”，它是一种路径诊断工具，不能反推出第三方掌握了你的完整浏览记录。": "Public test pages show which resolver answered a test query. They are diagnostic tools and cannot reveal that a third party has your complete browsing history.",
  "关于内容隐私：": "About content privacy:",
  "如今绝大多数网站采用 HTTPS 加密传输。DNS 只负责把域名解析为 IP，无法看到你的账号密码、聊天内容或具体浏览页面。": "Most websites use HTTPS encryption. DNS resolves domain names to IP addresses; it does not expose your passwords, chats or the pages you view.",
  "根治方案：": "A complete workaround:",
  "极端隐私需求，只有不使用 DNS，比如 Telegram。": "For extreme privacy requirements, avoid DNS-based services entirely.",
  "如何判断：": "How to assess it:",
  "不要去四处检测自己是否泄露了 DNS，测多了真就泄露了。": "Avoid repeatedly testing for DNS leaks. Excessive testing can create more noise than insight.",
  "真的有全网通用的“IP 纯净度分数”吗？": "Is there a universal IP reputation score?",
  "不同风控库的观测视角不同，分数无法通用": "Different risk databases use different data and scoring models",
  "互联网上并不存在统一的“IP 及格线”。各家检测站给出的风险分、欺诈值或红绿灯，都是基于各自收集到的有限样本算出的估算值，彼此之间的判断经常不一致。": "There is no universal IP pass score. Risk scores, fraud values and status indicators are estimates based on each site's limited data, so results often disagree.",
  "用途各不相同：": "Different lists serve different purposes:",
  "例如 Spamhaus PBL 名单只是标记“按网络策略不应直接对外发邮件”的终端宽带段；普通家用 IP 列入 PBL 完全正常，并不代表该 IP 存在恶意行为。": "For example, Spamhaus PBL identifies end-user address ranges that should not send email directly under network policy. Residential IPs can appear there without malicious activity.",
  "邻近段可能受牵连：": "Nearby ranges may be affected:",
  "动态分配的 IP 若曾被他人滥用，或同网段出现异常扫描，都可能在部分评分体系里短暂偏高。": "A dynamically assigned IP may receive a higher risk score if it was previously abused or nearby addresses generated unusual scans.",
  "高分未必代表绝对安全：": "A low score is not an absolute guarantee:",
  "有时某项评分极低，仅仅是因为该数据库尚未覆盖或观测到该网段的数据。": "A very low score may simply mean the database has little or no information about that range.",
  "以实测为准：": "Trust practical testing:",
  "把风险分当作排查时的参考线索即可。如果某个网站标红，但你实际使用的 AI 或流媒体流畅可用，以实际软件体验为准。": "Use risk scores as clues for troubleshooting. If your AI or streaming apps work well, prioritize your actual experience over a warning on one site.",
  "Spamhaus：PBL 用途与限制": "Spamhaus: PBL purpose and limitations",
  "为什么下载测速需要保持克制？": "Why should download testing be limited?",
  "每一次测速，都是对方服务端真实的出站流量": "Every speed test uses real outbound traffic from the target server",
  "下载测速不是在本地估算数字，程序会向被测 IP 背后的服务器或边缘节点请求真实文件，消耗的是目标端实际的带宽和流量额度。": "Download testing is not a local estimate. The app requests a real file from the server or edge behind the tested IP, consuming its actual bandwidth and traffic quota.",
  "IP 地址本身不会因为测速而受损，但承载这些地址的公益节点、共享线路和出口带宽资源是有限的。": "The IP itself is not damaged, but community nodes, shared routes and outbound bandwidth are limited resources.",
  "同时测速的地址越多、轮数越多、并发越高，产生的瞬时负载就越集中，容易挤占同节点其他用户的正常连接。": "More simultaneous targets, rounds and concurrency create concentrated load that may affect other users on the same node.",
  "适度使用：": "Use it in moderation:",
  "建议先利用延迟和连通性筛出少数候选，确实需要确认带宽时再低并发测少量轮次，拿到够用的节点后即可停止。": "First narrow candidates by latency and connectivity. Only run a few low-concurrency speed tests when bandwidth needs to be confirmed, then stop once you have a suitable node.",
  "客户端与传输协议存在“鄙视链”吗？": "Is there a hierarchy of clients and transport protocols?",
  "适合当前设备与网络，比追逐新名词更实际": "Choose what fits your device and network instead of chasing buzzwords",
  "客户端、代理内核和各种传输协议本质上都是工程工具，分别针对不同的网络干扰场景与系统环境而设计，不存在脱离使用条件的“绝对第一”。": "Clients, proxy cores and transport protocols are engineering tools designed for different network conditions and operating environments. There is no absolute winner independent of context.",
  "体验核心在链路：": "The connection matters most:",
  "多数时候，实际网速和稳定性主要取决于你的本地宽带、国际出口拥堵情况以及服务端负载，协议名称本身带来的差距往往有限。": "Real-world speed and stability usually depend on your local network, international congestion and server load. Protocol names alone often make little difference.",
  "功能按需开启：": "Enable features as needed:",
  "诸如 TUN 接管、复杂分流或高级 DNS 参数都是按需选用的功能，日常使用不需要为了“看起来专业”而全部开启。": "TUN mode, complex routing and advanced DNS settings are optional. Do not enable everything just to make a setup look sophisticated.",
  "省心原则：": "Keep it simple:",
  "选择一个还在持续维护、界面清晰且自己能够顺利配置的工具稳定使用，比频繁跟着社区口碑切换软件更省心。": "A maintained tool with a clear interface that you can configure reliably is often better than frequently switching apps based on community trends.",
  "办公网与校园网也能正常访问服务": "Office and campus networks can access services too",
  "遇到连接问题时，先把网络策略和 IP 属性分开看": "When a connection fails, separate network policy from IP attributes",
  "公司办公网和高校网络普遍使用企业或教育机构 ASN，并不属于“家庭住宅宽带”，但身处其中的用户一样可以正常使用各类 AI 工具与流媒体平台。": "Office and university networks commonly use enterprise or education ASNs rather than residential broadband, yet users can still access AI tools and streaming services.",
  "内网限制多源自管理策略：": "Internal restrictions often come from network policy:",
  "在公司或学校无法连接特定服务，通常是因为单位网关或防火墙限制了相关域名、端口或 WebSocket 握手，并非因为 IP“不够高端”。": "If a service cannot be reached at work or school, the gateway or firewall may block its domain, port or WebSocket handshake. It is not necessarily an IP reputation issue.",
  "报错原因各异：": "Errors have different causes:",
  "偶发的地区提示或验证码，也经常与账号归属地、浏览器缓存或短时并发波动有关，不一定每次都是出口 IP 本身的问题。": "Occasional region prompts or CAPTCHAs may relate to account region, browser cache or temporary concurrency, not necessarily the exit IP.",
  "对症排查：": "Troubleshoot the actual symptom:",
  "遇到访问异常时，先看清平台返回的具体提示（地区限制、账号状态还是网络超时），对照处理即可，不必把所有故障都归因于 IP 标签。": "When access fails, identify the platform's exact message—region restriction, account status or network timeout—and troubleshoot accordingly instead of blaming every issue on an IP label.",
  "OpenAI：企业网络建议": "OpenAI: enterprise network guidance",
  "YouTube：访问问题": "YouTube: access issues",
  "写在最后": "Final note",
  "检测工具和第三方标签，是为了帮你在繁杂的选项里避开明显不通的线路，而不是让你在各种指标的涨跌里反复怀疑。当你常用的网页能顺利打开、视频播放流畅、日常沟通和工作不被打扰时，就已经是很理想的状态了。测速适度，安心使用。": "A diagnostic tool and third-party labels should help you avoid routes that clearly do not work, not make you second-guess every metric. If your regular sites open, videos play smoothly and daily work is uninterrupted, the route is probably good enough. Test in moderation and use it with confidence.",
  "让数据服务于体验，不让指标制造焦虑。": "Let data support the experience, not create anxiety.",
  "发现新版本": "Update available",
  "更新内容": "Release notes",
  "新版本已经发布。": "A new version is available.",
  "稍后": "Later",
  "下载更新": "Download update",
  "当前线路暂无可用候选": "No candidates available for this route",
  "当前精品线路没有可用候选。可以改用对应运营商 CIDR 网段进行抽样扫描。": "No candidates are available for this premium route. You can scan a sample of the corresponding carrier CIDR range instead.",
  "CIDR 地址空间通常比预筛候选大得多，扫描时间更长、候选数量也更多。系统将采用 CIDR 参数预设，但你手动修改过的参数仍优先保留。抽样盲扫，大海捞针；小扫怡情，大嫂伤身！": "CIDR ranges are usually much larger than pre-screened candidate lists, so scans take longer and produce more candidates. CIDR presets will be applied, while your manual changes are preserved.",
  "改用 CIDR 扫描": "Switch to CIDR scan",

  // Runtime labels and common status messages
  "IP 属性": "IP attributes",
  "延迟": "Latency",
  "中转地址": "Relay address",
  "中转 IP 版本": "Relay IP version",
  "中转网络": "Relay network",
  "出口能力": "Exit capabilities",
  "出口 IPv4": "Exit IPv4",
  "出口 IPv6": "Exit IPv6",
  "出口位置": "Exit location",
  "探测机房（CF POP）": "Probe location (CF POP)",
  "出口网络": "Exit network",
  "出口 ASN": "Exit ASN",
  "中转 TCP 建连均值": "Relay TCP connection average",
  "替换方式": "Replacement type",
  "测活状态": "Liveness status",
  "媒体解锁": "Media availability",
  "出口 IP / 地区": "Exit IP / region",
  "ASN / 组织": "ASN / organization",
  "测活延迟": "Liveness latency",
  "通过系统浏览器打开 GitHub 仓库失败：": "Could not open the GitHub repository in the system browser:",
  "移除此来源": "Remove source",
  "这些来源已经添加": "These sources have already been added",
  "请填写文件路径或 HTTP(S) 地址": "Enter a file path or HTTP(S) URL",
  "请输入一个或多个 HTTPS 端口": "Enter one or more HTTPS ports",
  "这些端口已存在，无需重复添加": "These ports already exist; no need to add them again",
  "至少保留一个默认端口": "Keep at least one default port",
  "该模式": "this mode",
  "检测期间不能切换模式": "Mode cannot be changed while a scan is running",
  "候选 IP 总数上限": "Maximum candidate IPs",
  "TCP 采样次数": "TCP sample count",
  "下载测速轮数": "Download test rounds",
  "无端口 IP 默认端口": "Default port for IPs without a port",
  "至少选择一个有效默认端口": "Select at least one valid default port",
  "必须填写有效数字": "Enter a valid number",
  "大于": "greater than",
  "不小于": "at least",
  "必须是整数": "Must be an integer",
  "检测中": "Checking",
  "验证未确认项": "Verify unconfirmed items",
  "验证中": "Verifying",
  "重新验证尚未确认的 ProxyIP": "Recheck unconfirmed ProxyIP candidates",
  "正在验证 ProxyIP": "Verifying ProxyIP candidates",
  "仅验证尚未通过默认 Cloudflare Trace 的候选": "Only checks candidates not already confirmed by the default Cloudflare Trace.",
  "检测任务正在准备，启动后可停止": "The scan is being prepared. It can be stopped after it starts.",
  "正在停止并整理已完成结果": "Stopping and collecting completed results",
  "停止检测": "Stop scan",
  "检测任务正在准备": "Scan is being prepared",
  "正在停止检测": "Stopping scan",
  "准备中": "Preparing",
  "正在停止": "Stopping",
  "运行中": "Running",
  "已停止": "Stopped",
  "已完成": "Completed",
  "正在准备任务": "Preparing scan",
  "正在整理结果": "Finalizing results",
  "ProxyIP 检测中": "ProxyIP check in progress",
  "Mihomo 真实代理检测中": "Mihomo proxy test in progress",
  "CDN IP 测速中": "CDN IP speed test in progress",
  "已停止 · 结果已保留": "Stopped · results retained",
  "检测完成": "Scan complete",
  "准备就绪": "Ready",
  "正在保存配置并连接检测引擎": "Saving settings and connecting to the scan engine",
  "停止后保留已完成的检测结果": "Completed results are retained when the scan stops",
  "正在请求检测服务探测候选": "Requesting the check service to probe candidates",
  "正在通过 Mihomo 节点访问 Cloudflare / OpenAI / 媒体平台": "Testing Cloudflare, OpenAI and media platforms through Mihomo nodes",
  "正在执行连接检测与测速": "Running connectivity and speed tests",
  "配置参数后开始检测": "Configure parameters to start",
  "重新筛选": "Filter again",
  "开始筛选": "Start filtering",
  "重新代理实测": "Run proxy test again",
  "开始代理实测": "Start proxy test",
  "重新测速": "Run speed test again",
  "开始测速": "Start speed test",
  "请选择": "Select an option",
  "排序": "Sort",
  "筛选": "Filter",
  "选择选项": "Select an option",
  "数值": "Value",
  "ProxyIP 有效": "ProxyIP valid",
  "检测服务已就绪": "Check service ready",
  "批次完成": "Batch complete",
  "普通日志": "General log",
  "包含警告": "Warnings included",
  "包含错误": "Errors included",
  "按地区、网络类型、ProxyIP 状态及 IPv4/IPv6 能力筛选": "Filter by region, network type, ProxyIP status and IPv4/IPv6 capability",
  "按地区、网络类型、ProxyIP 状态、IP 属性、官方网段及测速结果筛选": "Filter by region, network type, ProxyIP status, IP attributes, official ranges and speed test results",
  "按地区、Host、出口网络类型、媒体解锁、测速结果及协议筛选": "Filter by region, Host, exit network type, media availability, speed test and protocol",
  "搜索 Host": "Search Host",
  "未设置 Host": "Host not set",
  "按国家筛选": "Filter by country",
  "当前 ProxyIP 检测只验证经中转访问 Cloudflare 的能力，不执行 Netflix、ChatGPT 等媒体 / AI 解锁测试，因此没有可筛选的解锁结果。媒体解锁需在 Mihomo Tab 中检测。": "ProxyIP checks only verify access to Cloudflare through a relay. They do not test Netflix, ChatGPT or other media/AI services, so no availability filters are available here. Run those checks in the Mihomo tab.",
  "检测服务进行中": "Check service running",
  "Mihomo 检测进行中": "Mihomo check running",
  "测速进行中": "Speed test running",
  "本机 DNS 解析": "Local DNS resolution",
  "Worker DNS 解析": "Worker DNS resolution",
  "正在读取 IP 数据": "Reading IP data",
  "正在获取并解析订阅": "Fetching and parsing subscription",
  "正在查询节点归属与运营商": "Looking up node ownership and carrier",
  "错误": "Error",
  "应用更新": "App update",
  "本地配置": "Local configuration",
  "订阅": "Subscriptions",
  "未测": "Not tested",
  "复制完整 Mihomo 节点 YAML": "Copy full Mihomo node YAML",
  "已复制": "Copied",
  "IP 归属与运营商查询": "IP ownership and carrier lookup",
  "复制此节点": "Copy this node",
  "三网优化": "Three-network optimization",
  "未通过": "Failed",
  "复制 YAML": "Copy YAML",
  "测速失败": "Speed test failed",
  "官方 IP": "Official IP",
  "双栈": "Dual stack",
  "官方网段": "Official IP range",
  "复制失败": "Copy failed",
  "CDN ProxyIP 检测中": "CDN ProxyIP check in progress",
  "订阅解析完成": "Subscription parsing complete",
  "测速完成": "Speed test complete",
  "跳过（官方 IP）": "Skipped (official IP)",
  "ProxyIP 检测通过，可用作中转地址": "ProxyIP check passed; usable as a relay",
  "未通过 ProxyIP 检测": "ProxyIP check failed",
  "尚未检测 ProxyIP": "ProxyIP not checked yet",
  "待确认": "Pending confirmation",
  "IP 被拒绝": "IP was rejected",
  "原节点": "Original node",
  "协议": "Protocol",
  "未验证": "Not verified",
  "测活通过后继续测速和平台检测；出口 IP 信息仅供参考。": "After liveness passes, speed and platform checks continue. Exit IP information is for reference only.",
  "仅可用": "Available only",
  "ProxyIP 可用": "ProxyIP available",
  "ProxyIP 无效": "ProxyIP invalid",
  "ProxyIP 异常 / 未检测": "ProxyIP error / not checked",
  "内置 Wasmer OTC API": "Built-in Wasmer OTC API",
  "OTC 共享 API": "Shared OTC API",
  "任务已停止": "Task stopped",
  "Cloudflare 官方 CDN 网段": "Cloudflare official CDN ranges",
  "原节点基准": "Original node baseline",
  "原订阅节点": "Original subscription node",
  "节点 URI": "Node URI",
  "社区来源": "Community source",
  "精品线路出口": "Premium route exit",
  "运营商原生宽带": "Carrier native broadband",
  "家宽/住宅候选": "Residential candidates",
  "商业专线": "Business dedicated line",
  "政务网络": "Government network",
  "日本": "Japan",
  "香港": "Hong Kong",
  "新加坡": "Singapore",
  "运营商网段": "Carrier IP ranges",
  "社区优选": "Community picks",
  "等待检测结果": "Waiting for results",
  "所选地址库": "Selected IP libraries",
  "可选 · 留空使用默认候选": "Optional · leave empty to use default candidates",
  "每行一个 IP:端口、[IPv6]:端口或域名": "One IP:port, [IPv6]:port or domain per line",
  "注入传输参数 · Mihomo 真实代理测活": "Inject transport parameters · real Mihomo liveness test",
  "客户端 Server 地址替换 · Mihomo 并发实测": "Replace client Server address · concurrent Mihomo test",
  "订阅原始节点 · 并发实测": "Original subscription nodes · concurrent test",
  "选中节点 URI": "Selected node URI",
  "没有 ProxyIP 替换成功的节点": "No nodes passed ProxyIP replacement",
  "没有获取到存活节点": "No live nodes were found",
  "识别并添加": "Detect and add",
  "选中的项目没有可复制的可用节点": "No selected usable nodes to copy",
  "复制选中节点失败：剪贴板不可用。": "Could not copy selected nodes: clipboard unavailable.",
  "完成 CDN 测速并产生达标 IP 后，可追加到候选。": "Qualified IPs can be added after the CDN speed test completes.",
  "先在 ProxyIP 检测页完成 API 检测，产生有效地址后即可追加。": "Run an API check in the ProxyIP tab first. Valid addresses can then be added.",
  "正在检测": "Checking",
  "检测任务正在执行，结果准备好后会显示在这里。": "The scan is running. Results will appear here when ready.",
  "先在配置页完成设置，再点击底部开始检测。检测完成后，可在这里查看、筛选和导出结果。": "Configure the scan first, then select Start at the bottom. When it finishes, you can view, filter and export results here.",
  "上游未单独返回 TLS / HTTP 耗时": "The upstream service did not return separate TLS / HTTP timings",
  "无法确认是否属于 Cloudflare 官方公布的 CDN 网段": "Could not verify membership in Cloudflare's published CDN ranges",
  "已匹配 Cloudflare 官方公布的 CDN 网段": "Matched Cloudflare's published CDN ranges",
  "未匹配 Cloudflare 官方公布的 CDN 网段": "Did not match Cloudflare's published CDN ranges",
  "本机 Cloudflare CDN 检测未通过；不影响远程 ProxyIP 有效性判定": "Local Cloudflare CDN check failed; remote ProxyIP validity is unaffected",
  "本机 Cloudflare CDN 检测未执行": "Local Cloudflare CDN check was not run",
  "尚未进行下载测速": "Download speed test not run",
  "部分采样": "Partial sample",
  "完整采样": "Full sample",
  "未达到速度阈值": "Below the speed threshold",
  "命中 Cloudflare 官方公布的 CDN 网段，跳过 ProxyIP 检测": "Matches Cloudflare's published CDN ranges; ProxyIP check skipped",
  "命中 Cloudflare 官方公布的 CDN 网段，已跳过检测": "Matches Cloudflare's published CDN ranges; check skipped",
  "位置未知": "Location unknown",
  "ASN / 线路": "ASN / route",
  "已启用": "Enabled",
  "未启用": "Disabled",
  "信息来源：IP 情报与 Cloudflare Trace": "Sources: IP intelligence and Cloudflare Trace",
  "信息来源：IP 情报": "Source: IP intelligence",
  "网络信息已补充": "Network information added",
  "IP 位置与 ASN 国家一致": "IP location matches ASN country",
  "IP 位置与 ASN 国家不一致": "IP location differs from ASN country",
  "缺少 IP 位置或 ASN 国家信息": "IP location or ASN country is unavailable",
  "已解锁服务": "Available services",
  "Cloudflare 官方边缘 IP": "Cloudflare edge IP",
  "非官方 IP": "Non-Cloudflare IP",
  "边缘 IP 归属未知": "Edge IP ownership unknown",
  "优选可用": "Preferred IP available",
  "优选不可用": "Preferred IP unavailable",
  "优选未检测": "Preferred IP not checked",
  "反代可用": "ProxyIP valid",
  "反代无效": "ProxyIP invalid",
  "反代未检测": "ProxyIP not checked",
  "默认 Cloudflare Trace 已通过；无需重复进行 ProxyIP 连通性检测": "The default Cloudflare Trace has passed; no separate ProxyIP connectivity check is needed.",
  "本条结果没有通过 HTTPS Trace 确认": "This result was not confirmed by HTTPS Trace.",
  "当前 CDN 使用自定义 SNI 或非 HTTPS 探测，不能据此确认 ProxyIP": "The current CDN scan uses a custom SNI or non-HTTPS probe, so it cannot confirm ProxyIP availability.",
  "本机 Cloudflare Trace": "Local Cloudflare Trace",
  "Trace 未确认": "Trace not confirmed",
  "本地 Trace": "Local Trace",
  "IPv4/IPv6 复核": "IPv4/IPv6 recheck",
  "复用 CDN 扫描": "Reused CDN scan",
  "本地 Cloudflare Trace": "Local Cloudflare Trace",
  "本地 IPv4/IPv6 探针": "Local IPv4/IPv6 probes",
  "在线 API 兜底": "Online API fallback",
  "官方 IP 跳过": "Official IP skipped",
  "本机网络（无 Worker POP）": "Local network (no Worker POP)",
  "官方边缘 IP，跳过反代检测": "Official edge IP; ProxyIP check skipped",
  "仅 YT Premium 可用": "YouTube Premium supported only",
  "仅 YT Premium 不支持": "YouTube Premium unsupported only",
  "排除 YT Premium 不支持": "Exclude YouTube Premium unsupported",
  "YouTube Premium": "YouTube Premium",
  "Premium 不支持": "Premium unsupported",
  "CN · Premium 不支持": "CN · Premium unsupported",
  "CN · 受限": "CN · Restricted",
  "没有符合 YouTube Premium 筛选条件的节点。": "No nodes match the YouTube Premium filter.",
  "未知候选": "Unknown candidate",
  "中转节点": "Relay node",
  "IP 版本": "IP version",
  "出口信息": "Exit information",
  "公网出口 IPv4": "Public exit IPv4",
  "公网出口 IPv6": "Public exit IPv6",
  "该项暂无可复制内容": "There is nothing to copy for this field",
  "通过": "Passed",
  "可连接": "Reachable",
  "受限": "Restricted",
  "不可用": "Unavailable",
  "待复核": "Needs review",
  "连接失败": "Connection failed",
  "未登录": "Not signed in",
  "未识别": "Unrecognized",
  "CN · 不支持": "CN · Unsupported",
  "CN · 地区标记": "CN · Region flag",
  "Premium 不支持 · 地区未确认": "Premium unsupported · region unconfirmed",
  "不支持": "Unsupported",
  "标题不可访问": "Title unavailable",
  "网页可访问": "Web page accessible",
  "节点错误": "Node error",
  "Google 204 耗时": "Google 204 time",
  "客户端信号": "Client signal",
  "Google 地区": "Google region",
  "代理传输": "Proxy transport",
  "服务检测与错误详情": "Service checks and error details",
  "替换 ProxyIP": "ProxyIP replacement",
  "替换 Server": "Server replacement",
  "无额外参数": "No additional parameters",
  "测活失败": "Liveness failed",
  "非 CF 服务出口": "Non-Cloudflare egress",
  "普通出口（非 CF 回显）": "Regular egress (non-CF echo)",
  "Cloudflare 服务出口": "Cloudflare egress",
  "CF 侧出口": "Cloudflare-side egress",
  "CF 侧出口（Trace 实际观察）": "Cloudflare-side egress (Trace observed)",
  "IP 回显服务": "IP echo service",
  "非 CF 回显": "Non-CF echo",
  "IP 情报来源": "IP intelligence source",
  "Cloudflare 服务": "Cloudflare services",
  "非 Cloudflare 服务": "Non-Cloudflare services",
  "IP 路径详情": "IP route details",
  "连接配置": "Connection configuration",
  "传输方式": "Transport",
  "安全层": "Security layer",
  "无": "None",
  "传输参数": "Transport parameters",
  "展开参数": "Expand parameters",
  "收起参数": "Collapse parameters",
  "展开 Host": "Expand Host",
  "收起 Host": "Collapse Host",
  "测活与测速": "Liveness and speed",
  "测活耗时": "Liveness time",
  "可达": "Reachable",
  "Server 兜底": "Server fallback",
  "出口 IP 情报": "Exit IP intelligence",
  "出口 IP": "Exit IP",
  "网络组织": "Network organization",
  "情报来源": "Intelligence source",
  "复制摘要": "Copy summary",
  "注入任务": "Injection tasks",
  "代理节点": "Proxy nodes",
  "检测服务解析后": "After check-service parsing",
  "每个候选独立注入": "Each candidate is injected independently",
  "Mihomo 解析节点": "Mihomo parsed nodes",
  "有效": "Valid",
  "替换成功": "Replacement successful",
  "远程 API 确认": "Confirmed by remote API",
  "Trace 与 Server 分别通过": "Trace and Server checks passed",
  "连接检测通过": "Connectivity check passed",
  "服务通过": "Service passed",
  "服务项通过": "Service checks passed",
  "同时支持 IPv4 和 IPv6": "IPv4 and IPv6 supported",
  "至少一项平台检测通过": "At least one platform check passed",
  "至少一项服务检测通过": "At least one service check passed",
  "达到最低速度": "Minimum speed reached",
  "状态由远程 API 判定；官方 CDN IP 会跳过。此检测不测速。": "Status is determined by the remote API. Official CDN IPs are skipped. This check does not measure speed.",
  "只显示 ProxyIP 注入结果，原节点基准仅计入汇总；每个候选地址都会独立注入并执行 Trace + Google 204 测活。": "Only ProxyIP injection results are shown; the original-node baseline is included in the summary only. Each candidate is injected and checked independently with Trace and Google 204.",
  "ProxyIP 状态独立于 CDN 连通性；异常或不支持的地址显示为未检测。": "ProxyIP status is independent of CDN connectivity. Errors or unsupported addresses are shown as not checked.",
  "远程 API 判定有效性 · 显示出口协议栈与 ASN": "Remote API validation · shows exit protocol stack and ASN",
  "查看测活、平台检测、出口位置和网络信息；卡片内可查看详情": "View liveness, platform checks, exit location and network details",
  "TXT：IP:端口#名称 · 显示机房、网络类型、速度和延迟": "TXT: IP:port#name · includes data center, network type, speed and latency",
  "全部候选": "All candidates",
  "全部节点": "All nodes",
  "测活通过（仅注入节点）": "Liveness passed (injected nodes only)",
  "有可用服务": "At least one available service",
  "仅无效": "Invalid only",
  "仅官方 IP": "Official IPs only",
  "仅异常 / 未检测": "Errors / not checked only",
  "ProxyIP 官方 IP": "ProxyIP official IPs",
  "复制 IP": "Copy IP",
  "复制选中": "Copy selected",
  "自建 CloudflareBestIP Worker": "Self-hosted CloudflareBestIP Worker",
  "自定义旧版 OTC API": "Custom legacy OTC API",
  "自动识别 API": "Auto-detect API",
  "ToiCF Worker（按接口路径识别）": "ToiCF Worker (detected by API path)",
  "异常": "Error",
  "存在其他域名": "Other domain present",
  "中转 IP 网络类型来自 IP 情报分类；未获取时不推断": "Relay IP network type comes from IP intelligence; no inference is made when unavailable",
  "中转地址的 IP 情报未获取；不影响有效性判定": "Relay IP intelligence is unavailable; validity is unaffected",
  "Worker 未返回机房代码": "Worker did not return a data center code",
  "检测服务未解析出候选；检查输入和 DNS 接口。": "The check service returned no candidates. Check the input and DNS endpoint.",
  "当前筛选条件下没有可显示的结果。": "No results match the current filters.",
  "本机 CDN 检测": "Local CDN check",
  "CDN 机房": "CDN data center",
  "中转网络类型": "Relay network type",
  "中转网络 / ASN": "Relay network / ASN",
  "分阶段耗时": "Stage timings",
  "说明": "Details",
  "可达（可作为优选 IP）": "Reachable (can be used as a preferred IP)",
  "官方 CDN 网段归属未知": "Official CDN range ownership unknown",
  "ProxyIP 尚未检测": "ProxyIP has not been checked",
  "地区信息未获取": "Location information unavailable",
  "网络类型未查询": "Network type not queried",
  "不一致": "Mismatch",
  "缺少 IP 位置国家或 ASN 注册国家信息": "IP location or ASN registration country is missing",
  "Company 未查询": "Company not queried",
  "ASN 未查询": "ASN not queried",
  "下载测速未执行，仅完成连通性检测": "Download test not run; connectivity check only",
  "请使用下方下载按钮导出结果": "Use the download buttons below to export results",
  "官方 IP（已跳过）": "Official IP (skipped)",
  "没有符合当前多维筛选条件的结果；可以清除部分筛选条件。": "No results match the current filters. Try clearing some filters.",
  "没有符合当前 ProxyIP 状态的结果。": "No results match the current ProxyIP status.",
  "没有发现可用节点": "No usable nodes found",
  "本次已关闭下载测速，没有进行优选达标判定；切换到「可用」查看连通性结果。": "Download testing was disabled, so qualification was not evaluated. Switch to Available to view connectivity results.",
  "没有达到速度阈值的节点；切换到「可用」可查看完整结果。": "No nodes met the speed threshold. Switch to Available to view all results.",
  "没有可展示的检测结果": "No test results to display",
  "复制节点": "Copy node",
  "该节点未生成可导出的 YAML 配置": "No exportable YAML configuration was generated for this node",
  "已复制完整 Mihomo 节点 YAML": "Full Mihomo node YAML copied",
  "已复制节点": "Node copied",
  "当前 Server": "Current Server",
  "Server 候选": "Server candidates",
  "节点测活": "Node liveness",
  "CF出口IP网段": "Cloudflare exit IP range",
  "Mihomo 实测完成": "Mihomo test complete",
  "ProxyIP 检测完成": "ProxyIP check complete",
  "失败": "Failed",
  "教育科研": "Education and research",
  "ProxyIP出口对照": "ProxyIP exit comparison",
  "测活结果": "Liveness result",
  "Google 策略地区": "Google policy region",
  "出口IP": "Exit IP",
  "出口国家": "Exit country",
  "出口国家代码": "Exit country code",
  "出口网络类型": "Exit network type",
  "出口网络组织": "Exit network organization",
  "ChatGPT首页": "ChatGPT home page",
  "OpenAI Web地区检测": "OpenAI web region check",
  "OpenAI Cookie地区标记": "OpenAI cookie region flag",
  "OpenAI 客户端地区信号": "OpenAI client region signal",
  "OpenAI客户端综合判断": "OpenAI client assessment",
  "ChatGPT登录态": "ChatGPT signed-in state",
  "OpenAI API端点": "OpenAI API endpoint",
  "YouTube地区 / Premium": "YouTube region / Premium",
  "Netflix地区": "Netflix region",
  "Disney+支持地区": "Disney+ supported region",
  "Disney+地区": "Disney+ region",
  "Disney+检测阶段": "Disney+ check stage",
  "Disney+服务端判定依据": "Disney+ server-side decision",
  "Gemini地区 / 功能": "Gemini region / features",
  "TikTok地区": "TikTok region",
  "速度MB/s": "Speed (MB/s)",
  "测活延迟ms": "Liveness latency (ms)",
  "当前模式检测目标通过": "Current mode target passed",
  "错误 / 说明": "Error / details",
  "ProxyIP 注入 · Server 兜底": "ProxyIP injection · Server fallback",
  "Trace 成功": "Trace passed",
  "非 Cloudflare 官方网段": "Not in Cloudflare official ranges",
  "与原节点出口不同": "Different exit from the original node",
  "与原节点出口相同（仅作对照）": "Same exit as original node (comparison only)",
  "无基准": "No baseline",
  "首页 HTTP 可访问": "Home page accessible over HTTP",
  "至少一项地区检测通过": "At least one region check passed",
  "两项均通过": "Both checks passed",
  "未确认客户端可用": "Client availability unconfirmed",
  "已登录": "Signed in",
  "服务端响应（未验证 Key）": "Server responded (API key not verified)",
  "地区支持": "Region supported",
  "即将开放": "Coming soon",
  "没有可复制的候选入口地址": "No candidate endpoint addresses to copy",
  "复制入口地址失败": "Failed to copy endpoint address",
  "复制 URI 失败": "Failed to copy URI",
  "没有可导出的完整节点 YAML": "No complete node YAML available to export",
  "没有可复制的结果": "No results to copy",
  "已复制检测结果": "Test results copied",
  "复制检测结果失败：剪贴板写入不可用。": "Could not copy test results: clipboard is unavailable.",
  "盲扫": "Blind scan",
  "电信": "China Telecom",
  "联通": "China Unicom",
  "VPS 机房": "VPS data center",
  "综合扫描": "Combined scan",
  "三网": "Three carriers",
  "社区聚合": "Community aggregation",
  "地区列表": "Region list",
  "全部": "All",
  "Cloudflare 官方 IPv4": "Cloudflare official IPv4",
  "Cloudflare 官方 IPv6": "Cloudflare official IPv6",
  "Cloudflare 官方": "Cloudflare official",
  "Lancelot 社区": "Lancelot community",
  "社区数据源": "Community data source",
  "IP 列表": "IP list",
  "Cloudflare 官方 IPv4 网段": "Cloudflare official IPv4 ranges",
  "Cloudflare 官方 IPv6 网段": "Cloudflare official IPv6 ranges",
  "Cloudflare 官方 网段": "Cloudflare official ranges",
  "CMIN2 网段": "CMIN2 ranges",
  "CMI 网段": "CMI ranges",
  "CN2 网段": "CN2 ranges",
  "联通 9929 网段": "China Unicom 9929 ranges",
  "联通 10099 网段": "China Unicom 10099 ranges",
  "DMIT 网段": "DMIT ranges",
  "搬瓦工": "BandwagonHost",
  "搬瓦工相关网段": "BandwagonHost-related ranges",
  "Cloudflare 官方网段，按 CIDR 抽样。": "Sample Cloudflare official ranges by CIDR.",
  "按运营商 BGP 前缀抽样，本机复测。": "Sample carrier BGP prefixes and retest locally.",
  "精品线路与 VPS 候选 · 本机复测。": "Premium routes and VPS candidates · local retest.",
  "当前选择 Cloudflare 官方 IPv6 网段，IPv6 已自动开启并锁定。": "Cloudflare official IPv6 ranges are selected. IPv6 has been enabled and locked automatically.",
  "当前分类下没有匹配的来源，请更换搜索词或切换分类。": "No sources match this category. Try another search term or category.",
  "使用上次 CDN 扫描结果": "Use the previous CDN scan results",
  "当前标签暂无来源": "No sources in this tag",
  "清除手动覆盖，并将当前来源的推荐参数应用到所有参数项": "Clear manual overrides and apply this source's recommended parameters to all fields",
  "已采用当前来源的推荐参数": "Recommended parameters for this source are applied",
  "加载失败": "Load failed",
  "正在运行": "Running",
  "正在准备测速任务...": "Preparing speed test...",
  "检测任务已接收，正在准备 IP 列表。": "The scan task has been received. Preparing the IP list.",
  "手动模式需要填写自定义 API 地址；自动模式可从 API 服务下拉框选择服务。": "Manual mode requires a custom API URL. In automatic mode, select a service from the API list.",
  "候选地址为空，请粘贴 IP 或选择有效的地址库来源。": "No candidate addresses. Paste IPs or select a valid IP library.",
  "等待有效 ProxyIP": "Waiting for a valid ProxyIP",
  "检测任务准备中": "Preparing scan",
  "ProxyIP 检测任务已启动。可使用底部停止按钮取消。": "ProxyIP check started. Use the Stop button at the bottom to cancel.",
  "手动模式需要填写自定义 API 地址，已跳过 CDN ProxyIP 检测。": "Manual mode requires a custom API URL. CDN ProxyIP check was skipped.",
  "当前 CDN 结果全部属于 Cloudflare 官方公布网段，无需进行第三方 ProxyIP 探测。": "All current CDN results are in Cloudflare's official ranges. No third-party ProxyIP probe is needed.",
  "ProxyIP 检测进行中": "ProxyIP check in progress",
  "当前标签下没有候选来源，请切换标签或选择全部来源。": "There are no candidate sources in this tag. Switch tags or select All Sources.",
  "尚无可复用的 CDN 扫描结果；请先完成一次 CDN 检测。": "No reusable CDN scan results are available. Run a CDN scan first.",
  "未找到可读取的自定义 IP 文件路径。": "No readable custom IP file path was found.",
  "没有可用候选地址，请粘贴 IP 或选择有效的地址库。": "No usable candidate addresses. Paste IPs or select a valid IP library.",
  "请先填写订阅 URL、节点 URI、Base64 或 Mihomo YAML，或通过节点卡片添加订阅。": "Enter a subscription URL, node URI, Base64 or Mihomo YAML, or add a subscription from the node cards.",
  "下载并解析订阅": "Download and parse subscription",
  "正在获取订阅内容，随后解析 URI / YAML 节点…": "Fetching subscription content, then parsing URI / YAML nodes…",
  "没有可用于检测的节点，请检查订阅解析结果。": "No nodes are available for testing. Check the subscription parsing results.",
  "加载替换候选": "Load replacement candidates",
  "窗口操作失败": "Window action failed",
  "采样": "Sampling",
  "完成": "Complete",
  "准备 ProxyIP 检测任务": "Prepare ProxyIP check",
  "准备 Mihomo 检测": "Prepare Mihomo check",
  "准备测速任务": "Prepare speed test",
  "TCP / HTTP 延迟检测": "TCP / HTTP latency check",
  "下载测速已完成": "Download speed test complete",
  "下载速度测试": "Download speed test",
  "候选 DNS 解析": "Candidate DNS resolution",
  "Mihomo 真实代理检测": "Mihomo proxy test",
  "下载订阅内容": "Download subscription content",
  "解析订阅节点": "Parse subscription nodes",
  "获取 Mihomo 订阅": "Get Mihomo subscription",
  "生成检测节点": "Build test nodes",
  "生成 Mihomo 检测任务": "Build Mihomo test tasks",
  "准备 ProxyIP 候选": "Prepare ProxyIP candidates",
  "筛选 ProxyIP 候选": "Filter ProxyIP candidates",
  "补充出口 IP 情报": "Enrich exit IP information",
  "整理检测结果": "Finalize test results",
  "本机 DNS": "Local DNS",
  "IP地址": "IP address",
  "节点并发数无效：请输入 1–1000 之间的整数。": "Invalid node concurrency. Enter an integer between 1 and 1000.",
  "下载测速并发数无效：请输入 1–1000 之间的整数。": "Invalid speed test concurrency. Enter an integer between 1 and 1000.",
  "等待 Mihomo 实测": "Waiting for Mihomo test",
  "Mihomo 代理任务准备中": "Preparing Mihomo proxy task",
  "正在解析订阅节点并生成 ProxyIP 注入组合…": "Parsing subscription nodes and building ProxyIP injection combinations…",
  "正在解析订阅并生成 Server 地址替换组合…": "Parsing subscription and building Server replacement combinations…",
  "正在解析订阅原始节点并启动真实代理检测…": "Parsing original subscription nodes and starting real proxy tests…",
  "已识别节点缺少可执行的 YAML/URI 配置": "The recognized node has no executable YAML/URI configuration",
  "当前订阅仅支持源节点检测，替换模式暂不可用。": "This subscription supports original-node testing only. Replacement modes are unavailable.",
  "Server 地址 ": "Server address ",
  "ProxyIP 候选地址 ": "ProxyIP candidate address ",
  "可手动填写 · 留空使用所选地址库": "Manual entry optional · leave empty to use the selected library",
  "每行一个 IP、域名或 host:port": "One IP, domain or host:port per line",
  "可使用 CF CDN IP 或非 CF 反代；不带端口时沿用原端口。手动输入节点可逐节点尝试。": "Use a Cloudflare CDN IP or a non-CF proxy. If no port is specified, the original port is retained. Manually entered nodes can be tested individually.",
  "自动读取当前所选地址库；手动粘贴的 IP 优先使用。": "The selected library is loaded automatically. Pasted IPs take priority.",
  "每行一个 ProxyIP（IP、[IPv6]、域名或 host:port）": "One ProxyIP (IP, [IPv6], domain or host:port) per line",
  "公共探针或自建 Worker · 默认候选可直接开始": "Public probes or your own Worker · default candidates are ready to use",
  "配置参数后开始测速": "Configure parameters to start the speed test",
  "已请求停止，正在等待当前检测任务收尾并整理已完成结果…": "Stop requested. Waiting for the current scan to finish and collecting completed results…",
  "当前没有可复制的日志。": "There are no logs to copy.",
  "已复制完整日志": "Full log copied",
  "复制日志失败：剪贴板不可用。": "Could not copy the log: clipboard unavailable.",
  "CDN 可达": "CDN reachable",
  "Trace 未通过": "Trace failed",
  "出口网络类型尚未获取；不根据 ASN 名称推断网络类型": "Exit network type is unavailable; it is not inferred from the ASN name",
  "ASN / 网络组织信息尚未获取": "ASN / organization information is unavailable",
  "0 个 ProxyIP 替换成功": "No ProxyIP replacements succeeded",
  "0 个存活节点": "No live nodes",
  "当前来源没有符合条件的 ProxyIP 替换任务；原节点只保留统计数据，不显示在结果列表。": "No eligible ProxyIP replacement tasks were found for this source. The original node is retained in statistics only and is not shown in the results list.",
  "请检查订阅链接、节点地址、UUID、Host、SNI 和本机网络环境后重试。": "Check the subscription URL, node address, UUID, Host, SNI and local network, then try again.",
  "没有测活通过的节点。": "No nodes passed the liveness check.",
  "没有检测到有可用服务的注入节点。": "No injected nodes with an available service were found.",
  "没有检测到有可用服务的节点。": "No nodes with an available service were found.",
  "没有可展示的 Mihomo 检测结果。": "No Mihomo test results to display.",
  "新版本": "New version",
  "新版本已经发布，建议及时更新。": "A new version is available. Updating is recommended.",
  "此 IPA 未使用项目方证书签名。下载后需自行签名并安装，详见项目 iOS 安装指南。": "This IPA is not signed with a project certificate. Sign and install it yourself after downloading. See the project's iOS installation guide.",
  "下载 IPA": "Download IPA",
  "下载 APK": "Download APK",
  "浏览器下载": "Download in browser",
  "移动端检查更新失败": "Failed to check for updates on this device",
  "执行失败": "Operation failed",
  "主题：系统": "Theme: System",
  "主题：浅色": "Theme: Light",
  "主题：深色": "Theme: Dark",
  "，将与所选内置来源合并": ", merged with selected built-in sources",
  "；ProxyIP 检测可用": "; ProxyIP check available",
  "标题可访问": "Title accessible",
  "已匹配 Cloudflare 官方 CDN 网段": "Matches Cloudflare's official CDN ranges",
  "未匹配 Cloudflare 官方 CDN 网段": "Does not match Cloudflare's official CDN ranges",
  "一致": "Match",
  "选中": "Selected",
  "本轮暂无预筛候选 · 次级来源": "No pre-screened candidates this round · secondary source",
  "预筛候选较少 · 次级来源": "Few pre-screened candidates · secondary source",
  "Cloudflare 官方 · IPv4 CIDR · 建议约 5–7 万候选": "Cloudflare official · IPv4 CIDR · about 50,000–70,000 candidates recommended",
  "Cloudflare 官方 · IPv6 CIDR · 建议 10 万以上候选": "Cloudflare official · IPv6 CIDR · 100,000+ candidates recommended",
  "仅扫 Cloudflare 官方 IPv4 + IPv6；不含运营商网段。": "Scans only Cloudflare's official IPv4 + IPv6 ranges; carrier ranges are excluded.",
  "运营商网段分项抽样；可在下方选择具体网络。": "Carrier ranges are sampled separately. Choose a specific network below.",
  "Cloudflare 官方 IPv4 地址段 · 建议抽样 5–7 万": "Cloudflare official IPv4 ranges · recommended sample: 50k–70k",
  "Cloudflare 官方 IPv6 地址段 · 建议抽样 10 万以上": "Cloudflare official IPv6 ranges · recommended sample: 100k+",
  "移动国际 · CMIN2 · AS58807": "China Mobile International · CMIN2 · AS58807",
  "移动国际 · CMI · AS58453": "China Mobile International · CMI · AS58453",
  "中国电信 · CN2 · AS4809（不区分 GIA）": "China Telecom · CN2 · AS4809 (GIA tiers not distinguished)",
  "中国联通 · CUII · AS9929": "China Unicom · CUII · AS9929",
  "中国联通 · CUG · AS10099": "China Unicom · CUG · AS10099",
  "DMIT 上游网络 · AS906": "DMIT upstream network · AS906",
  "IT7 Networks · AS25820 · Bandwagon 相关": "IT7 Networks · AS25820 · related to Bandwagon",
  "中国电信 · AS4812 · 独立网段": "China Telecom · AS4812 · separate range",
  "中国电信 163 骨干 · AS4134": "China Telecom 163 backbone · AS4134",
  "中国联通 169 骨干 · AS4837": "China Unicom 169 backbone · AS4837",
  "中国移动骨干 · AS9808": "China Mobile backbone · AS9808",
  "中国教育网 CERNET · AS4538": "China Education and Research Network · CERNET · AS4538",
  "中国科技网 CSTNET · AS7497": "China Science and Technology Network · CSTNET · AS7497",
  "移动国际 CMIN2（AS58807）公告地址段，不保证每个 IP 都提供 CMIN2 专线；按设置抽样，结果仍需本机检测。": "Announced China Mobile International CMIN2 (AS58807) ranges. Not every IP is a CMIN2 circuit; samples are checked locally.",
  "移动国际 CMI（AS58453）公告地址段，与 CMIN2 分开维护和扫描；按设置抽样，结果仍需本机检测。": "Announced China Mobile International CMI (AS58453) ranges, maintained and scanned separately from CMIN2; samples are checked locally.",
  "中国电信 CN2（AS4809）公告地址段，ASN 归属不能区分 GIA、GIA-E 等产品；按设置抽样，结果仍需本机检测。": "Announced China Telecom CN2 (AS4809) ranges. ASN ownership cannot distinguish GIA or GIA-E; samples are checked locally.",
  "中国联通 CUII（AS9929）公告地址段，用于筛选该网络的地址候选；按设置抽样，结果仍需本机检测。": "Announced China Unicom CUII (AS9929) ranges, sampled as address candidates and checked locally.",
  "中国联通 CUG（AS10099）公告地址段，与 9929 网络分开维护；按设置抽样，结果仍需本机检测。": "Announced China Unicom CUG (AS10099) ranges, maintained separately from AS9929; samples are checked locally.",
  "DMIT 上游 AS906 公告地址段，不等同于 DMIT 专用 IP 清单；按设置抽样，结果仍需本机检测。": "Announced DMIT upstream AS906 ranges, not an exclusive DMIT IP list; samples are checked locally.",
  "IT7 Networks（AS25820）公告地址段，与 BandwagonHost 有关联，但不代表全部实例；按设置抽样，结果仍需本机检测。": "Announced IT7 Networks (AS25820) ranges are associated with BandwagonHost but do not represent every instance; samples are checked locally.",
  "中国电信 AS4812 公告地址段，与 CN2（AS4809）分开扫描；按设置抽样，结果仍需本机检测。": "Announced China Telecom AS4812 ranges are scanned separately from CN2 (AS4809); samples are checked locally.",
  "中国电信 163 骨干（AS4134）公告地址段；按设置抽样，结果仍需本机检测。": "Announced China Telecom 163 backbone (AS4134) ranges; samples are checked locally.",
  "中国联通 169 骨干（AS4837）公告地址段；按设置抽样，结果仍需本机检测。": "Announced China Unicom 169 backbone (AS4837) ranges; samples are checked locally.",
  "中国移动骨干（AS9808）公告地址段，与 CMI、CMIN2 国际网络分开；按设置抽样，结果仍需本机检测。": "Announced China Mobile backbone (AS9808) ranges are separate from CMI and CMIN2 international networks; samples are checked locally.",
  "中国教育网 CERNET（AS4538）公告地址段；按设置抽样，结果仍需本机检测。": "Announced China Education and Research Network (CERNET, AS4538) ranges; samples are checked locally.",
  "中国科技网 CSTNET（AS7497）公告地址段；按设置抽样，结果仍需本机检测。": "Announced China Science and Technology Network (CSTNET, AS7497) ranges; samples are checked locally.",
  "扫描 Cloudflare 官方公布的 IPv4 和 IPv6 地址段；按抽样数生成候选，不包含运营商网段。": "Scans Cloudflare's official IPv4 and IPv6 ranges. Candidates are sampled; carrier ranges are excluded.",
  "Cloudflare 官方公布的 IPv4 地址段；按抽样数生成候选，再进行本机连通性检测。": "Cloudflare's official IPv4 ranges are sampled, then checked locally for connectivity.",
  "Cloudflare 官方公布的 IPv6 地址段；按抽样数生成候选，再进行本机连通性检测。": "Cloudflare's official IPv6 ranges are sampled, then checked locally for connectivity.",
  "运营商地址段分项管理；请在列表中选择需要扫描的具体网络，避免一次展开全部网段。": "Carrier ranges are managed separately. Choose a specific network instead of expanding all ranges at once.",
  "移动国际 CMIN2（AS58807）公告地址段。扫描结果是地址候选，不代表每个 IP 都提供 CMIN2 专线。 按设置抽样，结果仍需本机检测。": "Announced China Mobile International CMIN2 (AS58807) ranges. Results are address candidates, not guaranteed CMIN2 circuits. Samples are checked locally.",
  "移动国际 CMI（AS58453）公告地址段，与 CMIN2 分开维护和扫描。 按设置抽样，结果仍需本机检测。": "Announced China Mobile International CMI (AS58453) ranges, maintained and scanned separately from CMIN2. Samples are checked locally.",
  "中国电信 CN2（AS4809）公告地址段；ASN 归属不能区分 GIA、GIA-E 等产品。 按设置抽样，结果仍需本机检测。": "Announced China Telecom CN2 (AS4809) ranges. ASN ownership cannot distinguish GIA or GIA-E. Samples are checked locally.",
  "中国联通 CUII（AS9929）公告地址段；用于筛选该网络的地址候选。 按设置抽样，结果仍需本机检测。": "Announced China Unicom CUII (AS9929) ranges. Samples are checked locally as address candidates.",
  "中国联通 CUG（AS10099）公告地址段，与 9929 网络分开维护。 按设置抽样，结果仍需本机检测。": "Announced China Unicom CUG (AS10099) ranges, maintained separately from AS9929. Samples are checked locally.",
  "DMIT 上游 AS906 公告地址段；包含该网络地址，不等同于 DMIT 专用 IP 清单。 按设置抽样，结果仍需本机检测。": "Announced DMIT upstream AS906 ranges. These are not an exclusive list of DMIT server IPs. Samples are checked locally.",
  "IT7 Networks（AS25820）公告地址段；与 BandwagonHost 有关联，但不代表全部实例。 按设置抽样，结果仍需本机检测。": "Announced IT7 Networks (AS25820) ranges, associated with BandwagonHost but not representing every instance. Samples are checked locally.",
  "中国电信 AS4812 公告地址段，与 CN2（AS4809）分开扫描。 按设置抽样，结果仍需本机检测。": "Announced China Telecom AS4812 ranges, scanned separately from CN2 (AS4809). Samples are checked locally.",
  "中国电信 163 骨干（AS4134）公告地址段。 按设置抽样，结果仍需本机检测。": "Announced China Telecom 163 backbone (AS4134) ranges. Samples are checked locally.",
  "中国联通 169 骨干（AS4837）公告地址段。 按设置抽样，结果仍需本机检测。": "Announced China Unicom 169 backbone (AS4837) ranges. Samples are checked locally.",
  "中国移动骨干（AS9808）公告地址段，与 CMI、CMIN2 国际网络分开。 按设置抽样，结果仍需本机检测。": "Announced China Mobile backbone (AS9808) ranges, separate from CMI and CMIN2 international networks. Samples are checked locally.",
  "中国教育网 CERNET（AS4538）公告地址段。 按设置抽样，结果仍需本机检测。": "Announced China Education and Research Network (CERNET, AS4538) ranges. Samples are checked locally.",
  "中国科技网 CSTNET（AS7497）公告地址段。 按设置抽样，结果仍需本机检测。": "Announced China Science and Technology Network (CSTNET, AS7497) ranges. Samples are checked locally.",
  "移动国际 CMIN2 · AS58807 · 预筛入口候选": "China Mobile International CMIN2 · AS58807 · pre-screened entry candidates",
  "移动国际 CMI · AS58453 · 预筛入口候选": "China Mobile International CMI · AS58453 · pre-screened entry candidates",
  "CMIN2 入口候选 · 本机复测。": "CMIN2 entry candidates · retested locally.",
  "CN2 入口候选 · 本机复测。": "CN2 entry candidates · retested locally.",
  "VPS 机房候选 · 本机复测。": "VPS data center candidates · retested locally.",
  "三网表现样本 · 不代表精品 ASN。": "Three-carrier performance samples · not an endorsement of premium ASNs.",
  "OTC / DanFeng 混合扫描候选，本机复测。": "Mixed OTC / DanFeng scan candidates · retested locally.",
  "频道日常发布的 Cloudflare 候选，本机复测。": "Cloudflare candidates published by the channel · retested locally.",
  "社区候选；本机重新测速。": "Community candidates; speed-tested again locally.",
  "合并官方网段、运营商与社区候选 · 扫描量较大": "Combines official ranges, carriers and community candidates · larger scan",
  "OTC 优选和 OTC 扫描位于“社区优选”分类，请切换分类后搜索。": "OTC premium and OTC scan sources are under Community Picks. Switch to that category to search.",
  "跨分类综合扫描 · CIDR 轻抽样": "Cross-category scan · light CIDR sampling",
  "官方 IPv6 大地址空间盲扫": "Blind scan of the official large IPv6 address space",
  "官方 IPv4 网段盲扫": "Blind scan of official IPv4 ranges",
  "运营商 CIDR 大样本盲扫": "Large-sample blind scan of carrier CIDRs",
  "运营商 CIDR 大样本盲扫 · 已应用推荐参数": "Large-sample carrier CIDR blind scan · Recommended settings applied",
  "已应用推荐参数": "Recommended settings applied",
  "多线路 OTC 预筛候选复测": "Retest pre-screened OTC candidates across multiple routes",
  "单线路 OTC 预筛候选复测": "Retest pre-screened OTC candidates on a single route",
  "高命中社区优选小样本复测": "Retest a small sample of high-hit community picks",
  "社区多线路候选池": "Community multi-route candidate pool",
  "社区预选 IP 候选复测": "Retest community preselected IP candidates",
  "通用候选扫描": "General candidate scan",
  "选择来源后自动匹配参数；手动调整始终优先": "Parameters are matched to the selected source; manual settings always take priority.",
  "已恢复上次订阅状态：所有节点均已移除，不会自动重新导入。": "The previous subscription state was restored: all nodes had been removed and will not be imported again automatically.",
  "请至少选择一个 IP 库、添加一个或多个自定义文件/HTTP(S) 地址，或输入需要直接检测的 IP。": "Select at least one IP library, add one or more custom files / HTTP(S) URLs, or enter an IP to test directly.",
  "CDN 扫描完成，自动": "CDN scan completed; automatic",
  "正在合并手动候选与所选地址库…": "Combining manual candidates with selected IP libraries…",
  "候选准备完成": "Candidate preparation complete",
  "候选地址 ": "Candidate address ",
  "仅对 EdgeTunnel 共享参数组、混合订阅中按 Host / SNI + UUID / 凭据识别的节点，或 Server 命中 Cloudflare 官方 CDN 网段的节点注入；最多实测 50 个 ProxyIP 候选，每个地址都会独立注入并验证，不会因其他地址成功而停止。每个 EdgeTunnel 参数组使用一个代表节点，组内其他 Server 作为兜底入口。": "Injection is limited to shared EdgeTunnel profiles, mixed-subscription nodes identified by Host / SNI + UUID / credentials, or nodes whose Server is in Cloudflare's official CDN ranges. Up to 50 ProxyIP candidates are tested independently; one success does not stop the others. One representative node is used per EdgeTunnel profile, with other Servers in the group as fallbacks.",
  "这里只显示 ProxyIP 注入后的存活节点；原节点基准只用于统计对照，不进入结果列表。每个候选地址都会单独注入同一 EdgeTunnel 代表节点并执行 Trace + Google 204 测活，成功与失败互不影响。": "Only live nodes with ProxyIP injected are shown here. Original-node baselines are used for comparison only and are excluded from the list. Each candidate is injected into the same representative EdgeTunnel node and tested independently with Trace + Google 204.",
  "共享结构化表没有匹配的入口线路候选": "No matching entry-route candidates were found in the shared structured table.",
  "当前线路没有预筛候选": "No pre-screened candidates are available for this route.",
  "精品线路检测中": "Detecting premium routes",
  "正在分析逐跳响应与 ASN 前缀": "Analyzing hop responses and ASN prefixes",
  "正在准备 BGP 前缀数据并启动逐跳线路检测": "Preparing BGP prefix data and starting hop-by-hop route detection",
  "正在执行逐跳线路检测": "Running hop-by-hop route detection",
  "连通性检测完成": "Connectivity check complete",
  " · 未测速": " · Not speed-tested",
  "尚未生成结果文件": "No result file has been generated yet.",
  "Cloudflare 官方公布的 CDN 网段不作为第三方 ProxyIP 中转候选": "Cloudflare's published CDN ranges are not used as third-party ProxyIP relay candidates.",
  "非 Cloudflare 官方 CDN 网段，等待 ProxyIP 检测": "Not in Cloudflare's official CDN ranges; awaiting ProxyIP check",
  "网段归属未知，仍执行 ProxyIP 检测": "Range ownership is unknown; ProxyIP check will still run.",
  "Cloudflare 官方公布的 CDN 网段不需要作为第三方 ProxyIP 探测": "Cloudflare's published CDN ranges do not need to be tested as third-party ProxyIPs.",
  "Cloudflare Trace 未确认；IPv4/IPv6 探针通过": "Cloudflare Trace was not confirmed; the IPv4/IPv6 probe passed.",
  "Cloudflare Trace 未确认；IPv4/IPv6 探针未通过": "Cloudflare Trace was not confirmed; the IPv4/IPv6 probe did not pass.",
  "Cloudflare 官方网段不是第三方 ProxyIP 中转地址，已跳过检测": "Cloudflare's official ranges are not third-party ProxyIP relay addresses; the check was skipped.",
  "当前 CDN 探测配置不是默认 HTTPS Cloudflare Trace；第三方地址不会自动标记为 ProxyIP 可用，可按需验证未确认项。": "The current CDN probe configuration is not the default HTTPS Cloudflare Trace. Third-party addresses are not automatically marked as ProxyIP available; unconfirmed items can be checked manually.",
  "本地未确认的候选已交给所选在线 API 兜底。": "Candidates not confirmed locally were sent to the selected online API as fallback.",
  "未确认项保留为异常，不会直接判为无效；当前未执行在线 API 兜底。": "Unconfirmed items remain errors and are not marked invalid; online API fallback was not run.",
  "候选已由本地探测确认，无需在线 API。": "Candidates were confirmed by local probes; no online API is needed.",
  "本地两阶段检测": "Two-stage local check",
  "本地两阶段检测（未确认项保留异常）": "Two-stage local check (unconfirmed items remain errors)",
  "ProxyIP 本地检测": "Local ProxyIP check",
  "在线 API 兜底检测": "Online API fallback check",
  "本次 ProxyIP 检测已取消或停止，未生成可替换结果；上次完成结果已恢复。": "This ProxyIP check was cancelled or stopped before new replacement results were generated; the previous completed results were restored.",
  "出口 IP 来自成功探针的实际响应。线路信息显示在各条可用结果中。": "Exit IPs come from successful probe responses. Route information is shown in each available result.",
  "未收到检测结果": "No test result received.",
  "ProxyIP 探测通过": "ProxyIP probe passed",
  "ProxyIP 探测未通过": "ProxyIP probe failed",
  "ProxyIP 检测异常 · 原结果已保留": "ProxyIP check error · previous results preserved",
  "CDN ProxyIP 检测完成": "CDN ProxyIP check complete",
  "检测服务异常 · 结果已保留": "Detection service error · results preserved",
  "已停止 · 原结果保留": "Stopped · previous results kept",
  "本次未产生新结果，已保留上次检测结果。": "This run produced no new results. Previous results were kept.",
  "本次没有可替换的结果，仍显示上次检测数据。": "No replacement results were produced. The previous results are still shown.",
  "执行失败 · 原结果已保留": "Run failed · previous results kept",
  "当前显示上次结果；本次有新结果后自动替换。": "Showing previous results. They will be replaced when this run produces new results.",
  "本次没有新结果，当前仍显示上次检测数据。": "This run produced no new results. The previous results are still shown.",
  "当前来源没有可替换节点；仅可测试源节点。": "This source has no replaceable nodes; only the original nodes can be tested.",
  "当前没有识别到 EdgeTunnel 风格节点或 Cloudflare CDN Server；可根据 Host/SNI + UUID / 凭据与 TLS/REALITY 及支持 Path 的传输识别。Server 替换仍可用于手动输入节点。": "No EdgeTunnel-style node or Cloudflare CDN Server was identified. Detection uses Host/SNI + UUID / credentials, TLS/REALITY and transports that support Path. Server replacement remains available for manually entered nodes.",
  "部分来源不具备 Server 替换条件：手动输入节点可逐节点替换；订阅来源仅允许 EdgeTunnel 共享参数组或 Server 命中 Cloudflare 官方 CDN 网段的节点。": "Some sources do not qualify for Server replacement. Manually entered nodes can be replaced individually; subscription nodes must use shared EdgeTunnel parameters or a Server in Cloudflare's official CDN ranges.",
  "部分来源不具备 ProxyIP 条件：共享参数组、疑似 EdgeTunnel 的 XHTTP 节点及 Cloudflare CDN Server 会尝试注入，其余普通节点只检测原节点。": "Some sources do not qualify for ProxyIP. Shared profiles, suspected EdgeTunnel XHTTP nodes and Cloudflare CDN Servers are tested; other nodes are checked without injection.",
  "请填写 API 域名或完整 HTTP(S) 地址": "Enter an API domain or a complete HTTP(S) URL.",
  "API 地址只支持 http:// 或 https:// 协议": "API URLs must use http:// or https://.",
  "手动模式必须填写自定义 API 地址；程序会自动识别接口协议。填写的地址始终优先于自动 API 选择。": "Manual mode requires a custom API URL. The protocol is detected automatically, and the custom URL always takes priority over automatic API selection.",
  "自动模式使用下方选择的 API；填写自定义 API 地址后会优先使用该地址。留空则使用下拉选择的服务。": "Automatic mode uses the API selected below. A custom API URL takes priority when provided; otherwise, the selected service is used.",
  "当前 WebView 不支持剪贴板写入，请打开源码链接手动复制": "This WebView does not support clipboard writing. Open the source link and copy it manually.",
  "已复制本项目独立 ProxyIP Worker 源码。": "Copied this project's standalone ProxyIP Worker source.",
  "已复制 Worker 源码": "Worker source copied",
  "已清空候选地址。": "Candidate addresses cleared.",
  "已清空手动候选；开始时仍会自动读取当前选中的地址库。": "Manual candidates cleared. Selected IP libraries will still be loaded when the scan starts.",
  "检测任务运行期间不能追加优选IP。": "Preferred IPs cannot be added while a scan is running.",
  "没有可追加的 CDN 检测结果；请先完成 CDN 检测。": "No CDN results are available to add. Run a CDN scan first.",
  "候选将在开始检测时按当前模式验证。": "Candidates will be validated using the current mode when the scan starts.",
  "没有 ProxyIP 检测成功的候选；请先在 ProxyIP Tab 完成检测。": "No ProxyIP candidates have passed validation. Complete a ProxyIP check first.",
  "配置来源": "Configuration source",
  "编辑节点": "Edit node",
  "删除节点": "Delete node",
  "编辑此节点的完整 Mihomo 参数": "Edit the full Mihomo configuration for this node",
  "订阅来源为只读；请编辑原始订阅链接或在上游修改节点": "Subscription nodes are read-only. Edit the original subscription URL or change the node at its source.",
  "Server 命中 Cloudflare 官方 CDN 网段，可单独参与替换": "Server is in Cloudflare's official CDN ranges and can be replaced individually.",
  "Cloudflare 官方 CDN Server": "Cloudflare official CDN Server",
  "本地节点": "Local nodes",
  "本地配置 · 共享参数": "Local config · shared parameters",
  "订阅来源": "Subscription source",
  "本地配置 · 未发现 ProxyIP 候选": "Local config · no ProxyIP candidates found",
  "普通订阅 · 仅检测原节点": "Standard subscription · original nodes only",
  "共享凭据": "Shared credentials",
  "无共享参数": "No shared parameters",
  "同组共享 Host 与凭据；Path、传输方式可不同。": "Nodes in this group share Host and credentials; Path and transport may differ.",
  "按 Host + 凭据识别 EdgeTunnel；Trace 通过但 Google 失败时尝试组内 Server。": "EdgeTunnel is identified by Host + credentials. If Trace passes but Google fails, other Servers in the group are tried.",
  "未识别到 EdgeTunnel 候选；只检测原节点。": "No EdgeTunnel candidates identified; only original nodes will be tested.",
  "添加节点或订阅链接": "Add node or subscription URL",
  "添加节点 / 订阅": "Add node / subscription",
  "粘贴代理节点或订阅链接，支持多行输入": "Paste proxy nodes or subscription URLs. Multiple lines are supported.",
  "正在识别…": "Identifying…",
  "没有识别到可用节点": "No usable nodes were found.",
  "切换到文本编辑模式": "Switch to text editing",
  "正在根据当前编辑内容同步另一种格式…": "Syncing the other format from the current edits…",
  "当前 YAML 节点无法转换为可编辑 URI，请继续使用 YAML 格式": "This YAML node cannot be converted to an editable URI. Continue using YAML format.",
  "分享 URI": "Share URI",
  "编辑输入时保留的原始 URI": "Original URI preserved from the editor input",
  "按当前编辑内容重新生成的分享 URI；部分 YAML 专有字段不能通过 URI 表达": "Share URI regenerated from the current edits. Some YAML-only fields cannot be represented in a URI.",
  "当前节点无法生成可编辑的分享 URI": "A shareable editable URI cannot be generated for this node.",
  "当前 YAML 与上一格式同步；编辑后切换格式会重新解析当前内容。保存前会校验单节点配置。": "The current YAML is synchronized with the previous format. Switching formats after editing reparses the current content. The single-node configuration is validated before saving.",
  "这是编辑输入时保留的原始 URI；保存后重新解析，URI 参数和编码按文本内容保留。": "This is the original URI preserved when editing began. It is reparsed on save, preserving the URI parameters and text encoding.",
  "这是根据当前编辑内容转换生成的分享 URI，并非原始输入；URI 无法表达的 YAML 专有字段可能在保存后丢失。": "This share URI was generated from the current edits; it is not the original input. YAML-only fields that URIs cannot represent may be lost when saved.",
  "当前节点没有可编辑的 URI 表示，请使用 YAML 编辑。": "This node has no editable URI representation. Use YAML editing instead.",
  "订阅解析节点为只读；请在原始文本中编辑订阅链接，或修改订阅上游配置。": "Parsed subscription nodes are read-only. Edit the subscription URL in the original text or change the upstream subscription.",
  "节点列表已变化，请关闭编辑器后重新选择节点。": "The node list has changed. Close the editor and select the node again.",
  "节点内容不能为空": "Node content cannot be empty.",
  "正在验证…": "Validating…",
  "节点列表在编辑期间发生变化，请重新打开节点编辑器": "The node list changed while editing. Reopen the node editor.",
  "输入节点会自动转换为卡片；订阅链接解析后显示来源卡片及节点。": "Entered nodes are converted to cards automatically. Parsed subscription links show source cards and their nodes.",
  "正在识别订阅来源和节点参数…": "Identifying subscription sources and node parameters…",
  "解析失败，请检查订阅链接或节点格式。": "Parsing failed. Check the subscription URL or node format.",
  "检测到输入变化；部分内容尚未构成可解析的订阅。": "Input changed. Some content does not yet form a parseable subscription.",
  "输入已变化；粘贴内容会自动识别，手动输入将在离开输入框后识别。": "Input changed. Pasted content is detected automatically; manually entered content is detected when you leave the input field.",

  // Additional UI labels, result hints and input examples
  "仅显示测活通过的 ProxyIP 注入节点。Server 下载按来源、协议、Host、UUID、Server 和端口分组，每组最多抽测 3 条有效路径并取平均速度；每个候选独立执行 Trace + Google 204 测活。": "Only ProxyIP injection nodes that pass liveness checks are shown. Server downloads are grouped by source, protocol, Host, UUID, Server and port; up to 3 passing paths per group are sampled and their valid speeds averaged. Each candidate is independently checked with Trace and Google 204.",
  "仅显示测活通过的 ProxyIP 注入节点。": "Only ProxyIP injection nodes that pass liveness checks are shown.",
  "Server 下载按来源、协议、Host、UUID、Server 和端口分组": "Server downloads are grouped by source, protocol, Host, UUID, Server and port",
  "自动测速库": "Automatic speed-test source",
  "例如 8000": "e.g. 8000",
  "例如 8100": "e.g. 8100",
  "共": "Total",
  "秒": "s",
  "分": "m",
  "小时": "h",
  "毫秒": "ms",
  "独立 ProxyIP 注入通过": "Independent ProxyIP injections passed",
  "个原节点测活通过": "original nodes passed liveness checks",
  "个独立 ProxyIP 注入任务通过": "independent ProxyIP injection tasks passed",
  "个 Server 替换组合测活通过": "Server replacement combinations passed liveness checks",
  "当前来源不支持替换，仅检测原节点": "This source does not support replacement; checking original nodes only",
  "无法读取设备网络状态，请确认 VPN/TUN 是否开启。": "Unable to read network status. Check whether a VPN/TUN is enabled.",
  "VPN/TUN 可能影响直连检测结果。": "A VPN/TUN may affect direct-probe results.",
  "网络状态读取失败，无法排除 VPN/TUN 对检测的影响。": "Network status could not be read, so VPN/TUN interference cannot be ruled out.",
  "TXT：IP:端口#名称 · 显示机房、网络类型、速度和延迟；线路信息显示在各条可用结果中": "TXT: IP:port#name · Shows data center, network type, speed and latency. Route details appear in each available result.",
  "展示本次逐跳路由：实心小点为普通跳点，灰色标普通出口，主题色标精品线路。": "Show the hop-by-hop route observed in this run: solid dots are regular hops, gray marks the standard egress, and the theme color marks premium routes.",
  "未取得可探测的 CF 出口地址": "No probeable Cloudflare-side exit address was obtained",
  "未取得可探测的公网地址": "No probeable public IP address was obtained",
  "已完成探测，未识别到支持的线路 ASN": "Probing completed; no supported route ASN was identified",
  "当前没有可复用的 CDN 候选；可选择其他来源。": "There are no reusable CDN candidates; select another source.",
  "没有匹配的自定义来源。": "No matching custom sources.",
  "还没有自定义来源，点击 + 添加。": "No custom sources yet. Click + to add one.",
  "没有可用候选地址，请勾选来源或添加手动 IP。": "No candidate addresses are available. Select a source or add a manual IP.",
  "快捷来源当前没有可用地址；请先完成对应检测，或关闭上方快捷来源按钮后选择地址库。": "No addresses are available from the quick source. Run the related check first, or turn off the quick-source option and select an IP library.",
  "入口地址来自快捷来源或所选地址库；自定义地址在添加自定义中管理。": "Entry addresses come from quick sources or the selected IP library. Manage custom addresses under Add custom.",
  "注入 ProxyIP 出口后检测；订阅少于 10 个节点时逐节点尝试。": "Test after injecting the ProxyIP exit. Subscriptions with fewer than 10 nodes are tested node by node.",
  "替换入口 IP，生成组合检测；订阅少于 10 个节点时逐节点尝试。": "Replace the entry IP and test each combination. Subscriptions with fewer than 10 nodes are tested node by node.",
  "手动 ip": "Manual IP",
  "未识别到可用节点。": "No usable nodes were identified.",
  "中国移动国际精品骨干": "China Mobile International Premium Backbone",
  "中国移动普通出口": "China Mobile Standard Egress",
  "中国电信精品骨干（未区分 GIA/GT）": "China Telecom Premium Backbone (GIA/GT not distinguished)",
  "中国电信国际专线骨干": "China Telecom International Dedicated Backbone",
  "中国电信普通国际骨干": "China Telecom Standard International Backbone",
  "中国联通 A 网精品骨干": "China Unicom A-Network Premium Backbone",
  "中国联通国际精品互联": "China Unicom Premium International Peering",
  "中国联通普通国际互联": "China Unicom Standard International Peering",
  "中国联通普通国际骨干": "China Unicom Standard International Backbone",
  "中国广电网络出口": "China Broadnet Egress",
  "中国教育网出口": "CERNET Egress",
  "中国教育科研网出口": "China Education and Research Network Egress",
  "中国科技网出口": "CSTNET Egress",
  "移动国际 CMIN2（AS58807）公告地址段，不保证每个 IP 都提供 CMIN2 专线": "China Mobile International CMIN2 (AS58807) announced prefixes; not every IP is guaranteed to provide a CMIN2 service.",
  "移动国际 CMI（AS58453）公告地址段，与 CMIN2 分开维护和扫描": "China Mobile International CMI (AS58453) announced prefixes, maintained and scanned separately from CMIN2.",
  "中国电信 CN2（AS4809）公告地址段，ASN 归属不能区分 GIA、GIA-E 等产品": "China Telecom CN2 (AS4809) announced prefixes. ASN ownership cannot distinguish products such as GIA and GIA-E.",
  "中国联通 CUII（AS9929）公告地址段，用于筛选该网络的地址候选": "China Unicom CUII (AS9929) announced prefixes, used to filter address candidates on this network.",
  "中国联通 CUG（AS10099）公告地址段，与 9929 网络分开维护": "China Unicom CUG (AS10099) announced prefixes, maintained separately from the 9929 network.",
  "DMIT 上游 AS906 公告地址段，不等同于 DMIT 专用 IP 清单": "DMIT upstream AS906 announced prefixes; this is not a list of DMIT-exclusive IPs.",
  "中国电信 AS4812 公告地址段，与 CN2（AS4809）分开扫描": "China Telecom AS4812 announced prefixes, scanned separately from CN2 (AS4809).",
  "中国电信 163 骨干（AS4134）公告地址段": "China Telecom 163 backbone (AS4134) announced prefixes.",
  "中国联通 169 骨干（AS4837）公告地址段": "China Unicom 169 backbone (AS4837) announced prefixes.",
  "中国移动骨干（AS9808）公告地址段，与 CMI、CMIN2 国际网络分开": "China Mobile backbone (AS9808) announced prefixes, separate from CMI and CMIN2 international networks.",
  "中国教育网 CERNET（AS4538）公告地址段": "CERNET (AS4538) announced prefixes.",
  "中国科技网 CSTNET（AS7497）公告地址段": "CSTNET (AS7497) announced prefixes.",
  "当前版本": "Current version",
  "正在准备更新": "Preparing update",
  "停止更新": "Stop update",
  "应用内更新": "In-app update",
  "关闭此窗口不会清除版本更新提示。": "Closing this window will not clear the update notice.",
  "手动 IP、文件和链接可以一起添加。": "Manual IPs, files and URLs can be added together.",
  "已填写的链接也会一并加入当前模式。": "Entered links are also included in the current mode.",
  "选择本机的 IP 地址列表文件。": "Choose an IP address-list file from this device.",
  "拖放 IP 文件到此处": "Drop IP files here.",
  "支持 TXT、CSV、ZIP、LIST、DAT 等格式": "Supports TXT, CSV, ZIP, LIST, DAT and other formats.",
  "也可粘贴本机文件路径，每行一个。": "You can also paste local file paths, one per line.",
  "支持常见 IP 地址列表文件格式。": "Common IP address-list file formats are supported.",
  "已填写的手动 IP 和链接也会一并加入当前模式。": "Entered manual IPs and links are also included in the current mode.",
  "已填写的手动 IP 也会一并加入当前模式。": "Entered manual IPs are also included in the current mode.",
  "来源已存在。": "This source already exists.",
  "手动 ip manual": "Manual IP",
  "还没有来源。添加本地文件、HTTP(S) 链接或手动 IP 后，会显示在这里。": "No sources yet. Add a local file, HTTP(S) URL or manual IP to see it here.",
  "没有匹配的自定义来源。请调整搜索词。": "No matching custom sources. Try changing the search term.",
  "请先输入有效 IP 或 IP:端口。": "Enter a valid IP or IP:port first.",
  "请至少填写手动 IP、HTTP(S) 链接或选择本地文件。": "Enter at least one manual IP or HTTP(S) URL, or select a local file.",
  "当前没有识别到支持的线路；请先开启线路检测。": "No supported routes were identified. Enable route detection first.",
  "ChatGPT 网页入口可访问；客户端完整可用性尚未确认": "The ChatGPT web entry point is reachable; full client availability has not been confirmed.",
  "Gemini 部分可用": "Gemini partially available",
  "更新失败，请改用浏览器下载。": "The update failed. Download it in a browser instead.",
  "稍后关闭不会清除更新提示；仍可使用浏览器下载。": "Closing this for now will not clear the update notice. You can still download it in a browser.",
  "复制 Worker 源码失败": "Failed to copy Worker source code",
  "可按标签选择内置来源，或在自定义中多选。": "Select built-in sources by tag, or select multiple sources under Custom.",
  "该节点未能生成分享 URI；仍可复制上方 YAML。": "A share URI could not be generated for this node. You can still copy the YAML above.",
  "线路检测": "Route detection",
  "当前连接访问非 CF 回显服务时，对端观察到的公网 IP；目标网站分流不同时，实际出口可能不同。": "The public IP observed by the remote service when the current connection accesses a non-Cloudflare echo endpoint. The actual egress may differ when destination routing rules vary.",
  "Cloudflare Trace 看到的最终来源 IP；经过多层反代时，不一定等于配置中的 ProxyIP。": "The final source IP observed by Cloudflare Trace. With multiple reverse-proxy layers, it may differ from the configured ProxyIP.",
  "连接检测通过后才执行逐跳线路检测；线路卡片展示本次观测到的目标网络区段。": "Hop-by-hop route detection runs only after connectivity checks pass. Route cards show the destination network segments observed in this run.",
  "正在停止…": "Stopping…",
  "当前更新信息缺少下载地址": "The current update information does not include a download URL",
  "候选地址为空，请先完成 CDN 优选、上次 ProxyIP 检测，或关闭快捷来源后选择地址库 / 添加自定义 IP。": "The candidate list is empty. Run a CDN scan or ProxyIP check first, or turn off Quick Sources and select a library or add custom IPs.",
  "检查时发现该版本已不再提供，请改用浏览器下载或稍后重试。": "This release is no longer available. Download it in a browser or try again later.",

  "Cloudflare Trace 实际观察的来源 IP；多层反代时不一定等于配置 ProxyIP": "Source IP observed by Cloudflare Trace; with multiple reverse-proxy layers it may differ from the configured ProxyIP.",
  "尚未取得 Cloudflare Trace 观察信息": "No Cloudflare Trace observation is available yet.",
  "通过非 Cloudflare IP 回显服务获取": "Obtained through a non-Cloudflare IP echo service.",
  "由非 CF IP 回显服务观测；目标分流不同，实际出口可能不同": "Observed by a non-Cloudflare IP echo service; the actual egress may differ depending on destination routing.",
  "非 Cloudflare 出口网络类型尚未获取": "The non-Cloudflare egress network type has not been obtained.",
  "未执行下载测速（测速关闭或节点未通过测活门槛）": "Download testing was not run (disabled or the node did not pass liveness checks).",
  "测速已执行，但未获得有效下载速度": "The speed test ran but did not return a valid download speed.",
  "下载完成，正在检查文件完整性。": "Download complete. Checking file integrity.",
  "正在下载当前设备对应的更新文件。": "Downloading the update file for this device.",
  "正在确认当前可用版本。": "Checking the latest available version.",
  "正在连接更新源，随后下载并校验当前平台的更新文件。": "Connecting to the update source, then downloading and verifying the update for this platform.",
  "正在验证更新包及其校验信息。": "Verifying the update package and its checksum.",
  "更新文件已验证，正在准备替换程序文件。": "The update file is verified. Preparing to replace the application files.",
  "更新已安全暂存。点击“重启并应用”完成更新。": "The update is safely staged. Select “Restart and apply” to finish.",
  "更新已停止。版本提示仍会保留，你可以稍后重新尝试。": "The update was stopped. The update notice will remain, and you can try again later.",
  "稍后再更新也没关系，版本号旁的更新提示会保留。": "You can update later. The update notice will remain next to the version number.",
  "稍后关闭不会清除更新提示；更新准备完成后，可随时重启并应用。": "Closing this for now will not clear the update notice. Restart and apply after the update is ready.",
  "更新说明渲染失败，已回退为纯文本": "Could not render the release notes; showing plain text instead.",
  "等待更新": "Waiting for update",
  "更新未能完成": "The update could not be completed",
  "正在准备下载": "Preparing download",
  "正在下载更新": "Downloading update",
  "正在校验更新文件": "Verifying update file",
  "正在准备替换程序": "Preparing to replace the application",
  "重启并应用": "Restart and apply",
  "重新开始应用内更新": "Restart in-app update",
  "当前订阅达到 10 个节点；ProxyIP 仅对识别出的 EdgeTunnel 参数组或 Cloudflare CDN Server 执行。少于 10 个节点时会逐节点尝试支持 Path 注入的节点。Server 替换对少于 10 个节点的订阅逐节点开放。": "This subscription has at least 10 nodes. ProxyIP injection is limited to recognized EdgeTunnel profiles and Cloudflare CDN Servers. With fewer than 10 nodes, supported Path-injection nodes are tried individually. Server replacement is also tried node by node for smaller subscriptions.",
  "部分来源不具备 ProxyIP 条件：少于 10 个节点的订阅会逐节点尝试支持 Path 注入的节点；较大订阅仅对共享参数组、疑似 EdgeTunnel XHTTP 节点及 Cloudflare CDN Server 尝试注入。": "Some sources do not qualify for ProxyIP injection. Subscriptions with fewer than 10 nodes try supported Path-injection nodes individually; larger subscriptions only try shared profiles, suspected EdgeTunnel XHTTP nodes and Cloudflare CDN Servers.",
  "移动、电信、联通及云服务商 IP": "China Mobile, Telecom, Unicom and cloud-provider IPs",
  "按该网络公布的地址段抽样扫描": "Sample-scan the prefixes announced by this network",
  "大小": "Size",
  "发布": "Release",
  "测活原因:": "Liveness check:",
  "解锁状态:": "Availability:",
  "配置 ProxyIP:": "Configured ProxyIP:",
  "节点:": "Node:",
  "协议/入口:": "Protocol / endpoint:",
  "Server 下载速度:": "Server download speed:",
  "云服务商 IP": "Cloud-provider IPs",
};

let preference: LanguagePreference = "auto";
let currentLocale: AppLocale = "zh-CN";
const textStates = new WeakMap<Text, { original: string; rendered: string }>();
const attributeStates = new WeakMap<Element, Map<string, { original: string; rendered: string }>>();
const translatedTextSources = new Map<string, string>();
let applying = false;

function recoverLocalizedSource(value: string): string {
  if (currentLocale !== "en") return value;
  const exact = translatedTextSources.get(value);
  if (exact) return exact;
  // Some dynamic labels append a count or suffix to a t() result. Recover the
  // longest translated prefix so the complete label can be re-localized later.
  let bestTranslation = "";
  let bestSource = "";
  for (const [translated, source] of translatedTextSources) {
    if (translated.length > bestTranslation.length && value.startsWith(translated)) {
      bestTranslation = translated;
      bestSource = source;
    }
  }
  return bestTranslation ? bestSource + value.slice(bestTranslation.length) : value;
}

function detectLocale(): AppLocale {
  const languages = navigator.languages?.length ? navigator.languages : [navigator.language || "en"];
  for (const raw of languages) {
    const lang = raw.toLowerCase();
    if (lang.startsWith("zh")) return "zh-CN";
    if (lang.startsWith("en")) return "en";
  }
  return "en";
}

function getPreference(): LanguagePreference {
  try {
    const stored = localStorage.getItem(STORAGE_KEY);
    if (stored === "zh-CN" || stored === "en" || stored === "auto") return stored;
  } catch { /* storage may be unavailable */ }
  return "auto";
}

function translateDynamic(source: string): string | undefined {
  // Dynamic labels used by result cards, status badges and tooltips.
  let match = source.match(/^本轮结果通知：(.+)$/);
  if (match) return `Run result notification: ${match[1]}`;
  match = source.match(/^Server 下载速度[:：]\s*(.*)$/);
  if (match) return `Server download speed: ${match[1]}`;
  match = source.match(/^下载速度：(.*)$/);
  if (match) return `Download speed: ${match[1]}`;
  match = source.match(/^节点:\s*(.*)$/);
  if (match) return `Node: ${match[1]}`;
  match = source.match(/^协议\/入口:\s*(.*)$/);
  if (match) return `Protocol / endpoint: ${match[1]}`;
  match = source.match(/^节点测活:\s*(.*)$/);
  if (match) return `Node liveness: ${match[1]}`;
  match = source.match(/^回显源\s+(.*)$/);
  if (match) return `Echo service: ${match[1]}`;
  match = source.match(/^情报源\s+(.*)$/);
  if (match) return `IP intelligence source: ${match[1]}`;
  match = source.match(/^配置 ProxyIP:\s*(.*)$/);
  if (match) return `Configured ProxyIP: ${match[1]}`;
  match = source.match(/^解锁状态:\s*(.*)$/);
  if (match) return `Availability: ${match[1]}`;
  match = source.match(/^测活原因[:：]\s*(.*)$/);
  if (match) return `Liveness reason: ${match[1]}`;
  match = source.match(/^RIPE RIS 起源 ASN 复核：([\d,]+)\/([\d,]+) 处吻合 · (.*)$/);
  if (match) return `RIPE RIS origin-ASN verification: ${match[1]}/${match[2]} matches · ${match[3]}`;
  match = source.match(/^加载更多（已显示 ([\d,]+) \/ ([\d,]+) 条）$/);
  if (match) return `Load more (showing ${match[1]} / ${match[2]})`;
  match = source.match(/^取值范围为 (.*)$/);
  if (match) return `Allowed range: ${match[1]}`;
  match = source.match(/^订阅链接：(.*)$/);
  if (match) return `Subscription URL: ${match[1]}`;
  match = source.match(/^文件路径：(.*)$/);
  if (match) return `File path: ${match[1]}`;
  match = source.match(/^手动 IP ([\d,]+) 个$/);
  if (match) return `Manual IPs: ${match[1]}`;
  match = source.match(/^线路检测 ([\d,]+)\/([\d,]+)$/);
  if (match) return `Route detection ${match[1]}/${match[2]}`;
  match = source.match(/^精品线路 \((.*)\)$/);
  if (match) return `Premium route (${match[1]})`;
  match = source.match(/^展开 ([\d,]+)$/);
  if (match) return `Expand ${match[1]}`;
  match = source.match(/^收起 ([\d,]+)$/);
  if (match) return `Collapse ${match[1]}`;

  // Dynamic operational messages are rendered in the log drawer and toast UI.
  // Keep their variable values intact while translating the surrounding text.
  if (source === "已跳过本地 ProxyIP 探测；全部候选改由在线 API 兜底。") {
    return "Local ProxyIP probes were skipped; all candidates will use online API fallback.";
  }
  match = source.match(/^默认 Cloudflare Trace 已完成：([\d,]+) 个第三方地址直接标记为 ProxyIP 可用，([\d,]+) 个官方 IP 跳过；未额外调用 ProxyIP 检测服务。$/);
  if (match) return `Default Cloudflare Trace complete: ${match[1]} third-party addresses were marked as ProxyIP available, ${match[2]} official IPs were skipped; no separate ProxyIP check service was called.`;
  match = source.match(/^本地两阶段优先 · 在线 API 兜底（(.+)）$/);
  if (match) return `Two-stage local checks first · online API fallback (${translateText(match[1])})`;
  match = source.match(/^在线 API 检测（(.+)；本地未执行或未解析出候选）$/);
  if (match) return `Online API check (${translateText(match[1])}; local checks were not run or produced no resolved candidates)`;
  match = source.match(/^(.+?)：首先通过 Cloudflare Trace；未确认的候选再使用本地 IPv4\/IPv6 出口探针。(.*)出口 IP 来自成功探针的实际响应。线路信息显示在各条可用结果中。$/);
  if (match) return `${translateText(match[1])}: Cloudflare Trace is checked first; candidates not confirmed there are checked with local IPv4/IPv6 egress probes. ${translateText(match[2])} Exit IPs come from successful probe responses. Route information is shown in each available result.`;
  match = source.match(/^本地 ProxyIP 检测未启动，将使用在线 API 兜底：(.*)$/);
  if (match) return `Local ProxyIP checks did not start; using online API fallback: ${match[1]}`;
  match = source.match(/^\[本地 Cloudflare 连通检测\] 复用 CDN 扫描结果 ([\d,]+) 个，跳过重复连接。$/);
  if (match) return `[Local Cloudflare connectivity] Reused ${match[1]} CDN scan results; duplicate connections were skipped.`;
  match = source.match(/^\[本地 Trace\] 检测 ([\d,]+) 个候选；并发 ([\d,]+)；TCP\/TLS\/HTTP 各阶段超时 (.+)；直接连接候选地址。$/);
  if (match) return `[Local Trace] Checking ${match[1]} candidates with concurrency ${match[2]}; each TCP/TLS/HTTP stage has a timeout of ${match[3]}. Connecting directly to candidate addresses.`;
  match = source.match(/^本地 Trace ([\d,]+)\/([\d,]+)$/);
  if (match) return `Local Trace ${match[1]}/${match[2]}`;
  match = source.match(/^\[本地 Cloudflare 连通检测\] 完成：确认可用 ([\d,]+)；复用 CDN 结果 ([\d,]+)；本机 Trace 新确认 ([\d,]+)；未确认 ([\d,]+)；失败概况：(.*)；耗时 (.+)。$/);
  if (match) return `[Local Cloudflare connectivity] Complete: ${match[1]} confirmed; ${match[2]} reused from CDN; ${match[3]} newly confirmed by local Trace; ${match[4]} unconfirmed; failures: ${match[5]}; elapsed ${match[6]}.`;
  match = source.match(/^\[本地 IPv4\/IPv6 探针\] Trace 未确认的 ([\d,]+) 个候选进入复核；候选并发 ([\d,]+)（最多 ([\d,]+) 路连接）；每阶段超时 (.+)。$/);
  if (match) return `[Local IPv4/IPv6 probes] Rechecking ${match[1]} candidates not confirmed by Trace; candidate concurrency ${match[2]} (up to ${match[3]} connections); timeout per stage ${match[4]}.`;
  match = source.match(/^IPv4\/IPv6 复核 ([\d,]+)\/([\d,]+)$/);
  if (match) return `IPv4/IPv6 recheck ${match[1]}/${match[2]}`;
  match = source.match(/^\[本地 IPv4\/IPv6 探针\] 完成：新增可用 ([\d,]+)\/([\d,]+)；剩余在线兜底 ([\d,]+)；失败概况：(.*)。$/);
  if (match) return `[Local IPv4/IPv6 probes] Complete: ${match[1]}/${match[2]} newly available; ${match[3]} remain for online fallback; failures: ${match[4]}.`;
  match = source.match(/^\[ProxyIP 本地检测汇总\] 已确认可用 ([\d,]+)\/([\d,]+)；复用 CDN 结果 ([\d,]+)；本机 Trace 新确认 ([\d,]+)；IPv4\/IPv6 补充通过 ([\d,]+)；仍需在线兜底 ([\d,]+)。$/);
  if (match) return `[ProxyIP local summary] ${match[1]}/${match[2]} confirmed available; ${match[3]} reused from CDN; ${match[4]} newly confirmed by local Trace; ${match[5]} additionally passed IPv4/IPv6 probes; ${match[6]} still need online fallback.`;
  match = source.match(/^\[ProxyIP 本地检测\] 未执行；([\d,]+) 个已解析候选等待在线 API。$/);
  if (match) return `[Local ProxyIP check] Not run; ${match[1]} resolved candidates are waiting for online API checks.`;

  match = source.match(/^CDN ProxyIP 检测启动失败：(.*)$/);
  if (match) return `Failed to start the CDN ProxyIP check: ${match[1]}`;
  match = source.match(/^CDN ProxyIP 检测完成：有效 (\d+) 个、无效 (\d+) 个、异常 (\d+) 个、跳过 (\d+) 个。$/);
  if (match) return `CDN ProxyIP check complete: ${match[1]} valid, ${match[2]} invalid, ${match[3]} unconfirmed, ${match[4]} skipped.`;
  match = source.match(/^CDN ProxyIP 检测服务异常：(.*)；无法确认的地址保持未检测。$/);
  if (match) return `CDN ProxyIP service error: ${match[1]}; unconfirmed addresses remain untested.`;
  match = source.match(/^ProxyIP 检测完成：([\d,]+)\/([\d,]+) 个候选可用(.*)。$/);
  if (match) return `ProxyIP check complete: ${match[1]}/${match[2]} candidates available${match[3]}.`;
  match = source.match(/^ProxyIP 检测已停止：已完成 ([\d,]+)\/([\d,]+) 个候选，其中 ([\d,]+) 个可用；跳过 ([\d,]+) 个官方 IP。(.*)$/);
  if (match) return `ProxyIP check stopped: ${match[1]}/${match[2]} candidates checked, ${match[3]} available; ${match[4]} official IPs skipped. ${translateText(match[5])}`.trim();
  match = source.match(/^ProxyIP 检测已完成：([\d,]+)\/([\d,]+) 个候选已返回；可用 ([\d,]+)、无效 ([\d,]+)、跳过 ([\d,]+)、异常 ([\d,]+)、解析失败 ([\d,]+)(.*)$/);
  if (match) return `ProxyIP check complete: ${match[1]}/${match[2]} candidates returned; ${match[3]} available, ${match[4]} invalid, ${match[5]} skipped, ${match[6]} errors, ${match[7]} resolution failures${translateText(match[8])}`;
  match = source.match(/^ProxyIP 检测完成：([\d,]+)\/([\d,]+) 个候选可用(.*)$/);
  if (match) return `ProxyIP check complete: ${match[1]}/${match[2]} candidates available${translateText(match[3])}`;
  match = source.match(/^地址库读取异常：(.*)。$/);
  if (match) return `IP library read error: ${match[1]}.`;
  match = source.match(/^复制 (.+) 失败：剪贴板写入不可用。$/);
  if (match) return `Failed to copy ${translateText(match[1])}: clipboard writing is unavailable.`;
  match = source.match(/^复制 Worker 源码失败：(.*)$/);
  if (match) return `Failed to copy Worker source code: ${match[1]}`;
  match = source.match(/^复制节点 (.*) 失败；当前 WebView 不支持剪贴板写入$/);
  if (match) return `Failed to copy node ${match[1]}; this WebView does not support clipboard writing.`;
  match = source.match(/^完成：([\d,]+)\/([\d,]+) 个可用，([\d,]+) 个达标。$/);
  if (match) return `Complete: ${match[1]}/${match[2]} available, ${match[3]} qualified.`;
  match = source.match(/^完成：([\d,]+)\/([\d,]+) 个可用；已关闭下载测速。$/);
  if (match) return `Complete: ${match[1]}/${match[2]} available; download testing is disabled.`;
  match = source.match(/^已停止：共检测 ([\d,]+) 个 IP:端口目标，发现 ([\d,]+) 个可用目标，保留 ([\d,]+) 条结果。$/);
  if (match) return `Stopped: checked ${match[1]} IP:port targets, found ${match[2]} available targets and kept ${match[3]} results.`;
  match = source.match(/^已切换至 (.*)，即将使用 CIDR 网段抽样重新启动扫描。$/);
  if (match) return `Switched to ${translateText(match[1])}; restarting with sampled CIDR ranges.`;
  match = source.match(/^已加入(.*?)另有 ([\d,]+) 个无效链接已跳过。$/);
  if (match) {
    const summary = match[1].replace(/^：/, "").replace(/；$/, "").trim();
    return summary ? `Added ${translateText(summary)}; skipped ${match[2]} invalid links.` : `No valid links were added; skipped ${match[2]} invalid links.`;
  }
  match = source.match(/^已加入当前模式：(.*)。$/);
  if (match) return `Added to the current mode: ${translateText(match[1])}.`;
  match = source.match(/^已复制 ([\d,]+) 个(选中|可用)节点 YAML$/);
  if (match) return `Copied YAML for ${match[1]} ${match[2] === "选中" ? "selected" : "available"} nodes`;
  match = source.match(/^已复制 ([\d,]+) 个入口地址（仅 IP:端口）$/);
  if (match) return `Copied ${match[1]} entry addresses (IP:port only)`;
  match = source.match(/^已复制 ([\d,]+) 项完整 Mihomo 节点配置$/);
  if (match) return `Copied ${match[1]} complete Mihomo node configurations`;
  match = source.match(/^已复制 ([\d,]+) 项结果$/);
  if (match) return `Copied ${match[1]} results`;
  match = source.match(/^已复制节点 (.*)$/);
  if (match) return `Copied node ${match[1]}`;
  match = source.match(/^已将本地 IP 文件及其他已填写来源一并加入当前模式：(.*)$/);
  if (match) return `Added the local IP file and other entered sources to the current mode: ${match[1]}`;
  match = source.match(/^已暂时将「(.+)」精品线路候选降级（仅本次会话）；可改选 CIDR 网段，或重启后再次尝试。$/);
  if (match) return `Temporarily downgraded premium-route candidates for “${translateText(match[1])}” for this session. Select a CIDR range or restart to try again.`;
  match = source.match(/^已更新本地 IP 文件路径：(.*)$/);
  if (match) return `Updated local IP file path: ${match[1]}`;
  match = source.match(/^已添加 \/ 选中 ([\d,]+) 个自定义来源。$/);
  if (match) return `Added / selected ${match[1]} custom sources.`;
  match = source.match(/^已添加 ([\d,]+) 个端口$/);
  if (match) return `Added ${match[1]} ports`;
  match = source.match(/^已添加 ([\d,]+) 个端口；已忽略无效端口：(.*)$/);
  if (match) return `Added ${match[1]} ports; ignored invalid ports: ${match[2]}`;
  match = source.match(/^当前 (.*) 优选候选为空，且未配置对应 CIDR 来源；该精品线路已在本次会话暂时降级。$/);
  if (match) return `The optimized candidates for ${translateText(match[1])} are empty and no matching CIDR source is configured; this premium source has been temporarily downgraded for this session.`;
  match = source.match(/^打开更新下载链接失败：(.*)$/);
  if (match) return `Failed to open the update download link: ${match[1]}`;
  match = source.match(/^打开更新日志链接失败：(.*)$/);
  if (match) return `Failed to open the release notes: ${match[1]}`;
  match = source.match(/^更换本地文件失败：(.*)$/);
  if (match) return `Failed to change the local file: ${match[1]}`;
  match = source.match(/^更新订阅「(.+)」共享参数失败：(.*)$/);
  if (match) return `Failed to update shared parameters for subscription “${translateText(match[1])}”: ${match[2]}`;
  match = source.match(/^有 ([\d,]+) 个来源格式无效，已跳过。$/);
  if (match) return `Skipped ${match[1]} invalid source formats.`;
  match = source.match(/^有 ([\d,]+) 个链接无法识别，请检查后重试。$/);
  if (match) return `Could not recognize ${match[1]} links. Check them and try again.`;
  match = source.match(/^未手动填写 Server 兜底候选，自动使用上次 CDN 优选结果中排名靠前的 ([\d,]+) 个 IP（仅作为最后一层回退）。$/);
  if (match) return `No Server fallback candidates were entered. Using the top ${match[1]} IPs from the previous CDN results as a last-resort fallback.`;
  match = source.match(/^检测 API：(.*)。候选优先级按手动输入、所选地址库排列；实际连通性由远程 ProxyIP 检测服务判定。(.*)$/);
  if (match) return `Detection API: ${match[1]}. Candidates are prioritized by manual input and selected libraries; reachability is determined by the remote ProxyIP service. ${translateText(match[2])}`.trim();
  match = source.match(/^检测结果已保存：(.*)$/);
  if (match) return `Results saved: ${match[1]}`;
  match = source.match(/^读取内置 IP 库清单失败：(.*)$/);
  if (match) return `Failed to read the built-in IP library list: ${match[1]}`;
  match = source.match(/^部分 ProxyIP 来源读取失败：(.*)$/);
  if (match) return `Some ProxyIP sources could not be read: ${match[1]}`;
  match = source.match(/^；原节点基准 ([\d,]+)\/([\d,]+)$/);
  if (match) return `; original-node baseline ${match[1]}/${match[2]}`;

  match = source.match(/^复制所选内容（([\d,]+)）$/);
  if (match) return `Copy selected items (${match[1]})`;
  match = source.match(/^分享所选内容（([\d,]+)）$/);
  if (match) return `Share selected items (${match[1]})`;
  match = source.match(/^检查自定义文件是否存在失败：(.*)$/);
  if (match) return `Failed to check whether the custom source file exists: ${match[1]}`;
  match = source.match(/^独立 ProxyIP 注入通过 (\d+)\/(\d+) · 失败 (\d+) · 未完成 (\d+)(.*)$/);
  if (match) return `Independent ProxyIP injections passed ${match[1]}/${match[2]} · failed ${match[3]} · incomplete ${match[4]}${match[5]}`;
  match = source.match(/^(\d+)\/(\d+) 个独立 ProxyIP 注入任务通过$/);
  if (match) return `${match[1]}/${match[2]} independent ProxyIP injection tasks passed`;
  match = source.match(/^(\d+)\/(\d+) 个原节点测活通过$/);
  if (match) return `${match[1]}/${match[2]} original nodes passed liveness checks`;
  match = source.match(/^共 (\d+) 跳(?: · (.*))?$/);
  if (match) return `${match[1]} hops${match[2] ? ` · via ${translateText(match[2].replace(/^经/, ""))}` : ""}`;
  match = source.match(/^(\d+(?:\.\d+)?)秒$/);
  if (match) return `${match[1]} s`;
  match = source.match(/^(\d+)小时(\d+分)?(\d+秒)?$/);
  if (match) return `${match[1]} h${match[2] ? ` ${match[2].replace("分", " m")}` : ""}${match[3] ? ` ${match[3].replace("秒", " s")}` : ""}`;
  match = source.match(/^(\d+)分(\d+秒)?$/);
  if (match) return `${match[1]} m${match[2] ? ` ${match[2].replace("秒", " s")}` : ""}`;
  match = source.match(/^(内置 Wasmer OTC API|自建 CloudflareBestIP Worker|ToiCF Worker|自定义旧版 OTC API|OTC 共享 API)：中转地址是被测 IP；出口 IP 是探针观察到的公网地址。线路信息显示在各条可用结果中。$/);
  if (match) return `${translateText(match[1])}: The relay endpoint is the tested IP; the exit IP is the public address observed by the probe. Route information is shown in each available result.`;
  match = source.match(/^(?:Cloudflare 官方网段|Cloudflare official ranges)\s*盲扫[（(]IPv4\s*\+\s*IPv6[）)]$/i);
  if (match) return "Cloudflare official ranges blind scan (IPv4 + IPv6)";
  match = source.match(/^盲扫[（(]IPv4\s*\+\s*IPv6[）)]$/i);
  if (match) return "Blind scan (IPv4 + IPv6)";
  match = source.match(/^官方网段盲扫[（(]IPv4\s*\+\s*IPv6[）)]$/i);
  if (match) return "Official range blind scan (IPv4 + IPv6)";
  match = source.match(/^本地配置\s*·\s*([\d,]+)$/);
  if (match) return `Local config · ${match[1]}`;
  match = source.match(/^订阅\s*·\s*([\d,]+)$/);
  if (match) return `Subscriptions · ${match[1]}`;
  match = source.match(/^(.+) · (AS\d+) IP 地址。?$/);
  if (match) return `${match[1]} · ${match[2]} IPs`;
  match = source.match(/^使用优选 IP（([\d,]+)）$/);
  if (match) return `Use optimized IPs (${match[1]})`;
  match = source.match(/^使用上次 ProxyIP 结果（([\d,]+)）$/);
  if (match) return `Use previous ProxyIP results (${match[1]})`;
  match = source.match(/^已选择 ([\d,]+) 项：本地文件 ([\d,]+)，链接 ([\d,]+)，手动 IP (未启用|已启用|已启用，待填写)。$/);
  if (match) {
    const manual = match[4] === "未启用" ? "not selected" : match[4] === "已启用，待填写" ? "selected; waiting for input" : "selected";
    return `Selected ${match[1]} items: ${match[2]} local files, ${match[3]} links, manual IP ${manual}.`;
  }
  match = source.match(/^已选择 ([\d,]+) 项$/);
  if (match) return `Selected ${match[1]} items`;
  match = source.match(/^(.+) · 全部（([\d,]+)）$/);
  if (match) return `${translateText(match[1])} · All (${match[2]})`;
  match = source.match(/^([\d,]+) 个来源 · 一键合并$/);
  if (match) return `${match[1]} sources · merge in one scan`;
  match = source.match(/^已启用「(.+)」全分类预设，合并 ([\d,]+) 个来源并按 IP:端口去重。$/);
  if (match) return `Enabled the “${translateText(match[1])}” category preset; merging ${match[2]} sources with IP:port deduplication.`;
  match = source.match(/^([\d,]+) 个自定义来源$/);
  if (match) return `${match[1]} custom sources`;
  match = source.match(/^已选择「(.+)」；来源会合并去重。$/);
  if (match) return `Selected “${translateText(match[1])}”; sources are merged and deduplicated.`;
  match = source.match(/^本地文件 · ([\d,]+)$/);
  if (match) return `Local files · ${match[1]}`;
  match = source.match(/^内置来源 · ([\d,]+)$/);
  if (match) return `Built-in sources · ${match[1]}`;
  match = source.match(/^手动 IP · ([\d,]+)$/);
  if (match) return `Manual IP · ${match[1]}`;
  match = source.match(/^已输入 ([\d,]+) 个候选$/);
  if (match) return `${match[1]} candidates entered`;
  match = source.match(/^链接 · ([\d,]+)$/);
  if (match) return `Links · ${match[1]}`;
  match = source.match(/^已输入约 ([\d,]+) 项地址$/);
  if (match) return `Approximately ${match[1]} addresses entered`;
  match = source.match(/^已添加 \/ 选中 ([\d,]+) 个链接。$/);
  if (match) return `Added / selected ${match[1]} links.`;
  match = source.match(/^有 ([\d,]+) 个链接无法识别，已跳过。$/);
  if (match) return `Skipped ${match[1]} unrecognized URLs.`;
  match = source.match(/^有 ([\d,]+) 个来源格式无效，已跳过。$/);
  if (match) return `Skipped ${match[1]} invalid sources.`;
  match = source.match(/^已选 ([\d,]+) \/ ([\d,]+) 个自定义来源；扫描时只读取勾选项，并按 IP:端口去重。$/);
  if (match) return `Selected ${match[1]} / ${match[2]} custom sources; only checked items are scanned and deduplicated by IP:port.`;
  match = source.match(/^已添加 ([\d,]+) 个自定义来源；请在列表中勾选需要扫描的文件或链接。$/);
  if (match) return `Added ${match[1]} custom sources; check the files or URLs to scan in the list.`;
  match = source.match(/^还没有自定义来源。点击下方按钮添加本地文件或 HTTP\(S\) 链接。$/);
  if (match) return "No custom sources yet. Add a local file or HTTP(S) URL below.";
  match = source.match(/^已选 ([\d,]+) \/ ([\d,]+)$/);
  if (match) return `Selected ${match[1]} / ${match[2]}`;
  match = source.match(/^([\d,]+) 个来源$/);
  if (match) return `${match[1]} sources`;
  match = source.match(/^自定义 · ([\d,]+)\/([\d,]+)$/);
  if (match) return `Custom · ${match[1]}/${match[2]}`;
  match = source.match(/^已添加 \/ 选中 ([\d,]+) 个自定义来源。$/);
  if (match) return `Added / selected ${match[1]} custom sources.`;
  match = source.match(/^已切换到「(.+)」，请选择该分类下的来源。$/);
  if (match) return `Switched to “${translateText(match[1])}”; select a source in this category.`;
  match = source.match(/^选择 IP 地址库来源：(.*)$/);
  if (match) return `Select IP source: ${translateText(match[1])}`;
  match = source.match(/^选择 (.*)$/);
  if (match) return `Select ${match[1]}`;
  match = source.match(/^移除此来源 (.*)$/);
  if (match) return `Remove this source: ${match[1]}`;
  match = source.match(/^YouTube(?: ([A-Z]{2}))? · Premium 不支持$/);
  if (match) return `YouTube${match[1] ? ` ${match[1]}` : ""} · Premium unsupported`;
  match = source.match(/^YouTube ([A-Z]{2}) · 待确认$/);
  if (match) return `YouTube ${match[1]} · Pending`;
  match = source.match(/^运营商 CIDR 大样本盲扫\s*·\s*已应用推荐参数$/);
  if (match) return "Large-sample carrier CIDR blind scan · Recommended settings applied";
  match = source.match(/^开始检测精品线路：([\d,]+) 个唯一结果 IP；识别 CMIN2（AS58807）、联通 9929（AS9929）和 CN2（AS4809）。$/);
  if (match) return `Starting premium-route detection for ${match[1]} unique result IPs; matching CMIN2 (AS58807), Unicom 9929 (AS9929) and CN2 (AS4809).`;
  match = source.match(/^开始检测精品线路：([\d,]+) 个 ProxyIP 结果地址/);
  if (match) return `Starting premium-route detection for ${match[1]} ProxyIP result addresses (official and third-party).`;
  match = source.match(/^开始检测精品线路：([\d,]+) 个唯一结果 IP（逐跳线路检测）。$/);
  if (match) return `Starting hop-by-hop premium-route detection for ${match[1]} unique result IPs.`;
  match = source.match(/^精品线路逐跳诊断：到达目标 ([\d,]+) · 路径不完整 ([\d,]+) · 无逐跳响应 ([\d,]+) · 超时 ([\d,]+) · 错误 ([\d,]+) · 收到 ([\d,]+) 个跳点响应 · ASN 未识别 ([\d,]+) · BGP 数据就绪 ([\d,]+)\/([\d,]+) 个目标，共 ([\d,]+) 条前缀。(.*)$/);
  if (match) {
    let suffix = match[11] || "";
    if (suffix === "全部目标均未收到可解析的 ICMP 跳点响应。") suffix = " All targets returned no parseable ICMP hop responses.";
    else if (suffix === "部分响应跳点未能映射到当前 BGP 前缀。") suffix = " Some responding hops could not be mapped to the current BGP prefixes.";
    else if (suffix === "已收到路由器响应，但目标 ASN 的 BGP 前缀数据尚未就绪。") suffix = " Routers responded, but BGP prefixes for the target ASNs are not ready.";
    else if (suffix === "已识别到其他 ASN 跳点，但未观察到 CMIN2、9929 或 CN2。") suffix = " Other ASNs were observed, but no CMIN2, Unicom 9929 or CN2 hops were observed.";
    else if (suffix.startsWith("示例错误：")) suffix = ` Example error: ${suffix.slice("示例错误：".length)}`;
    return `Route-trace diagnostics: reached ${match[1]}, incomplete ${match[2]}, no hop replies ${match[3]}, timed out ${match[4]}, errors ${match[5]}; received ${match[6]} hop replies, unmapped ASN hops ${match[7]}; BGP data ready for ${match[8]}/${match[9]} targets (${match[10]} prefixes).${suffix}`;
  }
  match = source.match(/^精品线路逐跳诊断：到达目标 ([\d,]+) · 路径不完整 ([\d,]+) · 无逐跳响应 ([\d,]+) · 超时 ([\d,]+) · 错误 ([\d,]+)；收到 ([\d,]+) 个跳点响应（([\d,]+) 个唯一跳点 IP）。$/);
  if (match) return `Route-trace diagnostics: reached ${match[1]}, incomplete ${match[2]}, no hop replies ${match[3]}, timed out ${match[4]}, errors ${match[5]}; received ${match[6]} hop replies from ${match[7]} unique hop IPs.`;
  match = source.match(/^精品线路逐跳诊断：到达目标 ([\d,]+) · 路径不完整 ([\d,]+) · 无逐跳响应 ([\d,]+) · 超时 ([\d,]+) · 错误 ([\d,]+) · 收到 ([\d,]+) 个跳点响应。(.*)$/);
  if (match) {
    let suffix = match[7] || "";
    if (suffix === "全部目标均未收到可解析的 ICMP 跳点响应。") suffix = " All targets returned no parseable ICMP hop responses.";
    else if (suffix.startsWith("示例错误：")) suffix = ` Example error: ${suffix.slice("示例错误：".length)}`;
    return `Route-trace diagnostics: reached ${match[1]}, incomplete ${match[2]}, no hop replies ${match[3]}, timed out ${match[4]}, errors ${match[5]}; received ${match[6]} hop replies.${suffix}`;
  }
  match = source.match(/^精品线路检测 ([\d,]+)\/([\d,]+)$/);
  if (match) return `Premium-route detection ${match[1]} / ${match[2]}`;
  match = source.match(/^精品线路命中：(.+) -> (.+)（基于可观测逐跳地址与 BGP 前缀匹配）。$/);
  if (match) return `Premium route observed: ${match[1]} -> ${match[2]} (matched from responding hop IPs and BGP prefixes).`;
  match = source.match(/^精品线路探测未完成：(.+) · (.+)$/);
  if (match) return `Premium-route trace incomplete: ${match[1]} · ${match[2]}`;
  match = source.match(/^精品线路检测完成：命中 ([\d,]+)\/([\d,]+) 个唯一结果 IP。未命中不等于路径一定不经过目标网络；未响应跳点和 MPLS 可能隐藏路径。$/);
  if (match) return `Premium-route detection complete: observed a match on ${match[1]} / ${match[2]} unique result IPs. No match does not prove the route avoids these networks; silent hops and MPLS may hide segments.`;
  match = source.match(/^精品线路检测完成：命中 ([\d,]+)\/([\d,]+) 个唯一 ProxyIP 地址。$/);
  if (match) return `Premium-route detection complete: observed a match on ${match[1]} / ${match[2]} unique ProxyIP addresses.`;
  match = source.match(/^精品线路检测跳过：(.*)$/);
  if (match) return `Premium-route detection skipped: ${match[1]}`;
  match = source.match(/^已达最大跳数 \((\d+)\) · 未抵达目标$/);
  if (match) return `Max hops (${match[1]}) reached · target not reached`;
  match = source.match(/^命中 (\d+) 跳精品线路$/);
  if (match) return `${match[1]} premium route hop(s) observed`;
  match = source.match(/^([\d,]+) 个 TTL 位置观测到精品线路$/);
  if (match) return `Premium route observed at ${match[1]} TTL position(s)`;
  match = source.match(/^(\d+)跳$/);
  if (match) return `${match[1]}h`;
  match = source.match(/^第 (\d+) 跳抵达目标$/);
  if (match) return `Target reached at hop ${match[1]}`;
  match = source.match(/^止于第 (\d+) 跳 · 未抵达目标$/);
  if (match) return `Stopped at hop ${match[1]} · target not reached`;
  match = source.match(/^共 (\d+) 跳 · (.+)$/);
  if (match) {
    const desc = match[2]
      .replace("常规互联网经转路径", "standard internet transit")
      .replace("经中国移动国际精品骨干", "via China Mobile Int'l Premium")
      .replace("经中国移动普通国际出口", "via China Mobile standard egress")
      .replace("经中国电信精品骨干（未区分 GIA/GT）", "via China Telecom CN2 (GIA/GT unspecified)")
      .replace("经中国电信国际专线骨干", "via China Telecom CTGNet")
      .replace("经中国电信普通国际骨干", "via China Telecom 163 standard egress")
      .replace("经中国联通 A 网精品骨干", "via China Unicom 9929 Premium")
      .replace("经中国联通国际精品互联", "via China Unicom Int'l Premium")
      .replace("经中国联通普通国际互联", "via China Unicom standard peering")
      .replace("经中国联通普通国际骨干", "via China Unicom 169 standard egress")
      .replace("经中国广电网络", "via China Broadnet")
      .replace("经中国教育网学术骨干", "via China Education & Research Network")
      .replace("经中国教育网下一代骨干", "via CERNET2 academic backbone")
      .replace("经中国科技网学术骨干", "via China Science & Technology Network");
    return `${match[1]} hops · ${desc}`;
  }
  match = source.match(/^([\d,]+) 条新日志 · (普通日志|包含警告|包含错误)$/);
  if (match) {
    const level = match[2] === "普通日志" ? "general logs" : match[2] === "包含警告" ? "warnings included" : "errors included";
    return `${match[1]} new log entries · ${level}`;
  }
  match = source.match(/^已读取前端解析结果：按 ([\d,]+) 个原始来源分别检查 EdgeTunnel 替换资格。$/);
  if (match) return `Loaded frontend parsing results: checking EdgeTunnel replacement eligibility across ${match[1]} source(s).`;
  match = source.match(/^ProxyIP 候选池共 ([\d,]+) 个地址；每个候选都会独立注入原节点并执行 Cloudflare Trace \+ Google 204 测活，不因其他候选成功而提前停止。$/);
  if (match) return `ProxyIP candidate pool: ${match[1]} addresses. Each candidate is injected and tested independently with Cloudflare Trace + Google 204; one success will not stop the remaining tests.`;
  match = source.match(/^已为 ProxyIP 注入任务加入 ([\d,]+) 个独立 Server 兜底候选；仅在 Trace 通过但当前 Server 的 Google 204 失败时并发实测。$/);
  if (match) return `Added ${match[1]} independent Server fallback candidates to ProxyIP injection tasks. They are tested concurrently only when Trace passes but Google 204 fails on the current Server.`;
  match = source.match(/^Mihomo 检测完成：([\d,]+)\/([\d,]+) 个节点测活通过；测活失败 ([\d,]+) 个$/);
  if (match) return `Mihomo check complete: ${match[1]} / ${match[2]} nodes passed liveness; ${match[3]} failed.`;
  match = source.match(/^\[本机 CDN 检测\] 正在对 ([\d,]+) 个候选执行 Cloudflare Trace 轻量验证（最多 ([\d,]+) 路并发，不测速）…$/);
  if (match) return `[Local CDN check] Running lightweight Cloudflare Trace checks on ${match[1]} candidates (up to ${match[2]} concurrent; no speed test)…`;
  match = source.match(/^\[本机 CDN 检测完成\] 可达 ([\d,]+)\/([\d,]+) 个候选；此结果独立于远程 ProxyIP 检测，不参与其有效\/无效判定。$/);
  if (match) return `[Local CDN check complete] ${match[1]} / ${match[2]} candidates reachable. This result is separate from remote ProxyIP checks and does not affect their valid / invalid status.`;
  match = source.match(/^\[Worker 探测进度\] ([\d,]+)\/([\d,]+) 个候选已返回（每请求 ([\d,]+) 个，最多 ([\d,]+) 个请求并行）$/);
  if (match) return `[Worker probe progress] ${match[1]} / ${match[2]} candidate results received (${match[3]} per request; up to ${match[4]} concurrent requests).`;
  match = source.match(/^\[候选过滤\] 跳过 ([\d,]+) 个 Cloudflare 官方网段地址；它们不是第三方 ProxyIP 中转节点。$/);
  if (match) return `[Candidate filtering] Skipped ${match[1]} addresses in Cloudflare's official ranges; they are not third-party ProxyIP relays.`;
  match = source.match(/^\[ProxyIP 无有效结果\] 有效 ([\d,]+) · 明确无效 ([\d,]+) · 跳过 ([\d,]+) · 异常\/未检测 ([\d,]+) · 解析失败 ([\d,]+)$/);
  if (match) return `[No valid ProxyIP results] ${match[1]} valid · ${match[2]} invalid · ${match[3]} skipped · ${match[4]} errors / unchecked · ${match[5]} parse failures.`;
  match = source.match(/^\[ProxyIP 未获得有效结论\] 有效 ([\d,]+) · 明确无效 ([\d,]+) · 跳过 ([\d,]+) · 异常\/未检测 ([\d,]+) · 解析失败 ([\d,]+)$/);
  if (match) return `[No conclusive ProxyIP result] ${match[1]} valid · ${match[2]} invalid · ${match[3]} skipped · ${match[4]} errors / unchecked · ${match[5]} parse failures.`;
  match = source.match(/^\[出口 IP 情报\] 正在查询 ([\d,]+) 个唯一出口 IP；复用 CDN \/ ProxyIP 的免费数据源和已配置 API Key，不影响节点检测结论。$/);
  if (match) return `[Exit IP information] Looking up ${match[1]} unique exit IPs using CDN / ProxyIP free data sources and configured API keys. Node check results are unaffected.`;
  match = source.match(/^\[出口 IP 情报\] 已补充 ([\d,]+)\/([\d,]+) 个出口地址；包括国家、网络类型、ASN 和网络组织。$/);
  if (match) return `[Exit IP information] Enriched ${match[1]} / ${match[2]} exit addresses with country, network type, ASN and organization.`;
  match = source.match(/^\[ProxyIP IP 信息\] 正在补充 ([\d,]+) 个中转 \/ 出口 IP 的网络类型、ASN、网络组织和位置；优先复用 CDN Tab 的配置接口，无 Key 时使用免费接口。$/);
  if (match) return `[ProxyIP IP information] Enriching ${match[1]} relay / exit IPs with network type, ASN, organization and location. Reusing the CDN tab's API configuration where possible; free APIs are used without a key.`;
  match = source.match(/^\[ProxyIP IP 信息\] 已取得 ([\d,]+)\/([\d,]+) 个 IP 的网络信息；补充了中转网络类型、ASN、组织和国家字段（仅用于展示，不改变检测结论）。$/);
  if (match) return `[ProxyIP IP information] Retrieved network information for ${match[1]} / ${match[2]} IPs, including relay network type, ASN, organization and country. Display only; check results are unchanged.`;
  match = source.match(/^Mihomo：(.+)；解析 ([\d,]+) 个任务（(.+) ([\d,]+) 个，原节点基准 ([\d,]+) 个）；节点测活并发 ([\d,]+)，解锁目标并发 ([\d,]+)，测速并发 ([\d,]+)$/);
  if (match) return `Mihomo: ${match[1]}; parsed ${match[2]} tasks (${match[3]} ${match[4]}, ${match[5]} original-node baselines); liveness concurrency ${match[6]}, service-check concurrency ${match[7]}, speed-test concurrency ${match[8]}.`;
  if (source === "Mihomo Server 下载测速：按订阅来源、协议、Host、UUID、Server + 端口分组；每组最多选取 3 条通过测活的路径测速，取同一测速源的有效样本平均值。") return "Mihomo Server download test: grouped by subscription, protocol, Host, UUID and Server + port. Up to 3 liveness-passing routes per group; valid samples from the same source are averaged.";
  match = source.match(/^本轮测速库包含 ([\d,]+) 个备用源；单次测速失败后最多尝试 ([\d,]+) 个地址。$/);
  if (match) return `The speed-test pool contains ${match[1]} fallback sources; up to ${match[2]} URLs are tried per sample.`;
  match = source.match(/^优先使用自定义测速源；失败时从内置测速库最多回退尝试 ([\d,]+) 个地址。$/);
  if (match) return `The custom speed-test URL is tried first, followed by up to ${match[1]} built-in fallback URLs.`;
  match = source.match(/^Mihomo ProxyIP 实测完成：注入候选测活通过 ([\d,]+)\/([\d,]+)；原节点基准测活通过 ([\d,]+)\/([\d,]+)；测活失败 ([\d,]+)；出口 IP 相同 ([\d,]+)、不同 ([\d,]+)（仅作辅助对照）。$/);
  if (match) return `Mihomo ProxyIP test complete: ${match[1]} / ${match[2]} injected candidates passed; ${match[3]} / ${match[4]} original-node baselines passed; ${match[5]} liveness failures; exit IPs: ${match[6]} unchanged, ${match[7]} changed (comparison only).`;
  match = source.match(/^Mihomo 检测完成：(.+)测活通过 ([\d,]+)\/([\d,]+)；原节点基准测活通过 ([\d,]+)\/([\d,]+)；测活失败 ([\d,]+) 个$/);
  if (match) return `Mihomo check complete (${match[1]}): ${match[2]} / ${match[3]} passed; original-node baseline ${match[4]} / ${match[5]} passed; ${match[6]} liveness failures.`;
  match = source.match(/^ProxyIP 任务开始：([\d,]+) 个地址，使用 (.+)；候选连通性由远程检测服务判断$/);
  if (match) return `ProxyIP task started: ${match[1]} addresses via ${match[2]}; candidate connectivity is checked by the remote service.`;
  match = source.match(/^ProxyIP 候选按输入优先级最多实测 ([\d,]+) 个；手动填写的地址优先于所选地址库。$/);
  if (match) return `Testing up to ${match[1]} ProxyIP candidates in input order. Manually entered addresses take priority over selected libraries.`;
  match = source.match(/^URI 导出数据：已保留 ([\d,]+)\/([\d,]+) 个原始分享链接$/);
  if (match) return `URI export data: preserved ${match[1]} / ${match[2]} original share links.`;
  match = source.match(/^Mihomo 下载测速目标：(.*)$/);
  if (match) return `Mihomo download speed-test target: ${match[1]}`;
  match = source.match(/^正在读取所选候选库：(.*)$/);
  if (match) return `Reading selected candidate library: ${match[1]}`;
  match = source.match(/^ProxyIP 检测已跳过：([\d,]+) 个候选属于 Cloudflare 官方网段，不作为第三方中转地址。$/);
  if (match) return `ProxyIP check skipped: ${match[1]} candidates are in Cloudflare's official ranges and are not used as third-party relays.`;
  match = source.match(/^测速已停止，已整理此前完成的检测结果$/);
  if (match) return "Speed test stopped; completed results have been collected.";
  match = source.match(/^检测服务网络：本次通过(.+)连接 API；候选探测仍由远程服务执行。$/);
  if (match) return `Detection service network: connected to the API through ${match[1]}; candidate probes are still performed by the remote service.`;
  match = source.match(/^ProxyIP 检测完成：有效 ([\d,]+) · 无效 ([\d,]+) · 跳过 ([\d,]+) · 异常\/未检测 ([\d,]+) · 解析失败 ([\d,]+)$/);
  if (match) return `ProxyIP check complete: ${match[1]} valid · ${match[2]} invalid · ${match[3]} skipped · ${match[4]} errors / unchecked · ${match[5]} parse failures.`;
  match = source.match(/^ProxyIP 检测完成：有效 ([\d,]+) · 无效 ([\d,]+) · 共 ([\d,]+) 个候选$/);
  if (match) return `ProxyIP check complete: ${match[1]} valid · ${match[2]} invalid · ${match[3]} candidates total.`;
  match = source.match(/^全部内置 ProxyIP 来源合并完成：([\d,]+) 个去重地址$/);
  if (match) return `All built-in ProxyIP sources merged: ${match[1]} unique addresses.`;
  match = source.match(/^所选候选库已准备：(.+) · ([\d,]+) 个地址$/);
  if (match) return `Selected candidate library ready: ${match[1]} · ${match[2]} addresses.`;
  match = source.match(/^([\d,]+)\/([\d,]+) 个 IP 的网络信息；补充了中转网络类型、ASN、组织和国家字段（仅用于展示，不改变检测结论）。$/);
  if (match) return `${match[1]} / ${match[2]} IP network records retrieved; relay network type, ASN, organization and country added for display only. Detection results are unchanged.`;
  match = source.match(/^([\d,]+) 个候选执行 Cloudflare Trace 轻量验证（最多 ([\d,]+) 路并发，不测速）…$/);
  if (match) return `Running lightweight Cloudflare Trace checks on ${match[1]} candidates (up to ${match[2]} concurrent; no speed test)…`;
  match = source.match(/^可达 ([\d,]+)\/([\d,]+) 个候选；此结果独立于远程 ProxyIP 检测，不参与其有效\/无效判定。$/);
  if (match) return `${match[1]} / ${match[2]} candidates reachable. This result is separate from remote ProxyIP checks and does not affect their valid / invalid status.`;
  match = source.match(/^([\d,]+) 个候选已返回（每请求 ([\d,]+) 个，最多 ([\d,]+) 个请求并行）$/);
  if (match) return `${match[1]} candidate results received ( ${match[2]} per request; up to ${match[3]} concurrent requests).`;
  match = source.match(/^已收到 ([\d,]+)\/([\d,]+) 个候选结果，保留已完成结果$/);
  if (match) return `Received ${match[1]} / ${match[2]} candidate results; completed results were retained.`;
  match = source.match(/^([\d,]+) 个唯一出口 IP；复用 CDN \/ ProxyIP 的免费数据源和已配置 API Key，不影响节点检测结论。$/);
  if (match) return `${match[1]} unique exit IPs; reusing CDN / ProxyIP free data sources and configured API keys. Node check results are unaffected.`;
  match = source.match(/^已补充 ([\d,]+)\/([\d,]+) 个出口地址；包括国家、网络类型、ASN 和网络组织。$/);
  if (match) return `Enriched ${match[1]} / ${match[2]} exit addresses with country, network type, ASN and organization.`;
  match = source.match(/^([\d,]+) 个候选属于 Cloudflare 官方网段，不作为第三方中转地址。$/);
  if (match) return `${match[1]} candidates belong to Cloudflare's official ranges and are not used as third-party relay addresses.`;
  match = source.match(/^启动失败：(.*)$/);
  if (match) return `Startup failed: ${match[1]}`;
  match = source.match(/^ProxyIP 任务启动失败：(.*)$/);
  if (match) return `ProxyIP task failed to start: ${match[1]}`;
  match = source.match(/^Mihomo 任务启动失败：(.*)$/);
  if (match) return `Mihomo task failed to start: ${match[1]}`;
  match = source.match(/^检测服务错误：(.*)$/);
  if (match) return `Detection service error: ${match[1]}`;
  match = source.match(/^错误：(.*)$/);
  if (match) return `Error: ${match[1]}`;
  match = source.match(/^前端异常：(.*)$/);
  if (match) return `Frontend exception: ${match[1]}`;
  match = source.match(/^异步异常：(.*)$/);
  if (match) return `Async exception: ${match[1]}`;
  match = source.match(/^事件监听初始化失败：(.*)$/);
  if (match) return `Failed to initialize event listener: ${match[1]}`;
  match = source.match(/^请填写(.+)$/);
  if (match) return `Please enter ${match[1]}`;
  match = source.match(/^请先填写(.+)$/);
  if (match) return `Please enter ${match[1]} first`;
  match = source.match(/^检测参数无效：(.*)$/);
  if (match) return `Invalid scan parameters: ${match[1]}`;
  match = source.match(/^检测服务地址无效：(.*)$/);
  if (match) return `Invalid detection service URL: ${match[1]}`;
  match = source.match(/^添加失败：(.*)$/);
  if (match) return `Failed to add: ${match[1]}`;
  match = source.match(/^编辑格式同步失败：(.*)$/);
  if (match) return `Failed to synchronize the edit format: ${match[1]}`;
  match = source.match(/^节点编辑失败：(.*)$/);
  if (match) return `Failed to edit node: ${match[1]}`;
  match = source.match(/^已添加本地 IP 文件：(.*)$/);
  if (match) return `Added local IP file: ${match[1]}`;
  match = source.match(/^ProxyIP 检测已跳过：([\d,]+) 个候选属于 Cloudflare 官方网段，不作为第三方中转地址。$/);
  if (match) return `ProxyIP check skipped: ${match[1]} candidates belong to Cloudflare's official ranges and are not used as third-party relays.`;
  match = source.match(/^ProxyIP 默认组合：([\d,]+)\/([\d,]+) 个内置来源可用，轮询合并去重 ([\d,]+) 个候选（上限 ([\d,]+)）。$/);
  if (match) return `ProxyIP default set: ${match[1]} / ${match[2]} built-in sources available; merged and deduplicated ${match[3]} candidates in rotation (limit ${match[4]}).`;
  match = source.match(/^读取配置失败，已使用默认配置：(.*)$/);
  if (match) return `Failed to read settings; defaults are being used: ${match[1]}`;
  match = source.match(/^保存配置失败：(.*)$/);
  if (match) return `Failed to save settings: ${match[1]}`;
  match = source.match(/^保存结果失败：(.*)$/);
  if (match) return `Failed to save results: ${match[1]}`;
  match = source.match(/^候选来源读取失败：(.*)$/);
  if (match) return `Failed to read candidate sources: ${match[1]}`;
  match = source.match(/^所选地址库读取失败，将只使用手动候选：(.*)$/);
  if (match) return `Failed to read selected IP libraries; using manual candidates only: ${match[1]}`;
  match = source.match(/^读取所选候选地址库失败：(.*)$/);
  if (match) return `Failed to read the selected candidate library: ${match[1]}`;
  match = source.match(/^复制检测结果失败：(.*)$/);
  if (match) return `Failed to copy scan results: ${match[1]}`;
  match = source.match(/^复制日志失败：(.*)$/);
  if (match) return `Failed to copy logs: ${match[1]}`;
  match = source.match(/^打开文件选择器失败：(.*)$/);
  if (match) return `Failed to open file picker: ${match[1]}`;
  match = source.match(/^停止请求失败：(.*)$/);
  if (match) return `Failed to request stop: ${match[1]}`;
  match = source.match(/^检测服务请求异常：(.*)$/);
  if (match) return `Detection service request error: ${match[1]}`;
  match = source.match(/^ProxyIP 检测已停止：已收到 ([\d,]+)\/([\d,]+) 个候选结果，保留已完成结果$/);
  if (match) return `ProxyIP check stopped: received ${match[1]} / ${match[2]} candidate results; completed results were retained.`;
  match = source.match(/^Mihomo 实测已停止，保留已完成结果$/);
  if (match) return "Mihomo test stopped; completed results were retained.";
  match = source.match(/^([\d,]+) 个候选属于 Cloudflare 官方网段，不作为第三方 ProxyIP 中转地址。$/);
  if (match) return `${match[1]} candidates are in Cloudflare's official ranges and are not used as third-party ProxyIP relays.`;
  match = source.match(/^已处理 ([\d,]+)\/([\d,]+) 个输入，解析为 ([\d,]+) 个唯一候选$/);
  if (match) return `Processed ${match[1]} / ${match[2]} inputs and parsed ${match[3]} unique candidates.`;
  match = source.match(/^· 内置 ([\d,]+) 项来源$/);
  if (match) return `· ${match[1]} built-in sources`;
  match = source.match(/^(.+) · 保留 ([\d,]+) 项手动设置$/);
  if (match) return `${translateText(match[1])} · ${match[2]} manual overrides kept`;
  match = source.match(/^追加优选 IP(?:（([\d,]+)）)?$/);
  if (match) return `Add preferred IPs${match[1] ? ` (${match[1]})` : ""}`;
  match = source.match(/^追加 ProxyIP(?:（([\d,]+)）)?$/);
  if (match) return `Add ProxyIP${match[1] ? ` (${match[1]})` : ""}`;
  match = source.match(/^已添加 ([\d,]+) 个自定义文件 \/ HTTP\(S\) 地址(，将与所选内置来源合并)?；扫描时会分别读取并按 IP:端口去重。$/);
  if (match) return `Added ${match[1]} custom file / HTTP(S) URLs${match[2] ? ", merged with selected built-in sources" : ""}. Sources will be read individually and deduplicated by IP:port.`;
  match = source.match(/^已选择 ([\d,]+) 个内置来源；扫描时会合并并去重。$/);
  if (match) return `Selected ${match[1]} built-in sources; they will be merged and deduplicated during the scan.`;
  match = source.match(/^已添加 ([\d,]+) 个来源；以下地址无效：(.*)$/);
  if (match) return `Added ${match[1]} sources; invalid entries: ${match[2]}`;
  match = source.match(/^已添加 ([\d,]+) 个自定义来源$/);
  if (match) return `Added ${match[1]} custom sources`;
  match = source.match(/^已添加 ([\d,]+) 个端口；已忽略无效端口：(.*)$/);
  if (match) return `Added ${match[1]} ports; ignored invalid ports: ${match[2]}`;
  match = source.match(/^已添加 ([\d,]+) 个端口$/);
  if (match) return `Added ${match[1]} ports`;
  match = source.match(/^移除 HTTPS 端口 (\d+)$/);
  if (match) return `Remove HTTPS port ${match[1]}`;
  match = source.match(/^([\d,]+) 条检测结果 · ([\d.]+) 秒$/);
  if (match) return `${match[1]} results · ${match[2]} s`;
  match = source.match(/^展开 ([\d,]+) 个手动节点$/);
  if (match) return `Expand ${match[1]} manual nodes`;
  match = source.match(/^展开 ([\d,]+) 个节点$/);
  if (match) return `Expand ${match[1]} nodes`;
  match = source.match(/^收起 ([\d,]+) 个节点$/);
  if (match) return `Collapse ${match[1]} nodes`;
  match = source.match(/^已识别 ([\d,]+) 个节点 · ([\d,]+) 个来源(?: · ([\d,]+) 个 EdgeTunnel 风格来源)?$/);
  if (match) return `Recognized ${match[1]} nodes · ${match[2]} sources${match[3] ? ` · ${match[3]} EdgeTunnel-style sources` : ""}`;
  match = source.match(/^([\d,]+) 个节点 · (.+)$/);
  if (match) return `${match[1]} nodes · ${match[2]}`;
  match = source.match(/^本地 EdgeTunnel 共享参数 · ([\d,]+) 个节点$/);
  if (match) return `Local EdgeTunnel shared profile · ${match[1]} nodes`;
  match = source.match(/^本地混合配置 · ([\d,]+) 个 ProxyIP 候选$/);
  if (match) return `Local mixed config · ${match[1]} ProxyIP candidates`;
  match = source.match(/^混合订阅 · ([\d,]+) 个 ProxyIP 候选$/);
  if (match) return `Mixed subscription · ${match[1]} ProxyIP candidates`;
  match = source.match(/^EdgeTunnel 共享订阅 · ([\d,]+) 个节点$/);
  if (match) return `EdgeTunnel shared subscription · ${match[1]} nodes`;
  match = source.match(/^([\d,]+) 个 EdgeTunnel 候选可尝试 ProxyIP；其他节点仅检测原入口。$/);
  if (match) return `${match[1]} EdgeTunnel candidates can try ProxyIP; other nodes use their original endpoints only.`;
  match = source.match(/^当前主题：(系统|浅色|深色)，点击切换主题$/);
  if (match) return `Current theme: ${match[1] === "系统" ? "System" : match[1] === "浅色" ? "Light" : "Dark"}, click to switch`;
  match = source.match(/^主题：(系统|浅色|深色)，点击切换$/);
  if (match) return `Theme: ${match[1] === "系统" ? "System" : match[1] === "浅色" ? "Light" : "Dark"}, click to switch`;
  match = source.match(/^已复制\s+([\d,]+)\s+项完整 Mihomo 节点配置$/);
  if (match) return `Copied ${match[1]} full Mihomo node configurations`;
  match = source.match(/^已复制\s+([\d,]+)\s+项结果$/);
  if (match) return `Copied ${match[1]} results`;
  match = source.match(/^已复制\s+([\d,]+)\s+项$/);
  if (match) return `Copied ${match[1]} items`;
  match = source.match(/^([\d,]+)\s+个来源$/);
  if (match) return `${match[1]} sources`;
  match = source.match(/^ProxyIP 检测完成：([\d,]+)\/([\d,]+) 个候选可用(.*)。$/);
  if (match) return `ProxyIP check complete: ${match[1]} / ${match[2]} candidates valid${match[3] ? ` · ${match[3]}` : ""}.`;
  match = source.match(/^候选来源读取失败：(.*)$/);
  if (match) return `Failed to read candidate sources: ${match[1]}`;
  match = source.match(/^([\d,]+) 条新日志，(.*)$/);
  if (match) return `${match[1]} new log entries, ${translateText(match[2])}`;
  match = source.match(/^设置(.*)显示的信息$/);
  if (match) return `Choose visible information for ${translateText(match[1])}`;
  match = source.match(/^(.+)减小$/);
  if (match) return `Decrease ${translateText(match[1])}`;
  match = source.match(/^(.+)增大$/);
  if (match) return `Increase ${translateText(match[1])}`;
  match = source.match(/^([A-Z]{2,3}) · 标题可访问$/);
  if (match) return `${match[1]} · title accessible`;
  match = source.match(/^已复制 ([\d,]+) 个入口地址（仅 IP:端口）$/);
  if (match) return `Copied ${match[1]} endpoint addresses (IP:port only).`;
  match = source.match(/^已复制\s+([\d,]+) 个(.*)$/);
  if (match) return `Copied ${match[1]} ${translateText(match[2])}`;
  match = source.match(/^已检测\s+([\d,]+)\s*\/\s*([\d,]+)\s*个 IP:端口目标 · 存活\s+([\d,]+)\s*个$/);
  if (match) return `Checked ${match[1]} / ${match[2]} IP:port targets · ${match[3]} online`;
  match = source.match(/^已查询\s+([\d,]+)\s*\/\s*([\d,]+)\s*个节点归属与运营商$/);
  if (match) return `Looked up ${match[1]} / ${match[2]} node ownership and carrier`;
  match = source.match(/^已测速\s+([\d,]+)\s*\/\s*([\d,]+)\s*·\s*存活\s+([\d,]+)\s*·\s*达标\s+([\d,]+)\s*个$/);
  if (match) return `Tested ${match[1]} / ${match[2]} · ${match[3]} online · ${match[4]} qualified`;
  match = source.match(/^筛选条件：已选\s*([\d,]+)\s*项$/);
  if (match) return `Filters: ${match[1]} selected`;
  match = source.match(/^([\d,]+)\s*条新日志$/);
  if (match) return `${match[1]} new log entries`;
  match = source.match(/^([\d,]+)\s*个节点$/);
  if (match) return `${match[1]} nodes`;
  match = source.match(/^([\d,]+)\s*条结果$/);
  if (match) return `${match[1]} results`;
  match = source.match(/^TikTok 页面地区\s+([A-Z-]+)$/i);
  if (match) return `TikTok page region ${match[1]}`;

  // Dynamic UI copy that includes counts, selected view names or runtime values.
  match = source.match(/^已选择「(.+)」。$/);
  if (match) return `Selected “${translateText(match[1])}”.`;
  match = source.match(/^已选择 ([\d,]+) 项：本地文件 ([\d,]+)，链接 ([\d,]+)，手动 IP ([\d,]+)。$/);
  if (match) return `Selected ${match[1]} items: ${match[2]} local files, ${match[3]} URLs and ${match[4]} manual IPs.`;
  match = source.match(/^来源总数 ([\d,]+)；本地文件 ([\d,]+)；链接 ([\d,]+)。仅扫描已勾选项目。$/);
  if (match) return `Sources: ${match[1]} total; ${match[2]} local files; ${match[3]} URLs. Only checked items are scanned.`;
  match = source.match(/^本地文件\s*([\d,]+)$/);
  if (match) return `Local files ${match[1]}`;
  match = source.match(/^链接\s*([\d,]+)$/);
  if (match) return `URLs ${match[1]}`;
  match = source.match(/^已选择手动 IP（([\d,]+) 个候选）。$/);
  if (match) return `Selected manual IPs (${match[1]} candidates).`;
  match = source.match(/^链接\/文件 ([\d,]+) 项$/);
  if (match) return `${match[1]} URL / file items`;
  match = source.match(/^移除自定义 HTTPS 端口 (\d+)$/);
  if (match) return `Remove custom HTTPS port ${match[1]}`;
  match = source.match(/^切换到(.+) · (.+)$/);
  if (match) return `Switch to ${translateText(match[1])} · ${translateText(match[2])}`;
  match = source.match(/^已查询 ([\d,]+) \/ ([\d,]+) 个节点$/);
  if (match) return `Queried ${match[1]} / ${match[2]} nodes`;
  match = source.match(/^测速阶段已完成 · 达标 ([\d,]+) 个 · 进度 100%$/);
  if (match) return `Speed-test phase complete · ${match[1]} qualified · 100%`;
  match = source.match(/^按(.+)排序$/);
  if (match) return `Sort by ${translateText(match[1])}`;
  match = source.match(/^调整(.+)列宽$/);
  if (match) return `Resize the ${translateText(match[1])} column`;
  match = source.match(/^仅设置(.+)视图显示的信息；切换视图后可单独配置另一组字段。$/);
  if (match) return `Configure visible fields for the ${translateText(match[1])} view only. The other view can be configured separately.`;
  match = source.match(/^当前为(.+)视图，切换到(.+)视图$/);
  if (match) return `Currently showing ${translateText(match[1])} view; switch to ${translateText(match[2])} view`;
  match = source.match(/^当前：(.+)视图 · 点击切换到(.+)视图$/);
  if (match) return `Current: ${translateText(match[1])} view · click to switch to ${translateText(match[2])}`;
  match = source.match(/^观测到(.+)精品线路 (.+)，共命中 ([\d,]+) 跳$/);
  if (match) return `${translateText(match[1])} premium route observed: ${translateText(match[2])}; matched ${match[3]} hops`;
  match = source.match(/^路径共 ([\d,]+) 跳(.*)$/);
  if (match) return `Route: ${match[1]} hops${translateText(match[2])}`;
  match = source.match(/^，第 ([\d,]+) 跳抵达目标$/);
  if (match) return `; destination reached at hop ${match[1]}`;
  match = source.match(/^即将开放(.+)$/);
  if (match) return `Coming soon: ${translateText(match[1])}`;
  match = source.match(/^地区不支持(.+)$/);
  if (match) return `Not available in ${translateText(match[1])}`;
  match = source.match(/^地区 (.+)$/);
  if (match) return `Region ${match[1]}`;
  match = source.match(/^未通过(.+)$/);
  if (match) return `Failed: ${translateText(match[1])}`;
  match = source.match(/^自动识别（(.+)）$/);
  if (match) return `Auto-detected (${translateText(match[1])})`;
  match = source.match(/^等 ([\d,]+) 项$/);
  if (match) return `and ${match[1]} more`;
  match = source.match(/^探测异常 ([\d,]+) · 解析失败 ([\d,]+)$/);
  if (match) return `${match[1]} probe errors · ${match[2]} parse failures`;
  match = source.match(/^解析失败 ([\d,]+)$/);
  if (match) return `${match[1]} parse failures`;
  match = source.match(/^未发现可用 ProxyIP。候选 ([\d,]+) 个 · 无效 ([\d,]+) 个 · 官方 IP ([\d,]+) 个 · 异常\/未检测 ([\d,]+) 个；可切换筛选查看详情。$/);
  if (match) return `No usable ProxyIP found. ${match[1]} candidates · ${match[2]} invalid · ${match[3]} official IPs · ${match[4]} errors / unchecked. Change the filters to inspect details.`;
  match = source.match(/^可用 ([\d,]+) · 无效 ([\d,]+) · 跳过 ([\d,]+) · 异常\/未检测 ([\d,]+)$/);
  if (match) return `${match[1]} available · ${match[2]} invalid · ${match[3]} skipped · ${match[4]} errors / unchecked`;
  match = source.match(/^已达到优选数量上限（([\d,]+) 个），测速提前结束$/);
  if (match) return `Preferred-result limit reached (${match[1]}); speed testing ended early`;
  match = source.match(/^已达优选上限（([\d,]+)）$/);
  if (match) return `Preferred-result limit reached (${match[1]})`;
  match = source.match(/^URI 复制失败：当前筛选后的 ([\d,]+) 个检测结果中，没有包含 shareURI 的节点。请检查后端任务构建及结果回传；详情见日志。$/);
  if (match) return `URI copy failed: none of the ${match[1]} filtered results contains a shareURI. Check backend task construction and result delivery; see the log for details.`;
  match = source.match(/^数据源：(.*)$/);
  if (match) return `Data source: ${translateText(match[1])}`;
  match = source.match(/^手动候选 ([\d,]+) 个优先，随后尝试「(.+)」中的 ([\d,]+) 个地址。$/);
  if (match) return `${match[1]} manual candidates are prioritized, then ${match[3]} addresses from “${translateText(match[2])}” are tried.`;
  match = source.match(/^直接使用所选地址库「(.+)」中的 ([\d,]+) 个地址。$/);
  if (match) return `Using ${match[2]} addresses directly from “${translateText(match[1])}”.`;
  match = source.match(/^正在检测 ([\d,]+) 个 CDN 地址的反代能力$/);
  if (match) return `Checking reverse-proxy capability for ${match[1]} CDN addresses`;
  match = source.match(/^自定义来源：(.*)$/);
  if (match) return `Custom sources: ${translateText(match[1])}`;
  match = source.match(/^补充 ([\d,]+) 个$/);
  if (match) return `Add ${match[1]} more`;
  match = source.match(/^手动候选 ([\d,]+) 个优先；补充 ([\d,]+) 个；地址库读取失败，已仅使用手动候选：(.*)$/);
  if (match) return `${match[1]} manual candidates prioritized; ${match[2]} supplemental candidates. Library read failed, so only manual candidates are used: ${match[3]}`;
  match = source.match(/^使用「(.+)」补充 ([\d,]+) 个$/);
  if (match) return `Using “${translateText(match[1])}” to add ${match[2]} candidates`;
  match = source.match(/^手动候选 ([\d,]+) 个优先；使用「(.+)」补充 ([\d,]+) 个$/);
  if (match) return `${match[1]} manual candidates prioritized; adding ${match[3]} from “${translateText(match[2])}”`;
  match = source.match(/^手动候选 ([\d,]+) 个优先；使用「(.+)」补充 ([\d,]+) 个；地址库读取失败，已仅使用手动候选：(.*)$/);
  if (match) return `${match[1]} manual candidates prioritized; ${match[3]} from “${translateText(match[2])}” were supplemental. Library read failed, so only manual candidates are used: ${match[4]}`;
  match = source.match(/^手动候选 ([\d,]+) 个优先；使用「(.+)」；地址库读取失败，已仅使用手动候选：(.*)$/);
  if (match) return `${match[1]} manual candidates prioritized from manual input. The library “${translateText(match[2])}” could not be read: ${match[3]}`;
  match = source.match(/^已识别 ([\d,]+) 个节点，正在准备真实代理检测…$/);
  if (match) return `Recognized ${match[1]} nodes; preparing live proxy checks…`;
  match = source.match(/^已准备 ([\d,]+) 个候选，正在校验检测参数…$/);
  if (match) return `Prepared ${match[1]} candidates; validating scan options…`;
  match = source.match(/^当前(系统|浅色|深色)，点击切换主题$/);
  if (match) return `Current theme: ${match[1] === "系统" ? "System" : match[1] === "浅色" ? "Light" : "Dark"}, click to switch`;
  match = source.match(/^当前主题色：(.*)$/);
  if (match) return `Current accent color: ${translateText(match[1])}`;
  match = source.match(/^ChatGPT 状态：(.*)$/);
  if (match) return `ChatGPT status: ${translateText(match[1])}`;
  match = source.match(/^非 Cloudflare 出口 IP 情报来源：(.*)$/);
  if (match) return `Non-Cloudflare egress IP intelligence source: ${translateText(match[1])}`;
  match = source.match(/^没有生成注入任务；原节点基准通过 ([\d,]+)\/([\d,]+)$/);
  if (match) return `No injection tasks were generated; ${match[1]} / ${match[2]} original-node baselines passed`;
  match = source.match(/^已测试 ([\d,]+) 个注入任务；原节点基准通过 ([\d,]+)\/([\d,]+)，但没有 ProxyIP 替换结果通过。请查看日志中的 Trace、Google 204 和备用候选失败原因。$/);
  if (match) return `Tested ${match[1]} injection tasks; ${match[2]} / ${match[3]} original-node baselines passed, but no ProxyIP replacement passed. See Trace, Google 204 and fallback-candidate failures in the log.`;
  match = source.match(/^没有符合当前多维筛选条件的节点；可以清除部分筛选条件后重试。$/);
  if (match) return `No nodes match the current filters. Clear some filters and try again.`;
  match = source.match(/^发现新版本 (.*)，点击查看更新信息$/);
  if (match) return `New version ${match[1]} found · click to view update details`;
  match = source.match(/^发现 (.*)，点击查看更新信息$/);
  if (match) return `Found ${match[1]} · click to view update details`;
  match = source.match(/^当前 (.*)$/);
  if (match) return `Current ${translateText(match[1])}`;
  match = source.match(/^请求重启失败：(.*)$/);
  if (match) return `Restart request failed: ${match[1]}`;
  match = source.match(/^无法启动应用内更新：(.*)$/);
  if (match) return `Could not start the in-app updater: ${match[1]}`;
  match = source.match(/^停止更新失败：(.*)$/);
  if (match) return `Failed to stop the update: ${match[1]}`;
  match = source.match(/^应用内更新操作失败。$/);
  if (match) return "The in-app update operation failed.";
  match = source.match(/^重启操作未能完成：(.*)$/);
  if (match) return `The restart operation could not be completed: ${match[1]}`;
  match = source.match(/^请检查网络连接，或改用浏览器下载。$/);
  if (match) return "Check your network connection or download it in a browser.";
  match = source.match(/^架构$/);
  if (match) return "Architecture";
  match = source.match(/^当前「(.+)」没有可用的 IP:端口候选。可以改用「(.+)」CIDR 网段进行抽样扫描。$/);
  if (match) return `No available IP:port candidates for “${translateText(match[1])}”. You can sample-scan CIDR ranges from “${translateText(match[2])}” instead.`;
  match = source.match(/^有效 ([\d,]+) · 无效 ([\d,]+) · 异常 ([\d,]+) · 跳过 ([\d,]+) · (.*)$/);
  if (match) return `${match[1]} valid · ${match[2]} invalid · ${match[3]} errors · ${match[4]} skipped · ${translateText(match[5])}`;
  match = source.match(/^ProxyIP：有效 ([\d,]+) \/ 无效 ([\d,]+) \/ 异常 ([\d,]+) \/ 跳过 ([\d,]+)$/);
  if (match) return `ProxyIP: ${match[1]} valid / ${match[2]} invalid / ${match[3]} errors / ${match[4]} skipped`;
  match = source.match(/^；本机 CDN 通过 ([\d,]+)\/([\d,]+)$/);
  if (match) return `; local CDN passed ${match[1]} / ${match[2]}`;
  match = source.match(/^ · 跳过 ([\d,]+)$/);
  if (match) return ` · ${match[1]} skipped`;
  match = source.match(/^ · 探测异常 ([\d,]+)$/);
  if (match) return ` · ${match[1]} probe errors`;
  match = source.match(/^ · 解析失败 ([\d,]+)$/);
  if (match) return ` · ${match[1]} parse failures`;
  match = source.match(/^ · CDN 通过 ([\d,]+)\/([\d,]+)$/);
  if (match) return ` · CDN passed ${match[1]} / ${match[2]}`;
  match = source.match(/^可用 ([\d,]+) · 无效 ([\d,]+) · 跳过 ([\d,]+) · 异常 ([\d,]+) · 解析失败 ([\d,]+)$/);
  if (match) return `${match[1]} available · ${match[2]} invalid · ${match[3]} skipped · ${match[4]} errors · ${match[5]} parse failures`;
  match = source.match(/^检测完成：可用 ([\d,]+)、无效 ([\d,]+)、跳过官方 IP ([\d,]+)、探测异常 ([\d,]+)、解析失败 ([\d,]+)；异常项未计为无效(.*)。$/);
  if (match) return `Check complete: ${match[1]} available, ${match[2]} invalid, ${match[3]} official IPs skipped, ${match[4]} probe errors, ${match[5]} parse failures; errors are not counted as invalid${translateText(match[6])}.`;
  match = source.match(/^无法解析 API 地址（原始值：(.*)；规范化后：(.*)）：(.*)$/);
  if (match) return `Could not parse API URL (raw: ${match[1]}; normalized: ${match[2]}): ${match[3]}`;
  match = source.match(/^API 地址缺少有效域名（当前值：(.*)），请填写例如 (.*)$/);
  if (match) return `The API URL has no valid hostname (current: ${match[1]}). Enter a hostname such as ${match[2]}`;
  match = source.match(/^API 域名中含有空格（当前值：(.*)）$/);
  if (match) return `The API hostname contains spaces (current: ${match[1]})`;
  match = source.match(/^读取源码失败（HTTP (\d+)）$/);
  if (match) return `Failed to read source (HTTP ${match[1]})`;
  match = source.match(/^已识别 ([\d,]+) 个节点 · ([\d,]+) 个来源(.*)$/);
  if (match) return `Recognized ${match[1]} nodes · ${match[2]} sources${translateText(match[3])}`;
  match = source.match(/^复制 (.+)$/);
  if (match) return `Copy ${translateText(match[1])}`;
  match = source.match(/^复制当前节点的 (.+)$/);
  if (match) return `Copy this node's ${translateText(match[1])}`;
  match = source.match(/^当前节点没有可复制的 (.+)$/);
  if (match) return `This node has no ${translateText(match[1])} to copy`;
  match = source.match(/^小型订阅 · ([\d,]+) 个节点逐一尝试替换$/);
  if (match) return `Small subscription · try replacement on each of ${match[1]} nodes`;
  match = source.match(/^已添加 ([\d,]+) 个节点；文本模式保留原始输入。$/);
  if (match) return `Added ${match[1]} nodes; raw input is preserved in text mode.`;
  match = source.match(/^当前内容解析出 ([\d,]+) 个节点，无法同步单节点编辑格式$/);
  if (match) return `The current content parsed into ${match[1]} nodes; it cannot be synchronized with the single-node edit format.`;
  match = source.match(/^编辑节点 · (.*)$/);
  if (match) return `Edit node · ${translateText(match[1])}`;
  match = source.match(/^编辑内容应当只包含一个节点，当前解析出 ([\d,]+) 个$/);
  if (match) return `The edited content must contain one node; ${match[1]} were parsed.`;
  match = source.match(/^已更新本地解析节点；文本模式保留原始输入：(.*)$/);
  if (match) return `Updated the locally parsed node; raw input is preserved in text mode: ${match[1]}`;
  match = source.match(/^解析失败：(.*)$/);
  if (match) return `Parsing failed: ${match[1]}`;

  // Source picker labels and hints are often composed at runtime (for example,
  // "Cloudflare 官方 · IP 列表 · 上游候选"). Translate these known UI fragments
  // as well as standalone dictionary entries so embedded labels are localized.
  const fragments: Array<[string, string]> = [
    ["普通出口（非 CF 回显）", "Standard egress (non-Cloudflare echo)"],
    ["使用 CF 侧出口 IP", "using the Cloudflare-side exit IP"],
    ["CF 侧出口", "Cloudflare-side egress"],
    ["CF侧出口", "Cloudflare-side egress"],
    ["标准出口", "Standard egress"],
    ["普通出口", "Standard egress"],
    ["网络类型", "Network type"],
    ["中转地址", "Relay address"],
    ["自动测速库", "Automatic speed-test source"],
    ["线路信息显示在各条可用结果中", "Route details appear in each available result"],
    ["显示机房、网络类型、速度和延迟", "shows data center, network type, speed and latency"],
    ["仅跳过 Cloudflare 官方公布网段", "only Cloudflare-published ranges are skipped"],
    ["未抵达目标", "target not reached"],
    ["未观测到精品线路", "no premium route was observed"],
    ["未识别到支持的线路 ASN", "no supported route ASN was identified"],
    ["与", " and "],
    ["中国移动国际精品骨干", "China Mobile International Premium Backbone"],
    ["中国移动普通出口", "China Mobile Standard Egress"],
    ["中国电信精品骨干（未区分 GIA/GT）", "China Telecom Premium Backbone (GIA/GT not distinguished)"],
    ["中国电信国际专线骨干", "China Telecom International Dedicated Backbone"],
    ["中国电信普通国际骨干", "China Telecom Standard International Backbone"],
    ["中国联通 A 网精品骨干", "China Unicom A-Network Premium Backbone"],
    ["中国联通国际精品互联", "China Unicom Premium International Peering"],
    ["中国联通普通国际互联", "China Unicom Standard International Peering"],
    ["中国联通普通国际骨干", "China Unicom Standard International Backbone"],
    ["中国广电网络出口", "China Broadnet Egress"],
    ["中国教育网出口", "CERNET Egress"],
    ["中国教育科研网出口", "China Education and Research Network Egress"],
    ["中国科技网出口", "CSTNET Egress"],
    ["运营商 CIDR 大样本盲扫", "Large-sample carrier CIDR blind scan"],
    ["已应用推荐参数", "Recommended settings applied"],
    ["[测活通过]", "[Liveness passed]"],
    ["[测活失败]", "[Liveness failed]"],
    ["[节点测活失败]", "[Node liveness failed]"],
    ["[节点配置错误]", "[Node configuration error]"],
    ["[ProxyIP Server 兜底通过]", "[ProxyIP Server fallback passed]"],
    ["[ProxyIP 有效]", "[ProxyIP valid]"],
    ["[API 测活失败]", "[API liveness failed]"],
    ["[检测异常]", "[Check error]"],
    ["[批次异常]", "[Batch error]"],
    ["[批次完成]", "[Batch complete]"],
    ["[Worker 调度]", "[Worker scheduling]"],
    ["[OTC 并发]", "[OTC concurrency]"],
    ["[预检候选异常]", "[Precheck candidate error]"],
    ["[自建 Worker 探测诊断]", "[Custom Worker probe diagnostics]"],
    ["[检测服务网络]", "[Detection service network]"],
    ["[跳过 Server 候选]", "[Skipping Server candidate]"],
    ["[Server 兜底候选过滤]", "[Server fallback candidate filtering]"],
    ["[下载测速已关闭]", "[Download test disabled]"],
    ["[下载测速完成]", "[Server download test complete]"],
    ["[下载测速失败]", "[Server download test failed]"],
    ["双栈", "Dual-stack"],
    ["机房商宽", "Data center / business broadband"],
    ["商宽机房", "Business broadband / data center"],
    ["机房 / 商宽", "Data center / business broadband"],
    ["机房、商宽", "Data center / business broadband"],
    ["机房宽带", "Data-center broadband"],
    ["商业宽带", "Business broadband"],
    ["企业宽带", "Business broadband"],
    ["机房", "Data center"],
    ["商宽", "Business broadband"],
    ["移动网络", "Mobile network"],
    ["住宅拨号", "Residential dial-up"],
    ["住宅", "Residential"],
    ["VPN 出口", "VPN exit"],
    ["公开代理", "Public proxy"],
    ["Tor 出口", "Tor exit"],
    ["卫星网络", "Satellite network"],
    ["任播网络", "Anycast"],
    ["仅 IPv4", "IPv4 only"],
    ["仅 IPv6", "IPv6 only"],
    ["耗时未知", "Latency unknown"],
    ["[备用 ProxyIP 未通过]", "[Backup ProxyIP failed]"],
    ["[尝试备用 ProxyIP]", "[Trying backup ProxyIP]"],
    ["[ProxyIP 无有效结果]", "[No valid ProxyIP results]"],
    ["[ProxyIP 未获得有效结论]", "[No conclusive ProxyIP result]"],
    ["[出口 IP 情报]", "[Exit IP intelligence]"],
    ["[本机 CDN 检测]", "[Local CDN check]"],
    ["[本机 CDN 检测完成]", "[Local CDN check complete]"],
    ["[检测服务不可用]", "[Detection service unavailable]"],
    ["[检测服务已就绪]", "[Detection service ready]"],
    ["[候选过滤]", "[Candidate filtering]"],
    ["[候选来源读取失败]", "[Failed to read candidate sources]"],
    ["原节点基准测活通过", "original-node baseline passed liveness"],
    ["注入候选测活通过", "injected candidates passed liveness"],
    ["测活失败", "liveness failed"],
    ["节点测活通过", "node liveness passed"],
    ["测活通过", "liveness passed"],
    ["已跳过测速和解锁检测", "speed and availability checks were skipped"],
    ["OpenAI=Web 检测通过", "OpenAI=Web check passed"],
    ["Cookie / 客户端地区信号至少一项通过", "at least one Cookie / client-region signal passed"],
    ["Google=节点测活通过", "Google=node liveness passed"],
    ["Google=Google 204 测活通过", "Google=Google 204 liveness passed"],
    ["YouTube=", "YouTube="],
    ["Premium 可用", "Premium available"],
    ["地区支持", "region supported"],
    ["标题可访问", "title accessible"],
    ["页面返回 region =", "page returned region ="],
    ["Muse AI 可访问", "Muse AI accessible"],
    ["ChatGPT Cloudflare Trace 请求失败", "ChatGPT Cloudflare Trace request failed"],
    ["gstatic 测活请求失败", "gstatic liveness request failed"],
    ["无法连接 Google 204", "Unable to reach Google 204"],
    ["连接失败", "connection failed"],
    ["代理连接未建立", "proxy connection was not established"],
    ["无法创建代理客户端", "Unable to create proxy client"],
    ["没有取得检测结果", "No check result was received"],
    ["已保留为未检测", "retained as unchecked"],
    ["继续检测其余候选", "continuing with the remaining candidates"],
    ["Cloudflare Trace 通过", "Cloudflare Trace passed"],
    ["Google 204 失败", "Google 204 failed"],
    ["Google 204 测活通过", "Google 204 liveness passed"],
    ["正在替换客户端连接 EdgeTunnel 的 Server 地址", "Replacing the Server address used by the client to connect to EdgeTunnel"],
    ["已切换到最快可用 Server", "switched to the fastest available Server"],
    ["保留已完成结果", "completed results were retained"],
    ["Cloudflare 官方 IPv4 网段", "Cloudflare official IPv4 ranges"],
    ["盲扫", "blind scan"],
    ["Cloudflare 官方 IPv6 网段", "Cloudflare official IPv6 ranges"],
    ["Cloudflare 官方 CDN 网段", "Cloudflare official CDN ranges"],
    ["Cloudflare 官方网段", "Cloudflare official ranges"],
    ["Cloudflare 官方 网段", "Cloudflare official ranges"],
    ["Cloudflare 官方", "Cloudflare official"],
    ["IP 列表", "IP list"],
    ["IP列表", "IP list"],
  ];
  let localized = source;
  for (const [zh, en] of fragments) localized = localized.replaceAll(zh, en);
  if (localized !== source) {
    localized = localized.replaceAll("；", "; ").replaceAll("，", ", ").replaceAll("、", ", ");
    return localized;
  }

  match = source.match(/^([\d,]+)\s*个 IP$/);
  if (match) return `${match[1]} IPs`;
  match = source.match(/^已选\s*([\d,]+)\s*项$/);
  if (match) return `${match[1]} selected`;
  return undefined;
}

function translateText(source: string): string {
  if (currentLocale === "zh-CN") return source;
  return EN[source] ?? translateDynamic(source) ?? source;
}

function shouldSkipText(node: Text): boolean {
  const parent = node.parentElement;
  if (!parent) return true;
  return Boolean(parent.closest("script, style, textarea, input, code, pre, [contenteditable='true'], [data-i18n-skip='true'], #logBox"));
}

function visitText(node: Text) {
  if (shouldSkipText(node)) return;
  let state = textStates.get(node);
  if (!state) {
    state = { original: recoverLocalizedSource(node.data), rendered: node.data };
    textStates.set(node, state);
  } else if (node.data !== state.rendered) {
    // Application code has replaced this text node since the previous locale pass.
    state.original = recoverLocalizedSource(node.data);
    state.rendered = node.data;
  }
  if (!state.original.trim()) {
    state.rendered = state.original;
    return;
  }
  const leading = state.original.match(/^\s*/)?.[0] || "";
  const trailing = state.original.match(/\s*$/)?.[0] || "";
  const content = state.original.slice(leading.length, state.original.length - trailing.length);
  const next = `${leading}${translateText(content)}${trailing}`;
  if (node.data !== next) {
    state.rendered = next;
    node.data = next;
  } else {
    state.rendered = node.data;
  }
}

const TRANSLATABLE_ATTRIBUTES = ["aria-label", "aria-description", "title", "placeholder", "alt", "data-label", "value"] as const;
function visitAttributes(element: Element) {
  let states = attributeStates.get(element);
  if (!states) {
    states = new Map();
    attributeStates.set(element, states);
  }
  for (const attr of TRANSLATABLE_ATTRIBUTES) {
    if (!element.hasAttribute(attr)) continue;
    if (attr === "value" && element instanceof HTMLInputElement && !["button", "submit", "reset"].includes(element.type)) continue;
    const current = element.getAttribute(attr) || "";
    let state = states.get(attr);
    if (!state) {
      state = { original: recoverLocalizedSource(current), rendered: current };
      states.set(attr, state);
    } else if (current !== state.rendered) {
      state.original = recoverLocalizedSource(current);
      state.rendered = current;
    }
    const next = translateText(state.original);
    if (current !== next) {
      element.setAttribute(attr, next);
      state.rendered = next;
    } else {
      state.rendered = current;
    }
  }
}

function walk(root: Node) {
  if (root.nodeType === Node.TEXT_NODE) {
    visitText(root as Text);
    return;
  }
  if (root.nodeType !== Node.ELEMENT_NODE && root.nodeType !== Node.DOCUMENT_NODE) return;
  const element = root instanceof Element ? root : null;
  if (element) visitAttributes(element);
  for (const child of Array.from(root.childNodes)) walk(child);
}

// App controls and result cards are frequently created or updated after the
// initial locale pass. Observe those mutations so late-rendered text and
// translatable attributes use the selected language without requiring a tab
// switch or a component-specific refresh hook.
let dynamicI18nObserver: MutationObserver | null = null;
function observeDynamicI18n() {
  if (dynamicI18nObserver || typeof MutationObserver === "undefined" || !document.documentElement) return;
  dynamicI18nObserver = new MutationObserver(records => {
    for (const record of records) {
      if (record.type === "childList") {
        for (const added of Array.from(record.addedNodes)) walk(added);
      } else if (record.type === "characterData") {
        visitText(record.target as Text);
      } else if (record.type === "attributes" && record.target instanceof Element) {
        visitAttributes(record.target);
      }
    }
  });
  dynamicI18nObserver.observe(document.documentElement, {
    subtree: true,
    childList: true,
    characterData: true,
    attributes: true,
    attributeFilter: [...TRANSLATABLE_ATTRIBUTES],
  });
}

function syncLanguageControls() {
  document.querySelectorAll<HTMLButtonElement>("[data-language-option]").forEach(button => {
    const selected = button.dataset.languageOption === preference;
    button.classList.toggle("active", selected);
    button.setAttribute("aria-pressed", String(selected));
  });
}

export function setLanguagePreference(next: LanguagePreference) {
  preference = next;
  try { localStorage.setItem(STORAGE_KEY, next); } catch { /* storage may be unavailable */ }
  currentLocale = next === "auto" ? detectLocale() : next;
  applyLocale();
}

export function getLanguagePreference(): LanguagePreference {
  return preference;
}

export function getCurrentLocale(): AppLocale {
  return currentLocale;
}

export function t(source: string): string {
  const translated = translateText(source);
  if (currentLocale === "en" && translated !== source) {
    translatedTextSources.set(translated, source);
    if (translatedTextSources.size > 4096) {
      const oldest = translatedTextSources.keys().next().value;
      if (oldest !== undefined) translatedTextSources.delete(oldest);
    }
  }
  return translated;
}

export function applyLocale() {
  currentLocale = preference === "auto" ? detectLocale() : preference;
  applying = true;
  document.documentElement.lang = currentLocale;
  document.documentElement.dataset.locale = currentLocale;
  walk(document);
  syncLanguageControls();
  applying = false;
  window.dispatchEvent(new CustomEvent("app:locale-changed", { detail: { locale: currentLocale } }));
}

export function initI18n() {
  preference = getPreference();
  applyLocale();
  observeDynamicI18n();

  document.querySelectorAll<HTMLButtonElement>("[data-language-option]").forEach(button => {
    button.addEventListener("click", () => {
      const value = button.dataset.languageOption;
      if (value === "auto" || value === "zh-CN" || value === "en") setLanguagePreference(value);
    });
  });

  window.addEventListener("languagechange", () => {
    if (preference === "auto") applyLocale();
  });

  if (typeof MutationObserver !== "undefined") {
    const localeObserver = new MutationObserver(records => {
      if (applying) return;
      for (const record of records) {
        if (record.type === "characterData" && record.target instanceof Text) {
          visitText(record.target);
        } else if (record.type === "attributes" && record.target instanceof Element) {
          visitAttributes(record.target);
        } else if (record.type === "childList") {
          record.addedNodes.forEach(node => walk(node));
        }
      }
    });
    localeObserver.observe(document.body, {
      subtree: true,
      childList: true,
      characterData: true,
      attributes: true,
      attributeFilter: [...TRANSLATABLE_ATTRIBUTES],
    });
  }
}
