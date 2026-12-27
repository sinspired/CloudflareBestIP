export type AppLocale = "zh-CN" | "en";
export type LanguagePreference = "auto" | AppLocale;

import { EN } from "./i18n/en";

const STORAGE_KEY = "cfbestip.language-preference.v1";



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
  match = source.match(/^候选已生成：([\d,]+) 个唯一 IP，([\d,]+) 个 IP:端口任务；候选上限：(.+)。开始检测…$/);
  if (match) return `Candidates ready: ${match[1]} unique IPs, ${match[2]} IP:port targets; limit: ${translateText(match[3])}. Starting checks…`;
  match = source.match(/^CIDR：([\d,]+) 个前缀，共 ([\d,]+) 个 IPv4、([\d,]+) 个 IPv6；候选预算 ([\d,]+)。$/);
  if (match) return `CIDR: ${match[1]} prefixes, ${match[2]} IPv4 and ${match[3]} IPv6 addresses; candidate budget: ${match[4]}.`;
  match = source.match(/^来源 (.*)：生成 ([\d,]+) 个候选 IP（([\d,]+) 个 IP:端口任务）$/);
  if (match) return `Source ${translateText(match[1])}: ${match[2]} candidate IPs (${match[3]} IP:port targets)`;
  match = source.match(/^\[自定义 CIDR\] (.*)：共 ([\d,]+) 个 IP，本次展开 ([\d,]+) 个（受候选上限限制）。$/);
  if (match) return `[Custom CIDR] ${match[1]}: ${match[2]} IPs total; expanded ${match[3]} (candidate limit applied).`;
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
  match = source.match(/^已切换至 (.*)，即将改用 CIDR 扫描。$/);
  if (match) return `Switched to ${translateText(match[1])}; restarting with a CIDR scan.`;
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
  match = source.match(/^已选择 ([\d,]+) 项：本地文件 ([\d,]+)，链接 ([\d,]+)，手动 IP 列表 ([\d,]+)\/([\d,]+)。$/);
  if (match) return `Selected ${match[1]} items: ${match[2]} local files, ${match[3]} links, manual IP lists ${match[4]}/${match[5]}.`;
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
  match = source.match(/^手动 IP · ([\d,]+) 条地址规则（支持 CIDR \/ 通配符）$/);
  if (match) return `Manual IP · ${match[1]} address rules (CIDR / wildcards supported)`;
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
  match = source.match(/^已达到测速打标目标（([\d,]+) 个），测速提前结束$/);
  if (match) return `Speed-test qualification target reached (${match[1]}); speed testing ended early`;
  match = source.match(/^已达测速打标目标（([\d,]+)）$/);
  if (match) return `Speed-test qualification target reached (${match[1]})`;
  match = source.match(/^可用目标已达到上限 ([\d,]+)；停止派发后续候选，保留已完成任务中延迟较低的 ([\d,]+) 个目标（本批共完成 ([\d,]+) 个可用目标）。$/);
  if (match) return `Available-target limit reached (${match[1]}). Further candidates were not dispatched; the ${match[2]} lowest-latency targets were kept from ${match[3]} completed available targets.`;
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
  match = source.match(/^当前「(.+)」没有可用候选。可改用「(.+)」CIDR 扫描。$/);
  if (match) return `No candidates for “${translateText(match[1])}”. Try a CIDR scan from “${translateText(match[2])}”.`;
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
