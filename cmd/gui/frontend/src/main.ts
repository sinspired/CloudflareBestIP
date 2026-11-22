import { Events } from "@wailsio/runtime";
import { ScanService } from "../bindings/github.com/sinspired/CloudflareBestIP/internal/scanservice";

type ScanProgress = { phase: string; done: number; total: number; alive: number; qualified: number; message?: string };
type ScanResult = { ip: string; port: number; tls: boolean; dataCenter: string; region: string; country: string; city: string; latencyMs: number; tcpLatencyMs: number; downloadSpeed: number; ispType?: string; ispSource?: string; ipCountryCode?: string; ipNative: boolean; ipNativeKnown: boolean; speedTested: boolean; speedPartial: boolean; speedError?: string; qualified: boolean };
type ScanSummary = {
  stopped: boolean; total: number; alive: number; qualified: number; outputFile: string; elapsedSeconds: number;
  results: ScanResult[];
};
type ScanOptions = {
  inputFile: string; directIP: string; port: number; maxThreads: number; speedTestThreads: number;
  speedLimit: number; requestNum: number; enableTLS: boolean; tcpLimit: number; httpLimit: number;
  lossLimit: number; speedTestURL: string; sniDomain: string; tcpAttempts: number; speedTestRounds: number;
  multipleNum: number; countries: string; excludedCountries: string; cidrSamples: number; maxCandidates: number;
  downloadTestAll: boolean; ipInfoAPIKey: string; ipInfoAPIKeyProxyCheck: string; ipInfoAPIKeyIPLocate: string; ipInfoAPIKeyIPData: string;
};
type IPLibraryInfo = { id: string; label: string; description: string; format: string };

const form = document.querySelector<HTMLFormElement>("#scanForm")!;
const startButton = document.querySelector<HTMLButtonElement>("#startButton")!;
const stopButton = document.querySelector<HTMLButtonElement>("#stopButton")!;
const runState = document.querySelector<HTMLElement>("#runState")!;
const logBox = document.querySelector<HTMLElement>("#logBox")!;
const resultBody = document.querySelector<HTMLTableSectionElement>("#resultBody")!;
const resultHead = document.querySelector<HTMLTableSectionElement>("#resultHead")!;
const workspaceGrid = document.querySelector<HTMLElement>("#workspaceGrid")!;
const resultSection = document.querySelector<HTMLElement>("#resultSection")!;
const logSection = document.querySelector<HTMLElement>("#logSection")!;
const toggleLogButton = document.querySelector<HTMLButtonElement>("#toggleLog")!;
const resultFilter = document.querySelector<HTMLSelectElement>("#resultFilter")!;
const librarySelect = document.querySelector<HTMLSelectElement>("#librarySelect")!;
const inputFile = document.querySelector<HTMLInputElement>("#inputFile")!;
const sourceDescription = document.querySelector<HTMLElement>("#sourceDescription")!;
let libraries: IPLibraryInfo[] = [];
let running = false;
let stopping = false;
let formEdited = false;
let lastSummary: ScanSummary | null = null;
const logHistory: string[] = [];
const maxLogHistory = 10000;
type ResultSortKey = "ip" | "location" | "ispType" | "tcpLatencyMs" | "latencyMs" | "downloadSpeed";
type ResultSortState = { key: ResultSortKey; direction: 1 | -1 } | null;
let resultSort: ResultSortState = null;
const resultSortDefaults: Record<ResultSortKey, 1 | -1> = {
  ip: 1, location: 1, ispType: 1, tcpLatencyMs: 1, latencyMs: 1, downloadSpeed: -1,
};
const naturalCollator = new Intl.Collator("zh-CN", { numeric: true, sensitivity: "base" });

const fallbackOptions: ScanOptions = {
  inputFile: "all", directIP: "", port: 443, maxThreads: 200,
  speedTestThreads: 1, speedLimit: 5, requestNum: 6, enableTLS: true,
  tcpLimit: 2000, httpLimit: 9999, lossLimit: 0.5,
  speedTestURL: "speed.cloudflare.com/__down?bytes=200000000", sniDomain: "", tcpAttempts: 4, speedTestRounds: 1,
  multipleNum: 1, countries: "", excludedCountries: "", cidrSamples: 64, maxCandidates: 5000,
  downloadTestAll: false, ipInfoAPIKey: "", ipInfoAPIKeyProxyCheck: "", ipInfoAPIKeyIPLocate: "", ipInfoAPIKeyIPData: "",
};

const byId = <T extends HTMLElement>(id: string) => document.getElementById(id) as T;
const value = (id: string) => byId<HTMLInputElement>(id).value;
const setValue = (id: string, v: string | number) => { byId<HTMLInputElement>(id).value = String(v); };
const checked = (id: string) => byId<HTMLInputElement>(id).checked;

function setRunning(next: boolean) {
  running = next;
  if (!next) stopping = false;
  startButton.disabled = next;
  stopButton.disabled = !next || stopping;
  stopButton.textContent = stopping ? "正在停止…" : "停止";
  const completed = !next && lastSummary !== null;
  const finalStopped = completed && lastSummary!.stopped;
  runState.textContent = stopping ? "正在停止" : next ? "运行中" : completed ? (finalStopped ? "已停止" : "已完成") : "待命";
  runState.classList.toggle("running", next && !stopping);
  runState.classList.toggle("stopping", stopping);
  runState.classList.toggle("completed", completed && !finalStopped);
  runState.classList.toggle("stopped", finalStopped);
  byId<HTMLElement>("connectionText").textContent = stopping ? "正在收集已完成结果" : next ? "引擎运行中" : completed ? (finalStopped ? "已停止，结果已保留" : "上次测速已完成") : "引擎就绪";
  byId<HTMLElement>("connectionDot").style.background = next ? "#ba8b4a" : "#78947d";
  byId<HTMLElement>("dockState").textContent = stopping ? "正在整理结果" : next ? "测速进行中" : completed ? (finalStopped ? "已停止 · 结果已保留" : "测速完成") : "准备就绪";
  byId<HTMLElement>("dockDetail").textContent = stopping ? "停止后保留已完成的检测结果" : next ? "正在执行连接检测与测速" : completed ? `${lastSummary!.results.length} 条检测结果 · ${lastSummary!.elapsedSeconds.toFixed(1)} 秒` : "配置参数后开始测速";
  byId<HTMLElement>("dockIndicator").classList.toggle("running", next && !stopping);
  byId<HTMLElement>("dockIndicator").classList.toggle("stopping", stopping);
}

function activateResultsView(scrollToResults = false) {
  workspaceGrid.dataset.mobileTab = "activity";
  document.querySelectorAll<HTMLButtonElement>("#mobileTabs button").forEach(button => {
    button.classList.toggle("active", button.dataset.tab === "activity");
  });

  if (scrollToResults && window.matchMedia("(max-width: 760px)").matches) {
    window.requestAnimationFrame(() => {
      const top = resultSection.getBoundingClientRect().top + window.scrollY - 10;
      window.scrollTo({ top: Math.max(0, top), behavior: "smooth" });
    });
  }
}

function addLog(message: string) {
  logHistory.push(message);
  if (logHistory.length > maxLogHistory) logHistory.splice(0, logHistory.length - maxLogHistory);
  const empty = logBox.querySelector(".log-empty");
  empty?.remove();
  const line = document.createElement("div");
  line.className = "log-line";
  line.textContent = message;
  logBox.appendChild(line);
  while (logBox.childElementCount > 160) logBox.firstElementChild?.remove();
  logBox.scrollTop = logBox.scrollHeight;
}

function updateProgress(p: ScanProgress) {
  const percent = p.total > 0 ? Math.min(100, Math.round(p.done / p.total * 100)) : 0;
  byId<HTMLElement>("dockProgress").style.width = `${percent}%`;
  byId<HTMLElement>("dockPercent").textContent = `${percent}%`;

  const phaseTitles: Record<string, string> = {
    prepare: "准备测速任务",
    latency: "TCP / HTTP 延迟检测",
    speed: "下载速度测试",
    complete: "测速完成",
  };
  const title = phaseTitles[p.phase] || "测速进行中";
  byId<HTMLElement>("dockState").textContent = title;
  if (p.phase === "prepare") {
    byId<HTMLElement>("dockDetail").textContent = p.message || "正在读取 IP 数据";
  } else if (p.phase === "latency") {
    byId<HTMLElement>("dockDetail").textContent = `已检测 ${p.done.toLocaleString()} / ${p.total.toLocaleString()} · 存活 ${p.alive.toLocaleString()} 个`;
  } else if (p.phase === "speed") {
    byId<HTMLElement>("dockDetail").textContent = `已测速 ${p.done.toLocaleString()} / ${p.total.toLocaleString()} · 存活 ${p.alive.toLocaleString()} · 达标 ${p.qualified.toLocaleString()} 个`;
  } else if (p.phase === "complete") {
    byId<HTMLElement>("dockProgress").style.width = "100%";
    byId<HTMLElement>("dockPercent").textContent = "100%";
  }

  if (p.phase === "latency") byId<HTMLElement>("metricTotal").textContent = p.total.toLocaleString();
  byId<HTMLElement>("metricAlive").textContent = p.alive.toLocaleString();
  byId<HTMLElement>("metricQualified").textContent = p.qualified.toLocaleString();
}

function filteredResults(): ScanResult[] {
  if (!lastSummary) return [];
  return resultFilter.value === "qualified"
    ? lastSummary.results.filter(item => item.qualified)
    : lastSummary.results;
}

function sortResultValue(item: ScanResult, key: ResultSortKey): string | number | null {
  switch (key) {
    case "ip": return item.ip;
    case "location": return [item.country, item.dataCenter, item.city].filter(Boolean).join(" / ");
    case "ispType": return item.ispType || "";
    case "tcpLatencyMs": return item.tcpLatencyMs;
    case "latencyMs": return item.latencyMs;
    case "downloadSpeed": return !item.speedTested || Boolean(item.speedError) ? null : item.downloadSpeed;
  }
}

function sortedResults(items: ScanResult[]): ScanResult[] {
  if (!resultSort) return items;
  const { key, direction } = resultSort;
  return items.map((item, index) => ({ item, index, value: sortResultValue(item, key) }))
    .sort((a, b) => {
      // Missing speed values stay at the bottom in both sort directions.
      if (a.value === null && b.value !== null) return 1;
      if (a.value !== null && b.value === null) return -1;
      if (a.value === null && b.value === null) return a.index - b.index;
      let compared = 0;
      if (typeof a.value === "number" && typeof b.value === "number") {
        compared = a.value - b.value;
      } else {
        compared = naturalCollator.compare(String(a.value ?? ""), String(b.value ?? ""));
      }
      return compared === 0 ? a.index - b.index : compared * direction;
    })
    .map(entry => entry.item);
}

function updateSortHeaders() {
  resultHead.querySelectorAll<HTMLButtonElement>("button[data-sort]").forEach(button => {
    const key = button.dataset.sort as ResultSortKey;
    const th = button.closest("th");
    const active = resultSort?.key === key;
    if (th) th.setAttribute("aria-sort", active ? (resultSort!.direction === 1 ? "ascending" : "descending") : "none");
    const indicator = button.querySelector<HTMLElement>(".sort-indicator");
    if (indicator) indicator.textContent = active ? (resultSort!.direction === 1 ? "▲" : "▼") : "↕";
    button.classList.toggle("active", active);
  });
}

function formatSpeed(speed: number): string {
  if (speed < 0.01) return speed.toFixed(6);
  if (speed < 1) return speed.toFixed(4);
  return speed.toFixed(2);
}

function formatEndpoint(item: ScanResult): string {
  const ip = item.ip.includes(":") && !item.ip.startsWith("[") ? `[${item.ip}]` : item.ip;
  return `${ip}:${item.port}`;
}

function edgeTunnelRemark(item: ScanResult): string {
  const protocol = item.tls ? "TLS" : "NoTLS";
  const location = [item.country, item.dataCenter].filter(Boolean).join("-") || item.dataCenter || item.country;
  const city = item.city || item.region;
  const speed = item.speedTested
    ? (item.speedError ? "测速失败" : `${formatSpeed(item.downloadSpeed)}MB/s`)
    : "未测速";
  const isp = item.ispType ? `${item.ipCountryCode || "IP"}-${item.ispType}` : "";
  return [protocol, location, city, isp, speed, `${item.latencyMs}ms`].filter(Boolean).join("|");
}

function edgeTunnelText(items: ScanResult[]): string {
  return items.map(item => `${formatEndpoint(item)}#${edgeTunnelRemark(item)}`).join("\n");
}

function csvCell(value: string | number | boolean): string {
  const text = String(value ?? "");
  return /[",\r\n]/.test(text) ? `"${text.replace(/"/g, '""')}"` : text;
}

function resultsCSV(items: ScanResult[]): string {
  const rows: (string | number | boolean)[][] = [
    ["IP地址", "端口", "TLS", "数据中心", "地区", "国家", "城市", "IP类型", "IP国别", "IP原生属性", "检测数据源", "TCP延迟(ms)", "HTTP延迟(ms)", "下载速度(MB/s)", "测速状态", "优选达标"],
  ];
  for (const item of items) {
    rows.push([
      item.ip, item.port, item.tls, item.dataCenter, item.region, item.country, item.city,
      item.ispType || "", item.ipCountryCode || "", item.ipNativeKnown ? (item.ipNative ? "原生" : "广播") : "未知", item.ispSource || "",
      item.tcpLatencyMs, item.latencyMs, item.speedTested ? item.downloadSpeed : "",
      !item.speedTested ? "未测速" : item.speedError ? "失败" : item.speedPartial ? "采样" : "完成",
      item.qualified,
    ]);
  }
  return "\uFEFF" + rows.map(row => row.map(csvCell).join(",")).join("\r\n");
}

function updateResultActions() {
  const available = filteredResults().length > 0;
  for (const id of ["copyResults", "downloadTxt", "downloadCsv"]) {
    byId<HTMLButtonElement>(id).disabled = !available;
  }
}

function renderSummary(summary: ScanSummary) {
  byId<HTMLElement>("metricTotal").textContent = summary.total.toLocaleString();
  byId<HTMLElement>("metricAlive").textContent = summary.alive.toLocaleString();
  byId<HTMLElement>("metricQualified").textContent = summary.qualified.toLocaleString();
  byId<HTMLElement>("metricTime").textContent = `${summary.elapsedSeconds.toFixed(1)}s`;
  byId<HTMLElement>("metricOutput").textContent = summary.outputFile || "请使用下方下载按钮导出结果";
  resultBody.replaceChildren();
  const items = sortedResults(filteredResults());
  byId<HTMLElement>("resultCount").textContent = resultFilter.value === "qualified"
    ? `${items.length} 条达标 / ${summary.results.length} 条有效`
    : `${items.length} 条有效节点`;
  if (!items.length) {
    const row = resultBody.insertRow();
    const cell = row.insertCell();
    cell.colSpan = 6;
    cell.className = "table-empty";
    cell.textContent = summary.alive === 0 ? "没有发现可用节点" : resultFilter.value === "qualified" ? "当前没有达到速度阈值的节点；可切换为全部有效节点导出。" : "没有可展示的检测结果";
    updateResultActions();
    return;
  }
  for (const item of items) {
    const row = resultBody.insertRow();
    const ip = row.insertCell(); ip.textContent = formatEndpoint(item);
    const locationText = [item.country, item.dataCenter, item.city].filter(Boolean).join(" / ") || "未知";
    const location = row.insertCell(); location.textContent = locationText; location.title = locationText;
    const isp = row.insertCell();
    isp.textContent = item.ispType || "—";
    const nativeLabel = item.ipNativeKnown ? (item.ipNative ? "原生" : "广播") : "原生属性未知";
    isp.title = item.ispSource
      ? [item.ispSource, item.ipCountryCode, nativeLabel].filter(Boolean).join(" · ")
      : "未配置 API 或未获取到 IP 分类";
    ip.title = formatEndpoint(item);
    const tcp = row.insertCell(); tcp.textContent = `${item.tcpLatencyMs} ms`;
    const http = row.insertCell(); http.textContent = `${item.latencyMs} ms`;
    const speed = row.insertCell();
    if (!item.speedTested) {
      speed.textContent = "未测速";
    } else if (item.speedError) {
      speed.textContent = "测速失败";
      speed.title = item.speedError;
    } else {
      const value = document.createElement("span");
      value.className = `speed-value${item.speedPartial ? " speed-partial" : ""}${item.qualified ? " speed-qualified" : ""}`;
      value.textContent = `${formatSpeed(item.downloadSpeed)} MB/s`;
      value.title = [item.speedPartial ? "部分采样" : "完整采样", item.qualified ? "达到速度阈值" : "未达到速度阈值"].join(" · ");
      speed.appendChild(value);
    }
  }
  updateResultActions();
}

async function copyText(text: string): Promise<boolean> {
  try {
    if (navigator.clipboard?.writeText) {
      await navigator.clipboard.writeText(text);
      return true;
    }
  } catch { /* Fall back to the WebView-compatible copy path below. */ }
  const textarea = document.createElement("textarea");
  textarea.value = text;
  textarea.setAttribute("readonly", "");
  textarea.style.position = "fixed";
  textarea.style.opacity = "0";
  document.body.appendChild(textarea);
  textarea.select();
  const copied = document.execCommand("copy");
  textarea.remove();
  return copied;
}


async function copyResults() {
  const items = sortedResults(filteredResults());
  if (!items.length) return;
  const copied = await copyText(edgeTunnelText(items));
  const button = byId<HTMLButtonElement>("copyResults");
  const original = button.textContent || "复制 TXT";
  button.textContent = copied ? "已复制" : "复制失败";
  window.setTimeout(() => { button.textContent = original; }, 1400);
  if (!copied) addLog("复制检测结果失败：当前 WebView 未授权剪贴板访问。");
}

async function downloadResults(kind: "txt" | "csv") {
  const items = sortedResults(filteredResults());
  if (!items.length) return;
  const suffix = resultFilter.value === "qualified" ? "qualified" : "all";
  const filename = kind === "txt"
    ? `CloudflareBestIP-${suffix}-Edgetunnel.txt`
    : `CloudflareBestIP-${suffix}.csv`;
  const content = kind === "txt" ? edgeTunnelText(items) : resultsCSV(items);
  try {
    const path = await ScanService.SaveResults(content, filename, kind) as string;
    if (path) addLog(`检测结果已保存：${path}`);
  } catch (error) {
    addLog(`保存结果失败：${String(error)}`);
  }
}

function readOptions(): ScanOptions {
  return {
    inputFile: value("inputFile").trim(), directIP: value("directIP").trim(),
    sniDomain: value("sniDomain").trim(), tcpAttempts: Number(value("tcpAttempts")), speedTestRounds: Number(value("speedTestRounds")),
    port: Number(value("port")), maxThreads: Number(value("maxThreads")),
    speedTestThreads: Number(value("speedTestThreads")), speedLimit: Number(value("speedLimit")),
    requestNum: Number(value("requestNum")), enableTLS: checked("enableTLS"),
    tcpLimit: Number(value("tcpLimit")), httpLimit: Number(value("httpLimit")),
    lossLimit: Number(value("lossLimit")), speedTestURL: value("speedTestURL").trim(),
    multipleNum: Number(value("multipleNum")), countries: value("countries").trim(),
    excludedCountries: value("excludedCountries").trim(), cidrSamples: Number(value("cidrSamples")), maxCandidates: Number(value("maxCandidates")),
    downloadTestAll: checked("downloadTestAll"), ipInfoAPIKey: value("ipInfoAPIKey").trim(),
    ipInfoAPIKeyProxyCheck: value("ipInfoAPIKeyProxyCheck").trim(),
    ipInfoAPIKeyIPLocate: value("ipInfoAPIKeyIPLocate").trim(),
    ipInfoAPIKeyIPData: value("ipInfoAPIKeyIPData").trim(),
  };
}

function selectSource(file: string) {
  inputFile.value = file;
  const library = libraries.find(item => item.id === file);
  if (file === "all") {
    librarySelect.value = "all";
    sourceDescription.textContent = "依次获取全部内置地址库，合并并去重；候选总数受上方“候选 IP 总数上限”控制。";
  } else if (library) {
    librarySelect.value = library.id;
    sourceDescription.textContent = `${library.description} · ${library.format}`;
  } else {
    librarySelect.value = "__local";
    sourceDescription.textContent = /^https?:\/\//i.test(file)
      ? "自定义 HTTP(S) 地址；开始时下载到临时目录，并验证内容确实包含 IP。"
      : file ? "本地文件或自定义路径；程序不会覆盖该文件。" : "请选择内置地址库、浏览本地文件或粘贴 HTTP(S) 地址。";
  }
}

async function loadLibraries() {
  try {
    libraries = await ScanService.GetIPLibraries() as IPLibraryInfo[];
    byId<HTMLElement>("libraryCount").textContent = `内置 ${libraries.length} 个`;
    librarySelect.replaceChildren();
    const all = document.createElement("option");
    all.value = "all";
    all.textContent = "全部内置 IP 库（合并去重）";
    librarySelect.appendChild(all);
    for (const library of libraries) {
      const option = document.createElement("option");
      option.value = library.id;
      option.textContent = library.label;
      librarySelect.appendChild(option);
    }
    const local = document.createElement("option");
    local.value = "__local";
    local.textContent = "本地文件 / 自定义 URL";
    librarySelect.appendChild(local);
    selectSource(inputFile.value || fallbackOptions.inputFile);
  } catch (error) {
    addLog(`读取内置 IP 库清单失败：${String(error)}`);
    selectSource(inputFile.value || fallbackOptions.inputFile);
  }
}

function applyDefaults(defaults: ScanOptions) {
  for (const key of ["port", "maxThreads", "speedTestThreads", "speedLimit", "requestNum", "sniDomain", "tcpAttempts", "speedTestRounds", "tcpLimit", "httpLimit", "lossLimit", "speedTestURL", "multipleNum", "cidrSamples", "maxCandidates", "countries", "excludedCountries", "ipInfoAPIKey", "ipInfoAPIKeyProxyCheck", "ipInfoAPIKeyIPLocate", "ipInfoAPIKeyIPData"] as const) {
    setValue(key, defaults[key] ?? fallbackOptions[key]);
  }
  selectSource(defaults.inputFile || fallbackOptions.inputFile);
  byId<HTMLInputElement>("enableTLS").checked = defaults.enableTLS;
  byId<HTMLInputElement>("downloadTestAll").checked = defaults.downloadTestAll;
}

async function loadDefaults() {
  try {
    const defaults = await ScanService.GetDefaults() as ScanOptions;
    if (!formEdited && !running) applyDefaults({ ...fallbackOptions, ...defaults });
  } catch (error) {
    addLog(`无法从 Go 服务读取默认配置，已使用内置默认值：${String(error)}`);
  }
}

async function startScan() {
  if (running) return;
  const options = readOptions();
  if (!options.directIP && !options.inputFile) {
    addLog("请填写 IP 文件路径，或输入需要直接检测的 IP。");
    return;
  }
  if (options.port < 1 || options.port > 65535 || options.maxThreads < 1 || options.requestNum < 1 || options.speedTestThreads < 0 || !Number.isSafeInteger(options.maxCandidates) || options.maxCandidates < 0 || options.tcpAttempts < 1 || options.tcpAttempts > 10 || options.speedTestRounds < 1 || options.speedTestRounds > 5) {
    addLog("端口、并发、候选上限（0 表示不限制）、TCP 采样次数或下载测速轮数参数无效。");
    return;
  }
  lastSummary = null;
  logSection.classList.remove("expanded");
  logSection.classList.add("collapsed");
  toggleLogButton.textContent = "展开日志";
  toggleLogButton.setAttribute("aria-expanded", "false");
  resultFilter.value = "all";
  updateResultActions();
  byId<HTMLElement>("resultCount").textContent = "等待检测结果";
  logHistory.length = 0;
  logBox.replaceChildren();
  resultBody.replaceChildren();
  byId<HTMLElement>("metricTotal").textContent = "—";
  byId<HTMLElement>("metricAlive").textContent = "0";
  byId<HTMLElement>("metricQualified").textContent = "0";
  byId<HTMLElement>("metricTime").textContent = "—";
  byId<HTMLElement>("metricOutput").textContent = "正在运行";
  byId<HTMLElement>("dockProgress").style.width = "0%";
  byId<HTMLElement>("dockPercent").textContent = "0%";
  setRunning(true);
  addLog("正在向 Go 引擎提交测速任务...");
  try {
    await ScanService.Start(options);
    addLog("Go 引擎已接收任务，正在准备 IP 列表。");
    activateResultsView();
  } catch (error) {
    setRunning(false);
    addLog(`启动失败：${String(error)}`);
  }
}

librarySelect.addEventListener("change", () => {
  const selected = librarySelect.value;
  const library = libraries.find(item => item.id === selected);
  if (selected === "all") selectSource("all");
  else if (library) selectSource(library.id);
  else selectSource("");
  formEdited = true;
});
inputFile.addEventListener("input", () => {
  const sourceValue = inputFile.value.trim();
  const library = libraries.find(item => item.id === sourceValue);
  if (sourceValue === "all") {
    librarySelect.value = "all";
    sourceDescription.textContent = "依次获取全部内置地址库，合并并去重；候选总数受上方“候选 IP 总数上限”控制。";
  } else if (library) {
    librarySelect.value = library.id;
    sourceDescription.textContent = `${library.description} · ${library.format}`;
  } else {
    librarySelect.value = "__local";
    const source = inputFile.value.trim();
    sourceDescription.textContent = /^https?:\/\//i.test(source)
      ? "自定义 HTTP(S) 地址；开始时下载到临时目录，并验证内容确实包含 IP。"
      : source ? "本地文件或自定义路径；程序不会覆盖该文件。" : "请选择内置地址库、浏览本地文件或粘贴 HTTP(S) 地址。";
  }
  formEdited = true;
});
byId<HTMLButtonElement>("chooseFile").addEventListener("click", async () => {
  try {
    const path = await ScanService.ChooseInputFile() as string;
    if (path) {
      selectSource(path);
      formEdited = true;
      addLog(`已选择本地 IP 文件：${path}`);
    }
  } catch (error) {
    addLog(`打开文件选择器失败：${String(error)}`);
  }
});

startButton.addEventListener("click", () => { void startScan(); });
form.noValidate = true;
form.addEventListener("input", () => { formEdited = true; });
form.addEventListener("submit", event => { event.preventDefault(); void startScan(); });

stopButton.addEventListener("click", async () => {
  if (!running || stopping) return;
  stopping = true;
  setRunning(true);
  addLog("已请求停止，正在等待当前检测任务收尾并整理已完成结果…");
  try { await ScanService.Stop(); } catch (error) {
    stopping = false;
    setRunning(true);
    addLog(`停止请求失败：${String(error)}`);
  }
});

async function copyLogHistory() {
  const text = logHistory.join("\n");
  if (!text) {
    addLog("当前没有可复制的日志。");
    return;
  }
  const button = byId<HTMLButtonElement>("copyLog");
  const copied = await copyText(text);
  const previous = button.textContent || "复制日志";
  button.textContent = copied ? "已复制" : "复制失败";
  button.classList.toggle("copied", copied);
  if (!copied) addLog("复制日志失败：当前 WebView 未授权剪贴板访问。");
  window.setTimeout(() => {
    button.textContent = previous;
    button.classList.remove("copied");
  }, 1400);
}

byId<HTMLButtonElement>("copyLog").addEventListener("click", () => { void copyLogHistory(); });
byId<HTMLButtonElement>("clearLog").addEventListener("click", () => {
  logHistory.length = 0;
  logBox.innerHTML = '<div class="log-empty">运行信息将在这里显示</div>';
});
resultFilter.addEventListener("change", () => {
  if (lastSummary) renderSummary(lastSummary);
});
resultHead.addEventListener("click", event => {
  const button = (event.target as HTMLElement).closest<HTMLButtonElement>("button[data-sort]");
  if (!button) return;
  const key = button.dataset.sort as ResultSortKey;
  const direction: 1 | -1 = resultSort?.key === key
    ? (resultSort.direction === 1 ? -1 : 1)
    : resultSortDefaults[key];
  resultSort = { key, direction };
  updateSortHeaders();
  if (lastSummary) renderSummary(lastSummary);
});
byId<HTMLButtonElement>("copyResults").addEventListener("click", () => { void copyResults(); });
byId<HTMLButtonElement>("downloadTxt").addEventListener("click", () => { void downloadResults("txt"); });
byId<HTMLButtonElement>("downloadCsv").addEventListener("click", () => { void downloadResults("csv"); });

toggleLogButton.addEventListener("click", () => {
  const expanded = logSection.classList.toggle("expanded");
  logSection.classList.toggle("collapsed", !expanded);
  toggleLogButton.textContent = expanded ? "收起日志" : "展开日志";
  toggleLogButton.setAttribute("aria-expanded", String(expanded));
  if (expanded) logBox.scrollTop = logBox.scrollHeight;
});

document.querySelectorAll<HTMLButtonElement>("#mobileTabs button").forEach(button => {
  button.addEventListener("click", () => {
    workspaceGrid.dataset.mobileTab = button.dataset.tab || "config";
    document.querySelectorAll<HTMLButtonElement>("#mobileTabs button").forEach(item => item.classList.toggle("active", item === button));
  });
});

const eventData = <T,>(event: unknown): T => {
  if (event && typeof event === "object" && "data" in event) return (event as { data: T }).data;
  return event as T;
};

try {
  Events.On("scan:state", event => setRunning(Boolean(eventData<{ running: boolean }>(event).running)));
  Events.On("scan:progress", event => updateProgress(eventData<ScanProgress>(event)));
  Events.On("scan:log", event => addLog(eventData<{ message: string }>(event).message));
  Events.On("scan:error", event => {
    const message = eventData<{ message: string }>(event).message;
    addLog(`错误：${message}`);
    byId<HTMLElement>("metricOutput").textContent = "执行失败";
  });
  Events.On("scan:complete", event => {
    const summary = eventData<ScanSummary>(event);
    lastSummary = summary;
    // scan:complete may arrive before the deferred scan:state(false) event.
    // Update the status immediately so the UI never remains in "running".
    setRunning(false);
    renderSummary(summary);
    addLog(summary.stopped
      ? `已停止：共检测 ${summary.total} 个 IP，发现 ${summary.alive} 个有效节点，保留 ${summary.results.length} 条已收集结果。`
      : `完成：${summary.alive}/${summary.total} 个 IP 存活，优选 ${summary.qualified} 个。`);
    byId<HTMLElement>("dockState").textContent = summary.stopped ? "已停止 · 结果已保留" : "测速完成";
    byId<HTMLElement>("dockDetail").textContent = `${summary.results.length} 条检测结果 · ${summary.elapsedSeconds.toFixed(1)} 秒`;
    byId<HTMLElement>("metricOutput").textContent = summary.outputFile || "尚未生成结果文件";
    if (!summary.stopped) updateProgress({ phase: "complete", done: 1, total: 1, alive: summary.alive, qualified: summary.qualified });
    activateResultsView(true);
  });
} catch (error) {
  addLog(`事件监听初始化失败：${String(error)}`);
}

window.addEventListener("error", event => addLog(`前端异常：${event.message}`));
window.addEventListener("unhandledrejection", event => addLog(`异步异常：${String(event.reason)}`));

updateResultActions();
updateSortHeaders();
applyDefaults(fallbackOptions);
void loadDefaults();
void loadLibraries();
