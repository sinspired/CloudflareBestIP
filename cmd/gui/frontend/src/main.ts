import { Events, Window } from "@wailsio/runtime";
import { ScanService } from "../bindings/github.com/sinspired/CloudflareBestIP/internal/scanservice";

// Flexbox gap support appeared later than CSS Grid gap in Chromium.
// Enable the CSS margin fallback only on WebViews that fail this layout test.
function supportsFlexGap(): boolean {
  const probe = document.createElement("div");
  const first = document.createElement("div");
  const second = document.createElement("div");
  probe.style.display = "flex";
  probe.style.flexDirection = "column";
  probe.style.rowGap = "1px";
  probe.style.position = "absolute";
  probe.style.visibility = "hidden";
  first.style.height = "1px";
  second.style.height = "1px";
  probe.appendChild(first);
  probe.appendChild(second);
  document.body.appendChild(probe);
  const supported = probe.scrollHeight === 3;
  document.body.removeChild(probe);
  return supported;
}

if (!supportsFlexGap()) document.documentElement.classList.add("no-flex-gap");

const isTouchMac = navigator.platform === "MacIntel" && navigator.maxTouchPoints > 1;
const isMobileRuntime = /Android|iPhone|iPad|iPod/i.test(navigator.userAgent) || isTouchMac;
const isWindowsDesktop = /Windows NT/i.test(navigator.userAgent) && !isMobileRuntime;
document.documentElement.classList.toggle("is-mobile", isMobileRuntime);
document.documentElement.classList.toggle("is-desktop", !isMobileRuntime);

function setupWindowControls() {
  if (isMobileRuntime) return;
  const minimiseButtons = document.querySelectorAll<HTMLButtonElement>("[data-window-action='minimise']");
  const maximiseButtons = document.querySelectorAll<HTMLButtonElement>("[data-window-action='maximise']");
  const closeButtons = document.querySelectorAll<HTMLButtonElement>("[data-window-action='close']");
  if (!minimiseButtons.length && !maximiseButtons.length && !closeButtons.length) return;

  const runWindowAction = async (action: () => unknown) => {
    try {
      await action();
    } catch (error) {
      console.warn("窗口操作失败", error);
    }
  };

  const updateMaximiseState = async () => {
    try {
      const maximised = await Window.IsMaximised();
      maximiseButtons.forEach(button => {
        button.setAttribute("aria-label", maximised ? "还原" : "最大化");
        button.title = maximised ? "还原" : "最大化";
        button.innerHTML = maximised
          ? '<svg viewBox="0 0 16 16" aria-hidden="true"><rect x="5.5" y="2.5" width="8" height="8" rx=".8"/><path d="M10.5 5.5v7a1 1 0 0 1-1 1h-7a1 1 0 0 1-1-1v-7a1 1 0 0 1 1-1h7"/></svg>'
          : '<svg viewBox="0 0 16 16" aria-hidden="true"><rect x="3.5" y="3.5" width="9" height="9" rx=".8"/></svg>';
      });
    } catch {
      // The frontend can also be opened in a regular browser during development.
    }
  };

  minimiseButtons.forEach(button => button.addEventListener("click", () => {
    void runWindowAction(() => Window.Minimise());
  }));
  maximiseButtons.forEach(button => button.addEventListener("click", () => {
    void runWindowAction(async () => {
      if (await Window.IsMaximised()) await Window.Restore();
      else await Window.Maximise();
      await updateMaximiseState();
    });
  }));
  closeButtons.forEach(button => button.addEventListener("click", () => {
    void runWindowAction(() => Window.Close());
  }));

  // Windows handles caption double-click natively for WebView2 app regions.
  // Other desktop platforms need the equivalent behaviour in the web layer.
  if (!isWindowsDesktop && !isMobileRuntime) {
    document.querySelectorAll<HTMLElement>(".desktop-titlebar, .topbar").forEach(titlebar => {
      titlebar.addEventListener("dblclick", event => {
        const target = event.target as Element | null;
        if (target?.closest("a, button, input, select, textarea, .accent-picker")) return;
        void runWindowAction(async () => {
          if (await Window.IsMaximised()) await Window.Restore();
          else await Window.Maximise();
          await updateMaximiseState();
        });
      });
    });
  }

  window.addEventListener("resize", () => { void updateMaximiseState(); });
  void updateMaximiseState();
}

setupWindowControls();

type ScanProgress = { phase: string; done: number; total: number; alive: number; qualified: number; message?: string };
type ScanResult = { ip: string; port: number; tls: boolean; dataCenter: string; region: string; country: string; city: string; latencyMs: number; tcpLatencyMs: number; downloadSpeed: number; ispType?: string; ispOrg?: string; ispAsn?: string; ispSource?: string; ipNative: boolean; ipNativeKnown: boolean; cloudflareIPKnown: boolean; cloudflareOfficial: boolean; speedTested: boolean; speedPartial: boolean; speedError?: string; qualified: boolean };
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
  workerEndpoint?: string; workerToken?: string; workerProvider?: "auto" | "cmliu" | "toicf"; proxyIPCandidates?: string; subscriptionInput?: string; proxyIPLibrary?: string; taskMode?: "cdn" | "proxyip" | "mihomo"; mihomoMediaCheck?: boolean; mihomoSpeedTest?: boolean; mihomoMode: "original" | "proxyip"; mihomoConcurrency: number; statusBarTheme?: "light" | "dark";
};
type IPLibraryInfo = { id: string; label: string; description: string; format: string };
type ProxyIPCheckItem = { source: string; candidate: string; success: boolean };
type WorkerExitInfo = { ip?: string; ipType?: string; colo?: string; asn?: number | string; asOrganization?: string; country?: string; region?: string; city?: string; loc?: string };
type WorkerProbeResult = { exit?: WorkerExitInfo; error?: string; status_code?: number; connect_ms?: number | null; tls_ms?: number | null; http_ms?: number | null; target?: string };
type ProxyIPWorkerResult = { candidate: string; success: boolean; proxyIP?: string; portRemote?: number; inferred_stack?: string; supports_ipv4?: boolean; supports_ipv6?: boolean; dual_stack?: boolean; responseTime?: number | string; colo?: string; message?: string; probe_results?: Record<string, WorkerProbeResult>; runtime_error?: string; candidate_ip_family?: string; cloudflare_ip_known?: boolean; cloudflare_official?: boolean };

type ProxyIPTaskSummary = { provider?: string; stopped: boolean; total: number; success: number; runtimeErrors?: number; resolveErrors?: number; elapsedSeconds: number; results: ProxyIPWorkerResult[] | null; serviceError?: string };
type SubscriptionInfo = { nodeCount: number; nodes: { name: string; scheme: string; server: string; port: number; proxyIP?: string; hasUUID: boolean; sni?: string; host?: string; network?: string; hasPath: boolean }[] };
type MihomoResult = { name: string; protocol: string; server: string; port: number; proxyIP?: string; cloudflare: boolean; cfLocation?: string; cfColo?: string; cfExitIP?: string; chatGPT: boolean; openAIWeb: boolean; openAIClient: boolean; youtube?: string; netflix: boolean; disney: boolean; gemini?: string; tiktok?: string; speedMBps?: number; latencyMs: number; success: boolean; error?: string };
type MihomoSummary = { stopped: boolean; total: number; success: number; elapsedSeconds: number; results: MihomoResult[]; serviceError?: string };


const form = document.querySelector<HTMLFormElement>("#scanForm")!;
const startButton = document.querySelector<HTMLButtonElement>("#startButton")!;
const stopButton = document.querySelector<HTMLButtonElement>("#stopButton")!;
const runState = document.querySelector<HTMLElement>("#runState")!;
const logBox = document.querySelector<HTMLElement>("#logBox")!;
const resultBody = document.querySelector<HTMLTableSectionElement>("#resultBody")!;
const resultCards = document.querySelector<HTMLDivElement>("#resultCards")!;
const resultSkeleton = document.querySelector<HTMLElement>("#resultSkeleton")!;
const resultTableWrap = document.querySelector<HTMLElement>("#resultSection .table-wrap")!;
const resultHead = document.querySelector<HTMLTableSectionElement>("#resultHead")!;
const workspaceGrid = document.querySelector<HTMLElement>("#workspaceGrid")!;
const resultSection = document.querySelector<HTMLElement>("#resultSection")!;
const closeLogDrawerButton = document.querySelector<HTMLButtonElement>("#closeLogDrawer")!;
const logDrawerBackdrop = document.querySelector<HTMLElement>("#logDrawerBackdrop")!;
const openLogButton = document.querySelector<HTMLButtonElement>("#openLogButton")!;
const logUnreadBadge = document.querySelector<HTMLElement>("#logUnreadBadge")!;
const logUnreadLabel = document.querySelector<HTMLElement>("#logUnreadLabel")!;
const toastStack = document.querySelector<HTMLElement>("#toastStack")!;
const resultFilter = document.querySelector<HTMLSelectElement>("#resultFilter")!;
const resultSortSelect = document.querySelector<HTMLSelectElement>("#resultSortSelect")!;
const librarySelect = document.querySelector<HTMLSelectElement>("#librarySelect")!;
const proxyipLibrarySelect = document.querySelector<HTMLSelectElement>("#proxyipLibrarySelect")!;
const inputFile = document.querySelector<HTMLInputElement>("#inputFile")!;
const sourceDescription = document.querySelector<HTMLElement>("#sourceDescription")!;
let libraries: IPLibraryInfo[] = [];
let running = false;
let stopping = false;
let taskMode: "cdn" | "proxyip" | "mihomo" = "cdn";
let mihomoMode: "original" | "proxyip" = "original";
let lastProxyIPSummary: ProxyIPTaskSummary | null = null;
let lastMihomoSummary: MihomoSummary | null = null;
let savedProxyIPLibrary = "default";
let settingsSaveTimer: number | undefined;
let settingsReady = false;
let effectiveTheme: "light" | "dark" = "light";
let lastSummary: ScanSummary | null = null;
const logHistory: string[] = [];
const maxLogHistory = 10000;
const maxRenderedLogLines = 1200;
let logHistoryStart = 0;
let pendingLogLines: string[] = [];
let logRenderFrame = 0;
type ResultSortKey = "ip" | "location" | "ispType" | "ispOrg" | "ispAsn" | "tcpLatencyMs" | "latencyMs" | "downloadSpeed";
type ResultSortState = { key: ResultSortKey; direction: 1 | -1 } | null;
let resultSort: ResultSortState = null;
let resultView: "cards" | "list" = window.matchMedia("(min-width: 1101px)").matches ? "list" : "cards";
const selectedResultKeys = new Set<string>();
let selectionAnchorKey = "";
let longPressTimer = 0;
let suppressNextResultClick = false;
let mobileSelectionMode = false;
const resultSortDefaults: Record<ResultSortKey, 1 | -1> = {
  ip: 1, location: 1, ispType: 1, ispOrg: 1, ispAsn: 1, tcpLatencyMs: 1, latencyMs: 1, downloadSpeed: -1,
};
const naturalCollator = new Intl.Collator("zh-CN", { numeric: true, sensitivity: "base" });

type CDNColumnKey = "endpoint" | "location" | "type" | "native" | "tcp" | "http" | "speed" | "status" | "tls" | "company" | "asn";
type CDNColumnSpec = { key: CDNColumnKey; label: string; visibleByDefault: boolean; sortKey?: ResultSortKey; locked?: boolean };
const cdnColumnSpecs: CDNColumnSpec[] = [
  { key: "endpoint", label: "IP:端口", visibleByDefault: true, sortKey: "ip", locked: true },
  { key: "location", label: "地区 / 机房", visibleByDefault: true, sortKey: "location" },
  { key: "type", label: "网络类型", visibleByDefault: true, sortKey: "ispType" },
  { key: "native", label: "IP 属性", visibleByDefault: true },
  { key: "tcp", label: "TCP", visibleByDefault: true, sortKey: "tcpLatencyMs" },
  { key: "http", label: "HTTP", visibleByDefault: true, sortKey: "latencyMs" },
  { key: "speed", label: "速度", visibleByDefault: true, sortKey: "downloadSpeed" },
  { key: "status", label: "状态", visibleByDefault: true },
  { key: "tls", label: "TLS", visibleByDefault: false },
  { key: "company", label: "Company", visibleByDefault: false, sortKey: "ispOrg" },
  { key: "asn", label: "ASN", visibleByDefault: false, sortKey: "ispAsn" },
];
const cdnColumnStorageKey = "cloudflare-best-ip.result-columns.v1";
function loadCDNColumns(): CDNColumnKey[] {
  const defaults = cdnColumnSpecs.filter(item => item.visibleByDefault).map(item => item.key);
  try {
    const stored = window.localStorage.getItem(cdnColumnStorageKey);
    if (!stored) return defaults;
    const parsed: unknown = JSON.parse(stored);
    if (!Array.isArray(parsed)) return defaults;
    const valid = parsed.filter((value): value is CDNColumnKey => cdnColumnSpecs.some(item => item.key === value));
    return Array.from(new Set(["endpoint" as CDNColumnKey, ...valid]));
  } catch {
    return defaults;
  }
}
let visibleCDNColumnKeys = loadCDNColumns();

type SharedColumnSpec = { key: string; label: string; visibleByDefault: boolean; locked?: boolean; sortKey?: ResultSortKey };
const proxyIPColumnSpecs: SharedColumnSpec[] = [
  { key: "candidate", label: "候选地址", visibleByDefault: true, locked: true },
  { key: "status", label: "状态", visibleByDefault: true },
  { key: "family", label: "类型", visibleByDefault: false },
  { key: "official", label: "CF 官方", visibleByDefault: true },
  { key: "stack", label: "协议栈", visibleByDefault: false },
  { key: "ipv4", label: "IPv4 出口", visibleByDefault: false },
  { key: "ipv6", label: "IPv6 出口", visibleByDefault: false },
  { key: "location", label: "出口位置 / 机房", visibleByDefault: true },
  { key: "company", label: "Company", visibleByDefault: false },
  { key: "asn", label: "ASN", visibleByDefault: false },
  { key: "tcp", label: "TCP", visibleByDefault: false },
];
const mihomoColumnSpecs: SharedColumnSpec[] = [
  { key: "name", label: "节点", visibleByDefault: true, locked: true },
  { key: "proxy", label: "ProxyIP", visibleByDefault: true },
  { key: "cloudflare", label: "Cloudflare", visibleByDefault: true },
  { key: "exit", label: "出口 / 机房", visibleByDefault: false },
  { key: "chatgpt", label: "ChatGPT", visibleByDefault: true },
  { key: "platforms", label: "平台", visibleByDefault: false },
  { key: "speed", label: "速度", visibleByDefault: true },
];
const proxyIPColumnStorageKey = "cloudflare-best-ip.proxyip-result-columns.v2";
const mihomoColumnStorageKey = "cloudflare-best-ip.mihomo-result-columns.v2";
const legacyProxyIPColumnStorageKey = "cloudflare-best-ip.proxyip-result-columns.v1";
const legacyMihomoColumnStorageKey = "cloudflare-best-ip.mihomo-result-columns.v1";
function loadSharedColumns(
  specs: SharedColumnSpec[],
  storageKey: string,
  legacyStorageKey: string,
  legacyDefaults: string[],
): string[] {
  const defaults = specs.filter(item => item.visibleByDefault).map(item => item.key);
  const locked = specs.filter(item => item.locked).map(item => item.key);
  const parseStored = (key: string): string[] | null => {
    const stored = window.localStorage.getItem(key);
    if (!stored) return null;
    const parsed: unknown = JSON.parse(stored);
    if (!Array.isArray(parsed)) return null;
    return Array.from(new Set(parsed.filter((value): value is string =>
      typeof value === "string" && specs.some(item => item.key === value),
    )));
  };
  try {
    const current = parseStored(storageKey);
    if (current) return Array.from(new Set([...locked, ...current]));

    const legacy = parseStored(legacyStorageKey);
    if (!legacy) return defaults;
    const wasPreviousDefault = legacy.length === legacyDefaults.length
      && legacyDefaults.every(key => legacy.includes(key));
    const migrated = wasPreviousDefault ? defaults : Array.from(new Set([...locked, ...legacy]));
    window.localStorage.setItem(storageKey, JSON.stringify(migrated));
    return migrated;
  } catch {
    return defaults;
  }
}
let visibleProxyIPColumnKeys = loadSharedColumns(
  proxyIPColumnSpecs,
  proxyIPColumnStorageKey,
  legacyProxyIPColumnStorageKey,
  ["candidate", "status", "family", "official", "stack", "ipv4", "ipv6", "location", "tcp"],
);
let visibleMihomoColumnKeys = loadSharedColumns(
  mihomoColumnSpecs,
  mihomoColumnStorageKey,
  legacyMihomoColumnStorageKey,
  ["name", "proxy", "cloudflare", "exit", "chatgpt", "speed"],
);
function resultColumnSpecs(mode = taskMode): SharedColumnSpec[] {
  return mode === "proxyip" ? proxyIPColumnSpecs : mode === "mihomo" ? mihomoColumnSpecs : cdnColumnSpecs;
}
function visibleResultColumnKeys(mode = taskMode): string[] {
  return mode === "proxyip" ? visibleProxyIPColumnKeys : mode === "mihomo" ? visibleMihomoColumnKeys : visibleCDNColumnKeys;
}
function persistResultColumns(mode: "cdn" | "proxyip" | "mihomo") {
  const key = mode === "proxyip" ? proxyIPColumnStorageKey : mode === "mihomo" ? mihomoColumnStorageKey : cdnColumnStorageKey;
  try { window.localStorage.setItem(key, JSON.stringify(visibleResultColumnKeys(mode))); } catch { /* Storage may be disabled in WebView. */ }
}
function visibleResultColumnCount(mode = taskMode): number {
  return resultColumnSpecs(mode).filter(column => visibleResultColumnKeys(mode).includes(column.key)).length;
}

// Android WebView does not reliably open target=_blank links. Route the
// repository entry points through the Wails native browser bridge on mobile.
if (isMobileRuntime) {
  document.addEventListener("click", event => {
    const target = event.target as HTMLElement | null;
    const link = target?.closest<HTMLAnchorElement>("a.brand-link, a.rail-brand, a.github-link");
    if (!link || !link.href) return;
    event.preventDefault();

    // Use the generated Wails binding so Android opens the system browser,
    // rather than relying on WebView's unreliable target=_blank handling.
    void ScanService.OpenInBrowser(link.href).catch(error => {
      console.error("通过系统浏览器打开 GitHub 仓库失败：", error);
    });
  });
}

const defaultProxyIPWorkerEndpoint = "https://check.proxyip.cmliussss.net";
const edgeTunnelExampleProxyIP = "proxyip.cmliussss.net:443";

const fallbackOptions: ScanOptions = {
  inputFile: "all", directIP: "", port: 443, maxThreads: 200,
  speedTestThreads: 1, speedLimit: 1, requestNum: 6, enableTLS: true,
  tcpLimit: 2000, httpLimit: 9999, lossLimit: 0.5,
  speedTestURL: "speed.cloudflare.com/__down?bytes=200000000", sniDomain: "", tcpAttempts: 4, speedTestRounds: 1,
  multipleNum: 1, countries: "", excludedCountries: "", cidrSamples: 64, maxCandidates: 5000,
  downloadTestAll: false, ipInfoAPIKey: "", ipInfoAPIKeyProxyCheck: "", ipInfoAPIKeyIPLocate: "", ipInfoAPIKeyIPData: "",
  mihomoMode: "original", mihomoConcurrency: 8,
};

const byId = <T extends HTMLElement>(id: string) => document.getElementById(id) as T;
const value = (id: string) => byId<HTMLInputElement>(id).value;
const setValue = (id: string, v: string | number) => { byId<HTMLInputElement>(id).value = String(v); };
const checked = (id: string) => byId<HTMLInputElement>(id).checked;

function updateModeToolbar() {
  document.querySelectorAll<HTMLButtonElement>(".task-mode-switch button").forEach(button => {
    const selected = button.dataset.mode === taskMode;
    button.disabled = running;
    button.setAttribute("aria-pressed", String(selected));
    const label = button.dataset.label || button.textContent?.trim() || "该模式";
    button.setAttribute("aria-label", label);
    button.title = running ? "检测期间不能切换模式" : `切换到${label}`;
  });
  byId<HTMLElement>("taskModeToolbar").dataset.mode = taskMode;
}

function setRunning(next: boolean) {
  running = next;
  if (!next) stopping = false;
  startButton.disabled = next;
  stopButton.disabled = !next || stopping;
  stopButton.textContent = stopping ? "正在停止…" : "停止";
  document.querySelectorAll<HTMLInputElement | HTMLTextAreaElement | HTMLSelectElement | HTMLButtonElement>(
    "#configurationPanel input, #configurationPanel textarea, #configurationPanel select, #configurationPanel button",
  ).forEach(control => { control.disabled = next; });
  const completed = !next && (taskMode === "cdn" ? lastSummary !== null : taskMode === "proxyip" ? lastProxyIPSummary !== null : lastMihomoSummary !== null);
  const stoppedResult = taskMode === "cdn" ? Boolean(lastSummary?.stopped) : taskMode === "proxyip" ? Boolean(lastProxyIPSummary?.stopped) : Boolean(lastMihomoSummary?.stopped);
  const finalStopped = completed && stoppedResult;
  runState.textContent = stopping ? "正在停止" : next ? "运行中" : completed ? (finalStopped ? "已停止" : "已完成") : "待命";
  runState.classList.toggle("running", next && !stopping);
  runState.classList.toggle("stopping", stopping);
  runState.classList.toggle("completed", completed && !finalStopped);
  runState.classList.toggle("stopped", finalStopped);
  byId<HTMLElement>("dockState").textContent = stopping ? "正在整理结果" : next ? (taskMode === "proxyip" ? "Worker ProxyIP 检测中" : taskMode === "mihomo" ? "Mihomo 真实代理检测中" : "CDN IP 测速中") : completed ? (finalStopped ? "已停止 · 结果已保留" : "检测完成") : "准备就绪";
  const elapsed = taskMode === "cdn" ? lastSummary?.elapsedSeconds : taskMode === "proxyip" ? lastProxyIPSummary?.elapsedSeconds : lastMihomoSummary?.elapsedSeconds;
  const count = taskMode === "cdn" ? (lastSummary?.results.length || 0) : taskMode === "proxyip" ? (lastProxyIPSummary?.results?.length || 0) : (lastMihomoSummary?.results?.length || 0);
  byId<HTMLElement>("dockDetail").textContent = stopping ? "停止后保留已完成的检测结果" : next ? (taskMode === "proxyip" ? "正在 Cloudflare Worker 网络中检测候选" : taskMode === "mihomo" ? "正在通过 Mihomo 节点访问 Cloudflare / OpenAI / 媒体平台" : "正在执行连接检测与测速") : completed ? `${count} 条检测结果 · ${(elapsed || 0).toFixed(1)} 秒` : "配置参数后开始检测";
  byId<HTMLElement>("dockIndicator").classList.toggle("running", next && !stopping);
  byId<HTMLElement>("dockIndicator").classList.toggle("stopping", stopping);
  updateModeToolbar();
}

function activateResultsView(scrollToResults = false) {
  workspaceGrid.dataset.mobileTab = "results";
  document.querySelectorAll<HTMLButtonElement>("#mobileTabs button").forEach(button => {
    button.classList.toggle("active", button.dataset.tab === "results");
  });

  if (scrollToResults && window.matchMedia("(max-width: 760px)").matches) {
    window.requestAnimationFrame(() => {
      const top = resultSection.getBoundingClientRect().top + window.scrollY - 10;
      window.scrollTo({ top: Math.max(0, top), behavior: "smooth" });
    });
  }
}

type UnreadLogLevel = "normal" | "warning" | "error";

let unreadLogCount = 0;
let unreadLogLevel: UnreadLogLevel = "normal";
let unreadLogUpdateFrame = 0;
updateUnreadLogUI();

function clearChildren(element: Element) {
  while (element.firstChild) element.removeChild(element.firstChild);
}

type CustomSelectState = {
  select: HTMLSelectElement;
  wrapper: HTMLDivElement;
  trigger: HTMLButtonElement;
  valueLabel: HTMLSpanElement;
  panel: HTMLDivElement;
  open: boolean;
  observer?: MutationObserver;
};

const customSelectStates: CustomSelectState[] = [];
let lastAnyTouchStartAt = 0;
let lastCustomSelectScrollEndAt = 0;
const nativeSelectValueDescriptor = Object.getOwnPropertyDescriptor(HTMLSelectElement.prototype, "value");

type CustomSelectScrollSnapshot = {
  scrollY: number;
  body: { position: string; top: string; left: string; right: string; width: string; overflow: string };
  htmlOverflow: string;
};
let customSelectScrollSnapshot: CustomSelectScrollSnapshot | null = null;

function lockCustomSelectBackground() {
  if (customSelectScrollSnapshot) return;
  const body = document.body;
  const html = document.documentElement;
  const scrollY = window.pageYOffset || html.scrollTop || 0;
  customSelectScrollSnapshot = {
    scrollY,
    body: {
      position: body.style.position,
      top: body.style.top,
      left: body.style.left,
      right: body.style.right,
      width: body.style.width,
      overflow: body.style.overflow,
    },
    htmlOverflow: html.style.overflow,
  };
  // Fix the body in place rather than relying on overflow:hidden alone. Older
  // Android WebViews can still propagate nested-list momentum to the document.
  body.style.position = "fixed";
  body.style.top = `-${scrollY}px`;
  body.style.left = "0";
  body.style.right = "0";
  body.style.width = "100%";
  body.style.overflow = "hidden";
  html.style.overflow = "hidden";
}

function unlockCustomSelectBackground() {
  const snapshot = customSelectScrollSnapshot;
  if (!snapshot || customSelectStates.some(state => state.open)) return;
  customSelectScrollSnapshot = null;
  const body = document.body;
  const html = document.documentElement;
  body.style.position = snapshot.body.position;
  body.style.top = snapshot.body.top;
  body.style.left = snapshot.body.left;
  body.style.right = snapshot.body.right;
  body.style.width = snapshot.body.width;
  body.style.overflow = snapshot.body.overflow;
  html.style.overflow = snapshot.htmlOverflow;
  window.scrollTo(0, snapshot.scrollY);
}

function closeCustomSelect(state: CustomSelectState, returnFocus = false) {
  if (!state.open) return;
  state.open = false;
  state.panel.hidden = true;
  state.trigger.setAttribute("aria-expanded", "false");
  state.trigger.classList.remove("is-open");
  unlockCustomSelectBackground();
  if (returnFocus) state.trigger.focus();
}

function closeAllCustomSelects(except?: CustomSelectState) {
  for (const state of customSelectStates) {
    if (state !== except) closeCustomSelect(state);
  }
}

function positionCustomSelect(state: CustomSelectState) {
  const rect = state.trigger.getBoundingClientRect();
  const viewportWidth = window.innerWidth || document.documentElement.clientWidth;
  const viewportHeight = window.innerHeight || document.documentElement.clientHeight;
  const availableBelow = Math.max(0, viewportHeight - rect.bottom - 10);
  const availableAbove = Math.max(0, rect.top - 10);
  const estimatedHeight = Math.min(320, Math.max(96, state.select.options.length * 38 + 8));
  const openAbove = availableBelow < Math.min(estimatedHeight, 210) && availableAbove > availableBelow;
  const available = openAbove ? availableAbove : availableBelow;
  const panelHeight = Math.max(80, Math.min(320, Math.max(available - 6, 80)));
  const minimumWidth = state.select.id === "resultFilter" ? 150 : 220;
  const panelWidth = Math.min(Math.max(rect.width, minimumWidth), Math.max(160, viewportWidth - 16));
  const left = Math.max(8, Math.min(rect.left, viewportWidth - panelWidth - 8));
  const top = openAbove
    ? Math.max(8, rect.top - panelHeight - 6)
    : Math.min(viewportHeight - panelHeight - 8, rect.bottom + 6);

  state.panel.style.left = `${left}px`;
  state.panel.style.top = `${Math.max(8, top)}px`;
  state.panel.style.width = `${panelWidth}px`;
  state.panel.style.maxHeight = `${panelHeight}px`;
}

function selectCustomOption(state: CustomSelectState, index: number) {
  const option = state.select.options[index];
  if (!option || option.disabled || state.select.disabled) return;
  state.select.selectedIndex = index;
  state.select.dispatchEvent(new Event("change", { bubbles: true }));
  syncCustomSelect(state);
  closeCustomSelect(state, true);
}

function focusCustomOption(state: CustomSelectState, index: number, direction: 1 | -1 = 1) {
  const options = state.panel.querySelectorAll<HTMLElement>('[role="option"]');
  if (!options.length) return;
  const boundedIndex = Math.max(0, Math.min(options.length - 1, index));
  let focusIndex = boundedIndex;
  while (focusIndex >= 0 && focusIndex < options.length && options[focusIndex].getAttribute("aria-disabled") === "true") {
    focusIndex += direction;
  }
  if (focusIndex < 0 || focusIndex >= options.length) {
    focusIndex = boundedIndex;
    while (focusIndex >= 0 && focusIndex < options.length && options[focusIndex].getAttribute("aria-disabled") === "true") {
      focusIndex -= direction;
    }
  }
  if (focusIndex < 0 || focusIndex >= options.length || options[focusIndex].getAttribute("aria-disabled") === "true") return;
  options[focusIndex].focus();
  const optionRect = options[focusIndex].getBoundingClientRect();
  const panelRect = state.panel.getBoundingClientRect();
  if (optionRect.bottom > panelRect.bottom) state.panel.scrollTop += optionRect.bottom - panelRect.bottom;
  else if (optionRect.top < panelRect.top) state.panel.scrollTop -= panelRect.top - optionRect.top;
}

function syncCustomSelect(state: CustomSelectState) {
  const selected = state.select.options[state.select.selectedIndex];
  const label = selected ? (selected.textContent || selected.value).trim() : "请选择";
  state.valueLabel.textContent = label;
  state.trigger.title = label;
  state.trigger.disabled = state.select.disabled;
  state.trigger.setAttribute("aria-label", state.select.getAttribute("aria-label") || state.wrapper.getAttribute("aria-label") || label);
  state.panel.setAttribute("aria-label", state.select.getAttribute("aria-label") || label);

  clearChildren(state.panel);
  for (let index = 0; index < state.select.options.length; index++) {
    const option = state.select.options[index];
    const item = document.createElement("div");
    item.className = "custom-select-option";
    item.setAttribute("role", "option");
    item.setAttribute("aria-selected", String(index === state.select.selectedIndex));
    item.tabIndex = -1;
    item.textContent = (option.textContent || option.value).trim();
    if (option.disabled) {
      item.setAttribute("aria-disabled", "true");
      item.classList.add("is-disabled");
    }
    item.addEventListener("click", () => selectCustomOption(state, index));
    item.addEventListener("keydown", event => {
      const currentIndex = index;
      if (event.key === "ArrowDown") {
        event.preventDefault();
        focusCustomOption(state, currentIndex + 1, 1);
      } else if (event.key === "ArrowUp") {
        event.preventDefault();
        focusCustomOption(state, currentIndex - 1, -1);
      } else if (event.key === "Home") {
        event.preventDefault();
        focusCustomOption(state, 0);
      } else if (event.key === "End") {
        event.preventDefault();
        focusCustomOption(state, state.select.options.length - 1);
      } else if (event.key === "Enter" || event.key === " ") {
        event.preventDefault();
        selectCustomOption(state, currentIndex);
      } else if (event.key === "Escape") {
        event.preventDefault();
        closeCustomSelect(state, true);
      }
    });
    state.panel.appendChild(item);
  }
  if (state.open) positionCustomSelect(state);
}

function openCustomSelect(state: CustomSelectState) {
  if (state.select.disabled || state.select.options.length === 0) return;
  closeAllCustomSelects(state);
  state.open = true;
  lockCustomSelectBackground();
  state.panel.hidden = false;
  state.trigger.classList.add("is-open");
  state.trigger.setAttribute("aria-expanded", "true");
  positionCustomSelect(state);
  // Do not move DOM focus into a fixed-position option when opened by touch.
  // Some older Android WebViews scroll the document to the focused option,
  // which can move the trigger and cause the scroll listener to close the list.
  const selectedIndex = state.select.selectedIndex >= 0 ? state.select.selectedIndex : 0;
  const selectedOption = state.panel.querySelectorAll<HTMLElement>('[role="option"]')[selectedIndex];
  if (selectedOption) {
    const panelHeight = state.panel.clientHeight;
    const optionTop = selectedOption.offsetTop;
    const optionBottom = optionTop + selectedOption.offsetHeight;
    if (optionTop < state.panel.scrollTop) state.panel.scrollTop = optionTop;
    else if (optionBottom > state.panel.scrollTop + panelHeight) {
      state.panel.scrollTop = optionBottom - panelHeight;
    }
  }
}

function enhanceCustomSelect(select: HTMLSelectElement) {
  if (select.dataset.customized === "true") return;
  const wrapper = document.createElement("div");
  wrapper.className = `custom-select custom-select-${select.id || "control"}`;
  const associatedLabel = select.id
    ? document.querySelector<HTMLLabelElement>(`label[for="${select.id}"]`)
    : null;
  const accessibleName = select.getAttribute("aria-label") || associatedLabel?.textContent?.trim() || select.id || "选择选项";
  wrapper.setAttribute("aria-label", accessibleName);

  const trigger = document.createElement("button");
  trigger.type = "button";
  trigger.className = "custom-select-trigger";
  trigger.setAttribute("aria-haspopup", "listbox");
  trigger.setAttribute("aria-expanded", "false");
  const valueLabel = document.createElement("span");
  valueLabel.className = "custom-select-value";
  const arrow = document.createElement("span");
  arrow.className = "custom-select-arrow";
  arrow.setAttribute("aria-hidden", "true");
  trigger.appendChild(valueLabel);
  trigger.appendChild(arrow);

  const panel = document.createElement("div");
  panel.className = "custom-select-listbox";
  panel.id = `custom-select-${select.id || customSelectStates.length}-listbox`;
  panel.setAttribute("role", "listbox");
  panel.setAttribute("aria-label", accessibleName);
  trigger.setAttribute("aria-controls", panel.id);
  panel.hidden = true;

  // Old Android WebViews may ignore overscroll-behavior and chain a touch
  // gesture from the fixed listbox to the document. Predict the next scroll
  // position before the browser applies it; when the gesture would cross an
  // edge, consume it here and clamp the listbox instead of scrolling the page.
  let lastTouchY = 0;
  let panelTouchMoved = false;
  panel.addEventListener("touchstart", event => {
    if (event.touches.length === 1) {
      lastTouchY = event.touches[0].clientY;
      panelTouchMoved = false;
    }
  }, { passive: true });
  panel.addEventListener("touchmove", event => {
    if (event.touches.length !== 1) return;
    const currentY = event.touches[0].clientY;
    const deltaY = currentY - lastTouchY;
    lastTouchY = currentY;
    if (Math.abs(deltaY) > 4) panelTouchMoved = true;

    const maxScrollTop = Math.max(0, panel.scrollHeight - panel.clientHeight);
    const nextScrollTop = panel.scrollTop - deltaY;
    // Consume movement at the exact edge as well as movement beyond it.
    // Some older Android WebViews dispatch the synthetic click that closes a
    // popup before a second overscroll event is delivered.
    const pullingPastTop = panel.scrollTop <= 0 && deltaY > 0;
    const pushingPastBottom = panel.scrollTop >= maxScrollTop && deltaY < 0;
    if (maxScrollTop <= 1 || nextScrollTop < 0 || nextScrollTop > maxScrollTop || pullingPastTop || pushingPastBottom) {
      if (event.cancelable) event.preventDefault();
      panel.scrollTop = Math.max(0, Math.min(maxScrollTop, nextScrollTop));
    }
  }, { passive: false });
  const finishPanelTouch = () => {
    if (panelTouchMoved) lastCustomSelectScrollEndAt = Date.now();
    panelTouchMoved = false;
  };
  panel.addEventListener("touchend", finishPanelTouch, { passive: true });
  panel.addEventListener("touchcancel", finishPanelTouch, { passive: true });
  panel.addEventListener("wheel", event => {
    const maxScrollTop = Math.max(0, panel.scrollHeight - panel.clientHeight);
    const nextScrollTop = panel.scrollTop + event.deltaY;
    if (maxScrollTop <= 1 || nextScrollTop < 0 || nextScrollTop > maxScrollTop) {
      event.preventDefault();
      panel.scrollTop = Math.max(0, Math.min(maxScrollTop, nextScrollTop));
    }
  }, { passive: false });

  // Android WebView may synthesize a click after a touch-scroll gesture. If
  // that click is retargeted to the page instead of the listbox, the global
  // outside-click handler would close the popup. A new touchstart (real tap)
  // clears this guard, so selecting an item or dismissing by a later tap still
  // works normally.

  const parent = select.parentNode;
  if (!parent) return;
  parent.insertBefore(wrapper, select);
  wrapper.appendChild(select);
  wrapper.appendChild(trigger);
  document.body.appendChild(panel);
  select.dataset.customized = "true";
  select.classList.add("custom-select-native");
  select.setAttribute("aria-hidden", "true");
  select.tabIndex = -1;

  const state: CustomSelectState = { select, wrapper, trigger, valueLabel, panel, open: false };
  customSelectStates.push(state);
  if (associatedLabel) {
    associatedLabel.addEventListener("click", event => {
      event.preventDefault();
      event.stopPropagation();
      if (state.open) closeCustomSelect(state);
      else openCustomSelect(state);
    });
  }
  trigger.addEventListener("click", event => {
    event.stopPropagation();
    if (state.open) closeCustomSelect(state);
    else openCustomSelect(state);
  });
  trigger.addEventListener("keydown", event => {
    if (event.key === "ArrowDown" || event.key === "ArrowUp") {
      event.preventDefault();
      openCustomSelect(state);
      focusCustomOption(state, event.key === "ArrowUp" ? state.select.options.length - 1 : Math.max(0, state.select.selectedIndex));
    } else if (event.key === "Escape") {
      closeCustomSelect(state);
    }
  });
  select.addEventListener("change", () => syncCustomSelect(state));

  // Keep the custom face in sync with existing code that assigns select.value.
  if (nativeSelectValueDescriptor && nativeSelectValueDescriptor.get && nativeSelectValueDescriptor.set) {
    try {
      Object.defineProperty(select, "value", {
        configurable: true,
        enumerable: true,
        get: function () { return nativeSelectValueDescriptor.get!.call(select); },
        set: function (nextValue: string) {
          nativeSelectValueDescriptor.set!.call(select, nextValue);
          syncCustomSelect(state);
        },
      });
    } catch { /* MutationObserver and change events remain as fallback. */ }
  }
  if (typeof MutationObserver !== "undefined") {
    state.observer = new MutationObserver(() => syncCustomSelect(state));
    state.observer.observe(select, { childList: true, subtree: true, characterData: true, attributes: true });
  }
  syncCustomSelect(state);
}

for (const select of Array.from(document.querySelectorAll<HTMLSelectElement>("select"))) enhanceCustomSelect(select);

document.addEventListener("touchstart", () => {
  lastAnyTouchStartAt = Date.now();
}, { capture: true, passive: true });

// Capture phase is essential here: a synthetic click can be dispatched on an
// option before a bubbling document listener runs. Suppress it before the
// option's click handler can select an item or the outside-click handler closes
// the list. A subsequent deliberate tap starts a new touch and is unaffected.
document.addEventListener("click", event => {
  if (lastCustomSelectScrollEndAt > 0 &&
      Date.now() - lastCustomSelectScrollEndAt < 1200 &&
      lastAnyTouchStartAt < lastCustomSelectScrollEndAt) {
    if (event.cancelable) event.preventDefault();
    event.stopImmediatePropagation();
  }
}, true);

document.addEventListener("click", event => {
  const target = event.target as Node | null;
  if (!target) return;
  for (const state of customSelectStates) {
    if (state.open && !state.wrapper.contains(target) && !state.panel.contains(target)) closeCustomSelect(state);
  }
});
// While a custom list is open, lock touch scrolling outside that list. This
// is required for older Android WebViews where edge overscroll can otherwise
// scroll the page and synthesize an outside click that dismisses the popup.
document.addEventListener("touchmove", event => {
  const target = event.target as Node | null;
  const openState = customSelectStates.find(state => state.open);
  if (!openState || (target && openState.panel.contains(target))) return;
  if (event.cancelable) event.preventDefault();
}, { capture: true, passive: false });

document.addEventListener("wheel", event => {
  const target = event.target as Node | null;
  const openState = customSelectStates.find(state => state.open);
  if (!openState || (target && openState.panel.contains(target))) return;
  event.preventDefault();
}, { capture: true, passive: false });

let customSelectRepositionFrame = 0;
document.addEventListener("scroll", event => {
  const target = event.target as Node | null;
  for (const state of customSelectStates) {
    if (!state.open || (target && (target === state.panel || state.panel.contains(target)))) continue;
    // Do not dismiss on document scroll. Keep the popup anchored to its trigger;
    // this is safer than closing during Android's touch-scroll event sequence.
    if (!customSelectRepositionFrame) {
      customSelectRepositionFrame = window.requestAnimationFrame(() => {
        customSelectRepositionFrame = 0;
        for (const current of customSelectStates) if (current.open) positionCustomSelect(current);
      });
    }
  }
}, true);
let customSelectResizeFrame = 0;
const repositionOpenCustomSelects = () => {
  if (customSelectResizeFrame) return;
  customSelectResizeFrame = window.requestAnimationFrame(() => {
    customSelectResizeFrame = 0;
    for (const state of customSelectStates) {
      if (state.open) positionCustomSelect(state);
    }
  });
};
// Android WebView can emit resize while a nested scrolling surface settles.
// Resizing must never dismiss an open list; only explicit user actions close it.
window.addEventListener("resize", repositionOpenCustomSelects);
window.addEventListener("orientationchange", repositionOpenCustomSelects);

// Fixed-capacity ring buffer: avoid shifting 10,000 entries on every new log line.
function storeLogMessage(message: string) {
  if (logHistory.length < maxLogHistory) {
    logHistory.push(message);
    return;
  }
  logHistory[logHistoryStart] = message;
  logHistoryStart = (logHistoryStart + 1) % maxLogHistory;
}

function getRecentLogLines(limit: number): string[] {
  const count = Math.min(logHistory.length, limit);
  if (count <= 0) return [];
  const start = logHistory.length < maxLogHistory
    ? logHistory.length - count
    : (logHistoryStart + logHistory.length - count) % maxLogHistory;
  const lines: string[] = [];
  for (let index = 0; index < count; index++) {
    lines.push(logHistory[(start + index) % maxLogHistory]);
  }
  return lines;
}

function isLogNearBottom(): boolean {
  return logBox.scrollHeight - logBox.scrollTop - logBox.clientHeight <= 36;
}

function createLogLine(message: string): HTMLElement {
  const line = document.createElement("div");
  line.className = "log-line";
  line.textContent = message;
  return line;
}

function renderLogHistory(scrollToBottom = false) {
  if (logRenderFrame) {
    window.cancelAnimationFrame(logRenderFrame);
    logRenderFrame = 0;
  }
  pendingLogLines = [];
  const fragment = document.createDocumentFragment();
  const visibleLines = getRecentLogLines(maxRenderedLogLines);
  if (visibleLines.length === 0) {
    const empty = document.createElement("div");
    empty.className = "log-empty";
    empty.textContent = "运行信息将在这里显示";
    fragment.appendChild(empty);
  } else {
    for (const message of visibleLines) fragment.appendChild(createLogLine(message));
  }
  clearChildren(logBox);
  logBox.appendChild(fragment);
  if (scrollToBottom) logBox.scrollTop = logBox.scrollHeight;
}

function flushPendingLogLines() {
  logRenderFrame = 0;
  if (logDrawerBackdrop.hidden || pendingLogLines.length === 0) {
    pendingLogLines = [];
    return;
  }

  const followTail = isLogNearBottom();
  const oldScrollTop = logBox.scrollTop;
  const fragment = document.createDocumentFragment();
  const empty = logBox.querySelector(".log-empty");
  if (empty && empty.parentNode) empty.parentNode.removeChild(empty);
  for (const message of pendingLogLines) fragment.appendChild(createLogLine(message));
  pendingLogLines = [];
  logBox.appendChild(fragment);

  let removedHeight = 0;
  while (logBox.childElementCount > maxRenderedLogLines) {
    const first = logBox.firstElementChild;
    if (!first) break;
    removedHeight += first.getBoundingClientRect().height;
    logBox.removeChild(first);
  }
  if (followTail) logBox.scrollTop = logBox.scrollHeight;
  else if (removedHeight > 0) logBox.scrollTop = Math.max(0, oldScrollTop - removedHeight);
}

function scheduleLogRender(message: string) {
  pendingLogLines.push(message);
  if (!logRenderFrame) logRenderFrame = window.requestAnimationFrame(flushPendingLogLines);
}

function updateUnreadLogUI() {
  const hasUnread = unreadLogCount > 0;
  const levelLabels: Record<UnreadLogLevel, string> = {
    normal: "普通日志",
    warning: "包含警告",
    error: "包含错误",
  };
  logUnreadBadge.hidden = !hasUnread;
  logUnreadBadge.textContent = unreadLogCount > 99 ? "99+" : String(unreadLogCount);
  logUnreadBadge.dataset.level = unreadLogLevel;
  logUnreadBadge.title = hasUnread ? `${unreadLogCount.toLocaleString()} 条新日志 · ${levelLabels[unreadLogLevel]}` : "";
  logUnreadBadge.setAttribute("aria-label", hasUnread ? `${unreadLogCount.toLocaleString()} 条新日志，${levelLabels[unreadLogLevel]}` : "");
  logUnreadLabel.textContent = hasUnread ? `${unreadLogCount.toLocaleString()} 条新日志` : "没有新日志";
  openLogButton.setAttribute("aria-expanded", String(!logDrawerBackdrop.hidden));
}

function classifyUnreadLogLevel(message: string): UnreadLogLevel {
  const stoppedNotice = /^(已停止：|Worker 检测已停止：|Mihomo 实测已停止：)/.test(message);
  const toastLevel = toastKind(message);

  // Errors that should remain visible even when they are not task-level toasts.
  if (toastLevel === "error" || /^(保存结果失败：|保存配置失败：|停止请求失败：|复制检测结果失败：|复制日志失败：|复制 Worker 源码失败：|读取内置 IP 库清单失败：)/.test(message)) {
    return "error";
  }

  // A normal stop is informational, not a warning. Node-level failures are
  // expected scan outcomes; only input/resolve/runtime issues raise a warning.
  if (!stoppedNotice && toastLevel === "warning") return "warning";
  if (/^(Worker 请求异常：|读取配置失败，已使用默认配置：)/.test(message)
    || /^\[[^\]]*(?:解析失败|运行环境错误)\]/.test(message)) {
    return "warning";
  }

  return "normal";
}

function scheduleUnreadLogUI() {
  if (unreadLogUpdateFrame) return;
  unreadLogUpdateFrame = window.requestAnimationFrame(() => {
    unreadLogUpdateFrame = 0;
    updateUnreadLogUI();
  });
}

function flushUnreadLogUI() {
  if (unreadLogUpdateFrame) {
    window.cancelAnimationFrame(unreadLogUpdateFrame);
    unreadLogUpdateFrame = 0;
  }
  updateUnreadLogUI();
}

function openLogDrawer() {
  logDrawerBackdrop.hidden = false;
  logDrawerBackdrop.classList.add("open");
  renderLogHistory(true);
  unreadLogCount = 0;
  unreadLogLevel = "normal";
  flushUnreadLogUI();
  window.requestAnimationFrame(() => closeLogDrawerButton.focus());
}

function closeLogDrawer() {
  logDrawerBackdrop.classList.remove("open");
  logDrawerBackdrop.hidden = true;
  flushUnreadLogUI();
  openLogButton.focus();
}

function resetRunLogs() {
  logHistory.length = 0;
  logHistoryStart = 0;
  pendingLogLines = [];
  if (logRenderFrame) {
    window.cancelAnimationFrame(logRenderFrame);
    logRenderFrame = 0;
  }
  unreadLogCount = 0;
  unreadLogLevel = "normal";
  if (unreadLogUpdateFrame) {
    window.cancelAnimationFrame(unreadLogUpdateFrame);
    unreadLogUpdateFrame = 0;
  }
  renderLogHistory(false);
  clearChildren(toastStack);
  toastTimers.forEach(timer => window.clearTimeout(timer));
  toastTimers.clear();
  toastCooldown.clear();
  updateUnreadLogUI();
}

function toastKind(message: string): "error" | "success" | "warning" | null {
  // Individual library downloads, IP failures and progress messages remain in
  // the full log. Toasts are reserved for actionable task-level outcomes.
  if (/^(启动失败：|Worker 任务启动失败：|Mihomo 任务启动失败：|Worker 服务错误：|错误：|前端异常：|异步异常：|事件监听初始化失败：)/.test(message)) return "error";
  if (/^(请填写|请先填写|端口、并发|检测服务地址无效)/.test(message)) return "warning";
  if (/^(已停止：|Worker 检测已停止：|Mihomo 实测已停止：)/.test(message)) return "warning";
  if (/^(完成：|Worker 检测完成：|Mihomo 实测完成：)/.test(message)) return "success";
  return null;
}

const toastCooldown = new Map<string, number>();
const toastTimers = new Map<HTMLElement, number>();

function removeToast(toast: HTMLElement) {
  const timer = toastTimers.get(toast);
  if (timer !== undefined) window.clearTimeout(timer);
  toastTimers.delete(toast);
  if (toast.parentNode) toast.parentNode.removeChild(toast);
}

function addToast(message: string, kind: "error" | "success" | "warning") {
  const now = Date.now();
  const normalizedMessage = message
    .replace(/\b(?:\d{1,3}\.){3}\d{1,3}(?::\d+)?\b/g, "{IP}")
    .replace(/\b(?:[0-9a-f]{0,4}:){2,}[0-9a-f:]+\b/gi, "{IP}")
    .replace(/\s+/g, " ")
    .slice(0, 120);
  const toastKey = `${kind}:${normalizedMessage}`;
  const previousToastAt = toastCooldown.get(toastKey);
  if (previousToastAt !== undefined && now - previousToastAt < 1600) return;
  toastCooldown.set(toastKey, now);
  if (toastCooldown.size > 128) {
    for (const [key, timestamp] of toastCooldown) {
      if (now - timestamp > 10000) toastCooldown.delete(key);
    }
    if (toastCooldown.size > 128) toastCooldown.clear();
  }

  // Keep only one transient notice. The full stream remains in the log drawer.
  while (toastStack.firstElementChild) removeToast(toastStack.firstElementChild as HTMLElement);
  const toast = document.createElement("div");
  toast.className = `log-toast log-toast-${kind}`;
  toast.setAttribute("role", kind === "error" ? "alert" : "status");
  const open = document.createElement("button");
  open.className = "log-toast-message";
  open.type = "button";
  open.textContent = message;
  open.title = "打开完整日志";
  open.addEventListener("click", () => { removeToast(toast); openLogDrawer(); });
  const dismiss = document.createElement("button");
  dismiss.className = "log-toast-dismiss";
  dismiss.type = "button";
  dismiss.setAttribute("aria-label", "关闭通知");
  dismiss.textContent = "×";
  dismiss.addEventListener("click", () => removeToast(toast));
  toast.appendChild(open);
  toast.appendChild(dismiss);
  toastStack.appendChild(toast);
  const delay = kind === "error" ? 8000 : kind === "warning" ? 5500 : 4200;
  const timer = window.setTimeout(() => removeToast(toast), delay);
  toastTimers.set(toast, timer);
}

function addLog(message: string) {
  storeLogMessage(message);

  if (logDrawerBackdrop.hidden) {
    // Do not create hidden log DOM nodes. Coalesce unread badge writes to one per frame.
    unreadLogCount++;
    const level = classifyUnreadLogLevel(message);
    if (level === "error" || (level === "warning" && unreadLogLevel === "normal")) {
      unreadLogLevel = level;
    }
    scheduleUnreadLogUI();
  } else {
    // Batch bursts into one DOM write per animation frame; preserve manual scrolling.
    scheduleLogRender(message);
  }
  const kind = toastKind(message);
  if (kind) addToast(message, kind);
}

function updateProgress(p: ScanProgress) {
  let percent = p.total > 0 ? Math.min(100, Math.round(p.done / p.total * 100)) : 0;
  if (taskMode === "proxyip") {
    if (p.phase === "prepare") percent = 0;
    else if (p.phase === "resolve") percent = Math.round(percent * 0.15);
    else if (p.phase === "proxyip") percent = 15 + Math.round(percent * 0.85);
  }
  byId<HTMLElement>("dockProgress").style.width = `${percent}%`;
  byId<HTMLElement>("dockPercent").textContent = `${percent}%`;

  const phaseTitles: Record<string, string> = {
    prepare: taskMode === "proxyip" ? "准备 Worker 检测任务" : taskMode === "mihomo" ? "准备 Mihomo 节点" : "准备测速任务",
    latency: "TCP / HTTP 延迟检测",
    speed: "下载速度测试",
    resolve: "候选 DNS 解析",
    proxyip: "Worker ProxyIP 探测",
    mihomo: "Mihomo 真实代理检测",
    complete: taskMode === "proxyip" ? "ProxyIP 检测完成" : taskMode === "mihomo" ? "Mihomo 实测完成" : "测速完成",
  };
  const title = p.phase === "resolve" && taskMode === "proxyip" && p.message?.startsWith("本机 DNS")
    ? "本机 DNS 解析"
    : p.phase === "resolve" && taskMode === "proxyip"
      ? "Worker DNS 解析"
      : phaseTitles[p.phase] || (taskMode === "proxyip" ? "Worker 检测进行中" : taskMode === "mihomo" ? "Mihomo 检测进行中" : "测速进行中");
  byId<HTMLElement>("dockState").textContent = title;
  if (p.phase === "prepare") {
    byId<HTMLElement>("dockDetail").textContent = p.message || "正在读取 IP 数据";
  } else if (p.phase === "latency") {
    byId<HTMLElement>("dockDetail").textContent = `已检测 ${p.done.toLocaleString()} / ${p.total.toLocaleString()} · 存活 ${p.alive.toLocaleString()} 个`;
  } else if (p.phase === "speed") {
    byId<HTMLElement>("dockDetail").textContent = `已测速 ${p.done.toLocaleString()} / ${p.total.toLocaleString()} · 存活 ${p.alive.toLocaleString()} · 达标 ${p.qualified.toLocaleString()} 个`;
  } else if (p.phase === "resolve" || p.phase === "proxyip") {
    byId<HTMLElement>("dockDetail").textContent = p.message || `${p.done.toLocaleString()} / ${p.total.toLocaleString()}`;
  } else if (p.phase === "complete") {
    byId<HTMLElement>("dockProgress").style.width = "100%";
    byId<HTMLElement>("dockPercent").textContent = "100%";
  }

  if (p.phase === "latency" || (taskMode === "proxyip" && p.phase === "proxyip") || (taskMode === "mihomo" && p.phase === "mihomo")) byId<HTMLElement>("metricTotal").textContent = p.total.toLocaleString();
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
    case "ip": return item.ip || null;
    case "location": {
      const location = [item.country, item.dataCenter, item.city].filter(Boolean).join(" / ");
      return location || null;
    }
    case "ispType": return displayISPType(item.ispType) || null;
    case "ispOrg": return item.ispOrg || null;
    case "ispAsn": return item.ispAsn || null;
    case "tcpLatencyMs": return item.tcpLatencyMs > 0 ? item.tcpLatencyMs : null;
    case "latencyMs": return item.latencyMs > 0 ? item.latencyMs : null;
    case "downloadSpeed": return !item.speedTested || Boolean(item.speedError) || item.downloadSpeed <= 0 ? null : item.downloadSpeed;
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
  resultSortSelect.value = resultSort?.key || "none";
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

function visibleCDNColumns(): CDNColumnSpec[] {
  return cdnColumnSpecs.filter(column => visibleCDNColumnKeys.includes(column.key));
}

function renderCDNTableHead() {
  clearChildren(resultHead);
  const row = document.createElement("tr");
  for (const column of visibleCDNColumns()) {
    const cell = document.createElement("th");
    cell.dataset.columnKey = column.key;
    if (column.sortKey) {
      cell.setAttribute("aria-sort", "none");
      const button = document.createElement("button");
      button.type = "button";
      button.className = "sort-button";
      button.dataset.sort = column.sortKey;
      button.textContent = column.label;
      const indicator = document.createElement("span");
      indicator.className = "sort-indicator";
      indicator.setAttribute("aria-hidden", "true");
      indicator.textContent = "↕";
      button.appendChild(indicator);
      cell.appendChild(button);
    } else {
      cell.textContent = column.label;
    }
    row.appendChild(cell);
  }
  resultHead.appendChild(row);
  updateSortHeaders();
}

function renderResultTableHead() {
  if (taskMode === "cdn") {
    renderCDNTableHead();
    return;
  }
  clearChildren(resultHead);
  const row = document.createElement("tr");
  for (const column of resultColumnSpecs()) {
    if (!visibleResultColumnKeys().includes(column.key)) continue;
    const cell = document.createElement("th");
    cell.dataset.columnKey = column.key;
    cell.textContent = column.label;
    row.appendChild(cell);
  }
  resultHead.appendChild(row);
}

function renderResultColumnSettings() {
  const menu = byId<HTMLElement>("resultColumnMenu");
  clearChildren(menu);
  const specs = resultColumnSpecs();
  const visible = visibleResultColumnKeys();
  for (const column of specs) {
    const label = document.createElement("label");
    const input = document.createElement("input");
    input.type = "checkbox";
    input.checked = visible.includes(column.key);
    input.disabled = Boolean(column.locked);
    input.addEventListener("change", () => {
      const next = visibleResultColumnKeys().filter(key => key !== column.key);
      if (input.checked) next.push(column.key);
      const locked = specs.filter(item => item.locked).map(item => item.key);
      const ordered = specs.map(item => item.key).filter(key => locked.includes(key) || next.includes(key));
      if (taskMode === "proxyip") visibleProxyIPColumnKeys = ordered;
      else if (taskMode === "mihomo") visibleMihomoColumnKeys = ordered;
      else visibleCDNColumnKeys = ordered as CDNColumnKey[];
      persistResultColumns(taskMode);
      renderResultTableHead();
      if (taskMode === "cdn" && lastSummary) renderSummary(lastSummary);
      else if (taskMode === "proxyip" && lastProxyIPSummary) renderProxyIPSummary(lastProxyIPSummary);
      else if (taskMode === "mihomo" && lastMihomoSummary) renderMihomoSummary(lastMihomoSummary);
    });
    const text = document.createElement("span");
    text.textContent = column.label;
    label.append(input, text);
    menu.appendChild(label);
  }
}

function appendModeCell(row: HTMLTableRowElement, key: string, value: string | HTMLElement, title = "") {
  const column = resultColumnSpecs().find(item => item.key === key);
  if (!visibleResultColumnKeys().includes(key)) return null;
  const cell = row.insertCell();
  cell.dataset.columnKey = key;
  cell.dataset.label = column?.label || key;
  if (typeof value === "string") cell.textContent = value;
  else cell.appendChild(value);
  if (title) cell.title = title;
  return cell;
}

function appendCDNCell(row: HTMLTableRowElement, key: CDNColumnKey, value: string | HTMLElement, title = "") {
  const column = cdnColumnSpecs.find(item => item.key === key);
  const cell = row.insertCell();
  cell.dataset.columnKey = key;
  cell.dataset.label = column?.label || key;
  if (typeof value === "string") cell.textContent = value;
  else cell.appendChild(value);
  if (title) cell.title = title;
  return cell;
}

renderResultColumnSettings();

const ispTypeLabels: Record<string, string> = {
  anycast: "任播网络",
  datacenter: "机房",
  hosting: "机房",
  mobile: "移动网络",
  vpn: "VPN 出口",
  proxy: "公开代理",
  tor: "Tor 出口",
  satellite: "卫星网络",
  residential: "住宅",
  business: "商宽",
  government: "政府",
  banking: "银行",
  military: "军事",
  education: "教育",
};

function displayISPType(value?: string): string {
  const label = (value || "").trim();
  return ispTypeLabels[label.toLowerCase()] || label;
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

function compactISPType(value?: string): string {
  const raw = (value || "").trim();
  const normalized = raw.toLowerCase();
  const labels: Record<string, string> = {
    mobile: "移动", "移动网络": "移动", "移动": "移动",
    datacenter: "机房", hosting: "机房", "机房": "机房",
    business: "商宽", "商宽": "商宽",
    residential: "住宅", "住宅": "住宅", "住宅拨号": "住宅",
    proxy: "代理", "公开代理": "代理", vpn: "VPN", "vpn 出口": "VPN",
    tor: "Tor", "tor 出口": "Tor", satellite: "卫星", "卫星网络": "卫星",
    anycast: "任播", "任播网络": "任播", government: "政务", "政府": "政务",
    banking: "金融", "银行": "金融", military: "军用", "军事": "军用", education: "教育",
  };
  return labels[normalized] || labels[raw] || "";
}

// EdgeTunnel import format: IP:PORT#NAME. Use the actual Cloudflare POP,
// not the IP registry country: Cloudflare Anycast registry data is not a useful
// description of the user's current ingress location.
function edgeTunnelRemark(item: ScanResult): string {
  const location = [item.country, item.dataCenter].map(value => (value || "").trim().toUpperCase()).filter(Boolean).join("-");
  const protocol = item.tls ? "TLS" : "NoTLS";
  const cloudflare = item.cloudflareIPKnown ? (item.cloudflareOfficial ? "CF官方" : "非CF") : "";
  const native = item.ipNativeKnown ? (item.ipNative ? "原生" : "广播") : "";
  const network = compactISPType(item.ispType);
  const speed = item.speedTested && !item.speedError && item.downloadSpeed > 0
    ? `${formatSpeed(item.downloadSpeed)}MB/s` : "";
  const latency = item.latencyMs > 0 ? `${item.latencyMs}ms` : "";
  return [location, cloudflare, protocol, native, network, speed, latency].filter(Boolean).join("-") || protocol;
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
    ["IP地址", "端口", "Cloudflare 官方 IP", "TLS", "数据中心", "地区", "城市", "网络类型", "ISP / Company", "ASN", "IP 属性", "检测数据源", "TCP延迟(ms)", "HTTP延迟(ms)", "下载速度(MB/s)", "测速状态", "优选达标", "EdgeTunnel 导入行"],
  ];
  for (const item of items) {
    rows.push([
      item.ip, item.port, item.cloudflareIPKnown ? (item.cloudflareOfficial ? "是" : "否") : "未知", item.tls, item.dataCenter, item.region, item.city,
      displayISPType(item.ispType), item.ispOrg || "", item.ispAsn || "", item.ipNativeKnown ? (item.ipNative ? "原生" : "广播") : "未知", item.ispSource || "",
      item.tcpLatencyMs, item.latencyMs, item.speedTested ? item.downloadSpeed : "",
      !item.speedTested ? "未测速" : item.speedError ? "失败" : item.speedPartial ? "采样" : "完成",
      item.qualified, `${formatEndpoint(item)}#${edgeTunnelRemark(item)}`,
    ]);
  }
  return "\uFEFF" + rows.map(row => row.map(csvCell).join(",")).join("\r\n");
}

function filteredMihomoResults(): MihomoResult[] {
  if (!lastMihomoSummary) return [];
  return resultFilter.value === "qualified" ? lastMihomoSummary.results.filter(item => item.chatGPT) : lastMihomoSummary.results;
}

function resultKey(item: ScanResult | ProxyIPWorkerResult | MihomoResult): string {
  if (taskMode === "cdn" && lastSummary) return `cdn:${lastSummary.results.indexOf(item as ScanResult)}`;
  if (taskMode === "proxyip" && lastProxyIPSummary) return `proxyip:${(lastProxyIPSummary.results || []).indexOf(item as ProxyIPWorkerResult)}`;
  if (taskMode === "mihomo" && lastMihomoSummary) return `mihomo:${lastMihomoSummary.results.indexOf(item as MihomoResult)}`;
  return "";
}

function visibleResultKeys(): string[] {
  const items = taskMode === "cdn" ? sortedResults(filteredResults()) : taskMode === "proxyip" ? filteredProxyIPResults() : filteredMihomoResults();
  return items.map(resultKey).filter(key => key && !key.endsWith(":-1"));
}

function updateSelectionUI() {
  const tools = byId<HTMLElement>("selectionTools");
  const visible = visibleResultKeys();
  for (const key of Array.from(selectedResultKeys)) if (!visible.includes(key)) selectedResultKeys.delete(key);
  const count = selectedResultKeys.size;
  if (count === 0) mobileSelectionMode = false;
  byId<HTMLElement>("resultTools").dataset.selectionActive = String(count > 0);
  tools.hidden = count === 0;
  byId<HTMLElement>("resultSelectionRow").hidden = count === 0;
  byId<HTMLElement>("selectionCount").textContent = `已选 ${count} 项`;
  byId<HTMLButtonElement>("copySelectedResults").disabled = count === 0;
  resultBody.querySelectorAll<HTMLTableRowElement>("tr[data-result-key]").forEach(row => {
    const selected = selectedResultKeys.has(row.dataset.resultKey || "");
    row.classList.toggle("result-selected", selected);
    row.setAttribute("aria-selected", String(selected));
  });
  resultCards.querySelectorAll<HTMLElement>("[data-result-key]").forEach(card => {
    const selected = selectedResultKeys.has(card.dataset.resultKey || "");
    card.classList.toggle("result-selected", selected);
    card.setAttribute("aria-selected", String(selected));
  });
}

function attachResultRow(row: HTMLTableRowElement, item: ScanResult | ProxyIPWorkerResult | MihomoResult) {
  const key = resultKey(item);
  if (!key || key.endsWith(":-1")) return;
  row.dataset.resultKey = key;
  row.tabIndex = 0;
  row.setAttribute("aria-selected", String(selectedResultKeys.has(key)));
  row.classList.toggle("result-selected", selectedResultKeys.has(key));
}

function selectResultRow(row: HTMLElement, event: MouseEvent | null, additive = false) {
  const key = row.dataset.resultKey;
  if (!key) return;
  const keys = visibleResultKeys();
  if (event?.shiftKey && selectionAnchorKey && keys.includes(selectionAnchorKey)) {
    const start = keys.indexOf(selectionAnchorKey), end = keys.indexOf(key);
    if (!event.ctrlKey && !event.metaKey) selectedResultKeys.clear();
    keys.slice(Math.min(start, end), Math.max(start, end) + 1).forEach(item => selectedResultKeys.add(item));
  } else if (additive || event?.ctrlKey || event?.metaKey) {
    if (selectedResultKeys.has(key)) selectedResultKeys.delete(key); else selectedResultKeys.add(key);
    selectionAnchorKey = key;
  } else {
    selectedResultKeys.clear();
    selectedResultKeys.add(key);
    selectionAnchorKey = key;
  }
  updateSelectionUI();
}

async function copySelectedResults() {
  const keys = new Set(selectedResultKeys);
  let content = "";
  if (taskMode === "cdn") content = edgeTunnelText(sortedResults(filteredResults()).filter(item => keys.has(resultKey(item))));
  else if (taskMode === "proxyip") content = filteredProxyIPResults().filter(item => item.success && keys.has(resultKey(item))).map(item => item.candidate).join("\n");
  else content = filteredMihomoResults().filter(item => item.success && keys.has(resultKey(item))).map(item => item.proxyIP || `${item.server}:${item.port}`).join("\n");
  if (!content) { addToast("选中的项目没有可复制的可用节点", "warning"); return; }
  if (await copyText(content)) addToast(`已复制 ${content.split("\n").length} 项`, "success");
  else addLog("复制选中节点失败：剪贴板不可用。");
}

function updateResultActions() {
  const available = taskMode === "cdn"
    ? filteredResults().length > 0
    : taskMode === "proxyip" ? filteredProxyIPResults().length > 0 : filteredMihomoResults().length > 0;
  for (const id of ["copyResults", "downloadTxt", "downloadCsv"]) {
    byId<HTMLButtonElement>(id).disabled = !available;
  }
  updateSelectionUI();
}

function setResultView(view: "cards" | "list") {
  resultView = view;
  resultSection.dataset.view = view;
  byId<HTMLButtonElement>("resultViewCards").setAttribute("aria-pressed", String(view === "cards"));
  byId<HTMLButtonElement>("resultViewList").setAttribute("aria-pressed", String(view === "list"));
  byId<HTMLElement>("resultColumnSettings").hidden = view !== "list";
  if (taskMode === "cdn" && lastSummary) renderSummary(lastSummary);
  else if (taskMode === "proxyip" && lastProxyIPSummary) renderProxyIPSummary(lastProxyIPSummary);
  else if (taskMode === "mihomo" && lastMihomoSummary) renderMihomoSummary(lastMihomoSummary);
}

byId<HTMLButtonElement>("resultViewCards").addEventListener("click", () => setResultView("cards"));
byId<HTMLButtonElement>("resultViewList").addEventListener("click", () => setResultView("list"));
setResultView(resultView);

function setResultSkeleton(visible: boolean, phase: "idle" | "loading" = running ? "loading" : "idle") {
  resultSkeleton.hidden = !visible;
  resultCards.hidden = visible;
  resultTableWrap.hidden = visible;
  if (visible) {
    const loading = phase === "loading";
    const title = byId<HTMLElement>("resultSkeletonTitle");
    const hint = byId<HTMLElement>("resultSkeletonHint");
    title.textContent = loading ? "正在检测" : "等待开始检测";
    hint.textContent = loading
      ? "检测任务正在执行，结果准备好后会显示在这里。"
      : "配置完成后，点击底部的开始按钮，检测结果会显示在这里。";
    resultSkeleton.classList.toggle("is-loading", loading);
    resultSkeleton.classList.toggle("is-idle", !loading);
    resultSkeleton.setAttribute("aria-label", `${title.textContent}。${hint.textContent}`);
    clearChildren(resultCards);
    clearChildren(resultBody);
  }
}

function filteredProxyIPResults(): ProxyIPWorkerResult[] {
  if (!lastProxyIPSummary) return [];
  const results = lastProxyIPSummary.results || [];
  return resultFilter.value === "qualified"
    ? results.filter(item => item.success)
    : results;
}

function workerRTT(value: number | string | undefined): string {
  if (value === undefined || value === null || value === "") return "—";
  if (typeof value === "number") return `${value.toFixed(1)} ms`;
  const numeric = Number(value);
  return Number.isFinite(numeric) ? `${numeric.toFixed(1)} ms` : value;
}

function workerExitSummary(item: ProxyIPWorkerResult): string {
  const exits = Object.values(item.probe_results || {}).map(probe => probe.exit?.ip).filter(Boolean);
  return Array.from(new Set(exits)).join(" / ") || "未获取";
}

function workerExitCompanySummary(item: ProxyIPWorkerResult): string {
  const companies = workerExitRecords(item).map(exit => exit.asOrganization?.trim()).filter((value): value is string => Boolean(value));
  return Array.from(new Set(companies)).join(" / ") || "未获取";
}

function workerExitASNDetails(item: ProxyIPWorkerResult): string {
  const values = workerExitRecords(item).map(exit => {
    const asn = String(exit.asn ?? "").trim();
    if (!asn) return "";
    return /^as/i.test(asn) ? asn.toUpperCase() : `AS${asn}`;
  });
  return Array.from(new Set(values.filter(Boolean))).join(" / ") || "未获取";
}

function workerStageSummary(item: ProxyIPWorkerResult): string {
  const format = (value: number | null | undefined) => typeof value === "number" && Number.isFinite(value) ? `${value.toFixed(0)}ms` : "—";
  const details = Object.entries(item.probe_results || {}).map(([name, probe]) => {
    if (probe.connect_ms == null && probe.tls_ms == null && probe.http_ms == null) return "";
    return `${name}: TCP ${format(probe.connect_ms)} / TLS ${format(probe.tls_ms)} / HTTP ${format(probe.http_ms)}`;
  }).filter(Boolean);
  return details.join("; ") || "上游未单独返回 TLS / HTTP 耗时";
}

function appendCardField(container: HTMLElement, label: string, value: string, className = "") {
  const field = document.createElement("div");
  field.className = `result-card-field${className ? ` ${className}` : ""}`;
  const caption = document.createElement("small");
  caption.textContent = label;
  const content = document.createElement("strong");
  content.textContent = value || "—";
  content.title = value || "";
  field.append(caption, content);
  container.appendChild(field);
}

function createResultCard(key: string, title: string, subtitle: string, status: string, tone: string) {
  const card = document.createElement("article");
  card.className = `result-card${tone ? ` ${tone}` : ""}`;
  card.dataset.resultKey = key;
  card.tabIndex = 0;
  card.setAttribute("role", "group");
  card.setAttribute("aria-selected", String(selectedResultKeys.has(key)));
  const header = document.createElement("div");
  header.className = "result-card-header";
  const identity = document.createElement("div");
  identity.className = "result-card-identity";
  const heading = document.createElement("strong");
  heading.className = "result-card-title";
  heading.textContent = title;
  heading.title = title;
  const description = document.createElement("small");
  description.className = "result-card-subtitle";
  description.textContent = subtitle;
  description.title = subtitle;
  identity.append(heading, description);
  const badge = document.createElement("span");
  badge.className = `result-card-badge ${tone || ""}`;
  badge.textContent = status;
  const copyButton = document.createElement("button");
  copyButton.type = "button";
  copyButton.className = "result-card-copy";
  copyButton.dataset.copyResult = key;
  copyButton.setAttribute("aria-label", "复制此节点");
  copyButton.title = "复制此节点";
  copyButton.innerHTML = '<svg viewBox="0 0 24 24" aria-hidden="true"><rect x="8" y="8" width="12" height="12" rx="2"></rect><path d="M16 8V5a2 2 0 0 0-2-2H5a2 2 0 0 0-2 2v9a2 2 0 0 0 2 2h3"></path></svg><span>复制</span>';
  header.append(identity, badge, copyButton);
  const fields = document.createElement("div");
  fields.className = "result-card-fields";
  card.append(header, fields);
  return { card, fields };
}

function attachResultCard(card: HTMLElement) {
  const key = card.dataset.resultKey;
  if (!key) return;
  card.classList.toggle("result-selected", selectedResultKeys.has(key));
}

function ipFamilyLabel(value?: string): string {
  const raw = (value || "").trim();
  const family = raw.toLowerCase();
  if (family === "ipv4" || family === "v4" || family === "4") return "IPv4";
  if (family === "ipv6" || family === "v6" || family === "6") return "IPv6";
  let host = raw;
  if (host.startsWith("[")) host = host.slice(1, host.indexOf("]") > 0 ? host.indexOf("]") : undefined);
  else if ((host.match(/:/g) || []).length === 1) host = host.replace(/:\d+$/, "");
  if (/^(?:\d{1,3}\.){3}\d{1,3}$/.test(host)) return "IPv4";
  if (host.includes(":") && /^[0-9a-f:.]+$/i.test(host)) return "IPv6";
  return "未知";
}

function workerExitRecords(item: ProxyIPWorkerResult): WorkerExitInfo[] {
  const values = Object.values(item.probe_results || {}).map(probe => probe.exit).filter((exit): exit is WorkerExitInfo => Boolean(exit?.ip));
  const unique = new Map<string, WorkerExitInfo>();
  for (const exit of values) unique.set(exit.ip || "", exit);
  return Array.from(unique.values());
}

function workerExitByFamily(item: ProxyIPWorkerResult, family: "IPv4" | "IPv6"): string {
  return workerExitRecords(item)
    .filter(exit => ipFamilyLabel(exit.ip) === family || (ipFamilyLabel(exit.ip) === "未知" && ipFamilyLabel(exit.ipType) === family))
    .map(exit => exit.ip || "")
    .filter(Boolean)
    .join(" / ") || "未获取";
}

function cloudflareIPBadge(item: ScanResult): HTMLElement {
  const badge = document.createElement("span");
  const known = item.cloudflareIPKnown === true;
  const official = item.cloudflareOfficial === true;
  badge.className = `cf-ip-badge ${!known ? "unknown" : official ? "official" : "nonofficial"}`;
  badge.textContent = !known ? "CF 未知" : official ? "CF 官方" : "非 CF";
  badge.title = !known ? "无法确认 Cloudflare 官方 CDN 网段归属" : official ? "属于 Cloudflare 官方 CDN IP 网段" : "不属于 Cloudflare 官方 CDN IP 网段";
  return badge;
}

function renderCDNCard(item: ScanResult) {
  const key = resultKey(item);
  const title = formatEndpoint(item);
  const location = [item.country, item.dataCenter, item.city].filter(Boolean).join(" / ") || "位置未知";
  const card = createResultCard(key, title, location, item.qualified ? "达标" : "可用", item.qualified ? "qualified" : "success");
  const identity = card.card.querySelector(".result-card-identity");
  if (identity) identity.appendChild(cloudflareIPBadge(item));
  appendCardField(card.fields, "Cloudflare 官方 IP", item.cloudflareIPKnown ? (item.cloudflareOfficial ? "是" : "否") : "无法确认");
  appendCardField(card.fields, "网络类型", compactISPType(item.ispType) || displayISPType(item.ispType) || "未知");
  appendCardField(card.fields, "IP 属性", item.ipNativeKnown ? (item.ipNative ? "原生" : "广播") : "未知");
  appendCardField(card.fields, "ISP / Company", item.ispOrg || "未查询");
  appendCardField(card.fields, "ASN", item.ispAsn || "未查询");
  appendCardField(card.fields, "数据中心", item.dataCenter || "未知");
  appendCardField(card.fields, "TCP 延迟", `${item.tcpLatencyMs} ms`);
  appendCardField(card.fields, "HTTP 延迟", `${item.latencyMs} ms`);
  appendCardField(card.fields, "下载速度", item.speedTested && !item.speedError ? `${formatSpeed(item.downloadSpeed)} MB/s` : item.speedError ? "测速失败" : "未测速");
  appendCardField(card.fields, "TLS", item.tls ? "已启用" : "未启用");
  if (item.ispSource) appendCardField(card.fields, "信息来源", item.ispSource, "wide");
  attachResultCard(card.card);
  resultCards.appendChild(card.card);
}

function renderProxyIPCard(item: ProxyIPWorkerResult) {
  const key = resultKey(item);
  const family = item.candidate_ip_family || ipFamilyLabel(item.proxyIP || item.candidate);
  const officialKnown = item.cloudflare_ip_known === true;
  const official = item.cloudflare_official === true;
  const verdict = !item.success ? (item.runtime_error ? "异常" : "失败")
    : !officialKnown ? "未知" : official ? "优选" : "反代";
  const tone = !item.success ? "failed" : !officialKnown ? "unknown" : official ? "qualified" : "success";
  const subtitle = [item.proxyIP || item.candidate, item.portRemote ? `端口 ${item.portRemote}` : "", item.colo || ""].filter(Boolean).join(" · ");
  const card = createResultCard(key, item.candidate || "未知候选", subtitle, verdict, tone);
  const stack = ({ dual_stack: "双栈", ipv4_only: "仅 IPv4", ipv6_only: "仅 IPv6" } as Record<string, string>)[item.inferred_stack || ""] || "未知";
  appendCardField(card.fields, "候选 IP 类型", family);
  appendCardField(card.fields, "Cloudflare 官方 IP", officialKnown ? (official ? "是 · 优选 IP" : "否 · 反代 IP") : "无法确认");
  appendCardField(card.fields, "协议栈", stack);
  appendCardField(card.fields, "支持 IPv4 / IPv6", `${item.supports_ipv4 ? "IPv4 ✓" : "IPv4 —"} · ${item.supports_ipv6 ? "IPv6 ✓" : "IPv6 —"}`);
  appendCardField(card.fields, "出口 IP", workerExitSummary(item), "wide");
  appendCardField(card.fields, "IPv4 出口 IP", workerExitByFamily(item, "IPv4"));
  appendCardField(card.fields, "IPv6 出口 IP", workerExitByFamily(item, "IPv6"));
  const exits = workerExitRecords(item);
  const location = exits.map(exit => [exit.country, exit.region, exit.city].filter(Boolean).join(" / ")).filter(Boolean)[0] || "未知";
  appendCardField(card.fields, "出口 ISP / Company", workerExitCompanySummary(item));
  appendCardField(card.fields, "出口 ASN", workerExitASNDetails(item));
  appendCardField(card.fields, "出口位置 / 机房", [location, item.colo || exits.map(exit => exit.colo).find(Boolean)].filter(Boolean).join(" · ") || "未知");
  appendCardField(card.fields, "TCP 建连", workerRTT(item.responseTime));
  const stage = document.createElement("div");
  stage.className = "result-card-stage";
  stage.textContent = item.runtime_error || item.message || workerStageSummary(item);
  stage.title = stage.textContent;
  card.fields.appendChild(stage);
  attachResultCard(card.card);
  resultCards.appendChild(card.card);
}

function renderMihomoCard(item: MihomoResult) {
  const key = resultKey(item);
  const title = item.name || `${item.server}:${item.port}`;
  const subtitle = `${item.protocol} · ${item.server}:${item.port}`;
  const status = item.success ? "可用" : "失败";
  const tone = item.success ? "success" : "failed";
  const card = createResultCard(key, title, subtitle, status, tone);
  appendCardField(card.fields, "检测方式", item.proxyIP ? `ProxyIP ${item.proxyIP}` : "原订阅节点");
  appendCardField(card.fields, "Cloudflare", item.cloudflare ? "可访问" : "不可访问");
  appendCardField(card.fields, "出口 IP", item.cfExitIP || "未获取");
  appendCardField(card.fields, "出口位置 / 机房", [item.cfLocation, item.cfColo].filter(Boolean).join(" · ") || "未知");
  appendCardField(card.fields, "ChatGPT / OpenAI", item.chatGPT ? (item.openAIClient ? "网页与客户端可访问" : "网页可访问") : item.openAIWeb ? "仅 API 可访问" : "不可访问");
  appendCardField(card.fields, "媒体平台", [item.youtube ? `YouTube ${item.youtube}` : "", item.netflix ? "Netflix" : "", item.disney ? "Disney+" : "", item.gemini ? `Gemini ${item.gemini}` : "", item.tiktok ? `TikTok ${item.tiktok}` : ""].filter(Boolean).join(" · ") || "未通过");
  appendCardField(card.fields, "延迟 / 速度", `${item.latencyMs} ms · ${item.speedMBps ? `${item.speedMBps.toFixed(2)} MB/s` : "未测速"}`);
  if (item.error) appendCardField(card.fields, "错误", item.error, "wide");
  attachResultCard(card.card);
  resultCards.appendChild(card.card);
}

function setResultMode(mode: "cdn" | "proxyip" | "mihomo", resetFilter = true) {
  const selectedFilter = resetFilter ? "all" : resultFilter.value;
  byId<HTMLElement>("mobileSortTools").hidden = mode !== "cdn";
  byId<HTMLElement>("resultColumnSettings").hidden = resultView !== "list";
  byId<HTMLElement>("resultTools").dataset.sortHidden = mode !== "cdn" ? "true" : "false";
  const isProxy = mode === "proxyip";
  const isMihomo = mode === "mihomo";
  byId<HTMLElement>("metricTotalLabel").textContent = isProxy ? "候选地址" : isMihomo ? "代理节点" : "检测地址";
  byId<HTMLElement>("metricTotalHint").textContent = isProxy ? "Worker DNS 解析后" : isMihomo ? "Mihomo 解析节点" : "候选 IP";
  byId<HTMLElement>("metricAliveLabel").textContent = "可用";
  byId<HTMLElement>("metricAliveHint").textContent = isProxy ? "Worker 出口探针通过" : isMihomo ? "至少一项目标访问成功" : "通过连接检测";
  byId<HTMLElement>("metricQualifiedLabel").textContent = isProxy ? "双栈" : isMihomo ? "ChatGPT" : "达标";
  byId<HTMLElement>("metricQualifiedHint").textContent = isProxy ? "检测成功且支持 IPv4 + IPv6" : isMihomo ? "网页可访问，不代表账号已登录" : "达到速度阈值";
  const resultHint = byId<HTMLElement>("resultHint");
  const fullHint = isProxy
    ? "候选 IP 对照 Cloudflare 官方网段；探针成功且不属于官方网段时标记为反代，无法归类时显示未知。"
    : isMihomo
      ? "通过 Mihomo 实际代理连接检测 Cloudflare、OpenAI 和媒体站点可访问性；不等同于账号登录或流媒体解锁，出口 IP / colo 来自 CF Trace。"
      : "TXT 使用 IP:端口#名称；地区/机房来自 Cloudflare POP；原生/广播表示 IP 位置国家与 ASN 注册国家是否一致；网络类型来自 ISP 情报。";
  resultHint.textContent = isProxy
    ? "官方网段判断 · 出口 IP / ASN / 机房"
    : isMihomo
      ? "真实代理检测 · 网站可访问性 · 出口 IP / CF Trace"
      : "TXT：IP:端口#名称 · 地区/机房：Cloudflare POP · 原生/广播：位置国家与 ASN 国家 · 网络类型：ISP 情报";
  resultHint.title = fullHint;
  clearChildren(resultFilter);
  const all = document.createElement("option"); all.value = "all"; all.textContent = isProxy ? "全部候选" : isMihomo ? "全部节点" : "可用";
  const qualified = document.createElement("option"); qualified.value = "qualified"; qualified.textContent = isProxy ? "仅可用" : isMihomo ? "ChatGPT 可用" : "达标";
  resultFilter.appendChild(all);
  resultFilter.appendChild(qualified);
  resultFilter.value = selectedFilter || "all";
  renderResultTableHead();
  renderResultColumnSettings();
  byId<HTMLButtonElement>("copyResults").textContent = isProxy ? "复制可用 IP" : isMihomo ? "复制可用地址" : "复制 TXT";
  byId<HTMLButtonElement>("downloadTxt").textContent = isProxy ? "下载可用 IP" : isMihomo ? "下载地址" : "下载 TXT";
  byId<HTMLElement>("workspaceGrid").dataset.taskMode = mode;
  updateResultActions();
}

function renderProxyIPSummary(summary: ProxyIPTaskSummary) {
  setResultSkeleton(false);
  lastProxyIPSummary = summary;
  setResultMode("proxyip", false);
  byId<HTMLElement>("metricTotal").textContent = summary.total.toLocaleString();
  byId<HTMLElement>("metricAlive").textContent = summary.success.toLocaleString();
  byId<HTMLElement>("metricQualified").textContent = (summary.results || []).filter(item => item.success && item.dual_stack).length.toLocaleString();
  byId<HTMLElement>("metricTime").textContent = `${summary.elapsedSeconds.toFixed(1)}s`;
  byId<HTMLElement>("metricOutput").textContent = summary.serviceError || ((summary.runtimeErrors || summary.resolveErrors) ? `探测异常 ${summary.runtimeErrors || 0} · 解析失败 ${summary.resolveErrors || 0}` : summary.stopped ? "任务已停止" : "Worker 检测完成");
  clearChildren(resultBody);
  clearChildren(resultCards);
  const items = filteredProxyIPResults();
  byId<HTMLElement>("resultCount").textContent = resultFilter.value === "qualified"
    ? `${items.length} 个可用 / ${(summary.results || []).length} 个已检测`
    : `${items.length} 个已检测候选`;
  if (!items.length) {
    const empty = document.createElement("p"); empty.className = "result-cards-empty";
    empty.textContent = summary.serviceError || (summary.total === 0 ? "Worker 未解析出候选；检查输入和 Worker DNS 接口。" : "当前筛选条件下没有可显示的结果。");
    resultCards.appendChild(empty);
    const row = resultBody.insertRow(); const cell = row.insertCell(); cell.colSpan = visibleResultColumnCount("proxyip"); cell.className = "table-empty";
    cell.textContent = summary.serviceError || (summary.total === 0 ? "Worker 未解析出候选；检查输入和 Worker DNS 接口。" : "当前筛选条件下没有可显示的结果。");
  } else {
    for (const item of items) {
      if (resultView === "cards") { renderProxyIPCard(item); continue; }
      const row = resultBody.insertRow();
      attachResultRow(row, item);
      const officialKnown = item.cloudflare_ip_known === true;
      const verdict = !item.success ? (item.runtime_error ? "异常" : "失败") : !officialKnown ? "未知" : item.cloudflare_official ? "优选" : "反代";
      appendModeCell(row, "candidate", item.candidate || "—", item.candidate || "");
      const status = appendModeCell(row, "status", verdict, item.runtime_error || item.message || "");
      if (status) {
        status.className = item.success ? (item.cloudflare_official ? "status-success" : officialKnown ? "status-success" : "status-pending") : item.runtime_error ? "status-pending" : "status-failed";
        if (item.runtime_error || (!item.success && item.message)) {
          const detail = document.createElement("small");
          detail.className = "result-inline-error";
          detail.textContent = item.runtime_error || item.message || "";
          status.appendChild(detail);
        }
      }
      appendModeCell(row, "family", item.candidate_ip_family || ipFamilyLabel(item.proxyIP || item.candidate));
      appendModeCell(row, "official", officialKnown ? (item.cloudflare_official ? "是" : "否") : "未知");
      appendModeCell(row, "stack", ({ dual_stack: "双栈", ipv4_only: "仅 IPv4", ipv6_only: "仅 IPv6" } as Record<string, string>)[item.inferred_stack || ""] || "未知");
      appendModeCell(row, "ipv4", workerExitByFamily(item, "IPv4"));
      appendModeCell(row, "ipv6", workerExitByFamily(item, "IPv6"));
      const exits = workerExitRecords(item);
      const exitLocations = exits.map(exit => [exit.country, exit.region, exit.city, exit.colo].filter(Boolean).join(" / ")).filter(Boolean);
      const locationValue = Array.from(new Set(exitLocations)).join("; ") || item.colo || "—";
      appendModeCell(row, "location", locationValue, locationValue);
      const companyValue = workerExitCompanySummary(item);
      appendModeCell(row, "company", companyValue, companyValue);
      const asnValue = workerExitASNDetails(item);
      appendModeCell(row, "asn", asnValue, asnValue);
      appendModeCell(row, "tcp", workerRTT(item.responseTime));
      appendRowCopyButton(row, resultKey(item));
    }
  }
  if (summary.serviceError) addLog(`Worker 服务错误：${summary.serviceError}`);
  if (summary.provider) {
    const providerLabel = summary.provider === "toicf" ? "ToiCF /probe" : "CMLiu /check";
    byId<HTMLElement>("resultHint").textContent = `${providerLabel}：TCP / TLS / HTTP 由 Worker 探测；候选 IP 与 Cloudflare 官方网段比对，出口 IPv4 / IPv6、ASN 和机房来自探针结果。`;
    byId<HTMLElement>("metricOutput").textContent = `${summary.provider.toUpperCase()} · ${summary.serviceError || ((summary.runtimeErrors || summary.resolveErrors) ? `探测异常 ${summary.runtimeErrors || 0} · 解析失败 ${summary.resolveErrors || 0}` : summary.stopped ? "任务已停止" : "探测完成")}`;
  }
  updateResultActions();
}

function proxyIPCSV(items: ProxyIPWorkerResult[]): string {
  const rows: (string | number | boolean)[][] = [["候选地址", "检测成功", "候选 IP 类型", "Cloudflare 官方 IP", "检测结论", "协议栈", "支持 IPv4", "支持 IPv6", "出口 IP", "IPv4 出口", "IPv6 出口", "出口 ISP / Company", "出口 ASN", "出口位置", "机房", "TCP 建连耗时", "分阶段耗时", "说明"]];
  for (const item of items) {
    const known = item.cloudflare_ip_known === true;
    const verdict = !item.success ? "失败" : !known ? "未知" : item.cloudflare_official ? "优选" : "反代";
    const exits = workerExitRecords(item);
    rows.push([item.candidate, item.success, item.candidate_ip_family || ipFamilyLabel(item.proxyIP || item.candidate), known ? Boolean(item.cloudflare_official) : "未知", verdict, item.inferred_stack || "", Boolean(item.supports_ipv4), Boolean(item.supports_ipv6), workerExitSummary(item), workerExitByFamily(item, "IPv4"), workerExitByFamily(item, "IPv6"), workerExitCompanySummary(item), workerExitASNDetails(item), exits.map(exit => [exit.country, exit.region, exit.city].filter(Boolean).join(" / ")).filter(Boolean).join("; "), item.colo || "", workerRTT(item.responseTime), workerStageSummary(item), item.runtime_error || item.message || ""]);
  }
  return "\uFEFF" + rows.map(row => row.map(csvCell).join(",")).join("\r\n");
}

function renderSummary(summary: ScanSummary) {
  setResultSkeleton(false);
  byId<HTMLElement>("metricTotal").textContent = summary.total.toLocaleString();
  byId<HTMLElement>("metricAlive").textContent = summary.alive.toLocaleString();
  byId<HTMLElement>("metricQualified").textContent = summary.qualified.toLocaleString();
  byId<HTMLElement>("metricTime").textContent = `${summary.elapsedSeconds.toFixed(1)}s`;
  byId<HTMLElement>("metricOutput").textContent = summary.outputFile || "请使用下方下载按钮导出结果";
  clearChildren(resultBody);
  clearChildren(resultCards);
  const columns = visibleCDNColumns();
  const items = sortedResults(filteredResults());
  byId<HTMLElement>("resultCount").textContent = resultFilter.value === "qualified"
    ? `${items.length} 条达标 / ${summary.results.length} 条可用`
    : `${items.length} 条可用`;
  if (!items.length) {
    const row = resultBody.insertRow();
    const cell = row.insertCell();
    cell.colSpan = columns.length;
    cell.className = "table-empty";
    cell.textContent = summary.alive === 0 ? "没有发现可用节点" : resultFilter.value === "qualified" ? "没有达到速度阈值的节点；切换到「可用」可查看完整结果。" : "没有可展示的检测结果";
    const empty = document.createElement("p"); empty.className = "result-cards-empty"; empty.textContent = cell.textContent;
    resultCards.appendChild(empty);
    updateResultActions();
    return;
  }
  for (const item of items) {
    if (resultView === "cards") { renderCDNCard(item); continue; }
    const row = resultBody.insertRow();
    attachResultRow(row, item);
    const endpoint = formatEndpoint(item);
    const locationText = [item.country, item.dataCenter].filter(Boolean).join(" / ") || "未知";
    const nativeLabel = item.ipNativeKnown ? (item.ipNative ? "原生" : "广播") : "未知";
    const speed = document.createElement("span");
    if (!item.speedTested) {
      speed.textContent = "未测";
    } else if (item.speedError) {
      speed.textContent = "失败";
      speed.title = item.speedError;
    } else {
      speed.className = `speed-value${item.speedPartial ? " speed-partial" : ""}${item.qualified ? " speed-qualified" : ""}`;
      speed.textContent = `${formatSpeed(item.downloadSpeed)} MB/s`;
      speed.title = [item.speedPartial ? "部分采样" : "完整采样", item.qualified ? "达到速度阈值" : "未达到速度阈值"].join(" · ");
    }

    for (const column of columns) {
      switch (column.key) {
        case "endpoint": {
          const value = document.createElement("span");
          value.className = "result-endpoint-value";
          const address = document.createElement("span");
          address.textContent = endpoint;
          value.append(address, cloudflareIPBadge(item));
          appendCDNCell(row, "endpoint", value, `${endpoint} · ${item.cloudflareIPKnown ? (item.cloudflareOfficial ? "属于 Cloudflare 官方 IP" : "非 Cloudflare 官方 IP") : "Cloudflare IP 归属未知"}`);
          break;
        }
        case "location": appendCDNCell(row, "location", locationText, [locationText, item.region, item.city].filter(Boolean).join(" · ")); break;
        case "type": appendCDNCell(row, "type", compactISPType(item.ispType) || displayISPType(item.ispType) || "未知", item.ispSource ? `来源：${item.ispSource}` : "网络类型未查询"); break;
        case "native": appendCDNCell(row, "native", nativeLabel, item.ipNativeKnown
          ? `${item.ispSource ? `来源：${item.ispSource}；` : ""}IP 位置国家与 ASN 注册国家${item.ipNative ? "一致" : "不一致"}`
          : "缺少 IP 位置国家或 ASN 注册国家信息"); break;
        case "tcp": appendCDNCell(row, "tcp", `${item.tcpLatencyMs} ms`); break;
        case "http": appendCDNCell(row, "http", `${item.latencyMs} ms`); break;
        case "speed": appendCDNCell(row, "speed", speed); break;
        case "status": {
          const cell = appendCDNCell(row, "status", item.qualified ? "达标" : "可用");
          cell.className = item.qualified ? "status-success" : "status-neutral";
          break;
        }
        case "tls": appendCDNCell(row, "tls", item.tls ? "TLS" : "NoTLS"); break;
        case "company": appendCDNCell(row, "company", item.ispOrg || "—", item.ispOrg || "Company 未查询"); break;
        case "asn": appendCDNCell(row, "asn", item.ispAsn || "—", item.ispAsn || "ASN 未查询"); break;
      }
    }
    appendRowCopyButton(row, resultKey(item));
  }
  updateResultActions();
}

function appendRowCopyButton(row: HTMLTableRowElement, key: string) {
  const cell = row.cells.item(row.cells.length - 1);
  if (!cell) return;
  cell.classList.add("result-action-anchor");
  const button = document.createElement("button");
  button.type = "button";
  button.className = "result-row-copy";
  button.dataset.copyResult = key;
  button.setAttribute("aria-label", "复制此节点");
  button.title = "复制节点";
  button.innerHTML = '<svg viewBox="0 0 24 24" aria-hidden="true"><rect x="8" y="8" width="12" height="12" rx="2"></rect><path d="M16 8V5a2 2 0 0 0-2-2H5a2 2 0 0 0-2 2v9a2 2 0 0 0 2 2h3"></path></svg>';
  cell.appendChild(button);
}

function itemCopyText(key: string): string {
  const separator = key.indexOf(":");
  if (separator < 0) return "";
  const kind = key.slice(0, separator);
  const index = Number(key.slice(separator + 1));
  if (!Number.isInteger(index) || index < 0) return "";
  if (kind === "cdn" && lastSummary && lastSummary.results[index]) return edgeTunnelText([lastSummary.results[index]]);
  if (kind === "proxyip" && lastProxyIPSummary && lastProxyIPSummary.results && lastProxyIPSummary.results[index]) {
    const item = lastProxyIPSummary.results[index];
    return item.candidate || item.proxyIP || "";
  }
  if (kind === "mihomo" && lastMihomoSummary && lastMihomoSummary.results[index]) {
    const item = lastMihomoSummary.results[index];
    const server = item.server.indexOf(":") >= 0 && item.server.charAt(0) !== "[" ? `[${item.server}]` : item.server;
    return item.proxyIP || `${server}:${item.port}`;
  }
  return "";
}

async function copySingleResult(key: string, button?: HTMLButtonElement) {
  const content = itemCopyText(key);
  if (!content) return;
  const copied = await copyText(content);
  if (!copied) { addToast("复制失败", "warning"); return; }
  addToast("已复制节点", "success");
  if (button) {
    button.classList.add("copied");
    const label = button.querySelector("span");
    if (label) label.textContent = "已复制";
    window.setTimeout(() => {
      button.classList.remove("copied");
      if (label && label.isConnected) label.textContent = "复制";
    }, 1100);
  }
}

function handleResultCopyClick(event: MouseEvent): boolean {
  const target = event.target as HTMLElement | null;
  const button = target && target.closest ? target.closest<HTMLButtonElement>("button[data-copy-result]") : null;
  if (!button) return false;
  event.preventDefault();
  event.stopPropagation();
  void copySingleResult(button.dataset.copyResult || "", button);
  return true;
}

function mihomoCSV(items: MihomoResult[]): string {
  const rows: (string | number | boolean)[][] = [["节点", "协议", "服务器", "端口", "ProxyIP", "Cloudflare", "出口IP", "CF国家", "CF机房", "ChatGPT.com", "OpenAI Web", "ChatGPT客户端", "YouTube", "Netflix", "Disney", "Gemini", "TikTok", "速度MB/s", "延迟ms", "可用", "错误"]];
  for (const item of items) rows.push([item.name, item.protocol, item.server, item.port, item.proxyIP || "", item.cloudflare, item.cfExitIP || "", item.cfLocation || "", item.cfColo || "", item.chatGPT, item.openAIWeb, item.openAIClient, item.youtube || "", item.netflix, item.disney, item.gemini || "", item.tiktok || "", item.speedMBps || "", item.latencyMs, item.success, item.error || ""]);
  return "\uFEFF" + rows.map(row => row.map(csvCell).join(",")).join("\r\n");
}

async function copyText(text: string): Promise<boolean> {
  if (!text) {
    addLog("[复制调试] 内容为空，未调用剪贴板。");
    return false;
  }

  // Android WebView has a dedicated synchronous JavaScript interface backed
  // by ClipboardManager. Prefer it on Android instead of trusting older
  // WebViews whose Clipboard API may exist but fail to update system clipboard.
  try {
    const androidBridge = (window as unknown as {
      wails?: { copyToClipboard?: (value: string) => boolean };
    }).wails;
    if (androidBridge && typeof androidBridge.copyToClipboard === "function") {
      const nativeCopied = androidBridge.copyToClipboard(text);
      addLog(`[复制调试] Android ClipboardManager：${text.length} 字符，结果=${nativeCopied ? "成功" : "失败"}。`);
      if (nativeCopied) return true;
    } else {
      addLog("[复制调试] 未检测到 Android 原生 ClipboardManager 接口，尝试浏览器剪贴板。");
    }
  } catch (error) {
    const message = error instanceof Error ? error.message : String(error);
    addLog(`[复制调试] Android 原生剪贴板异常：${message}`);
  }

  // Modern browser API fallback for desktop and Android builds without the
  // custom JavaScript interface. Its resolved Promise means the browser API
  // accepted the clipboard write.
  try {
    if (navigator.clipboard && typeof navigator.clipboard.writeText === "function") {
      await navigator.clipboard.writeText(text);
      addLog(`[复制调试] Clipboard API：${text.length} 字符，结果=成功。`);
      return true;
    }
    addLog("[复制调试] 当前 WebView 未提供 Clipboard API。");
  } catch (error) {
    const message = error instanceof Error ? error.message : String(error);
    addLog(`[复制调试] Clipboard API 写入失败：${message}`);
  }

  // Wails Go service fallback for platforms where the direct JavaScript
  // interface and browser Clipboard API are unavailable.
  try {
    const nativeCopied = await ScanService.CopyToClipboard(text);
    addLog(`[复制调试] Go Clipboard.SetText：${text.length} 字符，结果=${nativeCopied ? "成功" : "失败"}。`);
    if (nativeCopied) return true;
  } catch (error) {
    const message = error instanceof Error ? error.message : String(error);
    addLog(`[复制调试] Go 原生剪贴板调用异常：${message}`);
  }

  // Last resort for old WebViews and browser-only preview builds.
  let textarea: HTMLTextAreaElement | null = null;
  try {
    textarea = document.createElement("textarea");
    textarea.value = text;
    textarea.setAttribute("readonly", "");
    textarea.setAttribute("aria-hidden", "true");
    textarea.tabIndex = -1;
    textarea.style.position = "fixed";
    textarea.style.top = "-10000px";
    textarea.style.left = "-10000px";
    textarea.style.opacity = "0";
    textarea.style.pointerEvents = "none";
    document.body.appendChild(textarea);
    textarea.focus();
    textarea.select();
    const copied = document.execCommand("copy");
    addLog(`[复制调试] execCommand：${text.length} 字符，结果=${copied ? "成功" : "失败"}。`);
    return copied;
  } catch (error) {
    const message = error instanceof Error ? error.message : String(error);
    addLog(`[复制调试] execCommand 异常：${message}`);
    return false;
  } finally {
    if (textarea && textarea.parentNode) textarea.parentNode.removeChild(textarea);
  }
}

async function copyResults() {
  const content = taskMode === "cdn"
    ? edgeTunnelText(sortedResults(filteredResults()))
    : taskMode === "proxyip"
      ? filteredProxyIPResults().filter(item => item.success).map(item => item.candidate).join("\n")
      : filteredMihomoResults().filter(item => item.success).map(item => item.proxyIP || `${item.server}:${item.port}`).join("\n");
  if (!content) return;
  const copied = await copyText(content);
  const button = byId<HTMLButtonElement>("copyResults");
  const original = button.textContent || "复制 TXT";
  button.textContent = copied ? "已复制" : "复制失败";
  window.setTimeout(() => { button.textContent = original; }, 1400);
  if (copied) addToast("已复制检测结果", "success");
  else addLog("复制检测结果失败：原生剪贴板、Clipboard API 和兼容复制方式均不可用。");
}

async function downloadResults(kind: "txt" | "csv") {
  const suffix = resultFilter.value === "qualified" ? "qualified" : "all";
  let filename: string;
  let content: string;
  if (taskMode === "cdn") {
    const items = sortedResults(filteredResults());
    if (!items.length) return;
    filename = kind === "txt" ? `CloudflareBestIP-${suffix}-Edgetunnel.txt` : `CloudflareBestIP-${suffix}.csv`;
    content = kind === "txt" ? edgeTunnelText(items) : resultsCSV(items);
  } else if (taskMode === "proxyip") {
    const items = filteredProxyIPResults();
    if (!items.length) return;
    filename = kind === "txt" ? `CloudflareBestIP-ProxyIP-${suffix}.txt` : `CloudflareBestIP-ProxyIP-${suffix}.csv`;
    content = kind === "txt" ? items.filter(item => item.success).map(item => item.candidate).join("\n") : proxyIPCSV(items);
  } else {
    const items = filteredMihomoResults();
    if (!items.length) return;
    filename = kind === "txt" ? `CloudflareBestIP-Mihomo-${suffix}.txt` : `CloudflareBestIP-Mihomo-${suffix}.csv`;
    content = kind === "txt" ? items.filter(item => item.success).map(item => item.proxyIP || `${item.server}:${item.port}`).join("\n") : mihomoCSV(items);
  }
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
    mihomoMediaCheck: checked("mihomoMediaCheck"), mihomoSpeedTest: checked("mihomoSpeedTest"),
    mihomoMode, mihomoConcurrency: Math.min(16, Math.max(1, Math.trunc(Number(value("mihomoConcurrency")) || 8))),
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
    if (/^https?:\/\//i.test(file)) {
      sourceDescription.textContent = "已设置自定义下载地址；开始时会下载并验证内容是否包含 IP。";
      sourceDescription.title = file;
    } else if (file) {
      const displayName = file.split(/[\\/]/).filter(Boolean).pop() || file;
      sourceDescription.textContent = `已选择本地文件或路径：${displayName}。程序不会覆盖原文件。`;
      sourceDescription.title = file;
    } else {
      sourceDescription.textContent = "请选择内置地址库，或点击“浏览文件”导入本地 IP 文件。";
      sourceDescription.removeAttribute("title");
    }
  }
}

async function loadLibraries() {
  try {
    libraries = await ScanService.GetIPLibraries() as IPLibraryInfo[];
    byId<HTMLElement>("libraryCount").textContent = `内置 ${libraries.length} 个`;
    clearChildren(librarySelect);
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

    clearChildren(proxyipLibrarySelect);
    const allProxy = document.createElement("option");
    allProxy.value = "default";
    allProxy.textContent = "默认组合：ProxyIPDB + BestProxy + EdgeTunnel 示例";
    proxyipLibrarySelect.appendChild(allProxy);
    const edgeTunnelExample = document.createElement("option");
    edgeTunnelExample.value = "edgetunnel-example";
    edgeTunnelExample.textContent = `EdgeTunnel 文档示例 · ${edgeTunnelExampleProxyIP}`;
    proxyipLibrarySelect.appendChild(edgeTunnelExample);
    for (const library of libraries) {
      const option = document.createElement("option");
      option.value = library.id;
      option.textContent = `${library.label} · ${library.format}`;
      proxyipLibrarySelect.appendChild(option);
    }
    const scanCurrent = document.createElement("option");
    scanCurrent.value = "__scan_current__";
    scanCurrent.textContent = "当前 CDN 地址库 / 自定义文件";
    proxyipLibrarySelect.appendChild(scanCurrent);
    const preferredLibrary = savedProxyIPLibrary || "default";
    proxyipLibrarySelect.value = preferredLibrary === "default" || preferredLibrary === "__scan_current__" || preferredLibrary === "all" || preferredLibrary === "edgetunnel-example"
      ? preferredLibrary
      : (libraries.some(item => item.id === preferredLibrary) ? preferredLibrary : "default");
    proxyipLibrarySelect.addEventListener("change", scheduleSettingsSave);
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
  setValue("directIP", defaults.directIP || "");
  byId<HTMLInputElement>("enableTLS").checked = defaults.enableTLS;
  byId<HTMLInputElement>("downloadTestAll").checked = defaults.downloadTestAll;
}

async function loadAppSettings() {
  try {
    const settings = await ScanService.GetDefaults() as ScanOptions;
    applyDefaults({ ...fallbackOptions, ...settings });
    setValue("workerEndpoint", settings.workerEndpoint || defaultProxyIPWorkerEndpoint);
    setValue("workerToken", settings.workerToken || "");
    byId<HTMLSelectElement>("workerProvider").value = settings.workerProvider || "auto";
    byId<HTMLSelectElement>("workerPreset").value = (settings.workerEndpoint || defaultProxyIPWorkerEndpoint) === defaultProxyIPWorkerEndpoint ? "community" : "custom";
    byId<HTMLTextAreaElement>("proxyipInput").value = settings.proxyIPCandidates || "";
    byId<HTMLTextAreaElement>("subscriptionInput").value = settings.subscriptionInput || "";
    byId<HTMLInputElement>("mihomoMediaCheck").checked = settings.mihomoMediaCheck ?? true;
    byId<HTMLInputElement>("mihomoSpeedTest").checked = settings.mihomoSpeedTest ?? false;
    byId<HTMLInputElement>("mihomoConcurrency").value = String(Math.min(16, Math.max(1, settings.mihomoConcurrency || 8)));
    setMihomoMode(settings.mihomoMode === "proxyip" ? "proxyip" : "original", false);
    savedProxyIPLibrary = settings.proxyIPLibrary || "default";
    if (settings.taskMode === "proxyip") setTaskMode("proxyip");
    else if (settings.taskMode === "mihomo") setTaskMode("mihomo");
    settingsReady = true;
  } catch (error) {
    applyDefaults(fallbackOptions);
    setValue("workerEndpoint", defaultProxyIPWorkerEndpoint);
    byId<HTMLSelectElement>("workerProvider").value = "auto";
    byId<HTMLSelectElement>("workerPreset").value = "community";
    settingsReady = true;
    addLog(`读取配置失败，已使用默认配置：${String(error)}`);
  }
}

function collectAppSettings(): ScanOptions {
  return {
    ...readOptions(),
    workerEndpoint: value("workerEndpoint").trim() || defaultProxyIPWorkerEndpoint,
    workerToken: value("workerToken").trim(),
    workerProvider: byId<HTMLSelectElement>("workerProvider").value as "auto" | "cmliu" | "toicf",
    proxyIPCandidates: byId<HTMLTextAreaElement>("proxyipInput").value,
    subscriptionInput: byId<HTMLTextAreaElement>("subscriptionInput").value,
    proxyIPLibrary: proxyipLibrarySelect.value || savedProxyIPLibrary || "default",
    statusBarTheme: effectiveTheme,
    taskMode,
  };
}

async function saveAppSettings() {
  if (!settingsReady) return;
  try {
    await ScanService.SaveResults(JSON.stringify(collectAppSettings()), "", "settings");
  } catch (error) {
    addLog(`保存配置失败：${String(error)}`);
  }
}

function scheduleSettingsSave() {
  if (!settingsReady) return;
  if (settingsSaveTimer !== undefined) window.clearTimeout(settingsSaveTimer);
  settingsSaveTimer = window.setTimeout(() => {
    settingsSaveTimer = undefined;
    void saveAppSettings();
  }, 350);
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
  setResultMode("cdn");
  resultFilter.value = "all";
  updateResultActions();
  byId<HTMLElement>("resultCount").textContent = "等待检测结果";
  resetRunLogs();
  clearChildren(resultBody);
  setResultSkeleton(true, "loading");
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
    await saveAppSettings();
    await ScanService.Start(options as Parameters<typeof ScanService.Start>[0]);
    addLog("Go 引擎已接收任务，正在准备 IP 列表。");
    activateResultsView();
  } catch (error) {
    setRunning(false);
    addLog(`启动失败：${String(error)}`);
  }
}

async function startProxyIPScan() {
  if (running) return;
  const endpointValue = value("workerEndpoint").trim();
  if (workerPresetSelect.value === "custom" && !endpointValue) {
    addLog("请填写自建 Worker 根地址，或切换回上游公开探针。");
    return;
  }
  const endpoint = endpointValue || defaultProxyIPWorkerEndpoint;
  const token = value("workerToken").trim();
  const provider = byId<HTMLSelectElement>("workerProvider").value;
  const input = byId<HTMLTextAreaElement>("proxyipInput").value.trim() || "@default";
  let endpointURL: URL;
  try {
    endpointURL = new URL(endpoint);
    if (endpointURL.protocol !== "https:" && endpointURL.protocol !== "http:") throw new Error("URL 协议必须为 HTTP(S)");
  } catch (error) { addLog(`检测服务地址无效：${String(error)}`); return; }
  const detectedProvider = provider === "auto"
    ? (endpointURL.pathname.replace(/\/+$/, "").endsWith("/probe") || endpointURL.searchParams.has("candidate") || endpointURL.searchParams.has("candidates") ? "ToiCF" : "CMLiu")
    : provider === "toicf" ? "ToiCF" : "CMLiu";
  lastProxyIPSummary = null;
  setResultMode("proxyip");
  byId<HTMLElement>("resultCount").textContent = "等待 Worker 检测结果";
  resetRunLogs(); setResultSkeleton(true, "loading");
  byId<HTMLElement>("metricTotal").textContent = "—";
  byId<HTMLElement>("metricAlive").textContent = "0";
  byId<HTMLElement>("metricQualified").textContent = "0";
  byId<HTMLElement>("metricTime").textContent = "—";
  byId<HTMLElement>("metricOutput").textContent = "Worker 任务准备中";
  byId<HTMLElement>("dockProgress").style.width = "0%";
  byId<HTMLElement>("dockPercent").textContent = "0%";
  setRunning(true);
  addLog(`Worker API 协议：${detectedProvider}。${input === "@default" ? "正在读取默认候选并提交检测…" : "正在提交检测…"}`);
  try {
    await saveAppSettings();
    await ScanService.CheckProxyIPInput(`@start|${JSON.stringify({ endpoint, token, provider, input })}`);
    byId<HTMLElement>("proxyipStatus").textContent = "Worker 检测任务已启动。可使用底部停止按钮取消。";
    activateResultsView();
  } catch (error) {
    setRunning(false);
    addLog(`Worker 任务启动失败：${String(error)}`);
  }
}

async function startMihomoScan() {
  if (running) return;
  const subscription = subscriptionInput.value.trim();
  if (!subscription) { addLog("请先填写订阅 URL、节点 URI、Base64 或 Mihomo YAML。"); return; }
  if (mihomoMode === "proxyip" && !byId<HTMLTextAreaElement>("proxyipInput").value.trim()) {
    addLog("ProxyIP 注入模式需要先导入或填写候选地址。");
    return;
  }
  lastMihomoSummary = null;
  setResultMode("mihomo");
  resultFilter.value = "all";
  resetRunLogs(); setResultSkeleton(true, "loading");
  byId<HTMLElement>("resultCount").textContent = "等待 Mihomo 实测";
  byId<HTMLElement>("metricTotal").textContent = "—";
  byId<HTMLElement>("metricAlive").textContent = "0";
  byId<HTMLElement>("metricQualified").textContent = "0";
  byId<HTMLElement>("metricTime").textContent = "—";
  byId<HTMLElement>("metricOutput").textContent = "Mihomo 代理任务准备中";
  byId<HTMLElement>("dockProgress").style.width = "0%"; byId<HTMLElement>("dockPercent").textContent = "0%";
  setRunning(true);
  addLog(mihomoMode === "proxyip"
    ? "正在解析 EdgeTunnel 订阅并生成 ProxyIP 注入组合…"
    : "正在解析订阅原始节点并启动真实代理检测…");
  try {
    const options = collectAppSettings();
    options.taskMode = "mihomo";
    await saveAppSettings();
    await ScanService.Start(options as Parameters<typeof ScanService.Start>[0]);
    activateResultsView();
  } catch (error) {
    setRunning(false);
    addLog(`Mihomo 任务启动失败：${String(error)}`);
  }
}

function setMihomoMode(mode: "original" | "proxyip", save = true) {
  mihomoMode = mode;
  byId<HTMLInputElement>("mihomoModeOriginal").checked = mode === "original";
  byId<HTMLInputElement>("mihomoModeProxyIP").checked = mode === "proxyip";
  const hideProxyIPInputs = taskMode === "mihomo" && mode !== "proxyip";
  document.querySelectorAll<HTMLElement>(".mihomo-proxyip-only").forEach(element => {
    element.hidden = hideProxyIPInputs;
  });
  byId<HTMLElement>("mihomoModeHint").textContent = mode === "original"
    ? "直接检测订阅下发的节点，不修改原始传输参数；候选列表不会参与本次检测。"
    : "仅支持 EdgeTunnel 的 VLESS、Trojan 和 Shadowsocks URI；候选地址将写入传输 Path，Mihomo YAML 等格式不支持注入。";
  if (taskMode === "mihomo") {
    const requiredLabel = byId<HTMLTextAreaElement>("proxyipInput").closest(".field-group")?.querySelector("label em");
    if (requiredLabel) requiredLabel.textContent = mode === "proxyip" ? "必填" : "注入模式必填";
    byId<HTMLElement>("proxyipStatus").textContent = "必填：导入候选库或粘贴 ProxyIP 地址，每行一个；原订阅模式不会读取这些候选。";
    byId<HTMLElement>("dockDetail").textContent = mode === "proxyip" ? "EdgeTunnel ProxyIP 注入 · 并发实测" : "订阅原始节点 · 并发实测";
    updateModeToolbar();
  }
  if (save) scheduleSettingsSave();
}

function setTaskMode(mode: "cdn" | "proxyip" | "mihomo") {
  if (running) return;
  taskMode = mode;
  const panel = byId<HTMLElement>("configurationPanel");
  panel.dataset.taskMode = mode;
  byId<HTMLFormElement>("scanForm").hidden = mode !== "cdn";
  byId<HTMLElement>("proxyipConfig").hidden = mode === "cdn";
  document.querySelectorAll<HTMLButtonElement>(".task-mode-switch button").forEach(button => button.classList.toggle("active", button.dataset.mode === mode));
  document.querySelectorAll<HTMLElement>(".worker-only").forEach(element => { element.hidden = mode !== "proxyip"; });
  byId<HTMLElement>("mihomoSettings").hidden = mode !== "mihomo";
  byId<HTMLElement>("proxyipStatus").textContent = mode === "mihomo"
    ? "ProxyIP 注入模式需要导入候选；原订阅模式不会读取这些候选。"
    : "留空时自动读取 ProxyIPDB / BestProxy 候选，并额外加入 EdgeTunnel 文档中的社区示例域名，由 Worker 网络检测。";
  const candidateLabel = byId<HTMLTextAreaElement>("proxyipInput").closest(".field-group")?.querySelector("label em");
  if (candidateLabel && mode !== "mihomo") candidateLabel.textContent = "可选 · 留空使用默认候选";
  byId<HTMLElement>("proxyipLibraryStatus").textContent = mode === "mihomo"
    ? "先粘贴并解析订阅，再导入需要测试的 ProxyIP 候选。"
    : "默认候选会自动下载和去重，无需手动导入。";
  byId<HTMLTextAreaElement>("proxyipInput").placeholder = mode === "mihomo"
    ? "每行一个 ProxyIP（IP、[IPv6]、域名或 host:port）"
    : "每行一个 IP:端口、[IPv6]:端口或域名；留空使用内置候选组合";
  setMihomoMode(mihomoMode, false);
  setResultMode(mode);
  if (mode === "cdn" && lastSummary) renderSummary(lastSummary);
  else if (mode === "proxyip" && lastProxyIPSummary) renderProxyIPSummary(lastProxyIPSummary);
  else if (mode === "mihomo" && lastMihomoSummary) renderMihomoSummary(lastMihomoSummary);
  else {
    setResultSkeleton(true, running ? "loading" : "idle");
    byId<HTMLElement>("resultCount").textContent = "等待检测结果";
  }
  startButton.innerHTML = `<span class="button-play">▶</span> ${mode === "proxyip" ? "开始筛选" : mode === "mihomo" ? "开始代理实测" : "开始测速"}`;
  byId<HTMLElement>("dockDetail").textContent = mode === "proxyip" ? "公共探针或自建 Worker · 默认候选可直接开始" : mode === "mihomo" ? (mihomoMode === "proxyip" ? "EdgeTunnel ProxyIP 注入 · 并发实测" : "订阅原始节点 · 并发实测") : "配置参数后开始测速";
  updateModeToolbar();
}

type ThemeMode = "system" | "light" | "dark";
const themeModes: ThemeMode[] = ["system", "light", "dark"];
const themeLabels: Record<ThemeMode, string> = { system: "主题：系统", light: "主题：浅色", dark: "主题：深色" };
function updateThemeControls(mode: ThemeMode) {
  const mobileThemeButton = byId<HTMLButtonElement>("mobileThemeToggle");
  const accessibleLabel = `当前${themeLabels[mode]}，点击切换主题`;
  mobileThemeButton.setAttribute("aria-label", accessibleLabel);
  mobileThemeButton.title = `${themeLabels[mode]}，点击切换`;
  const dockThemeButton = byId<HTMLButtonElement>("themeToggle");
  dockThemeButton.setAttribute("aria-label", accessibleLabel);
  dockThemeButton.title = `${themeLabels[mode]}，点击切换`;
}

function updateThemeMetaColor() {
  const themeMeta = document.querySelector<HTMLMetaElement>('meta[name="theme-color"]');
  const themeColor = getComputedStyle(document.documentElement).getPropertyValue("--bg").trim();
  if (themeMeta && themeColor) themeMeta.setAttribute("content", themeColor);
}

let refreshSeededTheme: (() => void) | null = null;
function applyTheme(mode: ThemeMode) {
  document.documentElement.dataset.theme = mode;
  updateThemeControls(mode);
  const prefersDark = window.matchMedia?.("(prefers-color-scheme: dark)").matches ?? false;
  const isDark = mode === "dark" || (mode === "system" && prefersDark);
  effectiveTheme = isDark ? "dark" : "light";
  document.documentElement.dataset.effectiveTheme = effectiveTheme;
  if (refreshSeededTheme) refreshSeededTheme();
  updateThemeMetaColor();
  try { localStorage.setItem("cfbestip.theme", mode); } catch { /* WebView storage may be disabled. */ }
  if (settingsReady) scheduleSettingsSave();
}
let themeMode: ThemeMode = "system";
try {
  const savedTheme = localStorage.getItem("cfbestip.theme");
  if (savedTheme === "system" || savedTheme === "light" || savedTheme === "dark") themeMode = savedTheme;
} catch { /* Fall back to system theme. */ }
applyTheme(themeMode);
const colorSchemeQuery = window.matchMedia ? window.matchMedia("(prefers-color-scheme: dark)") : null;
if (colorSchemeQuery) {
  const handleColorSchemeChange = () => {
    if (themeMode === "system") applyTheme("system");
  };
  if (typeof colorSchemeQuery.addEventListener === "function") {
    colorSchemeQuery.addEventListener("change", handleColorSchemeChange);
  } else if (typeof colorSchemeQuery.addListener === "function") {
    colorSchemeQuery.addListener(handleColorSchemeChange);
  }
}
function cycleTheme() {
  const index = themeModes.indexOf(themeMode);
  themeMode = themeModes[(index + 1) % themeModes.length];
  applyTheme(themeMode);
}
byId<HTMLButtonElement>("themeToggle").addEventListener("click", cycleTheme);
byId<HTMLButtonElement>("mobileThemeToggle").addEventListener("click", cycleTheme);
window.addEventListener("resize", () => updateThemeControls(themeMode));
let resultResizeTimer = 0;
let resultResizeFrame = 0;
window.addEventListener("resize", () => {
  if (resultResizeFrame) cancelAnimationFrame(resultResizeFrame);
  resultResizeFrame = requestAnimationFrame(() => {
    resultResizeFrame = 0;
    resultSection.style.setProperty("--result-content-width", `${resultSection.clientWidth}px`);
  });
  window.clearTimeout(resultResizeTimer);
  resultResizeTimer = window.setTimeout(() => {
    if (running || resultSkeleton.hidden === false) return;
    const scrollTop = resultTableWrap.scrollTop;
    const scrollLeft = resultTableWrap.scrollLeft;
    const cardsScrollTop = resultCards.scrollTop;
    if (taskMode === "cdn" && lastSummary) renderSummary(lastSummary);
    else if (taskMode === "proxyip" && lastProxyIPSummary) renderProxyIPSummary(lastProxyIPSummary);
    else if (taskMode === "mihomo" && lastMihomoSummary) renderMihomoSummary(lastMihomoSummary);
    requestAnimationFrame(() => {
      resultTableWrap.scrollTop = scrollTop;
      resultTableWrap.scrollLeft = scrollLeft;
      resultCards.scrollTop = cardsScrollTop;
    });
  }, 180);
});

function normalizeThemeHex(value: string, fallback = "#FFD8BB"): string {
  const normalized = value.trim().replace(/^#/, "");
  return /^[0-9a-fA-F]{6}$/.test(normalized) ? `#${normalized.toUpperCase()}` : fallback;
}

function hexToHsl(hex: string): { h: number; s: number; l: number } {
  const value = normalizeThemeHex(hex).slice(1);
  const r = parseInt(value.slice(0, 2), 16) / 255;
  const g = parseInt(value.slice(2, 4), 16) / 255;
  const b = parseInt(value.slice(4, 6), 16) / 255;
  const max = Math.max(r, g, b);
  const min = Math.min(r, g, b);
  const delta = max - min;
  let h = 0;
  let s = 0;
  const l = (max + min) / 2;
  if (delta !== 0) {
    s = delta / (1 - Math.abs(2 * l - 1));
    if (max === r) h = ((g - b) / delta) % 6;
    else if (max === g) h = (b - r) / delta + 2;
    else h = (r - g) / delta + 4;
    h *= 60;
    if (h < 0) h += 360;
  }
  return { h, s, l };
}

function hslToRgb(h: number, s: number, l: number): [number, number, number] {
  const hue = ((h % 360) + 360) % 360;
  const saturation = Math.max(0, Math.min(1, s));
  const lightness = Math.max(0, Math.min(1, l));
  const c = (1 - Math.abs(2 * lightness - 1)) * saturation;
  const x = c * (1 - Math.abs((hue / 60) % 2 - 1));
  const m = lightness - c / 2;
  let rgb: [number, number, number];
  if (hue < 60) rgb = [c, x, 0];
  else if (hue < 120) rgb = [x, c, 0];
  else if (hue < 180) rgb = [0, c, x];
  else if (hue < 240) rgb = [0, x, c];
  else if (hue < 300) rgb = [x, 0, c];
  else rgb = [c, 0, x];
  return [
    Math.round((rgb[0] + m) * 255),
    Math.round((rgb[1] + m) * 255),
    Math.round((rgb[2] + m) * 255),
  ];
}

function relativeLuminance(rgb: [number, number, number]): number {
  const channels = rgb.map(value => {
    const channel = value / 255;
    return channel <= 0.04045 ? channel / 12.92 : Math.pow((channel + 0.055) / 1.055, 2.4);
  });
  return 0.2126 * channels[0] + 0.7152 * channels[1] + 0.0722 * channels[2];
}

function contrastRatio(a: number, b: number): number {
  const lighter = Math.max(a, b);
  const darker = Math.min(a, b);
  return (lighter + 0.05) / (darker + 0.05);
}

function createThemeRoles(seedHex: string, isDark: boolean): Record<string, string> {
  const seed = hexToHsl(seedHex);
  const hue = seed.s < 0.06 ? 212 : seed.h;
  const clamp = (value: number, min: number, max: number) => Math.max(min, Math.min(max, value));
  const hsl = (s: number, l: number) => `hsl(${hue.toFixed(1)}, ${(s * 100).toFixed(1)}%, ${(l * 100).toFixed(1)}%)`;
  const hsla = (s: number, l: number, a: number) => `hsla(${hue.toFixed(1)}, ${(s * 100).toFixed(1)}%, ${(l * 100).toFixed(1)}%, ${a})`;

  // Surfaces use the seed hue, but their chroma is deliberately much lower than
  // the action color. Dark mode carries a little more hue to create atmosphere;
  // light mode stays close to neutral paper, following FlClash's surface roles.
  const surfaceChroma = isDark
    ? clamp(seed.s * 0.15, 0.04, 0.13)
    : clamp(seed.s * 0.045, 0.008, 0.042);

  const surface = isDark ? {
    bg: hsl(surfaceChroma * 0.46, 0.072),
    panel: hsl(surfaceChroma * 0.78, 0.137),
    panel2: hsl(surfaceChroma * 1.08, 0.188),
    inset: hsl(surfaceChroma * 0.72, 0.157),
    toolbar: hsl(surfaceChroma * 1.06, 0.166),
    stage: hsl(surfaceChroma * 0.82, 0.174),
    hover: hsl(surfaceChroma * 1.42, 0.225),
    chrome: hsla(surfaceChroma * 0.12, 0.094, 0.96),
    // The desktop navigation rail and bottom action dock are one visual system.
    // Sharing a surface tone prevents the mode buttons from looking detached.
    sidebar: hsla(surfaceChroma * 0.24, 0.091, 0.97),
    dock: hsla(surfaceChroma * 0.24, 0.091, 0.97),
    floating: hsl(surfaceChroma * 1.08, 0.198),
    selected: hsl(surfaceChroma * 1.48, 0.218),
    line: hsl(surfaceChroma * 0.82, 0.305),
    ink: hsl(0.075, 0.955),
    muted: hsl(0.065, 0.735),
  } : {
    bg: hsl(surfaceChroma * 0.42, 0.966),
    panel: hsl(surfaceChroma * 0.68, 0.995),
    panel2: hsl(surfaceChroma * 0.86, 0.978),
    inset: hsl(surfaceChroma * 0.70, 0.951),
    toolbar: hsl(surfaceChroma * 0.98, 0.953),
    stage: hsl(surfaceChroma * 0.60, 0.966),
    hover: hsl(surfaceChroma * 1.40, 0.932),
    chrome: hsla(surfaceChroma * 0.10, 0.965, 0.94),
    sidebar: hsla(surfaceChroma * 0.22, 0.948, 0.97),
    dock: hsla(surfaceChroma * 0.22, 0.948, 0.97),
    floating: hsl(surfaceChroma * 0.70, 0.991),
    selected: hsl(surfaceChroma * 1.55, 0.941),
    line: hsl(surfaceChroma * 0.82, 0.872),
    ink: hsl(0.055, 0.175),
    muted: hsl(0.045, 0.425),
  };

  // The raw seed is a color identity, not always a usable button color.
  // Tone it differently in each brightness mode, then choose readable text.
  const accentS = isDark
    ? clamp(seed.s * 0.42, 0.12, 0.34)
    : clamp(seed.s * 0.34, 0.08, 0.27);
  let accentL = isDark
    ? clamp(seed.l + 0.06, 0.66, 0.79)
    : clamp(seed.l * 0.46, 0.34, 0.48);
  let accentRgb = hslToRgb(hue, accentS, accentL);
  const darkTextRgb: [number, number, number] = [35, 29, 25];
  let accentLuminance = relativeLuminance(accentRgb);
  let whiteContrast = contrastRatio(1, accentLuminance);
  let darkTextContrast = contrastRatio(accentLuminance, relativeLuminance(darkTextRgb));

  if (Math.max(whiteContrast, darkTextContrast) < 4.5) {
    const direction = whiteContrast > darkTextContrast ? -1 : 1;
    const lowerBound = isDark ? 0.58 : 0.28;
    const upperBound = isDark ? 0.88 : 0.66;
    for (let step = 1; step <= 36; step++) {
      const candidateL = clamp(accentL + direction * step * 0.01, lowerBound, upperBound);
      const candidateRgb = hslToRgb(hue, accentS, candidateL);
      const candidateLum = relativeLuminance(candidateRgb);
      const candidateWhite = contrastRatio(1, candidateLum);
      const candidateDark = contrastRatio(candidateLum, relativeLuminance(darkTextRgb));
      accentL = candidateL;
      accentRgb = candidateRgb;
      accentLuminance = candidateLum;
      whiteContrast = candidateWhite;
      darkTextContrast = candidateDark;
      if (Math.max(whiteContrast, darkTextContrast) >= 4.5) break;
    }
  }

  const accentContrast = darkTextContrast >= whiteContrast ? "#231D19" : "#FFFFFF";
  const accentHoverL = clamp(accentL + (isDark ? 0.035 : -0.035), 0.28, 0.88);
  const softS = clamp(seed.s * 0.14, 0.025, isDark ? 0.11 : 0.09);
  const accentSoft = isDark ? hsl(softS, 0.265) : hsl(softS, 0.946);
  const accentBorder = isDark ? hsl(clamp(softS * 1.28, 0.07, 0.24), 0.43) : hsl(clamp(softS * 1.35, 0.06, 0.22), 0.765);
  const accentRgbText = accentRgb.join(", ");
  const ambientAlpha = isDark ? 0.10 : 0.045;
  const accentGlow = `rgba(${accentRgbText}, ${isDark ? 0.11 : 0.075})`;
  const ambientGlow = `rgba(${accentRgbText}, ${ambientAlpha})`;

  return {
    "--bg": surface.bg,
    "--panel": surface.panel,
    "--panel2": surface.panel2,
    "--surface-page": surface.bg,
    "--surface-card": surface.panel,
    "--surface-inset": surface.inset,
    "--surface-toolbar": surface.toolbar,
    "--surface-stage": surface.stage,
    "--surface-hover": surface.hover,
    "--surface-selected": surface.selected,
    "--surface-header": surface.chrome,
    "--surface-chrome": surface.chrome,
    "--surface-titlebar": surface.chrome,
    "--surface-sidebar": surface.sidebar,
    "--surface-rail": surface.sidebar,
    "--surface-dock": surface.dock,
    "--surface-floating": surface.floating,
    "--surface-modal": surface.floating,
    "--line": surface.line,
    "--ink": surface.ink,
    "--text": surface.ink,
    "--muted": surface.muted,
    "--text-secondary": surface.muted,
    "--accent-seed": seedHex,
    "--accent": hsl(accentS, accentL),
    "--accent-hover": hsl(accentS, accentHoverL),
    "--accent-soft": accentSoft,
    "--accent-border": accentBorder,
    "--accent-contrast": accentContrast,
    "--accent-rgb": accentRgbText,
    "--accent-glow": accentGlow,
    "--ambient-glow": ambientGlow,
    "--status-running": isDark ? "#84B5D6" : "#527F9F",
    "--status-running-soft": isDark ? "rgba(93,157,200,.16)" : "rgba(82,127,159,.10)",
    "--status-running-border": isDark ? "rgba(132,181,214,.30)" : "rgba(82,127,159,.22)",
    "--blue": hsl(accentS, accentL),
    "--cyan": hsl(Math.min(1, accentS * 0.72), clamp(accentL + (isDark ? 0.04 : -0.015), 0.38, 0.82)),
    "--success": isDark ? "#91CBA7" : "#39765A",
    "--warning": isDark ? "#E5BE7A" : "#94651F",
    "--danger": isDark ? "#F09A9E" : "#AD4D52",
    "--success-soft": isDark ? "rgba(85,156,111,.18)" : "rgba(57,118,90,.10)",
    "--warning-soft": isDark ? "rgba(190,145,69,.18)" : "rgba(148,101,31,.10)",
    "--danger-soft": isDark ? "rgba(191,82,88,.18)" : "rgba(173,77,82,.10)",
    "--success-border": isDark ? "rgba(145,203,167,.30)" : "rgba(57,118,90,.24)",
    "--warning-border": isDark ? "rgba(229,190,122,.30)" : "rgba(148,101,31,.24)",
    "--danger-border": isDark ? "rgba(240,154,158,.30)" : "rgba(173,77,82,.24)",
    "--control-bg": surface.inset,
    "--control-bg-hover": surface.hover,
    "--control-bg-selected": accentSoft,
    "--control-border": surface.line,
    "--control-text": surface.ink,
    "--control-muted": surface.muted,
    "--shadow-soft": isDark ? "rgba(0,0,0,.34)" : "rgba(47,37,31,.065)",
  };
}

let themeSeed = "#FFD8BB";
function updateSeedControls() {
  document.querySelectorAll<HTMLButtonElement>(".accent-swatch[data-seed]").forEach(button => {
    const value = normalizeThemeHex(button.dataset.seed || "");
    button.setAttribute("aria-pressed", String(value === themeSeed));
    const swatch = button.querySelector<HTMLElement>("span");
    if (swatch) swatch.style.backgroundColor = value;
  });
  document.querySelectorAll<HTMLElement>(".accent-picker-current").forEach(current => {
    current.style.backgroundColor = themeSeed;
    current.title = `当前主题色：${themeSeed}`;
  });
  document.querySelectorAll<HTMLInputElement>(".accent-custom-input").forEach(input => {
    if (input.value.toUpperCase() !== themeSeed) input.value = themeSeed;
  });
  document.querySelectorAll<HTMLOutputElement>(".accent-custom-value").forEach(output => {
    output.value = themeSeed;
  });
}

function applyThemeSeed(value: string, persist = true) {
  themeSeed = normalizeThemeHex(value, themeSeed);
  const root = document.documentElement;
  root.dataset.accent = "seed";
  root.dataset.accentSeed = themeSeed.slice(1).toLowerCase();
  const roles = createThemeRoles(themeSeed, effectiveTheme === "dark");
  Object.keys(roles).forEach(name => root.style.setProperty(name, roles[name]));
  updateSeedControls();
  updateThemeMetaColor();
  if (persist) {
    try {
      localStorage.setItem("cfbestip.accent.hex", themeSeed);
      localStorage.setItem("cfbestip.accent", themeSeed);
    } catch { /* WebView storage may be disabled. */ }
  }
  if (persist && settingsReady) scheduleSettingsSave();
}

const legacyAccentSeeds: Record<string, string> = {
  mist: "#526F86", sage: "#536F67", clay: "#846654",
  blue: "#4969C8", violet: "#7252B8", teal: "#167B78",
  rose: "#A84F6D", amber: "#95631F", graphite: "#58677A",
};
try {
  const savedHex = localStorage.getItem("cfbestip.accent.hex");
  const savedAccent = localStorage.getItem("cfbestip.accent");
  if (savedHex && /^#?[0-9a-fA-F]{6}$/.test(savedHex.trim())) themeSeed = normalizeThemeHex(savedHex);
  else if (savedAccent && /^#?[0-9a-fA-F]{6}$/.test(savedAccent.trim())) themeSeed = normalizeThemeHex(savedAccent);
  else if (savedAccent && legacyAccentSeeds[savedAccent]) themeSeed = legacyAccentSeeds[savedAccent];
} catch { /* Fall back to the default theme seed. */ }
refreshSeededTheme = () => applyThemeSeed(themeSeed, false);
applyThemeSeed(themeSeed, false);
try {
  // Persist only the migrated color value; do not trigger a settings rewrite during startup.
  localStorage.setItem("cfbestip.accent.hex", themeSeed);
  localStorage.setItem("cfbestip.accent", themeSeed);
} catch { /* WebView storage may be disabled. */ }

type AccentPickerBinding = {
  picker: HTMLElement;
  trigger: HTMLButtonElement;
  panel: HTMLElement;
  placeholder: Comment;
};

let activeAccentPicker: AccentPickerBinding | null = null;

function restoreAccentPanel(binding: AccentPickerBinding) {
  const { panel, placeholder } = binding;
  panel.hidden = true;
  panel.classList.remove("is-portaled", "is-compact");
  panel.style.position = "";
  panel.style.left = "";
  panel.style.right = "";
  panel.style.top = "";
  panel.style.bottom = "";
  panel.style.width = "";
  panel.style.maxWidth = "";
  panel.style.maxHeight = "";
  panel.style.visibility = "";
  panel.style.transform = "";
  if (placeholder.parentNode) placeholder.parentNode.insertBefore(panel, placeholder.nextSibling);
  binding.trigger.setAttribute("aria-expanded", "false");
}

function closeAccentPicker(restoreFocus = false) {
  if (!activeAccentPicker) return;
  const binding = activeAccentPicker;
  activeAccentPicker = null;
  restoreAccentPanel(binding);
  if (restoreFocus) binding.trigger.focus();
}

function positionAccentPanel(binding: AccentPickerBinding) {
  const { panel, trigger, picker } = binding;
  if (activeAccentPicker !== binding || panel.hidden) return;

  const viewport = window.visualViewport;
  const viewportWidth = Math.max(1, Math.floor(viewport?.width || window.innerWidth));
  const viewportHeight = Math.max(1, Math.floor(viewport?.height || window.innerHeight));
  const offsetLeft = Math.floor(viewport?.offsetLeft || 0);
  const offsetTop = Math.floor(viewport?.offsetTop || 0);
  const edge = 12;

  panel.style.visibility = "hidden";
  panel.style.left = "0px";
  panel.style.right = "auto";
  panel.style.top = "0px";
  panel.style.bottom = "auto";
  const availableWidth = Math.max(1, viewportWidth - edge * 2);
  const availableHeight = Math.max(80, viewportHeight - edge * 2);
  panel.classList.toggle("is-compact", availableWidth < 216);
  panel.style.setProperty("width", `${Math.min(244, availableWidth)}px`, "important");
  panel.style.setProperty("max-width", `${availableWidth}px`, "important");
  panel.style.maxHeight = `${availableHeight}px`;

  const panelRect = panel.getBoundingClientRect();
  const triggerRect = trigger.getBoundingClientRect();
  const panelWidth = Math.max(1, Math.min(panelRect.width || 244, viewportWidth - edge * 2));
  const panelHeight = Math.max(1, Math.min(panelRect.height || 240, viewportHeight - edge * 2));
  let left: number;
  let top: number;

  if (picker.classList.contains("rail-accent-picker")) {
    left = triggerRect.right + 10;
    if (left + panelWidth > offsetLeft + viewportWidth - edge) left = triggerRect.left - panelWidth - 10;
    top = triggerRect.bottom - panelHeight;
  } else {
    left = triggerRect.right - panelWidth;
    top = triggerRect.bottom + 8;
    if (top + panelHeight > offsetTop + viewportHeight - edge) top = triggerRect.top - panelHeight - 8;
  }

  left = Math.max(offsetLeft + edge, Math.min(left, offsetLeft + viewportWidth - panelWidth - edge));
  top = Math.max(offsetTop + edge, Math.min(top, offsetTop + viewportHeight - panelHeight - edge));
  panel.style.left = `${Math.round(left)}px`;
  panel.style.top = `${Math.round(top)}px`;
  panel.style.visibility = "visible";
}

function openAccentPicker(binding: AccentPickerBinding) {
  if (activeAccentPicker === binding) {
    closeAccentPicker();
    return;
  }
  closeAccentPicker();
  activeAccentPicker = binding;
  binding.panel.classList.add("is-portaled");
  binding.panel.hidden = false;
  binding.trigger.setAttribute("aria-expanded", "true");
  // Moving the popup to body escapes clipping and stacking contexts created by
  // the titlebar, side rail, scrolling panels and mobile topbar.
  document.body.appendChild(binding.panel);
  positionAccentPanel(binding);
  if (typeof window.requestAnimationFrame === "function") {
    window.requestAnimationFrame(() => positionAccentPanel(binding));
  }
}

document.querySelectorAll<HTMLElement>(".accent-picker").forEach(picker => {
  const trigger = picker.querySelector<HTMLButtonElement>(".accent-picker-trigger");
  const panel = picker.querySelector<HTMLElement>(".accent-picker-panel");
  if (!trigger || !panel) return;
  const placeholder = document.createComment("accent-picker-panel");
  picker.insertBefore(placeholder, panel);
  const binding = { picker, trigger, panel, placeholder };
  if (!panel.id) panel.id = picker.classList.contains("rail-accent-picker") ? "accent-picker-panel-rail" : "accent-picker-panel-mobile";
  trigger.setAttribute("aria-haspopup", "dialog");
  trigger.setAttribute("aria-controls", panel.id);
  panel.setAttribute("role", "dialog");

  trigger.addEventListener("click", () => openAccentPicker(binding));
  panel.querySelectorAll<HTMLButtonElement>(".accent-swatch[data-seed]").forEach(button => {
    button.addEventListener("click", () => {
      applyThemeSeed(button.dataset.seed || "#FFD8BB");
      closeAccentPicker();
    });
  });
  const customInput = panel.querySelector<HTMLInputElement>(".accent-custom-input");
  if (customInput) {
    customInput.addEventListener("input", () => applyThemeSeed(customInput.value));
    customInput.addEventListener("change", () => applyThemeSeed(customInput.value));
  }
});

document.addEventListener("pointerdown", event => {
  if (!activeAccentPicker) return;
  const target = event.target as Node | null;
  if (target && (activeAccentPicker.panel.contains(target) || activeAccentPicker.picker.contains(target))) return;
  closeAccentPicker();
});
document.addEventListener("keydown", event => {
  if (event.key === "Escape") closeAccentPicker(true);
});
window.addEventListener("resize", () => {
  if (activeAccentPicker) positionAccentPanel(activeAccentPicker);
});
window.addEventListener("scroll", event => {
  if (!activeAccentPicker) return;
  const target = event.target as Node | null;
  if (target && (target === activeAccentPicker.panel || activeAccentPicker.panel.contains(target))) return;
  const rect = activeAccentPicker.trigger.getBoundingClientRect();
  const viewportTop = window.visualViewport?.offsetTop || 0;
  const viewportBottom = viewportTop + (window.visualViewport?.height || window.innerHeight);
  if (rect.bottom < viewportTop || rect.top > viewportBottom) closeAccentPicker();
  else positionAccentPanel(activeAccentPicker);
}, true);
if (window.visualViewport) {
  window.visualViewport.addEventListener("resize", () => {
    if (activeAccentPicker) positionAccentPanel(activeAccentPicker);
  });
  window.visualViewport.addEventListener("scroll", () => {
    if (activeAccentPicker) positionAccentPanel(activeAccentPicker);
  });
}

document.querySelectorAll<HTMLButtonElement>(".task-mode-switch button").forEach(button => {
  button.addEventListener("click", () => { const mode = button.dataset.mode === "proxyip" ? "proxyip" : button.dataset.mode === "mihomo" ? "mihomo" : "cdn"; setTaskMode(mode); scheduleSettingsSave(); });
});

librarySelect.addEventListener("change", () => {
  const selected = librarySelect.value;
  const library = libraries.find(item => item.id === selected);
  if (selected === "all") selectSource("all");
  else if (library) selectSource(library.id);
  else selectSource("");
  scheduleSettingsSave();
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
  scheduleSettingsSave();
});
byId<HTMLButtonElement>("chooseFile").addEventListener("click", async () => {
  try {
    const path = await ScanService.ChooseInputFile() as string;
    if (path) {
      selectSource(path);
      scheduleSettingsSave();
      addLog(`已选择本地 IP 文件：${path}`);
    }
  } catch (error) {
    addLog(`打开文件选择器失败：${String(error)}`);
  }
});

startButton.addEventListener("click", () => { if (taskMode === "proxyip") void startProxyIPScan(); else if (taskMode === "mihomo") void startMihomoScan(); else void startScan(); });
form.noValidate = true;
form.addEventListener("input", scheduleSettingsSave);
form.addEventListener("change", scheduleSettingsSave);
for (const control of Array.from(document.querySelectorAll<HTMLInputElement | HTMLTextAreaElement | HTMLSelectElement>("#proxyipConfig input, #proxyipConfig textarea, #proxyipConfig select"))) {
  control.addEventListener("input", scheduleSettingsSave);
  control.addEventListener("change", scheduleSettingsSave);
}
form.addEventListener("submit", event => { event.preventDefault(); if (taskMode === "cdn") void startScan(); });
for (const control of Array.from(document.querySelectorAll<HTMLInputElement | HTMLTextAreaElement>("#mihomoSettings input, #mihomoSettings textarea"))) {
  control.addEventListener("input", scheduleSettingsSave);
  control.addEventListener("change", scheduleSettingsSave);
}
byId<HTMLInputElement>("mihomoModeOriginal").addEventListener("change", () => setMihomoMode("original"));
byId<HTMLInputElement>("mihomoModeProxyIP").addEventListener("change", () => setMihomoMode("proxyip"));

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
  const text = getRecentLogLines(maxLogHistory).join("\n");
  if (!text) {
    addLog("当前没有可复制的日志。");
    return;
  }
  const button = byId<HTMLButtonElement>("copyLog");
  const copied = await copyText(text);
  const previous = button.textContent || "复制日志";
  button.textContent = copied ? "已复制" : "复制失败";
  button.classList.toggle("copied", copied);
  if (copied) addToast("已复制完整日志", "success");
  else addLog("复制日志失败：原生剪贴板、Clipboard API 和兼容复制方式均不可用。");
  window.setTimeout(() => {
    button.textContent = previous;
    button.classList.remove("copied");
  }, 1400);
}

byId<HTMLButtonElement>("copyLog").addEventListener("click", () => { void copyLogHistory(); });
byId<HTMLButtonElement>("clearLog").addEventListener("click", () => {
  resetRunLogs();
});
resultFilter.addEventListener("change", () => {
  if (taskMode === "proxyip" && lastProxyIPSummary) renderProxyIPSummary(lastProxyIPSummary);
  else if (taskMode === "mihomo" && lastMihomoSummary) renderMihomoSummary(lastMihomoSummary);
  else if (taskMode === "cdn" && lastSummary) renderSummary(lastSummary);
});
function applyResultSort(key: ResultSortKey | null) {
  resultSort = key ? { key, direction: resultSort?.key === key ? resultSort.direction : resultSortDefaults[key] } : null;
  updateSortHeaders();
  if (taskMode === "cdn" && lastSummary) renderSummary(lastSummary);
}

resultSortSelect.addEventListener("change", () => {
  if (taskMode !== "cdn") return;
  const key = resultSortSelect.value === "none" ? null : resultSortSelect.value as ResultSortKey;
  applyResultSort(key);
});
resultHead.addEventListener("click", event => {
  const button = (event.target as HTMLElement).closest<HTMLButtonElement>("button[data-sort]");
  if (!button || taskMode !== "cdn") return;
  const key = button.dataset.sort as ResultSortKey;
  const direction: 1 | -1 = resultSort?.key === key
    ? (resultSort.direction === 1 ? -1 : 1)
    : resultSortDefaults[key];
  resultSort = { key, direction };
  updateSortHeaders();
  if (lastSummary) renderSummary(lastSummary);
});
// Prevent the browser's native text selection while Shift-clicking result rows.
resultBody.addEventListener("mousedown", event => {
  if (!event.shiftKey || event.button !== 0 || (event.target as HTMLElement).closest("button, a, input, select")) return;
  const row = (event.target as HTMLElement).closest<HTMLTableRowElement>("tr[data-result-key]");
  if (row) event.preventDefault();
});
resultBody.addEventListener("click", event => {
  if (handleResultCopyClick(event as MouseEvent)) return;
  if (suppressNextResultClick) { suppressNextResultClick = false; event.preventDefault(); return; }
  const row = (event.target as HTMLElement).closest<HTMLTableRowElement>("tr[data-result-key]");
  if (row) { row.focus({ preventScroll: true }); selectResultRow(row, event as MouseEvent, mobileSelectionMode); }
});
function openResultCardForRow(key: string) {
  setResultView("cards");
  const card = Array.from(resultCards.querySelectorAll<HTMLElement>("[data-result-key]"))
    .find(item => item.dataset.resultKey === key);
  if (!card) return;
  card.classList.add("result-card-opened");
  try {
    card.scrollIntoView({ behavior: "smooth", block: "center" });
  } catch {
    card.scrollIntoView();
  }
  card.focus({ preventScroll: true });
  window.setTimeout(() => card.classList.remove("result-card-opened"), 1300);
}
resultBody.addEventListener("dblclick", event => {
  if ((event.target as HTMLElement).closest("button, a, input, select")) return;
  const row = (event.target as HTMLElement).closest<HTMLTableRowElement>("tr[data-result-key]");
  const key = row?.dataset.resultKey;
  if (key) openResultCardForRow(key);
});
// Prevent native text selection on modifier-click just as in the list view.
resultCards.addEventListener("mousedown", event => {
  if (!event.shiftKey || event.button !== 0 || (event.target as HTMLElement).closest("button, a, input, select")) return;
  const card = (event.target as HTMLElement).closest<HTMLElement>("[data-result-key]");
  if (card) event.preventDefault();
});
resultCards.addEventListener("click", event => {
  if (handleResultCopyClick(event as MouseEvent)) return;
  if (suppressNextResultClick) { suppressNextResultClick = false; event.preventDefault(); return; }
  const card = (event.target as HTMLElement).closest<HTMLElement>("[data-result-key]");
  if (card) { card.focus({ preventScroll: true }); selectResultRow(card, event as MouseEvent, mobileSelectionMode); }
});
resultCards.addEventListener("keydown", event => {
  if (event.key !== "Enter" && event.key !== " ") return;
  if ((event.target as HTMLElement).closest("button, a, input, select, textarea")) return;
  const card = (event.target as HTMLElement).closest<HTMLElement>("[data-result-key]");
  if (!card) return;
  event.preventDefault();
  selectResultRow(card, null, false);
});
function beginMobileLongPressSelection(event: PointerEvent, selector: string) {
  if (event.pointerType !== "touch") return;
  const origin = event.target as HTMLElement;
  if (origin.closest("button, a, input, select, textarea")) return;
  const target = origin.closest<HTMLElement>(selector);
  if (!target) return;
  window.clearTimeout(longPressTimer);
  longPressTimer = window.setTimeout(() => {
    mobileSelectionMode = true;
    selectResultRow(target, null, true);
    suppressNextResultClick = true;
  }, 480);
}

resultBody.addEventListener("pointerdown", event => beginMobileLongPressSelection(event, "tr[data-result-key]"));
resultCards.addEventListener("pointerdown", event => beginMobileLongPressSelection(event, "[data-result-key]"));
for (const eventName of ["pointerup", "pointercancel", "pointermove", "pointerleave"]) {
  resultBody.addEventListener(eventName, () => window.clearTimeout(longPressTimer));
  resultCards.addEventListener(eventName, () => window.clearTimeout(longPressTimer));
}
resultBody.addEventListener("keydown", event => {
  if (event.key !== "Enter" && event.key !== " ") return;
  const row = (event.target as HTMLElement).closest<HTMLTableRowElement>("tr[data-result-key]");
  if (!row) return;
  event.preventDefault();
  selectResultRow(row, null);
});
byId<HTMLButtonElement>("selectAllResults").addEventListener("click", () => {
  visibleResultKeys().forEach(key => selectedResultKeys.add(key));
  updateSelectionUI();
});
byId<HTMLButtonElement>("clearResultSelection").addEventListener("click", () => {
  selectedResultKeys.clear(); selectionAnchorKey = ""; mobileSelectionMode = false; updateSelectionUI();
});
byId<HTMLButtonElement>("copySelectedResults").addEventListener("click", () => { void copySelectedResults(); });
window.addEventListener("keydown", event => {
  const target = event.target as HTMLElement | null;
  const inEditable = Boolean(target?.closest("input, textarea, select, [contenteditable='true']"));
  if (inEditable) return;
  if ((event.ctrlKey || event.metaKey) && event.key.toLowerCase() === "a" && resultSection.contains(document.activeElement)) {
    event.preventDefault(); visibleResultKeys().forEach(key => selectedResultKeys.add(key)); updateSelectionUI();
  }
  if ((event.ctrlKey || event.metaKey) && event.key.toLowerCase() === "c" && selectedResultKeys.size && resultSection.contains(document.activeElement)) {
    event.preventDefault(); void copySelectedResults();
  }
  if (event.key === "Escape" && selectedResultKeys.size) { selectedResultKeys.clear(); selectionAnchorKey = ""; mobileSelectionMode = false; updateSelectionUI(); }
});
byId<HTMLButtonElement>("copyResults").addEventListener("click", () => { void copyResults(); });
byId<HTMLButtonElement>("downloadTxt").addEventListener("click", () => { void downloadResults("txt"); });
byId<HTMLButtonElement>("downloadCsv").addEventListener("click", () => { void downloadResults("csv"); });

openLogButton.addEventListener("click", () => {
  if (logDrawerBackdrop.hidden) openLogDrawer();
  else closeLogDrawer();
});
closeLogDrawerButton.addEventListener("click", closeLogDrawer);
logDrawerBackdrop.addEventListener("click", event => {
  if (event.target === logDrawerBackdrop) closeLogDrawer();
});
window.addEventListener("keydown", event => {
  if (event.key === "Escape" && !logDrawerBackdrop.hidden) closeLogDrawer();
});

document.querySelectorAll<HTMLButtonElement>("#mobileTabs button").forEach(button => {
  button.addEventListener("click", () => {
    const tab = button.dataset.tab || "config";
    workspaceGrid.dataset.mobileTab = tab;
    document.querySelectorAll<HTMLButtonElement>("#mobileTabs button").forEach(item => item.classList.toggle("active", item === button));
  });
});

function renderMihomoSummary(summary: MihomoSummary) {
  setResultSkeleton(false);
  lastMihomoSummary = summary;
  setResultMode("mihomo", false);
  byId<HTMLElement>("metricTotal").textContent = summary.total.toLocaleString();
  byId<HTMLElement>("metricAlive").textContent = summary.success.toLocaleString();
  byId<HTMLElement>("metricQualified").textContent = summary.results.filter(item => item.chatGPT).length.toLocaleString();
  byId<HTMLElement>("metricTime").textContent = `${summary.elapsedSeconds.toFixed(1)}s`;
  byId<HTMLElement>("metricOutput").textContent = summary.serviceError || (summary.stopped ? "任务已停止" : "Mihomo 实测完成");
  clearChildren(resultBody);
  clearChildren(resultCards);
  const items = filteredMihomoResults();
  byId<HTMLElement>("resultCount").textContent = `${items.length} / ${summary.results.length} 个代理节点`;
  if (!items.length) {
    const row = resultBody.insertRow(); const cell = row.insertCell(); cell.colSpan = visibleResultColumnCount("mihomo"); cell.className = "table-empty";
    cell.textContent = summary.serviceError || "没有可展示的 Mihomo 检测结果。";
    const empty = document.createElement("p"); empty.className = "result-cards-empty"; empty.textContent = cell.textContent;
    resultCards.appendChild(empty);
  }
  for (const item of items) {
    if (resultView === "cards") { renderMihomoCard(item); continue; }
    const row = resultBody.insertRow();
    attachResultRow(row, item);
    const nameLabel = document.createElement("span");
    nameLabel.textContent = item.name || `${item.server}:${item.port}`;
    const name = appendModeCell(row, "name", nameLabel, `${item.protocol} ${item.server}:${item.port}${item.error ? `\n${item.error}` : ""}`);
    if (name && item.error) {
      const detail = document.createElement("small");
      detail.className = "result-inline-error";
      detail.textContent = item.error;
      name.appendChild(detail);
    }
    appendModeCell(row, "proxy", item.proxyIP || "原节点");
    appendModeCell(row, "cloudflare", item.cloudflare ? "可访问" : "失败");
    appendModeCell(row, "exit", [item.cfExitIP, item.cfLocation, item.cfColo].filter(Boolean).join(" / ") || "—", [item.cfExitIP, item.cfLocation, item.cfColo].filter(Boolean).join(" / "));
    appendModeCell(row, "chatgpt", item.chatGPT ? (item.openAIClient ? "ChatGPT 网页 + 客户端" : "ChatGPT 网页") : item.openAIWeb ? "仅 OpenAI API" : "不可用");
    appendModeCell(row, "platforms", [item.youtube ? `YT:${item.youtube}` : "", item.netflix ? "NF" : "", item.disney ? "Disney" : "", item.gemini ? `Gemini:${item.gemini}` : "", item.tiktok ? `TikTok:${item.tiktok}` : ""].filter(Boolean).join(" · ") || "—");
    appendModeCell(row, "speed", item.speedMBps ? `${item.speedMBps.toFixed(2)} MB/s` : "未测速");
    appendRowCopyButton(row, resultKey(item));
    if (item.error) row.title = item.error;
  }
  updateResultActions();
}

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
      ? `已停止：共检测 ${summary.total} 个 IP，发现 ${summary.alive} 个可用节点，保留 ${summary.results.length} 条结果。`
      : `完成：${summary.alive}/${summary.total} 个可用，${summary.qualified} 个达标。`);
    byId<HTMLElement>("dockState").textContent = summary.stopped ? "已停止 · 结果已保留" : "测速完成";
    byId<HTMLElement>("dockDetail").textContent = `${summary.results.length} 条结果 · ${summary.elapsedSeconds.toFixed(1)} 秒`;
      byId<HTMLElement>("metricOutput").textContent = summary.outputFile || "尚未生成结果文件";
    if (!summary.stopped) updateProgress({ phase: "complete", done: 1, total: 1, alive: summary.alive, qualified: summary.qualified });
    activateResultsView(true);
  });
  Events.On("proxyip:complete", event => {
    const summary = eventData<ProxyIPTaskSummary>(event);
    renderProxyIPSummary(summary);
    setRunning(false);
    const checkedCount = summary.results?.length || 0;
    addLog(summary.serviceError
      ? `Worker 请求异常：已收到 ${checkedCount}/${summary.total} 个候选结果。原因：${summary.serviceError}`
      : summary.stopped
        ? `Worker 检测已停止：已完成 ${checkedCount}/${summary.total} 个候选，其中 ${summary.success} 个可用。`
        : (summary.runtimeErrors || summary.resolveErrors)
          ? `Worker 检测已完成：${checkedCount}/${summary.total} 个候选已返回；${summary.success} 个可用，探测异常 ${summary.runtimeErrors || 0} 个，解析失败 ${summary.resolveErrors || 0} 个。`
          : `Worker 检测完成：${summary.success}/${summary.total} 个候选可用。`);
    byId<HTMLElement>("dockState").textContent = summary.serviceError ? "Worker 请求异常 · 结果已保留" : summary.stopped ? "已停止 · 结果已保留" : "Worker 检测完成";
    byId<HTMLElement>("dockDetail").textContent = `${checkedCount}/${summary.total} 个候选${summary.runtimeErrors ? ` · 探测异常 ${summary.runtimeErrors}` : ""}${summary.resolveErrors ? ` · 解析失败 ${summary.resolveErrors}` : ""} · ${summary.elapsedSeconds.toFixed(1)} 秒`;
      byId<HTMLElement>("metricOutput").textContent = summary.serviceError || ((summary.runtimeErrors || summary.resolveErrors) ? `探测异常 ${summary.runtimeErrors || 0} · 解析失败 ${summary.resolveErrors || 0}` : "Worker 检测完成");
    byId<HTMLElement>("proxyipStatus").textContent = summary.serviceError || (summary.stopped ? "Worker 检测已停止，已保留已完成结果。" : (summary.runtimeErrors || summary.resolveErrors) ? `检测完成：${summary.success} 个可用，探测异常 ${summary.runtimeErrors || 0} 个，解析失败 ${summary.resolveErrors || 0} 个；异常项未计为 IP 不可用。` : `Worker 检测完成：${summary.success}/${summary.total} 个候选可用。`);
    const percent = summary.total > 0 ? Math.round(checkedCount / summary.total * 100) : (summary.stopped ? 0 : 100);
    byId<HTMLElement>("dockProgress").style.width = `${percent}%`;
    byId<HTMLElement>("dockPercent").textContent = `${percent}%`;
    activateResultsView(true);
  });
  Events.On("mihomo:complete", event => {
    const summary = eventData<MihomoSummary>(event);
    renderMihomoSummary(summary);
    setRunning(false);
    addLog(summary.stopped
      ? `Mihomo 实测已停止：完成 ${summary.results.length}/${summary.total} 个节点，${summary.success} 个可用。`
      : `Mihomo 实测完成：${summary.success}/${summary.total} 个节点可用。`);
    byId<HTMLElement>("dockState").textContent = summary.stopped ? "已停止 · 结果已保留" : "Mihomo 实测完成";
    byId<HTMLElement>("dockDetail").textContent = `${summary.results.length} 个节点 · ${summary.elapsedSeconds.toFixed(1)} 秒`;
      byId<HTMLElement>("metricOutput").textContent = summary.serviceError || "Mihomo 实测完成";
    byId<HTMLElement>("dockProgress").style.width = "100%"; byId<HTMLElement>("dockPercent").textContent = "100%";
    activateResultsView(true);
  });
} catch (error) {
  addLog(`事件监听初始化失败：${String(error)}`);
}

window.addEventListener("pagehide", () => { void saveAppSettings(); });
window.addEventListener("error", event => addLog(`前端异常：${event.message}`));
window.addEventListener("unhandledrejection", event => addLog(`异步异常：${String(event.reason)}`));

const subscriptionInput = byId<HTMLTextAreaElement>("subscriptionInput");
const proxyipInput = byId<HTMLTextAreaElement>("proxyipInput");
const subscriptionOutput = byId<HTMLElement>("subscriptionOutput");
const inspectSubscriptionButton = byId<HTMLButtonElement>("inspectSubscription");
const workerPresetSelect = byId<HTMLSelectElement>("workerPreset");
const workerProviderSelect = byId<HTMLSelectElement>("workerProvider");
workerProviderSelect.addEventListener("change", scheduleSettingsSave);
const copyWorkerSourceButton = byId<HTMLButtonElement>("copyWorkerSource");
copyWorkerSourceButton.addEventListener("click", async () => {
  copyWorkerSourceButton.disabled = true;
  try {
    const response = await fetch("/worker-api.js", { cache: "no-store" });
    if (!response.ok) throw new Error(`读取源码失败（HTTP ${response.status}）`);
    const source = await response.text();
    if (!(await copyText(source))) throw new Error("当前 WebView 不支持剪贴板写入，请打开源码链接手动复制");
    addLog("已复制本项目 API-only Worker 网关源码。探测核心依赖由部署脚本从 CMLiu 指定 revision 下载。");
    addToast("已复制 Worker 网关源码", "success");
    copyWorkerSourceButton.textContent = "已复制";
  } catch (error) {
    addLog(`复制 Worker 源码失败：${String(error)}`);
    copyWorkerSourceButton.textContent = "复制失败";
  } finally {
    copyWorkerSourceButton.disabled = false;
  }
});
const loadProxyIPLibraryButton = byId<HTMLButtonElement>("loadProxyIPLibrary");
const importScanResultsButton = byId<HTMLButtonElement>("importScanResults");
const proxyipLibraryStatus = byId<HTMLElement>("proxyipLibraryStatus");

workerPresetSelect.addEventListener("change", () => {
  if (workerPresetSelect.value === "community") {
    setValue("workerEndpoint", defaultProxyIPWorkerEndpoint);
    setValue("workerToken", "");
    workerProviderSelect.value = "auto";
  } else {
    if (value("workerEndpoint").trim() === defaultProxyIPWorkerEndpoint) setValue("workerEndpoint", "");
    byId<HTMLInputElement>("workerEndpoint").focus();
  }
  scheduleSettingsSave();
});

byId<HTMLInputElement>("workerEndpoint").addEventListener("input", () => {
  workerPresetSelect.value = value("workerEndpoint").trim() === defaultProxyIPWorkerEndpoint ? "community" : "custom";
  scheduleSettingsSave();
});

loadProxyIPLibraryButton.addEventListener("click", async () => {
  let sourceInput = proxyipLibrarySelect.value;
  if (sourceInput === "__scan_current__") sourceInput = byId<HTMLInputElement>("inputFile").value.trim() || librarySelect.value;
  const source = /^https?:\/\//i.test(sourceInput) ? "last" : sourceInput;
  const port = Number(byId<HTMLInputElement>("port").value) || 443;
  if (source === "last" && !lastSummary) {
    proxyipLibraryStatus.textContent = "自定义 URL 尚未下载；请先用该地址库完成一次测速，再导入其候选。";
    return;
  }
  loadProxyIPLibraryButton.disabled = true;
  proxyipLibraryStatus.textContent = "正在读取候选地址…";
  try {
    const candidates = source === "edgetunnel-example"
      ? [edgeTunnelExampleProxyIP]
      : (await ScanService.CheckProxyIPInput(source === "default" ? "@default" : `@library|${port}|${source}`) as ProxyIPCheckItem[]).map(item => item.candidate).filter(Boolean);
    if (!candidates.length) throw new Error("当前 IP 库没有可解析的 IP 候选");
    const merged = Array.from(new Set(proxyipInput.value.split(/[\s,;]+/).filter(Boolean).concat(candidates)));
    proxyipInput.value = merged.join("\n");
    scheduleSettingsSave();
    proxyipLibraryStatus.textContent = source === "edgetunnel-example"
      ? `已填入 EdgeTunnel README 示例 ${edgeTunnelExampleProxyIP}。这是文档参数示例，仍需运行检测确认当前可用。`
      : `已导入 ${candidates.length} 个候选；去重后共 ${merged.length} 个。`;
  } catch (error) {
    proxyipLibraryStatus.textContent = `读取失败：${String(error)}。请先下载/扫描该地址库，或确认文件路径有效。`;
  } finally {
    loadProxyIPLibraryButton.disabled = false;
  }
});

importScanResultsButton.addEventListener("click", () => {
  if (!lastSummary?.results?.length) {
    proxyipLibraryStatus.textContent = "当前没有测速结果；先完成一次 IP 测速。";
    return;
  }
  const candidates = lastSummary.results.map(item => `${item.ip.includes(":") ? `[${item.ip}]` : item.ip}:${item.port}`);
  const merged = Array.from(new Set(proxyipInput.value.split(/[\s,;]+/).filter(Boolean).concat(candidates)));
  proxyipInput.value = merged.join("\n");
  scheduleSettingsSave();
  proxyipLibraryStatus.textContent = `已从本次测速结果导入 ${candidates.length} 个候选；去重后共 ${merged.length} 个。`;
});

inspectSubscriptionButton.addEventListener("click", async () => {
  const input = subscriptionInput.value.trim();
  if (!input) { subscriptionOutput.textContent = "请粘贴订阅 URL、节点 URI 或 Base64 订阅内容。"; return; }
  inspectSubscriptionButton.disabled = true;
  subscriptionOutput.textContent = "正在解析订阅…";
  try {
    await saveAppSettings();
    const info = await ScanService.InspectSubscription(input) as SubscriptionInfo;
    const lines = [`解析成功：${info.nodeCount} 个节点`];
    for (let index = 0; index < info.nodes.length; index++) {
      const node = info.nodes[index];
      const name = node.name || `节点 ${index + 1}`;
      lines.push(`${index + 1}. ${name} | ${node.scheme.toUpperCase()} | ${node.server}:${node.port}`);
      lines.push(`   Network=${node.network || "unknown"} | SNI=${node.sni || "未设置"} | Host=${node.host || "未设置"} | UUID=${node.hasUUID ? "已识别（隐藏）" : "无/非 VLESS"} | Path=${node.hasPath ? "已识别（内容隐藏）" : "无"}`);
      if (node.proxyIP) lines.push(`   已配置 ProxyIP：${node.proxyIP}`);
    }
    const embedded = Array.from(new Set(info.nodes.map(node => node.proxyIP).filter((value): value is string => Boolean(value))));
    if (embedded.length) {
      proxyipInput.value = Array.from(new Set(proxyipInput.value.split(/[\s,;]+/).filter(Boolean).concat(embedded))).join("\n");
      scheduleSettingsSave();
      lines.push(`\n已自动提取 ${embedded.length} 个现有 ProxyIP，并填入检测框。`);
    } else {
      lines.push("\n未发现已嵌入的 ProxyIP。UUID 是节点认证信息，不是 ProxyIP；请在下方单独输入待测候选地址。");
    }
    subscriptionOutput.textContent = lines.join("\n");
  } catch (error) {
    subscriptionOutput.textContent = `订阅解析失败：${String(error)}`;
  } finally {
    inspectSubscriptionButton.disabled = false;
  }
});



setTaskMode("cdn");
updateModeToolbar();
updateResultActions();
updateSortHeaders();
applyDefaults(fallbackOptions);
// Show the result skeleton on first launch, before the first scan starts.
setResultSkeleton(true, "idle");
setValue("workerEndpoint", defaultProxyIPWorkerEndpoint);
byId<HTMLSelectElement>("workerProvider").value = "auto";
void (async () => {
  await loadAppSettings();
  await loadLibraries();
  await saveAppSettings();
})();
