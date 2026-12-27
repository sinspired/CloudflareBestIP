// cmd/gui/frontend/src/main.ts
import './polyfills';
import { Events, Window } from "@wailsio/runtime";
import { ScanService } from "../bindings/github.com/sinspired/CloudflareBestIP/internal/scanservice";
import { markdownToHTML } from "./utils/markdown";
import { getCurrentLocale, initI18n, t } from "./i18n";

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

// Initialize language before rendering dynamic interface labels.
initI18n();

const isTouchMac = navigator.platform === "MacIntel" && navigator.maxTouchPoints > 1;
const isIOSRuntime = /iPhone|iPad|iPod/i.test(navigator.userAgent) || isTouchMac;
const isMobileRuntime = /Android/i.test(navigator.userAgent) || isIOSRuntime;
const isWindowsDesktop = /Windows NT/i.test(navigator.userAgent) && !isMobileRuntime;
document.documentElement.classList.toggle("is-mobile", isMobileRuntime);
document.documentElement.classList.toggle("is-ios", isIOSRuntime);
document.documentElement.classList.toggle("is-desktop", !isMobileRuntime);

const appVersion = typeof __APP_VERSION__ !== "undefined" && __APP_VERSION__ ? __APP_VERSION__ : "dev";
const appVersionLabel = appVersion === "dev" || appVersion === "unknown"
  ? appVersion
  : (appVersion.charAt(0) === "v" ? appVersion : `v${appVersion}`);
document.querySelectorAll<HTMLElement>("[data-app-version]").forEach(element => {
  element.textContent = appVersionLabel;
  element.title = appVersion;
});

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
          ? '<svg viewBox="0 0 16 16" aria-hidden="true"><g transform="translate(3.5 3.5) scale(0.0105)"><path d="M682.666667 227.541333A113.792 113.792 0 0 1 796.458667 341.333333v568.874667A113.792 113.792 0 0 1 682.666667 1024H113.792A113.792 113.792 0 0 1 0 910.208V341.333333a113.792 113.792 0 0 1 113.792-113.792H682.666667zM682.666667 341.333333H113.792v568.874667H682.666667V341.333333z m227.541333-341.333333A113.792 113.792 0 0 1 1024 113.792V682.666667a113.792 113.792 0 0 1-113.792 113.792v-682.666667h-682.666667A113.792 113.792 0 0 1 341.333333 0h568.874667z" fill="currentColor" stroke="none"/></g></svg>'
          : '<svg viewBox="0 0 16 16" aria-hidden="true"><rect x="3.5" y="3.5" width="9" height="9" rx=".8"/></svg>';
      });
    } catch {
      // Browser preview mode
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

  if (!isWindowsDesktop) {
    document.querySelectorAll<HTMLElement>(".desktop-titlebar, .topbar").forEach(titlebar => {
      titlebar.addEventListener("dblclick", event => {
        const target = event.target as Element | null;
        if (target && target.closest("a, button, input, select, textarea, .accent-picker")) return;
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

const WINDOW_SIZE_ENABLED_KEY = "cfbestip.remember-window-size.v1";
const WINDOW_SIZE_STORAGE_KEY = "cfbestip.window-size.v1";

function setupWindowSizePersistence() {
  if (isMobileRuntime) return;

  const controls = Array.from(document.querySelectorAll<HTMLInputElement>("[data-remember-window-size]"));
  if (!controls.length) return;

  let enabled = true;
  let initialized = false;
  let resizeTimer = 0;

  try {
    const savedPreference = localStorage.getItem(WINDOW_SIZE_ENABLED_KEY);
    if (savedPreference !== null) enabled = savedPreference === "true";
  } catch { /* Keep the default enabled state if storage is unavailable. */ }

  const syncControls = () => controls.forEach(control => { control.checked = enabled; });
  syncControls();

  const saveCurrentSize = async () => {
    if (!enabled || !initialized) return;
    try {
      if (await Window.IsMaximised() || await Window.IsFullscreen() || await Window.IsMinimised()) return;
      const { width, height } = await Window.Size();
      if (!enabled || !Number.isInteger(width) || !Number.isInteger(height) || width < 760 || height < 560) return;
      localStorage.setItem(WINDOW_SIZE_STORAGE_KEY, JSON.stringify({ width, height }));
    } catch { /* Browser preview or a closing native window. */ }
  };

  const scheduleSave = () => {
    if (!enabled || !initialized) return;
    window.clearTimeout(resizeTimer);
    resizeTimer = window.setTimeout(() => { void saveCurrentSize(); }, 250);
  };

  window.addEventListener("resize", scheduleSave);

  controls.forEach(control => control.addEventListener("change", () => {
    enabled = control.checked;
    syncControls();
    try {
      localStorage.setItem(WINDOW_SIZE_ENABLED_KEY, String(enabled));
      if (enabled) void saveCurrentSize();
      else {
        window.clearTimeout(resizeTimer);
        localStorage.removeItem(WINDOW_SIZE_STORAGE_KEY);
      }
    } catch { /* Storage may be unavailable. */ }
  }));

  void (async () => {
    try {
      if (!enabled) return;
      const raw = localStorage.getItem(WINDOW_SIZE_STORAGE_KEY);
      if (!raw) return;
      const saved = JSON.parse(raw) as { width?: number; height?: number };
      const { width: savedWidth, height: savedHeight } = saved;
      if (typeof savedWidth !== "number" || typeof savedHeight !== "number" ||
          !Number.isInteger(savedWidth) || !Number.isInteger(savedHeight) ||
          savedWidth < 760 || savedHeight < 560 || savedWidth > 10000 || savedHeight > 10000) return;

      const availableWidth = window.screen?.availWidth || 0;
      const availableHeight = window.screen?.availHeight || 0;
      const maxWidth = availableWidth > 0 ? Math.max(760, availableWidth - 24) : savedWidth;
      const maxHeight = availableHeight > 0 ? Math.max(560, availableHeight - 24) : savedHeight;
      await Window.SetSize(Math.min(savedWidth, maxWidth), Math.min(savedHeight, maxHeight));
    } catch { /* Browser preview or an unavailable native window. */ }
    finally { initialized = true; }
  })();
}

setupWindowSizePersistence();

type ScanProgress = { phase: string; done: number; total: number; alive: number; qualified: number; message?: string };
type ProxyIPStatus = "valid" | "invalid" | "untested" | "skipped";
type ScanResult = { ip: string; port: number; tls: boolean; dataCenter: string; region: string; country: string; city: string; latencyMs: number; tcpLatencyMs: number; downloadSpeed: number; ispType?: string; ispOrg?: string; ispAsn?: string; ispLine?: string; ispSource?: string; ipNative: boolean; ipNativeKnown: boolean; cloudflareIPKnown: boolean; cloudflareOfficial: boolean; speedTested: boolean; speedPartial: boolean; speedError?: string; qualified: boolean; premiumRouteStatus?: string; premiumRouteError?: string; premiumRouteASNDataReady?: boolean; premiumRouteEvidenceLevel?: string; premiumRouteVerification?: string; premiumRoutePosition?: string; premiumRouteDestinationTTL?: number; premiumRouteMatchedTTLCount?: number; premiumRouteMatchedResponders?: number; premiumRouteRIPEConfirmedTTLs?: number; premiumRouteMaxHops?: number; premiumRouteReached?: boolean; premiumRouteHopDetails?: PremiumRouteHop[]; premiumRouteSegments?: PremiumRouteSegment[]; proxyIPStatus?: ProxyIPStatus; proxyIPProvider?: string; proxyIPMessage?: string; proxyIPPreferredChecked?: boolean; proxyIPPreferredOK?: boolean; proxyIPPreferredColo?: string };
type PremiumRouteSegment = { asn: string; provider: string; line: string; color: string; routeType?: "international" | "backbone"; routeTier?: "premium" | "egress"; hopStart: number; hopEnd: number; hopCount?: number; responderCount?: number; ripeConfirmedHops?: number; ripeStatus?: string; position?: string };
type PremiumRouteHop = { ttl: number; ip?: string; asn?: string; org?: string; line?: string; provider?: string; color?: string; routeType?: "international" | "backbone"; routeTier?: "premium" | "egress"; replyKind?: string; ripeStatus?: string; rttMillis?: number; timedOut?: boolean; destination?: boolean };
type ScanSummary = {
  stopped: boolean; total: number; alive: number; qualified: number; speedTestEnabled?: boolean; proxyIPTraceCompatible?: boolean; outputFile: string; elapsedSeconds: number;
  results: ScanResult[]; serviceError?: string;
};
type CDNLibraryCategory = "cidr" | "optimized" | "tri-network" | "community" | "custom";
type CustomInputSource = { id: string; source: string; kind: "file" | "url" | "manual"; name?: string };
type MobileNetworkDiagnostics = { mobile: boolean; available: boolean; connected: boolean; type: string; vpnLikely: boolean; interfaces?: string[] | null };
type ScanNetworkPreflightRequest = { task: "cdn" | "mihomo" | "proxyip" | "proxyip-route"; speedTest: boolean; warnOnCellular: boolean; diagnostics: MobileNetworkDiagnostics };
type ScanOptions = {
  networkDiagnostics?: MobileNetworkDiagnostics;
  locale?: string;
  inputFile: string; inputFiles: string[]; inputSources: string[]; customSources?: CustomInputSource[]; customSourceFileStatus?: Record<string, boolean>; selectedCustomSourceIDs?: string[]; libraryCategory?: CDNLibraryCategory; directIP: string; manualIPSelected?: boolean; port: number; defaultPorts: number[]; customHttpsPorts: number[]; customHttpsPortStart?: number; customHttpsPortEnd?: number; maxThreads: number; speedTestThreads: number; premiumRouteConcurrency: number; ipInfoConcurrency: number; proxyIPLocalConcurrency: number;
  speedLimit: number; requestNum: number; availableTargets: number; enableTLS: boolean; tcpLimit: number; httpLimit: number;
  lossLimit: number; speedTestURL: string; sniDomain: string; httpHost: string; probePath: string; tcpAttempts: number; speedTestRounds: number;
  multipleNum: number; countries: string; excludedCountries: string; cidrSamples: number; maxCandidates: number;
  downloadTestAll: boolean; downloadTestEnabled: boolean; autoProxyIPCheck: boolean; premiumRouteTraceEnabled: boolean; proxyIPPremiumRouteTraceEnabled: boolean; mihomoPremiumRouteTraceEnabled: boolean; useIPv6: boolean;
  ipInfoAPIKey: string; ipInfoAPIKeyProxyCheck: string; ipInfoAPIKeyIPLocate: string; ipInfoAPIKeyIPData: string;
  workerEndpoint?: string; workerToken?: string; workerProvider?: "auto" | "manual"; workerAPIChoice?: "wasmer" | "otc-loc" | "otc-xyz" | "otc-kz" | "otc-pvf" | "otc-cfproxy"; proxyIPCandidates?: string; mihomoServerFallbackCandidates?: string; subscriptionInput?: string; mihomoSubscriptionState?: string; mihomoSubscriptionGroups?: string; proxyIPLibrary?: string; proxyIPLibraryIDs?: string[]; proxyIPCustomSourceIDs?: string[]; proxyIPLibraryTag?: string; proxyIPUseOptimizedCandidates?: boolean; mihomoUseOptimizedCandidates?: boolean; mihomoUsePreviousProxyIPCandidates?: boolean; taskMode?: "cdn" | "proxyip" | "mihomo"; mihomoMediaCheck?: boolean; mihomoSpeedTest?: boolean; mihomoSpeedTestURL?: string; mihomoSpeedConcurrency?: number; mihomoLivenessTimeoutMs?: number; mihomoSpeedTimeoutMs?: number; mihomoSpeedMaxBytesMB?: number; mihomoMode: "original" | "proxyip" | "server"; mihomoConcurrency: number; statusBarTheme?: "light" | "dark";
};
type IPLibraryInfo = { id: string; label: string; description: string; format: string; category: string; tags: string[]; modes: string[]; provider?: string; region?: string; sourceUrl?: string; maxAgeMinutes: number };
type AppUpdateInfo = {
  hasUpdate: boolean;
  currentVersion: string;
  latestVersion: string;
  releaseNotes: string;
  publishDate: string;
  downloadURL: string;
  assetSize: string;
  platform: string;
  arch: string;
  fileName: string;
};
type ProxyIPCheckItem = { source: string; candidate: string; success: boolean; error?: string };
type WorkerExitInfo = { ip?: string; ipType?: string; colo?: string; asn?: number | string; asOrganization?: string; country?: string; countryCode?: string; region?: string; city?: string; loc?: string; ipInfoSource?: string };
type WorkerProbeResult = { exit?: WorkerExitInfo; error?: string; status_code?: number; connect_ms?: number | null; tls_ms?: number | null; http_ms?: number | null; target?: string };
type ProxyIPWorkerResult = { candidate: string; premium_route_status?: string; premium_route_reached?: boolean; premium_route_error?: string; premium_route_asn_data_ready?: boolean; premium_route_evidence_level?: string; premium_route_verification?: string; premium_route_position?: string; premium_route_destination_ttl?: number; premium_route_matched_ttl_count?: number; premium_route_matched_responders?: number; premium_route_ripe_confirmed_ttls?: number; premium_route_segments?: PremiumRouteSegment[]; premium_route_hop_details?: PremiumRouteHop[]; premium_route_max_hops?: number; candidate_asn?: string; candidate_org?: string; candidate_network_type?: string; success: boolean; skipped?: boolean; skip_reason?: string; proxyIP?: string; portRemote?: number; inferred_stack?: string; supports_ipv4?: boolean; supports_ipv6?: boolean; dual_stack?: boolean; responseTime?: number | string; colo?: string; message?: string; kind?: string; probe_source?: string; alsoYouxuan?: boolean; probe_results?: Record<string, WorkerProbeResult>; runtime_error?: string; candidate_ip_family?: string; cloudflare_ip_known?: boolean; cloudflare_official?: boolean; cloudflare_cdn_checked?: boolean; cloudflare_cdn_ok?: boolean; cloudflare_cdn_colo?: string };

type PremiumRouteEvidence = { status?: string; error?: string; reached?: boolean; destinationTtl?: number; hops?: number; destinationReplies?: number; nonTransitReplies?: number; unknownHops?: number; asnPrefixCount?: number; asnDataReady: boolean; pathAsns?: string[]; matchedAsns?: string[]; matchedTTLCount?: number; matchedResponderCount?: number; ripeConfirmedTTLCount?: number; evidenceLevel?: string; verification?: string; position?: string; segments?: PremiumRouteSegment[]; hopDetails?: PremiumRouteHop[]; maxHops?: number };
type ProxyIPTaskSummary = { mode?: "cdn" | "proxyip"; provider?: string; apiResponseFormat?: string; apiPreflightPassed?: boolean; stopped: boolean; total: number; success: number; invalid?: number; skipped?: number; runtimeErrors?: number; resolveErrors?: number; localChecked?: number; localSuccess?: number; workerFallback?: number; workerFallbackSuccess?: number; cdnChecked?: number; cdnReachable?: number; elapsedSeconds: number; results: ProxyIPWorkerResult[] | null; premiumRouteEvidence?: Record<string, PremiumRouteEvidence>; serviceError?: string };
type SubscriptionNode = { name: string; scheme: string; server: string; port: number; proxyIP?: string; rawURI?: string; shareURI?: string; hasUUID: boolean; hasCredential?: boolean; credentialID?: string; uuid?: string; cloudflareServer?: boolean; sni?: string; host?: string; network?: string; hasPath: boolean; tls?: boolean; reality?: boolean; fingerprint?: string; flow?: string; cipher?: string; alpn?: string; serviceName?: string; path?: string; mode?: string; configYAML: string; source?: string };
type SubscriptionProfile = { source?: string; kind: string; isEdgeTunnel: boolean; nodeCount: number; protocols?: string[]; sharedUUID?: string; sharedHost?: string; sharedSNI?: string; sharedNetwork?: string; sharedPath?: string; sharedMode?: string; sharedServiceName?: string; sharedALPN?: string; sharedCredentialLabel?: string; cloudflareServerTargetCount?: number };
type MihomoSubscriptionInputGroup = { source: string; data: string };
type SubscriptionInfo = { nodeCount: number; nodes: SubscriptionNode[]; profiles?: SubscriptionProfile[] };
type MihomoMode = "original" | "proxyip" | "server";
type MihomoTargetCheck = { status: string; value?: string; detail?: string };
type MihomoResult = { name: string; protocol: string; uuid?: string; network?: string; path?: string; mode?: string; serviceName?: string; tls?: boolean; reality?: boolean; sni?: string; host?: string; flow?: string; cipher?: string; fingerprint?: string; alpn?: string; server: string; port: number; proxyIP?: string; proxyIPOverride?: boolean; serverNetworkType?: string; proxyIPNetworkType?: string; proxyIPCountry?: string; proxyIPCountryCode?: string; serverIPInfoSource?: string; proxyIPInfoSource?: string; serverCandidate?: string; serverOverride?: boolean; baseline?: boolean; sourceID?: string; proxyIPExitComparison?: string; transportStatus?: string; checks?: Record<string, MihomoTargetCheck>; cloudflare: boolean; cloudflareChecked?: boolean; cloudflareStatusCode?: number; cfExitIPKnown?: boolean; cfExitIPOfficial?: boolean; google?: boolean; googleLatencyMs?: number; cfLocation?: string; cfColo?: string; cfExitIP?: string; cfExitCountry?: string; cfExitCountryCode?: string; cfExitOrg?: string; cfExitASN?: string; cfExitNetworkType?: string; cfExitIPInfoSource?: string; nonCFExitIP?: string; nonCFExitIPCloudflareKnown?: boolean; nonCFExitIPCloudflareOfficial?: boolean; nonCFExitCountry?: string; nonCFExitCountryCode?: string; nonCFExitOrg?: string; nonCFExitASN?: string; nonCFExitNetworkType?: string; nonCFExitIPInfoSource?: string; nonCFExitProbeSource?: string; chatGPT: boolean; chatGPTSession?: boolean; openAIWeb: boolean; openAIAPI?: boolean; openAIClient: boolean; youtube?: string; youtubeFallback?: boolean; googleCountry?: string; netflix: boolean; netflixRegion?: string; netflixStatus?: number; disney: boolean; disneyKnown?: boolean; disneySoon?: boolean; disneyBanned?: boolean; disneyRegion?: string; disneyStage?: string; disneyReason?: string; proxyConfigYAML?: string; shareURI?: string; gemini?: string; geminiFallback?: boolean; tiktok?: string; muse?: string; x?: boolean; speedMBps?: number; speedTested?: boolean; latencyMs: number; success: boolean; error?: string; serverRouteEvidence?: PremiumRouteEvidence; proxyIPRouteEvidence?: PremiumRouteEvidence; proxyIPRouteFallback?: boolean };
type MihomoSummary = { mode?: MihomoMode; stopped: boolean; total: number; success: number; candidateTotal?: number; candidateSuccess?: number; candidateRejected?: number; candidateUntested?: number; candidateTransportFailures?: number; baselineTotal?: number; baselineSuccess?: number; transportFailures?: number; premiumRouteChecked?: number; premiumRouteMatches?: number; elapsedSeconds: number; results: MihomoResult[]; serviceError?: string };

const form = document.querySelector<HTMLFormElement>("#scanForm")!;
const startButton = document.querySelector<HTMLButtonElement>("#startButton")!;
const startButtonLabel = document.querySelector<HTMLElement>("#startButtonLabel")!;
const mobileDockPercent = document.querySelector<HTMLElement>("#mobileDockPercent")!;
const stopButton = document.querySelector<HTMLButtonElement>("#stopButton")!;
const runState = document.querySelector<HTMLElement>("#runState")!;
const resultHistoryButton = document.querySelector<HTMLButtonElement>("#resultHistoryButton")!;
const resultHistoryBackdrop = document.querySelector<HTMLElement>("#resultHistoryBackdrop")!;
const resultHistoryList = document.querySelector<HTMLElement>("#resultHistoryList")!;
const resultHistoryCloseButton = document.querySelector<HTMLButtonElement>("#closeResultHistory")!;
const resultHistoryHint = document.querySelector<HTMLElement>("#resultHistoryHint")!;
const resultHistoryStorageStatus = document.querySelector<HTMLElement>("#resultHistoryStorageStatus")!;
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
const logDrawerHeader = document.querySelector<HTMLElement>("#logDrawer .log-drawer-header");
const openLogButton = document.querySelector<HTMLButtonElement>("#openLogButton")!;
const logUnreadBadge = document.querySelector<HTMLElement>("#logUnreadBadge")!;
const logUnreadLabel = document.querySelector<HTMLElement>("#logUnreadLabel")!;
const toastStack = document.querySelector<HTMLElement>("#toastStack")!;
const resultFilter = document.querySelector<HTMLSelectElement>("#resultFilter")!;
const resultSortSelect = document.querySelector<HTMLSelectElement>("#resultSortSelect")!;
const librarySelectionValue = document.querySelector<HTMLInputElement>("#librarySelectionValue")!;
const libraryPickerTrigger = document.querySelector<HTMLButtonElement>("#libraryPickerTrigger")!;
const libraryPickerLabel = document.querySelector<HTMLElement>("#libraryPickerLabel")!;
const scanPresetStatus = document.querySelector<HTMLElement>("#scanPresetStatus")!;
const applyRecommendedPresetButton = document.querySelector<HTMLButtonElement>("#applyRecommendedPreset")!;
const libraryPickerPanel = document.querySelector<HTMLElement>("#libraryPickerPanel")!;
const libraryOptionList = document.querySelector<HTMLElement>("#libraryOptionList")!;
const proxyipLibrarySelect = document.querySelector<HTMLSelectElement>("#proxyipLibrarySelect")!;
const proxyipLibraryOptions = document.querySelector<HTMLElement>("#proxyipLibraryOptions")!;
const proxyipCustomPickerTrigger = document.querySelector<HTMLButtonElement>("#proxyipCustomPickerTrigger")!;
const proxyipCustomPickerLabel = document.querySelector<HTMLElement>("#proxyipCustomPickerLabel")!;
const proxyipCustomPickerPanel = document.querySelector<HTMLElement>("#proxyipCustomPickerPanel")!;
const proxyipCustomSearchInput = document.querySelector<HTMLInputElement>("#proxyipCustomSearch")!;
const inputFile = document.querySelector<HTMLInputElement>("#inputFile")!;
let customInputSources: CustomInputSource[] = [];
let selectedCustomSourceIDs: string[] = [];
const sourceDescription = document.querySelector<HTMLElement>("#sourceDescription")!;
const libraryCategoryFilters = document.querySelector<HTMLElement>("#libraryCategoryFilters")!;
const librarySearchInput = document.querySelector<HTMLInputElement>("#librarySearch")!;
const proxyipLibraryFilters = document.querySelector<HTMLElement>("#proxyipLibraryFilters")!;
const proxyipLibrarySearchInput = document.querySelector<HTMLInputElement>("#proxyipLibrarySearch")!;

let libraries: IPLibraryInfo[] = [];
let selectedLibraryIDs: string[] = ["cidr-blind-scan-bundle"];
let activeLibraryCategory: CDNLibraryCategory = "cidr";
let manualIPSelected = false;
const librarySelectionStorageKey = "cloudflare-best-ip.library-selection-by-category.v1";
const activeLibraryCategoryStorageKey = "cloudflare-best-ip.active-library-category.v1";
const libraryPickerStateStorageKey = "cloudflare-best-ip.library-picker-state.v1";
const validLibraryCategories: readonly CDNLibraryCategory[] = ["cidr", "optimized", "tri-network", "community", "custom"];
let persistedActiveLibraryCategory: CDNLibraryCategory | null = (() => {
  try {
    const value = window.localStorage.getItem(activeLibraryCategoryStorageKey);
    return value && validLibraryCategories.includes(value as CDNLibraryCategory) ? value as CDNLibraryCategory : null;
  } catch {
    return null;
  }
})();
function persistActiveLibraryCategory(category: CDNLibraryCategory): void {
  persistedActiveLibraryCategory = category;
  try { window.localStorage.setItem(activeLibraryCategoryStorageKey, category); } catch { /* Restricted WebViews may disable storage. */ }
}
const savedLibraryByCategory: Partial<Record<CDNLibraryCategory, string[]>> = (() => {
  try {
    const parsed = JSON.parse(window.localStorage.getItem(librarySelectionStorageKey) || "{}") as Record<string, unknown>;
    const result: Partial<Record<CDNLibraryCategory, string[]>> = {};
    const normalize = (value: unknown): string[] => {
      const values = Array.isArray(value) ? value : typeof value === "string" ? [value] : [];
      return Array.from(new Set(values.filter((item): item is string => typeof item === "string" && Boolean(item.trim())).map(item => item.trim())));
    };
    const cidr = normalize(parsed.cidr || parsed.carrier || parsed.official);
    if (cidr.length) result.cidr = cidr.map(id => id === "all" || id === "carrier-cidr-bundle" ? "cidr-blind-scan-bundle" : id);
    for (const category of ["optimized", "tri-network", "community"] as const) {
      const values = normalize(parsed[category]);
      if (values.length) result[category] = values;
    }
    return result;
  } catch {
    return {};
  }
})();
type PersistedLibraryPickerState = {
  version: 1;
  activeCategory: CDNLibraryCategory;
  selectedLibraryIDs: string[];
  savedByCategory?: Partial<Record<CDNLibraryCategory, string[]>>;
};
let persistedLibraryPickerState: PersistedLibraryPickerState | null = (() => {
  try {
    const parsed = JSON.parse(window.localStorage.getItem(libraryPickerStateStorageKey) || "null") as Partial<PersistedLibraryPickerState> | null;
    if (!parsed || parsed.version !== 1 || !parsed.activeCategory || !validLibraryCategories.includes(parsed.activeCategory)
      || !Array.isArray(parsed.selectedLibraryIDs)) return null;
    return {
      version: 1,
      activeCategory: parsed.activeCategory,
      selectedLibraryIDs: parsed.selectedLibraryIDs.filter((id): id is string => typeof id === "string" && Boolean(id.trim())).map(id => id.trim()),
      savedByCategory: parsed.savedByCategory,
    };
  } catch {
    return null;
  }
})();
if (persistedLibraryPickerState?.savedByCategory) {
  for (const category of validLibraryCategories) {
    const values = persistedLibraryPickerState.savedByCategory[category];
    if (Array.isArray(values)) {
      savedLibraryByCategory[category] = Array.from(new Set(values.filter((id): id is string => typeof id === "string" && Boolean(id.trim())).map(id => id.trim())));
    }
  }
}
function persistLibraryPickerState(): void {
  // During startup, defaults may be applied more than once before the source
  // catalogue is available. Do not overwrite the last user choice with these
  // temporary fallback selections.
  if (!settingsReady) return;
  if (activeLibraryCategory !== "custom") savedLibraryByCategory[activeLibraryCategory] = [...selectedLibraryIDs];
  const state: PersistedLibraryPickerState = {
    version: 1,
    activeCategory: activeLibraryCategory,
    selectedLibraryIDs: [...selectedLibraryIDs],
    savedByCategory: { ...savedLibraryByCategory },
  };
  persistedLibraryPickerState = state;
  try {
    window.localStorage.setItem(libraryPickerStateStorageKey, JSON.stringify(state));
    window.localStorage.setItem(activeLibraryCategoryStorageKey, activeLibraryCategory);
    window.localStorage.setItem(librarySelectionStorageKey, JSON.stringify(savedLibraryByCategory));
  } catch {
    // The in-memory picker state remains valid when storage is unavailable.
  }
}
// No-candidate optimized sources are moved to the bottom and shown with a secondary style
// for this app session; they remain selectable and can be retried by the user.
const temporarilyUnavailableOptimizedSources = new Set<string>();
let pendingCDNCIDRFallback: { optimizedID: string; cidrID: string; optimizedLabel: string; cidrLabel: string } | null = null;
let activeProxyIPTag = "all";
let proxyIPCustomPickerOpen = false;
let selectedProxyIPLibraryIDs: string[] = ["__scan_current__"];
let selectedProxyIPCustomSourceIDs: string[] = [];
let proxyIPUseOptimizedCandidates = true;
let mihomoUseOptimizedCandidates = true;
let mihomoUsePreviousProxyIPCandidates = true;
let running = false;
let starting = false;
let stopping = false;
let taskMode: "cdn" | "proxyip" | "mihomo" = "cdn";
let mihomoMode: MihomoMode = "original";
// Keep the ProxyIP-only speed-test preference while showing the control as off
// whenever the selected mode cannot use it.
let mihomoProgressMax = 0;
// Keep the user's full candidate count stable while local and online ProxyIP
// sub-stages report progress against their own smaller batches.
let proxyIPProgressTotal = 0;
let lastProxyIPSummary: ProxyIPTaskSummary | null = null;
let lastMihomoSummary: MihomoSummary | null = null;
let savedProxyIPLibrary = "__scan_current__";
let settingsSaveTimer: number | undefined;
let settingsReady = false;
let effectiveTheme: "light" | "dark" = "light";
let lastSummary: ScanSummary | null = null;
let lastCompletedCDNSummary: ScanSummary | null = null;
let activeResultScanMode: ResultMode | null = null;
let activeRunHadPreviousResults = false;
let lastRunPreservedPreviousResults = false;
let lastRunEndedWithoutSummary = false;
const useIPv6ExplicitStorageKey = "cloudflare-best-ip.use-ipv6-explicit.v1";
let useIPv6PreferenceExplicit = false;
try { useIPv6PreferenceExplicit = window.localStorage.getItem(useIPv6ExplicitStorageKey) === "true"; } catch { /* private browsing may block storage */ }
let useIPv6Preference = true;
let lastScanRequestNum = 0;
let lastScanDownloadTestAll = false;

const scanPresetOverrideStorageKey = "cloudflare-best-ip.scan-preset-overrides.v1";
const scanPresetFieldIDs = ["maxThreads", "speedTestThreads", "requestNum", "availableTargets", "maxCandidates", "cidrSamples", "downloadTestEnabled"] as const;
type ScanPresetFieldID = typeof scanPresetFieldIDs[number];
const manualScanPresetOverrides = new Set<ScanPresetFieldID>();
let scanPresetOverridesReady = false;

const logHistory: string[] = [];
const maxLogHistory = 10000;
const maxRenderedLogLines = 1200;
const logTokenPattern = /(^|[^\w.])((?:25[0-5]|2[0-4]\d|1?\d?\d)(?:\.(?:25[0-5]|2[0-4]\d|1?\d?\d)){3}(?::\d{1,5})?)(?![\w.])|(^|[^0-9a-f:])((?:(?:[0-9a-f]{1,4}:){7}[0-9a-f]{1,4}|(?:[0-9a-f]{1,4}:){1,7}:(?:[0-9a-f]{1,4}:?){0,7}|::(?:[0-9a-f]{1,4}:?){1,7}))(?![0-9a-f:])|(^|[^\w.-])((?:[A-Za-z]:[\\/])?(?:[\w.-]+[\\/])*[\w.-]+\.(?:csv|txt|json|yaml|yml|log|zip|zst|exe|dll|conf|toml|dat|db|pem|crt|key|md|html|xml|bin|tar|gz|bak|ini|cfg|go|js|ts|css|ps1|sh))(?![\w.-])|(^|[^\w.])(\d+(?:,\d{3})*(?:\.\d+)?(?:\s*(?:%|ms|s|MB\/s|GB\/s|GB|MB|KB))?)(?![\w])/gi;
let logHistoryStart = 0;
let pendingLogLines: string[] = [];
let logRenderFrame = 0;

type ResultSortKey = "ip" | "proxyIP" | "premiumRoute" | "location" | "ispType" | "proxyIPNetwork" | "ispOrg" | "ispAsn" | "tcpLatencyMs" | "latencyMs" | "downloadSpeed" | "ipv4" | "ipv6" | "native" | "tls" | "status" | "transport" | "family" | "official" | "stack" | "proxy" | "cloudflare" | "chatgpt" | "platforms" | "youtubePremium";
type ResultSortState = { key: ResultSortKey; direction: 1 | -1 } | null;
let resultSort: ResultSortState = null;
let resultView: "cards" | "list" = window.matchMedia("(min-width: 1101px)").matches ? "list" : "cards";
let preferredResultView: "cards" | "list" = resultView;
let resultViewManuallyChosen = false;
let resultViewResizeFrame = 0;
const selectedResultKeys = new Set<string>();
let selectionAnchorKey = "";
let longPressTimer = 0;
let suppressNextResultClick = false;
let mobileSelectionMode = false;
const resultSortDefaults: Record<ResultSortKey, 1 | -1> = {
  ip: 1, proxyIP: -1, premiumRoute: -1, location: 1, ispType: 1, proxyIPNetwork: 1, ispOrg: 1, ispAsn: 1, tcpLatencyMs: 1, latencyMs: 1, downloadSpeed: -1, ipv4: 1, ipv6: 1,
  native: 1, tls: 1, status: -1, transport: -1, family: 1, official: -1, stack: 1, proxy: 1, cloudflare: -1, chatgpt: -1, platforms: 1, youtubePremium: -1,
};
const naturalCollator = new Intl.Collator("zh-CN", { numeric: true, sensitivity: "base" });

type CDNColumnKey = "endpoint" | "proxyip" | "location" | "type" | "native" | "tcp" | "http" | "speed" | "status" | "tls" | "company" | "asn" | "route";
type CDNColumnSpec = { key: CDNColumnKey; label: string; visibleByDefault: boolean; sortKey?: ResultSortKey; locked?: boolean };
const cdnColumnSpecs: CDNColumnSpec[] = [
  { key: "endpoint", label: "IP:端口", visibleByDefault: true, sortKey: "ip", locked: true },
  { key: "proxyip", label: "ProxyIP", visibleByDefault: true, sortKey: "proxyIP" },
  { key: "location", label: "地区 / 机房", visibleByDefault: true, sortKey: "location" },
  { key: "type", label: "网络类型", visibleByDefault: true, sortKey: "ispType" },
  { key: "native", label: "IP 属性", visibleByDefault: false, sortKey: "native" },
  { key: "tcp", label: "TCP", visibleByDefault: false, sortKey: "tcpLatencyMs" },
  { key: "http", label: "延迟", visibleByDefault: true, sortKey: "latencyMs" },
  { key: "speed", label: "速度", visibleByDefault: true, sortKey: "downloadSpeed" },
  { key: "status", label: "状态", visibleByDefault: true, sortKey: "status" },
  { key: "tls", label: "TLS", visibleByDefault: false, sortKey: "tls" },
  { key: "company", label: "ISP / Company", visibleByDefault: true, sortKey: "ispOrg" },
  { key: "asn", label: "ASN", visibleByDefault: false, sortKey: "ispAsn" },
  { key: "route", label: "线路等级", visibleByDefault: true, sortKey: "premiumRoute" },
];
const cdnColumnStorageKey = "cloudflare-best-ip.result-columns.v11";
const legacyCDNColumnStorageKeys = ["cloudflare-best-ip.result-columns.v10", "cloudflare-best-ip.result-columns.v9", "cloudflare-best-ip.result-columns.v8", "cloudflare-best-ip.result-columns.v6", "cloudflare-best-ip.result-columns.v5", "cloudflare-best-ip.result-columns.v4", "cloudflare-best-ip.result-columns.v3", "cloudflare-best-ip.result-columns.v2", "cloudflare-best-ip.result-columns.v1"];

function loadCDNColumns(): CDNColumnKey[] {
  const defaults = cdnColumnSpecs.filter(item => item.visibleByDefault).map(item => item.key);
  const previousDefaults: CDNColumnKey[][] = [
    ["endpoint", "location", "type", "native", "tcp", "http", "speed", "status"],
    ["endpoint", "location", "type", "native", "tcp", "http", "speed", "status", "company"],
    ["endpoint", "location", "type", "tcp", "http", "speed", "status"],
    ["endpoint", "location", "type", "tcp", "http", "speed", "status", "company"],
    ["endpoint", "location", "type", "tcp", "http", "speed", "company"],
    ["endpoint", "location", "type", "native", "tcp", "http", "speed", "status", "tls", "company", "asn"],
    ["endpoint", "proxyip", "location", "type", "http", "speed", "status", "company"],
  ];
  const parseStored = (key: string): CDNColumnKey[] | null => {
    const stored = window.localStorage.getItem(key);
    if (!stored) return null;
    const parsed: unknown = JSON.parse(stored);
    if (!Array.isArray(parsed)) return null;
    return Array.from(new Set(parsed.filter((v): v is CDNColumnKey => cdnColumnSpecs.some(item => item.key === v))));
  };
  try {
    const current = parseStored(cdnColumnStorageKey);
    if (current) return Array.from(new Set(["endpoint" as CDNColumnKey, ...current]));
    let legacy: CDNColumnKey[] | null = null;
    for (let i = 0; i < legacyCDNColumnStorageKeys.length; i++) {
      const candidate = parseStored(legacyCDNColumnStorageKeys[i]);
      if (candidate !== null) { legacy = candidate; break; }
    }
    if (!legacy) return defaults;
    const wasPrev = previousDefaults.some(prev => legacy!.length === prev.length && prev.every(k => legacy!.includes(k)));
    const migrated = wasPrev ? defaults : Array.from(new Set(["endpoint" as CDNColumnKey, "proxyip" as CDNColumnKey, ...legacy, "route" as CDNColumnKey]));
    window.localStorage.setItem(cdnColumnStorageKey, JSON.stringify(migrated));
    return migrated;
  } catch {
    return defaults;
  }
}
let visibleCDNColumnKeys = loadCDNColumns();

type SharedColumnSpec = { key: string; label: string; visibleByDefault: boolean; locked?: boolean; sortKey?: ResultSortKey };
const proxyIPColumnSpecs: SharedColumnSpec[] = [
  { key: "candidate", label: "中转地址", visibleByDefault: true, locked: true, sortKey: "ip" },
  { key: "status", label: "状态", visibleByDefault: true, locked: true, sortKey: "status" },
  { key: "family", label: "中转 IP 版本", visibleByDefault: false, sortKey: "family" },
  { key: "candidateNetworkType", label: "网络类型", visibleByDefault: true, sortKey: "proxyIPNetwork" },
  { key: "candidateOrg", label: "中转网络", visibleByDefault: false },
  { key: "stack", label: "出口能力", visibleByDefault: true, sortKey: "stack" },
  { key: "ipv4", label: "出口 IPv4", visibleByDefault: true, sortKey: "ipv4" },
  { key: "ipv6", label: "出口 IPv6", visibleByDefault: true, sortKey: "ipv6" },
  { key: "location", label: "出口位置", visibleByDefault: true, sortKey: "location" },
  { key: "colo", label: "探测机房（CF POP）", visibleByDefault: true },
  { key: "company", label: "出口网络", visibleByDefault: true, sortKey: "ispOrg" },
  { key: "asn", label: "出口 ASN", visibleByDefault: true, sortKey: "ispAsn" },
  { key: "tcp", label: "中转 TCP 建连均值", visibleByDefault: true, sortKey: "tcpLatencyMs" },
  { key: "route", label: "线路等级", visibleByDefault: true, sortKey: "premiumRoute" },
];
const mihomoColumnSpecs: SharedColumnSpec[] = [
  { key: "name", label: "节点", visibleByDefault: true, locked: true, sortKey: "ip" },
  { key: "proxy", label: "替换方式", visibleByDefault: false, sortKey: "proxy" },
  { key: "transport", label: "测活状态", visibleByDefault: true, locked: true, sortKey: "transport" },
  { key: "cloudflare", label: "Cloudflare", visibleByDefault: true, sortKey: "cloudflare" },
  { key: "chatgpt", label: "ChatGPT", visibleByDefault: true, sortKey: "chatgpt" },
  { key: "platforms", label: "媒体解锁", visibleByDefault: true, sortKey: "platforms" },
  { key: "route", label: "线路", visibleByDefault: true, sortKey: "premiumRoute" },
  { key: "exit", label: "出口 IP / 地区", visibleByDefault: true, sortKey: "location" },
  { key: "exitType", label: "网络类型", visibleByDefault: true, sortKey: "ispType" },
  { key: "exitNetwork", label: "ASN / 组织", visibleByDefault: true, sortKey: "ispAsn" },
  { key: "latency", label: "测活延迟", visibleByDefault: true, sortKey: "latencyMs" },
  { key: "speed", label: "Server 速度", visibleByDefault: true, locked: true, sortKey: "downloadSpeed" },
];
const proxyIPColumnStorageKey = "cloudflare-best-ip.proxyip-result-columns.v15";
const mihomoColumnStorageKey = "cloudflare-best-ip.mihomo-result-columns.v12";
const mihomoCardColumnStorageKey = "cloudflare-best-ip.mihomo-result-columns.v12.cards.v8";
const legacyProxyIPColumnStorageKeys = ["cloudflare-best-ip.proxyip-result-columns.v14", "cloudflare-best-ip.proxyip-result-columns.v13", "cloudflare-best-ip.proxyip-result-columns.v12", "cloudflare-best-ip.proxyip-result-columns.v11", "cloudflare-best-ip.proxyip-result-columns.v10", "cloudflare-best-ip.proxyip-result-columns.v9", "cloudflare-best-ip.proxyip-result-columns.v8", "cloudflare-best-ip.proxyip-result-columns.v7", "cloudflare-best-ip.proxyip-result-columns.v6", "cloudflare-best-ip.proxyip-result-columns.v5", "cloudflare-best-ip.proxyip-result-columns.v4", "cloudflare-best-ip.proxyip-result-columns.v3", "cloudflare-best-ip.proxyip-result-columns.v2", "cloudflare-best-ip.proxyip-result-columns.v1"];
const legacyMihomoColumnStorageKeys = ["cloudflare-best-ip.mihomo-result-columns.v11", "cloudflare-best-ip.mihomo-result-columns.v10", "cloudflare-best-ip.mihomo-result-columns.v9", "cloudflare-best-ip.mihomo-result-columns.v8", "cloudflare-best-ip.mihomo-result-columns.v7", "cloudflare-best-ip.mihomo-result-columns.v6", "cloudflare-best-ip.mihomo-result-columns.v3", "cloudflare-best-ip.mihomo-result-columns.v2", "cloudflare-best-ip.mihomo-result-columns.v1"];

function loadSharedColumns(specs: SharedColumnSpec[], storageKey: string, legacyStorageKeys: string[], legacyDefaults: string[][], migrationAppend: string[] = []): string[] {
  const defaults = specs.filter(item => item.visibleByDefault).map(item => item.key);
  const locked = specs.filter(item => item.locked).map(item => item.key);
  const parseStored = (key: string): string[] | null => {
    const stored = window.localStorage.getItem(key);
    if (!stored) return null;
    const parsed: unknown = JSON.parse(stored);
    if (!Array.isArray(parsed)) return null;
    return Array.from(new Set(parsed.filter((v): v is string => typeof v === "string" && specs.some(item => item.key === v))));
  };
  try {
    const current = parseStored(storageKey);
    if (current) return Array.from(new Set([...locked, ...current, ...migrationAppend]));
    let legacy: string[] | null = null;
    for (let i = 0; i < legacyStorageKeys.length; i++) {
      const candidate = parseStored(legacyStorageKeys[i]);
      if (candidate !== null) { legacy = candidate; break; }
    }
    if (!legacy) return defaults;
    const wasPrev = legacyDefaults.some(prev => legacy!.length === prev.length && prev.every(k => legacy!.includes(k)));
    const migrated = wasPrev
      ? defaults
      : Array.from(new Set([...locked, ...legacy, ...migrationAppend, ...(specs.some(item => item.key === "route") ? ["route"] : [])]));
    window.localStorage.setItem(storageKey, JSON.stringify(migrated));
    return migrated;
  } catch {
    return defaults;
  }
}

let visibleProxyIPColumnKeys = loadSharedColumns(
  proxyIPColumnSpecs,
  proxyIPColumnStorageKey,
  legacyProxyIPColumnStorageKeys,
  [
    ["candidate", "status", "stack", "ipv4", "ipv6", "location", "colo", "company", "asn", "tcp"],
    ["candidate", "status", "family", "official", "stack", "ipv4", "ipv6", "location", "tcp"],
    ["candidate", "status", "stack", "ipv4", "ipv6", "location", "company", "asn", "tcp"],
    ["candidate", "status", "official", "location", "company", "asn", "tcp"],
    ["candidate", "status", "official", "location"],
    ["candidate", "status", "official", "location", "company"],
    ["candidate", "location", "company"],
    ["candidate", "status", "candidateNetworkType", "stack", "ipv4", "ipv6", "location", "colo", "company", "asn", "tcp"],
  ],
  ["candidateNetworkType"],
);
let visibleMihomoColumnKeys = loadSharedColumns(
  mihomoColumnSpecs,
  mihomoColumnStorageKey,
  legacyMihomoColumnStorageKeys,
  [
    ["name", "proxy", "transport", "cloudflare", "exit", "chatgpt", "platforms", "latency", "speed"],
    ["name", "proxy", "cloudflare", "exit", "chatgpt", "speed"],
    ["name", "proxy", "cloudflare", "chatgpt", "platforms", "speed"],
  ],
  ["exitType", "exitNetwork", "route"],
);

function resultColumnSpecs(mode = taskMode): SharedColumnSpec[] {
  return mode === "proxyip" ? proxyIPColumnSpecs : mode === "mihomo" ? mihomoColumnSpecs : cdnColumnSpecs;
}
type ResultMode = "cdn" | "proxyip" | "mihomo";
type ResultHistorySummary = ScanSummary | ProxyIPTaskSummary | MihomoSummary;
type ResultHistoryStorageStatus = "pending" | "indexeddb" | "localstorage" | "session";
type ResultHistoryLibrarySnapshot = {
  version: 1;
  mode: ResultMode;
  libraryCategory?: CDNLibraryCategory;
  selectedLibraryIDs?: string[];
  selectedCustomSourceIDs?: string[];
  customSources?: CustomInputSource[];
  directIP?: string;
  manualIPSelected?: boolean;
  proxyIPLibraryIDs?: string[];
  proxyIPCustomSourceIDs?: string[];
  activeProxyIPTag?: string;
  proxyIPUseOptimizedCandidates?: boolean;
  mihomoUseOptimizedCandidates?: boolean;
  mihomoUsePreviousProxyIPCandidates?: boolean;
  subscriptionInput?: string;
  mihomoMode?: MihomoMode;
  mihomoServerFallbackCandidates?: string;
};
type ResultHistoryEntry = {
  id: string;
  mode: ResultMode;
  savedAt: number;
  libraryLabel?: string;
  librarySnapshot?: ResultHistoryLibrarySnapshot;
  premiumRouteCount?: number;
  resultCount: number;
  summaryText: string;
  summary?: ResultHistorySummary;
  storageStatus?: ResultHistoryStorageStatus;
  legacyLimited?: boolean;
};
type StoredResultHistoryRecord = {
  id: string;
  mode: ResultMode;
  savedAt: number;
  libraryLabel?: string;
  librarySnapshot?: ResultHistoryLibrarySnapshot;
  premiumRouteCount?: number;
  resultCount: number;
  summaryText: string;
  summary: ResultHistorySummary;
  legacyLimited?: boolean;
};
const resultHistoryLimit = 5;
const resultHistoryStoragePrefix = "cloudflare-best-ip.result-history.v2.";
const legacyResultHistoryStoragePrefix = "cloudflare-best-ip.result-history.v1.";
const resultHistoryFallbackPrefix = "cloudflare-best-ip.result-history-fallback.v1.";
const resultHistorySelectionPrefix = "cloudflare-best-ip.result-history-selection.v1.";
const resultDatabaseName = "cfbestip-result-history";
const resultDatabaseVersion = 1;
const resultDatabaseStore = "snapshots";
let resultDatabasePromise: Promise<IDBDatabase | null> | null = null;
let resultStorageWarningShown = false;

function openResultDatabase(): Promise<IDBDatabase | null> {
  if (typeof window.indexedDB === "undefined") return Promise.resolve(null);
  if (!resultDatabasePromise) {
    resultDatabasePromise = new Promise(resolve => {
      let settled = false;
      const finish = (database: IDBDatabase | null) => {
        if (settled) {
          if (database) database.close();
          return;
        }
        settled = true;
        resolve(database);
      };
      try {
        const request = window.indexedDB.open(resultDatabaseName, resultDatabaseVersion);
        request.onupgradeneeded = () => {
          const database = request.result;
          if (!database.objectStoreNames.contains(resultDatabaseStore)) {
            database.createObjectStore(resultDatabaseStore, { keyPath: "id" });
          }
        };
        request.onsuccess = () => {
          const database = request.result;
          database.onversionchange = () => {
            database.close();
            resultDatabasePromise = null;
          };
          finish(database);
        };
        request.onerror = () => finish(null);
        request.onblocked = () => finish(null);
      } catch {
        finish(null);
      }
    });
  }
  return resultDatabasePromise;
}

function putResultHistoryRecord(entry: ResultHistoryEntry): Promise<boolean> {
  const summary = entry.summary;
  return openResultDatabase().then(database => {
    if (!database || !summary) return false;
    return new Promise<boolean>(resolve => {
      try {
        const transaction = database.transaction(resultDatabaseStore, "readwrite");
        const record: StoredResultHistoryRecord = {
          id: entry.id,
          mode: entry.mode,
          savedAt: entry.savedAt,
          libraryLabel: entry.libraryLabel,
          librarySnapshot: entry.librarySnapshot,
          premiumRouteCount: entry.premiumRouteCount,
          resultCount: entry.resultCount,
          summaryText: entry.summaryText,
          summary,
          legacyLimited: entry.legacyLimited,
        };
        transaction.objectStore(resultDatabaseStore).put(record);
        transaction.oncomplete = () => resolve(true);
        transaction.onerror = () => resolve(false);
        transaction.onabort = () => resolve(false);
      } catch {
        resolve(false);
      }
    });
  });
}

function getResultHistoryRecord(id: string): Promise<ResultHistorySummary | null> {
  return openResultDatabase().then(database => {
    if (!database) return null;
    return new Promise<ResultHistorySummary | null>(resolve => {
      try {
        const request = database.transaction(resultDatabaseStore, "readonly").objectStore(resultDatabaseStore).get(id);
        request.onsuccess = () => {
          const record = request.result as StoredResultHistoryRecord | undefined;
          resolve(record && record.summary && typeof record.summary === "object" ? record.summary : null);
        };
        request.onerror = () => resolve(null);
      } catch {
        resolve(null);
      }
    });
  });
}


function getResultHistoryLibrarySnapshot(id: string, mode: ResultMode): Promise<ResultHistoryLibrarySnapshot | undefined> {
  return openResultDatabase().then(database => {
    if (!database) return undefined;
    return new Promise<ResultHistoryLibrarySnapshot | undefined>(resolve => {
      try {
        const request = database.transaction(resultDatabaseStore, "readonly").objectStore(resultDatabaseStore).get(id);
        request.onsuccess = () => {
          const record = request.result as StoredResultHistoryRecord | undefined;
          const snapshot = record?.librarySnapshot;
          resolve(snapshot && snapshot.version === 1 && snapshot.mode === mode ? snapshot : undefined);
        };
        request.onerror = () => resolve(undefined);
      } catch { resolve(undefined); }
    });
  });
}

function listResultHistoryRecords(mode: ResultMode): Promise<StoredResultHistoryRecord[]> {
  return openResultDatabase().then(database => {
    if (!database) return [];
    return new Promise<StoredResultHistoryRecord[]>(resolve => {
      const records: StoredResultHistoryRecord[] = [];
      try {
        const request = database.transaction(resultDatabaseStore, "readonly").objectStore(resultDatabaseStore).openCursor();
        request.onsuccess = () => {
          const cursor = request.result;
          if (!cursor) {
            records.sort((a, b) => b.savedAt - a.savedAt || b.id.localeCompare(a.id));
            resolve(records.slice(0, resultHistoryLimit));
            return;
          }
          const record = cursor.value as StoredResultHistoryRecord;
          if (record && record.mode === mode && typeof record.id === "string" && record.summary) records.push(record);
          cursor.continue();
        };
        request.onerror = () => resolve([]);
      } catch { resolve([]); }
    });
  });
}

function deleteResultHistoryRecord(id: string): Promise<void> {
  return openResultDatabase().then(database => new Promise<void>(resolve => {
    if (!database) { resolve(); return; }
    try {
      const transaction = database.transaction(resultDatabaseStore, "readwrite");
      transaction.objectStore(resultDatabaseStore).delete(id);
      transaction.oncomplete = () => resolve();
      transaction.onerror = () => resolve();
      transaction.onabort = () => resolve();
    } catch { resolve(); }
  }));
}

function pruneStoredResultHistory(mode: ResultMode, keepIDs: Set<string>): Promise<void> {
  return openResultDatabase().then(database => new Promise<void>(resolve => {
    if (!database) { resolve(); return; }
    try {
      const transaction = database.transaction(resultDatabaseStore, "readwrite");
      const request = transaction.objectStore(resultDatabaseStore).openCursor();
      request.onsuccess = () => {
        const cursor = request.result;
        if (!cursor) return;
        const record = cursor.value as { id?: unknown; mode?: unknown };
        if (record?.mode === mode && typeof record.id === "string" && !keepIDs.has(record.id)) cursor.delete();
        cursor.continue();
      };
      transaction.oncomplete = () => resolve();
      transaction.onerror = () => resolve();
      transaction.onabort = () => resolve();
    } catch { resolve(); }
  }));
}

function resultHistoryResultCount(mode: ResultMode, summary: ResultHistorySummary): number {
  if (mode === "proxyip") return Array.isArray((summary as ProxyIPTaskSummary).results) ? ((summary as ProxyIPTaskSummary).results || []).length : 0;
  return Array.isArray((summary as ScanSummary | MihomoSummary).results) ? (summary as ScanSummary | MihomoSummary).results.length : 0;
}

function isValidResultHistorySummary(mode: ResultMode, summary: unknown): summary is ResultHistorySummary {
  if (!summary || typeof summary !== "object") return false;
  const results = (summary as { results?: unknown }).results;
  return Array.isArray(results) || (mode === "proxyip" && results === null);
}

function normalizeResultHistoryEntry(item: unknown, mode: ResultMode, requireSummary: boolean): ResultHistoryEntry | null {
  if (!item || typeof item !== "object") return null;
  const raw = item as Partial<ResultHistoryEntry>;
  if (raw.mode !== mode || typeof raw.id !== "string" || !Number.isFinite(raw.savedAt)) return null;
  const summary = isValidResultHistorySummary(mode, raw.summary) ? raw.summary : undefined;
  if (requireSummary && !summary) return null;
  return {
    id: raw.id,
    mode,
    savedAt: Number(raw.savedAt),
    libraryLabel: typeof raw.libraryLabel === "string" ? raw.libraryLabel : undefined,
    premiumRouteCount: Number.isFinite(raw.premiumRouteCount) ? Number(raw.premiumRouteCount) : undefined,
    resultCount: Number.isFinite(raw.resultCount) ? Math.max(0, Math.trunc(Number(raw.resultCount))) : summary ? resultHistoryResultCount(mode, summary) : 0,
    summaryText: typeof raw.summaryText === "string" ? raw.summaryText : summary ? resultHistorySummaryTextFor(mode, summary) : "",
    summary,
    storageStatus: raw.storageStatus === "indexeddb" || raw.storageStatus === "localstorage" || raw.storageStatus === "session" || raw.storageStatus === "pending" ? raw.storageStatus : summary ? "pending" : undefined,
    legacyLimited: raw.legacyLimited === true,
  };
}

function readResultHistory(mode: ResultMode): ResultHistoryEntry[] {
  try {
    const currentRaw = window.localStorage.getItem(resultHistoryStoragePrefix + mode);
    if (currentRaw) {
      const parsed = JSON.parse(currentRaw) as unknown;
      if (Array.isArray(parsed) && parsed.length) {
        return parsed.map(item => normalizeResultHistoryEntry(item, mode, false)).filter((item): item is ResultHistoryEntry => item !== null)
          .sort((a, b) => b.savedAt - a.savedAt || b.id.localeCompare(a.id)).slice(0, resultHistoryLimit);
      }
    }
    // v1 stored complete snapshots inline, but truncated each snapshot to 400
    // results. Keep those records readable and migrate them to IndexedDB.
    const legacyRaw = window.localStorage.getItem(legacyResultHistoryStoragePrefix + mode);
    if (!legacyRaw) return [];
    const legacyParsed = JSON.parse(legacyRaw) as unknown;
    if (!Array.isArray(legacyParsed)) return [];
    return legacyParsed.map(item => {
      const entry = normalizeResultHistoryEntry(item, mode, true);
      if (entry && entry.resultCount >= 400) entry.legacyLimited = true;
      return entry;
    }).filter((item): item is ResultHistoryEntry => item !== null)
      .sort((a, b) => b.savedAt - a.savedAt || b.id.localeCompare(a.id)).slice(0, resultHistoryLimit);
  } catch { return []; }
}
function readResultHistorySelection(mode: ResultMode): string | null {
  try { return window.localStorage.getItem(resultHistorySelectionPrefix + mode); } catch { return null; }
}
const resultHistoryByMode: Record<ResultMode, ResultHistoryEntry[]> = {
  cdn: readResultHistory("cdn"),
  proxyip: readResultHistory("proxyip"),
  mihomo: readResultHistory("mihomo"),
};
const selectedHistoryIdByMode: Record<ResultMode, string | null> = {
  cdn: readResultHistorySelection("cdn"),
  proxyip: readResultHistorySelection("proxyip"),
  mihomo: readResultHistorySelection("mihomo"),
};
const currentHistoryRunIdByMode: Record<ResultMode, string | null> = { cdn: null, proxyip: null, mihomo: null };
const currentHistoryLibraryLabelByMode: Record<ResultMode, string> = {
  cdn: "来源未记录", proxyip: "来源未记录", mihomo: "来源未记录",
};
let resultHistoryIDCounter = 0;
type ResultView = "cards" | "list";
const baseResultColumns: Record<ResultMode, string[]> = {
  cdn: visibleCDNColumnKeys, proxyip: visibleProxyIPColumnKeys, mihomo: visibleMihomoColumnKeys,
};
function loadCardColumns(mode: ResultMode, specs: SharedColumnSpec[], storageKey: string, legacyStorageKey = "", migrationAppend: string[] = []): string[] {
  const parse = (key: string): string[] | null => {
    try {
      const raw = window.localStorage.getItem(key);
      if (!raw) return null;
      const parsed: unknown = JSON.parse(raw);
      if (!Array.isArray(parsed)) return null;
      return parsed.filter((k): k is string => typeof k === "string" && specs.some(item => item.key === k));
    } catch { return null; }
  };
  const locked = specs.filter(item => item.locked).map(item => item.key);
  const current = parse(storageKey);
  if (current) return Array.from(new Set([...locked, ...current, ...migrationAppend]));
  const legacy = legacyStorageKey ? parse(legacyStorageKey) : null;
  if (legacy) {
    const migrated = Array.from(new Set([...locked, ...legacy, ...migrationAppend]));
    try { window.localStorage.setItem(storageKey, JSON.stringify(migrated)); } catch { /* ignore */ }
    return migrated;
  }
  return Array.from(new Set([...specs.map(item => item.key), ...migrationAppend]));
}
const cardResultColumns: Record<ResultMode, string[]> = {
  cdn: loadCardColumns("cdn", cdnColumnSpecs, `${cdnColumnStorageKey}.cards.v4`, "cloudflare-best-ip.result-columns.v10.cards.v3", ["route"]),
  proxyip: loadCardColumns("proxyip", proxyIPColumnSpecs, `${proxyIPColumnStorageKey}.cards.v5`, "cloudflare-best-ip.proxyip-result-columns.v14.cards.v4", ["candidateNetworkType", "route"]),
  mihomo: loadCardColumns("mihomo", mihomoColumnSpecs, mihomoCardColumnStorageKey, "cloudflare-best-ip.mihomo-result-columns.v11.cards.v7", ["exitType", "exitNetwork", "route"]),
};
function visibleResultColumnKeys(mode: ResultMode = taskMode, view: ResultView = resultView): string[] {
  return view === "cards" ? cardResultColumns[mode] : baseResultColumns[mode];
}
function persistResultColumns(mode: ResultMode, view: ResultView = resultView) {
  const key = mode === "proxyip" ? proxyIPColumnStorageKey : mode === "mihomo" ? mihomoColumnStorageKey : cdnColumnStorageKey;
  const storageKey = view === "cards" ? (mode === "mihomo" ? mihomoCardColumnStorageKey : mode === "proxyip" ? `${key}.cards.v4` : `${key}.cards.v3`) : key;
  try { window.localStorage.setItem(storageKey, JSON.stringify(visibleResultColumnKeys(mode, view))); } catch { /* ignore */ }
}
function visibleResultColumnCount(mode: ResultMode = taskMode, view: ResultView = "list"): number {
  return resultColumnSpecs(mode).filter(column => visibleResultColumnKeys(mode, view).includes(column.key)).length;
}

if (isMobileRuntime) {
  document.addEventListener("click", event => {
    const target = event.target as HTMLElement | null;
    const link = target && target.closest ? target.closest<HTMLAnchorElement>("a.brand-link, a.rail-brand, a.github-link") : null;
    if (!link || !link.href) return;
    event.preventDefault();
    void ScanService.OpenInBrowser(link.href).catch(error => {
      console.error("通过系统浏览器打开 GitHub 仓库失败：", error);
    });
  });
}

const defaultProxyIPWorkerEndpoint = "https://proxyip.wasmer.app";
const proxyIPAPIChoices: Record<NonNullable<ScanOptions["workerAPIChoice"]>, string> = {
  wasmer: defaultProxyIPWorkerEndpoint,
  "otc-loc": "https://llllllll.loc.cc",
  "otc-xyz": "https://proxyip.otc.xyz.ci",
  "otc-kz": "https://proxyip.otc.kz.ci",
  "otc-pvf": "https://proxyip.otc.pvf.cc",
  "otc-cfproxy": "https://cfproxy.xyz",
};
const otcSharedAPIHosts = new Set([
  "llllllll.loc.cc", "proxyip.otc.xyz.ci", "proxyip.otc.kz.ci", "proxyip.otc.pvf.cc", "cfproxy.xyz",
]);

const defaultMihomoSpeedTestURL = "random";
const mihomoSpeedPresetValues = [
  "https://cachefly.cachefly.net/300mb.test",
  "https://dl.google.com/chrome/install/ChromeStandaloneSetup64.exe",
  "https://sgp.download.datapacket.com/1000mb.bin",
  "random",
];
const legacyMihomoSpeedTestURLs = new Set([
  "https://speed.cloudflare.com/__down?bytes=20000000",
  "https://cachefly.cachefly.net/50mb.test",
  "https://cachefly.cachefly.net/100mb.test",
  "https://fsn1-speed.hetzner.com/100mb.bin",
  "https://speedtest.tele2.net/100mb.zip",
  "https://hnd-jp-ping.vultr.com/vultr.com.100mb.bin",
]);

const fallbackOptions: ScanOptions = {
  inputFile: "cidr-blind-scan-bundle", inputFiles: ["cidr-blind-scan-bundle"], inputSources: [], directIP: "", manualIPSelected: false, port: 443, defaultPorts: [443], customHttpsPorts: [], maxThreads: 1000,
  speedTestThreads: 10, premiumRouteConcurrency: 64, ipInfoConcurrency: 12, proxyIPLocalConcurrency: 128, speedLimit: 1, requestNum: 100, availableTargets: 0, enableTLS: true,
  tcpLimit: 2000, httpLimit: 9999, lossLimit: 0.5,
  speedTestURL: "speed.cloudflare.com/__down?bytes=200000000", sniDomain: "", httpHost: "", probePath: "", tcpAttempts: 2, speedTestRounds: 1,
  multipleNum: 1, countries: "", excludedCountries: "", cidrSamples: 64, maxCandidates: 5000,
  downloadTestAll: false, downloadTestEnabled: true, autoProxyIPCheck: false, premiumRouteTraceEnabled: false, proxyIPPremiumRouteTraceEnabled: false, mihomoPremiumRouteTraceEnabled: false, useIPv6: true,
  ipInfoAPIKey: "", ipInfoAPIKeyProxyCheck: "", ipInfoAPIKeyIPLocate: "", ipInfoAPIKeyIPData: "",
  mihomoMode: "original", mihomoConcurrency: 100, mihomoSpeedConcurrency: 2,
  mihomoLivenessTimeoutMs: 6000, mihomoSpeedTimeoutMs: 10000, mihomoSpeedMaxBytesMB: 20, mihomoServerFallbackCandidates: "", mihomoSpeedTestURL: defaultMihomoSpeedTestURL,
};

const byId = <T extends HTMLElement>(id: string) => document.getElementById(id) as T;
const proxyIPLocalConcurrencyInputIDs = ["proxyIPLocalConcurrency"] as const;
function normalizeProxyIPLocalConcurrency(raw: string | number): number {
  const value = Math.trunc(Number(raw));
  return Number.isFinite(value) && value > 0 ? Math.min(512, Math.max(1, value)) : 128;
}
function proxyIPLocalConcurrencyValue(): number {
  return normalizeProxyIPLocalConcurrency(byId<HTMLInputElement>(proxyIPLocalConcurrencyInputIDs[0]).value);
}
const customSourceDialog = byId<HTMLElement>("customSourceDialog");
// Keep the overlay outside the app's CSS Grid. Older Android WebViews do not
// understand the CSS `inset` shorthand; when that happens, a fixed-position
// grid child falls back to its static grid position (the lower-left corner).
// Portaling it to body also prevents page/tab transforms from changing its
// containing block on older WebViews.
if (customSourceDialog.parentElement !== document.body) {
  document.body.appendChild(customSourceDialog);
}
const customSourceURLInput = byId<HTMLTextAreaElement>("customSourceURLInput");
let manualIPListSelectedTarget = "__manual_ip__";
const manualIPListNameInput = byId<HTMLInputElement>("manualIPListNameInput");
const manualIPListPicker = byId<HTMLElement>("manualIPListPicker");
const manualIPListChips = byId<HTMLElement>("manualIPListChips");
const manualIPListEditor = byId<HTMLElement>("manualIPListEditor");
const addManualIPListButton = byId<HTMLButtonElement>("addManualIPList");
const renameManualIPListButton = byId<HTMLButtonElement>("renameManualIPList");
const saveManualIPListNameButton = byId<HTMLButtonElement>("saveManualIPListName");
const cancelManualIPListNameButton = byId<HTMLButtonElement>("cancelManualIPListName");
type ManualIPListEditorMode = "create" | "rename" | null;
let manualIPListEditorMode: ManualIPListEditorMode = null;
let manualIPListPreviousTarget = "__manual_ip__";
let manualIPListDraftOriginalName = "";
type CustomSourceDialogTab = "manual" | "file" | "url";
type CustomSourceDialogMode = "add" | "edit-manual" | "edit-url";
let activeCustomSourceDialogTab: CustomSourceDialogTab = "manual";
let customSourceDialogReturnFocus: HTMLElement | null = null;
let customSourceDialogSession = 0;
let customSourceDialogMode: CustomSourceDialogMode = "add";
let customSourceManualBaseline = "";
let customSourceURLBaseline = "";
let editingCustomSourceID: string | null = null;
let editingManualSourceID: string | null = null;
let customSourceFileStatus: Record<string, boolean> = {};
let customSourceStatusRefreshAt = 0;
let customSourceStatusRefreshPromise: Promise<void> | null = null;

function customInputSourceLabel(source: CustomInputSource | string): string {
  if (typeof source !== "string" && source.kind === "manual") {
    return source.name?.trim() || t(source.id === "__manual_ip__" ? "默认列表" : "未命名手动 IP 列表");
  }
  const raw = typeof source === "string" ? source : source.source;
  if (/^https?:\/\//i.test(raw)) {
    try {
      return new URL(raw).host;
    } catch { return raw; }
  }
  return raw.split(/[\\/]/).filter(Boolean).pop() || raw;
}

function customInputSourceDetails(source: CustomInputSource): string {
  if (source.kind === "manual") return `手动 IP · ${parseManualCandidateInput(source.source).length} 条地址规则（支持 CIDR / 通配符）`;
  // Decode readable URL characters for display. Keep the stored URL untouched
  // so subscription requests and editing continue to use the original value.
  if (source.kind !== "url") return source.source;
  try { return decodeURI(source.source); } catch { return source.source; }
}

function customInputSourceCopyValue(source: CustomInputSource): string {
  // Copy/share the same decoded URL shown in the custom-source list. decodeURI
  // preserves reserved URL delimiters, unlike decodeURIComponent on the full URL.
  return source.kind === "url" ? customInputSourceDetails(source) : source.source.trim();
}

function customSourceFileStatusLabel(source: CustomInputSource): string {
  if (source.kind !== "file") return "";
  if (!Object.prototype.hasOwnProperty.call(customSourceFileStatus, source.id)) return t("尚未检查");
  return customSourceFileStatus[source.id] ? t("文件正常") : t("文件不存在");
}

type CustomSourceActionIcon = "edit" | "delete" | "copy" | "share";

// One lightweight outline icon family for every custom-source action.
// All icons share a 24px viewBox and stroke treatment so their visual weight stays consistent.
const customSourceActionIconPaths: Record<CustomSourceActionIcon, string> = {
  edit: '<path d="M12 20h9"/><path d="M16.5 3.5a2.12 2.12 0 0 1 3 3L8 18l-4 1 1-4Z"/>',
  delete: '<path d="M4 7h16"/><path d="M10 11v6M14 11v6"/><path d="m6 7 1 14h10l1-14"/><path d="M9 7V4h6v3"/>',
  copy: '<rect x="8" y="8" width="12" height="12" rx="2"/><path d="M16 8V5a2 2 0 0 0-2-2H5a2 2 0 0 0-2 2v9a2 2 0 0 0 2 2h3"/>',
  share: '<circle cx="18" cy="5" r="2.5"/><circle cx="6" cy="12" r="2.5"/><circle cx="18" cy="19" r="2.5"/><path d="m8.2 10.8 7.6-4.5M8.2 13.2l7.6 4.5"/>',
};

function customSourceActionSVG(icon: CustomSourceActionIcon): string {
  return `<svg class="custom-source-action-icon" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.55" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true" focusable="false">${customSourceActionIconPaths[icon]}</svg>`;
}

function createCustomSourceActionButton(source: CustomInputSource, action: "edit" | "replace" | "remove"): HTMLButtonElement {
  const config = {
    edit: { label: source.kind === "manual" ? "编辑 IP 列表" : "编辑链接", icon: "edit" as const },
    replace: { label: "更换路径", icon: "edit" as const },
    remove: { label: "移除此来源", icon: "delete" as const },
  }[action];
  const button = document.createElement("button");
  button.type = "button";
  button.className = `custom-source-action${action === "remove" ? " is-remove" : ""}`;
  if (action !== "remove") {
    button.dataset.customSourceAction = action;
    button.dataset.customSourceId = source.id;
  } else {
    button.dataset.removeCustomSource = source.id;
  }
  const label = t(config.label);
  button.title = label;
  button.setAttribute("aria-label", `${label} ${customInputSourceLabel(source)}`);
  button.innerHTML = customSourceActionSVG(config.icon);
  return button;
}

function createCustomSourceActions(source: CustomInputSource): HTMLElement {
  const actions = document.createElement("div");
  actions.className = "custom-source-row-actions";
  // Manual lists and URLs can be edited in place. Local files are replaced by
  // removing the old path and adding a new file.
  if (source.kind === "url" || source.kind === "manual") {
    actions.appendChild(createCustomSourceActionButton(source, "edit"));
  }
  actions.appendChild(createCustomSourceActionButton(source, "remove"));
  return actions;
}


function createCustomSourceCheckboxUI(): HTMLSpanElement {
  const visual = document.createElement("span");
  visual.className = "custom-source-checkbox-ui";
  visual.setAttribute("aria-hidden", "true");

  // Use a real SVG check mark so its geometry stays centered at every checkbox size.
  const mark = document.createElementNS("http://www.w3.org/2000/svg", "svg");
  mark.setAttribute("viewBox", "0 0 16 16");
  mark.setAttribute("focusable", "false");
  mark.setAttribute("aria-hidden", "true");
  const path = document.createElementNS("http://www.w3.org/2000/svg", "path");
  path.setAttribute("d", "M3.1 8.2 6.35 11.35 12.9 4.7");
  mark.appendChild(path);
  visual.appendChild(mark);
  return visual;
}

function createCustomSourceTitleLine(source: CustomInputSource, titleText: string): HTMLElement {
  const line = document.createElement("span");
  line.className = "custom-library-source-titleline";
  const title = document.createElement("strong");
  title.textContent = titleText;
  title.title = customInputSourceDetails(source);
  line.appendChild(title);
  if (source.kind === "file") {
    const status = document.createElement("span");
    const known = Object.prototype.hasOwnProperty.call(customSourceFileStatus, source.id);
    const exists = known && customSourceFileStatus[source.id];
    status.className = `custom-source-file-status${known ? (exists ? " is-present" : " is-missing") : " is-pending"}`;
    status.textContent = customSourceFileStatusLabel(source);
    line.appendChild(status);
  }
  return line;
}

type CustomSourceSelectionScope = "cdn" | "proxyip";
type SelectedCustomSourcePayload = { count: number; copyText: string; shareText: string };

function selectedCustomSourcePayload(scope: CustomSourceSelectionScope): SelectedCustomSourcePayload {
  const selectedIDs = new Set(scope === "cdn" ? selectedCustomSourceIDs : selectedProxyIPCustomSourceIDs);
  if (scope === "cdn" && manualIPSelected) selectedIDs.add("__manual_ip__");
  const selectedSources = customInputSources.filter(source => selectedIDs.has(source.id));
  const copyValues = selectedSources.map(customInputSourceCopyValue).map(value => value.trim()).filter(Boolean);
  const shareValues = selectedSources.filter(source => source.kind === "url" || source.kind === "manual")
    .map(customInputSourceCopyValue).map(value => value.trim()).filter(Boolean);
  return {
    count: selectedSources.length,
    copyText: Array.from(new Set(copyValues)).join("\n"),
    shareText: Array.from(new Set(shareValues)).join("\n"),
  };
}

function customSourceCheckboxIsSelected(checkbox: HTMLInputElement, scope: CustomSourceSelectionScope): boolean {
  const id = scope === "cdn"
    ? checkbox.dataset.customSourceId || ""
    : checkbox.dataset.proxyipCustomSourceId || "";
  if (!id) return false;
  return manualListSelectionIsChecked(id, scope);
}

function visibleCustomSourceCheckboxes(container: HTMLElement, scope: CustomSourceSelectionScope): HTMLInputElement[] {
  const selector = scope === "cdn" ? "[data-custom-source-id]" : "[data-proxyip-custom-source-id]";
  return Array.from(container.querySelectorAll<HTMLInputElement>(selector))
    .filter(checkbox => !checkbox.disabled);
}

function updateCustomSourceSelectionToggle(container: HTMLElement, scope: CustomSourceSelectionScope): void {
  const button = container.querySelector<HTMLButtonElement>(`[data-custom-source-select-visible="${scope}"]`);
  if (!button) return;
  const visibleCheckboxes = visibleCustomSourceCheckboxes(container, scope);
  const selectedCount = visibleCheckboxes.reduce((count, checkbox) => {
    const selected = customSourceCheckboxIsSelected(checkbox, scope);
    // The saved selection arrays are authoritative; keep the rendered checkbox
    // state synchronized before updating the footer action label.
    checkbox.checked = selected;
    return count + (selected ? 1 : 0);
  }, 0);
  const allSelected = visibleCheckboxes.length > 0 && selectedCount === visibleCheckboxes.length;
  button.disabled = visibleCheckboxes.length === 0;
  button.textContent = allSelected ? "取消当前" : "全选当前";
  button.title = allSelected ? "取消选择当前筛选结果" : "选择当前筛选结果";
  button.setAttribute("aria-label", button.title);
  button.setAttribute("aria-pressed", String(allSelected));
}

function updateSelectedCustomSourceActions(container: HTMLElement, scope: CustomSourceSelectionScope): void {
  const payload = selectedCustomSourcePayload(scope);
  const group = container.querySelector<HTMLElement>("[data-custom-source-selection-actions]");
  const divider = container.querySelector<HTMLElement>("[data-custom-source-footer-divider]");
  const copyButton = container.querySelector<HTMLButtonElement>(`[data-custom-source-selection-action="copy"][data-custom-source-selection-scope="${scope}"]`);
  const shareButton = container.querySelector<HTMLButtonElement>(`[data-custom-source-selection-action="share"][data-custom-source-selection-scope="${scope}"]`);
  if (group) group.hidden = payload.count === 0;
  if (divider) divider.hidden = payload.count === 0;
  if (copyButton) {
    copyButton.disabled = !payload.copyText;
    copyButton.title = `${t("复制所选内容")}（${payload.count}）`;
    copyButton.setAttribute("aria-label", copyButton.title);
  }
  if (shareButton) {
    shareButton.disabled = !payload.shareText;
    shareButton.title = payload.shareText ? `${t("分享所选内容")}（${payload.count}）` : t("所选内容仅包含本地文件，无法分享。");
    shareButton.setAttribute("aria-label", shareButton.title);
  }
  updateCustomSourceSelectionToggle(container, scope);
}

function createSelectedCustomSourceActionButton(scope: CustomSourceSelectionScope, action: "copy" | "share"): HTMLButtonElement {
  const button = document.createElement("button");
  button.type = "button";
  button.className = `custom-source-selection-action is-${action}`;
  button.dataset.customSourceSelectionAction = action;
  button.dataset.customSourceSelectionScope = scope;
  button.setAttribute("aria-label", t(action === "copy" ? "复制所选内容" : "分享所选内容"));
  button.title = t(action === "copy" ? "复制所选内容" : "分享所选内容");
  button.innerHTML = customSourceActionSVG(action);
  return button;
}

function createSelectedCustomSourceActions(scope: CustomSourceSelectionScope): HTMLElement {
  const group = document.createElement("div");
  group.className = "custom-source-selection-actions";
  group.dataset.customSourceSelectionActions = "true";
  group.hidden = true;
  group.append(
    createSelectedCustomSourceActionButton(scope, "copy"),
    createSelectedCustomSourceActionButton(scope, "share"),
  );
  return group;
}

async function copySelectedCustomSourceSelection(scope: CustomSourceSelectionScope): Promise<void> {
  const payload = selectedCustomSourcePayload(scope);
  if (!payload.copyText) return;
  const copied = await copyText(payload.copyText);
  addToast(copied ? t("已复制所选内容。") : t("复制失败。"), copied ? "success" : "warning");
}

async function shareSelectedCustomSourceSelection(scope: CustomSourceSelectionScope): Promise<void> {
  const payload = selectedCustomSourcePayload(scope);
  if (!payload.shareText) return;
  const share = navigator as Navigator & { share?: (data: ShareData) => Promise<void> };
  if (typeof share.share === "function") {
    try {
      await share.share({ title: t("分享所选内容"), text: payload.shareText });
      return;
    } catch (error) {
      if ((error as DOMException)?.name === "AbortError") return;
    }
  }
  const copied = await copyText(payload.shareText);
  addToast(copied ? t("已复制分享内容，可发送给他人。") : t("复制失败。"), copied ? "success" : "warning");
}

function handleSelectedCustomSourceAction(event: MouseEvent): boolean {
  const target = event.target instanceof Element ? event.target : null;
  const button = target?.closest<HTMLButtonElement>("[data-custom-source-selection-action]");
  if (!button) return false;
  event.preventDefault();
  event.stopPropagation();
  const scope = button.dataset.customSourceSelectionScope as CustomSourceSelectionScope;
  if (scope !== "cdn" && scope !== "proxyip") return true;
  if (button.dataset.customSourceSelectionAction === "copy") void copySelectedCustomSourceSelection(scope);
  else if (button.dataset.customSourceSelectionAction === "share") void shareSelectedCustomSourceSelection(scope);
  return true;
}

function createCustomSourceFooterActions(scope: CustomSourceSelectionScope, addButton: HTMLButtonElement): HTMLElement {
  const actions = document.createElement("div");
  actions.className = "custom-library-source-footer-actions";
  const selectVisible = document.createElement("button");
  selectVisible.type = "button";
  selectVisible.className = "custom-source-select-visible";
  selectVisible.dataset.customSourceSelectVisible = scope;
  selectVisible.textContent = "全选当前";
  selectVisible.setAttribute("aria-pressed", "false");
  actions.append(selectVisible, createSelectedCustomSourceActions(scope));
  const divider = document.createElement("span");
  divider.className = "custom-source-footer-divider";
  divider.dataset.customSourceFooterDivider = "true";
  divider.hidden = true;
  divider.setAttribute("aria-hidden", "true");
  actions.append(divider, addButton);
  return actions;
}

function handleCustomSourceVisibleSelection(event: MouseEvent, container: HTMLElement, scope: CustomSourceSelectionScope): boolean {
  const target = event.target instanceof Element ? event.target : null;
  const button = target?.closest<HTMLButtonElement>(`[data-custom-source-select-visible="${scope}"]`);
  if (!button) return false;
  event.preventDefault();
  event.stopPropagation();

  const visibleCheckboxes = visibleCustomSourceCheckboxes(container, scope);
  if (!visibleCheckboxes.length) return true;
  const selectedCount = visibleCheckboxes.reduce((count, checkbox) =>
    count + (customSourceCheckboxIsSelected(checkbox, scope) ? 1 : 0), 0);
  const shouldSelect = selectedCount !== visibleCheckboxes.length;

  if (scope === "cdn") {
    const selected = new Set(selectedCustomSourceIDs);
    for (const checkbox of visibleCheckboxes) {
      const id = checkbox.dataset.customSourceId || "";
      if (!id) continue;
      if (id === "__manual_ip__") manualIPSelected = shouldSelect;
      else if (shouldSelect) selected.add(id); else selected.delete(id);
    }
    selectedCustomSourceIDs = customInputSources.map(source => source.id).filter(id => id !== "__manual_ip__" && selected.has(id));
    renderLibraryCategoryFilters();
    setLibraryPickerSummary();
    updateCustomSourceDescription();
    syncRenderedCDNPickerSelection();
  } else {
    const selected = new Set(selectedProxyIPCustomSourceIDs);
    for (const checkbox of visibleCheckboxes) {
      const id = checkbox.dataset.proxyipCustomSourceId || "";
      if (!id) continue;
      if (shouldSelect) selected.add(id); else selected.delete(id);
    }
    selectedProxyIPCustomSourceIDs = Array.from(selected);
    syncRenderedProxyIPPickerSelection();
    proxyipLibraryStatus.textContent = `已选择「${proxyIPSelectionLabel()}」。`;
  }
  scheduleSettingsSave();
  return true;
}



function replaceSourceIDInSelection(ids: string[], oldID: string, newID: string): string[] {
  return Array.from(new Set(ids.map(id => id === oldID ? newID : id)));
}

function refreshCustomSourceViews(): void {
  updateProxyIPCustomPickerLabel();
  renderLibraryCategoryFilters();
  renderProxyIPLibraryFilters();
  renderProxyIPLibraryOptions();
  renderCDNLibraryOptions();
  setLibraryPickerSummary();
  updateCustomSourceDescription();
  scheduleSettingsSave();
}

function replaceCustomInputSource(sourceID: string, replacement: CustomInputSource): boolean {
  const oldIndex = customInputSources.findIndex(item => item.id === sourceID);
  if (oldIndex < 0) return false;
  const duplicate = customInputSources.find(item => item.id !== sourceID && item.source.toLocaleLowerCase() === replacement.source.toLocaleLowerCase());
  const nextID = duplicate?.id || replacement.id;
  if (duplicate) {
    customInputSources = customInputSources.filter(item => item.id !== sourceID);
  } else {
    customInputSources[oldIndex] = { ...replacement, id: nextID };
  }
  selectedCustomSourceIDs = replaceSourceIDInSelection(selectedCustomSourceIDs, sourceID, nextID);
  selectedProxyIPCustomSourceIDs = replaceSourceIDInSelection(selectedProxyIPCustomSourceIDs, sourceID, nextID);
  delete customSourceFileStatus[sourceID];
  if (replacement.kind === "file" && !duplicate) customSourceFileStatus[nextID] = true;
  refreshCustomSourceViews();
  return !duplicate;
}

async function refreshCustomSourceFileStatuses(force = false): Promise<void> {
  if (customSourceStatusRefreshPromise) return customSourceStatusRefreshPromise;
  if (!customInputSources.some(item => item.kind === "file")) return;
  const now = Date.now();
  if (!force && now - customSourceStatusRefreshAt < 15000) return;
  customSourceStatusRefreshAt = now;
  customSourceStatusRefreshPromise = (async () => {
    try {
      // Flush a pending settings debounce first. GetDefaults checks the saved
      // source paths on disk, so it must see the same source list as this view.
      if (settingsSaveTimer !== undefined) {
        window.clearTimeout(settingsSaveTimer);
        settingsSaveTimer = undefined;
        await saveAppSettings();
      }
      const defaults = await ScanService.GetDefaults() as ScanOptions;
      const statuses = defaults.customSourceFileStatus || {};
      for (const source of customInputSources) {
        if (source.kind === "file" && Object.prototype.hasOwnProperty.call(statuses, source.id)) {
          customSourceFileStatus[source.id] = statuses[source.id];
        }
      }
      if (activeLibraryCategory === "custom") renderCDNLibraryOptions();
      if (activeProxyIPTag === "__custom__") renderProxyIPLibraryOptions();
    } catch (error) {
      console.warn("检查自定义文件是否存在失败：", error);
    }
  })().finally(() => { customSourceStatusRefreshPromise = null; });
  return customSourceStatusRefreshPromise;
}


async function handleCustomSourceRowAction(event: MouseEvent): Promise<boolean> {
  const target = event.target as HTMLElement | null;
  const button = target?.closest<HTMLButtonElement>("[data-custom-source-action]");
  if (!button) return false;
  event.preventDefault();
  event.stopPropagation();
  const id = button.dataset.customSourceId || "";
  const source = customInputSources.find(item => item.id === id);
  if (!source) return true;
  const action = button.dataset.customSourceAction;
  if (action === "edit" && source.kind === "manual") {
    openManualIPListForEdit(id);
  } else if (action === "edit" && source.kind === "url") {
    openCustomSourceURLForEdit(id);
  } else if (action === "replace" && source.kind === "file") {
    try {
      const path = await ScanService.ChooseInputFile() as string;
      if (!path) return true;
      const replacement = normalizeCustomInputSource(path);
      if (!replacement || replacement.kind !== "file") {
        addToast(t("请选择有效的本地文件路径。"), "warning");
        return true;
      }
      const updated = replaceCustomInputSource(id, replacement);
      addToast(updated ? t("文件路径已更新。") : t("该文件已在列表中，已合并重复来源。"), updated ? "success" : "warning");
      addLog(`已更新本地 IP 文件路径：${path}`);
    } catch (error) {
      addLog(`更换本地文件失败：${String(error)}`);
      addToast(t("更换文件失败。"), "warning");
    }
  }
  return true;
}

function normalizeCustomHTTPURL(raw: string): string | null {
  let value = raw.trim();
  const markdownLink = value.match(/^!?\[[^\]]*\]\((https?:[^)]+|[^)]+)\)$/i);
  if (markdownLink) value = markdownLink[1].trim();
  value = value.replace(/^<|>$/g, "").replace(/^["']|["']$/g, "").trim();
  value = value.replace(/[，,;；。]+$/g, "").replace(/[.)，,;；。]+$/g, "");
  if (!value) return null;
  if (value.startsWith("//")) value = `https:${value}`;
  else if (/^https?\/\//i.test(value)) {
    const scheme = value.slice(0, value.indexOf("//")).replace(/:$/, "").toLowerCase();
    value = `${scheme}://${value.slice(value.indexOf("//") + 2).replace(/^\/+/, "")}`;
  } else if (/^https?:\/*/i.test(value)) {
    const match = value.match(/^(https?):\/*(.*)$/i);
    if (!match) return null;
    value = `${match[1].toLowerCase()}://${match[2].replace(/^\/+/, "")}`;
  } else if (/^[a-z][a-z0-9+.-]*:\/\//i.test(value) || (/^[a-z][a-z0-9+.-]*:/i.test(value) && !/^[a-z0-9.-]+\.[a-z]{2,}:\d+(?:\/|$)/i.test(value))) {
    return null;
  } else {
    value = `https://${value.replace(/^\/+/, "")}`;
  }
  try {
    const parsed = new URL(value);
    if (!parsed.hostname || !["http:", "https:"].includes(parsed.protocol) || /\s/.test(parsed.hostname)) return null;
    return parsed.toString();
  } catch { return null; }
}

function customInputSourceID(source: string): string {
  let hash = 2166136261;
  for (const char of source.toLocaleLowerCase()) {
    hash ^= char.charCodeAt(0);
    hash = Math.imul(hash, 16777619);
  }
  return `custom-${(hash >>> 0).toString(16).padStart(8, "0")}`;
}

function normalizeCustomInputSource(rawSource: string): CustomInputSource | null {
  const source = rawSource.trim().replace(/^['\"]|['\"]$/g, "");
  if (!source) return null;
  const isWindowsPath = /^[a-z]:[\\/]/i.test(source);
  const looksLikeLocalFilename = !/[\\/]/.test(source) && /\.(?:txt|csv|zip|list|dat|json|yaml|yml|gz)$/i.test(source);
  const looksLikeURL = /^https?:/i.test(source) || /^https?\/\//i.test(source) || source.startsWith("//") || /^www\./i.test(source)
    || /^(?:\d{1,3}\.){3}\d{1,3}(?::\d+)?(?:[/?#]|$)/.test(source)
    || /^\[[0-9a-f:]+\](?::\d+)?(?:[/?#]|$)/i.test(source)
    || /^[a-z0-9.-]+\.[a-z]{2,}(?::\d+)?(?:[/?#]|$)/i.test(source);
  if (!isWindowsPath && !looksLikeLocalFilename && looksLikeURL) {
    const url = normalizeCustomHTTPURL(source);
    if (!url) return null;
    return { id: customInputSourceID(url), source: url, kind: "url" };
  }
  if (!isWindowsPath && /^[a-z][a-z0-9+.-]*:/i.test(source)) return null;
  return { id: customInputSourceID(source), source, kind: "file" };
}

function manualIPListID(name: string): string {
  const normalized = name.trim().toLocaleLowerCase();
  if (!normalized) return "__manual_ip__";
  return `manual-${customInputSourceID(`manual-list:${normalized}`).slice("custom-".length)}`;
}

function manualIPLists(): CustomInputSource[] {
  return customInputSources.filter(item => item.kind === "manual");
}

function selectedManualIPLists(scope: CustomSourceSelectionScope): CustomInputSource[] {
  const selectedIDs = scope === "cdn"
    ? new Set([...selectedCustomSourceIDs, ...(manualIPSelected ? ["__manual_ip__"] : [])])
    : new Set(selectedProxyIPCustomSourceIDs);
  return manualIPLists().filter(item => selectedIDs.has(item.id) && parseManualCandidateInput(item.source).length > 0);
}

function selectedCustomInputSources(): CustomInputSource[] {
  const selected = new Set(selectedCustomSourceIDs);
  return customInputSources.filter(item => item.kind !== "manual" && selected.has(item.id));
}

function syncLegacyDefaultManualSource(rawValue = byId<HTMLTextAreaElement>("directIP").value): void {
  const candidates = parseManualCandidateInput(rawValue);
  const existingIndex = customInputSources.findIndex(item => item.id === "__manual_ip__" && item.kind === "manual");
  if (!candidates.length) {
    if (existingIndex >= 0) customInputSources.splice(existingIndex, 1);
    return;
  }
  const source: CustomInputSource = { id: "__manual_ip__", source: candidates.join("\n"), kind: "manual", name: "" };
  if (existingIndex >= 0) customInputSources[existingIndex] = source;
  else customInputSources.unshift(source);
}

function manualListSelectionIsChecked(id: string, scope: CustomSourceSelectionScope): boolean {
  if (scope === "cdn" && id === "__manual_ip__") return manualIPSelected;
  return (scope === "cdn" ? selectedCustomSourceIDs : selectedProxyIPCustomSourceIDs).includes(id);
}



function refreshManualIPListPicker(selectedID = manualIPListSelectedTarget): void {
  const validTarget = selectedID === "__manual_ip__" || selectedID === "__new_manual_list__"
    || manualIPLists().some(item => item.id === selectedID);
  manualIPListSelectedTarget = validTarget ? selectedID : "__manual_ip__";
  renderManualIPListPicker();
}

function renderManualIPListPicker(): void {
  if (!manualIPListChips) return;
  // Reuse the exact edit SVG used by the custom-source list actions so the
  // picker does not depend on a platform-specific pencil glyph.
  renameManualIPListButton.innerHTML = customSourceActionSVG("edit");
  clearChildren(manualIPListChips);
  const selectedID = manualIPListSelectedTarget || "__manual_ip__";
  const lists = manualIPLists();
  const entries: Array<{ id: string; label: string }> = [
    { id: "__manual_ip__", label: t("默认") },
    ...lists.filter(item => item.id !== "__manual_ip__").map(item => ({ id: item.id, label: item.name || t("未命名列表") })),
  ];
  if (selectedID === "__new_manual_list__") {
    entries.push({ id: "__new_manual_list__", label: manualIPListNameInput.value.trim() || t("新建列表") });
  }
  const isNamedDraft = selectedID === "__new_manual_list__" && Boolean(manualIPListNameInput.value.trim());
  const canRename = isNamedDraft || (selectedID !== "__manual_ip__" && selectedID !== "__new_manual_list__"
    && lists.some(item => item.id === selectedID));
  const editingName = manualIPListEditorMode !== null;
  renameManualIPListButton.hidden = !canRename || customSourceDialogMode === "edit-manual" || editingName;
  addManualIPListButton.hidden = customSourceDialogMode === "edit-manual" || isNamedDraft || editingName;

  for (const entry of entries) {
    const chip = document.createElement("button");
    chip.type = "button";
    chip.className = `manual-ip-list-chip${selectedID === entry.id ? " active" : ""}`;
    chip.dataset.manualListSelect = entry.id;
    chip.disabled = editingName;
    chip.textContent = entry.label;
    chip.setAttribute("aria-pressed", selectedID === entry.id ? "true" : "false");
    chip.title = selectedID === entry.id ? `${entry.label} · ${t("当前目标列表")}` : `${t("选择列表")}: ${entry.label}`;
    manualIPListChips.appendChild(chip);

    // Keep rename beside the selected chip, inside the same scrollable chip row.
    if (selectedID === entry.id && !renameManualIPListButton.hidden) {
      manualIPListChips.appendChild(renameManualIPListButton);
    }
  }
  // The add action is the final chip, never a fixed control that steals width
  // from or overlays the list chips on narrow mobile WebViews.
  if (!addManualIPListButton.hidden) manualIPListChips.appendChild(addManualIPListButton);
  manualIPListPicker.classList.toggle("is-editing-name", editingName);
}

function closeManualIPListNameEditor(): void {
  manualIPListEditorMode = null;
  manualIPListEditor.hidden = true;
  manualIPListPicker.classList.remove("is-editing-name");
  renderManualIPListPicker();
}

function openManualIPListNameEditor(mode: Exclude<ManualIPListEditorMode, null>): void {
  if (customSourceDialogMode === "edit-manual") return;
  if (mode === "rename") {
    const selected = manualIPLists().find(item => item.id === manualIPListSelectedTarget && item.id !== "__manual_ip__");
    if (!selected) return;
    manualIPListNameInput.value = selected.name || "";
  } else {
    manualIPListPreviousTarget = manualIPListSelectedTarget || "__manual_ip__";
    manualIPListDraftOriginalName = manualIPListPreviousTarget === "__new_manual_list__"
      ? manualIPListNameInput.value.trim() : "";
    manualIPListSelectedTarget = "__new_manual_list__";
    manualIPListNameInput.value = manualIPListDraftOriginalName;
  }
  manualIPListEditorMode = mode;
  manualIPListEditor.hidden = false;
  renderManualIPListPicker();
  window.setTimeout(() => {
    manualIPListNameInput.focus();
    syncCustomSourceVisualViewport();
  }, 0);
}

function saveManualIPListName(): void {
  const name = manualIPListNameInput.value.trim().slice(0, 48);
  if (!name) {
    addToast(t("请填写列表名称。"), "warning");
    manualIPListNameInput.focus();
    return;
  }
  if (manualIPListEditorMode === "create") {
    const duplicate = manualIPLists().find(item => (item.name || "").toLocaleLowerCase() === name.toLocaleLowerCase());
    if (duplicate) {
      manualIPListSelectedTarget = duplicate.id;
      manualIPListNameInput.value = "";
      closeManualIPListNameEditor();
      return;
    }
    // Keep a named draft target until IPs are actually added. This avoids
    // persisting empty lists while keeping the picker compact after naming.
    manualIPListSelectedTarget = "__new_manual_list__";
    manualIPListNameInput.value = name;
    closeManualIPListNameEditor();
    return;
  }
  if (manualIPListEditorMode === "rename") {
    const selected = manualIPLists().find(item => item.id === manualIPListSelectedTarget && item.id !== "__manual_ip__");
    if (!selected) {
      closeManualIPListNameEditor();
      return;
    }
    const duplicate = manualIPLists().find(item => item.id !== selected.id
      && (item.name || "").toLocaleLowerCase() === name.toLocaleLowerCase());
    if (duplicate) {
      addToast(t("已有同名列表，请使用其他名称。"), "warning");
      manualIPListNameInput.focus();
      return;
    }
    selected.name = name;
    manualIPListNameInput.value = "";
    closeManualIPListNameEditor();
    refreshCustomSourceViews();
  }
}

function updateCustomSourceDescription() {
  if (activeLibraryCategory === "custom") {
    const localCount = customInputSources.filter(item => item.kind === "file").length;
    const linkCount = customInputSources.filter(item => item.kind === "url").length;
    const manualCount = manualIPLists().length;
    const selectedCount = selectedCustomSourcePayload("cdn").count;
    const selectedManualCount = selectedManualIPLists("cdn").length;
    sourceDescription.textContent = `已选择 ${selectedCount} 项：本地文件 ${selectedCustomInputSources().filter(item => item.kind === "file").length}，链接 ${selectedCustomInputSources().filter(item => item.kind === "url").length}，手动 IP 列表 ${selectedManualCount}/${manualCount}。`;
    sourceDescription.title = `来源总数 ${customInputSources.length}；本地文件 ${localCount}；链接 ${linkCount}；手动 IP 列表 ${manualCount}。仅扫描已勾选项目。`;
    return;
  }
  if (selectedLibraryIDs.length === 0) {
    sourceDescription.textContent = `已切换到「${libraryCategoryLabel(activeLibraryCategory)}」，请选择该分类下的来源。`;
    sourceDescription.removeAttribute("title");
  } else if (selectedLibraryIDs.length === 1) {
    const selectedLibrary = libraries.find(item => item.id === selectedLibraryIDs[0]);
    if (selectedLibrary) updateSourceDescription(selectedLibrary);
  } else {
    sourceDescription.textContent = `已启用「${libraryCategoryLabel(activeLibraryCategory)}」全分类预设，合并 ${selectedLibraryIDs.length} 个来源并按 IP:端口去重。`;
    sourceDescription.title = selectedLibraryIDs.map(id => selectedLibraryLabel(id)).join("\n");
  }
}

function switchToCustomCategory() {
  rememberCurrentCategoryLibrary();
  activeLibraryCategory = "custom";
  if (settingsReady) persistActiveLibraryCategory(activeLibraryCategory);
  selectedLibraryIDs = [];
  persistLibraryPickerState();
  inputFile.value = "";
  librarySelectionValue.value = "__local";
  librarySearchInput.value = "";
  if (!useIPv6PreferenceExplicit) useIPv6Preference = true;
  renderLibraryCategoryFilters();
  renderCDNLibraryOptions();
  setLibraryPickerSummary();
  syncCDNIPv6OptionUI();
  updateCustomSourceDescription();
  scheduleSettingsSave();
}

function addCustomInputSources(sources: string[], showFeedback = true): number {
  const invalid: string[] = [];
  const addedIDs: string[] = [];
  for (const raw of sources) {
    const entry = normalizeCustomInputSource(raw);
    if (!entry) {
      if (raw.trim()) invalid.push(raw.trim());
      continue;
    }
    const existing = customInputSources.find(item => item.source.toLocaleLowerCase() === entry.source.toLocaleLowerCase());
    if (!existing) {
      customInputSources.push(entry);
      addedIDs.push(entry.id);
    } else {
      addedIDs.push(existing.id);
    }
  }
  if (addedIDs.length) {
    selectedCustomSourceIDs = Array.from(new Set([...selectedCustomSourceIDs, ...addedIDs]));
    if (taskMode === "proxyip" || taskMode === "mihomo") {
      selectedProxyIPCustomSourceIDs = Array.from(new Set([...selectedProxyIPCustomSourceIDs, ...addedIDs]));
      proxyIPUseOptimizedCandidates = false;
      mihomoUseOptimizedCandidates = false;
      mihomoUsePreviousProxyIPCandidates = false;
      activeProxyIPTag = "__custom__";
      proxyipLibrarySearchInput.value = "";
      proxyipCustomSearchInput.value = "";
      setProxyIPCustomPickerOpen(false);
    }
    switchToCustomCategory();
    if (taskMode === "proxyip" || taskMode === "mihomo") {
      updateProxyIPCandidatePresetButtons();
      renderProxyIPLibraryFilters();
      renderProxyIPLibraryOptions();
    }
  }
  if (showFeedback) {
    if (invalid.length) addToast(`有 ${invalid.length} 个来源格式无效，已跳过。`, "warning");
    else if (addedIDs.length && addedIDs.some(id => customInputSources.some(item => item.id === id))) {
      addToast(`已添加 / 选中 ${addedIDs.length} 个自定义来源。`, "success");
    } else addToast("来源已存在。", "warning");
  }
  return addedIDs.length;
}

function renderCustomLibraryOptions(): void {
  const selected = new Set(selectedCustomSourceIDs);
  const query = librarySearchInput.value.trim().toLocaleLowerCase();
  const allManualLists = manualIPLists();
  const allLocalFiles = customInputSources.filter(item => item.kind === "file");
  const allLinks = customInputSources.filter(item => item.kind === "url");
  const matchesQuery = (source: CustomInputSource) => !query
    || `${customInputSourceLabel(source)} ${customInputSourceDetails(source)} ${source.source}`.toLocaleLowerCase().includes(query);
  const manualLists = allManualLists.filter(matchesQuery);
  const localFiles = allLocalFiles.filter(matchesQuery);
  const links = allLinks.filter(matchesQuery);
  clearChildren(libraryOptionList);

  const appendManualSection = () => {
    if (!manualLists.length) return;
    const heading = document.createElement("div");
    heading.className = "custom-library-section-heading";
    heading.textContent = `手动 IP 列表 · ${query ? `${manualLists.length}/${allManualLists.length}` : allManualLists.length}`;
    libraryOptionList.appendChild(heading);
    for (const entry of manualLists) {
      const checked = entry.id === "__manual_ip__" ? manualIPSelected : selected.has(entry.id);
      const row = document.createElement("div");
      row.className = `custom-library-source custom-library-manual-ip${checked ? " selected" : ""}`;
      const selectLabel = document.createElement("label");
      selectLabel.className = "custom-library-source-select";
      const checkbox = document.createElement("input");
      checkbox.type = "checkbox";
      checkbox.dataset.customSourceId = entry.id;
      const count = parseManualCandidateInput(entry.source).length;
      checkbox.checked = checked && count > 0;
      checkbox.disabled = count === 0;
      checkbox.setAttribute("aria-label", `选择 ${customInputSourceLabel(entry)}`);
      const copy = document.createElement("span");
      copy.className = "custom-library-source-copy";
      const titleLine = createCustomSourceTitleLine(entry, customInputSourceLabel(entry));
      const subtitle = document.createElement("small");
      subtitle.textContent = customInputSourceDetails(entry);
      copy.append(titleLine, subtitle);
      selectLabel.append(checkbox, createCustomSourceCheckboxUI(), copy);
      row.append(selectLabel, createCustomSourceActions(entry));
      libraryOptionList.appendChild(row);
    }
  };

  const appendSection = (headingText: string, entries: CustomInputSource[]) => {
    if (!entries.length) return;
    const heading = document.createElement("div");
    heading.className = "custom-library-section-heading";
    heading.textContent = headingText;
    libraryOptionList.appendChild(heading);
    for (const entry of entries) {
      const row = document.createElement("div");
      row.className = `custom-library-source${selected.has(entry.id) ? " selected" : ""}`;
      const selectLabel = document.createElement("label");
      selectLabel.className = "custom-library-source-select";
      const checkbox = document.createElement("input");
      checkbox.type = "checkbox";
      checkbox.checked = selected.has(entry.id);
      checkbox.dataset.customSourceId = entry.id;
      checkbox.setAttribute("aria-label", `选择 ${customInputSourceLabel(entry)}`);
      const copy = document.createElement("span");
      copy.className = "custom-library-source-copy";
      const titleLine = createCustomSourceTitleLine(entry, customInputSourceLabel(entry));
      const subtitle = document.createElement("small");
      subtitle.className = entry.kind === "url" ? "custom-source-url-value" : "custom-source-file-value";
      subtitle.textContent = customInputSourceDetails(entry);
      subtitle.title = customInputSourceDetails(entry);
      subtitle.setAttribute("aria-label", entry.kind === "url" ? `订阅链接：${customInputSourceDetails(entry)}` : `文件路径：${entry.source}`);
      subtitle.dir = "ltr";
      copy.append(titleLine, subtitle);
      selectLabel.append(checkbox, createCustomSourceCheckboxUI(), copy);
      row.append(selectLabel, createCustomSourceActions(entry));
      libraryOptionList.appendChild(row);
    }
  };

  appendManualSection();
  const sectionCount = (visible: CustomInputSource[], total: CustomInputSource[]) => query
    ? ` · ${visible.length}/${total.length}`
    : ` · ${total.length}`;
  appendSection(`本地文件${sectionCount(localFiles, allLocalFiles)}`, localFiles);
  appendSection(`链接${sectionCount(links, allLinks)}`, links);
  if (!manualLists.length && !localFiles.length && !links.length) {
    const empty = document.createElement("div");
    empty.className = "custom-source-empty";
    empty.textContent = query ? "没有匹配的自定义来源。请调整搜索词。" : "还没有来源。添加本地文件、HTTP(S) 链接或手动 IP 后，会显示在这里。";
    libraryOptionList.appendChild(empty);
  }

  const footer = document.createElement("div");
  footer.className = "custom-library-source-footer";
  const summary = document.createElement("span");
  const selectedCount = selectedCustomSourcePayload("cdn").count;
  summary.textContent = `已选择 ${selectedCount} 项`;
  summary.dataset.customSelectionSummary = "true";
  const addButton = document.createElement("button");
  addButton.type = "button";
  addButton.className = "custom-library-source-add custom-library-source-add-icon";
  addButton.dataset.openCustomSourceDialog = "true";
  addButton.setAttribute("aria-label", "添加自定义来源");
  addButton.title = "添加自定义来源";
  addButton.innerHTML = '<svg viewBox="0 0 24 24" aria-hidden="true" focusable="false"><path d="M12 5v14M5 12h14"/></svg>';
  addButton.addEventListener("click", event => {
    event.preventDefault();
    event.stopPropagation();
    openCustomSourceDialog();
  });
  const footerActions = createCustomSourceFooterActions("cdn", addButton);
  footer.append(summary, footerActions);
  libraryOptionList.appendChild(footer);
  updateSelectedCustomSourceActions(libraryOptionList, "cdn");
}

function updateCustomSelectionSummary(): void {
  const summary = libraryOptionList.querySelector<HTMLElement>("[data-custom-selection-summary]");
  if (summary) summary.textContent = `已选择 ${selectedCustomSourcePayload("cdn").count} 项`;
  updateSelectedCustomSourceActions(libraryOptionList, "cdn");
}

function syncCustomSourceDialogMode(): void {
  updateManualIPCount();
  const editingManual = customSourceDialogMode === "edit-manual";
  const editingURL = customSourceDialogMode === "edit-url";
  customSourceDialog.classList.toggle("is-editing", editingManual || editingURL);
  const title = byId<HTMLElement>("customSourceDialogTitle");
  title.textContent = t(editingManual ? "编辑手动 IP 列表" : editingURL ? "编辑订阅链接" : "添加自定义来源");
  const description = customSourceDialog.querySelector<HTMLElement>(".custom-source-dialog-heading p");
  if (description) description.textContent = t(editingManual
    ? "修改当前列表中的 IP；保存只影响这个列表。"
    : editingURL
      ? "更新后会同步应用到当前自定义来源。"
      : "三个检测页共用此来源库。");

  const tabVisibility: Record<CustomSourceDialogTab, boolean> = {
    manual: !editingURL,
    file: customSourceDialogMode === "add",
    url: !editingManual,
  };
  const tabsContainer = customSourceDialog.querySelector<HTMLElement>(".custom-source-dialog-tabs");
  const visibleTabCount = Object.values(tabVisibility).filter(Boolean).length;
  if (tabsContainer) tabsContainer.hidden = visibleTabCount === 1;
  for (const button of Array.from(customSourceDialog.querySelectorAll<HTMLButtonElement>("[data-custom-source-tab]"))) {
    const tab = button.dataset.customSourceTab as CustomSourceDialogTab;
    button.hidden = !tabVisibility[tab];
  }
  for (const panel of Array.from(customSourceDialog.querySelectorAll<HTMLElement>("[data-custom-source-panel]"))) {
    const tab = panel.dataset.customSourcePanel as CustomSourceDialogTab;
    if (!tabVisibility[tab]) panel.hidden = true;
  }

  const manualHeading = customSourceDialog.querySelector<HTMLElement>("#customSourcePanelManual .custom-source-pane-heading strong");
  const manualHint = customSourceDialog.querySelector<HTMLElement>("#customSourcePanelManual .custom-source-pane-heading span");
  if (manualHeading) manualHeading.textContent = t(editingManual ? "编辑 IP 候选" : "添加 IP 候选");
  if (manualHint) manualHint.textContent = t("支持 IP、IP:端口、IPv4/IPv6 CIDR 和 IPv4 通配符（x/*/+/?，按 0–255 展开）。");
  manualIPListChips.setAttribute("aria-label", t("选择列表"));
  addManualIPListButton.setAttribute("aria-label", t("新建列表"));
  addManualIPListButton.title = t("新建列表");
  renameManualIPListButton.setAttribute("aria-label", t("重命名所选列表"));
  renameManualIPListButton.title = t("重命名所选列表");
  manualIPListNameInput.placeholder = t("列表名称");
  manualIPListNameInput.setAttribute("aria-label", t("列表名称"));
  saveManualIPListNameButton.textContent = t("保存");
  cancelManualIPListNameButton.textContent = t("取消");
  byId<HTMLButtonElement>("applyManualIPSelection").textContent = t(editingManual ? "保存" : "添加");

  manualIPListPicker.hidden = editingManual;
  if (!editingManual) refreshManualIPListPicker(manualIPListSelectedTarget || "__manual_ip__");
  else closeManualIPListNameEditor();

  const urlHeading = byId<HTMLElement>("customSourceURLHeading");
  const urlHint = byId<HTMLElement>("customSourceURLHint");
  if (urlHeading) urlHeading.textContent = t(editingURL ? "编辑订阅链接" : "批量添加链接");
  if (urlHint) urlHint.textContent = t(editingURL ? "修改链接地址后保存；原有勾选状态会保留。" : "每行一个，也支持空格、逗号或分号分隔。");
  byId<HTMLButtonElement>("applyManualIPSelection").textContent = t(editingManual ? "保存" : "添加");
  byId<HTMLButtonElement>("addCustomSourceURL").textContent = t(editingURL ? "保存" : "添加");
  byId<HTMLButtonElement>("addCustomSourceFilePaths").textContent = t("添加");

  byId<HTMLButtonElement>("customSourceTabManual").disabled = editingURL;
  byId<HTMLButtonElement>("customSourceTabFile").disabled = editingManual || editingURL;
  byId<HTMLButtonElement>("customSourceTabURL").disabled = editingManual;
}

function openManualIPListForEdit(sourceID: string): void {
  const source = customInputSources.find(item => item.id === sourceID && item.kind === "manual");
  if (!source) return;
  customSourceDialogSession += 1;
  customSourceDialogReturnFocus = document.activeElement instanceof HTMLElement ? document.activeElement : null;
  customSourceDialogMode = "edit-manual";
  editingCustomSourceID = null;
  editingManualSourceID = sourceID;
  // The textarea is the legacy/default list field. Keep its value as the
  // rollback baseline while editing a named list so it is never persisted as
  // the default list by accident.
  customSourceManualBaseline = byId<HTMLTextAreaElement>("directIP").value;
  customSourceURLBaseline = customSourceURLInput.value;
  byId<HTMLTextAreaElement>("directIP").value = source.source;
  customSourceURLInput.value = "";
  manualIPListNameInput.value = source.name || "";
  manualIPListSelectedTarget = sourceID;
  customSourceDialog.hidden = false;
  syncCustomSourceDialogMode();
  setCustomSourceDialogTab("manual", false);
  syncCustomSourceVisualViewport();
  window.setTimeout(() => {
    const input = byId<HTMLTextAreaElement>("directIP");
    input.focus();
    input.scrollIntoView({ block: "nearest" });
    syncCustomSourceVisualViewport();
  }, 0);
}

function openCustomSourceURLForEdit(sourceID: string): void {
  const source = customInputSources.find(item => item.id === sourceID && item.kind === "url");
  if (!source) return;
  customSourceDialogSession += 1;
  customSourceDialogReturnFocus = document.activeElement instanceof HTMLElement ? document.activeElement : null;
  customSourceDialogMode = "edit-url";
  editingCustomSourceID = sourceID;
  editingManualSourceID = null;
  customSourceManualBaseline = byId<HTMLTextAreaElement>("directIP").value;
  customSourceURLBaseline = customSourceURLInput.value;
  customSourceDialog.hidden = false;
  customSourceURLInput.value = customInputSourceDetails(source);
  syncCustomSourceDialogMode();
  setCustomSourceDialogTab("url", false);
  syncCustomSourceVisualViewport();
  window.setTimeout(() => {
    customSourceURLInput.focus();
    syncCustomSourceVisualViewport();
  }, 0);
}

function setCustomSourceDialogTab(tab: CustomSourceDialogTab, focus = false): void {
  if (customSourceDialogMode === "edit-url" && tab !== "url") tab = "url";
  if (customSourceDialogMode === "edit-manual" && tab !== "manual") tab = "manual";
  activeCustomSourceDialogTab = tab;
  for (const button of Array.from(customSourceDialog.querySelectorAll<HTMLButtonElement>("[data-custom-source-tab]"))) {
    const active = button.dataset.customSourceTab === tab;
    button.classList.toggle("active", active);
    button.setAttribute("aria-selected", active ? "true" : "false");
    button.tabIndex = active ? 0 : -1;
  }
  for (const panel of Array.from(customSourceDialog.querySelectorAll<HTMLElement>("[data-custom-source-panel]"))) {
    panel.hidden = panel.dataset.customSourcePanel !== tab;
  }
  if (focus) {
    const target = tab === "manual" ? byId<HTMLTextAreaElement>("directIP")
      : tab === "url" ? customSourceURLInput : byId<HTMLButtonElement>("chooseCustomSourceFile");
    window.setTimeout(() => target.focus(), 0);
  }
}

// Keep the sheet inside the actually visible viewport when a mobile keyboard opens.
// Use Wails' native keyboard-inset event as the reliable visibility signal, and
// visualViewport for geometry. A fixed baseline is important on Android devices
// using adjustResize: innerHeight and visualViewport.height may shrink together,
// which made the old comparison incorrectly conclude that the keyboard was closed.
let customSourceNativeKeyboardVisible: boolean | null = null;
let customSourceViewportBaselineHeight = Math.max(
  window.innerHeight || 0,
  document.documentElement.clientHeight || 0,
  window.visualViewport?.height || 0,
);
let customSourceViewportSyncFrame = 0;

function syncCustomSourceVisualViewport(): void {
  const viewport = window.visualViewport;
  const viewportHeight = Math.round(viewport?.height || window.innerHeight || document.documentElement.clientHeight || customSourceViewportBaselineHeight);
  const viewportTop = Math.max(0, Math.round(viewport?.offsetTop || 0));
  const baselineHeight = Math.max(customSourceViewportBaselineHeight, 1);
  const viewportSuggestsKeyboard = viewportHeight < baselineHeight - 120 && viewportHeight < baselineHeight * 0.82;
  const keyboardOpen = customSourceNativeKeyboardVisible === true || viewportSuggestsKeyboard;

  // Refresh the baseline only after the keyboard has fully closed. Never replace
  // it with the already-shrunken height during an IME animation.
  if (!keyboardOpen && customSourceNativeKeyboardVisible !== true && viewportHeight > customSourceViewportBaselineHeight - 80) {
    customSourceViewportBaselineHeight = Math.max(customSourceViewportBaselineHeight, viewportHeight);
  }

  customSourceDialog.classList.toggle("keyboard-open", keyboardOpen);
  customSourceDialog.style.top = `${keyboardOpen ? viewportTop : 0}px`;
  customSourceDialog.style.height = `${Math.max(1, viewportHeight)}px`;

  if (keyboardOpen && !customSourceDialog.hidden && !customSourceViewportSyncFrame) {
    customSourceViewportSyncFrame = window.requestAnimationFrame(() => {
      customSourceViewportSyncFrame = 0;
      const panel = customSourceDialog.querySelector<HTMLElement>(".custom-source-dialog-panel");
      const focused = document.activeElement;
      if (panel && focused instanceof HTMLElement && panel.contains(focused)) {
        focused.scrollIntoView({ block: "nearest" });
      }
    });
  }
}
window.addEventListener("resize", syncCustomSourceVisualViewport, { passive: true });
window.addEventListener("orientationchange", () => {
  if (customSourceNativeKeyboardVisible !== true) {
    customSourceViewportBaselineHeight = Math.max(window.innerHeight || 0, document.documentElement.clientHeight || 0, window.visualViewport?.height || 0);
  }
  syncCustomSourceVisualViewport();
}, { passive: true });
window.visualViewport?.addEventListener("resize", syncCustomSourceVisualViewport, { passive: true });
window.visualViewport?.addEventListener("scroll", syncCustomSourceVisualViewport, { passive: true });

function openCustomSourceDialog(mode: "add" | "edit-manual" = "add", sourceID = "__manual_ip__"): void {
  customSourceDialogSession += 1;
  customSourceDialogReturnFocus = document.activeElement instanceof HTMLElement ? document.activeElement : null;
  customSourceDialogMode = mode;
  editingCustomSourceID = null;
  editingManualSourceID = mode === "edit-manual" ? sourceID : null;
  const existingManual = mode === "edit-manual" ? customInputSources.find(item => item.id === sourceID && item.kind === "manual") : undefined;
  customSourceManualBaseline = byId<HTMLTextAreaElement>("directIP").value;
  customSourceURLBaseline = customSourceURLInput.value;
  if (mode === "add") {
    // A new entry is a draft; existing lists remain untouched until commit.
    byId<HTMLTextAreaElement>("directIP").value = "";
    customSourceURLInput.value = "";
    byId<HTMLTextAreaElement>("customSourceFilePathInput").value = "";
    manualIPListSelectedTarget = "__manual_ip__";
    manualIPListNameInput.value = "";
    closeManualIPListNameEditor();
  } else {
    byId<HTMLTextAreaElement>("directIP").value = existingManual?.source || "";
    manualIPListNameInput.value = existingManual?.name || "";
    customSourceURLInput.value = "";
  }
  customSourceDialog.hidden = false;
  syncCustomSourceDialogMode();
  setCustomSourceDialogTab("manual", false);
  syncCustomSourceVisualViewport();
  window.setTimeout(() => {
    const input = byId<HTMLTextAreaElement>("directIP");
    input.focus();
    input.scrollIntoView({ block: "nearest" });
    syncCustomSourceVisualViewport();
  }, 0);
  if (mode === "add") void refreshCustomSourceFileStatuses(true);
}

function closeCustomSourceDialog(committed = false): void {
  const manualInput = byId<HTMLTextAreaElement>("directIP");
  const previousManualValue = manualInput.value;
  if (!committed) {
    if (customSourceDialogMode === "add" || customSourceDialogMode === "edit-manual") {
      manualInput.value = customSourceManualBaseline;
    }
    customSourceURLInput.value = customSourceURLBaseline;
  }
  customSourceDialogSession += 1;
  customSourceDialog.hidden = true;
  customSourceDialogMode = "add";
  editingCustomSourceID = null;
  editingManualSourceID = null;
  syncCustomSourceDialogMode();
  if (!committed && previousManualValue !== manualInput.value) {
    manualInput.dispatchEvent(new Event("input", { bubbles: true }));
  }
  const returnTarget = customSourceDialogReturnFocus?.isConnected ? customSourceDialogReturnFocus : libraryPickerTrigger;
  returnTarget?.focus();
  customSourceDialogReturnFocus = null;
  syncCustomSourceVisualViewport();
}

byId<HTMLButtonElement>("chooseFile").addEventListener("click", () => openCustomSourceDialog());
byId<HTMLButtonElement>("closeCustomSourceDialog").addEventListener("click", () => closeCustomSourceDialog());
customSourceDialog.querySelectorAll<HTMLButtonElement>("[data-custom-source-tab]").forEach(button => {
  button.addEventListener("click", () => {
    const tab = button.dataset.customSourceTab as CustomSourceDialogTab | undefined;
    if (tab === "manual" || tab === "file" || tab === "url") setCustomSourceDialogTab(tab, false);
  });
  button.addEventListener("keydown", event => {
    if (event.key !== "ArrowLeft" && event.key !== "ArrowRight") return;
    event.preventDefault();
    const tabs: CustomSourceDialogTab[] = customSourceDialogMode === "edit-url" ? ["url"]
      : customSourceDialogMode === "edit-manual" ? ["manual"] : ["manual", "file", "url"];
    const direction = event.key === "ArrowRight" ? 1 : -1;
    const current = tabs.indexOf(activeCustomSourceDialogTab);
    const next = tabs[(current + direction + tabs.length) % tabs.length];
    setCustomSourceDialogTab(next, false);
    customSourceDialog.querySelector<HTMLButtonElement>(`[data-custom-source-tab="${next}"]`)?.focus();
  });
});
manualIPListChips.addEventListener("click", event => {
  const target = event.target instanceof HTMLElement ? event.target.closest<HTMLButtonElement>("[data-manual-list-select]") : null;
  if (!target) return;
  const id = target.dataset.manualListSelect;
  if (!id) return;
  manualIPListSelectedTarget = id;
  if (id !== "__new_manual_list__") manualIPListNameInput.value = "";
  closeManualIPListNameEditor();
});
addManualIPListButton.addEventListener("click", () => openManualIPListNameEditor("create"));
renameManualIPListButton.addEventListener("click", () => {
  openManualIPListNameEditor(manualIPListSelectedTarget === "__new_manual_list__" ? "create" : "rename");
});
saveManualIPListNameButton.addEventListener("click", saveManualIPListName);
cancelManualIPListNameButton.addEventListener("click", () => {
  if (manualIPListEditorMode === "create") {
    const previousExists = manualIPListPreviousTarget === "__manual_ip__"
      || manualIPListPreviousTarget === "__new_manual_list__"
      || manualIPLists().some(item => item.id === manualIPListPreviousTarget);
    manualIPListSelectedTarget = previousExists ? manualIPListPreviousTarget : "__manual_ip__";
    manualIPListNameInput.value = manualIPListSelectedTarget === "__new_manual_list__" ? manualIPListDraftOriginalName : "";
  } else {
    manualIPListNameInput.value = "";
  }
  closeManualIPListNameEditor();
});
manualIPListNameInput.addEventListener("keydown", event => {
  if (event.key === "Enter") {
    event.preventDefault();
    saveManualIPListName();
  } else if (event.key === "Escape") {
    event.preventDefault();
    cancelManualIPListNameButton.click();
  }
});

function parseCustomSourceURLInput(rawInput: string): { urls: string[]; invalid: string[] } {
  const value = rawInput.trim();
  if (!value) return { urls: [], invalid: [] };

  const urls: string[] = [];
  const invalid: string[] = [];
  const markdownLinks = Array.from(value.matchAll(/!?\[[^\]]*\]\(([^)]+)\)/g), match => match[1].trim());
  const inputWithoutMarkdownLinks = value.replace(/!?\[[^\]]*\]\([^)]+\)/g, "\n");
  const urlPattern = /(?:https?:\/\/|\/\/|www\.)[^\s<>"'`;，,；|]+|(?:\d{1,3}\.){3}\d{1,3}(?::\d+)?(?:[/?#][^\s<>"'`;，,；|]*)?|\[[0-9a-f:]+\](?::\d+)?(?:[/?#][^\s<>"'`;，,；|]*)?|(?:[a-z0-9-]+\.)+[a-z]{2,}(?::\d+)?(?:[/?#][^\s<>"'`;，,；|]*)?/gi;
  const extracted = [...markdownLinks];
  for (const match of inputWithoutMarkdownLinks.matchAll(urlPattern)) extracted.push(match[0]);
  const rawEntries = extracted.length
    ? extracted
    : value.split(/[\r\n,，;；\s]+/).filter(Boolean);

  for (const rawEntry of rawEntries) {
    const entry = rawEntry.trim().replace(/^[\s>*•-]+/, "").replace(/[\s,，;；。]+$/, "");
    if (!entry) continue;
    const normalized = normalizeCustomHTTPURL(entry);
    if (normalized) urls.push(normalized); else invalid.push(entry);
  }
  return { urls: Array.from(new Set(urls)), invalid };
}



type PendingCustomSourceInputs = {
  manualText: string;
  manualCandidates: string[];
  urls: string[];
  invalidURLs: string[];
  filePaths: string[];
};

function collectPendingCustomSourceInputs(manualInput: string, urlInput: string, extraFilePaths: string[] = []): PendingCustomSourceInputs {
  const parsedURLs = parseCustomSourceURLInput(urlInput);
  return {
    manualText: manualInput.trim(),
    manualCandidates: parseManualCandidateInput(manualInput),
    urls: parsedURLs.urls,
    invalidURLs: parsedURLs.invalid,
    filePaths: extraFilePaths.map(path => path.trim()).filter(Boolean),
  };
}

/**
 * All add actions share one commit path. A tab only controls which input panel
 * is visible; it must not limit which populated input fields are committed.
 */
function addPendingCustomSourceInputs(extraFilePaths: string[] = []): boolean {
  const isManualEdit = customSourceDialogMode === "edit-manual";
  const isAddMode = customSourceDialogMode === "add";
  const pending = collectPendingCustomSourceInputs(
    byId<HTMLTextAreaElement>("directIP").value,
    customSourceURLInput.value,
    extraFilePaths,
  );
  const manualCandidates = pending.manualCandidates;
  const parsedURLs = { urls: pending.urls, invalid: pending.invalidURLs };
  const filePaths = pending.filePaths;
  const sourceInputs = [...parsedURLs.urls, ...filePaths];

  if (!manualCandidates.length && !sourceInputs.length) {
    if (pending.manualText) {
      addToast("请先输入有效 IP、IP:端口、CIDR 或 IPv4 通配符。", "warning");
      byId<HTMLTextAreaElement>("directIP").focus();
    } else if (parsedURLs.invalid.length) {
      addToast(`有 ${parsedURLs.invalid.length} 个链接无法识别，请检查后重试。`, "warning");
      customSourceURLInput.focus();
    } else if (isManualEdit && editingManualSourceID) {
      // Saving an empty edited list is an explicit clear operation for only
      // this list; other named lists and files/URLs remain untouched.
      customInputSources = customInputSources.filter(item => item.id !== editingManualSourceID);
      selectedCustomSourceIDs = selectedCustomSourceIDs.filter(id => id !== editingManualSourceID);
      selectedProxyIPCustomSourceIDs = selectedProxyIPCustomSourceIDs.filter(id => id !== editingManualSourceID);
      if (editingManualSourceID === "__manual_ip__") {
        byId<HTMLTextAreaElement>("directIP").value = "";
        manualIPSelected = false;
      } else {
        byId<HTMLTextAreaElement>("directIP").value = customSourceManualBaseline;
      }
      refreshCustomSourceViews();
      renderProxyIPLibraryFilters();
      renderProxyIPLibraryOptions();
      addToast("手动 IP 列表已清空。", "success");
      closeCustomSourceDialog(true);
      return true;
    } else {
      addToast("请至少填写手动 IP、HTTP(S) 链接或选择本地文件。", "warning");
      (activeCustomSourceDialogTab === "url" ? customSourceURLInput : byId<HTMLTextAreaElement>("directIP")).focus();
    }
    return false;
  }

  let manualListID: string | null = null;
  let manualListName = "";
  let newlyAddedManualCount = 0;
  if (isManualEdit) {
    const source = customInputSources.find(item => item.id === editingManualSourceID && item.kind === "manual");
    if (source && manualCandidates.length) {
      source.source = manualCandidates.join("\n");
      manualListID = source.id;
      manualListName = source.name || "";
      newlyAddedManualCount = manualCandidates.length;
      if (source.id === "__manual_ip__") {
        byId<HTMLTextAreaElement>("directIP").value = source.source;
      } else {
        byId<HTMLTextAreaElement>("directIP").value = customSourceManualBaseline;
      }
    }
  } else if (manualCandidates.length && isAddMode) {
    const target = manualIPListSelectedTarget || "__manual_ip__";
    let existing: CustomInputSource | undefined;
    if (target === "__new_manual_list__") {
      manualListName = manualIPListNameInput.value.trim().slice(0, 48);
      if (!manualListName) {
        addToast("请填写新列表名称。", "warning");
        manualIPListNameInput.focus();
        return false;
      }
      existing = manualIPLists().find(item => (item.name || "").toLocaleLowerCase() === manualListName.toLocaleLowerCase());
      if (existing) manualListName = existing.name || manualListName;
      manualListID = existing?.id || manualIPListID(manualListName);
    } else {
      manualListID = target;
      existing = manualIPLists().find(item => item.id === target);
      manualListName = existing?.name || "";
      if (target !== "__manual_ip__" && !existing) {
        addToast("所选手动 IP 列表不存在，请重新选择。", "warning");
        refreshManualIPListPicker("__manual_ip__");
        return false;
      }
    }
    const previousCandidates = existing ? parseManualCandidateInput(existing.source) : [];
    const combined = mergeCandidateInputs(previousCandidates, manualCandidates);
    newlyAddedManualCount = Math.max(0, combined.length - previousCandidates.length);
    const list: CustomInputSource = {
      id: manualListID,
      source: combined.join("\n"),
      kind: "manual",
      name: manualListName,
    };
    if (existing) {
      const index = customInputSources.findIndex(item => item.id === existing!.id);
      if (index >= 0) customInputSources[index] = list;
    } else {
      customInputSources.push(list);
    }
    if (manualListID === "__manual_ip__") {
      byId<HTMLTextAreaElement>("directIP").value = combined.join("\n");
      manualIPSelected = true;
    } else {
      // Named lists are stored in customSources; directIP remains the legacy
      // compatibility field for the default list only.
      byId<HTMLTextAreaElement>("directIP").value = customSourceManualBaseline;
    }
    // Adding to a manual list selects that target list exclusively among
    // manual lists for the current mode. Other lists are retained and can be
    // reselected later; existing file/URL selections are left untouched.
    const manualListIDs = new Set(manualIPLists().map(item => item.id));
    if (taskMode === "cdn") {
      selectedCustomSourceIDs = selectedCustomSourceIDs.filter(id => !manualListIDs.has(id));
      manualIPSelected = manualListID === "__manual_ip__";
      if (manualListID !== "__manual_ip__") selectedCustomSourceIDs.push(manualListID);
    } else {
      selectedProxyIPCustomSourceIDs = selectedProxyIPCustomSourceIDs.filter(id => !manualListIDs.has(id));
      selectedProxyIPCustomSourceIDs.push(manualListID);
      proxyIPUseOptimizedCandidates = false;
      mihomoUseOptimizedCandidates = false;
      mihomoUsePreviousProxyIPCandidates = false;
      activeProxyIPTag = "__custom__";
    }
  }

  const addedSourceCount = sourceInputs.length ? addCustomInputSources(sourceInputs, false) : 0;
  for (const path of filePaths) {
    const normalized = normalizeCustomInputSource(path);
    if (normalized?.kind === "file") customSourceFileStatus[normalized.id] = true;
  }
  if (filePaths.length) {
    renderCDNLibraryOptions();
    renderProxyIPLibraryOptions();
  }
  if (manualListID && !isManualEdit) {
    if (taskMode === "cdn") switchToCustomCategory();
    else {
      proxyipLibrarySearchInput.value = "";
      proxyipCustomSearchInput.value = "";
      setProxyIPCustomPickerOpen(false);
      updateProxyIPCandidatePresetButtons();
      renderProxyIPLibraryFilters();
      renderProxyIPLibraryOptions();
    }
  }
  if (manualListID && !isManualEdit) {
    manualIPListNameInput.value = "";
    refreshManualIPListPicker(manualListID);
  }
  if (isManualEdit && manualListID) {
    if (manualListID === "__manual_ip__") syncLegacyDefaultManualSource();
    refreshCustomSourceViews();
    renderProxyIPLibraryOptions();
  } else if (!manualListID && !isManualEdit) {
    // A file-only or URL-only add must not clear the legacy default IP list.
    byId<HTMLTextAreaElement>("directIP").value = customSourceManualBaseline;
  }

  const summary: string[] = [];
  if (newlyAddedManualCount && manualListID) {
    const targetLabel = manualListName || t("默认列表");
    summary.push(`手动 IP ${newlyAddedManualCount} 个 → ${targetLabel}`);
  }
  if (addedSourceCount) summary.push(`链接/文件 ${addedSourceCount} 项`);
  if (parsedURLs.invalid.length) {
    addToast(`已加入${summary.length ? `：${summary.join("，")}；` : ""}另有 ${parsedURLs.invalid.length} 个无效链接已跳过。`, "warning");
  } else if (isManualEdit) {
    addToast(`手动 IP 列表已更新，共 ${manualCandidates.length} 条地址规则。`, "success");
  } else if (!summary.length) {
    addToast("没有新增内容，原有来源保持不变。", "warning");
  } else {
    addToast(`已加入当前模式：${summary.join("，")}。`, "success");
  }

  scheduleSettingsSave();
  customSourceURLInput.value = "";
  closeCustomSourceDialog(true);
  return true;
}

byId<HTMLButtonElement>("applyManualIPSelection").addEventListener("click", () => {
  addPendingCustomSourceInputs();
});
customSourceDialog.addEventListener("click", event => {
  if ((event.target as HTMLElement | null)?.hasAttribute("data-close-custom-source")) closeCustomSourceDialog();
});
byId<HTMLButtonElement>("addCustomSourceFilePaths").addEventListener("click", () => {
  const paths = byId<HTMLTextAreaElement>("customSourceFilePathInput").value
    .split(/[\r\n]+/).map(value => value.trim()).filter(Boolean);
  if (!paths.length) {
    addToast("请先粘贴本机文件路径，或使用选择文件按钮。", "warning");
    return;
  }
  const added = addPendingCustomSourceInputs(paths);
  if (added) byId<HTMLTextAreaElement>("customSourceFilePathInput").value = "";
});
byId<HTMLButtonElement>("chooseCustomSourceFile").addEventListener("click", async () => {
  try {
    const path = await ScanService.ChooseInputFile() as string;
    if (path) {
      const added = addPendingCustomSourceInputs([path]);
      if (added) addLog(`已将本地 IP 文件及其他已填写来源一并加入当前模式：${path}`);
    }
  } catch (error) {
    addLog(`打开文件选择器失败：${String(error)}`);
  }
});
byId<HTMLButtonElement>("addCustomSourceURL").addEventListener("click", () => {
  const rawInput = customSourceURLInput.value.trim();
  if (editingCustomSourceID) {
    const normalizedURL = normalizeCustomHTTPURL(rawInput);
    if (!normalizedURL) {
      addToast(t("请输入有效的 HTTP(S) 链接。"), "warning");
      customSourceURLInput.focus();
      return;
    }
    const replacement = normalizeCustomInputSource(normalizedURL);
    if (!replacement || replacement.kind !== "url") {
      addToast(t("请输入有效的 HTTP(S) 链接。"), "warning");
      return;
    }
    const updated = replaceCustomInputSource(editingCustomSourceID, replacement);
    addToast(updated ? t("订阅链接已更新。") : t("该链接已存在，已合并重复来源。"), updated ? "success" : "warning");
    customSourceURLInput.value = "";
    closeCustomSourceDialog(true);
    return;
  }
  addPendingCustomSourceInputs();
});


// Compact icon + label; text-only fallback is not needed because the SVG is inline.

const value = (id: string) => byId<HTMLInputElement>(id).value;
const setValue = (id: string, v: string | number) => { byId<HTMLInputElement>(id).value = String(v); };
const checked = (id: string) => byId<HTMLInputElement>(id).checked;

let selectedCustomHTTPSPorts: number[] = [];
const cloudflareHTTPPortSet = new Set([80, 8080, 8880, 2052, 2082, 2086, 2095]);
const cloudflareHTTPSPortSet = new Set([443, 2053, 2083, 2087, 2096, 8443]);
const selectedDefaultPorts = () => Array.from(new Set([
  ...Array.from(document.querySelectorAll<HTMLInputElement>("[data-default-port]:checked"))
    .map(input => Number(input.dataset.defaultPort))
    .filter(port => Number.isInteger(port) && port >= 1 && port <= 65535),
  ...selectedCustomHTTPSPorts,
]));

function renderCustomHTTPSPortChips() {
  const container = byId<HTMLElement>("customHTTPSPortChips");
  clearChildren(container);
  for (const port of selectedCustomHTTPSPorts) {
    const chip = document.createElement("span");
    chip.className = "custom-https-port-chip";
    const label = document.createElement("span");
    label.textContent = String(port);
    const remove = document.createElement("button");
    remove.type = "button";
    remove.className = "custom-https-port-remove";
    remove.textContent = "×";
    remove.title = `移除 HTTPS 端口 ${port}`;
    remove.setAttribute("aria-label", `移除自定义 HTTPS 端口 ${port}`);
    remove.addEventListener("click", () => {
      selectedCustomHTTPSPorts = selectedCustomHTTPSPorts.filter(item => item !== port);
      renderCustomHTTPSPortChips();
      scheduleSettingsSave();
    });
    chip.append(label, remove);
    container.appendChild(chip);
  }
  container.hidden = selectedCustomHTTPSPorts.length === 0;
}

function addCustomHTTPSPortsFromInput() {
  const input = byId<HTMLInputElement>("customHttpsPortsInput");
  const tokens = input.value.trim().split(/[\s,，;；]+/).filter(Boolean);
  if (!tokens.length) {
    addToast("请输入一个或多个 HTTPS 端口", "warning");
    input.focus();
    return;
  }
  const invalid: string[] = [];
  let added = 0;
  for (const token of tokens) {
    if (!/^\d+$/.test(token)) {
      invalid.push(token);
      continue;
    }
    const port = Number(token);
    if (!Number.isSafeInteger(port) || port < 1 || port > 65535) {
      invalid.push(token);
      continue;
    }
    if (cloudflareHTTPPortSet.has(port) || cloudflareHTTPSPortSet.has(port)) {
      // Official Cloudflare ports already have dedicated preset chips. If a
      // user types one here, select its preset rather than duplicating it as
      // a custom port.
      const preset = document.querySelector<HTMLInputElement>(`[data-default-port="${port}"]`);
      if (preset && !preset.checked) {
        preset.checked = true;
        added++;
      }
      continue;
    }
    if (!selectedCustomHTTPSPorts.includes(port)) {
      selectedCustomHTTPSPorts.push(port);
      added++;
    }
  }
  selectedCustomHTTPSPorts.sort((a, b) => a - b);
  renderCustomHTTPSPortChips();
  if (added > 0) {
    input.value = "";
    scheduleSettingsSave();
  }
  if (invalid.length) addToast(`已添加 ${added} 个端口；已忽略无效端口：${invalid.join("、")}`, "warning");
  else if (added > 0) addToast(`已添加 ${added} 个端口`, "success");
  else addToast("这些端口已存在，无需重复添加", "warning");
}

byId<HTMLButtonElement>("addCustomHTTPSPorts").addEventListener("click", addCustomHTTPSPortsFromInput);
byId<HTMLInputElement>("customHttpsPortsInput").addEventListener("keydown", event => {
  if (event.key === "Enter") {
    event.preventDefault();
    addCustomHTTPSPortsFromInput();
  }
});
const firstSelectedDefaultPort = () => {
  const ports = selectedDefaultPorts();
  const httpsPort = ports.find(port => [443, 2053, 2083, 2087, 2096, 8443].includes(port));
  return httpsPort || ports[0] || 443;
};

for (const input of Array.from(document.querySelectorAll<HTMLInputElement>("[data-default-port]"))) {
  input.addEventListener("change", () => {
    if (selectedDefaultPorts().length === 0) {
      input.checked = true;
      addToast("至少保留一个默认端口", "warning");
    }
    scheduleSettingsSave();
  });
}

const mihomoSpeedPreset = byId<HTMLSelectElement>("mihomoSpeedTestPreset");
const mihomoSpeedURLInput = byId<HTMLInputElement>("mihomoSpeedTestURL");

function syncCDNTestOptionsUI() {
  const enabled = checked("downloadTestEnabled");
  const controls = ["speedTestThreads", "speedLimit", "requestNum", "speedTestRounds", "multipleNum", "speedTestURL", "downloadTestAll"];
  for (const id of controls) byId<HTMLInputElement>(id).disabled = running || !enabled;
  const routeDetectionEnabled = checked("premiumRouteTraceEnabled")
    || checked("proxyIPPremiumRouteTraceEnabled")
    || checked("mihomoPremiumRouteTraceEnabled");
  byId<HTMLInputElement>("premiumRouteConcurrency").disabled = running || !routeDetectionEnabled;
  byId<HTMLInputElement>("ipInfoConcurrency").disabled = running;
  for (const id of proxyIPLocalConcurrencyInputIDs) byId<HTMLInputElement>(id).disabled = running;
  byId<HTMLInputElement>("downloadTestEnabled").disabled = running;
  byId<HTMLInputElement>("availableTargets").disabled = running;
}

byId<HTMLInputElement>("downloadTestEnabled").addEventListener("change", () => {
  markManualScanPresetOverride("downloadTestEnabled");
  if (!checked("downloadTestEnabled")) byId<HTMLInputElement>("downloadTestAll").checked = false;
  syncCDNTestOptionsUI();
  scheduleSettingsSave();
});
byId<HTMLInputElement>("downloadTestAll").addEventListener("change", () => {
  syncCDNTestOptionsUI();
  scheduleSettingsSave();
});
for (const id of proxyIPLocalConcurrencyInputIDs) {
  const input = byId<HTMLInputElement>(id);
  input.addEventListener("change", () => {
    input.value = String(normalizeProxyIPLocalConcurrency(input.value));
    scheduleSettingsSave();
  });
}
byId<HTMLInputElement>("premiumRouteTraceEnabled").addEventListener("change", () => { syncCDNTestOptionsUI(); scheduleSettingsSave(); });
for (const id of ["proxyIPPremiumRouteTraceEnabled", "mihomoPremiumRouteTraceEnabled"]) {
  byId<HTMLInputElement>(id).addEventListener("change", syncCDNTestOptionsUI);
}
byId<HTMLInputElement>("useIPv6").addEventListener("change", () => {
  if (!officialIPv6CIDRSelected()) {
    useIPv6Preference = checked("useIPv6");
    useIPv6PreferenceExplicit = true;
    try { window.localStorage.setItem(useIPv6ExplicitStorageKey, "true"); } catch { /* ignore unavailable storage */ }
  }
  syncCDNIPv6OptionUI();
  scheduleSettingsSave();
});

function syncMihomoSpeedTargetUI() {
  const speedEnabled = checked("mihomoSpeedTest");
  const customURL = mihomoSpeedPreset.value === "custom";
  const speedToggle = byId<HTMLInputElement>("mihomoSpeedTest");
  speedToggle.setAttribute("aria-expanded", String(speedEnabled));
  byId<HTMLElement>("mihomoSpeedSettings").hidden = !speedEnabled;
  byId<HTMLElement>("mihomoSpeedCustomField").hidden = !customURL;
  byId<HTMLInputElement>("mihomoSpeedConcurrency").disabled = running || !speedEnabled;
  byId<HTMLInputElement>("mihomoSpeedTimeoutMs").disabled = running || !speedEnabled;
  byId<HTMLInputElement>("mihomoSpeedMaxBytesMB").disabled = running || !speedEnabled;
  byId<HTMLInputElement>("mihomoLivenessTimeoutMs").disabled = running;
  mihomoSpeedPreset.disabled = running || !speedEnabled;
  mihomoSpeedURLInput.disabled = running || !speedEnabled || !customURL;
}

function syncMihomoSpeedPresetFromURL(raw: string) {
  let u = raw.trim() || defaultMihomoSpeedTestURL;
  try {
    const parsed = new URL(u);
    const host = parsed.hostname.toLowerCase();
    const path = parsed.pathname.toLowerCase().replace(/\/$/, "");
    if (legacyMihomoSpeedTestURLs.has(u) ||
        (host === "speed.cloudflare.com" && path.startsWith("/__down")) ||
        (host === "proof.ovh.net" && path === "/files/10mb.dat") ||
        host === "thinkbroadband.com" || host.endsWith(".thinkbroadband.com")) {
      // Migrate old built-in entries that are no longer suitable for automated tests.
      u = "random";
    }
  } catch { /* retain a custom value for backend validation */ }
  mihomoSpeedPreset.value = mihomoSpeedPresetValues.indexOf(u) >= 0 ? u : "custom";
  mihomoSpeedURLInput.value = u === "random" ? "" : u;
  syncMihomoSpeedTargetUI();
}

for (const id of ["mihomoLivenessTimeoutMs", "mihomoSpeedTimeoutMs", "mihomoSpeedMaxBytesMB"]) {
  byId<HTMLInputElement>(id).addEventListener("change", () => {
    const input = byId<HTMLInputElement>(id);
    const minValue = Number(input.min);
    const maxValue = Number(input.max);
    const fallback = id === "mihomoLivenessTimeoutMs" ? 6000 : id === "mihomoSpeedTimeoutMs" ? 10000 : 20;
    const parsed = Math.trunc(Number(input.value));
    input.value = String(Number.isFinite(parsed) ? Math.min(maxValue, Math.max(minValue, parsed)) : fallback);
    scheduleSettingsSave();
  });
}

byId<HTMLTextAreaElement>("mihomoServerFallbackCandidates").addEventListener("input", scheduleSettingsSave);

mihomoSpeedPreset.addEventListener("change", () => {
  if (mihomoSpeedPreset.value !== "custom") {
    mihomoSpeedURLInput.value = mihomoSpeedPreset.value;
  } else {
    if (mihomoSpeedPresetValues.indexOf(mihomoSpeedURLInput.value) >= 0) mihomoSpeedURLInput.value = "";
  }
  syncMihomoSpeedTargetUI();
  scheduleSettingsSave();
  if (mihomoSpeedPreset.value === "custom") mihomoSpeedURLInput.focus();
});
mihomoSpeedURLInput.addEventListener("input", () => {
  mihomoSpeedPreset.value = "custom";
  syncMihomoSpeedTargetUI();
  scheduleSettingsSave();
});
byId<HTMLInputElement>("mihomoSpeedTest").addEventListener("change", () => {
  syncMihomoSpeedTargetUI();
  scheduleSettingsSave();
});

function setActionButtonLabel(button: HTMLButtonElement, text: string) {
  const span = button.querySelector<HTMLElement>("span");
  if (span) span.textContent = text;
  else button.textContent = text;
  button.setAttribute("aria-label", text);
  button.title = text;
}

function getActionButtonLabel(button: HTMLButtonElement): string {
  const span = button.querySelector<HTMLElement>("span");
  return (span ? span.textContent : button.textContent) || "";
}

function isCompactWorkspace() {
  return isMobileRuntime && window.matchMedia("(max-width: 760px)").matches;
}

function updateModeToolbar() {
  document.querySelectorAll<HTMLButtonElement>(".task-mode-switch button").forEach(button => {
    const selected = button.dataset.mode === taskMode;
    const shortcut = button.dataset.mode === "proxyip" ? "Alt+2" : button.dataset.mode === "mihomo" ? "Alt+3" : "Alt+1";
    button.classList.toggle("active", selected);
    button.disabled = running;
    button.tabIndex = selected ? 0 : -1;
    button.setAttribute("aria-pressed", String(selected));
    button.setAttribute("aria-keyshortcuts", shortcut);
    const label = button.dataset.label || (button.textContent ? button.textContent.trim() : "") || "该模式";
    button.setAttribute("aria-label", label);
    button.title = running ? "检测期间不能切换模式" : `切换到${label} · ${shortcut}`;
  });
  byId<HTMLElement>("taskModeToolbar").dataset.mode = taskMode;
}

function setMobileTab(tab: "config" | "results", moveFocus = false) {
  workspaceGrid.dataset.mobileTab = tab;
  const selectedConfig = tab === "config";
  const compactView = isCompactWorkspace();
  document.querySelectorAll<HTMLButtonElement>("#mobileTabs [data-tab]").forEach(button => {
    const selected = button.dataset.tab === tab;
    button.classList.toggle("active", selected);
    button.setAttribute("aria-selected", String(selected));
    button.tabIndex = selected ? 0 : -1;
    if (selected && moveFocus) button.focus();
  });
  byId<HTMLElement>("configurationPanel").setAttribute("aria-hidden", String(compactView && !selectedConfig));
  byId<HTMLElement>("resultsWorkspace").setAttribute("aria-hidden", String(compactView && selectedConfig));
}

function focusMobileControl(id: string) {
  setMobileTab("config");
  const control = byId<HTMLElement>(id);
  const parentDetails = control.closest("details");
  if (parentDetails) parentDetails.open = true;
  window.requestAnimationFrame(() => {
    control.focus();
    try {
      control.scrollIntoView({ behavior: "smooth", block: "center" });
    } catch {
      control.scrollIntoView(false);
    }
  });
}

function firstInvalidCDNOption(): { id: string; label: string; reason: string } | null {
  const rules: Array<{ id: string; label: string; min: number; max?: number; integer?: boolean; exclusiveMin?: boolean }> = [
    { id: "maxThreads", label: "延迟并发", min: 1, integer: true },
    { id: "speedTestThreads", label: "测速并发", min: 1, integer: true },
    { id: "premiumRouteConcurrency", label: "线路检测并发", min: 1, max: 256, integer: true },
    { id: "ipInfoConcurrency", label: "运营商信息查询并发", min: 1, max: 64, integer: true },
    { id: "speedLimit", label: "最低速度", min: 0 },
    { id: "availableTargets", label: "可用目标", min: 0, integer: true },
    { id: "requestNum", label: "达标目标", min: 1, integer: true },
    { id: "maxCandidates", label: "候选 IP 上限", min: 0, integer: true },
    { id: "tcpAttempts", label: "TCP 采样次数", min: 1, max: 10, integer: true },
    { id: "speedTestRounds", label: "下载测速轮数", min: 1, max: 5, integer: true },
    { id: "tcpLimit", label: "TCP 延迟上限", min: 0 },
    { id: "httpLimit", label: "HTTP 延迟上限", min: 0 },
    { id: "lossLimit", label: "TCP 丢包率上限", min: 0, max: 1 },
    { id: "multipleNum", label: "测速补偿系数", min: 0.01 },
    { id: "cidrSamples", label: "CIDR 每网段抽样数", min: 1, max: 100000, integer: true },
  ];
  if (selectedDefaultPorts().length === 0) {
    return { id: "defaultPort443", label: "无端口 IP 默认端口", reason: "至少选择一个有效默认端口" };
  }
  for (const rule of rules) {
    if (!checked("downloadTestEnabled") && ["speedTestThreads", "speedLimit", "requestNum", "speedTestRounds", "multipleNum"].includes(rule.id)) continue;
    if (!checked("premiumRouteTraceEnabled") && rule.id === "premiumRouteConcurrency") continue;
    const raw = value(rule.id).trim();
    const blankMeansZero = rule.min === 0 && !rule.exclusiveMin;
    const number = raw === "" && blankMeansZero ? 0 : Number(raw);
    if ((!raw && !blankMeansZero) || !Number.isFinite(number)) {
      return { id: rule.id, label: rule.label, reason: "必须填写有效数字" };
    }
    if ((rule.exclusiveMin ? number <= rule.min : number < rule.min) || (rule.max !== undefined && number > rule.max)) {
      const range = rule.max === undefined ? `${rule.exclusiveMin ? "大于" : "不小于"} ${rule.min}` : `${rule.min}–${rule.max}`;
      return { id: rule.id, label: rule.label, reason: `取值范围为 ${range}` };
    }
    if (rule.integer && !Number.isSafeInteger(number)) {
      return { id: rule.id, label: rule.label, reason: "必须是整数" };
    }
  }
  return null;
}

function setCDNProxyIPButtonState(state: "check" | "recheck" | "loading") {
  const button = byId<HTMLButtonElement>("checkCdnProxyIPButton");
  const label = state === "loading" ? t("验证中") : t("验证未确认项");
  const title = state === "recheck" ? t("重新验证尚未确认的 ProxyIP") : state === "loading" ? t("正在验证 ProxyIP") : t("仅验证尚未通过默认 Cloudflare Trace 的候选");
  const icon = state === "recheck"
    ? '<path d="M20 7v5h-5M4 17v-5h5"/><path d="M5.6 9a7 7 0 0 1 11.6-2L20 12M4 12l2.8 5a7 7 0 0 0 11.6-2"/>'
    : state === "loading"
      ? '<path d="M20 12a8 8 0 1 1-2.34-5.66"/><path d="M20 4v5h-5"/>'
      : '<circle cx="11" cy="11" r="6.5"/><path d="m16 16 4 4M8.5 11h5M11 8.5v5"/>';
  button.innerHTML = `<svg viewBox="0 0 24 24" aria-hidden="true">${icon}</svg><span>${label}</span>`;
  button.title = title;
  button.setAttribute("aria-label", title);
  button.dataset.state = state;
}

setCDNProxyIPButtonState("check");

type ResultSummaryOutcome = {
  results?: unknown[] | null;
  stopped?: boolean;
  total?: number;
  serviceError?: string;
};

function hasNewResultOutcome(summary: ResultSummaryOutcome): boolean {
  // A stop/error ends further work, but must not discard results that already
  // completed. Keep partial results when available; only fall back to the
  // previous snapshot when an interrupted run produced nothing usable.
  if (Array.isArray(summary.results) && summary.results.length > 0) return true;
  // An empty, clean completion is still a legitimate new result set.
  return !summary.stopped && !summary.serviceError;
}

let activeRunHasError = false;

function beginResultRun(mode: ResultMode, hadPreviousResults: boolean, libraryLabel = "来源未记录") {
  currentHistoryRunIdByMode[mode] = null;
  currentHistoryLibraryLabelByMode[mode] = libraryLabel.trim() || "来源未记录";
  activeResultScanMode = mode;
  activeRunHadPreviousResults = hadPreviousResults;
  activeRunHasError = false;
  lastRunPreservedPreviousResults = false;
  lastRunEndedWithoutSummary = false;
}

function finishResultRun(mode: ResultMode, preservedPreviousResults = false) {
  if (activeResultScanMode !== null && activeResultScanMode !== mode) return;
  lastRunPreservedPreviousResults = preservedPreviousResults;
  lastRunEndedWithoutSummary = false;
  if (activeResultScanMode === mode) {
    activeResultScanMode = null;
    activeRunHadPreviousResults = false;
  }
}

function finishResultRunWithoutSummary(): ResultMode | null {
  if (!activeResultScanMode) return null;
  const mode = activeResultScanMode;
  lastRunPreservedPreviousResults = activeRunHadPreviousResults;
  lastRunEndedWithoutSummary = true;
  activeResultScanMode = null;
  activeRunHadPreviousResults = false;
  return mode;
}

function setResultRunPlaceholder(mode: ResultMode, hadPreviousResults: boolean, detail = "检测任务正在执行，结果准备好后会显示在这里。") {
  const titles: Record<ResultMode, string> = {
    cdn: "正在检测 CDN IP",
    proxyip: "正在检测 ProxyIP",
    mihomo: "正在进行 Mihomo 实测",
  };
  const labels: Record<ResultMode, string> = {
    cdn: "等待 CDN 检测结果",
    proxyip: "等待 ProxyIP 检测结果",
    mihomo: "等待 Mihomo 实测结果",
  };
  resultFilter.value = mode === "proxyip" ? "proxy-valid" : "all";
  setResultCount(labels[mode], false);
  setResultSkeleton(true, "loading");
  byId<HTMLElement>("resultSkeletonTitle").textContent = titles[mode];
  byId<HTMLElement>("resultSkeletonHint").textContent = hadPreviousResults
    ? `${detail} 上次完成的结果已暂存；本次若取消或异常中断，将自动恢复。`
    : detail;
  byId<HTMLElement>("metricTotal").textContent = "—";
  byId<HTMLElement>("metricAlive").textContent = "—";
  byId<HTMLElement>("metricQualified").textContent = "—";
  byId<HTMLElement>("metricQualifiedLimit").hidden = true;
  setMetricDuration(null);
  setMetricOutcomeTone("neutral");
  byId<HTMLElement>("metricOutput").textContent = hadPreviousResults ? "检测进行中 · 上次结果暂存" : "正在检测";
  byId<HTMLElement>("resultHint").textContent = hadPreviousResults
    ? "本次检测进行中；上次结果已暂存，完成后将使用本次结果。"
    : "本次检测进行中，结果将在完成后显示。";
  byId<HTMLElement>("resultsWorkspace").classList.remove("is-preserved");
}

function hasStoredResultSummary(mode: ResultMode): boolean {
  return mode === "cdn" ? lastSummary !== null : mode === "proxyip" ? lastProxyIPSummary !== null : lastMihomoSummary !== null;
}

function renderStoredResultSummary(mode: ResultMode): boolean {
  if (mode === "cdn" && lastSummary) {
    renderSummary(lastSummary);
    return true;
  }
  if (mode === "proxyip" && lastProxyIPSummary) {
    renderProxyIPSummary(lastProxyIPSummary);
    return true;
  }
  if (mode === "mihomo" && lastMihomoSummary) {
    renderMihomoSummary(lastMihomoSummary);
    return true;
  }
  return false;
}

function animatePreservedResultState() {
  const workspace = byId<HTMLElement>("resultsWorkspace");
  workspace.classList.remove("is-preserved");
  // Restart the one-shot highlight when a later cancelled run restores a snapshot.
  void workspace.offsetWidth;
  workspace.classList.add("is-preserved");
  window.setTimeout(() => workspace.classList.remove("is-preserved"), 2400);
}

function showPreservedResultSummary(mode: ResultMode, message: string) {
  if (!renderStoredResultSummary(mode)) {
    showInterruptedResultState(mode, message);
    return;
  }
  byId<HTMLElement>("resultHint").textContent = message;
  byId<HTMLElement>("metricOutput").textContent = "本次未完成 · 上次检测结果已保留";
  setMetricOutcomeTone("warning");
  byId<HTMLElement>("dockState").textContent = "已停止 · 原结果保留";
  const count = mode === "cdn" ? (lastSummary?.results.length || 0)
    : mode === "proxyip" ? (lastProxyIPSummary?.results?.length || 0)
      : (lastMihomoSummary?.results.length || 0);
  byId<HTMLElement>("dockDetail").textContent = `${count.toLocaleString()} 条上次结果仍可查看；本次未生成可替换结果。`;
  updateResultActions();
  animatePreservedResultState();
}

function showInterruptedResultState(mode: ResultMode, message: string) {
  setResultSkeleton(true, "idle");
  byId<HTMLElement>("resultSkeletonTitle").textContent = mode === "proxyip" ? "ProxyIP 检测未完成" : mode === "mihomo" ? "Mihomo 实测未完成" : "检测未完成";
  byId<HTMLElement>("resultSkeletonHint").textContent = message;
  setResultCount("本次未产生结果", false);
  byId<HTMLElement>("metricTotal").textContent = "—";
  byId<HTMLElement>("metricAlive").textContent = "—";
  byId<HTMLElement>("metricQualified").textContent = "—";
  setMetricDuration(null);
  byId<HTMLElement>("metricOutput").textContent = "检测未完成 · 没有新结果";
  byId<HTMLElement>("resultHint").textContent = message;
  setMetricOutcomeTone("warning");
  byId<HTMLElement>("dockState").textContent = "检测未完成";
  byId<HTMLElement>("dockDetail").textContent = "没有生成新结果；可以检查原因后重新检测。";
  updateResultActions();
}

function finishPreflightDeclined(mode: ResultMode, message: string, notify = true) {
  const hadPreviousResults = hasStoredResultSummary(mode);
  // A preflight can now begin a result run before awaiting remote candidate
  // sources. Always close that run here so a later scan is not mistaken for
  // an interrupted task.
  finishResultRun(mode, hadPreviousResults);
  lastRunPreservedPreviousResults = hadPreviousResults;
  lastRunEndedWithoutSummary = true;
  setResultMode(mode);
  setRunning(false);
  if (hadPreviousResults) showPreservedResultSummary(mode, message);
  else showInterruptedResultState(mode, message);
  addLog(message);
  if (notify) {
    const english = isEnglishNotificationLocale();
    const title = mode === "proxyip"
      ? (english ? "ProxyIP check could not start" : "ProxyIP 检测无法启动")
      : mode === "mihomo"
        ? (english ? "Mihomo check could not start" : "Mihomo 实测无法启动")
        : (english ? "CDN scan could not start" : "CDN 检测无法启动");
    if (!toastKind(message)) addToast(`${title}：${message}`, "warning");
    dispatchSystemNotification(title, message);
  }
  activateResultsView(true);
}

function setRunning(next: boolean, preparing = false) {
  running = next;
  updateScanPresetStatus();
  starting = next && preparing;
  if (!next) stopping = false;
  startButton.disabled = next;
  byId<HTMLButtonElement>("checkCdnProxyIPButton").disabled = next;
  if (!next && byId<HTMLButtonElement>("checkCdnProxyIPButton").dataset.state === "loading") setCDNProxyIPButtonState("check");
  startButton.dataset.running = String(next);
  mobileDockPercent.hidden = !next;
  startButton.setAttribute("aria-busy", String(starting));
  stopButton.disabled = !next || starting || stopping;
  stopButton.setAttribute("aria-busy", String(stopping));
  stopButton.dataset.stopping = String(stopping);
  stopButton.title = starting ? "检测任务正在准备，启动后可停止" : stopping ? "正在停止并整理已完成结果" : "停止检测";
  stopButton.setAttribute("aria-label", starting ? "检测任务正在准备" : stopping ? "正在停止检测" : "停止检测");
  document.querySelectorAll<HTMLInputElement | HTMLTextAreaElement | HTMLSelectElement | HTMLButtonElement>(
    "#configurationPanel input, #configurationPanel textarea, #configurationPanel select, #configurationPanel button",
  ).forEach(control => { control.disabled = next; });
  syncCDNIPv6OptionUI();
  syncCDNTestOptionsUI();
  if (!next) syncMihomoSpeedTargetUI();
  const resultsWorkspace = byId<HTMLElement>("resultsWorkspace");
  resultsWorkspace.classList.toggle("is-preparing", starting);
  resultsWorkspace.classList.toggle("is-running", next && !starting && !stopping);
  resultsWorkspace.classList.toggle("is-stopping", stopping);
  const hasSummary = taskMode === "cdn" ? lastSummary !== null : taskMode === "proxyip" ? lastProxyIPSummary !== null : lastMihomoSummary !== null;
  const completed = !next && (hasSummary || lastRunEndedWithoutSummary);
  const showingHistory = !next && isShowingHistoryResult(taskMode);
  const stoppedResult = taskMode === "cdn" ? Boolean(lastSummary && lastSummary.stopped) : taskMode === "proxyip" ? Boolean(lastProxyIPSummary && lastProxyIPSummary.stopped) : Boolean(lastMihomoSummary && lastMihomoSummary.stopped);
  const finalStopped = completed && (stoppedResult || lastRunPreservedPreviousResults || lastRunEndedWithoutSummary);
  runState.textContent = starting ? "准备中" : stopping ? "正在停止" : next ? "运行中" : showingHistory ? "历史结果" : completed ? (lastRunPreservedPreviousResults ? "已停止 · 原结果保留" : lastRunEndedWithoutSummary ? "检测未完成" : finalStopped ? "已停止" : "已完成") : "待命";
  runState.classList.toggle("preparing", starting);
  runState.classList.toggle("running", next && !starting && !stopping);
  runState.classList.toggle("stopping", stopping);
  runState.classList.toggle("completed", completed && !finalStopped && !showingHistory);
  runState.classList.toggle("stopped", finalStopped && !showingHistory);
  runState.classList.toggle("history", showingHistory);
  byId<HTMLElement>("dockState").textContent = starting ? "正在准备任务" : stopping ? "正在整理结果" : next ? (taskMode === "proxyip" ? "ProxyIP 检测中" : taskMode === "mihomo" ? "Mihomo 真实代理检测中" : "CDN IP 测速中") : showingHistory ? "历史结果" : completed ? (lastRunPreservedPreviousResults ? "已停止 · 原结果保留" : lastRunEndedWithoutSummary ? "检测未完成" : finalStopped ? "已停止 · 结果已保留" : "检测完成") : "准备就绪";
  const elapsed = taskMode === "cdn" ? (lastSummary ? lastSummary.elapsedSeconds : 0) : taskMode === "proxyip" ? (lastProxyIPSummary ? lastProxyIPSummary.elapsedSeconds : 0) : (lastMihomoSummary ? lastMihomoSummary.elapsedSeconds : 0);
  const count = taskMode === "cdn" ? (lastSummary ? lastSummary.results.length : 0) : taskMode === "proxyip" ? (lastProxyIPSummary && lastProxyIPSummary.results ? lastProxyIPSummary.results.length : 0) : (lastMihomoSummary && lastMihomoSummary.results ? lastMihomoSummary.results.length : 0);
  const historyEntry = showingHistory ? selectedHistoryEntry(taskMode) : null;
  byId<HTMLElement>("dockDetail").textContent = starting ? "正在保存配置并连接检测引擎" : stopping ? "停止后保留已完成的检测结果" : next ? (taskMode === "proxyip" ? "正在请求检测服务探测候选" : taskMode === "mihomo" ? "正在通过 Mihomo 节点访问 Cloudflare / OpenAI / 媒体平台" : "正在执行连接检测与测速") : showingHistory && historyEntry ? `${formatResultHistoryDate(historyEntry.savedAt)} · ${resultHistorySummaryText(historyEntry)}` : lastRunPreservedPreviousResults ? `${count} 条上次结果已保留` : lastRunEndedWithoutSummary ? "没有生成新结果；请检查日志后重试" : completed ? `${count} 条检测结果 · ${formatElapsedDuration(elapsed || 0)}` : "配置参数后开始检测";
  byId<HTMLElement>("dockIndicator").classList.toggle("preparing", starting);
  byId<HTMLElement>("dockIndicator").classList.toggle("running", next && !starting && !stopping);
  byId<HTMLElement>("dockIndicator").classList.toggle("stopping", stopping);
  updateModeToolbar();
  updateResultActions();
  syncResultHistoryControls();
  startButtonLabel.textContent = next
    ? (starting ? "准备中" : stopping ? "正在停止" : "检测中")
    : taskMode === "proxyip" ? (completed ? "重新筛选" : "开始筛选")
      : taskMode === "mihomo" ? (completed ? "重新代理实测" : "开始代理实测")
        : (completed ? "重新测速" : "开始测速");
}

function scrollWorkspaceIntoView(tab: "config" | "results") {
  if (!isCompactWorkspace()) return;
  window.requestAnimationFrame(() => {
    const target = byId<HTMLElement>(tab === "config" ? "configurationPanel" : "resultsWorkspace");
    const tabsBottom = byId<HTMLElement>("mobileTabs").getBoundingClientRect().bottom;
    const scrollTop = window.scrollY || window.pageYOffset || document.documentElement.scrollTop || document.body.scrollTop || 0;
    const top = target.getBoundingClientRect().top + scrollTop - tabsBottom - 8;
    const reduceMotion = typeof window.matchMedia === "function"
      && window.matchMedia("(prefers-reduced-motion: reduce)").matches;
    try {
      window.scrollTo({ top: Math.max(0, top), behavior: reduceMotion ? "auto" : "smooth" });
    } catch {
      window.scrollTo(0, Math.max(0, top));
    }
  });
}

function activateResultsView(scrollToResults = false) {
  setMobileTab("results");
  if (scrollToResults) scrollWorkspaceIntoView("results");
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

// Treat the fixed bottom action dock as an occluded area when placing popup lists.
// getBoundingClientRect works for both the floating mobile dock and the desktop footer dock.
function visibleActionDockTop(viewportBottom: number, clearance = 10): number {
  const dock = document.querySelector<HTMLElement>(".action-dock");
  if (!dock || dock.hidden) return viewportBottom;
  const rect = dock.getBoundingClientRect();
  const style = window.getComputedStyle(dock);
  if (style.display === "none" || style.visibility === "hidden" || rect.height <= 0 || rect.width <= 0) {
    return viewportBottom;
  }
  return Math.min(viewportBottom, rect.top - clearance);
}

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
  const edge = 8;
  const safeBottom = visibleActionDockTop(viewportHeight - edge, 10);
  const availableBelow = Math.max(0, safeBottom - rect.bottom - 6);
  const availableAbove = Math.max(0, rect.top - edge - 6);
  const estimatedHeight = Math.min(320, Math.max(96, state.select.options.length * 38 + 8));
  const preferredHeight = Math.min(estimatedHeight, 210);
  const openAbove = availableBelow < preferredHeight && availableAbove > availableBelow;
  const available = openAbove ? availableAbove : availableBelow;
  const panelHeight = Math.max(48, Math.min(320, estimatedHeight, available - 4));
  const minimumWidth = state.select.id === "resultFilter" ? 116 : 220;
  const panelWidth = Math.min(Math.max(rect.width, minimumWidth), Math.max(160, viewportWidth - 16));
  const left = Math.max(edge, Math.min(rect.left, viewportWidth - panelWidth - edge));
  const proposedTop = openAbove ? rect.top - panelHeight - 6 : rect.bottom + 6;
  const top = Math.max(edge, Math.min(proposedTop, safeBottom - panelHeight));

  state.panel.style.left = `${left}px`;
  state.panel.style.top = `${top}px`;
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
  state.trigger.disabled = state.select.disabled;
  if (state.trigger.classList.contains("custom-select-icon-trigger")) {
    const val = state.select.value;
    const isActive = state.select.id === "resultSortSelect" ? val !== "none" : val !== "all";
    state.trigger.classList.toggle("is-active", isActive);
    const prefix = state.select.id === "resultSortSelect" ? "排序" : "筛选";
    state.trigger.title = `${prefix}：${label}`;
    state.trigger.setAttribute("aria-label", `${prefix}：${label}`);
  } else {
    state.trigger.title = label;
    state.trigger.setAttribute("aria-label", state.select.getAttribute("aria-label") || state.wrapper.getAttribute("aria-label") || label);
  }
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
  const labelText = associatedLabel && associatedLabel.textContent ? associatedLabel.textContent.trim() : "";
  const accessibleName = select.getAttribute("aria-label") || labelText || select.id || "选择选项";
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
  const isIconTrigger = select.id === "resultSortSelect" || select.id === "resultFilter";
  if (isIconTrigger) {
    trigger.classList.add("custom-select-icon-trigger");
    trigger.innerHTML = select.id === "resultSortSelect"
      ? '<svg viewBox="0 0 24 24" aria-hidden="true"><path d="M3 16l4 4 4-4M7 20V4M21 8l-4-4-4 4M17 4v16"/></svg>'
      : '<svg viewBox="0 0 24 24" aria-hidden="true"><path d="M3 6h18M7 12h10M10 18h4"/></svg>';
  }
  trigger.appendChild(valueLabel);
  trigger.appendChild(arrow);

  const panel = document.createElement("div");
  panel.className = "custom-select-listbox";
  panel.id = `custom-select-${select.id || customSelectStates.length}-listbox`;
  panel.setAttribute("role", "listbox");
  panel.setAttribute("aria-label", accessibleName);
  trigger.setAttribute("aria-controls", panel.id);
  panel.hidden = true;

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
    } catch { /* fallback */ }
  }
  if (typeof MutationObserver !== "undefined") {
    state.observer = new MutationObserver(() => syncCustomSelect(state));
    state.observer.observe(select, { childList: true, subtree: true, characterData: true, attributes: true, attributeFilter: ["disabled"] });
  }
  syncCustomSelect(state);
}

function enhanceNumberInput(input: HTMLInputElement) {
  if (input.dataset.numberStepper === "true") return;
  const parent = input.parentNode;
  if (!parent) return;

  const field = input.closest<HTMLElement>(".field-group");
  const labelEl = field ? field.querySelector<HTMLLabelElement>("label") : null;
  const label = (labelEl && labelEl.textContent ? labelEl.textContent.trim() : "") || input.id || "数值";
  const wrapper = document.createElement("div");
  wrapper.className = "number-input-control";
  wrapper.setAttribute("role", "group");
  wrapper.setAttribute("aria-label", `${label}调整`);

  const stepper = document.createElement("span");
  stepper.className = "number-input-stepper";

  const decrease = document.createElement("button");
  decrease.type = "button";
  decrease.className = "number-step-button number-step-down";
  decrease.textContent = "−";
  decrease.setAttribute("aria-label", `${label}减小`);
  decrease.title = `${label}减小`;

  const increase = document.createElement("button");
  increase.type = "button";
  increase.className = "number-step-button number-step-up";
  increase.textContent = "+";
  increase.setAttribute("aria-label", `${label}增大`);
  increase.title = `${label}增大`;

  stepper.append(increase, decrease);
  parent.insertBefore(wrapper, input);
  wrapper.append(input, stepper);
  input.dataset.numberStepper = "true";

  const decimalPlaces = (num: number) => {
    const text = String(num).toLowerCase();
    if (text.indexOf("e-") >= 0) return Math.min(8, Number(text.split("e-")[1]) || 0);
    const fraction = text.split(".")[1];
    return fraction ? Math.min(8, fraction.length) : 0;
  };

  const readBound = (v: string) => v.trim() === "" ? Number.NaN : Number(v);
  const readStep = () => {
    if (input.step === "any") return 0.1;
    const step = Number(input.step || "1");
    return Number.isFinite(step) && step > 0 ? step : 1;
  };

  const syncButtons = () => {
    const min = readBound(input.min);
    const max = readBound(input.max);
    const val = input.value.trim() === "" ? (Number.isFinite(min) ? min : 0) : Number(input.value);
    const locked = input.disabled || input.readOnly || !Number.isFinite(val);
    decrease.disabled = locked || (Number.isFinite(min) && val <= min);
    increase.disabled = locked || (Number.isFinite(max) && val >= max);
  };

  const changeValue = (direction: -1 | 1) => {
    if (input.disabled || input.readOnly) return;
    const min = readBound(input.min);
    const max = readBound(input.max);
    const base = Number.isFinite(min) ? min : 0;
    const current = input.value.trim() === "" ? base : Number(input.value);
    if (!Number.isFinite(current)) return;

    const step = readStep();
    const offset = (current - base) / step;
    const nextStep = direction > 0 ? Math.floor(offset + 1e-9) + 1 : Math.ceil(offset - 1e-9) - 1;
    let next = base + nextStep * step;
    if (Number.isFinite(min)) next = Math.max(min, next);
    if (Number.isFinite(max)) next = Math.min(max, next);

    const precision = Math.min(8, Math.max(decimalPlaces(step), decimalPlaces(base), decimalPlaces(next)));
    input.value = String(Number(next.toFixed(precision)));
    input.dispatchEvent(new Event("input", { bubbles: true }));
    input.dispatchEvent(new Event("change", { bubbles: true }));
    syncButtons();
  };

  decrease.addEventListener("click", () => changeValue(-1));
  increase.addEventListener("click", () => changeValue(1));
  input.addEventListener("input", syncButtons);
  input.addEventListener("change", syncButtons);

  const nativeValue = Object.getOwnPropertyDescriptor(HTMLInputElement.prototype, "value");
  if (nativeValue && nativeValue.get && nativeValue.set) {
    try {
      Object.defineProperty(input, "value", {
        configurable: true,
        enumerable: true,
        get: () => nativeValue.get!.call(input),
        set: (nextValue: string) => {
          nativeValue.set!.call(input, nextValue);
          syncButtons();
        },
      });
    } catch { /* fallback */ }
  }
  if (typeof MutationObserver !== "undefined") {
    const observer = new MutationObserver(syncButtons);
    observer.observe(input, { attributes: true, attributeFilter: ["min", "max", "step", "value", "disabled", "readonly"] });
  }
  syncButtons();
}

for (const input of Array.from(document.querySelectorAll<HTMLInputElement>('input[type="number"]'))) enhanceNumberInput(input);
for (const select of Array.from(document.querySelectorAll<HTMLSelectElement>("select"))) enhanceCustomSelect(select);

document.addEventListener("touchstart", () => {
  lastAnyTouchStartAt = Date.now();
}, { capture: true, passive: true });

document.addEventListener("click", event => {
  // This guard exists only to prevent a release after scrolling the custom
  // select list from selecting the item under the finger. Older WebViews can
  // dispatch a delayed synthetic click, but that must never block unrelated
  // buttons (subscription add, manual IP edit, dialogs, etc.).
  const target = event.target as Element | null;
  const clickedSelectOption = Boolean(target && typeof target.closest === "function"
    && target.closest(".custom-select-listbox .custom-select-option"));
  if (!clickedSelectOption) return;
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
window.addEventListener("resize", repositionOpenCustomSelects);
window.addEventListener("orientationchange", repositionOpenCustomSelects);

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

const logAbsolutePathPattern = /[A-Za-z]:[\\/](?:[^<>:"|?*\r\n]+[\\/])*[^<>:"|?*\r\n]*?\.(?:csv|txt|json|ya?ml|log|zip|zst|exe|dll|conf|toml|dat|db|pem|crt|key|md|html|xml|bin|tar|gz|bak|ini|cfg|go|js|ts|css|ps1|sh)(?=$|[\s),;，。])/gi;

function appendTokenizedLogText(line: HTMLElement, message: string) {
  logTokenPattern.lastIndex = 0;
  let cursor = 0;
  let match: RegExpExecArray | null;
  while ((match = logTokenPattern.exec(message)) !== null) {
    const prefix = match[1] || match[3] || match[5] || match[7] || "";
    const tokenValue = match[2] || match[4] || match[6] || match[8] || "";
    const tokenStart = match.index + prefix.length;
    if (tokenStart > cursor) line.appendChild(document.createTextNode(message.slice(cursor, tokenStart)));
    const token = document.createElement("span");
    const kind = match[2] || match[4] ? "ip" : match[6] ? "file" : "number";
    token.className = `log-token log-token-${kind}`;
    token.textContent = tokenValue;
    line.appendChild(token);
    cursor = match.index + match[0].length;
  }
  if (cursor < message.length) line.appendChild(document.createTextNode(message.slice(cursor)));
}

function appendFormattedLogText(line: HTMLElement, message: string) {
  // Parse absolute Windows paths before IPs and numbers. The path matcher allows
  // spaces and Unicode, and stops at the delimiter after a recognized extension.
  logAbsolutePathPattern.lastIndex = 0;
  let cursor = 0;
  let match: RegExpExecArray | null;
  while ((match = logAbsolutePathPattern.exec(message)) !== null) {
    if (match.index > cursor) appendTokenizedLogText(line, message.slice(cursor, match.index));
    const token = document.createElement("span");
    token.className = "log-token log-token-file";
    token.textContent = match[0];
    token.title = match[0];
    line.appendChild(token);
    cursor = match.index + match[0].length;
  }
  if (cursor < message.length) appendTokenizedLogText(line, message.slice(cursor));
}

function createLogLine(message: string): HTMLElement {
  const line = document.createElement("div");
  const level = classifyUnreadLogLevel(message);
  const displayMessage = t(message);
  const marker = /^\[([^\]]+)\]\s*/.exec(displayMessage);
  const markerText = marker?.[1] || "";
  const sourceMarker = /^\[([^\]]+)\]\s*/.exec(message)?.[1] || "";
  const statusTone = sourceMarker === "ProxyIP 有效" || sourceMarker === "测活通过" || sourceMarker === "ProxyIP Server 兜底通过" || sourceMarker === "检测服务已就绪" || sourceMarker === "批次完成" ? "success"
    : /异常|失败|拒绝|未检测|无有效|未获得|不可用/.test(sourceMarker) ? "warning" : "";
  const tone = statusTone || toastKind(message);
  line.className = `log-line${tone ? ` log-line-${tone}` : ""}`;
  line.dataset.level = statusTone || level;
  const content = document.createElement("span");
  content.className = "log-content";
  if (marker && statusTone) {
    const badge = document.createElement("span");
    badge.className = `log-status-badge log-status-${statusTone}`;
    badge.textContent = `[${markerText}]`;
    content.appendChild(badge);
    appendFormattedLogText(content, displayMessage.slice(marker[0].length));
  } else {
    appendFormattedLogText(content, displayMessage);
  }
  line.appendChild(content);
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
    empty.textContent = t("运行信息将在这里显示");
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
  logUnreadBadge.hidden = !hasUnread;
  logUnreadBadge.textContent = unreadLogCount > 99 ? "99+" : String(unreadLogCount);
  logUnreadBadge.dataset.level = unreadLogLevel;
  logUnreadBadge.title = hasUnread ? t(`${unreadLogCount.toLocaleString()} 条新日志 · ${unreadLogLevel === "normal" ? "普通日志" : unreadLogLevel === "warning" ? "包含警告" : "包含错误"}`) : "";
  logUnreadBadge.setAttribute("aria-label", hasUnread ? t(`${unreadLogCount.toLocaleString()} 条新日志，${unreadLogLevel === "normal" ? "普通日志" : unreadLogLevel === "warning" ? "包含警告" : "包含错误"}`) : "");
  logUnreadLabel.textContent = hasUnread ? t(`${unreadLogCount.toLocaleString()} 条新日志`) : t("没有新日志");
  const isOpen = !logDrawerBackdrop.hidden;
  openLogButton.setAttribute("aria-expanded", String(isOpen));
  const logButtonLabel = t(isOpen ? "关闭运行日志" : "打开运行日志");
  openLogButton.setAttribute("aria-label", logButtonLabel);
  openLogButton.title = `${logButtonLabel} · Alt+L`;
  logDrawerBackdrop.setAttribute("aria-hidden", String(!isOpen));
}

function classifyUnreadLogLevel(message: string): UnreadLogLevel {
  const stoppedNotice = /^(已停止：|ProxyIP 检测已停止：|Mihomo 实测已停止：)/.test(message);
  const toastLevel = toastKind(message);
  if (toastLevel === "error" || /^(保存结果失败：|保存配置失败：|停止请求失败：|复制检测结果失败：|复制日志失败：|复制 Worker 源码失败：|读取内置 IP 库清单失败：)/.test(message)) {
    return "error";
  }
  if (!stoppedNotice && toastLevel === "warning") return "warning";
  if (/^\[(?:API 测活失败|检测服务不可用|批次异常|批次无有效结果|ProxyIP 无有效结果|ProxyIP 未获得有效结论|检测异常)\]/.test(message)) return "warning";
  if (/^(检测服务请求异常：|读取配置失败，已使用默认配置：)/.test(message)
    || /^\[(?:检测异常|[^\]]*(?:解析失败|运行环境错误|检测服务异常|请求失败))\]/.test(message)) {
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

function setLogDrawerOpen(open: boolean) {
  logDrawerBackdrop.hidden = !open;
  logDrawerBackdrop.classList.toggle("open", open);
  logDrawerBackdrop.setAttribute("aria-hidden", String(!open));
  openLogButton.setAttribute("aria-expanded", String(open));
  const logButtonLabel = t(open ? "关闭运行日志" : "打开运行日志");
  openLogButton.setAttribute("aria-label", logButtonLabel);
  openLogButton.title = `${logButtonLabel} · Alt+L`;
}

function openLogDrawer() {
  if (!logDrawerBackdrop.hidden) return;
  setLogDrawerOpen(true);
  renderLogHistory(true);
  unreadLogCount = 0;
  unreadLogLevel = "normal";
  flushUnreadLogUI();
  if (!isMobileRuntime) window.requestAnimationFrame(() => closeLogDrawerButton.focus());
}

function closeLogDrawer() {
  if (logDrawerBackdrop.hidden) return;
  setLogDrawerOpen(false);
  flushUnreadLogUI();
  if (!isMobileRuntime) openLogButton.focus();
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

function toastKind(message: string): "error" | "warning" | null {
  if (/^(启动失败：|ProxyIP 任务启动失败：|Mihomo 任务启动失败：|检测服务错误：|错误：|前端异常：|异步异常：|事件监听初始化失败：)/.test(message)) return "error";
  if (/^(请填写|请先填写|请至少选择|没有可用于检测|候选地址为空|检测参数无效：|节点并发数无效：|运营商信息查询并发无效：|端口、并发|检测服务地址无效|未确认项验证无法启动：|CDN ProxyIP 检测启动失败：|部分 ProxyIP 来源读取失败：|部分自定义 ProxyIP 来源读取失败：)/.test(message)) return "warning";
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

  while (toastStack.firstElementChild) removeToast(toastStack.firstElementChild as HTMLElement);
  const toast = document.createElement("div");
  toast.className = `log-toast log-toast-${kind}`;
  toast.setAttribute("role", kind === "error" ? "alert" : "status");
  const open = document.createElement("button");
  open.className = "log-toast-message";
  open.type = "button";
  open.dataset.rawMessage = message;
  open.textContent = t(message);
  open.title = t("打开完整日志");
  open.addEventListener("click", () => { removeToast(toast); openLogDrawer(); });
  const dismiss = document.createElement("button");
  dismiss.className = "log-toast-dismiss";
  dismiss.type = "button";
  dismiss.setAttribute("aria-label", t("关闭通知"));
  dismiss.textContent = "×";
  dismiss.addEventListener("click", () => removeToast(toast));
  toast.appendChild(open);
  toast.appendChild(dismiss);
  toastStack.appendChild(toast);
  const delay = kind === "error" ? 8000 : kind === "warning" ? 5500 : 4200;
  const timer = setTimeout(() => removeToast(toast), delay);
  toastTimers.set(toast, timer);
}

function refreshLocalizedLogUI() {
  for (const messageButton of toastStack.querySelectorAll<HTMLButtonElement>(".log-toast-message[data-raw-message]")) {
    messageButton.textContent = t(messageButton.dataset.rawMessage || "");
    messageButton.title = t("打开完整日志");
  }
  toastStack.querySelectorAll<HTMLButtonElement>(".log-toast-dismiss").forEach(button => button.setAttribute("aria-label", t("关闭通知")));
  if (running || starting) {
    const dockState = byId<HTMLElement>("dockState");
    if (dockState.dataset.rawText) dockState.textContent = t(dockState.dataset.rawText);
    const dockDetail = byId<HTMLElement>("dockDetail");
    if (dockDetail.dataset.rawText) dockDetail.textContent = t(dockDetail.dataset.rawText);
    if (startButtonLabel.dataset.rawText) startButtonLabel.textContent = t(startButtonLabel.dataset.rawText);
  }
  if (!logDrawerBackdrop.hidden) renderLogHistory();
  flushUnreadLogUI();
}
window.addEventListener("app:locale-changed", refreshLocalizedLogUI);

type RouteNotificationStats = { checked: number; matched: number };
// Snapshot the route-detection switch for the active run. Notification contents
// must describe only stages the user enabled for this run, even if they switch
// tabs or change settings before the completion event arrives.
let activeRunRouteDetectionEnabled = false;

function isEnglishNotificationLocale(): boolean {
  return getCurrentLocale().toLowerCase().startsWith("en");
}

function countCDNRouteNotificationStats(summary: ScanSummary | null | undefined): RouteNotificationStats {
  const byIP = new Map<string, boolean>();
  for (const item of summary?.results || []) {
    const ip = item.ip.trim();
    if (!ip || !item.premiumRouteStatus?.trim()) continue;
    const matched = (item.premiumRouteSegments || []).some(segment => segment.routeTier === "premium");
    byIP.set(ip, Boolean(byIP.get(ip)) || matched);
  }
  return { checked: byIP.size, matched: Array.from(byIP.values()).filter(Boolean).length };
}

function countProxyIPRouteNotificationStats(summary: ProxyIPTaskSummary | null | undefined): RouteNotificationStats {
  const evidence = summary?.premiumRouteEvidence || {};
  const entries = Object.entries(evidence);
  return {
    checked: entries.length,
    matched: entries.filter(([, item]) => (item.segments || []).some(segment => segment.routeTier === "premium")).length,
  };
}

function countCombinedCDNProxyIPRouteNotificationStats(cdn: ScanSummary | null | undefined, proxy: ProxyIPTaskSummary): RouteNotificationStats {
  const byIP = new Map<string, boolean>();
  for (const item of cdn?.results || []) {
    const ip = item.ip.trim();
    if (!ip || !item.premiumRouteStatus?.trim()) continue;
    byIP.set(ip, Boolean(byIP.get(ip)) || (item.premiumRouteSegments || []).some(segment => segment.routeTier === "premium"));
  }
  for (const [rawIP, item] of Object.entries(proxy.premiumRouteEvidence || {})) {
    const ip = rawIP.trim();
    if (!ip) continue;
    byIP.set(ip, Boolean(byIP.get(ip)) || (item.segments || []).some(segment => segment.routeTier === "premium"));
  }
  return { checked: byIP.size, matched: Array.from(byIP.values()).filter(Boolean).length };
}

function routeNotificationText(stats: RouteNotificationStats): string {
  if (stats.checked <= 0) return "";
  return isEnglishNotificationLocale()
    ? `Route checked ${stats.checked} IPs · premium-route ${stats.matched}`
    : `线路已检测 ${stats.checked} 个 IP · 精品线路 ${stats.matched}`;
}

function dispatchSystemNotification(title: string, body: string) {
  try {
    void Events.Emit("app:system-notification", { title, body }).catch(error => {
      console.warn("系统通知发送失败", error);
    });
  } catch (error) {
    console.warn("系统通知发送失败", error);
  }
}

function dispatchTaskCompletionNotification(
  title: string,
  body: string,
  kind: "success" | "warning" | "error" = "success",
  showInApp = true,
) {
  // Notifications are transient, so keep the exact final summary in the run
  // log as the durable in-app record. CDN Trace evidence is summarized with
  // the CDN task; no automatic ProxyIP follow-up task is launched.
  const summary = body.trim();
  addLog(`本轮结果通知：${title}${summary ? `：${summary}` : ""}`);
  if (showInApp) addToast(`${title}：${body}`, kind);
  dispatchSystemNotification(title, body);
}

function notifyCDNTaskCompletion(summary: ScanSummary) {
  // A declined preflight has no completed work to report. In particular, it
  // must not generate a fake route count of zero.
  if (summary.stopped && summary.total === 0 && !summary.serviceError) return;
  const english = isEnglishNotificationLocale();
  const failed = Boolean(summary.serviceError);
  const title = english
    ? (failed ? "CDN scan error" : summary.stopped ? "CDN scan stopped" : "CDN scan complete")
    : (failed ? "CDN 检测异常" : summary.stopped ? "CDN 检测已停止" : "CDN 检测完成");
  const bodyParts: string[] = [];
  if (!failed || summary.total > 0 || summary.alive > 0) {
    bodyParts.push(english
      ? `Available ${summary.alive}/${summary.total}${summary.speedTestEnabled === false ? " · speed test off" : ` · qualified ${summary.qualified}`}`
      : `可用 ${summary.alive}/${summary.total}${summary.speedTestEnabled === false ? " · 已关闭下载测速" : ` · 达标 ${summary.qualified}`}`);
  }
  if (failed) bodyParts.push(english ? "The scan failed; see application logs for details" : "检测未完成，详情请查看运行日志");
  const routeText = activeRunRouteDetectionEnabled
    ? routeNotificationText(countCDNRouteNotificationStats(summary))
    : "";
  if (routeText) bodyParts.push(routeText);
  dispatchTaskCompletionNotification(title, bodyParts.join(" · ") || (english ? "No results were produced" : "本次未产生检测结果"), failed ? "warning" : summary.stopped ? "warning" : "success", !failed || !activeRunHasError);
}

function notifyCDNAndProxyIPTaskCompletion(cdn: ScanSummary | null, proxy: ProxyIPTaskSummary) {
  const english = isEnglishNotificationLocale();
  const failed = Boolean(proxy.serviceError);
  const cancelledBeforeCandidates = proxy.stopped && proxy.total === 0 && !failed;
  const title = english
    ? (failed ? "CDN + ProxyIP scan incomplete" : proxy.stopped ? "CDN + ProxyIP scan stopped" : "CDN + ProxyIP scan complete")
    : (failed ? "CDN + ProxyIP 检测未完成" : proxy.stopped ? "CDN + ProxyIP 检测已停止" : "CDN + ProxyIP 检测完成");
  const bodyParts: string[] = [];
  if (cdn) {
    bodyParts.push(english
      ? `CDN available ${cdn.alive}/${cdn.total}${cdn.speedTestEnabled === false ? "" : ` · qualified ${cdn.qualified}`}`
      : `CDN 可用 ${cdn.alive}/${cdn.total}${cdn.speedTestEnabled === false ? "" : ` · 达标 ${cdn.qualified}`}`);
  }
  if (failed) {
    if (proxy.total > 0) bodyParts.push(english ? `ProxyIP partial valid ${proxy.success}/${proxy.total}` : `ProxyIP 部分结果有效 ${proxy.success}/${proxy.total}`);
    bodyParts.push(english ? "ProxyIP stage failed; see application logs" : "ProxyIP 阶段异常，详情请查看运行日志");
  } else if (cancelledBeforeCandidates) {
    bodyParts.push(english ? "ProxyIP stage cancelled before candidate checks" : "ProxyIP 阶段在候选探测前已取消");
  } else {
    bodyParts.push(english
      ? `ProxyIP valid ${proxy.success}/${proxy.total}`
      : `ProxyIP 有效 ${proxy.success}/${proxy.total}`);
    const errors = (proxy.runtimeErrors || 0) + (proxy.resolveErrors || 0);
    if (errors > 0) bodyParts.push(english ? `errors ${errors}` : `异常 ${errors}`);
    if ((proxy.skipped || 0) > 0) bodyParts.push(english ? `skipped ${proxy.skipped}` : `跳过 ${proxy.skipped}`);
  }
  const routeText = activeRunRouteDetectionEnabled
    ? routeNotificationText(countCombinedCDNProxyIPRouteNotificationStats(cdn, proxy))
    : "";
  if (routeText) bodyParts.push(routeText);
  const proxyHasIssues = (proxy.runtimeErrors || 0) + (proxy.resolveErrors || 0) > 0 || (proxy.total > 0 && proxy.success === 0);
  dispatchTaskCompletionNotification(title, bodyParts.join(" · "), failed || proxy.stopped || proxyHasIssues ? "warning" : "success", !failed || !activeRunHasError);
}

function notifyProxyIPTaskCompletion(summary: ProxyIPTaskSummary) {
  if (summary.stopped && summary.total === 0 && !summary.serviceError) return;
  const english = isEnglishNotificationLocale();
  const failed = Boolean(summary.serviceError);
  const title = english
    ? (failed ? "ProxyIP check error" : summary.stopped ? "ProxyIP check stopped" : "ProxyIP check complete")
    : (failed ? "ProxyIP 检测异常" : summary.stopped ? "ProxyIP 检测已停止" : "ProxyIP 检测完成");
  const bodyParts: string[] = [];
  if (!failed || summary.total > 0) {
    bodyParts.push(failed
      ? (english ? `Partial valid ${summary.success}/${summary.total}` : `部分结果有效 ${summary.success}/${summary.total}`)
      : english ? `Valid ${summary.success}/${summary.total}` : `有效 ${summary.success}/${summary.total}`);
  }
  if (failed) bodyParts.push(english ? "The check service did not return a complete result; see application logs" : "检测服务未返回完整结果，详情请查看运行日志");
  const routeText = activeRunRouteDetectionEnabled
    ? routeNotificationText(countProxyIPRouteNotificationStats(summary))
    : "";
  if (routeText) bodyParts.push(routeText);
  const proxyHasIssues = (summary.runtimeErrors || 0) + (summary.resolveErrors || 0) > 0 || (summary.total > 0 && summary.success === 0);
  dispatchTaskCompletionNotification(title, bodyParts.join(" · "), failed || summary.stopped || proxyHasIssues ? "warning" : "success", !failed || !activeRunHasError);
}

function notifyMihomoTaskCompletion(summary: MihomoSummary) {
  if (summary.total === 0 && summary.stopped && !summary.serviceError) return;
  const english = isEnglishNotificationLocale();
  const failed = Boolean(summary.serviceError);
  const passed = summary.mode === "proxyip" && summary.candidateSuccess !== undefined ? summary.candidateSuccess : summary.success;
  const total = summary.mode === "proxyip" && summary.candidateTotal !== undefined ? summary.candidateTotal : summary.total;
  const title = english
    ? (failed ? "Mihomo check error" : summary.stopped ? "Mihomo check stopped" : "Mihomo check complete")
    : (failed ? "Mihomo 实测异常" : summary.stopped ? "Mihomo 实测已停止" : "Mihomo 实测完成");
  const bodyParts: string[] = [];
  if (!failed || summary.total > 0) {
    bodyParts.push(failed
      ? (english ? `Partial passed ${passed}/${total}` : `部分结果测活通过 ${passed}/${total}`)
      : english
        ? `Passed ${passed}/${total} · transport failures ${summary.transportFailures || 0}`
        : `测活通过 ${passed}/${total} · 传输失败 ${summary.transportFailures || 0}`);
  }
  if (failed) bodyParts.push(english ? "The check did not complete; see application logs" : "检测未完成，详情请查看运行日志");
  if (activeRunRouteDetectionEnabled && (summary.premiumRouteChecked || 0) > 0) {
    const routeText = routeNotificationText({ checked: summary.premiumRouteChecked || 0, matched: summary.premiumRouteMatches || 0 });
    if (routeText) bodyParts.push(routeText);
  }
  const mihomoHasIssues = summary.total > 0 && passed === 0;
  dispatchTaskCompletionNotification(title, bodyParts.join(" · "), failed || summary.stopped || mihomoHasIssues ? "warning" : "success", !failed || !activeRunHasError);
}

function addLog(message: string) {
  storeLogMessage(message);
  // Log messages belong in the log drawer, never in the compact progress dock.
  // In particular, ISP lookup logs can contain long explanations that distort
  // the dock layout and leave a stale phase label until the next progress event.
  if (logDrawerBackdrop.hidden) {
    unreadLogCount++;
    const level = classifyUnreadLogLevel(message);
    if (level === "error" || (level === "warning" && unreadLogLevel === "normal")) {
      unreadLogLevel = level;
    }
    scheduleUnreadLogUI();
  } else {
    scheduleLogRender(message);
  }
  const kind = toastKind(message);
  if (kind) addToast(message, kind);
}

function updateProgress(p: ScanProgress) {
  if (p.phase === "prepare") setMetricOutcomeTone("neutral");
  const isIPInfoPhase = p.phase === "ipinfo" || p.phase === "isp" || p.phase === "geoip" || p.phase === "enrich";
  const speedReachedTarget = taskMode === "cdn" && p.phase === "speed" && (
    (p.total > 0 && p.done >= p.total) ||
    (!lastScanDownloadTestAll && lastScanRequestNum > 0 && p.qualified >= lastScanRequestNum)
  );
  // CDN 的测速与运营商查询是两个独立阶段：测速阶段结束时到 100%，
  // 后端切换到 ISP 阶段后，进度从 0% 重新计算，不做跨阶段权重合并。
  let percent = p.total > 0 ? Math.min(100, Math.round(p.done / p.total * 100)) : 0;
  if (speedReachedTarget) {
    // 达到优选数量即视为测速阶段完成，即使没有测速剩余候选也不再派发。
    percent = 100;
  } else if (isIPInfoPhase) {
    // 运营商查询按真实已完成数量独立显示 0%–100%。批量 API 仍按批次返回进度。
    percent = p.total > 0 ? Math.min(100, Math.round(p.done / p.total * 100)) : 0;
  }
  if (taskMode === "proxyip" || (taskMode === "cdn" && activeResultScanMode !== "cdn" && lastSummary !== null)) {
    if (p.phase === "prepare") percent = 0;
    else if (p.phase === "resolve") percent = Math.round(percent * 0.15);
    else if (p.phase === "proxyip-local") percent = 5 + Math.round(percent * 0.75);
    else if (p.phase === "proxyip-online") percent = 80 + Math.round(percent * 0.18);
    else if (p.phase === "proxyip") percent = 15 + Math.round(percent * 0.85);
  } else if (taskMode === "mihomo") {
    const stagePercent = p.total > 0 ? Math.min(100, Math.round(p.done / p.total * 100)) : 0;
    const proxyIP = mihomoMode === "proxyip";
    if (p.phase === "mihomo-inspect-fetch") percent = Math.round(stagePercent * 0.04);
    else if (p.phase === "mihomo-inspect-parse") percent = 4 + Math.round(stagePercent * 0.05);
    else if (p.phase === "mihomo-inspect-complete") percent = 9;
    else if (p.phase === "prepare") percent = 0;
    else if (p.phase === "mihomo-fetch") percent = Math.round(stagePercent * 0.05);
    else if (p.phase === "mihomo-resolve") percent = Math.round(stagePercent * 0.03);
    else if (p.phase === "mihomo-preflight") percent = 3 + Math.round(stagePercent * 0.07);
    else if (p.phase === "mihomo-parse") percent = (proxyIP ? 10 : 5) + Math.round(stagePercent * (proxyIP ? 3 : 7) / 100);
    else if (p.phase === "mihomo-build") percent = 14;
    else if (p.phase === "mihomo") percent = 15 + Math.round(stagePercent * 0.72 / 1);
    else if (p.phase === "mihomo-enrich") percent = 88 + Math.round(stagePercent * 0.08);
    else if (p.phase === "mihomo-finalize") percent = 97 + Math.round(stagePercent * 0.02);
    else if (p.phase === "complete") percent = 100;
  }
  if (taskMode === "mihomo") {
    if (p.phase === "complete") {
      percent = 100;
      mihomoProgressMax = 100;
    } else {
      percent = Math.min(99, Math.max(percent, mihomoProgressMax));
      mihomoProgressMax = percent;
    }
  }
  byId<HTMLElement>("dockProgress").style.width = `${percent}%`;
  startButton.style.setProperty("--scan-progress", `${percent}%`);
  mobileDockPercent.textContent = `${percent}%`;
  byId<HTMLElement>("dockPercent").textContent = `${percent}%`;

  const isCDNPostProxyCheck = taskMode === "cdn" && activeResultScanMode !== "cdn" && lastSummary !== null && (p.phase === "resolve" || p.phase === "proxyip");
  const phaseTitles: Record<string, string> = {
    prepare: taskMode === "proxyip" ? "准备 ProxyIP 检测任务" : taskMode === "mihomo" ? "准备 Mihomo 检测" : "准备测速任务",
    latency: "TCP / HTTP 延迟检测",
    speed: speedReachedTarget ? "下载测速已完成" : "下载速度测试",
    ipinfo: "IP 归属与运营商查询",
    isp: "IP 归属与运营商查询",
    geoip: "IP 归属与运营商查询",
    enrich: "IP 归属与运营商查询",
    "premium-route": "线路检测中",
    resolve: "候选 DNS 解析",
    proxyip: isCDNPostProxyCheck ? "CDN ProxyIP 检测中" : "ProxyIP 检测",
    "proxyip-local": "ProxyIP 本地检测",
    "proxyip-online": "在线 API 兜底检测",
    mihomo: "Mihomo 真实代理检测",
    "mihomo-inspect-fetch": "下载订阅内容",
    "mihomo-inspect-parse": "解析订阅节点",
    "mihomo-inspect-complete": "订阅解析完成",
    "mihomo-fetch": "获取 Mihomo 订阅",
    "mihomo-parse": "生成检测节点",
    "mihomo-build": "生成 Mihomo 检测任务",
    "mihomo-resolve": "准备 ProxyIP 候选",
    "mihomo-preflight": "筛选 ProxyIP 候选",
    "mihomo-enrich": "补充出口 IP 情报",
    "mihomo-finalize": "整理检测结果",
    complete: taskMode === "proxyip" ? "ProxyIP 检测完成" : taskMode === "mihomo" ? "Mihomo 实测完成" : "测速完成",
  };
  const isLocalDNS = p.message && p.message.indexOf("本机 DNS") === 0;
  const title = p.phase === "resolve" && (taskMode === "proxyip" || isCDNPostProxyCheck) && isLocalDNS
    ? "本机 DNS 解析"
    : p.phase === "resolve" && (taskMode === "proxyip" || isCDNPostProxyCheck)
      ? "Worker DNS 解析"
      : phaseTitles[p.phase] || (taskMode === "proxyip" ? "检测服务进行中" : taskMode === "mihomo" ? "Mihomo 检测进行中" : "测速进行中");
  const dockState = byId<HTMLElement>("dockState");
  dockState.dataset.rawText = title;
  dockState.textContent = t(title);
  if (isCompactWorkspace()) {
    startButtonLabel.dataset.rawText = title;
    startButtonLabel.textContent = t(title);
  } else {
    startButtonLabel.dataset.rawText = starting ? "准备中" : stopping ? "正在停止" : "检测中";
    startButtonLabel.textContent = t(startButtonLabel.dataset.rawText);
  }

  let dockDetailText = "";
  if (p.phase === "prepare") {
    dockDetailText = p.message || "正在读取 IP 数据";
  } else if (p.phase === "mihomo-inspect-fetch" || p.phase === "mihomo-inspect-parse" || p.phase === "mihomo-inspect-complete") {
    dockDetailText = p.message || "正在获取并解析订阅";
  } else if (p.phase === "latency") {
    dockDetailText = `已检测 ${p.done.toLocaleString()} / ${p.total.toLocaleString()} 个 IP:端口目标 · 存活 ${p.alive.toLocaleString()} 个`;
  } else if (isIPInfoPhase) {
    // Keep the dock concise. Full ISP lookup messages remain available in logs.
    dockDetailText = p.total > 0
      ? `已查询 ${p.done.toLocaleString()} / ${p.total.toLocaleString()} 个节点`
      : "正在查询节点归属与运营商";
  } else if (p.phase === "premium-route") {
    dockDetailText = p.message || (p.total > 0 ? `线路检测 ${p.done.toLocaleString()}/${p.total.toLocaleString()}` : "正在分析逐跳响应与 ASN 前缀");
  } else if (p.phase === "speed") {
    dockDetailText = speedReachedTarget
      ? `测速阶段已完成 · 达标 ${p.qualified.toLocaleString()} 个 · 进度 100%`
      : `已测速 ${p.done.toLocaleString()} / ${p.total.toLocaleString()} · 存活 ${p.alive.toLocaleString()} · 达标 ${p.qualified.toLocaleString()} 个`;
  } else if (p.phase === "resolve" || p.phase === "proxyip" || p.phase === "proxyip-local" || p.phase === "proxyip-online" || p.phase === "mihomo-resolve" || p.phase === "mihomo-preflight" || p.phase === "mihomo-fetch" || p.phase === "mihomo-parse" || p.phase === "mihomo-build" || p.phase === "mihomo-enrich" || p.phase === "mihomo-finalize") {
    dockDetailText = p.message || `${p.done.toLocaleString()} / ${p.total.toLocaleString()}`;
  }
  if (dockDetailText) {
    const dockDetail = byId<HTMLElement>("dockDetail");
    dockDetail.dataset.rawText = dockDetailText;
    delete dockDetail.dataset.rawMessage;
    dockDetail.textContent = t(dockDetailText);
  }
  if (p.phase === "complete") {
    byId<HTMLElement>("dockProgress").style.width = "100%";
    startButton.style.setProperty("--scan-progress", "100%");
    mobileDockPercent.textContent = "100%";
    byId<HTMLElement>("dockPercent").textContent = "100%";
  }

  // 仅在各自模式的主检测阶段更新顶部统计，避免 CDN 附带的 ProxyIP 检测或准备阶段覆盖结果计数
  if (taskMode === "cdn") {
    if (activeResultScanMode === "cdn" || lastSummary === null) {
      byId<HTMLElement>("metricQualifiedLimit").hidden = true;
      if (p.phase === "latency") {
        byId<HTMLElement>("metricTotal").textContent = p.total.toLocaleString();
        byId<HTMLElement>("metricAlive").textContent = p.alive.toLocaleString();
        byId<HTMLElement>("metricQualified").textContent = checked("downloadTestEnabled") ? p.qualified.toLocaleString() : "未测速";
      } else if (p.phase === "speed") {
        byId<HTMLElement>("metricAlive").textContent = p.alive.toLocaleString();
        byId<HTMLElement>("metricQualified").textContent = p.qualified.toLocaleString();
      }
    } else if (p.phase === "complete") {
      const speedNotRun = lastSummary.alive > 0 && lastSummary.results.length > 0 && !lastSummary.results.some(item => item.speedTested);
      byId<HTMLElement>("metricTotal").textContent = lastSummary.total.toLocaleString();
      byId<HTMLElement>("metricAlive").textContent = lastSummary.alive.toLocaleString();
      byId<HTMLElement>("metricQualified").textContent = speedNotRun ? "未测速" : lastSummary.qualified.toLocaleString();
    }
  } else if (taskMode === "proxyip" && (
    p.phase === "prepare" || p.phase === "resolve" || p.phase === "proxyip"
    || p.phase === "proxyip-local" || p.phase === "proxyip-online" || p.phase === "complete"
  )) {
    const total = proxyIPProgressTotal > 0 ? proxyIPProgressTotal : p.total;
    if (total > 0) byId<HTMLElement>("metricTotal").textContent = total.toLocaleString();
    byId<HTMLElement>("metricAlive").textContent = p.alive.toLocaleString();
    byId<HTMLElement>("metricQualified").textContent = p.qualified.toLocaleString();
  } else if (taskMode === "mihomo" && p.phase === "mihomo") {
    byId<HTMLElement>("metricTotal").textContent = p.total.toLocaleString();
    byId<HTMLElement>("metricAlive").textContent = p.alive.toLocaleString();
    byId<HTMLElement>("metricQualified").textContent = p.qualified.toLocaleString();
  }
}

const selectedCountryFilters = new Map<ResultMode, Set<string>>();
type ProxyIPFilterFacet = "network" | "status" | "stack" | "route";
type CDNFilterFacet = "network" | "proxyip" | "native" | "official" | "speed" | "tls" | "route";
type MihomoFilterFacet = "host" | "network" | "route" | "speed" | "protocol";
type MihomoUnlockService = "chatgpt" | "youtube" | "netflix" | "disney" | "gemini" | "tiktok" | "x" | "muse";
type MihomoUnlockState = "available" | "partial" | "restricted" | "unavailable" | "unknown" | "not_tested";
type ResultFilterTab = "country" | ProxyIPFilterFacet | CDNFilterFacet | MihomoFilterFacet | "unlock";
const selectedProxyIPFacetFilters: Record<ProxyIPFilterFacet, Set<string>> = {
  network: new Set<string>(),
  status: new Set<string>(),
  stack: new Set<string>(),
  route: new Set<string>(),
};
const selectedCDNFacetFilters: Record<CDNFilterFacet, Set<string>> = {
  network: new Set<string>(),
  proxyip: new Set<string>(),
  native: new Set<string>(),
  official: new Set<string>(),
  speed: new Set<string>(),
  tls: new Set<string>(),
  route: new Set<string>(),
};
const selectedMihomoFacetFilters: Record<MihomoFilterFacet, Set<string>> = {
  host: new Set<string>(),
  network: new Set<string>(),
  route: new Set<string>(),
  speed: new Set<string>(),
  protocol: new Set<string>(),
};
const mihomoUnlockServices: Array<{ key: MihomoUnlockService; label: string; checkKey: string }> = [
  { key: "chatgpt", label: "ChatGPT", checkKey: "openai" },
  { key: "youtube", label: "YouTube", checkKey: "youtube" },
  { key: "netflix", label: "Netflix", checkKey: "netflix" },
  { key: "disney", label: "Disney+", checkKey: "disney" },
  { key: "gemini", label: "Gemini", checkKey: "gemini" },
  { key: "tiktok", label: "TikTok", checkKey: "tiktok" },
  { key: "x", label: "X", checkKey: "x" },
  { key: "muse", label: "Muse AI", checkKey: "muse" },
];
const mihomoUnlockStateLabels: Record<MihomoUnlockState, string> = {
  available: "可用",
  partial: "部分可用",
  restricted: "受限",
  unavailable: "不可用",
  unknown: "待确认",
  not_tested: "未检测",
};
const selectedMihomoUnlockFilters: Record<MihomoUnlockService, Set<MihomoUnlockState>> = {
  chatgpt: new Set<MihomoUnlockState>(),
  youtube: new Set<MihomoUnlockState>(),
  netflix: new Set<MihomoUnlockState>(),
  disney: new Set<MihomoUnlockState>(),
  gemini: new Set<MihomoUnlockState>(),
  tiktok: new Set<MihomoUnlockState>(),
  x: new Set<MihomoUnlockState>(),
  muse: new Set<MihomoUnlockState>(),
};
let activeResultFilterTab: ResultFilterTab = "country";
function proxyIPFilterStatus(item: ProxyIPWorkerResult): string {
  if (item.skipped) return "skipped";
  if (item.runtime_error) return "error";
  return item.success ? "valid" : "invalid";
}
function proxyIPFilterStack(item: ProxyIPWorkerResult): string {
  const value = (item.inferred_stack || "").toLowerCase();
  if (value === "dual_stack" || item.dual_stack === true) return "dual_stack";
  if (value === "ipv4_only" || (item.supports_ipv4 === true && item.supports_ipv6 !== true)) return "ipv4_only";
  if (value === "ipv6_only" || (item.supports_ipv6 === true && item.supports_ipv4 !== true)) return "ipv6_only";
  return "unknown";
}
function cdnFilterNetwork(item: ScanResult): string {
  return (item.ispType || "").trim().toLocaleLowerCase() || "__unknown__";
}
function cdnFilterProxyIPStatus(item: ScanResult): string {
  const status = item.proxyIPStatus || "untested";
  return status === "valid" || status === "invalid" || status === "skipped" ? status : "untested";
}
function cdnFilterNative(item: ScanResult): string {
  return !item.ipNativeKnown ? "unknown" : item.ipNative ? "native" : "broadcast";
}
function cdnFilterOfficial(item: ScanResult): string {
  return !item.cloudflareIPKnown ? "unknown" : item.cloudflareOfficial ? "official" : "non_official";
}
function cdnFilterSpeed(item: ScanResult): string {
  return !item.speedTested ? "untested" : item.qualified ? "qualified" : "unqualified";
}
type RouteTier = "premium" | "egress";

function normalizeRouteASN(asn?: string): string {
  const clean = (asn || "").trim().toUpperCase();
  if (!clean) return "";
  return clean.startsWith("AS") ? clean : /^\d+$/.test(clean) ? `AS${clean}` : clean;
}

function cleanRouteLineText(raw?: string): string {
  return (raw || "")
    .replace(/\s*[·•-]?\s*#\d+\b/g, "")
    .replace(/[（(]\s*AS\d+\s*[）)]/gi, "")
    .trim();
}

type RouteCarrier = "mobile" | "unicom" | "telecom" | "broadnet" | "cernet" | "cstnet" | "other";

function classifyRouteNode(
  asn?: string,
  rawLine?: string,
  hasCUII = false,
): { line: string; tier: RouteTier; carrier: RouteCarrier } | null {
  const normASN = normalizeRouteASN(asn);
  const cleaned = cleanRouteLineText(rawLine);

  switch (normASN) {
    case "AS58807": return { line: "CMIN2", tier: "premium", carrier: "mobile" };
    case "AS58453": return { line: "CMI", tier: "egress", carrier: "mobile" };
    case "AS4809":  return { line: "CN2", tier: "premium", carrier: "telecom" };
    case "AS23764": return { line: "CTGNet", tier: "premium", carrier: "telecom" };
    case "AS4134":  return { line: "163", tier: "egress", carrier: "telecom" };
    case "AS9929":  return { line: "9929", tier: "premium", carrier: "unicom" };
    case "AS10099": return { line: "CUG", tier: hasCUII ? "premium" : "egress", carrier: "unicom" };
    case "AS4837":  return { line: "169", tier: "egress", carrier: "unicom" };
    case "AS7641":
    case "AS146788": return { line: "CBNET", tier: "egress", carrier: "broadnet" };
    case "AS4538":  return { line: "CERNET", tier: "egress", carrier: "cernet" };
    case "AS23910":
    case "AS23911":
    case "AS24348": return { line: "CERNET2", tier: "egress", carrier: "cernet" };
    case "AS7497":  return { line: "CSTNET", tier: "egress", carrier: "cstnet" };
  }

  const upper = cleaned.toUpperCase();
  if (!upper) return null;
  if (upper.includes("CMIN2")) return { line: "CMIN2", tier: "premium", carrier: "mobile" };
  if (upper === "CMI" || /\bCMI\b/.test(upper)) return { line: "CMI", tier: "egress", carrier: "mobile" };
  if (upper.includes("CTG")) return { line: "CTGNet", tier: "premium", carrier: "telecom" };
  if (upper.includes("CN2")) return { line: "CN2", tier: "premium", carrier: "telecom" };
  if (upper.includes("163") || upper.includes("CHINANET")) return { line: "163", tier: "egress", carrier: "telecom" };
  if (upper.includes("9929") || upper.includes("CUII")) return { line: "9929", tier: "premium", carrier: "unicom" };
  if (upper.includes("CUG")) return { line: "CUG", tier: hasCUII ? "premium" : "egress", carrier: "unicom" };
  if (upper.includes("169")) return { line: "169", tier: "egress", carrier: "unicom" };
  if (upper.includes("CBN") || upper.includes("CBNET") || upper.includes("BROADNET") || cleaned.includes("广电")) {
    return { line: "CBNET", tier: "egress", carrier: "broadnet" };
  }
  if (upper.includes("CERNET2")) return { line: "CERNET2", tier: "egress", carrier: "cernet" };
  if (upper.includes("CERNET") || cleaned.includes("教育网")) return { line: "CERNET", tier: "egress", carrier: "cernet" };
  if (upper.includes("CSTNET") || cleaned.includes("科技网")) return { line: "CSTNET", tier: "egress", carrier: "cstnet" };

  return { line: cleaned || normASN, tier: "premium", carrier: "other" };
}

function carrierShortName(carrier: RouteCarrier): string {
  switch (carrier) {
    case "mobile": return "移动";
    case "unicom": return "联通";
    case "telecom": return "电信";
    case "broadnet": return "广电";
    case "cernet": return "教育网";
    case "cstnet": return "科技网";
    default: return "";
  }
}

function carrierInlineSVGMarkup(carrier: RouteCarrier, fallbackSVG: string): string {
  switch (carrier) {
    case "mobile":
      return '<svg viewBox="0 0 24 24" aria-hidden="true"><circle cx="12" cy="12" r="8.5"/><path d="M6.8 14.2c0-3 2.3-5.2 5.2-5.2 1.8 0 3.1.8 4 2.1M17.2 9.8c0 3-2.3 5.2-5.2 5.2-1.8 0-3.1-.8-4-2.1"/></svg>';
    case "unicom":
      return '<svg viewBox="0 0 24 24" aria-hidden="true"><rect x="3.8" y="8.6" width="16.4" height="6.8" rx="3.4" transform="rotate(45 12 12)"/><rect x="3.8" y="8.6" width="16.4" height="6.8" rx="3.4" transform="rotate(-45 12 12)"/></svg>';
    case "telecom":
      return '<svg viewBox="0 0 24 24" aria-hidden="true"><path d="M16.5 6.4a7.6 7.6 0 1 0 0 11.2"/><path d="M10.8 9.2c2.4-.7 5.5.2 7.7 2.1M10 13.2c2.7-.7 5.8.1 8 1.9"/></svg>';
    case "broadnet":
      return '<svg viewBox="0 0 24 24" aria-hidden="true"><circle cx="12" cy="12" r="8.5"/><path d="M8.5 14.5v-2.8M12 15v-6M15.5 14.5v-4.2"/></svg>';
    case "cernet":
      // 教育网：极简学术帽轮廓
      return '<svg viewBox="0 0 24 24" aria-hidden="true"><path d="M3 10l9-4.5L21 10l-9 4.5L3 10Z"/><path d="M7 12.2v4.3c0 1.4 2.2 2.5 5 2.5s5-1.1 5-2.5v-4.3"/></svg>';
    case "cstnet":
      // 科技网：极简科研网节点
      return '<svg viewBox="0 0 24 24" aria-hidden="true"><circle cx="12" cy="12" r="8"/><circle cx="12" cy="12" r="2.2" class="svg-dot"/><path d="M6.8 6.8 10.4 10.4M17.2 6.8 13.6 10.4M6.8 17.2 10.4 13.6M17.2 17.2 13.6 13.6"/></svg>';
    default:
      return fallbackSVG;
  }
}

function createCarrierIconNode(carrier: RouteCarrier, fallbackSVG: string): HTMLElement | SVGElement {
  const inlineWrap = document.createElement("span");
  inlineWrap.className = "premium-route-badge-icon";
  inlineWrap.setAttribute("aria-hidden", "true");
  inlineWrap.innerHTML = carrierInlineSVGMarkup(carrier, fallbackSVG);
  const inlineSVG = inlineWrap.firstElementChild as SVGElement | null;

  // 仅四大商业运营商优先读取 public/carrier-icons/；教育网/科技网直接走轻量内联 SVG，零多余请求
  const hasExternalFile = carrier === "mobile" || carrier === "unicom" || carrier === "telecom" || carrier === "broadnet";
  if (!hasExternalFile) return inlineSVG || inlineWrap;

  const img = document.createElement("img");
  img.className = "carrier-brand-image";
  img.alt = "";
  img.decoding = "async";
  img.dataset.brand = carrier;
  img.dataset.format = "svg";
  img.src = `/carrier-icons/${encodeURIComponent(carrier)}.svg`;
  img.addEventListener("error", () => {
    if (img.dataset.format === "svg") {
      img.dataset.format = "png";
      img.src = `/carrier-icons/${encodeURIComponent(carrier)}.png`;
      return;
    }
    if (inlineSVG) img.replaceWith(inlineSVG);
    else img.replaceWith(inlineWrap);
  });
  return img;
}

function isPremiumTierSegment(segment: PremiumRouteSegment, hasCUII = false): boolean {
  if (segment.routeTier === "premium") return true;
  if (segment.routeTier === "egress") return false;
  const info = classifyRouteNode(segment.asn, segment.line, hasCUII);
  return info ? info.tier === "premium" : false;
}

function buildDisplayRouteSegments(
  segments: PremiumRouteSegment[] | undefined,
  hopDetails: PremiumRouteHop[] | undefined,
  pathEndTTL: number,
): Array<PremiumRouteSegment & { tier: RouteTier; carrier: RouteCarrier }> {
  const observed = hopDetails || [];
  const hasCUII = (segments || []).some(s => normalizeRouteASN(s.asn) === "AS9929")
    || observed.some(h => normalizeRouteASN(h.asn) === "AS9929");

  type TaggedSpan = PremiumRouteSegment & { tier: RouteTier; carrier: RouteCarrier };
  const byTTL = new Map<number, TaggedSpan>();

  for (const seg of segments || []) {
    if (!Number.isFinite(seg.hopStart) || seg.hopStart <= 0) continue;
    const start = Math.max(1, seg.hopStart);
    const end = Math.min(pathEndTTL || seg.hopEnd || start, Math.max(start, seg.hopEnd || start));
    const classified = classifyRouteNode(seg.asn, seg.line, hasCUII);
    const line = classified ? classified.line : cleanRouteLineText(seg.line || seg.asn);
    const tier: RouteTier = seg.routeTier || (classified ? classified.tier : "egress");
    const carrier: RouteCarrier = classified ? classified.carrier
      : (["mobile", "unicom", "telecom", "broadnet", "cernet", "cstnet"].includes(seg.color) ? seg.color as RouteCarrier : "other");
    for (let ttl = start; ttl <= end; ttl++) {
      byTTL.set(ttl, { ...seg, line, tier, carrier, hopStart: ttl, hopEnd: ttl });
    }
  }

  for (const hop of observed) {
    if (!Number.isFinite(hop.ttl) || hop.ttl <= 0 || (pathEndTTL > 0 && hop.ttl > pathEndTTL)) continue;
    if (byTTL.has(hop.ttl)) continue;
    const classified = classifyRouteNode(hop.asn, hop.line, hasCUII);
    if (!classified) continue;
    const hopTier: RouteTier = hop.routeTier || classified.tier;
    byTTL.set(hop.ttl, {
      asn: normalizeRouteASN(hop.asn) || classified.line,
      provider: hop.provider || "",
      line: classified.line,
      color: classified.carrier,
      routeType: hopTier === "premium" ? "backbone" : "international",
      routeTier: hopTier,
      hopStart: hop.ttl,
      hopEnd: hop.ttl,
      ripeStatus: hop.ripeStatus,
      tier: hopTier,
      carrier: classified.carrier,
    });
  }

  const orderedTTLs = Array.from(byTTL.keys()).sort((a, b) => a - b);
  const merged: TaggedSpan[] = [];
  for (const ttl of orderedTTLs) {
    const cur = byTTL.get(ttl)!;
    const prev = merged[merged.length - 1];
    if (prev && prev.hopEnd + 1 === ttl && prev.line === cur.line && prev.tier === cur.tier) {
      prev.hopEnd = ttl;
      prev.hopCount = prev.hopEnd - prev.hopStart + 1;
      if (cur.ripeStatus && prev.ripeStatus !== cur.ripeStatus) prev.ripeStatus = "partial";
    } else {
      merged.push({ ...cur, hopCount: 1 });
    }
  }
  return merged;
}

function premiumRouteFacetMatches(
  selected: Set<string>,
  ttlCount: number,
  verification: string | undefined,
  segments: PremiumRouteSegment[] | undefined,
): boolean {
  if (selected.size === 0) return true;
  const groups = new Map<string, Set<string>>();
  for (const token of selected) {
    const separator = token.indexOf(":");
    if (separator <= 0) continue;
    const group = token.slice(0, separator);
    const value = token.slice(separator + 1);
    const values = groups.get(group) || new Set<string>();
    values.add(value);
    groups.set(group, values);
  }

  const level = ttlCount >= 2 ? "multi" : ttlCount === 1 ? "single" : "none";
  const verify = ttlCount > 0 ? (verification || "unverified") : "none";
  const routeSegments = segments || [];
  const hasCUII = routeSegments.some(segment => normalizeRouteASN(segment.asn) === "AS9929");
  const tiers = new Set<RouteTier>(routeSegments.map(segment => isPremiumTierSegment(segment, hasCUII) ? "premium" : "egress"));
  const asns = new Set(routeSegments.map(segment => normalizeRouteASN(segment.asn)).filter(Boolean));

  const selectedTiers = groups.get("tier");
  if (selectedTiers?.size && !Array.from(selectedTiers).some(tier => tiers.has(tier as RouteTier))) return false;
  const selectedLevels = groups.get("level");
  if (selectedLevels?.size && !selectedLevels.has(level)) return false;
  const selectedVerifications = groups.get("verify");
  if (selectedVerifications?.size && !selectedVerifications.has(verify)) return false;
  const selectedASNs = groups.get("asn");
  if (selectedASNs?.size && !Array.from(selectedASNs).some(asn => asns.has(normalizeRouteASN(asn)))) return false;
  return true;
}

function mihomoPremiumRouteTTLCount(evidence?: PremiumRouteEvidence): number {
  const segments = evidence?.segments || [];
  const hasCUII = segments.some(segment => normalizeRouteASN(segment.asn) === "AS9929");
  const premiumSegments = segments.filter(segment => isPremiumTierSegment(segment, hasCUII));
  if (segments.length > 0 && premiumSegments.length === 0) return 0;
  if (premiumSegments.length > 0 && premiumSegments.length === segments.length
    && Number.isFinite(evidence?.matchedTTLCount) && (evidence?.matchedTTLCount || 0) > 0) {
    return evidence!.matchedTTLCount || 0;
  }
  const ttls = new Set<number>();
  for (const segment of premiumSegments) {
    const start = Math.max(1, segment.hopStart || 0);
    const end = Math.max(start, segment.hopEnd || start);
    for (let ttl = start; ttl <= Math.min(end, 64); ttl++) ttls.add(ttl);
  }
  return ttls.size;
}

function mihomoRouteEvidences(item: MihomoResult): PremiumRouteEvidence[] {
  return [item.serverRouteEvidence, item.proxyIPRouteEvidence]
    .filter((evidence): evidence is PremiumRouteEvidence => Boolean(evidence));
}

function mihomoHasPremiumRoute(item: MihomoResult): boolean {
  return mihomoRouteEvidences(item).some(evidence => mihomoPremiumRouteTTLCount(evidence) > 0);
}

function mihomoPremiumRouteFacetMatches(item: MihomoResult, selected: Set<string>): boolean {
  if (selected.size === 0) return true;
  // Keep each path's grade, ASN and RIPE evidence together. A premium Server
  // path must not be combined with an unrelated ProxyIP ASN to satisfy filters.
  return mihomoRouteEvidences(item).some(evidence => premiumRouteFacetMatches(
    selected,
    mihomoPremiumRouteTTLCount(evidence),
    evidence.verification,
    evidence.segments,
  ));
}

function premiumRouteFacetEntries(
  items: Array<{ ttlCount: number; verification?: string; segments?: PremiumRouteSegment[] }>,
  selected: Set<string>,
): { levels: Array<[string, string]>; verifications: Array<[string, string]>; tiers: Array<[string, string]>; asns: Array<[string, string]> } {
  const levels: Array<[string, string]> = [];
  if (items.some(item => item.ttlCount === 1) || selected.has("level:single")) levels.push(["level:single", "单跳线索（1 个 TTL）"]);
  if (items.some(item => item.ttlCount >= 2) || selected.has("level:multi")) levels.push(["level:multi", "多跳证据（≥2 个 TTL）"]);

  const verificationLabels: Record<string, string> = {
    confirmed: "RIPE 吻合",
    partial: "RIPE 部分吻合",
    conflict: "RIPE 冲突",
    unverified: "未复核",
  };
  const verificationValues = new Set<string>();
  for (const item of items) if (item.ttlCount > 0) verificationValues.add(item.verification || "unverified");
  for (const token of selected) if (token.startsWith("verify:")) verificationValues.add(token.slice(7));
  const verifications = Array.from(verificationValues)
    .filter(value => Boolean(verificationLabels[value]))
    .sort((a, b) => ["confirmed", "partial", "conflict", "unverified"].indexOf(a) - ["confirmed", "partial", "conflict", "unverified"].indexOf(b))
    .map(value => [`verify:${value}`, verificationLabels[value]] as [string, string]);

  const tierValues = new Set<string>();
  const asnLabels = new Map<string, string>();
  for (const item of items) {
    const hasCUII = (item.segments || []).some(segment => normalizeRouteASN(segment.asn) === "AS9929");
    for (const segment of item.segments || []) {
      const asn = normalizeRouteASN(segment.asn);
      if (!asn) continue;
      const info = classifyRouteNode(asn, segment.line, hasCUII);
      const tier: RouteTier = segment.routeTier || (info ? info.tier : "egress");
      tierValues.add(tier);
      const line = info?.line || cleanRouteLineText(segment.line) || asn;
      const carrier = carrierShortName(info?.carrier || "other");
      asnLabels.set(asn, [carrier, line, asn].filter(Boolean).join(" · "));
    }
  }
  for (const token of selected) {
    if (token.startsWith("tier:")) tierValues.add(token.slice(5));
    if (token.startsWith("asn:")) {
      const asn = normalizeRouteASN(token.slice(4));
      if (asn && !asnLabels.has(asn)) asnLabels.set(asn, asn);
    }
  }
  const tierOrder: RouteTier[] = ["premium", "egress"];
  const tierLabels: Record<RouteTier, string> = { premium: "精品线路", egress: "普通线路" };
  const tiers = Array.from(tierValues)
    .filter((value): value is RouteTier => value === "premium" || value === "egress")
    .sort((a, b) => tierOrder.indexOf(a) - tierOrder.indexOf(b))
    .map(value => [`tier:${value}`, tierLabels[value]] as [string, string]);
  const asns = Array.from(asnLabels.entries())
    .sort((a, b) => naturalCollator.compare(a[1], b[1]))
    .map(([asn, label]) => [`asn:${asn}`, label] as [string, string]);
  return { levels, verifications, tiers, asns };
}

function mihomoFilterHost(item: MihomoResult): string {
  const value = (item.host || "").trim().toLocaleLowerCase();
  return value || "__unknown__";
}
function mihomoFilterNetwork(item: MihomoResult): string {
  const value = (item.nonCFExitNetworkType || "").trim().toLocaleLowerCase();
  return !value || ["unknown", "未获取", "未知", "—", "-"].includes(value) ? "__unknown__" : value;
}
function mihomoFilterSpeed(item: MihomoResult): string {
  const state = mihomoSpeedPresentation(item).status;
  return state === "测速成功" ? "success" : state === "未测速" ? "untested" : "failed";
}
function mihomoUnlockFilterState(item: MihomoResult, service: MihomoUnlockService): MihomoUnlockState {
  const check = item.checks?.[mihomoUnlockServices.find(entry => entry.key === service)?.checkKey || service];
  if (service === "chatgpt") {
    if (item.openAIClient) return "available";
    if (item.openAIWeb) return "partial";
    const hasOpenAITests = [item.checks?.openai_cookies, item.checks?.openai_ios].some(value => Boolean(value && value.status !== "not_tested"));
    if (!hasOpenAITests) return "not_tested";
    const tag = mihomoOpenAITag(item);
    if (tag === "GPT⁺") return "available";
    if (tag === "GPT") return "partial";
    if (tag === "GPT ×") return "restricted";
    return "unknown";
  }
  if (!check || check.status === "not_tested") return "not_tested";
  if (service === "youtube") {
    switch (mihomoYouTubeState(item)) {
      case "premium": return "available";
      case "no-premium": return "partial";
      case "restricted": return "restricted";
      default: return "unknown";
    }
  }
  if (service === "netflix") {
    if (item.netflix && check.status === "available") return "available";
    if (["restricted", "unavailable"].includes(check.status)) return "restricted";
    return "unknown";
  }
  if (service === "disney") {
    if (item.disney) return "available";
    if (item.disneySoon) return "partial";
    if (item.disneyKnown || item.disneyBanned || ["restricted", "unavailable"].includes(check.status)) return "restricted";
    return "unknown";
  }
  if (service === "gemini") {
    const raw = (item.gemini || "").trim();
    if (raw.includes("地区不支持")) return "restricted";
    if (raw.includes("疑似")) return "unknown";
    if (check.status === "available") return "available";
    if (check.status === "partial") return "partial";
    if (["restricted", "unavailable"].includes(check.status)) return "restricted";
    return "unknown";
  }
  if (service === "tiktok") {
    if (item.tiktok && check.status === "available") return "available";
    if (item.tiktok && check.status === "partial") return "partial";
    return "unknown";
  }
  if (service === "x") {
    if (item.x && check.status === "available") return "available";
    if (check.status === "unavailable") return "unavailable";
    if (check.status === "restricted") return "restricted";
    return "unknown";
  }
  if (service === "muse") {
    if (check.status === "available") return "available";
    if (check.status === "suspect" || check.status === "partial") return "partial";
    if (check.status === "restricted" || check.status === "unavailable") return "restricted";
    return "unknown";
  }
  return "unknown";
}
function countryValuesForResult(mode: ResultMode, item: ResultItem): string[] {
  const normalize = (val?: string) => (val || "").trim();
  if (mode === "cdn") return [normalize((item as ScanResult).country)].filter(Boolean);
  if (mode === "proxyip") return Array.from(new Set(workerExitRecords(item as ProxyIPWorkerResult).map(exit => normalize(exit.country)).filter(Boolean)));
  const location = normalize((item as MihomoResult).cfLocation);
  return location ? [location.split(/[|,，/·]/)[0].trim()].filter(Boolean) : [];
}
function passesCountryFilter(mode: ResultMode, item: ResultItem): boolean {
  const selected = selectedCountryFilters.get(mode);
  if (!selected || selected.size === 0) return true;
  return countryValuesForResult(mode, item).some(country => selected.has(country));
}
function allCountriesForMode(mode: ResultMode): string[] {
  const items: ResultItem[] = mode === "cdn"
    ? (lastSummary ? lastSummary.results : [])
    : mode === "proxyip"
      ? (lastProxyIPSummary && lastProxyIPSummary.results ? lastProxyIPSummary.results : [])
      : (lastMihomoSummary
        ? lastMihomoSummary.results.filter(item => !((lastMihomoSummary?.mode || mihomoMode) === "proxyip" && item.baseline) && mihomoLivenessPassed(item))
        : []);
  const countries = new Set<string>();
  for (const item of items) {
    const values = countryValuesForResult(mode, item);
    for (const country of values) if (country) countries.add(country);
  }
  return Array.from(countries).sort((a, b) => a.localeCompare(b, "zh-CN", { numeric: true }));
}
function selectedResultFacetCount(mode: ResultMode): number {
  const countryCount = selectedCountryFilters.get(mode)?.size || 0;
  if (mode === "cdn") return countryCount + Object.values(selectedCDNFacetFilters).reduce((sum, values) => sum + values.size, 0);
  if (mode === "proxyip") return countryCount + Object.values(selectedProxyIPFacetFilters).reduce((sum, values) => sum + values.size, 0);
  const mihomoCount = Object.values(selectedMihomoFacetFilters).reduce((sum, values) => sum + values.size, 0);
  const unlockCount = Object.values(selectedMihomoUnlockFilters).reduce((sum, values) => sum + values.size, 0);
  return countryCount + mihomoCount + unlockCount;
}
function selectedMihomoUnlockFilterCount(): number {
  return Object.values(selectedMihomoUnlockFilters).reduce((sum, values) => sum + values.size, 0);
}

function renderCountryFilterMenu() {
  const details = byId<HTMLDetailsElement>("resultCountryFilter");
  const menu = byId<HTMLElement>("resultCountryMenu");
  const trigger = byId<HTMLElement>("resultCountryFilterTrigger");
  const count = byId<HTMLElement>("countryFilterCount");
  const mode = taskMode;
  const countries = allCountriesForMode(mode);
  const selectedCountries = selectedCountryFilters.get(mode) || new Set<string>();
  const cdnResults = mode === "cdn" && lastSummary ? lastSummary.results : [];
  const proxyResults = mode === "proxyip" && lastProxyIPSummary ? (lastProxyIPSummary.results || []) : [];
  const mihomoSummary = mode === "mihomo" ? lastMihomoSummary : null;
  const mihomoResults = mihomoSummary
    ? mihomoSummary.results.filter(item => !((mihomoSummary.mode || mihomoMode) === "proxyip" && item.baseline) && mihomoLivenessPassed(item))
    : [];
  const totalSelected = selectedResultFacetCount(mode);
  details.hidden = mode === "proxyip" ? proxyResults.length === 0 : mode === "cdn" ? cdnResults.length === 0 : mode === "mihomo" ? mihomoResults.length === 0 : countries.length === 0;
  if (details.hidden && details.open) details.open = false;
  count.hidden = totalSelected === 0;
  count.textContent = totalSelected ? String(totalSelected) : "";
  trigger.classList.toggle("active", totalSelected > 0);
  trigger.title = totalSelected
    ? `筛选条件：已选 ${totalSelected} 项`
    : mode === "proxyip"
      ? "按地区、网络类型、ProxyIP 状态及 IPv4/IPv6 能力筛选"
      : mode === "cdn"
        ? "按地区、网络类型、ProxyIP 状态、IP 属性、官方网段及测速结果筛选"
        : "按地区、Host、出口网络类型、线路、媒体解锁、测速结果及协议筛选";
  trigger.setAttribute("aria-label", trigger.title);
  clearChildren(menu);
  menu.classList.toggle("proxyip-filter-menu", mode === "proxyip");
  menu.classList.toggle("cdn-filter-menu", mode === "cdn");
  menu.classList.toggle("mihomo-filter-menu", mode === "mihomo");

  const tabDefinitions: Array<{ key: ResultFilterTab; label: string; size: number }> = mode === "proxyip" ? [
    { key: "country", label: "地区", size: selectedCountries.size },
    { key: "network", label: "网络类型", size: selectedProxyIPFacetFilters.network.size },
    { key: "status", label: "状态", size: selectedProxyIPFacetFilters.status.size },
    { key: "stack", label: "IP 能力", size: selectedProxyIPFacetFilters.stack.size },
    { key: "route", label: "线路", size: selectedProxyIPFacetFilters.route.size },
    { key: "unlock", label: "解锁", size: 0 },
  ] : mode === "cdn" ? [
    { key: "country", label: "地区", size: selectedCountries.size },
    { key: "network", label: "网络类型", size: selectedCDNFacetFilters.network.size },
    { key: "proxyip", label: "ProxyIP", size: selectedCDNFacetFilters.proxyip.size },
    { key: "native", label: "IP 属性", size: selectedCDNFacetFilters.native.size },
    { key: "official", label: "网段归属", size: selectedCDNFacetFilters.official.size },
    { key: "speed", label: "测速结果", size: selectedCDNFacetFilters.speed.size },
    { key: "tls", label: "TLS", size: selectedCDNFacetFilters.tls.size },
    { key: "route", label: "线路", size: selectedCDNFacetFilters.route.size },
  ] : mode === "mihomo" ? [
    { key: "country", label: "地区", size: selectedCountries.size },
    { key: "host", label: "Host", size: selectedMihomoFacetFilters.host.size },
    { key: "network", label: "网络类型", size: selectedMihomoFacetFilters.network.size },
    { key: "route", label: "线路", size: selectedMihomoFacetFilters.route.size },
    { key: "unlock", label: "媒体解锁", size: selectedMihomoUnlockFilterCount() },
    { key: "speed", label: "测速", size: selectedMihomoFacetFilters.speed.size },
    { key: "protocol", label: "协议", size: selectedMihomoFacetFilters.protocol.size },
  ] : [{ key: "country", label: "国家 / 地区", size: selectedCountries.size }];
  if (!tabDefinitions.some(tab => tab.key === activeResultFilterTab)) activeResultFilterTab = "country";

  if (mode === "proxyip" || mode === "cdn" || mode === "mihomo") {
    const tabs = document.createElement("div");
    tabs.className = "proxyip-filter-tabs";
    const tabColumns = mode === "cdn" ? 4 : Math.min(3, tabDefinitions.length);
    tabs.style.gridTemplateColumns = `repeat(${tabColumns}, minmax(0, 1fr))`;
    for (const tab of tabDefinitions) {
      const button = document.createElement("button");
      button.type = "button";
      button.className = "proxyip-filter-tab";
      button.classList.toggle("active", activeResultFilterTab === tab.key);
      button.textContent = tab.label;
      if (tab.size) {
        const badge = document.createElement("span");
        badge.className = "proxyip-filter-tab-count";
        badge.textContent = String(tab.size);
        button.appendChild(badge);
      }
      button.addEventListener("click", () => {
        activeResultFilterTab = tab.key;
        renderCountryFilterMenu();
      });
      tabs.appendChild(button);
    }
    menu.appendChild(tabs);
  }

  const activeTab = mode === "proxyip" || mode === "cdn" || mode === "mihomo" ? activeResultFilterTab : "country";
  const heading = document.createElement("div");
  heading.className = "country-filter-heading";
  const label = document.createElement("strong");
  label.textContent = tabDefinitions.find(tab => tab.key === activeTab)?.label || "国家 / 地区";
  const clear = document.createElement("button");
  clear.type = "button";
  clear.textContent = "清除";
  let activeSelected: Set<string>;
  if (activeTab === "country") activeSelected = selectedCountries;
  else if (mode === "proxyip" && activeTab !== "unlock") activeSelected = selectedProxyIPFacetFilters[activeTab as ProxyIPFilterFacet];
  else if (mode === "cdn" && activeTab !== "unlock") activeSelected = selectedCDNFacetFilters[activeTab as CDNFilterFacet];
  else if (mode === "mihomo" && activeTab === "unlock") activeSelected = new Set<string>(Object.values(selectedMihomoUnlockFilters).flatMap(values => Array.from(values)));
  else if (mode === "mihomo" && activeTab !== "unlock") activeSelected = selectedMihomoFacetFilters[activeTab as MihomoFilterFacet];
  else activeSelected = new Set<string>();
  clear.disabled = activeTab === "unlock" && mode === "mihomo" ? selectedMihomoUnlockFilterCount() === 0 : activeSelected.size === 0;
  clear.addEventListener("click", () => {
    if (activeTab === "country") selectedCountryFilters.delete(mode);
    else if (mode === "proxyip" && activeTab !== "unlock") selectedProxyIPFacetFilters[activeTab as ProxyIPFilterFacet].clear();
    else if (mode === "cdn" && activeTab !== "unlock") selectedCDNFacetFilters[activeTab as CDNFilterFacet].clear();
    else if (mode === "mihomo" && activeTab === "unlock") Object.values(selectedMihomoUnlockFilters).forEach(values => values.clear());
    else if (mode === "mihomo" && activeTab !== "unlock") selectedMihomoFacetFilters[activeTab as MihomoFilterFacet].clear();
    renderCountryFilterMenu();
    rerenderFilteredResults();
  });
  heading.append(label, clear);
  menu.appendChild(heading);

  const search = document.createElement("input");
  search.type = "search";
  search.className = "country-filter-search";
  search.placeholder = activeTab === "country" ? "搜索国家或地区" : activeTab === "host" ? "搜索 Host" : activeTab === "network" ? "搜索网络类型" : activeTab === "status" || activeTab === "proxyip" ? "搜索检测状态" : activeTab === "stack" ? "搜索 IPv4 / IPv6 能力" : activeTab === "native" ? "搜索 IP 属性" : activeTab === "official" ? "搜索网段归属" : activeTab === "speed" ? "搜索测速结果" : activeTab === "tls" ? "搜索 TLS 状态" : activeTab === "protocol" ? "搜索代理协议" : activeTab === "route" ? "搜索线路名称或 ASN（如 CN2、AS4809）" : activeTab === "unlock" ? "搜索媒体或解锁状态" : "搜索选项";
  search.setAttribute("aria-label", search.placeholder);
  search.hidden = activeTab === "unlock" && mode === "proxyip";
  menu.appendChild(search);

  const options = document.createElement("div");
  options.className = "country-filter-options";
  const addOption = <T extends string>(value: T, textValue: string, selected: Set<T>, update: (checked: boolean) => void, parent: HTMLElement = options) => {
    const option = document.createElement("label");
    option.className = "country-filter-option";
    option.dataset.filterValue = `${value} ${textValue}`.toLocaleLowerCase();
    const checkbox = document.createElement("input");
    checkbox.type = "checkbox";
    checkbox.checked = selected.has(value);
    checkbox.addEventListener("change", () => {
      update(checkbox.checked);
      renderCountryFilterMenu();
      rerenderFilteredResults();
    });
    const text = document.createElement("span");
    text.textContent = textValue;
    option.append(checkbox, text);
    parent.appendChild(option);
  };
  const addRouteFacetOptions = (
    items: Array<{ ttlCount: number; verification?: string; segments?: PremiumRouteSegment[] }>,
    selected: Set<string>,
    update: (token: string, checked: boolean) => void,
  ) => {
    const entries = premiumRouteFacetEntries(items, selected);
    const appendGroup = (titleText: string, choices: Array<[string, string]>) => {
      if (!choices.length) return;
      const group = document.createElement("section");
      group.className = "premium-route-filter-group";
      const title = document.createElement("strong");
      title.textContent = titleText;
      group.appendChild(title);
      for (const [token, labelText] of choices) {
        addOption(token, labelText, selected, checked => update(token, checked), group);
      }
      options.appendChild(group);
    };
    appendGroup("线路等级", entries.tiers);
    appendGroup("线路 / ASN", entries.asns);
    appendGroup("证据数量", entries.levels);
    appendGroup("RIPE 复核", entries.verifications);
    if (!entries.levels.length && !entries.tiers.length && !entries.verifications.length && !entries.asns.length) {
      const empty = document.createElement("p");
      empty.className = "country-filter-empty";
      empty.textContent = "当前没有识别到支持的线路；请先开启线路检测。";
      options.appendChild(empty);
    }
  };

  if (activeTab === "country") {
    for (const country of countries) {
      addOption(country, country, selectedCountries, checked => {
        const next = new Set(selectedCountryFilters.get(mode) || []);
        if (checked) next.add(country); else next.delete(country);
        if (next.size) selectedCountryFilters.set(mode, next); else selectedCountryFilters.delete(mode);
      });
    }
  } else if (mode === "mihomo" && activeTab === "host") {
    const hosts = new Map<string, string>();
    for (const item of mihomoResults) {
      const raw = (item.host || "").trim();
      const key = mihomoFilterHost(item);
      if (!hosts.has(key)) hosts.set(key, raw || "__unknown__");
    }
    for (const selected of selectedMihomoFacetFilters.host) {
      if (!hosts.has(selected)) hosts.set(selected, selected === "__unknown__" ? "__unknown__" : selected);
    }
    const entries = Array.from(hosts.entries()).sort((a, b) => naturalCollator.compare(a[1], b[1]));
    for (const [value, raw] of entries) {
      const labelText = value === "__unknown__" ? "未设置 Host" : raw;
      addOption(value, labelText, selectedMihomoFacetFilters.host, checked => {
        if (checked) selectedMihomoFacetFilters.host.add(value); else selectedMihomoFacetFilters.host.delete(value);
      });
    }
  } else if (activeTab === "network") {
    if (mode === "proxyip") {
      const networkTypes = Array.from(new Set(proxyResults.map(item => (item.candidate_network_type || "").trim()).filter(Boolean)))
        .sort((a, b) => naturalCollator.compare(a, b));
      if (proxyResults.some(item => !(item.candidate_network_type || "").trim())) networkTypes.push("__unknown__");
      for (const network of networkTypes) {
        const value = network === "__unknown__" ? "__unknown__" : network;
        const labelText = network === "__unknown__" ? "未获取 / 未分类" : compactISPType(network) || network;
        addOption(value, labelText, selectedProxyIPFacetFilters.network, checked => {
          if (checked) selectedProxyIPFacetFilters.network.add(value); else selectedProxyIPFacetFilters.network.delete(value);
        });
      }
    } else if (mode === "cdn") {
      const networkTypes = new Map<string, string>();
      for (const item of cdnResults) {
        const raw = (item.ispType || "").trim();
        const key = raw.toLocaleLowerCase() || "__unknown__";
        if (!networkTypes.has(key)) networkTypes.set(key, raw || "__unknown__");
      }
      const entries = Array.from(networkTypes.entries()).sort((a, b) => naturalCollator.compare(a[1], b[1]));
      for (const [value, raw] of entries) {
        const labelText = value === "__unknown__" ? "未获取 / 未分类" : compactISPType(raw) || displayISPType(raw) || raw;
        addOption(value, labelText, selectedCDNFacetFilters.network, checked => {
          if (checked) selectedCDNFacetFilters.network.add(value); else selectedCDNFacetFilters.network.delete(value);
        });
      }
    } else if (mode === "mihomo") {
      const networkTypes = new Map<string, string>();
      for (const item of mihomoResults) {
        const raw = (item.nonCFExitNetworkType || "").trim();
        const key = mihomoFilterNetwork(item);
        if (!networkTypes.has(key)) networkTypes.set(key, key === "__unknown__" ? "__unknown__" : raw || key);
      }
      for (const selected of selectedMihomoFacetFilters.network) {
        if (!networkTypes.has(selected)) networkTypes.set(selected, selected === "__unknown__" ? "__unknown__" : selected);
      }
      const entries = Array.from(networkTypes.entries()).sort((a, b) => naturalCollator.compare(a[1], b[1]));
      for (const [value, raw] of entries) {
        const labelText = value === "__unknown__" ? "未获取 / 未分类" : compactISPType(raw) || displayISPType(raw) || raw;
        addOption(value, labelText, selectedMihomoFacetFilters.network, checked => {
          if (checked) selectedMihomoFacetFilters.network.add(value); else selectedMihomoFacetFilters.network.delete(value);
        });
      }
    }
  } else if (mode === "mihomo" && activeTab === "route") {
    const routeItems = mihomoResults.flatMap(item => mihomoRouteEvidences(item).map(evidence => ({
      ttlCount: mihomoPremiumRouteTTLCount(evidence),
      verification: evidence.verification,
      segments: evidence.segments,
    })));
    addRouteFacetOptions(routeItems, selectedMihomoFacetFilters.route, (token, checked) => {
      if (checked) selectedMihomoFacetFilters.route.add(token); else selectedMihomoFacetFilters.route.delete(token);
    });
  } else if (mode === "mihomo" && activeTab === "unlock") {
    const stateOrder: MihomoUnlockState[] = ["available", "partial", "restricted", "unknown", "not_tested"];
    for (const service of mihomoUnlockServices) {
      const statesPresent = new Set(mihomoResults.map(item => mihomoUnlockFilterState(item, service.key)));
      for (const selected of selectedMihomoUnlockFilters[service.key]) statesPresent.add(selected);
      const section = document.createElement("section");
      section.className = "mihomo-filter-service-group";
      const sectionTitle = document.createElement("strong");
      sectionTitle.textContent = service.label;
      section.appendChild(sectionTitle);
      for (const state of stateOrder) {
        if (!statesPresent.has(state)) continue;
        const selected = selectedMihomoUnlockFilters[service.key];
        addOption(state, mihomoUnlockStateLabels[state], selected, checked => {
          if (checked) selected.add(state); else selected.delete(state);
        }, section);
      }
      if (section.childElementCount > 1) options.appendChild(section);
    }
  } else if (mode === "mihomo" && activeTab === "speed") {
    const speedOptions: Array<[string, string]> = [["success", "测速成功"], ["failed", "测速失败"], ["untested", "未测速"]];
    for (const [value, labelText] of speedOptions) {
      if (!mihomoResults.some(item => mihomoFilterSpeed(item) === value) && !selectedMihomoFacetFilters.speed.has(value)) continue;
      addOption(value, labelText, selectedMihomoFacetFilters.speed, checked => {
        if (checked) selectedMihomoFacetFilters.speed.add(value); else selectedMihomoFacetFilters.speed.delete(value);
      });
    }
  } else if (mode === "mihomo" && activeTab === "protocol") {
    const protocols = new Map<string, string>();
    for (const item of mihomoResults) {
      const raw = (item.protocol || "").trim();
      const key = raw.toLocaleLowerCase() || "__unknown__";
      if (!protocols.has(key)) protocols.set(key, raw || "__unknown__");
    }
    for (const selected of selectedMihomoFacetFilters.protocol) {
      if (!protocols.has(selected)) protocols.set(selected, selected === "__unknown__" ? "__unknown__" : selected);
    }
    const entries = Array.from(protocols.entries()).sort((a, b) => naturalCollator.compare(a[1], b[1]));
    for (const [value, raw] of entries) {
      const labelText = value === "__unknown__" ? "未知协议" : raw.toUpperCase();
      addOption(value, labelText, selectedMihomoFacetFilters.protocol, checked => {
        if (checked) selectedMihomoFacetFilters.protocol.add(value); else selectedMihomoFacetFilters.protocol.delete(value);
      });
    }
  } else if (mode === "proxyip" && activeTab === "status") {
    const statusOptions: Array<[string, string]> = [
      ["valid", "可用"], ["invalid", "无效"], ["error", "异常 / 未检测"], ["skipped", "官方 IP（跳过）"],
    ];
    for (const [value, labelText] of statusOptions) {
      if (!proxyResults.some(item => proxyIPFilterStatus(item) === value)) continue;
      addOption(value, labelText, selectedProxyIPFacetFilters.status, checked => {
        if (checked) selectedProxyIPFacetFilters.status.add(value); else selectedProxyIPFacetFilters.status.delete(value);
      });
    }
  } else if (mode === "proxyip" && activeTab === "stack") {
    const stackOptions: Array<[string, string]> = [
      ["dual_stack", "双栈 IPv4 + IPv6"], ["ipv4_only", "仅 IPv4"], ["ipv6_only", "仅 IPv6"], ["unknown", "未知 / 未获取"],
    ];
    for (const [value, labelText] of stackOptions) {
      if (!proxyResults.some(item => proxyIPFilterStack(item) === value)) continue;
      addOption(value, labelText, selectedProxyIPFacetFilters.stack, checked => {
        if (checked) selectedProxyIPFacetFilters.stack.add(value); else selectedProxyIPFacetFilters.stack.delete(value);
      });
    }
  } else if (mode === "proxyip" && activeTab === "route") {
    const routeItems = proxyResults.map(item => ({
      ttlCount: proxyIPPremiumRouteTTLCount(item),
      verification: item.premium_route_verification,
      segments: item.premium_route_segments,
    }));
    addRouteFacetOptions(routeItems, selectedProxyIPFacetFilters.route, (token, checked) => {
      if (checked) selectedProxyIPFacetFilters.route.add(token); else selectedProxyIPFacetFilters.route.delete(token);
    });
  } else if (mode === "cdn" && activeTab === "proxyip") {
    const statusOptions: Array<[string, string]> = [["valid", "可用"], ["invalid", "无效"], ["skipped", "官方 IP（跳过）"], ["untested", "未检测 / 异常"]];
    for (const [value, labelText] of statusOptions) {
      if (!cdnResults.some(item => cdnFilterProxyIPStatus(item) === value)) continue;
      addOption(value, labelText, selectedCDNFacetFilters.proxyip, checked => {
        if (checked) selectedCDNFacetFilters.proxyip.add(value); else selectedCDNFacetFilters.proxyip.delete(value);
      });
    }
  } else if (mode === "cdn" && activeTab === "native") {
    const nativeOptions: Array<[string, string]> = [["native", "原生 IP"], ["broadcast", "广播 IP"], ["unknown", "未知 / 未获取"]];
    for (const [value, labelText] of nativeOptions) {
      if (!cdnResults.some(item => cdnFilterNative(item) === value)) continue;
      addOption(value, labelText, selectedCDNFacetFilters.native, checked => {
        if (checked) selectedCDNFacetFilters.native.add(value); else selectedCDNFacetFilters.native.delete(value);
      });
    }
  } else if (mode === "cdn" && activeTab === "official") {
    const officialOptions: Array<[string, string]> = [["official", "Cloudflare 官方网段"], ["non_official", "非官方网段"], ["unknown", "未知 / 未获取"]];
    for (const [value, labelText] of officialOptions) {
      if (!cdnResults.some(item => cdnFilterOfficial(item) === value)) continue;
      addOption(value, labelText, selectedCDNFacetFilters.official, checked => {
        if (checked) selectedCDNFacetFilters.official.add(value); else selectedCDNFacetFilters.official.delete(value);
      });
    }
  } else if (mode === "cdn" && activeTab === "speed") {
    const speedOptions: Array<[string, string]> = [["qualified", "达标"], ["unqualified", "未达标"], ["untested", "未测速"]];
    for (const [value, labelText] of speedOptions) {
      if (!cdnResults.some(item => cdnFilterSpeed(item) === value)) continue;
      addOption(value, labelText, selectedCDNFacetFilters.speed, checked => {
        if (checked) selectedCDNFacetFilters.speed.add(value); else selectedCDNFacetFilters.speed.delete(value);
      });
    }
  } else if (mode === "cdn" && activeTab === "tls") {
    const tlsOptions: Array<[string, string]> = [["tls", "TLS"], ["no_tls", "非 TLS"]];
    for (const [value, labelText] of tlsOptions) {
      if (!cdnResults.some(item => (item.tls ? "tls" : "no_tls") === value)) continue;
      addOption(value, labelText, selectedCDNFacetFilters.tls, checked => {
        if (checked) selectedCDNFacetFilters.tls.add(value); else selectedCDNFacetFilters.tls.delete(value);
      });
    }
  } else if (mode === "cdn" && activeTab === "route") {
    const routeItems = cdnResults.map(item => ({
      ttlCount: premiumRouteMatchedTTLCount(item),
      verification: item.premiumRouteVerification,
      segments: item.premiumRouteSegments,
    }));
    addRouteFacetOptions(routeItems, selectedCDNFacetFilters.route, (token, checked) => {
      if (checked) selectedCDNFacetFilters.route.add(token); else selectedCDNFacetFilters.route.delete(token);
    });
  } else if (mode === "proxyip" && activeTab === "unlock") {
    const info = document.createElement("p");
    info.className = "country-filter-empty";
    info.textContent = "当前 ProxyIP 检测只验证经中转访问 Cloudflare 的能力，不执行 Netflix、ChatGPT 等媒体 / AI 解锁测试，因此没有可筛选的解锁结果。媒体解锁需在 Mihomo Tab 中检测。";
    options.appendChild(info);
  }
  if (!options.childElementCount) {
    const empty = document.createElement("p");
    empty.className = "country-filter-empty";
    empty.textContent = "当前没有可筛选的数据。";
    options.appendChild(empty);
  }
  menu.appendChild(options);
  search.addEventListener("input", () => {
    const query = search.value.trim().toLocaleLowerCase();
    options.querySelectorAll<HTMLElement>(".country-filter-option").forEach(option => {
      option.hidden = Boolean(query) && (option.dataset.filterValue || "").indexOf(query) < 0;
    });
    options.querySelectorAll<HTMLElement>(".mihomo-filter-service-group").forEach(section => {
      section.hidden = !section.querySelector(".country-filter-option:not([hidden])");
    });
    options.querySelectorAll<HTMLElement>(".premium-route-filter-group").forEach(section => {
      section.hidden = !section.querySelector(".country-filter-option:not([hidden])");
    });
  });
  if (details.open && menu.classList.contains("is-mobile-portaled")) {
    window.requestAnimationFrame(positionResultCountryMenu);
  }
}

const resultCountryFilter = byId<HTMLDetailsElement>("resultCountryFilter");
const resultCountryFilterMenu = byId<HTMLElement>("resultCountryMenu");
const resultCountryFilterTrigger = byId<HTMLElement>("resultCountryFilterTrigger");

function restoreResultCountryMenu() {
  if (resultCountryFilterMenu.parentElement !== resultCountryFilter) {
    resultCountryFilter.appendChild(resultCountryFilterMenu);
  }
  resultCountryFilterMenu.classList.remove("is-mobile-portaled");
  resultCountryFilterMenu.style.removeProperty("left");
  resultCountryFilterMenu.style.removeProperty("top");
  resultCountryFilterMenu.style.removeProperty("width");
  resultCountryFilterMenu.style.removeProperty("max-width");
  resultCountryFilterMenu.style.removeProperty("max-height");
  resultCountryFilterMenu.style.removeProperty("visibility");
}

function positionResultCountryMenu() {
  if (!resultCountryFilter.open || resultCountryFilter.hidden) return;
  if (!document.documentElement.classList.contains("is-mobile")) return;

  if (resultCountryFilterMenu.parentElement !== document.body) {
    document.body.appendChild(resultCountryFilterMenu);
  }
  resultCountryFilterMenu.classList.add("is-mobile-portaled");
  resultCountryFilterMenu.style.visibility = "hidden";

  const viewport = window.visualViewport;
  const viewportWidth = Math.max(1, (viewport && viewport.width) || window.innerWidth);
  const viewportHeight = Math.max(1, (viewport && viewport.height) || window.innerHeight);
  const offsetLeft = (viewport && viewport.offsetLeft) || 0;
  const offsetTop = (viewport && viewport.offsetTop) || 0;
  const edge = 10;
  const gap = 7;
  const availableWidth = Math.max(1, viewportWidth - edge * 2);
  const preferredWidth = taskMode === "cdn" ? 344 : taskMode === "proxyip" ? 292 : 224;
  const viewportBottom = visibleActionDockTop(offsetTop + viewportHeight - edge, 10);

  resultCountryFilterMenu.style.width = `${Math.min(preferredWidth, availableWidth)}px`;
  resultCountryFilterMenu.style.maxWidth = `${availableWidth}px`;
  resultCountryFilterMenu.style.maxHeight = "320px";
  resultCountryFilterMenu.style.left = `${Math.round(offsetLeft + edge)}px`;
  resultCountryFilterMenu.style.top = `${Math.round(offsetTop + edge)}px`;

  const anchor = resultCountryFilterTrigger.getBoundingClientRect();
  const menuRect = resultCountryFilterMenu.getBoundingClientRect();
  const menuWidth = Math.min(menuRect.width || preferredWidth, availableWidth);
  const naturalMenuHeight = Math.min(320, Math.max(80, resultCountryFilterMenu.scrollHeight || menuRect.height || 320));
  const minLeft = offsetLeft + edge;
  const maxLeft = offsetLeft + viewportWidth - menuWidth - edge;
  const left = Math.max(minLeft, Math.min(anchor.right - menuWidth, maxLeft));
  const safeTop = offsetTop + edge;
  const availableBelow = Math.max(0, viewportBottom - anchor.bottom - gap);
  const availableAbove = Math.max(0, anchor.top - safeTop - gap);
  const openAbove = availableBelow < Math.min(naturalMenuHeight, 170) && availableAbove > availableBelow;
  const available = openAbove ? availableAbove : availableBelow;
  const menuMaxHeight = Math.max(64, Math.min(naturalMenuHeight, available - 4));
  resultCountryFilterMenu.style.maxHeight = `${menuMaxHeight}px`;

  const measuredHeight = resultCountryFilterMenu.getBoundingClientRect().height || menuMaxHeight;
  const proposedTop = openAbove ? anchor.top - measuredHeight - gap : anchor.bottom + gap;
  const top = Math.max(safeTop, Math.min(proposedTop, viewportBottom - measuredHeight));

  resultCountryFilterMenu.style.left = `${Math.round(left)}px`;
  resultCountryFilterMenu.style.top = `${Math.round(top)}px`;
  resultCountryFilterMenu.style.visibility = "visible";
}

resultCountryFilter.addEventListener("toggle", () => {
  if (resultCountryFilter.open && !resultCountryFilter.hidden && document.documentElement.classList.contains("is-mobile")) {
    window.requestAnimationFrame(positionResultCountryMenu);
  } else {
    restoreResultCountryMenu();
  }
});

const closeCountryFilterOutside = (event: Event) => {
  if (!resultCountryFilter.open) return;
  const target = event.target;
  if (target instanceof Node && !resultCountryFilter.contains(target) && !resultCountryFilterMenu.contains(target)) {
    resultCountryFilter.open = false;
  }
};
document.addEventListener("pointerdown", closeCountryFilterOutside, true);
if (typeof window.PointerEvent === "undefined") {
  document.addEventListener("mousedown", closeCountryFilterOutside, true);
  document.addEventListener("touchstart", closeCountryFilterOutside, true);
}
document.addEventListener("keydown", event => {
  if (event.key === "Escape" && resultCountryFilter.open) resultCountryFilter.open = false;
});
window.addEventListener("resize", positionResultCountryMenu);
document.addEventListener("scroll", positionResultCountryMenu, true);
if (window.visualViewport) {
  window.visualViewport.addEventListener("resize", positionResultCountryMenu);
  window.visualViewport.addEventListener("scroll", positionResultCountryMenu);
}

function rerenderFilteredResults() {
  if (taskMode === "cdn" && lastSummary) renderSummary(lastSummary);
  else if (taskMode === "proxyip" && lastProxyIPSummary) renderProxyIPSummary(lastProxyIPSummary);
  else if (taskMode === "mihomo" && lastMihomoSummary) renderMihomoSummary(lastMihomoSummary);
  else updateResultActions();
}

window.addEventListener("app:locale-changed", rerenderFilteredResults);

function normalizeCandidateKey(value: string): string {
  return value.trim().replace(/^\[([^\]]+)\]:(\d+)$/, "$1:$2").toLowerCase();
}

function premiumRouteMatchedTTLCount(item: ScanResult): number {
  const segs = item.premiumRouteSegments || [];
  const hasCUII = segs.some(s => normalizeRouteASN(s.asn) === "AS9929");
  const premiumSegs = segs.filter(s => isPremiumTierSegment(s, hasCUII));
  if (segs.length > 0 && premiumSegs.length === 0) return 0;
  if (premiumSegs.length === segs.length && Number.isFinite(item.premiumRouteMatchedTTLCount) && (item.premiumRouteMatchedTTLCount || 0) > 0) {
    return item.premiumRouteMatchedTTLCount || 0;
  }
  const ttlSet = new Set<number>();
  for (const segment of premiumSegs) {
    const start = Math.max(1, segment.hopStart || 0);
    const end = Math.max(start, segment.hopEnd || start);
    for (let ttl = start; ttl <= Math.min(end, 64); ttl++) ttlSet.add(ttl);
  }
  return ttlSet.size;
}

function premiumRouteWasChecked(item: ScanResult): boolean {
  const status = (item.premiumRouteStatus || "").trim().toLowerCase();
  return Boolean(status && status !== "未探测" && status !== "not_tested");
}

function premiumRouteHasPosition(item: ScanResult, position: string): boolean {
  if (item.premiumRoutePosition === position) return true;
  return (item.premiumRouteSegments || []).some(segment => segment.position === position);
}

function proxyIPPremiumRouteHasPosition(item: ProxyIPWorkerResult, position: string): boolean {
  if (item.premium_route_position === position) return true;
  return (item.premium_route_segments || []).some(segment => segment.position === position);
}

function premiumRouteRankValue(status: string | undefined, verification: string | undefined, ttlCount: number, confirmedTTLs: number): number | null {
  if (!status || status === "未探测" || status === "not_tested") return null;
  if (ttlCount <= 0) return status === "reached" ? 0 : null;
  // Evidence quantity and external corroboration are ranked independently.
  // A single hop is still useful; a conflict lowers rank but never hides it.
  const verified = verification === "confirmed";
  const partial = verification === "partial";
  const conflict = verification === "conflict";
  // Prefer independently corroborated evidence over a larger but wholly
  // unverified local-prefix sample; multi-hop remains the strongest tier when
  // its independent origin checks also agree.
  const base = conflict ? (ttlCount >= 2 ? 180 : 100)
    : ttlCount >= 2 ? (verified ? 600 : partial ? 480 : 350)
    : verified ? 500 : partial ? 320 : 200;
  return base + Math.min(ttlCount, 50) * 2 + Math.min(confirmedTTLs, 20) / 100;
}

function routeTierSortRank(
  status: string | undefined,
  ttlCount: number,
  verification: string | undefined,
  confirmedTTLs: number,
  segments: PremiumRouteSegment[] | undefined,
): number | null {
  const premiumRank = premiumRouteRankValue(status, verification, ttlCount, confirmedTTLs);
  const hasCUII = (segments || []).some(segment => normalizeRouteASN(segment.asn) === "AS9929");
  const hasPremium = (segments || []).some(segment => isPremiumTierSegment(segment, hasCUII));
  const hasEgress = (segments || []).some(segment => !isPremiumTierSegment(segment, hasCUII));
  if (hasPremium && premiumRank !== null && premiumRank > 0) return 1000 + premiumRank;
  if (hasPremium && premiumRank === null) return 1000;
  if (hasEgress) return 100;
  return premiumRank;
}

function premiumRouteSortRank(item: ScanResult): number | null {
  return routeTierSortRank(item.premiumRouteStatus, premiumRouteMatchedTTLCount(item), item.premiumRouteVerification, item.premiumRouteRIPEConfirmedTTLs || 0, item.premiumRouteSegments);
}

function mihomoPremiumRouteSortRank(item: MihomoResult): number | null {
  const ranks = mihomoRouteEvidences(item)
    .map(evidence => routeTierSortRank(
      evidence.status,
      mihomoPremiumRouteTTLCount(evidence),
      evidence.verification,
      evidence.ripeConfirmedTTLCount || 0,
      evidence.segments,
    ))
    .filter((rank): rank is number => rank !== null);
  return ranks.length ? Math.max(...ranks) : null;
}

function proxyIPPremiumRouteTTLCount(item: ProxyIPWorkerResult): number {
  const segs = item.premium_route_segments || [];
  const hasCUII = segs.some(s => normalizeRouteASN(s.asn) === "AS9929");
  const premiumSegs = segs.filter(s => isPremiumTierSegment(s, hasCUII));
  if (segs.length > 0 && premiumSegs.length === 0) return 0;
  if (premiumSegs.length === segs.length && Number.isFinite(item.premium_route_matched_ttl_count) && (item.premium_route_matched_ttl_count || 0) > 0) {
    return item.premium_route_matched_ttl_count || 0;
  }
  const ttls = new Set<number>();
  for (const segment of premiumSegs) {
    const start = Math.max(1, segment.hopStart || 0);
    const end = Math.max(start, segment.hopEnd || start);
    for (let ttl = start; ttl <= Math.min(end, 64); ttl++) ttls.add(ttl);
  }
  return ttls.size;
}

function proxyIPPremiumRouteSortRank(item: ProxyIPWorkerResult): number | null {
  return routeTierSortRank(item.premium_route_status, proxyIPPremiumRouteTTLCount(item), item.premium_route_verification, item.premium_route_ripe_confirmed_ttls || 0, item.premium_route_segments);
}

function filteredResults(): ScanResult[] {
  if (!lastSummary) return [];
  return lastSummary.results.filter(item => {
    const routeChecked = premiumRouteWasChecked(item);
    const routeTTLCount = premiumRouteMatchedTTLCount(item);
    if (resultFilter.value === "route-hit" && routeTTLCount < 1) return false;
    if (resultFilter.value === "route-multi" && routeTTLCount < 2) return false;
    if (resultFilter.value === "route-single" && routeTTLCount !== 1) return false;
    if (resultFilter.value === "route-multi-confirmed" && !(routeTTLCount >= 2 && item.premiumRouteVerification === "confirmed")) return false;
    if (resultFilter.value === "route-single-confirmed" && !(routeTTLCount === 1 && item.premiumRouteVerification === "confirmed")) return false;
    if (resultFilter.value === "route-unverified" && !(routeTTLCount > 0 && !["confirmed", "partial", "conflict"].includes(item.premiumRouteVerification || ""))) return false;
    if (resultFilter.value === "route-confirmed" && !(routeTTLCount > 0 && item.premiumRouteVerification === "confirmed")) return false;
    if (resultFilter.value === "route-partial" && !(routeTTLCount > 0 && item.premiumRouteVerification === "partial")) return false;
    if (resultFilter.value === "route-conflict" && !(routeTTLCount > 0 && item.premiumRouteVerification === "conflict")) return false;
    if (resultFilter.value === "route-access" && !(routeTTLCount > 0 && premiumRouteHasPosition(item, "access_side"))) return false;
    if (resultFilter.value === "route-transit" && !(routeTTLCount > 0 && premiumRouteHasPosition(item, "transit"))) return false;
    // Only a completed trace can be classified as "no candidate". An
    // incomplete or blocked route is unknown, not a negative result.
    if (resultFilter.value === "route-none" && (!routeChecked || item.premiumRouteStatus !== "reached" || routeTTLCount > 0)) return false;
    if (resultFilter.value === "qualified" && !item.qualified) return false;
    const proxyIPStatus = item.proxyIPStatus || "untested";
    if (resultFilter.value === "proxyip-valid" && proxyIPStatus !== "valid") return false;
    if (resultFilter.value === "proxyip-invalid" && proxyIPStatus !== "invalid") return false;
    if (resultFilter.value === "proxyip-skipped" && proxyIPStatus !== "skipped") return false;
    if (resultFilter.value === "proxyip-untested" && proxyIPStatus !== "untested") return false;
    if (!passesCountryFilter("cdn", item)) return false;
    const selectedNetwork = selectedCDNFacetFilters.network;
    if (selectedNetwork.size && !selectedNetwork.has(cdnFilterNetwork(item))) return false;
    const selectedProxyIP = selectedCDNFacetFilters.proxyip;
    if (selectedProxyIP.size && !selectedProxyIP.has(cdnFilterProxyIPStatus(item))) return false;
    const selectedNative = selectedCDNFacetFilters.native;
    if (selectedNative.size && !selectedNative.has(cdnFilterNative(item))) return false;
    const selectedOfficial = selectedCDNFacetFilters.official;
    if (selectedOfficial.size && !selectedOfficial.has(cdnFilterOfficial(item))) return false;
    const selectedSpeed = selectedCDNFacetFilters.speed;
    if (selectedSpeed.size && !selectedSpeed.has(cdnFilterSpeed(item))) return false;
    const selectedTLS = selectedCDNFacetFilters.tls;
    if (selectedTLS.size && !selectedTLS.has(item.tls ? "tls" : "no_tls")) return false;
    if (!premiumRouteFacetMatches(
      selectedCDNFacetFilters.route,
      routeTTLCount,
      item.premiumRouteVerification,
      item.premiumRouteSegments,
    )) return false;
    return true;
  });
}

type ResultItem = ScanResult | ProxyIPWorkerResult | MihomoResult;

function numericValue(val: unknown): number | null {
  if (typeof val === "number" && Number.isFinite(val)) return val;
  if (typeof val === "string" && val.trim()) {
    const parsed = Number(val);
    if (Number.isFinite(parsed)) return parsed;
    const prefix = Number.parseFloat(val.trim());
    return Number.isFinite(prefix) ? prefix : null;
  }
  return null;
}

/** Format elapsed time compactly while preserving useful precision for short runs. */
function formatElapsedDuration(seconds: number): string {
  const safeSeconds = Number.isFinite(seconds) ? Math.max(0, seconds) : 0;
  if (safeSeconds < 60) return `${safeSeconds.toFixed(1)}秒`;

  const totalSeconds = Math.round(safeSeconds);
  const hours = Math.floor(totalSeconds / 3600);
  const minutes = Math.floor((totalSeconds % 3600) / 60);
  const remainder = totalSeconds % 60;
  const parts: string[] = [];
  if (hours > 0) parts.push(`${hours}小时`);
  if (minutes > 0) parts.push(`${minutes}分`);
  if (remainder > 0) parts.push(`${remainder}秒`);
  return parts.join("") || "0秒";
}

function setMetricDuration(seconds: number | null) {
  const metricTime = byId<HTMLElement>("metricTime");
  if (seconds === null) {
    metricTime.textContent = "—";
    metricTime.removeAttribute("title");
    metricTime.classList.remove("is-long-duration");
    return;
  }
  const formatted = formatElapsedDuration(seconds);
  metricTime.textContent = formatted;
  metricTime.title = formatted;
  metricTime.classList.toggle("is-long-duration", formatted.length >= 7);
}

function mihomoCheckText(item: MihomoResult, key: string, fallback = "未检测"): string {
  if (key === "speed") return mihomoSpeedPresentation(item).text;
  const check = item.checks ? item.checks[key] : undefined;
  if (!check) return fallback;
  if (check.status === "not_tested") {
    const detail = `${check.value || ""} ${check.detail || ""}`;
    if (detail.indexOf("已关闭") >= 0) return "未检测（已关闭）";
    if (detail.indexOf("取消") >= 0) return "未检测（任务已取消）";
    if (detail.indexOf("节点测活未通过") >= 0) return "未检测（测活未通过）";
    if (detail.indexOf("代理 WebSocket 传输未建立") >= 0) return "未检测（测活未通过）";
    return "未检测";
  }
  if (check.status === "not_logged_in") return "未检测到登录态";
  if (check.status === "unknown") return check.value && check.value.length <= 28 ? check.value : "无法判定";
  if (check.status === "partial") return check.value && check.value.length <= 36 ? check.value : "部分通过";
  if (check.status === "available" || check.status === "reachable") {
    if (key === "google" || key === "transport") return "测活通过";
    return check.value && check.value.length <= 48 ? check.value : "检测通过";
  }
  if (key === "x" && check.status === "unavailable" && check.value && check.value.length <= 48) return check.value;
  // Keep error and diagnostic payloads in the expandable details section.
  // The card's default state should communicate a concise outcome, not dump
  // server response bodies or proxy error strings into every field.
  const labels: Record<string, string> = {
    unavailable: "服务不可用", transport_error: "代理连接失败", challenge: "触发人机验证",
    restricted: "地区受限", suspect: "状态待复核", error: "检测异常", failed: "检测失败",
  };
  return labels[check.status] || "检测异常";
}

function mihomoTransportText(item: MihomoResult): string {
  if (mihomoLivenessPassed(item)) return "测活通过";
  if (item.transportStatus === "failed" || item.checks?.google?.status === "failed" || item.checks?.transport?.status === "failed") return "节点测活失败";
  if (item.transportStatus === "error" || item.checks?.transport?.status === "error") return "配置错误";
  return item.transportStatus === "unknown" || item.checks?.google?.status === "not_tested" ? "未完成" : "未检测";
}

function mihomoTransportReason(item: MihomoResult): string {
  const check = item.checks?.transport || item.checks?.google;
  const detail = (check?.detail || "").replace(/\s+/g, " ").trim();
  if (detail) return detail.length > 48 ? `${detail.slice(0, 45)}…` : detail;
  if (mihomoLivenessPassed(item)) return "测活通过";
  if (item.transportStatus === "failed") return "节点测活失败";
  if (item.transportStatus === "error") return "节点配置无法建立代理客户端";
  if (item.transportStatus === "unknown") return "任务未完成或已取消";
  return "尚未执行测活";
}

function mihomoTransportTitle(item: MihomoResult): string {
  const status = mihomoTransportText(item);
  const reason = mihomoTransportReason(item);
  return reason ? `${status}：${reason}` : status;
}

function mihomoTransportListText(item: MihomoResult): string {
  return mihomoTransportText(item);
}

function mihomoResultChip(text: string, tone: string, title = text): HTMLSpanElement {
  const chip = document.createElement("span");
  chip.className = `result-service-tag ${tone}`;
  chip.textContent = text;
  chip.title = title;
  return chip;
}

function mihomoOpenAITag(item: MihomoResult): string {
  if (item.openAIClient) return "GPT⁺";
  if (item.openAIWeb) return "GPT";
  const c1 = item.checks && item.checks.openai_cookies ? item.checks.openai_cookies.status : "";
  const c2 = item.checks && item.checks.openai_ios ? item.checks.openai_ios.status : "";
  const states = [c1, c2].filter((val): val is string => Boolean(val && val !== "not_tested"));
  if (states.length === 0) return "未检测";
  if (states.some(val => ["transport_error", "error", "challenge", "unknown"].indexOf(val) >= 0)) return "GPT ?";
  if (states.length === 2 && states.every(val => val === "restricted" || val === "unavailable")) return "GPT ×";
  return "GPT ?";
}

type MihomoYouTubeState = "premium" | "no-premium" | "restricted" | "unknown";

function mihomoYouTubeState(item: MihomoResult): MihomoYouTubeState {
  const raw = (item.youtube || "").trim();
  const region = raw.replace(/[ˣ⁻]$/, "");
  const status = item.checks?.youtube?.status || "";
  const noPremium = /[ˣ⁻]$/.test(raw);
  if (["restricted", "unavailable", "failed"].includes(status) || region === "BLOCKED") return "restricted";
  if (noPremium && (status === "available" || status === "partial" || !status)) return "no-premium";
  if (region && status === "available") return "premium";
  return "unknown";
}

function mihomoYouTubeRegion(item: MihomoResult): string {
  return (item.youtube || "").trim().replace(/[ˣ⁻]$/, "");
}

function mihomoServiceTags(item: MihomoResult): { text: string; tone: string; title: string; brand?: string }[] {
  const tags: { text: string; tone: string; title: string; brand?: string }[] = [];
  const add = (text: string, tone: string, title: string, brand?: string) => tags.push({ text, tone, title, brand });
  if (item.cloudflare) add("Cloudflare 可达", "success", "Cloudflare Trace / CDN 连通性检测通过", "cloudflare");
  else if (item.cloudflareChecked) add("Cloudflare 未通过", "failed", "收到 Cloudflare 响应，但 Trace 未通过", "cloudflare");
  else add("Cloudflare 未验证", "unknown", "尚未取得 Cloudflare 有效响应", "cloudflare");

  const openAI = mihomoOpenAITag(item);
  if (openAI === "GPT⁺") add("ChatGPT 客户端可用", "success", "OpenAI Cookie 与客户端地区信号均通过", "openai");
  else if (openAI === "GPT") {
    const detail = item.checks?.openai_web?.value || "ChatGPT 网页入口可访问；客户端完整可用性尚未确认";
    add("ChatGPT 网页可用", "partial", detail, "openai");
  }
  else if (openAI === "GPT ×") add("ChatGPT 地区受限", "failed", "OpenAI Cookie 与客户端地区信号均明确未通过", "openai");
  else if (openAI === "GPT ?") add("ChatGPT 待确认", "unknown", "OpenAI 检测未获得足够的地区判定结果", "openai");

  const getCheck = (key: string) => (item.checks ? item.checks[key] : undefined);
  const tested = (key: string) => { const c = getCheck(key); return Boolean(c && c.status !== "not_tested"); };
  if (tested("youtube")) {
    const status = getCheck("youtube")?.status || "";
    const region = mihomoYouTubeRegion(item);
    const youtubeState = mihomoYouTubeState(item);
    if (youtubeState === "restricted") {
      add("YouTube 受限", "failed", mihomoCheckText(item, "youtube"), "youtube");
    } else if (youtubeState === "no-premium") {
      add(`YouTube${region ? ` ${region}` : ""} · Premium 不支持`, "partial", mihomoCheckText(item, "youtube"), "youtube");
    } else if (youtubeState === "premium") {
      add(`YouTube ${region}`, "success", mihomoCheckText(item, "youtube"), "youtube");
    } else if (region && status === "partial") {
      add(`YouTube ${region} · 待确认`, "partial", mihomoCheckText(item, "youtube"), "youtube");
    } else add("YouTube 待确认", "unknown", mihomoCheckText(item, "youtube"), "youtube");
  }
  if (tested("netflix")) {
    const status = getCheck("netflix")?.status || "unknown";
    if (item.netflix && status === "available") add("Netflix 解锁", "success", mihomoCheckText(item, "netflix"), "netflix");
    else if (status === "restricted" || status === "unavailable") add("Netflix 受限", "failed", mihomoCheckText(item, "netflix"), "netflix");
    else add("Netflix 待确认", "unknown", mihomoCheckText(item, "netflix"), "netflix");
  }
  if (tested("disney")) {
    const region = item.disneyRegion ? ` ${item.disneyRegion}` : "";
    const label = item.disney
      ? `Disney+${region} 支持`
      : item.disneyBanned
        ? "Disney+ IP 受限"
        : item.disneySoon
          ? `Disney+${region} 即将开放`
          : item.disneyKnown
            ? `Disney+${region} 不支持`
            : "Disney+ 待确认";
    const tone = item.disney ? "success" : item.disneySoon ? "partial" : item.disneyKnown ? "failed" : "unknown";
    add(label, tone, mihomoCheckText(item, "disney"), "disney");
  }
  if (tested("gemini")) {
    const raw = item.gemini || "";
    const match = raw.match(/^([A-Z]{2})/);
    const region = match ? match[1] : "";
    const gmCheck = getCheck("gemini");
    const geminiStatus = gmCheck ? gmCheck.status : "";
    if (raw.indexOf("地区不支持") >= 0) add("Gemini 不支持", "failed", raw, "gemini");
    else if (raw.indexOf("疑似") >= 0) add("Gemini 疑似可用", "unknown", raw, "gemini");
    else if (geminiStatus === "unknown" || geminiStatus === "error" || geminiStatus === "failed") add("Gemini 待确认", "unknown", raw || mihomoCheckText(item, "gemini"), "gemini");
    else if (gmCheck?.status === "available") add(region ? `Gemini ${region}` : "Gemini 可用", "success", raw || mihomoCheckText(item, "gemini"), "gemini");
    else if (gmCheck?.status === "partial") add(region ? `Gemini ${region}` : "Gemini 部分可用", "partial", raw || mihomoCheckText(item, "gemini"), "gemini");
    else add("Gemini 受限", "failed", raw || mihomoCheckText(item, "gemini"), "gemini");
  }
  if (tested("tiktok")) {
    const region = item.tiktok || "";
    const status = getCheck("tiktok")?.status || "unknown";
    if (region && status === "available") add(`TikTok ${region}`, "success", `TikTok 页面地区 ${region}`, "tiktok");
    else if (region && status === "partial") add(`TikTok ${region}`, "partial", `TikTok 页面地区 ${region}`, "tiktok");
    else add("TikTok 待确认", "unknown", mihomoCheckText(item, "tiktok"), "tiktok");
  }
  if (tested("x")) {
    const status = getCheck("x")?.status || "unknown";
    if (item.x && status === "available") add("X 可用", "success", mihomoCheckText(item, "x"), "x");
    else if (status === "unavailable" || status === "restricted") add("X 不可用", "failed", mihomoCheckText(item, "x"), "x");
    else add("X 待确认", "unknown", mihomoCheckText(item, "x"), "x");
  }
  if (tested("muse")) {
    const status = getCheck("muse")?.status || "unknown";
    if (status === "available") add("Muse AI 可用", "success", mihomoCheckText(item, "muse"), "muse");
    else if (status === "restricted") add("Muse AI 受限", "failed", mihomoCheckText(item, "muse"), "muse");
    else if (status === "suspect") add("Muse AI 验证中", "partial", mihomoCheckText(item, "muse"), "muse");
    else add("Muse AI 待确认", "unknown", mihomoCheckText(item, "muse"), "muse");
  }
  return tags;
}

function mihomoPlatforms(item: MihomoResult): string {
  const media = mihomoServiceTags(item).filter(tag => tag.text.indexOf("Cloudflare") !== 0 && tag.text.indexOf("ChatGPT") !== 0);
  return media.map(tag => tag.text).join(" · ") || "未检测";
}

function mihomoExitCountryText(item: MihomoResult): string {
  const country = (item.nonCFExitCountry || "").trim();
  const code = (item.nonCFExitCountryCode || "").trim().toUpperCase();
  if (country && code && country.toUpperCase() !== code) return `${country} (${code})`;
  return country || code || "未获取";
}

function mihomoExitLocationText(item: MihomoResult): string {
  return mihomoExitCountryText(item);
}

function mihomoExitNetworkText(item: MihomoResult): string {
  const asn = (item.nonCFExitASN || "").trim();
  const org = (item.nonCFExitOrg || "").trim();
  return [asn, org].filter(Boolean).join(" · ") || "未获取";
}

function mihomoCFExitCountryText(item: MihomoResult): string {
  const country = (item.cfExitCountry || "").trim();
  const code = (item.cfExitCountryCode || item.cfLocation || "").trim().toUpperCase();
  if (country && code && country.toUpperCase() !== code) return `${country} (${code})`;
  return country || code || "未获取";
}

function mihomoExitNetworkSourceText(item: MihomoResult): string {
  return (item.cfExitIPInfoSource || "").trim() || "未获取";
}

function mihomoShareSummaryText(item: MihomoResult): string {
  const lines: string[] = [];
  lines.push(`节点: ${item.name || mihomoServerEndpoint(item)}`);
  lines.push(`协议/入口: ${item.protocol} | ${mihomoServerEndpoint(item)}${item.proxyIP ? ` | ProxyIP: ${item.proxyIP}` : ""}`);
  lines.push(`节点测活: ${mihomoTransportText(item)}${item.latencyMs > 0 ? ` (${item.latencyMs} ms)` : ""}`);
  if (item.transportStatus !== "connected") lines.push(`测活原因: ${mihomoTransportReason(item)}`);
  if (item.nonCFExitIP || item.nonCFExitCountryCode || item.nonCFExitNetworkType) {
    lines.push(`普通出口: ${[item.nonCFExitIP, mihomoExitCountryText(item), item.nonCFExitNetworkType, mihomoExitNetworkText(item), item.nonCFExitProbeSource ? `回显源 ${item.nonCFExitProbeSource}` : ""].filter(Boolean).join(" / ")}`);
  }
  if (item.proxyIP) {
    lines.push(`配置 ProxyIP: ${[item.proxyIP, item.proxyIPCountryCode, item.proxyIPNetworkType].filter(Boolean).join(" / ")}`);
  }
  if (item.cfExitIP || item.cfLocation || item.cfColo) {
    lines.push(`CF 侧出口: ${[item.cfExitIP, mihomoCFExitCountryText(item), item.cfExitNetworkType, item.cfColo ? `${item.cfColo} POP` : ""].filter(Boolean).join(" / ")}`);
  }
  const tags = mihomoServiceTags(item).map(t => t.text).filter(Boolean);
  if (tags.length) lines.push(`解锁状态: ${tags.join(" · ")}`);
  if ((item.speedMBps || 0) > 0) lines.push(`Server 下载速度: ${(item.speedMBps || 0).toFixed(2)} MB/s`);
  else if (item.checks && item.checks.speed && item.checks.speed.status !== "not_tested") {
    lines.push(`Server 下载速度: ${mihomoCheckText(item, "speed")}`);
  }
  return lines.join("\n");
}

function sortResultValue(item: ResultItem, key: ResultSortKey): string | number | null {
  switch (key) {
    case "ip":
      if ("ip" in item) return item.ip || null;
      if ("candidate" in item) return item.candidate || null;
      return item.name || `${item.server}:${item.port}`;
    case "proxyIP":
      if ("dataCenter" in item) return item.proxyIPStatus === "valid" ? 3 : item.proxyIPStatus === "invalid" ? 2 : item.proxyIPStatus === "untested" ? 1 : 0;
      if ("runtime_error" in item) return item.runtime_error ? 0 : item.success ? 2 : 1;
      return null;
    case "premiumRoute":
      if ("dataCenter" in item) return premiumRouteSortRank(item);
      if ("premium_route_status" in item) return proxyIPPremiumRouteSortRank(item);
      if ("name" in item && "server" in item) return mihomoPremiumRouteSortRank(item as MihomoResult);
      return null;
    case "location":
      if ("dataCenter" in item) return [item.country, item.dataCenter, item.city].filter(Boolean).join(" / ") || null;
      if ("probe_results" in item) {
        const exits = workerExitRecords(item);
        return exits.map(exit => [exit.country, exit.region, exit.city, exit.colo].filter(Boolean).join(" / ")).filter(Boolean).join("; ") || item.colo || null;
      }
      return "cfLocation" in item ? [item.cfExitCountry || item.cfExitCountryCode || item.cfLocation, item.cfColo, item.cfExitIP].filter(Boolean).join(" / ") || null : null;
    case "ispType": return "ispType" in item ? displayISPType(item.ispType) || null : "nonCFExitNetworkType" in item ? item.nonCFExitNetworkType || null : null;
    case "proxyIPNetwork": return "candidate_network_type" in item ? (displayISPType(item.candidate_network_type) || item.candidate_network_type || null) : null;
    case "ispOrg": return "ispOrg" in item ? item.ispOrg || null : "probe_results" in item ? workerExitCompanySummary(item) || null : "cfExitOrg" in item ? item.cfExitOrg || null : null;
    case "ispAsn": return "ispAsn" in item ? item.ispAsn || null : "probe_results" in item ? workerExitASNDetails(item) || null : "cfExitASN" in item ? item.cfExitASN || null : null;
    case "tcpLatencyMs":
      if ("tcpLatencyMs" in item) return item.tcpLatencyMs > 0 ? item.tcpLatencyMs : null;
      if ("probe_results" in item) {
        if (item.skipped || item.runtime_error) return null;
        const responseTime = numericValue(item.responseTime);
        return responseTime !== null && responseTime > 0 ? responseTime : null;
      }
      return "name" in item && item.latencyMs > 0 ? item.latencyMs : null;
    case "latencyMs":
      if ("probe_results" in item) {
        if (item.skipped || item.runtime_error) return null;
        const responseTime = numericValue(item.responseTime);
        return responseTime !== null && responseTime > 0 ? responseTime : null;
      }
      return "name" in item && item.latencyMs > 0 ? item.latencyMs : null;
    case "downloadSpeed":
      if ("downloadSpeed" in item) return !item.speedTested || Boolean(item.speedError) || item.downloadSpeed <= 0 ? null : item.downloadSpeed;
      if ("speedMBps" in item && typeof item.speedMBps === "number" && item.speedMBps > 0) return item.speedMBps;
      return null;
    case "ipv4": return "probe_results" in item ? (workerExitByFamily(item, "IPv4") !== "未获取" ? workerExitByFamily(item, "IPv4") : null) : null;
    case "ipv6": return "probe_results" in item ? (workerExitByFamily(item, "IPv6") !== "未获取" ? workerExitByFamily(item, "IPv6") : null) : null;
    case "native": return "ipNativeKnown" in item ? (item.ipNativeKnown ? (item.ipNative ? 1 : 0) : null) : null;
    case "tls": return "tls" in item ? (item.tls ? 1 : 0) : null;
    case "transport":
      if ("transportStatus" in item) {
        switch (item.transportStatus) {
          case "connected": return 3;
          case "failed": return 2;
          case "error": return 1;
          case "unknown": return 0;
          default: return item.success ? 3 : null;
        }
      }
      return null;
    case "status":
      if ("qualified" in item) return item.qualified ? 1 : 0;
      if ("runtime_error" in item) return item.runtime_error ? 0 : item.success ? 2 : 1;
      return item.success ? 1 : 0;
    case "family": return "candidate_ip_family" in item ? item.candidate_ip_family || ipFamilyLabel(item.candidate) : null;
    case "official":
      if ("cloudflareIPKnown" in item) return item.cloudflareIPKnown ? (item.cloudflareOfficial ? 1 : 0) : null;
      if ("cloudflare_ip_known" in item) return item.cloudflare_ip_known ? (item.cloudflare_official ? 1 : 0) : null;
      return "cloudflare" in item ? (item.cloudflare ? 1 : 0) : null;
    case "stack": return "inferred_stack" in item ? item.inferred_stack || null : null;
    case "proxy":
      if ("serverOverride" in item && item.serverOverride) return mihomoServerEndpoint(item) || null;
      return "proxyIP" in item ? item.proxyIP || null : null;
    case "cloudflare": return "cloudflare" in item ? (item.cloudflare ? 1 : 0) : null;
    case "chatgpt":
      if ("openAIWeb" in item) {
        const tag = mihomoOpenAITag(item as MihomoResult);
        return tag === "GPT⁺" ? 3 : tag === "GPT" ? 2 : tag === "GPT ?" ? 1 : tag === "GPT ×" ? 0 : null;
      }
      return "chatGPT" in item ? (item.chatGPT ? 1 : 0) : null;
    case "platforms": return "name" in item ? mihomoPlatforms(item) || null : null;
    case "youtubePremium":
      if (!("name" in item)) return null;
      switch (mihomoYouTubeState(item as MihomoResult)) {
        case "premium": return 3;
        case "no-premium": return 2;
        case "unknown": return 1;
        case "restricted": return 0;
      }
  }
}

function compareSortValues(a: string | number | null, b: string | number | null, direction: 1 | -1 = 1): number {
  // Missing values always stay at the end, regardless of sort direction.
  if (a === null && b !== null) return 1;
  if (a !== null && b === null) return -1;
  if (a === null && b === null) return 0;
  let compared = 0;
  if (typeof a === "number" && typeof b === "number") compared = a - b;
  else compared = naturalCollator.compare(String(a), String(b));
  return compared * direction;
}

function resultLivenessRank(item: ResultItem): number {
  if ("dataCenter" in item) return item.latencyMs > 0 ? 2 : 0;
  if ("probe_results" in item) {
    if (item.success && !item.runtime_error && !item.skipped) return 2;
    // A failed but genuinely measured probe is still more informative than
    // a skipped/runtime-error/untested candidate. Zero RTT is not a measurement.
    if (!item.skipped && !item.runtime_error && resultLatencyValue(item) !== null) return 1;
    return 0;
  }
  if (mihomoLivenessPassed(item as MihomoResult)) return 2;
  return resultLatencyValue(item) !== null ? 1 : 0;
}

function mihomoUnlockCounts(item: MihomoResult): { available: number; partial: number } {
  const keys = ["openai_web", "youtube", "netflix", "disney", "gemini", "tiktok", "x", "muse"];
  let available = 0;
  let partial = 0;
  for (const key of keys) {
    const check = item.checks ? item.checks[key] : undefined;
    if (check) {
      if (check.status === "available") available++;
      else if (check.status === "partial") partial++;
      continue;
    }

    // Older cached summaries may not contain the per-service checks map.
    // Use the already-normalized legacy fields only when that check is absent.
    if (key === "openai_web") {
      if (item.openAIClient || item.openAIWeb || item.chatGPT) available++;
      continue;
    }
    if (key === "youtube") {
      const state = mihomoYouTubeState(item);
      if (state === "premium") available++;
      else if (state === "no-premium") partial++;
      else if ((item.youtube || "").trim() && !/BLOCKED|地区不支持|未知|未检测|待确认|checking/i.test(item.youtube || "")) available++;
      continue;
    }
    if (key === "netflix") { if (item.netflix) available++; continue; }
    if (key === "disney") { if (item.disney) available++; continue; }
    if (key === "gemini") {
      const value = (item.gemini || "").trim();
      if (value && !/地区不支持|不支持/i.test(value)) {
        if (/疑似|待确认/i.test(value)) partial++;
        else available++;
      }
      continue;
    }
    if (key === "tiktok") {
      const value = (item.tiktok || "").trim();
      if (value && !/未知|未检测|待检测|受限|失败/i.test(value)) available++;
      continue;
    }
    if (key === "x") {
      if (item.x) available++;
      continue;
    }
    if (key === "muse") {
      const value = (item.muse || "").trim();
      if (/疑似|部分|待确认|验证中/i.test(value)) partial++;
      else if (value && !/受限|不可用|失败|未知|未检测|待检测/i.test(value)) available++;
    }
  }
  return { available, partial };
}

function resultUnlockCounts(item: ResultItem): { available: number; partial: number } {
  return "openAIWeb" in item ? mihomoUnlockCounts(item as MihomoResult) : { available: 0, partial: 0 };
}

function resultLatencyValue(item: ResultItem): number | null {
  const value = numericValue(sortResultValue(item, "latencyMs"));
  return value !== null && value > 0 ? value : null;
}

function resultSpeedValue(item: ResultItem): number | null {
  const value = numericValue(sortResultValue(item, "downloadSpeed"));
  return value !== null && value > 0 ? value : null;
}

function resultNetworkType(item: ResultItem): string {
  if ("ispType" in item) return displayISPType(item.ispType) || item.ispType || "";
  if ("candidate_network_type" in item) return displayISPType(item.candidate_network_type) || item.candidate_network_type || "";
  return "nonCFExitNetworkType" in item ? item.nonCFExitNetworkType || "" : "";
}

function networkTypeQualityRank(value: string): number {
  const normalized = value.trim().toLowerCase();
  if (/住宅|residential|home/.test(normalized)) return 0;
  if (/移动|mobile|cellular/.test(normalized)) return 1;
  if (/商宽|business|政府|政务|government|教育|education|银行|金融|banking/.test(normalized)) return 2;
  if (/机房|数据中心|datacenter|data center|hosting|vps|云计算|cloud/.test(normalized)) return 3;
  return 4;
}

type ResultQualityKey = {
  liveness: number;
  qualified: number;
  unlockAvailable: number;
  unlockPartial: number;
  residential: number;
  routeTier: number;
  latency: number | null;
  speed: number | null;
  network: number;
};

function resultRouteTierRank(item: ResultItem): number {
  const segments = "premiumRouteSegments" in item ? item.premiumRouteSegments || []
    : "premium_route_segments" in item ? item.premium_route_segments || [] : [];
  if (!segments.length) return 0;
  const hasCUII = segments.some(segment => normalizeRouteASN(segment.asn) === "AS9929");
  if (segments.some(segment => isPremiumTierSegment(segment, hasCUII))) return 2;
  return segments.some(segment => !isPremiumTierSegment(segment, hasCUII)) ? 1 : 0;
}

function resultQualityKey(item: ResultItem): ResultQualityKey {
  const unlocks = resultUnlockCounts(item);
  const networkRank = networkTypeQualityRank(resultNetworkType(item));
  return {
    liveness: resultLivenessRank(item),
    qualified: "qualified" in item && item.qualified ? 1 : 0,
    unlockAvailable: unlocks.available,
    unlockPartial: unlocks.partial,
    residential: networkRank === 0 ? 1 : 0,
    routeTier: resultRouteTierRank(item),
    latency: resultLatencyValue(item),
    speed: resultSpeedValue(item),
    network: networkRank,
  };
}

function compareOptionalNumber(a: number | null, b: number | null, direction: 1 | -1): number {
  // A missing metric always sorts after a known value, even for descending sort.
  if (a === null) return b === null ? 0 : 1;
  if (b === null) return -1;
  return (a - b) * direction;
}

/**
 * Invisible quality ordering: liveness, qualified status where available,
 * successful/partial unlock count, residential access, premium route tier,
 * latency, download speed, then other network types.
 * It only breaks ties in an explicit user-selected column. With no visible
 * column selected, it is the default ordering. Quality keys are precomputed
 * once per item so expensive service checks are not repeated by the sorter.
 */
function compareResultQuality(a: ResultQualityKey, b: ResultQualityKey): number {
  const liveness = b.liveness - a.liveness;
  if (liveness) return liveness;
  const qualified = b.qualified - a.qualified;
  if (qualified) return qualified;
  if (a.unlockAvailable !== b.unlockAvailable) return b.unlockAvailable - a.unlockAvailable;
  if (a.unlockPartial !== b.unlockPartial) return b.unlockPartial - a.unlockPartial;
  if (a.residential !== b.residential) return b.residential - a.residential;
  if (a.routeTier !== b.routeTier) return b.routeTier - a.routeTier;
  const latency = compareOptionalNumber(a.latency, b.latency, 1);
  if (latency) return latency;
  const speed = compareOptionalNumber(a.speed, b.speed, -1);
  if (speed) return speed;
  return a.network - b.network;
}

function sortResultItems<T extends ResultItem>(items: T[]): T[] {
  return items.map((item, index) => ({
    item,
    index,
    value: resultSort ? sortResultValue(item, resultSort.key) : null,
    quality: resultQualityKey(item),
  }))
    .sort((a, b) => {
      if (resultSort) {
        const primary = compareSortValues(a.value, b.value, resultSort.direction);
        if (primary) return primary;
      }
      const quality = compareResultQuality(a.quality, b.quality);
      return quality || a.index - b.index;
    })
    .map(entry => entry.item);
}

function sortedResults(items: ScanResult[]): ScanResult[] { return sortResultItems(items); }
function sortedProxyIPResults(items: ProxyIPWorkerResult[]): ProxyIPWorkerResult[] { return sortResultItems(items); }
function sortedMihomoResults(items: MihomoResult[]): MihomoResult[] { return sortResultItems(items); }

function updateSortHeaders() {
  resultSortSelect.value = resultSort ? resultSort.key : "none";
  resultHead.querySelectorAll<HTMLButtonElement>("button[data-sort]").forEach(button => {
    const key = button.dataset.sort as ResultSortKey;
    const th = button.closest("th");
    const active = Boolean(resultSort && resultSort.key === key);
    if (th) th.setAttribute("aria-sort", active ? (resultSort!.direction === 1 ? "ascending" : "descending") : "none");
    const indicator = button.querySelector<HTMLElement>(".sort-indicator");
    if (indicator) indicator.textContent = active ? (resultSort!.direction === 1 ? "▲" : "▼") : "↕";
    button.classList.toggle("active", active);
  });
}

function visibleCDNColumns(): CDNColumnSpec[] {
  return cdnColumnSpecs.filter(column => visibleResultColumnKeys("cdn", "list").indexOf(column.key) >= 0);
}

function createSortableHeader(label: string, sortKey?: ResultSortKey): HTMLElement {
  if (!sortKey) {
    const text = document.createElement("span");
    text.textContent = label;
    return text;
  }
  const button = document.createElement("button");
  button.type = "button";
  button.className = "sort-button";
  button.dataset.sort = sortKey;
  button.setAttribute("aria-label", `按${label}排序`);
  button.append(document.createTextNode(label));
  const indicator = document.createElement("span");
  indicator.className = "sort-indicator";
  indicator.setAttribute("aria-hidden", "true");
  indicator.textContent = "↕";
  button.appendChild(indicator);
  return button;
}

function renderCDNTableHead() {
  resultSection.dataset.visibleColumnCount = String(visibleCDNColumns().length);
  clearChildren(resultHead);
  const row = document.createElement("tr");
  for (const column of visibleCDNColumns()) {
    const cell = document.createElement("th");
    cell.dataset.columnKey = column.key;
    cell.appendChild(createSortableHeader(column.label, column.sortKey));
    row.appendChild(cell);
  }
  resultHead.appendChild(row);
  updateSortHeaders();
  scheduleResponsiveColumnVisibility();
}

const countryDisplayNames = (() => {
  try {
    return typeof Intl.DisplayNames === "function"
      ? new Intl.DisplayNames(["zh-CN"], { type: "region" })
      : null;
  } catch {
    return null;
  }
})();
const countryEnglishDisplayNames = (() => {
  try {
    return typeof Intl.DisplayNames === "function"
      ? new Intl.DisplayNames(["en"], { type: "region" })
      : null;
  } catch {
    return null;
  }
})();

function compactCDNLocation(item: ScanResult): string {
  const countryCode = (item.country || "").trim().toUpperCase();
  const pop = (item.dataCenter || "").trim().toUpperCase();
  const city = (item.city || "").trim();
  const countryName = countryCode && countryDisplayNames
    ? countryDisplayNames.of(countryCode) || ""
    : "";
  const englishCountryName = countryCode && countryEnglishDisplayNames
    ? countryEnglishDisplayNames.of(countryCode) || ""
    : "";
  const displayCity = city && city.toLocaleLowerCase() !== englishCountryName.toLocaleLowerCase()
    ? city
    : "";
  const primary = [countryCode, pop].filter(Boolean).join("/");
  const parts = [primary, displayCity, countryName].filter(Boolean);
  return parts.join(" · ") || (item.region || "未知").trim();
}

function updateResultSortOptions() {
  const specs = resultColumnSpecs();
  const sortable = specs.filter(column => Boolean(column.sortKey));
  const youtubeSortAvailable = taskMode === "mihomo";
  if (resultSort && !sortable.some(column => column.sortKey === resultSort!.key) && !(youtubeSortAvailable && resultSort.key === "youtubePremium")) resultSort = null;
  clearChildren(resultSortSelect);
  const defaultOption = document.createElement("option");
  defaultOption.value = "none";
  defaultOption.textContent = "默认顺序";
  resultSortSelect.appendChild(defaultOption);
  for (const column of sortable) {
    const option = document.createElement("option");
    option.value = column.sortKey!;
    option.textContent = column.label;
    resultSortSelect.appendChild(option);
  }
  if (youtubeSortAvailable) {
    const option = document.createElement("option");
    option.value = "youtubePremium";
    option.textContent = "YouTube Premium";
    resultSortSelect.appendChild(option);
  }
  if (taskMode === "cdn" && !sortable.some(column => column.sortKey === "proxyIP")) {
    const option = document.createElement("option");
    option.value = "proxyIP";
    option.textContent = "ProxyIP 状态";
    resultSortSelect.appendChild(option);
  }
  resultSortSelect.value = resultSort ? resultSort.key : "none";
}

function renderResultTableHead() {
  resultSection.dataset.visibleColumnCount = String(visibleResultColumnCount());
  if (taskMode === "cdn") {
    renderCDNTableHead();
    applySavedTableColumnWidths();
    return;
  }
  clearChildren(resultHead);
  const row = document.createElement("tr");
  for (const column of resultColumnSpecs()) {
    if (visibleResultColumnKeys(taskMode, "list").indexOf(column.key) < 0) continue;
    const cell = document.createElement("th");
    cell.dataset.columnKey = column.key;
    cell.appendChild(createSortableHeader(column.label, column.sortKey));
    row.appendChild(cell);
  }
  resultHead.appendChild(row);
  applySavedTableColumnWidths();
  updateSortHeaders();
  scheduleResponsiveColumnVisibility();
}

const tableColumnWidthsStorageKey = "cloudflare-best-ip.table-column-widths.v7";
const legacyTableColumnWidthsStorageKeys = ["cloudflare-best-ip.table-column-widths.v6", "cloudflare-best-ip.table-column-widths.v5", "cloudflare-best-ip.table-column-widths.v4", "cloudflare-best-ip.table-column-widths.v3", "cloudflare-best-ip.table-column-widths.v2"];
type TableColumnWidths = Record<string, number>;
let tableColumnWidths: TableColumnWidths = {};
try {
  const current = window.localStorage.getItem(tableColumnWidthsStorageKey);
  let legacy: string | null = null;
  let legacyKeyMatched = "";
  if (!current) {
    for (const legacyKey of legacyTableColumnWidthsStorageKeys) {
      legacy = window.localStorage.getItem(legacyKey);
      if (legacy) { legacyKeyMatched = legacyKey; break; }
    }
  }
  const stored = current || legacy;
  if (stored) {
    const parsed: unknown = JSON.parse(stored);
    if (parsed && typeof parsed === "object" && !Array.isArray(parsed)) {
      const keepMihomo = legacyKeyMatched === "cloudflare-best-ip.table-column-widths.v6" || legacyKeyMatched === "cloudflare-best-ip.table-column-widths.v5";
      for (const [key, value] of Object.entries(parsed as Record<string, unknown>)) {
        if (typeof value === "number" && Number.isFinite(value) && value >= 1 && value <= 900) {
          if (current || (!key.startsWith("cdn:") && (keepMihomo || !key.startsWith("mihomo:")))) {
            tableColumnWidths[key] = Math.round(value);
          }
        }
      }
      if (!current && legacy) window.localStorage.setItem(tableColumnWidthsStorageKey, JSON.stringify(tableColumnWidths));
    }
  }
} catch { /* ignore malformed local preferences */ }
// Muse adds another platform mark; migrate previous default weights so the
// media column remains wide enough after restoring older table preferences.
if (tableColumnWidths["mihomo:platforms"] === 10 || tableColumnWidths["mihomo:platforms"] === 16) {
  tableColumnWidths["mihomo:platforms"] = 18;
  try { window.localStorage.setItem(tableColumnWidthsStorageKey, JSON.stringify(tableColumnWidths)); } catch { /* storage unavailable */ }
}

const mihomoDefaultColumnWeights: Record<string, number> = {
  name: 24, proxy: 8, transport: 9, cloudflare: 7, chatgpt: 7,
  platforms: 18, route: 11, exit: 12, exitType: 8, exitNetwork: 10, latency: 8, speed: 8,
};
const mihomoMinimumColumnWidths: Record<string, number> = {
  name: 184, proxy: 62, transport: 76, cloudflare: 70, chatgpt: 64,
  platforms: 160, route: 112, exit: 92, exitType: 74, exitNetwork: 84, latency: 72, speed: 72,
};
const cdnDefaultColumnWidths: Record<CDNColumnKey, number> = {
  endpoint: 176, proxyip: 62, location: 110, type: 66, native: 64,
  tcp: 54, http: 54, speed: 72, status: 48, tls: 48, company: 92, asn: 66, route: 154,
};

function tableColumnWidthKey(columnKey: string): string {
  return `${taskMode}:${columnKey}`;
}

function mihomoResizeMinimums(headers: HTMLTableCellElement[], tableWidth: number): Record<string, number> {
  const desired: Record<string, number> = {};
  let desiredTotal = 0;
  for (const header of headers) {
    const key = header.dataset.columnKey || "";
    const value = mihomoMinimumColumnWidths[key] || 56;
    desired[key] = value;
    desiredTotal += value;
  }
  const availableBudget = Math.max(1, tableWidth * 0.88);
  const scale = desiredTotal > availableBudget ? availableBudget / desiredTotal : 1;
  for (const key of Object.keys(desired)) desired[key] *= scale;
  return desired;
}

function applySavedTableColumnWidths() {
  const table = resultTableWrap.querySelector<HTMLTableElement>("table");
  if (!table) return;
  const headers = Array.from(resultHead.querySelectorAll<HTMLTableCellElement>("th[data-column-key]"));
  const mihomoWeights = taskMode === "mihomo"
    ? headers.map(header => {
      const key = header.dataset.columnKey || "";
      return tableColumnWidths[tableColumnWidthKey(key)] || mihomoDefaultColumnWeights[key] || 1;
    })
    : [];
  const mihomoWeightTotal = mihomoWeights.reduce((sum, value) => sum + value, 0);
  if (taskMode === "mihomo") {
    table.style.width = "100%";
    table.style.minWidth = "100%";
    table.style.maxWidth = "";
    table.style.tableLayout = "auto";
    let colgroup = table.querySelector<HTMLTableColElement>("colgroup");
    if (!colgroup) {
      colgroup = document.createElement("colgroup") as HTMLTableColElement;
      table.insertBefore(colgroup, table.firstChild);
    }
    clearChildren(colgroup);
    headers.forEach((header, index) => {
      const key = header.dataset.columnKey || "";
      const weight = mihomoWeights[index] || 1;
      const percent = mihomoWeightTotal > 0 ? weight / mihomoWeightTotal * 100 : 100 / Math.max(1, headers.length);
      const column = document.createElement("col");
      column.dataset.columnKey = key;
      column.style.width = `${percent.toFixed(4)}%`;
      colgroup!.appendChild(column);
      header.style.width = `${percent.toFixed(4)}%`;
    });
  } else if (taskMode === "cdn") {
    const widths = headers.map(header => {
      const key = header.dataset.columnKey as CDNColumnKey;
      return tableColumnWidths[tableColumnWidthKey(key)] || cdnDefaultColumnWidths[key] || 64;
    });
    const baseTotal = widths.reduce((sum, width) => sum + width, 0);
    const availableWidth = Math.max(0, resultTableWrap.clientWidth - 2);
    if (availableWidth > 0 && baseTotal < availableWidth) {
      let flexIndex = headers.findIndex(header => header.dataset.columnKey === "company" && !tableColumnWidths[tableColumnWidthKey("company")]);
      if (flexIndex < 0) {
        for (let i = headers.length - 1; i >= 0; i--) {
          const key = headers[i].dataset.columnKey || "";
          if (!tableColumnWidths[tableColumnWidthKey(key)]) {
            flexIndex = i;
            break;
          }
        }
      }
      if (flexIndex >= 0) widths[flexIndex] += availableWidth - baseTotal;
    }
    const totalWidth = widths.reduce((sum, width) => sum + width, 0);
    const tableWidth = availableWidth > 0 ? Math.max(availableWidth, totalWidth) : totalWidth;
    table.style.width = `${tableWidth}px`;
    table.style.minWidth = availableWidth > 0 ? "100%" : `${tableWidth}px`;
    table.style.maxWidth = "none";
    table.style.tableLayout = "fixed";
    let colgroup = table.querySelector<HTMLTableColElement>("colgroup");
    if (!colgroup) {
      colgroup = document.createElement("colgroup") as HTMLTableColElement;
      table.insertBefore(colgroup, table.firstChild);
    }
    clearChildren(colgroup);
    headers.forEach((header, index) => {
      const key = header.dataset.columnKey as CDNColumnKey;
      const column = document.createElement("col");
      column.dataset.columnKey = key;
      column.style.width = `${widths[index]}px`;
      colgroup!.appendChild(column);
      header.style.width = `${widths[index]}px`;
    });
  } else {
    const hasCustomWidth = headers.some(header => Boolean(tableColumnWidths[tableColumnWidthKey(header.dataset.columnKey || "")]));
    if (hasCustomWidth) {
      let colgroup = table.querySelector<HTMLTableColElement>("colgroup");
      if (!colgroup) {
        colgroup = document.createElement("colgroup") as HTMLTableColElement;
        table.insertBefore(colgroup, table.firstChild);
      }
      clearChildren(colgroup);
      let sum = 0;
      headers.forEach(header => {
        const key = header.dataset.columnKey || "";
        const width = tableColumnWidths[tableColumnWidthKey(key)] || Math.max(64, Math.round(header.getBoundingClientRect().width) || 96);
        sum += width;
        const column = document.createElement("col");
        column.dataset.columnKey = key;
        column.style.width = `${width}px`;
        colgroup!.appendChild(column);
        header.style.width = `${width}px`;
      });
      table.style.width = `${sum}px`;
      table.style.minWidth = "100%";
      table.style.maxWidth = "none";
      table.style.tableLayout = "fixed";
    } else {
      table.style.width = "";
      table.style.minWidth = "";
      table.style.maxWidth = "";
      table.style.tableLayout = "";
      table.querySelector("colgroup")?.remove();
      headers.forEach(header => { header.style.width = ""; });
    }
  }
  for (let index = 0; index < headers.length; index++) {
    const header = headers[index];
    const key = header.dataset.columnKey || "";
    const isLastMihomoColumn = taskMode === "mihomo" && index === headers.length - 1;
    let handle = header.querySelector<HTMLElement>(".table-column-resize");
    if (isLastMihomoColumn) {
      handle?.remove();
      continue;
    }
    if (!handle) {
      handle = document.createElement("span");
      handle.className = "table-column-resize";
      handle.dataset.resizeColumn = key;
      handle.setAttribute("role", "separator");
      handle.setAttribute("aria-orientation", "vertical");
      const columnLabel = resultColumnSpecs().find(column => column.key === key)?.label || key;
      handle.setAttribute("aria-label", `调整${columnLabel}列宽`);
      handle.tabIndex = 0;
      handle.title = taskMode === "mihomo" ? "拖动调整本列和右侧列宽；双击恢复本列默认宽度" : "拖动调整列宽；双击恢复本列默认宽度";
      header.appendChild(handle);
    }
  }
}

let activeColumnResize: { header: HTMLTableCellElement; key: string; nextHeader?: HTMLTableCellElement; pointerId: number; startX: number; startWidth: number; currentWidth?: number; nextWidth?: number; startWidths?: Record<string, number> } | null = null;
function saveTableColumnWidths() {
  try { window.localStorage.setItem(tableColumnWidthsStorageKey, JSON.stringify(tableColumnWidths)); } catch { /* ignore storage quota */ }
}

function beginTableColumnResize(event: PointerEvent, handle: HTMLElement) {
  const header = handle.closest<HTMLTableCellElement>("th[data-column-key]");
  if (!header || event.button !== 0) return;
  event.preventDefault();
  event.stopPropagation();
  const headers = Array.from(resultHead.querySelectorAll<HTMLTableCellElement>("th[data-column-key]"));
  const headerIndex = headers.indexOf(header);
  const nextHeader = taskMode === "mihomo" ? headers[headerIndex + 1] : undefined;
  if (taskMode === "mihomo" && !nextHeader) return;
  const startWidths: Record<string, number> = {};
  if (taskMode === "mihomo") {
    for (const item of headers) startWidths[item.dataset.columnKey || ""] = item.getBoundingClientRect().width;
  }
  const initialWidth = Math.round(header.getBoundingClientRect().width);
  activeColumnResize = {
    header,
    key: header.dataset.columnKey || "",
    nextHeader,
    pointerId: event.pointerId,
    startX: event.clientX,
    startWidth: initialWidth,
    currentWidth: initialWidth,
    nextWidth: nextHeader ? Math.round(nextHeader.getBoundingClientRect().width) : undefined,
    startWidths: taskMode === "mihomo" ? startWidths : undefined,
  };
  handle.classList.add("dragging");
  document.documentElement.classList.add("is-column-resizing");
  try { handle.setPointerCapture(event.pointerId); } catch { /* pointer capture may be unavailable in older WebViews */ }
}

resultHead.addEventListener("pointerdown", event => {
  const target = event.target as HTMLElement | null;
  const handle = target?.closest<HTMLElement>(".table-column-resize");
  if (handle) beginTableColumnResize(event, handle);
});
resultHead.addEventListener("click", event => {
  const target = event.target as HTMLElement | null;
  if (target?.closest(".table-column-resize")) {
    event.preventDefault();
    event.stopPropagation();
  }
});

function applyMihomoResizePreview(widths: Record<string, number>) {
  const table = resultTableWrap.querySelector<HTMLTableElement>("table");
  const headers = Array.from(resultHead.querySelectorAll<HTMLTableCellElement>("th[data-column-key]"));
  if (!table || !headers.length) return;
  const total = headers.reduce((sum, header) => sum + Math.max(1, widths[header.dataset.columnKey || ""] || 1), 0);
  const colgroup = table.querySelector("colgroup");
  if (!colgroup) return;
  headers.forEach((header, index) => {
    const key = header.dataset.columnKey || "";
    const width = Math.max(1, widths[key] || 1);
    const percent = width / total * 100;
    const col = colgroup.children.item(index) as HTMLTableColElement | null;
    if (col) col.style.width = `${percent.toFixed(4)}%`;
    header.style.width = `${percent.toFixed(4)}%`;
  });
}

document.addEventListener("pointermove", event => {
  if (!activeColumnResize || event.pointerId !== activeColumnResize.pointerId) return;
  const delta = event.clientX - activeColumnResize.startX;
  if (taskMode === "mihomo" && activeColumnResize.nextHeader && activeColumnResize.startWidths) {
    const leftKey = activeColumnResize.key;
    const rightKey = activeColumnResize.nextHeader.dataset.columnKey || "";
    const pairTotal = activeColumnResize.startWidth + (activeColumnResize.nextWidth || 0);
    const tableWidth = Math.max(1, resultTableWrap.clientWidth || window.innerWidth);
    const minimums = mihomoResizeMinimums(Array.from(resultHead.querySelectorAll<HTMLTableCellElement>("th[data-column-key]")), tableWidth);
    let minLeft = minimums[leftKey] || 32;
    let minRight = minimums[rightKey] || 32;
    if (minLeft + minRight >= pairTotal) {
      const scale = Math.max(0.05, (pairTotal * 0.96) / Math.max(1, minLeft + minRight));
      minLeft *= scale;
      minRight *= scale;
    }
    const nextLeft = Math.min(pairTotal - minRight, Math.max(minLeft, activeColumnResize.startWidth + delta));
    const preview = { ...activeColumnResize.startWidths, [leftKey]: nextLeft, [rightKey]: pairTotal - nextLeft };
    applyMihomoResizePreview(preview);
    return;
  }
  const width = Math.round(Math.min(900, Math.max(40, activeColumnResize.startWidth + delta)));
  activeColumnResize.currentWidth = width;
  activeColumnResize.header.style.width = `${width}px`;
  const table = resultTableWrap.querySelector<HTMLTableElement>("table");
  if (table) {
    const col = table.querySelector<HTMLTableColElement>(`colgroup col[data-column-key="${activeColumnResize.key}"]`);
    if (col) col.style.width = `${width}px`;
    if (taskMode === "cdn") {
      const cols = Array.from(table.querySelectorAll<HTMLTableColElement>("colgroup col"));
      const sum = cols.reduce((acc, item) => acc + (parseFloat(item.style.width) || item.getBoundingClientRect().width || 60), 0);
      const available = Math.max(0, resultTableWrap.clientWidth - 2);
      const targetWidth = Math.max(available, Math.round(sum));
      table.style.width = `${targetWidth}px`;
      table.style.minWidth = available > 0 ? "100%" : `${targetWidth}px`;
    }
  }
});

function finishTableColumnResize() {
  if (!activeColumnResize) return;
  const { header, key, currentWidth } = activeColumnResize;
  const handle = header.querySelector<HTMLElement>(".table-column-resize");
  handle?.classList.remove("dragging");
  if (taskMode === "mihomo") {
    const headers = Array.from(resultHead.querySelectorAll<HTMLTableCellElement>("th[data-column-key]"));
    for (const item of headers) {
      tableColumnWidths[tableColumnWidthKey(item.dataset.columnKey || "")] = Math.max(1, Math.round(item.getBoundingClientRect().width));
    }
  } else {
    tableColumnWidths[tableColumnWidthKey(key)] = currentWidth || Math.round(header.getBoundingClientRect().width);
  }
  saveTableColumnWidths();
  activeColumnResize = null;
  document.documentElement.classList.remove("is-column-resizing");
  applySavedTableColumnWidths();
}
document.addEventListener("pointerup", finishTableColumnResize);
document.addEventListener("pointercancel", finishTableColumnResize);

resultHead.addEventListener("dblclick", event => {
  const target = event.target as HTMLElement | null;
  const handle = target?.closest<HTMLElement>(".table-column-resize");
  if (!handle) return;
  const header = handle.closest<HTMLTableCellElement>("th[data-column-key]");
  if (!header) return;
  const key = tableColumnWidthKey(header.dataset.columnKey || "");
  delete tableColumnWidths[key];
  saveTableColumnWidths();
  header.style.width = "";
  applySavedTableColumnWidths();
});

resultHead.addEventListener("keydown", event => {
  const target = event.target as HTMLElement | null;
  const handle = target?.closest<HTMLElement>(".table-column-resize");
  if (!handle || (event.key !== "ArrowLeft" && event.key !== "ArrowRight")) return;
  const header = handle.closest<HTMLTableCellElement>("th[data-column-key]");
  if (!header) return;
  event.preventDefault();
  if (taskMode === "mihomo") {
    const headers = Array.from(resultHead.querySelectorAll<HTMLTableCellElement>("th[data-column-key]"));
    const index = headers.indexOf(header);
    const next = headers[index + 1];
    if (!next) return;
    const leftKey = header.dataset.columnKey || "";
    const rightKey = next.dataset.columnKey || "";
    const left = header.getBoundingClientRect().width;
    const right = next.getBoundingClientRect().width;
    const pair = left + right;
    const delta = event.key === "ArrowRight" ? 12 : -12;
    const minimums = mihomoResizeMinimums(headers, Math.max(1, resultTableWrap.clientWidth || window.innerWidth));
    let minLeft = minimums[leftKey] || 32;
    let minRight = minimums[rightKey] || 32;
    if (minLeft + minRight >= pair) {
      const scale = Math.max(0.05, (pair * 0.96) / Math.max(1, minLeft + minRight));
      minLeft *= scale;
      minRight *= scale;
    }
    const newLeft = Math.min(pair - minRight, Math.max(minLeft, left + delta));
    const preview: Record<string, number> = {};
    headers.forEach(item => preview[item.dataset.columnKey || ""] = item.getBoundingClientRect().width);
    preview[leftKey] = newLeft;
    preview[rightKey] = pair - newLeft;
    applyMihomoResizePreview(preview);
    headers.forEach(item => tableColumnWidths[tableColumnWidthKey(item.dataset.columnKey || "")] = Math.max(1, Math.round(preview[item.dataset.columnKey || ""] || item.getBoundingClientRect().width)));
    saveTableColumnWidths();
    applySavedTableColumnWidths();
    return;
  }
  const current = tableColumnWidths[tableColumnWidthKey(header.dataset.columnKey || "")] || Math.round(header.getBoundingClientRect().width);
  const width = Math.min(900, Math.max(40, current + (event.key === "ArrowRight" ? 12 : -12)));
  tableColumnWidths[tableColumnWidthKey(header.dataset.columnKey || "")] = width;
  saveTableColumnWidths();
  applySavedTableColumnWidths();
});

let responsiveColumnFrame = 0;
function applyResponsiveColumnVisibility() {
  const width = Math.floor(resultSection.clientWidth || resultTableWrap.clientWidth || window.innerWidth);
  if (!width) return;
  const density = width < 650 ? "compact" : width < 900 ? "balanced" : "comfortable";
  if (resultTableWrap.dataset.density !== density) resultTableWrap.dataset.density = density;
  if (taskMode === "cdn" && resultView === "list" && !activeColumnResize) {
    applySavedTableColumnWidths();
  }
}

function scheduleResponsiveColumnVisibility() {
  if (responsiveColumnFrame) return;
  responsiveColumnFrame = window.requestAnimationFrame(() => {
    responsiveColumnFrame = 0;
    applyResponsiveColumnVisibility();
  });
}

if (typeof ResizeObserver !== "undefined") {
  // Locale changes can alter the result section's height without changing its
  // available width. Column density/width calculations only depend on width,
  // so ignore height-only ResizeObserver notifications. This also prevents a
  // descendant table re-layout from feeding back into the observer loop.
  let lastResponsiveResultWidth = -1;
  const resultResizeObserver = new ResizeObserver(() => {
    const width = Math.round(resultSection.clientWidth);
    if (width === lastResponsiveResultWidth) return;
    lastResponsiveResultWidth = width;
    scheduleResponsiveColumnVisibility();
  });
  resultResizeObserver.observe(resultSection);
} else {
  window.addEventListener("resize", scheduleResponsiveColumnVisibility);
}

function renderResultColumnSettings() {
  const menu = byId<HTMLElement>("resultColumnMenu");
  clearChildren(menu);
  const hint = document.createElement("p");
  hint.className = "result-column-hint";
  const activeView: ResultView = resultView;
  const viewLabel = activeView === "cards" ? "卡片" : "列表";
  hint.textContent = taskMode === "mihomo" && activeView === "list"
    ? "拖动表头分隔线调整列宽；双击分隔线恢复默认宽度。"
    : `仅设置${viewLabel}视图显示的信息；切换视图后可单独配置另一组字段。`;
  menu.appendChild(hint);
  const specs = resultColumnSpecs();
  const visible = visibleResultColumnKeys(taskMode, activeView);
  const summary = byId<HTMLElement>("resultColumnSettings").querySelector("summary");
  if (summary) { summary.setAttribute("aria-label", `设置${viewLabel}显示的信息`); summary.title = `设置${viewLabel}显示的信息`; }
  for (const column of specs) {
    const label = document.createElement("label");
    const input = document.createElement("input");
    input.type = "checkbox";
    input.checked = visible.indexOf(column.key) >= 0;
    input.disabled = Boolean(column.locked);
    input.addEventListener("change", () => {
      const next = visibleResultColumnKeys(taskMode, activeView).filter(key => key !== column.key);
      if (input.checked) next.push(column.key);
      const locked = specs.filter(item => item.locked).map(item => item.key);
      const ordered = specs.map(item => item.key).filter(key => locked.indexOf(key) >= 0 || next.indexOf(key) >= 0);
      if (activeView === "cards") cardResultColumns[taskMode] = ordered;
      else baseResultColumns[taskMode] = ordered;
      if (activeView === "list") {
        if (taskMode === "proxyip") visibleProxyIPColumnKeys = ordered;
        else if (taskMode === "mihomo") visibleMihomoColumnKeys = ordered;
        else visibleCDNColumnKeys = ordered as CDNColumnKey[];
      }
      persistResultColumns(taskMode, activeView);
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

function appendModeCell(row: HTMLTableRowElement, key: string, cellValue: string | HTMLElement, title = "") {
  const column = resultColumnSpecs().find(item => item.key === key);
  if (visibleResultColumnKeys(taskMode, "list").indexOf(key) < 0) return null;
  const cell = row.insertCell();
  cell.dataset.columnKey = key;
  cell.dataset.label = column ? column.label : key;
  if (typeof cellValue === "string") cell.textContent = cellValue;
  else cell.appendChild(cellValue);
  if (title) cell.title = title;
  return cell;
}

function appendCDNCell(row: HTMLTableRowElement, key: CDNColumnKey, cellValue: string | HTMLElement, title = "") {
  if (visibleResultColumnKeys("cdn", "list").indexOf(key) < 0) return null;
  const column = cdnColumnSpecs.find(item => item.key === key);
  const cell = row.insertCell();
  cell.dataset.columnKey = key;
  cell.dataset.label = column ? column.label : key;
  if (typeof cellValue === "string") cell.textContent = cellValue;
  else cell.appendChild(cellValue);
  if (title) cell.title = title;
  return cell;
}

renderResultColumnSettings();

const resultColumnSettings = byId<HTMLDetailsElement>("resultColumnSettings");
const resultColumnMenu = byId<HTMLElement>("resultColumnMenu");
const resultExportMenu = byId<HTMLDetailsElement>("resultExportMenu");
document.addEventListener("pointerdown", event => {
  const target = event.target;
  if (resultExportMenu.open && target instanceof Node && !resultExportMenu.contains(target)) {
    resultExportMenu.open = false;
  }
}, true);
if (typeof window.PointerEvent === "undefined") {
  document.addEventListener("mousedown", event => {
    if (resultExportMenu.open && event.target instanceof Node && !resultExportMenu.contains(event.target)) resultExportMenu.open = false;
  }, true);
  document.addEventListener("touchstart", event => {
    if (resultExportMenu.open && event.target instanceof Node && !resultExportMenu.contains(event.target)) resultExportMenu.open = false;
  }, true);
}
document.addEventListener("keydown", event => {
  if (event.key === "Escape" && resultExportMenu.open) resultExportMenu.open = false;
});
resultExportMenu.addEventListener("click", event => {
  const target = event.target as HTMLElement | null;
  if (target?.closest("button")) setTimeout(() => { resultExportMenu.open = false; }, 0);
});

function restoreResultColumnMenu() {
  if (resultColumnMenu.parentElement !== resultColumnSettings) resultColumnSettings.appendChild(resultColumnMenu);
  resultColumnMenu.classList.remove("is-portaled");
  resultColumnMenu.style.removeProperty("left");
  resultColumnMenu.style.removeProperty("top");
  resultColumnMenu.style.removeProperty("width");
  resultColumnMenu.style.removeProperty("visibility");
}
function positionResultColumnMenu() {
  if (!resultColumnSettings.open || resultColumnSettings.hidden) return;
  const summary = resultColumnSettings.querySelector<HTMLElement>("summary");
  if (!summary) return;
  if (resultColumnMenu.parentElement !== document.body) document.body.appendChild(resultColumnMenu);
  resultColumnMenu.classList.add("is-portaled");
  resultColumnMenu.style.visibility = "hidden";
  const margin = 12;
  const menuWidth = Math.max(0, Math.min(248, window.innerWidth - margin * 2));
  resultColumnMenu.style.width = `${menuWidth}px`;
  resultColumnMenu.style.left = `${margin}px`;
  resultColumnMenu.style.top = `${margin}px`;
  const anchor = summary.getBoundingClientRect();
  const menuHeight = resultColumnMenu.getBoundingClientRect().height || 240;
  const left = Math.min(Math.max(margin, anchor.left), window.innerWidth - menuWidth - margin);
  let top = anchor.bottom + 7;
  if (top + menuHeight > window.innerHeight - margin) top = Math.max(margin, anchor.top - menuHeight - 7);
  resultColumnMenu.style.left = `${Math.round(left)}px`;
  resultColumnMenu.style.top = `${Math.round(top)}px`;
  resultColumnMenu.style.visibility = "visible";
}
function closeResultColumnMenu() {
  resultColumnSettings.open = false;
  restoreResultColumnMenu();
}
resultColumnSettings.addEventListener("toggle", () => {
  if (resultColumnSettings.open && !resultColumnSettings.hidden) {
    positionResultColumnMenu();
  } else {
    restoreResultColumnMenu();
  }
});
const closeResultColumnMenuOutside = (event: Event) => {
  if (!resultColumnSettings.open) return;
  const target = event.target;
  if (target instanceof Node && !resultColumnSettings.contains(target) && !resultColumnMenu.contains(target)) {
    closeResultColumnMenu();
  }
};
document.addEventListener("pointerdown", closeResultColumnMenuOutside);
if (typeof window.PointerEvent === "undefined") {
  document.addEventListener("mousedown", closeResultColumnMenuOutside);
  document.addEventListener("touchstart", closeResultColumnMenuOutside);
}
document.addEventListener("keydown", event => {
  if (event.key === "Escape" && resultColumnSettings.open) closeResultColumnMenu();
});
window.addEventListener("resize", positionResultColumnMenu);
document.addEventListener("scroll", positionResultColumnMenu, true);
const ispTypeLabels: Record<string, string> = {
  anycast: "任播网络", datacenter: "机房", hosting: "机房", mobile: "移动网络",
  vpn: "VPN 出口", proxy: "公开代理", tor: "Tor 出口", satellite: "卫星网络",
  residential: "住宅", business: "商宽", government: "政府", banking: "银行",
  military: "军事", education: "教育",
};

function compactASNLineText(asn?: string, line?: string): string {
  const rawASN = (asn || "").trim();
  const asnLabel = rawASN
    ? (/^AS/i.test(rawASN) ? rawASN.toUpperCase() : (/^\d+$/.test(rawASN) ? `AS${rawASN}` : rawASN))
    : "";
  const lineLabel = (line || "").trim()
    .replace(/[（(]\s*AS\d+\s*[）)]/gi, "")
    .replace(/相关$/, "")
    .trim();
  return [asnLabel, lineLabel].filter(Boolean).join(" · ") || "—";
}

function displayISPType(val?: string): string {
  const label = (val || "").trim();
  return ispTypeLabels[label.toLowerCase()] || label;
}

function formatSpeed(speed: number): string {
  if (speed < 0.01) return speed.toFixed(6);
  if (speed < 1) return speed.toFixed(4);
  return speed.toFixed(2);
}

function formatEndpoint(item: ScanResult): string {
  const ip = item.ip.indexOf(":") >= 0 && item.ip.indexOf("[") !== 0 ? `[${item.ip}]` : item.ip;
  return `${ip}:${item.port}`;
}

function compactISPType(val?: string): string {
  const raw = (val || "").trim();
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

function edgeTunnelRemark(item: ScanResult): string {
  const location = [item.country, item.dataCenter].map(v => (v || "").trim().toUpperCase()).filter(Boolean).join("-");
  const cloudflare = item.cloudflareIPKnown ? (item.cloudflareOfficial ? "CF官方" : "非CF") : "";
  const proxyIP = item.proxyIPStatus === "valid" ? "ProxyIP" : item.proxyIPStatus === "invalid" ? "非ProxyIP" : item.proxyIPStatus === "skipped" ? "官方IP" : item.proxyIPStatus === "untested" ? "ProxyIP未测" : "";
  const native = item.ipNativeKnown ? (item.ipNative ? "原生" : "广播") : "";
  const network = compactISPType(item.ispType);
  const speed = item.speedTested && !item.speedError && item.downloadSpeed > 0
    ? `${formatSpeed(item.downloadSpeed)}MB/s` : "";
  const latency = item.latencyMs > 0 ? `${item.latencyMs}ms` : "";
  return [location, cloudflare, proxyIP, native, network, speed, latency].filter(Boolean).join("-") || "Cloudflare IP";
}

function edgeTunnelText(items: ScanResult[]): string {
  return items.map(item => `${formatEndpoint(item)}#${edgeTunnelRemark(item)}`).join("\n");
}

function csvCell(val: string | number | boolean): string {
  const text = String(val !== null && val !== undefined ? val : "");
  return /[",\r\n]/.test(text) ? `"${text.replace(/"/g, '""')}"` : text;
}

function resultsCSV(items: ScanResult[]): string {
  const rows: (string | number | boolean)[][] = [
    ["IP地址", "端口", "Cloudflare 官方 IP", "TLS", "数据中心", "地区", "城市", "网络类型", "ISP / Company", "ASN", "线路标记", "IP 属性", "检测数据源", "TCP延迟(ms)", "HTTP延迟(ms)", "下载速度(MB/s)", "测速状态", "优选达标", "ProxyIP 状态", "优选 IP 可用性", "精品线路等级", "精品线路证据", "命中 TTL 数", "响应 IP 数", "RIPE 吻合 TTL 数", "RIPE 复核", "线路位置（估算）", "EdgeTunnel 导入行"],
  ];
  for (const item of items) {
    rows.push([
      item.ip, item.port, item.cloudflareIPKnown ? (item.cloudflareOfficial ? "是" : "否") : "未知", item.tls, item.dataCenter, item.region, item.city,
      displayISPType(item.ispType), item.ispOrg || "", item.ispAsn || "", (item.ispLine || "").replace(/[（(]\s*AS\d+\s*[）)]/gi, "").replace(/相关$/, "").trim(), item.ipNativeKnown ? (item.ipNative ? "原生" : "广播") : "未知", item.ispSource || "",
      item.tcpLatencyMs, item.latencyMs, item.speedTested ? item.downloadSpeed : "",
      !item.speedTested ? "未测速" : item.speedError ? "失败" : item.speedPartial ? "采样" : "完成",
      item.qualified,
      ({ valid: "可用", invalid: "无效", skipped: item.cloudflareIPKnown && item.cloudflareOfficial ? "跳过（官方 IP）" : "未测", untested: "异常 / 未检测" } as Record<string, string>)[item.proxyIPStatus || "untested"],
      item.proxyIPPreferredChecked ? (item.proxyIPPreferredOK ? `可用${item.proxyIPPreferredColo ? ` · ${item.proxyIPPreferredColo}` : ""}` : "不可用") : "未检测",
      item.premiumRouteEvidenceLevel === "multi_hop" ? "多跳" : item.premiumRouteEvidenceLevel === "single_hop" ? "单跳线索" : "",
      (item.premiumRouteSegments || []).map(segment => `${segment.line || segment.asn} TTL${segment.hopStart}${segment.hopEnd !== segment.hopStart ? `-${segment.hopEnd}` : ""} ${premiumRoutePositionLabel(segment.position)} ${premiumRouteVerificationLabel(segment.ripeStatus)}`).join(" | "),
      item.premiumRouteMatchedTTLCount || 0, item.premiumRouteMatchedResponders || 0, item.premiumRouteRIPEConfirmedTTLs || 0,
      premiumRouteVerificationLabel(item.premiumRouteVerification), premiumRoutePositionLabel(item.premiumRoutePosition),
      `${formatEndpoint(item)}#${edgeTunnelRemark(item)}`,
    ]);
  }
  return "\uFEFF" + rows.map(row => row.map(csvCell).join(",")).join("\r\n");
}

function mihomoLivenessPassed(item: MihomoResult): boolean {
  const livenessStatus = item.checks?.liveness?.status;
  const googleStatus = item.checks?.google?.status;
  const transportCheckStatus = item.checks?.transport?.status;
  // ProxyIP candidates use Cloudflare Trace as their explicit liveness gate;
  // Google 204 is intentionally marked not_tested for those results.
  if (livenessStatus === "available") {
    if (item.transportStatus && item.transportStatus !== "connected") return false;
    return item.transportStatus === "connected" || item.success === true;
  }
  if ([livenessStatus, googleStatus, transportCheckStatus].some(status => status === "failed" || status === "error" || status === "not_tested")) return false;
  if (item.transportStatus === "connected") return true;
  if (item.transportStatus) return false;
  if (googleStatus === "available" || transportCheckStatus === "available") return true;
  if (livenessStatus || googleStatus || transportCheckStatus) return false;
  // Legacy cached summaries did not always include transportStatus/checks.
  // A positive RTT together with success is the only safe fallback.
  return item.success === true && item.latencyMs > 0;
}

function mihomoHasServicePass(item: MihomoResult): boolean {
  if (!mihomoLivenessPassed(item)) return false;
  if (item.openAIWeb) return true;
  return ["youtube", "netflix", "disney", "gemini", "tiktok"]
    .some(key => Boolean(item.checks && item.checks[key] && item.checks[key].status === "available"));
}

function filteredMihomoResults(): MihomoResult[] {
  if (!lastMihomoSummary) return [];
  const mode = lastMihomoSummary.mode || mihomoMode;
  return lastMihomoSummary.results.filter(item => {
    // In ProxyIP mode the result list is a replacement-result list. Original
    // source baselines remain available in summary.baseline* counters only;
    // they must not be mixed with successfully injected candidates.
    if (mode === "proxyip" && item.baseline) return false;
    // Failed liveness / transport checks stay in summary counters and logs.
    if (!mihomoLivenessPassed(item)) return false;
    if (resultFilter.value === "route-hit" && !mihomoHasPremiumRoute(item)) return false;
    if (resultFilter.value === "qualified") {
      const passed = mode === "proxyip"
        ? !item.baseline && mihomoHasServicePass(item)
        : mihomoHasServicePass(item);
      if (!passed) return false;
    }
    const youtubeState = mihomoYouTubeState(item);
    if (resultFilter.value === "youtube-premium" && youtubeState !== "premium") return false;
    if (resultFilter.value === "youtube-no-premium" && youtubeState !== "no-premium") return false;
    if (resultFilter.value === "youtube-exclude-no-premium" && youtubeState === "no-premium") return false;
    const selectedHost = selectedMihomoFacetFilters.host;
    if (selectedHost.size && !selectedHost.has(mihomoFilterHost(item))) return false;
    const selectedNetwork = selectedMihomoFacetFilters.network;
    if (selectedNetwork.size && !selectedNetwork.has(mihomoFilterNetwork(item))) return false;
    if (!mihomoPremiumRouteFacetMatches(item, selectedMihomoFacetFilters.route)) return false;
    const selectedSpeed = selectedMihomoFacetFilters.speed;
    if (selectedSpeed.size && !selectedSpeed.has(mihomoFilterSpeed(item))) return false;
    const selectedProtocol = selectedMihomoFacetFilters.protocol;
    const protocol = (item.protocol || "").trim().toLocaleLowerCase() || "__unknown__";
    if (selectedProtocol.size && !selectedProtocol.has(protocol)) return false;
    for (const service of mihomoUnlockServices) {
      const selectedStates = selectedMihomoUnlockFilters[service.key];
      if (selectedStates.size && !selectedStates.has(mihomoUnlockFilterState(item, service.key))) return false;
    }
    return passesCountryFilter("mihomo", item);
  });
}

type ResultIndexCache = { source: readonly object[] | null; indexes: WeakMap<object, number> };
const resultIndexCaches: Record<ResultMode, ResultIndexCache> = {
  cdn: { source: null, indexes: new WeakMap<object, number>() },
  proxyip: { source: null, indexes: new WeakMap<object, number>() },
  mihomo: { source: null, indexes: new WeakMap<object, number>() },
};

function resultIndex(mode: ResultMode, results: readonly object[], item: object): number {
  const cache = resultIndexCaches[mode];
  if (cache.source !== results) {
    const indexes = new WeakMap<object, number>();
    results.forEach((result, index) => {
      // Match Array#indexOf semantics if the same object reference appears twice.
      if (!indexes.has(result)) indexes.set(result, index);
    });
    cache.source = results;
    cache.indexes = indexes;
  }
  return cache.indexes.get(item) ?? -1;
}

function resultKey(item: ScanResult | ProxyIPWorkerResult | MihomoResult): string {
  if (taskMode === "cdn" && lastSummary) return `cdn:${resultIndex("cdn", lastSummary.results, item)}`;
  if (taskMode === "proxyip" && lastProxyIPSummary) return `proxyip:${resultIndex("proxyip", lastProxyIPSummary.results || [], item)}`;
  if (taskMode === "mihomo" && lastMihomoSummary) return `mihomo:${resultIndex("mihomo", lastMihomoSummary.results, item)}`;
  return "";
}

function visibleResultKeys(): string[] {
  const items = taskMode === "cdn" ? sortedResults(filteredResults()) : taskMode === "proxyip" ? sortedProxyIPResults(filteredProxyIPResults()) : sortedMihomoResults(filteredMihomoResults());
  return items.map(resultKey).filter(key => Boolean(key) && !key.endsWith(":-1"));
}

function updateSelectionUI() {
  const tools = byId<HTMLElement>("selectionTools");
  const visible = new Set(visibleResultKeys());
  // Selection may span all pages. Use constant-time membership checks so
  // selecting tens of thousands of rows does not devolve into O(n²) work.
  for (const key of Array.from(selectedResultKeys)) if (!visible.has(key)) selectedResultKeys.delete(key);
  const count = selectedResultKeys.size;
  if (count === 0) mobileSelectionMode = false;
  byId<HTMLElement>("resultToolbarMain").dataset.selectionActive = String(count > 0);
  byId<HTMLElement>("resultToolbarActions").dataset.selectionActive = String(count > 0);
  tools.hidden = count === 0;
  byId<HTMLElement>("resultSelectionRow").hidden = count === 0;
  const exportMenu = byId<HTMLDetailsElement>("resultExportMenu");
  exportMenu.hidden = count > 0;
  if (count > 0) exportMenu.open = false;
  byId<HTMLElement>("selectionCount").textContent = `已选 ${count} 项`;
  byId<HTMLButtonElement>("copySelectedResults").disabled = count === 0;
  if (taskMode === "mihomo") {
    setActionButtonLabel(byId<HTMLButtonElement>("copyResults"), "复制 YAML");
    setActionButtonLabel(byId<HTMLButtonElement>("copyMihomoURIs"), "复制 URI");
    byId<HTMLButtonElement>("copySelectedResults").textContent = "复制选中 YAML";
  }
  const selectedURIButton = byId<HTMLButtonElement>("copySelectedURIs");
  selectedURIButton.hidden = taskMode !== "mihomo";
  selectedURIButton.disabled = count === 0;
  const mainURIButton = byId<HTMLButtonElement>("copyMihomoURIs");
  if (mainURIButton) {
    mainURIButton.hidden = taskMode !== "mihomo";
    mainURIButton.disabled = taskMode !== "mihomo" || filteredMihomoResults().length === 0;
  }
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
  if (event && event.shiftKey && selectionAnchorKey && keys.indexOf(selectionAnchorKey) >= 0) {
    const start = keys.indexOf(selectionAnchorKey), end = keys.indexOf(key);
    if (!event.ctrlKey && !event.metaKey) selectedResultKeys.clear();
    keys.slice(Math.min(start, end), Math.max(start, end) + 1).forEach(item => selectedResultKeys.add(item));
  } else if (additive || (event && (event.ctrlKey || event.metaKey))) {
    if (selectedResultKeys.has(key)) selectedResultKeys.delete(key); else selectedResultKeys.add(key);
    selectionAnchorKey = key;
  } else if (selectedResultKeys.has(key)) {
    selectedResultKeys.clear();
    selectionAnchorKey = "";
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
  else content = mihomoNodeConfigsYaml(filteredMihomoResults().filter(item => mihomoCandidatePasses(item) && keys.has(resultKey(item))));
  if (!content) { addToast("选中的项目没有可复制的可用节点", "warning"); return; }
  if (await copyText(content)) addToast(taskMode === "mihomo" ? `已复制 ${keys.size} 项完整 Mihomo 节点配置` : `已复制 ${keys.size} 项结果`, "success");
  else addLog("复制选中节点失败：剪贴板不可用。");
}

function updateResultActions() {
  if (running && !resultSkeleton.hidden) {
    byId<HTMLButtonElement>("copyResults").disabled = true;
    byId<HTMLButtonElement>("copyMihomoURIs").disabled = true;
    byId<HTMLButtonElement>("downloadTxt").disabled = true;
    byId<HTMLButtonElement>("downloadCsv").disabled = true;
    byId<HTMLButtonElement>("copyMihomoEndpoints").disabled = true;
    updateScanResultImportButton();
    updateSelectionUI();
    return;
  }
  const hasRows = taskMode === "cdn"
    ? filteredResults().length > 0
    : taskMode === "proxyip" ? filteredProxyIPResults().length > 0 : filteredMihomoResults().length > 0;
  const hasExportable = taskMode === "cdn"
    ? hasRows
    : taskMode === "proxyip"
      ? filteredProxyIPResults().some(item => item.success)
      : filteredMihomoResults().some(mihomoCandidatePasses);
  byId<HTMLButtonElement>("copyResults").disabled = !hasExportable;
  const copyURIButton = byId<HTMLButtonElement>("copyMihomoURIs");
  if (copyURIButton) {
    copyURIButton.hidden = taskMode !== "mihomo";
    copyURIButton.disabled = taskMode !== "mihomo" || filteredMihomoResults().length === 0;
  }
  byId<HTMLButtonElement>("downloadTxt").disabled = !hasExportable;
  byId<HTMLButtonElement>("downloadCsv").disabled = !hasRows;
  const endpointButton = byId<HTMLButtonElement>("copyMihomoEndpoints");
  endpointButton.hidden = taskMode !== "mihomo";
  endpointButton.disabled = !filteredMihomoResults().some(mihomoCandidatePasses);
  updateScanResultImportButton();
  updateSelectionUI();
}

function updateScanResultImportButton() {
  updateProxyIPCandidatePresetButtons();
}

function setResultView(view: "cards" | "list", manual = false) {
  if (manual) {
    preferredResultView = view;
    resultViewManuallyChosen = true;
  }
  const effectiveView = view;
  if (resultView === effectiveView && resultSection.dataset.view === effectiveView) return;
  resultView = effectiveView;
  resultSection.dataset.view = effectiveView;
  byId<HTMLButtonElement>("resultViewCards").setAttribute("aria-pressed", String(effectiveView === "cards"));
  byId<HTMLButtonElement>("resultViewList").setAttribute("aria-pressed", String(effectiveView === "list"));
  const viewToggle = byId<HTMLButtonElement>("resultViewToggle");
  const currentLabel = effectiveView === "cards" ? "卡片" : "列表";
  const nextView = effectiveView === "cards" ? "list" : "cards";
  const nextLabel = nextView === "cards" ? "卡片" : "列表";
  // The mobile toggle icon represents the destination view, not the active view.
  const viewIcon = nextView === "cards"
    ? '<svg viewBox="0 0 24 24" aria-hidden="true"><rect x="3.5" y="3.5" width="7" height="7" rx="1.3"/><rect x="13.5" y="3.5" width="7" height="7" rx="1.3"/><rect x="3.5" y="13.5" width="7" height="7" rx="1.3"/><rect x="13.5" y="13.5" width="7" height="7" rx="1.3"/></svg>'
    : '<svg viewBox="0 0 24 24" aria-hidden="true"><path d="M9 5h11M9 12h11M9 19h11"/><circle cx="4.5" cy="5" r=".8" fill="currentColor" stroke="none"/><circle cx="4.5" cy="12" r=".8" fill="currentColor" stroke="none"/><circle cx="4.5" cy="19" r=".8" fill="currentColor" stroke="none"/></svg>';
  viewToggle.innerHTML = `${viewIcon}<span>${nextLabel}</span>`;
  viewToggle.setAttribute("aria-pressed", String(effectiveView === "cards"));
  viewToggle.setAttribute("aria-label", `当前为${currentLabel}视图，切换到${nextLabel}视图`);
  viewToggle.title = `当前：${currentLabel}视图 · 点击切换到${nextLabel}视图`;
  byId<HTMLElement>("resultColumnSettings").hidden = false;
  renderResultColumnSettings();
  if (effectiveView !== "list") closeResultColumnMenu();
  if (taskMode === "cdn" && lastSummary) renderSummary(lastSummary);
  else if (taskMode === "proxyip" && lastProxyIPSummary) renderProxyIPSummary(lastProxyIPSummary);
  else if (taskMode === "mihomo" && lastMihomoSummary) renderMihomoSummary(lastMihomoSummary);
  scheduleMobileStickyResultHeader();
}

/* --------------------------------------------------------------------------
   Mobile sticky list heading
   --------------------------------------------------------------------------
   The page owns vertical scrolling on mobile while .table-wrap owns horizontal
   scrolling. A native position:sticky thead would therefore stick to the
   horizontal wrapper instead of the page. Mirror only the single header row in
   a fixed, horizontally-synchronised strip; keep the original table and its
   column sizing untouched.
   -------------------------------------------------------------------------- */
type MobileStickyHeaderParts = {
  root: HTMLDivElement;
  scroller: HTMLDivElement;
  table: HTMLTableElement;
};
let mobileStickyHeaderParts: MobileStickyHeaderParts | null = null;
let mobileStickyHeaderFrame = 0;
let mobileStickyHeaderDirty = true;
let mobileStickyHeaderSyncing = false;

function ensureMobileStickyResultHeader(): MobileStickyHeaderParts | null {
  if (!isCompactWorkspace()) return null;
  if (mobileStickyHeaderParts) return mobileStickyHeaderParts;

  const root = document.createElement("div");
  root.className = "mobile-sticky-result-header";
  root.hidden = true;
  root.setAttribute("aria-hidden", "true");
  const scroller = document.createElement("div");
  scroller.className = "mobile-sticky-result-scroller";
  const table = document.createElement("table");
  table.className = "mobile-sticky-result-table";
  scroller.appendChild(table);
  root.appendChild(scroller);
  document.body.appendChild(root);

  scroller.addEventListener("scroll", () => {
    if (mobileStickyHeaderSyncing) return;
    const delta = Math.abs(resultTableWrap.scrollLeft - scroller.scrollLeft);
    if (delta < 1) return;
    mobileStickyHeaderSyncing = true;
    resultTableWrap.scrollLeft = scroller.scrollLeft;
    window.requestAnimationFrame(() => { mobileStickyHeaderSyncing = false; });
  });
  resultTableWrap.addEventListener("scroll", () => {
    if (mobileStickyHeaderSyncing) return;
    const delta = Math.abs(scroller.scrollLeft - resultTableWrap.scrollLeft);
    if (delta < 1) return;
    mobileStickyHeaderSyncing = true;
    scroller.scrollLeft = resultTableWrap.scrollLeft;
    window.requestAnimationFrame(() => { mobileStickyHeaderSyncing = false; });
  });
  root.addEventListener("click", event => {
    const target = event.target as Element | null;
    const button = target?.closest<HTMLButtonElement>("button[data-sort]");
    if (!button) return;
    const key = button.dataset.sort;
    if (!key) return;
    const source = Array.from(resultHead.querySelectorAll<HTMLButtonElement>("button[data-sort]"))
      .find(item => item.dataset.sort === key);
    if (source) {
      event.preventDefault();
      source.click();
    }
  });

  mobileStickyHeaderParts = { root, scroller, table };
  return mobileStickyHeaderParts;
}

function rebuildMobileStickyResultHeader(parts: MobileStickyHeaderParts) {
  const sourceTable = resultTableWrap.querySelector<HTMLTableElement>("table");
  const sourceHeaders = Array.from(resultHead.querySelectorAll<HTMLTableCellElement>("th"));
  if (!sourceTable || !sourceHeaders.length) {
    parts.root.hidden = true;
    return;
  }

  while (parts.table.firstChild) parts.table.removeChild(parts.table.firstChild);
  const sourceColgroup = sourceTable.querySelector("colgroup");
  if (sourceColgroup) parts.table.appendChild(sourceColgroup.cloneNode(true));

  const clonedHead = resultHead.cloneNode(true) as HTMLTableSectionElement;
  clonedHead.removeAttribute("id");
  clonedHead.querySelectorAll(".table-column-resize").forEach(handle => handle.parentNode?.removeChild(handle));
  clonedHead.querySelectorAll("[tabindex]").forEach(element => element.removeAttribute("tabindex"));
  const clonedHeaders = Array.from(clonedHead.querySelectorAll<HTMLTableCellElement>("th"));
  sourceHeaders.forEach((source, index) => {
    const width = source.getBoundingClientRect().width;
    const clone = clonedHeaders[index];
    if (clone && width > 0) {
      clone.style.width = `${width}px`;
      clone.style.minWidth = `${width}px`;
      clone.style.maxWidth = `${width}px`;
    }
  });
  parts.table.appendChild(clonedHead);

  const tableWidth = Math.max(sourceTable.scrollWidth, sourceTable.getBoundingClientRect().width, resultTableWrap.clientWidth);
  parts.table.className = `mobile-sticky-result-table ${sourceTable.className || ""}`.trim();
  parts.table.style.cssText = sourceTable.style.cssText;
  parts.table.style.width = `${tableWidth}px`;
  parts.table.style.minWidth = `${tableWidth}px`;
  parts.table.style.maxWidth = "none";
  parts.table.style.tableLayout = "fixed";
  parts.scroller.scrollLeft = resultTableWrap.scrollLeft;
  mobileStickyHeaderDirty = false;
}

function updateMobileStickyResultHeader() {
  mobileStickyHeaderFrame = 0;
  if (!isCompactWorkspace() || resultSection.dataset.view !== "list" || resultTableWrap.hidden) {
    if (mobileStickyHeaderParts) mobileStickyHeaderParts.root.hidden = true;
    return;
  }
  const parts = ensureMobileStickyResultHeader();
  if (!parts) return;
  const sourceTable = resultTableWrap.querySelector<HTMLTableElement>("table");
  const sourceHeadRect = resultHead.getBoundingClientRect();
  const wrapRect = resultTableWrap.getBoundingClientRect();
  const tabs = document.getElementById("mobileTabs");
  const top = tabs ? tabs.getBoundingClientRect().bottom : 118;
  const headerHeight = Math.max(28, sourceHeadRect.height);
  const visible = Boolean(sourceTable && resultTableWrap.clientWidth > 0 && sourceHeadRect.height > 0
    && wrapRect.top < top && wrapRect.bottom > top + headerHeight);

  if (!visible) {
    parts.root.hidden = true;
    return;
  }
  if (mobileStickyHeaderDirty) rebuildMobileStickyResultHeader(parts);
  const header = parts.table.querySelector("thead");
  const cloneHeight = header ? header.getBoundingClientRect().height : headerHeight;
  // Avoid rewriting layout styles on every document scroll. Geometry changes
  // only on resize/orientation/table rebuild; regular scrolls toggle visibility.
  const geometry = {
    top: `${top}px`,
    left: `${wrapRect.left}px`,
    width: `${wrapRect.width}px`,
    height: `${Math.max(headerHeight, cloneHeight)}px`,
  };
  if (parts.root.style.top !== geometry.top) parts.root.style.top = geometry.top;
  if (parts.root.style.left !== geometry.left) parts.root.style.left = geometry.left;
  if (parts.root.style.width !== geometry.width) parts.root.style.width = geometry.width;
  if (parts.root.style.height !== geometry.height) parts.root.style.height = geometry.height;
  if (parts.root.hidden) parts.root.hidden = false;
  if (Math.abs(parts.scroller.scrollLeft - resultTableWrap.scrollLeft) > 1 && !mobileStickyHeaderSyncing) {
    mobileStickyHeaderSyncing = true;
    parts.scroller.scrollLeft = resultTableWrap.scrollLeft;
    window.requestAnimationFrame(() => { mobileStickyHeaderSyncing = false; });
  }
}

function scheduleMobileStickyResultHeader() {
  if (!isCompactWorkspace() || mobileStickyHeaderFrame) return;
  mobileStickyHeaderFrame = window.requestAnimationFrame(updateMobileStickyResultHeader);
}

if (isMobileRuntime) {
  if (typeof MutationObserver !== "undefined") {
    const stickyHeaderObserver = new MutationObserver(() => {
      mobileStickyHeaderDirty = true;
      scheduleMobileStickyResultHeader();
    });
    stickyHeaderObserver.observe(resultHead, { childList: true, subtree: true, attributes: true, characterData: true });
  }
  window.addEventListener("scroll", scheduleMobileStickyResultHeader, { passive: true });
  window.addEventListener("resize", () => {
    mobileStickyHeaderDirty = true;
    scheduleMobileStickyResultHeader();
  });
  window.addEventListener("orientationchange", () => {
    mobileStickyHeaderDirty = true;
    scheduleMobileStickyResultHeader();
  });
}

function scheduleResponsiveResultView() {
  if (resultViewResizeFrame) return;
  resultViewResizeFrame = window.requestAnimationFrame(() => {
    resultViewResizeFrame = 0;
    const next = resultViewManuallyChosen
      ? preferredResultView
      : window.innerWidth >= 1101 ? "list" : "cards";
    setResultView(next);
    scheduleResponsiveColumnVisibility();
  });
}

byId<HTMLButtonElement>("resultViewCards").addEventListener("click", () => setResultView("cards", true));
byId<HTMLButtonElement>("resultViewList").addEventListener("click", () => setResultView("list", true));
byId<HTMLButtonElement>("resultViewToggle").addEventListener("click", () => {
  setResultView(resultView === "cards" ? "list" : "cards", true);
});
window.addEventListener("resize", scheduleResponsiveResultView);
setResultView(resultView);

function setResultCount(text: string, visible = true) {
  byId<HTMLElement>("resultCount").textContent = text;
  byId<HTMLElement>("resultHeadingCopy").hidden = !visible;
}

/* --------------------------------------------------------------------------
   Virtual Result Renderer (bounded DOM window with measured row heights)
   -------------------------------------------------------------------------- */
type PendingResultRender = {
  items: ResultItem[];
  view: ResultView;
  colSpan: number;
  columnsPerRow: number;
  rowCount: number;
  rowHeights: number[];
  heightTree: number[];
  estimatedRowHeight: number;
  renderItem: (item: ResultItem, container: ParentNode) => void;
  firstVisibleRow: number;
  firstRenderedRow: number;
  lastRenderedRow: number;
  scrollElement: HTMLElement | null;
  useWindowScroll: boolean;
  scrollHandler: () => void;
  resizeHandler: () => void;
  resizeObserver: ResizeObserver | null;
  renderFrame: number;
  rendering: boolean;
  forceRender: boolean;
  containerTop: number;
  renderedRows: Map<number, HTMLElement>;
  topSpacer: HTMLElement | null;
  bottomSpacer: HTMLElement | null;
  footer: HTMLElement | null;
};
let pendingResultRender: PendingResultRender | null = null;
const RESULT_VIRTUAL_OVERSCAN_PX = 1600;
const RESULT_CARD_ROW_ESTIMATE = 270;
const RESULT_TABLE_ROW_ESTIMATE = 40;

function resultVirtualContainer(state: PendingResultRender): HTMLElement {
  return state.view === "cards" ? resultCards : resultTableWrap;
}

function refreshResultVirtualContainerTop(state: PendingResultRender) {
  if (!state.useWindowScroll) return;
  const container = resultVirtualContainer(state);
  const scrollY = window.scrollY || window.pageYOffset || 0;
  const headerInset = state.view === "list"
    ? (resultTableWrap.querySelector("thead")?.offsetHeight || 0)
    : 0;
  state.containerTop = container.getBoundingClientRect().top + scrollY + headerInset;
}

function resultVirtualScrollPosition(state: PendingResultRender): { top: number; viewport: number } {
  if (state.useWindowScroll) {
    const scrollY = window.scrollY || window.pageYOffset || 0;
    return {
      top: Math.max(0, scrollY - state.containerTop),
      viewport: Math.max(1, window.innerHeight || document.documentElement.clientHeight),
    };
  }
  const element = state.scrollElement;
  return {
    top: Math.max(0, element?.scrollTop || 0),
    viewport: Math.max(1, element?.clientHeight || window.innerHeight || 800),
  };
}

function setResultVirtualScrollPosition(state: PendingResultRender, top: number) {
  const next = Math.max(0, top);
  if (state.useWindowScroll) {
    const horizontal = window.scrollX || window.pageXOffset || 0;
    window.scrollTo(horizontal, state.containerTop + next);
  } else if (state.scrollElement) {
    state.scrollElement.scrollTop = next;
  }
}

function rebuildResultVirtualPrefix(state: PendingResultRender) {
  const tree = new Array<number>(state.rowCount + 1).fill(0);
  for (let index = 1; index <= state.rowCount; index++) {
    tree[index] += Math.max(1, state.rowHeights[index - 1] || state.estimatedRowHeight);
    const parent = index + (index & -index);
    if (parent <= state.rowCount) tree[parent] += tree[index];
  }
  state.heightTree = tree;
}

function resultVirtualPrefixHeight(state: PendingResultRender, rowCount: number): number {
  let index = Math.max(0, Math.min(state.rowCount, rowCount));
  let total = 0;
  while (index > 0) {
    total += state.heightTree[index] || 0;
    index -= index & -index;
  }
  return total;
}

function updateResultVirtualRowHeight(state: PendingResultRender, rowIndex: number, height: number) {
  const previous = state.rowHeights[rowIndex] || state.estimatedRowHeight;
  const next = Math.max(1, height);
  const delta = next - previous;
  if (Math.abs(delta) <= 1) return 0;
  state.rowHeights[rowIndex] = next;
  for (let index = rowIndex + 1; index <= state.rowCount; index += index & -index) {
    state.heightTree[index] += delta;
  }
  return delta;
}

function findResultVirtualRow(state: PendingResultRender, offset: number): number {
  const rowCount = state.rowCount;
  if (rowCount <= 0) return 0;
  let index = 0;
  let total = 0;
  let bit = 1;
  while ((bit << 1) <= rowCount) bit <<= 1;
  for (; bit > 0; bit >>= 1) {
    const next = index + bit;
    if (next <= rowCount && total + state.heightTree[next] <= offset) {
      index = next;
      total += state.heightTree[next];
    }
  }
  return Math.min(rowCount - 1, index);
}

function scheduleResultVirtualRender(state: PendingResultRender) {
  if (pendingResultRender !== state || state.renderFrame) return;
  state.renderFrame = window.requestAnimationFrame(() => {
    state.renderFrame = 0;
    if (pendingResultRender === state) renderResultVirtualWindow(state);
  });
}

function observeResultVirtualRow(_state: PendingResultRender, element: HTMLElement, rowIndex: number) {
  element.dataset.virtualRowIndex = String(rowIndex);
}

function createResultVirtualSpacer(state: PendingResultRender): HTMLElement {
  if (state.view === "cards") {
    const spacer = document.createElement("div");
    spacer.className = "result-virtual-spacer";
    spacer.setAttribute("aria-hidden", "true");
    return spacer;
  }
  const row = document.createElement("tr");
  row.className = "result-virtual-spacer-row";
  row.setAttribute("aria-hidden", "true");
  const cell = row.insertCell();
  cell.colSpan = Math.max(1, state.colSpan);
  return row;
}

function setResultVirtualSpacerHeight(state: PendingResultRender, spacer: HTMLElement, height: number) {
  const safeHeight = `${Math.max(0, height)}px`;
  if (state.view === "cards") {
    if (spacer.style.height !== safeHeight) spacer.style.height = safeHeight;
  } else {
    const cell = (spacer as HTMLTableRowElement).cells[0];
    if (cell && cell.style.height !== safeHeight) cell.style.height = safeHeight;
  }
}

function createResultVirtualFooter(state: PendingResultRender): HTMLElement {
  const label = `共 ${state.items.length.toLocaleString()} 条结果 · 仅渲染可视区域`;
  if (state.view === "cards") {
    const footer = document.createElement("div");
    footer.className = "result-pagination-wrap result-load-more-wrap result-virtual-footer";
    footer.textContent = label;
    return footer;
  }
  const row = document.createElement("tr");
  row.className = "result-pagination-row result-virtual-footer-row";
  const cell = row.insertCell();
  cell.colSpan = Math.max(1, state.colSpan);
  cell.className = "result-pagination-cell";
  const footer = document.createElement("div");
  footer.className = "result-load-more-wrap result-virtual-footer";
  footer.textContent = label;
  cell.appendChild(footer);
  return row;
}

function createResultVirtualRow(state: PendingResultRender, rowIndex: number): HTMLElement | null {
  if (state.view === "cards") {
    const row = document.createElement("div");
    row.className = "result-virtual-card-row";
    const itemStart = rowIndex * state.columnsPerRow;
    const itemEnd = Math.min(state.items.length, itemStart + state.columnsPerRow);
    for (let itemIndex = itemStart; itemIndex < itemEnd; itemIndex++) {
      state.renderItem(state.items[itemIndex], row);
    }
    observeResultVirtualRow(state, row, rowIndex);
    return row;
  }
  const fragment = document.createDocumentFragment();
  state.renderItem(state.items[rowIndex], fragment);
  const row = fragment.firstElementChild as HTMLElement | null;
  if (row) observeResultVirtualRow(state, row, rowIndex);
  return row;
}

function renderResultVirtualWindow(state: PendingResultRender) {
  if (pendingResultRender !== state || state.rendering) return;
  const { top, viewport } = resultVirtualScrollPosition(state);
  const overscan = Math.min(RESULT_VIRTUAL_OVERSCAN_PX, Math.max(900, viewport * 1.25));
  const firstVisible = state.rowCount ? findResultVirtualRow(state, top) : 0;
  const start = state.rowCount ? findResultVirtualRow(state, Math.max(0, top - overscan)) : 0;
  const end = state.rowCount
    ? Math.min(state.rowCount, findResultVirtualRow(state, top + viewport + overscan) + 1)
    : 0;
  if (!state.forceRender && start === state.firstRenderedRow && end === state.lastRenderedRow) return;

  const previousStart = state.firstRenderedRow;
  const previousEnd = state.lastRenderedRow;
  state.rendering = true;
  state.firstVisibleRow = firstVisible;
  state.firstRenderedRow = start;
  state.lastRenderedRow = end;
  state.forceRender = false;

  const container = state.view === "cards" ? resultCards : resultBody;
  if (!state.topSpacer) state.topSpacer = createResultVirtualSpacer(state);
  if (!state.bottomSpacer) state.bottomSpacer = createResultVirtualSpacer(state);
  if (!state.footer) state.footer = createResultVirtualFooter(state);

  const topHeight = start > 0 ? resultVirtualPrefixHeight(state, start) : 0;
  const bottomHeight = end < state.rowCount
    ? resultVirtualPrefixHeight(state, state.rowCount) - resultVirtualPrefixHeight(state, end)
    : 0;
  setResultVirtualSpacerHeight(state, state.topSpacer, topHeight);
  setResultVirtualSpacerHeight(state, state.bottomSpacer, bottomHeight);

  // Retain overlapping rows, and only create/remove the rows at the window
  // edges. In particular, scrolling upward no longer moves every retained
  // row through insertBefore() on each window expansion.
  for (const [rowIndex, element] of state.renderedRows) {
    if (rowIndex >= start && rowIndex < end) continue;
    state.resizeObserver?.unobserve(element);
    if (element.parentNode === container) container.removeChild(element);
    state.renderedRows.delete(rowIndex);
  }

  if (state.topSpacer.parentNode !== container || container.firstChild !== state.topSpacer) {
    container.insertBefore(state.topSpacer, container.firstChild);
  }
  if (state.footer.parentNode !== container) container.appendChild(state.footer);
  if (state.bottomSpacer.parentNode !== container || state.bottomSpacer.nextSibling !== state.footer) {
    container.insertBefore(state.bottomSpacer, state.footer);
  }

  const newlyCreated: Array<{ index: number; element: HTMLElement }> = [];
  const retainedStart = Math.max(start, previousStart);
  const retainedEnd = Math.min(end, previousEnd);
  const hasRetainedRows = retainedStart < retainedEnd
    && state.renderedRows.has(retainedStart);

  if (hasRetainedRows) {
    // Prepend only rows newly exposed above the old window.
    let reference = state.renderedRows.get(retainedStart)!;
    for (let rowIndex = retainedStart - 1; rowIndex >= start; rowIndex--) {
      const row = createResultVirtualRow(state, rowIndex);
      if (!row) continue;
      state.renderedRows.set(rowIndex, row);
      state.resizeObserver?.observe(row);
      container.insertBefore(row, reference);
      newlyCreated.push({ index: rowIndex, element: row });
      reference = row;
    }
    // Append only rows newly exposed below the old window.
    for (let rowIndex = retainedEnd; rowIndex < end; rowIndex++) {
      const row = createResultVirtualRow(state, rowIndex);
      if (!row) continue;
      state.renderedRows.set(rowIndex, row);
      state.resizeObserver?.observe(row);
      container.insertBefore(row, state.bottomSpacer);
      newlyCreated.push({ index: rowIndex, element: row });
    }
  } else {
    // First render or a fast jump with no overlap: build the new window once.
    for (let rowIndex = start; rowIndex < end; rowIndex++) {
      const row = createResultVirtualRow(state, rowIndex);
      if (!row) continue;
      state.renderedRows.set(rowIndex, row);
      state.resizeObserver?.observe(row);
      container.insertBefore(row, state.bottomSpacer);
      newlyCreated.push({ index: rowIndex, element: row });
    }
  }
  state.rendering = false;

  // Older WebViews without ResizeObserver only measure newly inserted cards;
  // retained rows have already been measured and need no repeated layout read.
  if (!state.resizeObserver && newlyCreated.length > 0) {
    measureResultVirtualRows(state, newlyCreated);
  }
}

function measureResultVirtualRows(
  state: PendingResultRender,
  rows: Array<{ index: number; element: HTMLElement }>,
) {
  if (pendingResultRender !== state || rows.length === 0) return;
  let adjustment = 0;
  let changed = false;
  const { top } = resultVirtualScrollPosition(state);
  const visibleRow = state.rowCount ? findResultVirtualRow(state, top) : 0;
  for (const { index: rowIndex, element } of rows) {
    if (!Number.isInteger(rowIndex) || rowIndex < 0 || rowIndex >= state.rowCount) continue;
    if (state.renderedRows.get(rowIndex) !== element) continue;
    const measured = Math.max(1, element.getBoundingClientRect().height);
    const delta = updateResultVirtualRowHeight(state, rowIndex, measured);
    if (delta === 0) continue;
    if (rowIndex < visibleRow) adjustment += delta;
    changed = true;
  }
  if (changed) {
    if (Math.abs(adjustment) > 1) setResultVirtualScrollPosition(state, top + adjustment);
    state.forceRender = true;
    scheduleResultVirtualRender(state);
  }
}

function handleResultVirtualMeasurements(state: PendingResultRender, entries: ResizeObserverEntry[]) {
  if (pendingResultRender !== state || state.rendering) return;
  const { top } = resultVirtualScrollPosition(state);
  const visibleRow = state.rowCount ? findResultVirtualRow(state, top) : 0;
  let adjustment = 0;
  let changed = false;
  for (const entry of entries) {
    const element = entry.target as HTMLElement;
    const rowIndex = Number(element.dataset.virtualRowIndex);
    if (!Number.isInteger(rowIndex) || rowIndex < 0 || rowIndex >= state.rowCount) continue;
    if (state.renderedRows.get(rowIndex) !== element) continue;
    const boxSize = entry.borderBoxSize;
    const borderBox = Array.isArray(boxSize) ? boxSize[0] : boxSize;
    const measured = Math.max(1, Number(borderBox?.blockSize) || element.getBoundingClientRect().height);
    const delta = updateResultVirtualRowHeight(state, rowIndex, measured);
    if (delta === 0) continue;
    if (rowIndex < visibleRow) adjustment += delta;
    changed = true;
  }
  if (!changed) return;
  if (Math.abs(adjustment) > 1) setResultVirtualScrollPosition(state, top + adjustment);
  state.forceRender = true;
  scheduleResultVirtualRender(state);
}

function clearPendingResultRender() {
  const state = pendingResultRender;
  if (!state) return;
  if (state.renderFrame) window.cancelAnimationFrame(state.renderFrame);
  if (state.useWindowScroll) window.removeEventListener("scroll", state.scrollHandler);
  else state.scrollElement?.removeEventListener("scroll", state.scrollHandler);
  window.removeEventListener("resize", state.resizeHandler);
  state.resizeObserver?.disconnect();
  pendingResultRender = null;
}

function updateResultVirtualLayout(state: PendingResultRender) {
  if (state.view !== "cards") return;
  const columns = window.innerWidth > 1000 ? 2 : 1;
  if (columns === state.columnsPerRow) return;

  // Keep the first item in the current visual row anchored when the card grid
  // changes between one and two columns.
  const { top } = resultVirtualScrollPosition(state);
  const oldVisibleRow = state.rowCount ? findResultVirtualRow(state, top) : 0;
  const oldRowTop = resultVirtualPrefixHeight(state, oldVisibleRow);
  const offsetWithinRow = Math.max(0, top - oldRowTop);
  const anchorItemIndex = Math.min(state.items.length - 1, oldVisibleRow * state.columnsPerRow);

  for (const element of state.renderedRows.values()) {
    state.resizeObserver?.unobserve(element);
    if (element.parentNode) element.parentNode.removeChild(element);
  }
  state.renderedRows.clear();
  state.firstRenderedRow = 0;
  state.lastRenderedRow = 0;
  state.columnsPerRow = columns;
  state.rowCount = Math.ceil(state.items.length / columns);
  state.estimatedRowHeight = columns === 1 ? 300 : RESULT_CARD_ROW_ESTIMATE;
  state.rowHeights = Array.from({ length: state.rowCount }, () => state.estimatedRowHeight);
  rebuildResultVirtualPrefix(state);

  const nextAnchorRow = anchorItemIndex >= 0 ? Math.floor(anchorItemIndex / columns) : 0;
  const nextOffset = Math.min(offsetWithinRow, Math.max(0, state.estimatedRowHeight - 1));
  setResultVirtualScrollPosition(state, resultVirtualPrefixHeight(state, nextAnchorRow) + nextOffset);
  state.forceRender = true;
}

function syncResultVirtualScrollStrategy(state: PendingResultRender) {
  const useWindowScroll = isCompactWorkspace();
  const scrollElement = useWindowScroll ? null : (state.view === "cards" ? resultCards : resultTableWrap);
  if (useWindowScroll === state.useWindowScroll && scrollElement === state.scrollElement) return false;

  const previousTop = resultVirtualScrollPosition(state).top;
  if (state.useWindowScroll) window.removeEventListener("scroll", state.scrollHandler);
  else state.scrollElement?.removeEventListener("scroll", state.scrollHandler);

  state.useWindowScroll = useWindowScroll;
  state.scrollElement = scrollElement;
  if (state.useWindowScroll) window.addEventListener("scroll", state.scrollHandler, { passive: true });
  else state.scrollElement?.addEventListener("scroll", state.scrollHandler, { passive: true });
  refreshResultVirtualContainerTop(state);
  setResultVirtualScrollPosition(state, previousTop);
  return true;
}

function ensureResultKeyRendered(key: string) {
  const state = pendingResultRender;
  if (!state || !key) return;
  const targetIndex = state.items.findIndex(item => resultKey(item) === key);
  if (targetIndex < 0) return;
  const targetRow = state.view === "cards" ? Math.floor(targetIndex / state.columnsPerRow) : targetIndex;
  const targetTop = resultVirtualPrefixHeight(state, targetRow) || 0;
  setResultVirtualScrollPosition(state, targetTop);
  renderResultVirtualWindow(state);
}

function startVirtualResultRender<T extends ResultItem>(
  items: T[],
  view: ResultView,
  colSpan: number,
  renderItem: (item: T, container: ParentNode) => void,
) {
  clearPendingResultRender();
  const columnsPerRow = view === "cards" ? (window.innerWidth > 1000 ? 2 : 1) : 1;
  const rowCount = view === "cards" ? Math.ceil(items.length / columnsPerRow) : items.length;
  const estimatedRowHeight = view === "cards"
    ? columnsPerRow === 1 ? 300 : RESULT_CARD_ROW_ESTIMATE
    : RESULT_TABLE_ROW_ESTIMATE;
  const state: PendingResultRender = {
    items,
    view,
    colSpan,
    columnsPerRow,
    rowCount,
    rowHeights: Array.from({ length: rowCount }, () => estimatedRowHeight),
    heightTree: [],
    estimatedRowHeight,
    renderItem: (item, container) => renderItem(item as T, container),
    firstVisibleRow: 0,
    firstRenderedRow: 0,
    lastRenderedRow: 0,
    scrollElement: isCompactWorkspace() ? null : (view === "cards" ? resultCards : resultTableWrap),
    useWindowScroll: isCompactWorkspace(),
    scrollHandler: () => {},
    resizeHandler: () => {},
    resizeObserver: null,
    renderFrame: 0,
    rendering: false,
    forceRender: true,
    containerTop: 0,
    renderedRows: new Map<number, HTMLElement>(),
    topSpacer: null,
    bottomSpacer: null,
    footer: null,
  };
  rebuildResultVirtualPrefix(state);
  // A new filtered/sorted result set starts at its first item rather than
  // inheriting an old scroll offset from a previous result window.
  if (state.useWindowScroll) {
    refreshResultVirtualContainerTop(state);
    const horizontal = window.scrollX || window.pageXOffset || 0;
    window.scrollTo(horizontal, state.containerTop);
  } else if (state.scrollElement) {
    state.scrollElement.scrollTop = 0;
  }
  state.scrollHandler = () => scheduleResultVirtualRender(state);
  state.resizeHandler = () => {
    syncResultVirtualScrollStrategy(state);
    refreshResultVirtualContainerTop(state);
    updateResultVirtualLayout(state);
    // Force a bounded re-measure after viewport changes. This also keeps the
    // fallback accurate on WebViews without ResizeObserver.
    state.forceRender = true;
    scheduleResultVirtualRender(state);
  };
  pendingResultRender = state;
  if (view === "cards" && typeof ResizeObserver !== "undefined") {
    try {
      state.resizeObserver = new ResizeObserver(entries => handleResultVirtualMeasurements(state, entries));
    } catch {
      state.resizeObserver = null;
    }
  }
  if (state.useWindowScroll) window.addEventListener("scroll", state.scrollHandler, { passive: true });
  else state.scrollElement?.addEventListener("scroll", state.scrollHandler, { passive: true });
  window.addEventListener("resize", state.resizeHandler);
  renderResultVirtualWindow(state);
}

function setResultSkeleton(visible: boolean, phase: "idle" | "loading" = running ? "loading" : "idle") {
  resultSkeleton.classList.remove("is-empty");
  if (visible) clearPendingResultRender();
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
      : "先在配置页完成设置，再点击底部开始检测。检测完成后，可在这里查看、筛选和导出结果。";
    resultSkeleton.classList.toggle("is-loading", loading);
    resultSkeleton.classList.toggle("is-idle", !loading);
    resultSkeleton.setAttribute("aria-label", `${title.textContent}。${hint.textContent}`);
    clearChildren(resultCards);
    clearChildren(resultBody);
  }
}

function renderEmptyResultState(message: string, mode: ResultMode) {
  const empty = document.createElement("p");
  empty.className = "result-cards-empty";
  empty.setAttribute("role", "status");
  empty.textContent = message;
  resultCards.appendChild(empty);

  const row = resultBody.insertRow();
  const cell = row.insertCell();
  cell.colSpan = visibleResultColumnCount(mode);
  cell.className = "table-empty";
  cell.textContent = message;
}

function filteredProxyIPResults(): ProxyIPWorkerResult[] {
  if (!lastProxyIPSummary) return [];
  const results = lastProxyIPSummary.results || [];
  return results.filter(item => {
    const routeTTLCount = proxyIPPremiumRouteTTLCount(item);
    if (resultFilter.value === "route-hit" && routeTTLCount < 1) return false;
    if (resultFilter.value === "route-multi" && routeTTLCount < 2) return false;
    if (resultFilter.value === "route-single" && routeTTLCount !== 1) return false;
    if (resultFilter.value === "route-multi-confirmed" && !(routeTTLCount >= 2 && item.premium_route_verification === "confirmed")) return false;
    if (resultFilter.value === "route-single-confirmed" && !(routeTTLCount === 1 && item.premium_route_verification === "confirmed")) return false;
    if (resultFilter.value === "route-unverified" && !(routeTTLCount > 0 && !["confirmed", "partial", "conflict"].includes(item.premium_route_verification || ""))) return false;
    if (resultFilter.value === "route-confirmed" && !(routeTTLCount > 0 && item.premium_route_verification === "confirmed")) return false;
    if (resultFilter.value === "route-partial" && !(routeTTLCount > 0 && item.premium_route_verification === "partial")) return false;
    if (resultFilter.value === "route-conflict" && !(routeTTLCount > 0 && item.premium_route_verification === "conflict")) return false;
    if (resultFilter.value === "route-access" && !(routeTTLCount > 0 && proxyIPPremiumRouteHasPosition(item, "access_side"))) return false;
    if (resultFilter.value === "route-transit" && !(routeTTLCount > 0 && proxyIPPremiumRouteHasPosition(item, "transit"))) return false;
    if (resultFilter.value === "route-none" && (item.premium_route_status !== "reached" || routeTTLCount > 0)) return false;
    let matches = true;
    switch (resultFilter.value) {
      case "qualified":
      case "proxy-valid": matches = item.success && !item.runtime_error && !item.skipped; break;
      case "proxy-invalid": matches = !item.success && !item.runtime_error && !item.skipped; break;
      case "proxy-skipped": matches = Boolean(item.skipped); break;
      case "proxy-untested": matches = Boolean(item.runtime_error); break;
    }
    if (!matches || !passesCountryFilter("proxyip", item)) return false;
    const selectedNetwork = selectedProxyIPFacetFilters.network;
    if (selectedNetwork.size && !selectedNetwork.has((item.candidate_network_type || "").trim() || "__unknown__")) return false;
    const selectedStatus = selectedProxyIPFacetFilters.status;
    if (selectedStatus.size && !selectedStatus.has(proxyIPFilterStatus(item))) return false;
    const selectedStack = selectedProxyIPFacetFilters.stack;
    if (selectedStack.size && !selectedStack.has(proxyIPFilterStack(item))) return false;
    if (!premiumRouteFacetMatches(
      selectedProxyIPFacetFilters.route,
      routeTTLCount,
      item.premium_route_verification,
      item.premium_route_segments,
    )) return false;
    return true;
  });
}

function workerRTT(val: number | string | undefined): string {
  if (val === undefined || val === null || val === "") return "—";
  const numeric = typeof val === "number" ? val : Number.parseFloat(val.trim());
  if (Number.isFinite(numeric)) return numeric > 0 ? `${numeric.toFixed(1)} ms` : "—";
  return String(val);
}

function workerExitCompanySummary(item: ProxyIPWorkerResult): string {
  const exits = workerExitRecords(item);
  const companies = exits
    .map(exit => exit.asOrganization ? exit.asOrganization.trim() : "")
    .filter((v): v is string => Boolean(v));
  return Array.from(new Set(companies)).join(" / ") || "未获取";
}

function workerExitASNDetails(item: ProxyIPWorkerResult): string {
  const exits = workerExitRecords(item);
  const values = exits.map(exit => {
    const rawAsn = exit.asn !== undefined && exit.asn !== null ? exit.asn : "";
    const asn = String(rawAsn).trim();
    if (!asn) return "";
    return /^as/i.test(asn) ? asn.toUpperCase() : `AS${asn}`;
  });
  return Array.from(new Set(values.filter(Boolean))).join(" / ") || "未获取";
}

function workerStageSummary(item: ProxyIPWorkerResult): string {
  const format = (v: number | null | undefined) => typeof v === "number" && Number.isFinite(v) ? `${v.toFixed(0)}ms` : "—";
  const details = Object.entries(item.probe_results || {}).map(([name, probe]) => {
    if (probe.connect_ms == null && probe.tls_ms == null && probe.http_ms == null) return "";
    return `${name}: TCP ${format(probe.connect_ms)} / TLS ${format(probe.tls_ms)} / HTTP ${format(probe.http_ms)}`;
  }).filter(Boolean);
  return details.join("; ") || "上游未单独返回 TLS / HTTP 耗时";
}

function isCardFieldVisible(key: string): boolean {
  return visibleResultColumnKeys(taskMode, "cards").indexOf(key) >= 0;
}

function appendCardField(container: HTMLElement, label: string, fieldValue: string | HTMLElement, className = ""): HTMLElement {
  const field = document.createElement("div");
  field.className = `result-card-field${className ? ` ${className}` : ""}`;
  const caption = document.createElement("small");
  caption.textContent = label;
  const content = document.createElement("strong");
  if (typeof fieldValue === "string") {
    content.textContent = fieldValue || "—";
    content.title = fieldValue || "";
  } else {
    content.appendChild(fieldValue);
    content.title = fieldValue.textContent || "";
  }
  field.append(caption, content);
  container.appendChild(field);
  return field;
}

function createMihomoEndpointValue(value: string): HTMLElement {
  const wrapper = document.createElement("span");
  wrapper.className = "mihomo-endpoint-value";
  const address = document.createElement("span");
  address.className = "mihomo-endpoint-address";
  address.textContent = value || "—";
  wrapper.appendChild(address);
  return wrapper;
}

function appendMihomoFieldNetworkBadge(field: HTMLElement, networkType?: string, infoSource?: string): void {
  const type = networkTypeDisplayValue(networkType, "");
  if (!type) return;
  const caption = field.querySelector<HTMLElement>("small");
  if (!caption) return;
  caption.classList.add("mihomo-field-caption");
  const badge = document.createElement("span");
  const compact = compactISPType(type);
  badge.className = "mihomo-field-network-badge";
  if (compact === "住宅") badge.classList.add("is-residential");
  else if (compact === "移动") badge.classList.add("is-mobile");
  else if (compact === "机房") badge.classList.add("is-data-center");
  badge.textContent = type;
  badge.title = infoSource ? `网络类型 · ${infoSource}` : "网络类型";
  caption.appendChild(badge);
}

function appendMihomoRouteSummary(container: HTMLElement, item: MihomoResult): void {
  const row = document.createElement("div");
  row.className = "mihomo-route-summary";

  const appendItem = (
    variant: "normal" | "cf",
    label: string,
    countryCode: string,
    networkType: string,
    ip: string,
    asn: string,
    org: string,
    auxiliary: string,
    detail: string,
  ) => {
    const entry = document.createElement("div");
    entry.className = `mihomo-route-summary-item ${variant === "normal" ? "is-normal" : "is-cf"}`;

    const heading = document.createElement("div");
    heading.className = "mihomo-route-summary-heading";
    const caption = document.createElement("small");
    caption.textContent = label;
    heading.appendChild(caption);
    if (auxiliary) {
      const meta = document.createElement("span");
      meta.className = "mihomo-route-summary-meta";
      meta.textContent = auxiliary;
      meta.title = label === "CF 侧出口" ? `Cloudflare POP ${auxiliary}` : auxiliary;
      heading.appendChild(meta);
    }

    const value = document.createElement("strong");
    const code = (countryCode || "").trim().toUpperCase();
    const type = networkTypeDisplayValue(networkType, "");
    value.textContent = code && type ? `${code} · ${type}` : code || type || "未获取";
    value.className = "mihomo-route-summary-main";
    if (!code && !type) entry.classList.add("is-unknown");
    const compact = compactISPType(type);
    if (compact === "住宅") value.classList.add("is-residential");
    else if (compact === "移动") value.classList.add("is-mobile");

    const rawASN = (asn || "").trim();
    const formattedASN = rawASN
      ? (/^AS/i.test(rawASN) ? rawASN.toUpperCase() : `AS${rawASN}`)
      : "";
    const ispName = (org || "").trim();
    let company: HTMLDivElement | null = null;
    if (ispName || formattedASN) {
      company = document.createElement("div");
      company.className = "mihomo-route-summary-company";
      const appendCompanyLine = (text: string, kind: "org" | "asn") => {
        const line = document.createElement("span");
        line.className = `mihomo-route-summary-company-line is-${kind}`;
        line.textContent = text;
        company!.appendChild(line);
      };
      // Keep the organization and ASN as two compact, label-free lines.
      if (ispName) appendCompanyLine(ispName, "org");
      if (formattedASN) appendCompanyLine(formattedASN, "asn");
      company.title = [ispName, formattedASN].filter(Boolean).join(" · ");
    }

    const address = document.createElement("span");
    address.className = "mihomo-route-summary-ip";
    address.textContent = ip || "IP 未获取";
    if (!ip) entry.classList.add("is-unknown-ip");
    entry.title = detail || `${label}信息尚未获取`;
    // The country + network class is the primary route identifier. Keep the
    // observed IP directly below it, with organization and ASN as supporting data.
    entry.append(heading, value, address);
    if (company) entry.appendChild(company);
    row.appendChild(entry);
  };

  appendItem(
    "normal",
    "普通出口",
    item.nonCFExitCountryCode || "",
    item.nonCFExitNetworkType || "",
    item.nonCFExitIP || "",
    item.nonCFExitASN || "",
    item.nonCFExitOrg || "",
    "",
    ["由非 CF IP 回显服务观测；目标分流不同，实际出口可能不同", item.nonCFExitIP, mihomoExitCountryText(item), item.nonCFExitOrg, item.nonCFExitASN, item.nonCFExitNetworkType,
      item.nonCFExitProbeSource ? `回显源 ${item.nonCFExitProbeSource}` : "",
      item.nonCFExitIPInfoSource ? `情报源 ${item.nonCFExitIPInfoSource}` : ""].filter(Boolean).join(" · ") || "通过非 Cloudflare IP 回显服务获取",
  );

  // The country code is the GeoIP location of the IP observed by Trace;
  // the POP is shown as its short code (e.g. SIN), not "POP SIN".
  appendItem(
    "cf",
    "CF 侧出口",
    item.cfLocation || item.cfExitCountryCode || "",
    item.cfExitNetworkType || "",
    item.cfExitIP || "",
    item.cfExitASN || "",
    item.cfExitOrg || "",
    item.cfColo || "",
    ["Cloudflare Trace 实际观察的来源 IP；多层反代时不一定等于配置 ProxyIP", item.cfExitIP, mihomoCFExitCountryText(item), item.cfExitOrg, item.cfExitASN, item.cfExitNetworkType,
      item.cfLocation ? `Trace loc ${item.cfLocation}` : "", item.cfColo ? `Cloudflare POP ${item.cfColo}` : "", item.cfExitIPInfoSource].filter(Boolean).join(" · ") || "尚未取得 Cloudflare Trace 观察信息",
  );
  container.appendChild(row);
}

function markMihomoFieldReplaced(field: HTMLElement, label: string): void {
  const caption = field.querySelector<HTMLElement>("small");
  if (!caption) return;
  caption.textContent = label;
  caption.classList.add("mihomo-replaced-field-label");
  const icon = document.createElementNS("http://www.w3.org/2000/svg", "svg");
  icon.setAttribute("viewBox", "0 0 16 16");
  icon.setAttribute("class", "mihomo-replaced-icon");
  icon.setAttribute("aria-hidden", "true");
  const path = document.createElementNS("http://www.w3.org/2000/svg", "path");
  path.setAttribute("d", "M2.25 5.25h9.5l-2-2m2 2-2 2M13.75 10.75h-9.5l2 2m-2-2 2-2");
  icon.appendChild(path);
  icon.setAttribute("focusable", "false");
  caption.appendChild(icon);
  caption.title = `${label}已替换`;
}

function networkTypePresentationClass(value?: string): "is-residential" | "is-mobile" | "" {
  const compact = compactISPType(value);
  if (compact === "住宅") return "is-residential";
  if (compact === "移动") return "is-mobile";
  return "";
}

function networkTypeDisplayValue(value?: string, fallback = "未获取"): string {
  return compactISPType(value) || displayISPType(value) || (value || "").trim() || fallback;
}

function appendNetworkTypeCardField(container: HTMLElement, label: string, value?: string, fallback = "未获取"): HTMLElement {
  const displayValue = networkTypeDisplayValue(value, fallback);
  const field = appendCardField(container, label, displayValue, "mihomo-exit-network-type");
  const stateClass = networkTypePresentationClass(value);
  if (stateClass) field.classList.add(stateClass);
  return field;
}

function networkTypeTableValue(value?: string, fallback = "未获取"): string | HTMLElement {
  const displayValue = networkTypeDisplayValue(value, fallback);
  const stateClass = networkTypePresentationClass(value);
  if (!stateClass) return displayValue;
  const chip = document.createElement("span");
  chip.className = `mihomo-network-type-cell-value ${stateClass}`;
  chip.textContent = displayValue;
  chip.title = displayValue;
  return chip;
}

function appendMihomoHostField(container: HTMLElement, host: string, label = "Host"): HTMLElement {
  const hostText = document.createElement("span");
  hostText.className = "mihomo-identity-host-text";
  hostText.textContent = host;
  hostText.title = host;
  const field = appendCardField(container, label, hostText, "mihomo-identity-field mihomo-identity-host");
  const content = field.querySelector("strong");
  if (!content) return field;

  const toggle = document.createElement("button");
  toggle.type = "button";
  toggle.className = "mihomo-identity-host-toggle";
  toggle.setAttribute("aria-label", `展开 ${label}`);
  toggle.setAttribute("aria-expanded", "false");
  toggle.innerHTML = '<svg viewBox="0 0 16 16" aria-hidden="true"><path d="m3.5 5.75 4.5 4.5 4.5-4.5"></path></svg>';
  content.appendChild(toggle);

  let overflowObserver: ResizeObserver | null = null;
  const updateOverflow = () => {
    if (!field.isConnected) {
      overflowObserver?.disconnect();
      return;
    }
    if (field.classList.contains("is-expanded")) return;

    // Measure without temporarily removing .has-overflow. Toggling that class
    // changes the Host text's available width; add the disclosure control's
    // width back to get the original, unobstructed text width. This keeps the
    // ResizeObserver callback read-mostly and avoids a resize feedback loop.
    const hasOverflow = field.classList.contains("has-overflow");
    const toggleWidth = hasOverflow ? toggle.getBoundingClientRect().width : 0;
    const computedGap = Number.parseFloat(window.getComputedStyle(content).columnGap || "4") || 4;
    const unobstructedWidth = hostText.clientWidth + (hasOverflow ? toggleWidth + computedGap : 0);
    const needsToggle = hostText.scrollWidth > unobstructedWidth + 1;
    if (needsToggle !== hasOverflow) field.classList.toggle("has-overflow", needsToggle);
  };

  // ResizeObserver callbacks must not synchronously mutate the observed layout.
  // Coalesce measurements into the next animation frame and observe the text
  // row's available width, not the outer field whose class we update.
  let overflowMeasureFrame = 0;
  const scheduleOverflowUpdate = () => {
    if (overflowMeasureFrame) return;
    overflowMeasureFrame = window.requestAnimationFrame(() => {
      overflowMeasureFrame = 0;
      updateOverflow();
    });
  };

  toggle.addEventListener("click", event => {
    event.stopPropagation();
    const expanded = field.classList.toggle("is-expanded");
    field.classList.toggle("has-overflow", expanded);
    toggle.setAttribute("aria-expanded", String(expanded));
    toggle.setAttribute("aria-label", expanded ? `收起 ${label}` : `展开 ${label}`);
    if (!expanded) scheduleOverflowUpdate();
  });

  if (typeof ResizeObserver !== "undefined") {
    overflowObserver = new ResizeObserver(scheduleOverflowUpdate);
    overflowObserver.observe(content);
  }
  scheduleOverflowUpdate();
  return field;
}

function appendCardGroup(container: HTMLElement, title: string) {
  const heading = document.createElement("div");
  heading.className = "result-card-group-title";
  heading.textContent = title;
  container.appendChild(heading);
}

function createResultCard(key: string, title: string, subtitle: string, status = "", tone = "") {
  const card = document.createElement("article");
  card.className = `result-card result-card-${taskMode}${tone ? ` ${tone}` : ""}`;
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
  const titleLine = document.createElement("div");
  titleLine.className = "result-card-title-line";
  titleLine.appendChild(heading);
  const description = document.createElement("small");
  description.className = "result-card-subtitle";
  description.textContent = subtitle;
  description.title = subtitle;
  identity.append(titleLine, description);
  const badge = status ? document.createElement("span") : null;
  if (badge) {
    badge.className = `result-card-badge ${tone || ""}`;
    badge.textContent = status;
  }
  const copyButton = document.createElement("button");
  copyButton.type = "button";
  copyButton.className = "result-card-copy";
  copyButton.dataset.copyResult = key;
  copyButton.setAttribute("aria-label", taskMode === "mihomo" ? "复制完整 Mihomo 节点 YAML" : "复制此节点");
  copyButton.title = taskMode === "mihomo" ? "复制完整 Mihomo 节点 YAML" : "复制此节点";
  copyButton.innerHTML = '<svg class="copy-icon" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><rect x="8" y="8" width="12" height="12" rx="2"></rect><path d="M16 8V5a2 2 0 0 0-2-2H5a2 2 0 0 0-2 2v9a2 2 0 0 0 2 2h3"></path></svg><svg class="copy-check" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="m5 12 4 4L19 6"></path></svg>';
  header.appendChild(identity);
  if (badge) header.appendChild(badge);
  header.appendChild(copyButton);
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

function ipFamilyLabel(val?: string): string {
  const raw = (val || "").trim();
  const family = raw.toLowerCase();
  if (family === "ipv4" || family === "v4" || family === "4") return "IPv4";
  if (family === "ipv6" || family === "v6" || family === "6") return "IPv6";
  let host = raw;
  if (host.indexOf("[") === 0) host = host.slice(1, host.indexOf("]") > 0 ? host.indexOf("]") : undefined);
  else if ((host.match(/:/g) || []).length === 1) host = host.replace(/:\d+$/, "");
  if (/^(?:\d{1,3}\.){3}\d{1,3}$/.test(host)) return "IPv4";
  if (host.indexOf(":") >= 0 && /^[0-9a-f:.]+$/i.test(host)) return "IPv6";
  return "未知";
}

function workerExitRecords(item: ProxyIPWorkerResult): WorkerExitInfo[] {
  const values = Object.values(item.probe_results || {})
    .map(probe => probe.exit)
    .filter((exit): exit is WorkerExitInfo => Boolean(exit && exit.ip));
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

type CloudflareBadgeCorner = "none" | "preferred" | "proxyip";

function cloudflareStatusBadge(
  known: boolean,
  official: boolean,
  cdnChecked?: boolean,
  cdnOK = false,
  cdnColo = "",
  corner: CloudflareBadgeCorner = "none",
  proxyIPValid = false,
): HTMLElement {
  const state = !known ? "unknown" : official ? "official" : "nonofficial";
  const badge = document.createElement("span");
  badge.className = `cf-ip-badge ${state}${cdnOK ? " cdn-ok" : ""}`;
  const ownership = !known ? t("边缘 IP 归属未知") : official ? t("Cloudflare 官方边缘 IP") : t("非官方 IP");
  const cdnStatus = typeof cdnChecked === "boolean"
    ? cdnChecked ? cdnOK ? `${t("优选可用")}${cdnColo ? ` · ${cdnColo}` : ""}` : t("优选不可用") : t("优选未检测")
    : "";
  const proxyIPStatus = corner === "proxyip" && proxyIPValid ? t("反代可用") : "";
  const description = [ownership, cdnStatus, proxyIPStatus].filter(Boolean).join(" · ");
  badge.title = description;
  badge.setAttribute("role", "img");
  badge.setAttribute("aria-label", description);

  // Restore the original cloud badge: official ranges are yellow, all other
  // addresses use the muted gray cloud. Status marks are overlays on the cloud,
  // never separate icons beside it.
  badge.innerHTML = '<svg class="cf-cloud-icon" viewBox="0 0 24 18" aria-hidden="true"><path d="M19.2 8.1a5.1 5.1 0 0 0-9.8-1.7 4.2 4.2 0 0 0-.8-.1 4.1 4.1 0 0 0 0 8.2h10.5a3.2 3.2 0 0 0 .1-6.4Z" fill="currentColor" stroke="currentColor" stroke-width=".7" stroke-linejoin="round"/></svg>';

  if (corner === "preferred" && proxyIPValid && cdnChecked === true && cdnOK) {
    badge.insertAdjacentHTML("beforeend", '<svg class="cf-cloud-check" viewBox="0 0 10 10" aria-hidden="true"><circle cx="5" cy="5" r="4.5" fill="currentColor"/><path d="m2.6 5.1 1.5 1.5 3.3-3.4" fill="none" stroke="#fff" stroke-width="1.35" stroke-linecap="round" stroke-linejoin="round"/></svg>');
  } else if (corner === "proxyip" && proxyIPValid && !(known && official)) {
    badge.insertAdjacentHTML("beforeend", '<svg class="cf-cloud-proxyip" viewBox="0 0 12 12" aria-hidden="true"><circle cx="6" cy="6" r="5.35" fill="currentColor" stroke="var(--surface-card)" stroke-width=".8"/><path d="M4.55 9V3h2.05a1.75 1.75 0 1 1 0 3.5H4.55" fill="none" stroke="#fff" stroke-width="1.35" stroke-linecap="round" stroke-linejoin="round"/></svg>');
  }
  return badge;
}

function cloudflareIPBadge(item: ScanResult): HTMLElement {
  // In the CDN tab, P means this successful result is confirmed as a usable
  // third-party ProxyIP. Preferred-IP status is implicit for the normal CDN
  // result list and is not shown as a separate check here.
  return cloudflareStatusBadge(
    item.cloudflareIPKnown, item.cloudflareOfficial,
    item.proxyIPPreferredChecked, item.proxyIPPreferredOK === true, item.proxyIPPreferredColo || "",
    "proxyip", item.proxyIPStatus === "valid",
  );
}

function hasLocalPreferredIPEvidence(item: ProxyIPWorkerResult): boolean {
  // Only a successful local Cloudflare Trace (direct or reused from the CDN
  // scan) proves preferred-IP availability. Online API success and the
  // secondary IPv4/IPv6 probes only prove ProxyIP reachability.
  const localTrace = item.probe_source === "local-cdn-trace" || item.probe_source === "local-cdn-scan";
  return item.success === true && item.skipped !== true && localTrace &&
    item.cloudflare_cdn_checked === true && item.cloudflare_cdn_ok === true;
}

function prependCloudflareCardMark(identity: Element | null, mark: HTMLElement) {
  const titleLine = identity ? identity.querySelector<HTMLElement>(".result-card-title-line") : null;
  if (titleLine) titleLine.insertBefore(mark, titleLine.firstChild);
}

function createSpeedValue(item: ScanResult): HTMLSpanElement {
  const speed = document.createElement("span");
  speed.className = "speed-value";
  if (!item.speedTested) {
    speed.classList.add("speed-unavailable");
    speed.textContent = "未测速";
    speed.title = "尚未进行下载测速";
  } else if (item.speedError) {
    speed.classList.add("speed-error");
    speed.textContent = "测速失败";
    speed.title = item.speedError;
  } else {
    if (item.qualified) speed.classList.add("speed-qualified");
    speed.textContent = `${formatSpeed(item.downloadSpeed)} MB/s`;
    speed.title = [item.speedPartial ? "部分采样" : "完整采样", item.qualified ? "达到速度阈值" : "未达到速度阈值"].join(" · ");
  }
  return speed;
}

function proxyIPStatusDescription(item: ScanResult): string {
  const status = item.proxyIPStatus || "untested";
  if (status === "valid") return t("反代可用");
  if (status === "invalid") return t("反代无效");
  if (status === "skipped" && item.cloudflareIPKnown && item.cloudflareOfficial) return t("官方边缘 IP，跳过反代检测");
  return t("反代未检测");
}

function proxyIPStatusLabel(item: ScanResult): HTMLElement {
  const status = item.proxyIPStatus || "untested";
  const labels: Record<string, string> = { valid: "可用", invalid: "无效", untested: "未测", skipped: item.cloudflareIPKnown && item.cloudflareOfficial ? "官方 IP" : "未测" };
  const label = document.createElement("span");
  label.className = `proxyip-state-text ${status}`;
  label.textContent = labels[status] || labels.untested;
  label.title = proxyIPStatusDescription(item);
  label.setAttribute("aria-label", label.title);
  return label;
}

function proxyIPCardStatus(item: ScanResult): HTMLElement {
  const status = item.proxyIPStatus || "untested";
  const labels: Record<string, string> = { valid: "可用", invalid: "无效", untested: "未测", skipped: item.cloudflareIPKnown && item.cloudflareOfficial ? "官方 IP" : "未测" };
  const badge = document.createElement("span");
  badge.className = `proxyip-property-badge ${status}`;
  badge.textContent = labels[status] || "未测";
  badge.title = proxyIPStatusDescription(item);
  return badge;
}

// A successful result from the default HTTPS Cloudflare Trace scan already
// proves both third-party ProxyIP reachability and preferred-IP usability.
// Custom SNI / HTTP scans do not provide this evidence and remain unconfirmed.
function applyCDNProxyIPEvidence(summary: ScanSummary) {
  const traceCompatible = summary.proxyIPTraceCompatible === true;
  for (const item of summary.results || []) {
    if (item.cloudflareIPKnown && item.cloudflareOfficial) {
      item.proxyIPStatus = "skipped";
      item.proxyIPMessage = "Cloudflare 官方公布的 CDN 网段不作为第三方 ProxyIP 中转候选";
    } else if (traceCompatible) {
      if (item.tls) {
        item.proxyIPStatus = "valid";
        item.proxyIPProvider = "本机 Cloudflare Trace";
        item.proxyIPMessage = "默认 Cloudflare Trace 已通过；无需重复进行 ProxyIP 连通性检测";
      } else {
        item.proxyIPStatus = "untested";
        item.proxyIPMessage = "本条结果没有通过 HTTPS Trace 确认";
      }
    } else if (!item.proxyIPStatus) {
      item.proxyIPStatus = "untested";
      item.proxyIPMessage = "当前 CDN 使用自定义 SNI 或非 HTTPS 探测，不能据此确认 ProxyIP";
    }

    if (traceCompatible) {
      item.proxyIPPreferredChecked = true;
      item.proxyIPPreferredOK = item.tls === true;
      item.proxyIPPreferredColo = item.proxyIPPreferredOK ? (item.dataCenter || "") : "";
    } else if (item.proxyIPPreferredChecked === undefined) {
      // Custom SNI / HTTP scans do not establish preferred-IP eligibility.
      // Preserve a later manual verification result when one already exists.
      item.proxyIPPreferredChecked = false;
      item.proxyIPPreferredOK = false;
      item.proxyIPPreferredColo = "";
    }
  }
}

function premiumRouteShortLineLabel(segment: PremiumRouteSegment): string {
  const info = classifyRouteNode(segment.asn, segment.line);
  return info ? info.line : cleanRouteLineText(segment.line || segment.asn);
}

function premiumRouteSegmentTTLCount(segments: PremiumRouteSegment[] | undefined): number {
  const ttls = new Set<number>();
  for (const segment of segments || []) {
    const start = Math.max(1, Math.trunc(segment.hopStart || 0));
    const end = Math.max(start, Math.trunc(segment.hopEnd || start));
    for (let ttl = start; ttl <= Math.min(end, 255); ttl++) ttls.add(ttl);
  }
  if (ttls.size > 0) return ttls.size;
  return (segments || []).reduce((sum, segment) => sum + Math.max(0, segment.hopCount || 0), 0);
}

function premiumRouteCompactText(
  ttlCount: number,
  verification: string | undefined,
  segments: PremiumRouteSegment[] | undefined,
  status?: string,
): string {
  void verification;
  const hasCUII = (segments || []).some(s => normalizeRouteASN(s.asn) === "AS9929");
  const premiumSegs = (segments || []).filter(s => isPremiumTierSegment(s, hasCUII));
  const egressSegs = (segments || []).filter(s => !isPremiumTierSegment(s, hasCUII));
  if (ttlCount > 0) {
    const lines = Array.from(new Set(premiumSegs.map(premiumRouteShortLineLabel).filter(Boolean)));
    const lineText = lines.length > 2 ? `${lines.slice(0, 2).join("/")}+${lines.length - 2}` : lines.join("/");
    return `${lineText || "精品线路"}·${ttlCount}跳`;
  }
  if (egressSegs.length > 0) {
    const carriers = Array.from(new Set(egressSegs.map(segment => {
      const info = classifyRouteNode(segment.asn, segment.line, hasCUII);
      return info ? carrierShortName(info.carrier) : "";
    }).filter(Boolean)));
    const lineNames = Array.from(new Set(egressSegs.map(premiumRouteShortLineLabel).filter(Boolean)));
    const label = carriers.length === 1 ? carriers[0] : carriers.length > 1 ? "多网出口" : (lineNames[0] || "普通出口");
    const hops = premiumRouteSegmentTTLCount(egressSegs);
    return `${label}·出口${hops > 0 ? `·${hops}跳` : ""}`;
  }
  if (status === "reached") return "常规路由";
  if (status === "error" || status === "incomplete" || status === "timeout") return "路径未完成";
  return status ? "未命中" : "未检测";
}

function premiumRouteVerificationLabel(value?: string): string {
  switch (value) {
    case "confirmed": return "RIPE 吻合";
    case "partial": return "部分吻合";
    case "conflict": return "复核冲突";
    case "not_public": return "非公网跳点";
    default: return "未独立复核";
  }
}

function premiumRoutePositionLabel(value?: string): string {
  switch (value) {
    case "access_side": return "接入侧附近";
    case "transit": return "中途承载";
    case "mixed": return "多个位置";
    default: return "位置不确定";
  }
}

function routePlainSummaryText(
  segments: Array<{ asn: string; line: string; tier: RouteTier }>,
  pathEndTTL: number,
  hasPremium: boolean,
  hasEgress: boolean,
): string {
  const prefix = `共 ${pathEndTTL} 跳`;
  if (!segments.length) return `${prefix} · 常规互联网经转路径`;

  const descFor = (seg: { asn: string; line: string }): string => {
    const asn = normalizeRouteASN(seg.asn);
    const line = seg.line.toUpperCase();
    if (asn === "AS58807" || line === "CMIN2") return "中国移动国际精品骨干";
    if (asn === "AS58453" || line === "CMI") return "中国移动普通出口";
    if (asn === "AS4809" || line === "CN2") return "中国电信精品骨干（未区分 GIA/GT）";
    if (asn === "AS23764" || line === "CTGNET") return "中国电信国际专线骨干";
    if (asn === "AS4134" || line === "163") return "中国电信普通国际骨干";
    if (asn === "AS9929" || line === "9929") return "中国联通 A 网精品骨干";
    if (asn === "AS10099" || line === "CUG") {
      return segments.some(s => normalizeRouteASN(s.asn) === "AS9929" || s.line.toUpperCase() === "9929")
        ? "中国联通国际精品互联"
        : "中国联通普通国际互联";
    }
    if (asn === "AS4837" || line === "169") return "中国联通普通国际骨干";
    if (asn === "AS7641" || asn === "AS146788" || line === "CBN" || line === "CBNET") return "中国广电网络出口";
    if (asn === "AS4538" || line === "CERNET") return "中国教育网出口";
    if (asn === "AS23910" || asn === "AS23911" || asn === "AS24348" || line === "CERNET2") return "中国教育科研网出口";
    if (asn === "AS7497" || line === "CSTNET") return "中国科技网出口";
    return `${seg.line} 网络`;
  };

  const ordered = hasPremium ? segments.filter(s => s.tier === "premium") : segments;
  const descriptions = Array.from(new Set((ordered.length ? ordered : segments).map(descFor)));
  if (hasPremium && hasEgress && segments.some(s => s.tier === "egress")) {
    const egressNames = Array.from(new Set(segments.filter(s => s.tier === "egress").map(descFor)));
    return `${prefix} · 经${descriptions[0]}（含${egressNames[0]}）`;
  }
  return `${prefix} · 经${descriptions.slice(0, 2).join("与")}`;
}

function mihomoRouteEvidenceSummary(evidence?: PremiumRouteEvidence): string {
  if (!evidence) return "未检测";
  // Match the compact CDN / ProxyIP route label: premium paths show the
  // recognized line name, while ordinary exits show the carrier name.
  // Drop the redundant "出口" token to keep the two-path list column narrow.
  return premiumRouteCompactText(
    mihomoPremiumRouteTTLCount(evidence),
    evidence.verification,
    evidence.segments,
    evidence.status,
  ).replace("·出口·", "·");
}

function createMihomoDualRouteField(item: MihomoResult): HTMLElement | null {
  const serverEvidence = item.serverRouteEvidence;
  const proxyEvidence = item.proxyIPRouteEvidence;
  if (!serverEvidence && !proxyEvidence) return null;

  const section = document.createElement("section");
  section.className = "mihomo-dual-route-field";

  const tabBar = document.createElement("div");
  tabBar.className = "mihomo-dual-route-tabs";
  tabBar.setAttribute("role", "tablist");
  tabBar.setAttribute("aria-label", "线路路径");
  const panels = document.createElement("div");
  panels.className = "mihomo-dual-route-panels";

  const entries: Array<{ key: "server" | "proxy"; label: string; evidence?: PremiumRouteEvidence; fallback?: boolean }> = [];
  if (serverEvidence) entries.push({ key: "server", label: "Server", evidence: serverEvidence });
  if (proxyEvidence || item.proxyIP) entries.push({
    key: "proxy",
    label: "ProxyIP",
    evidence: proxyEvidence,
    fallback: item.proxyIPRouteFallback === true,
  });
  if (!entries.length) return null;
  if (entries.length === 1) tabBar.classList.add("is-single");

  entries.forEach((entry, index) => {
    const button = document.createElement("button");
    button.type = "button";
    button.className = "mihomo-dual-route-tab";
    button.setAttribute("role", "tab");
    button.setAttribute("aria-selected", String(index === 0));
    button.setAttribute("aria-pressed", String(index === 0));

    // Keep the CDN route badge itself as the tab summary. Only the source label
    // (Server / ProxyIP / CF exit) is added; the duplicate "线路" heading is removed.
    const label = document.createElement("span");
    label.className = "mihomo-dual-route-tab-label";
    label.textContent = entry.label;
    button.appendChild(label);

    const panel = document.createElement("div");
    panel.className = "mihomo-dual-route-panel";
    panel.setAttribute("role", "tabpanel");
    panel.hidden = index !== 0;

    if (entry.evidence) {
      const routeHost = document.createElement("div");
      appendPremiumRouteField(
        routeHost,
        entry.evidence.status,
        entry.evidence.error,
        entry.evidence.asnDataReady,
        entry.evidence.segments,
        entry.evidence.evidenceLevel,
        entry.evidence.verification,
        entry.evidence.position,
        entry.evidence.matchedTTLCount,
        entry.evidence.matchedResponderCount,
        entry.evidence.ripeConfirmedTTLCount,
        entry.evidence.destinationTtl,
        entry.evidence.hopDetails,
        entry.evidence.maxHops,
      );
      const routeField = routeHost.querySelector<HTMLElement>(".premium-route-field");
      if (routeField) {
        const heading = routeField.querySelector<HTMLElement>(":scope > .premium-route-heading");
        const badge = heading?.querySelector<HTMLElement>(".premium-route-badge");
        const emptyStatus = heading?.querySelector<HTMLElement>(".premium-route-empty");
        heading?.remove();
        if (badge) {
          badge.classList.add("mihomo-dual-route-tab-badge");
          button.appendChild(badge);
        } else if (emptyStatus?.textContent?.trim()) {
          const status = document.createElement("span");
          status.className = "mihomo-dual-route-tab-status";
          status.textContent = emptyStatus.textContent.trim();
          button.appendChild(status);
        }
        panel.appendChild(routeField);
      }
    }
    if (!panel.childElementCount) {
      const empty = document.createElement("div");
      empty.className = "mihomo-dual-route-empty";
      empty.textContent = entry.fallback ? "未取得可探测的 CF 出口地址" : "未取得可探测的公网地址";
      panel.appendChild(empty);
      if (!button.querySelector(".premium-route-badge, .mihomo-dual-route-tab-status")) {
        const status = document.createElement("span");
        status.className = "mihomo-dual-route-tab-status";
        status.textContent = "未检测";
        button.appendChild(status);
      }
    }

    button.title = `${entry.label}${entry.fallback ? "（使用 CF 侧出口 IP）" : ""}`;
    button.addEventListener("click", () => {
      Array.from(tabBar.querySelectorAll<HTMLButtonElement>(".mihomo-dual-route-tab")).forEach((tab, tabIndex) => {
        const active = tabIndex === index;
        tab.setAttribute("aria-selected", String(active));
        tab.setAttribute("aria-pressed", String(active));
        tab.classList.toggle("is-active", active);
      });
      Array.from(panels.children).forEach((candidate, panelIndex) => {
        (candidate as HTMLElement).hidden = panelIndex !== index;
      });
    });
    if (index === 0) button.classList.add("is-active");
    tabBar.appendChild(button);
    panels.appendChild(panel);
  });
  section.append(tabBar, panels);
  return section;
}

function appendPremiumRouteField(
  container: HTMLElement,
  status?: string,
  error?: string,
  asnDataReady?: boolean,
  segments?: PremiumRouteSegment[] | null,
  evidenceLevel?: string,
  verification?: string,
  position?: string,
  matchedTTLCount?: number,
  matchedResponders?: number,
  ripeConfirmedTTLs?: number,
  destinationTTL?: number,
  hopDetails?: PremiumRouteHop[] | null,
  maxHops?: number,
) {
  void evidenceLevel;
  void position;
  void matchedResponders;

  const observedHops = (hopDetails || [])
    .filter(hop => Number.isFinite(hop.ttl) && hop.ttl > 0)
    .slice()
    .sort((a, b) => a.ttl - b.ttl || String(a.ip || "").localeCompare(String(b.ip || "")));
  const checked = Boolean(status && status !== "未探测" && status !== "not_tested");
  if (!checked && (!segments || segments.length === 0) && observedHops.length === 0) return;

  const reachedFromHop = observedHops.some(hop => hop.destination || hop.replyKind === "destination");
  const reached = status === "reached" || reachedFromHop;
  const maxObservedTTL = observedHops.reduce((max, hop) => Math.max(max, hop.ttl), 0);
  const maxSegmentTTL = (segments || []).reduce((max, seg) => Math.max(max, seg.hopEnd || seg.hopStart || 0), 0);
  const resolvedDestinationTTL = destinationTTL && destinationTTL > 0
    ? destinationTTL
    : (observedHops.find(hop => hop.destination || hop.replyKind === "destination")?.ttl
      || (reached ? Math.max(maxObservedTTL, maxSegmentTTL) : 0));
  const pathEndTTL = reached && resolvedDestinationTTL > 0
    ? resolvedDestinationTTL
    : Math.max(maxObservedTTL, maxSegmentTTL);

  const mergedSegments = buildDisplayRouteSegments(segments || undefined, observedHops, pathEndTTL || 64);
  const premiumSegments = mergedSegments.filter(s => s.tier === "premium");
  const egressSegments = mergedSegments.filter(s => s.tier === "egress");

  const inferredPremiumTTLs = premiumSegments.reduce((total, seg) => total + (seg.hopEnd - seg.hopStart + 1), 0);
  const premiumTTLCount = premiumSegments.length > 0
    ? Math.max(inferredPremiumTTLs, matchedTTLCount && egressSegments.length === 0 ? matchedTTLCount : inferredPremiumTTLs)
    : 0;
  const confirmed = ripeConfirmedTTLs ?? mergedSegments.reduce((total, seg) => total + (seg.ripeConfirmedHops || 0), 0);
  const hasTimeline = pathEndTTL > 0 && (mergedSegments.length > 0 || observedHops.length > 0 || reached);

  const row = document.createElement("section");
  row.className = "premium-route-field";

  /* ---------------- 顶行：左侧 [线路 + 胶囊]，右侧留白 ---------------- */
  const heading = document.createElement("div");
  heading.className = "premium-route-heading";

  const headingLeft = document.createElement("div");
  headingLeft.className = "premium-route-heading-left";

  const title = document.createElement("strong");
  title.className = "premium-route-title";
  title.textContent = "线路";
  title.title = "展示本次逐跳路由：实心小点为普通跳点，灰色标普通出口，主题色标精品线路。";
  headingLeft.appendChild(title);

  const appendBadgeContent = (
    badge: HTMLElement,
    carrier: RouteCarrier,
    fallbackSVG: string,
    parts: string[],
  ) => {
    badge.appendChild(createCarrierIconNode(carrier, fallbackSVG));
    const filtered = parts.filter(Boolean);
    filtered.forEach((part, index) => {
      if (index > 0) {
        const divider = document.createElement("i");
        divider.className = "premium-route-badge-divider";
        divider.setAttribute("aria-hidden", "true");
        badge.appendChild(divider);
      }
      const span = document.createElement("span");
      span.className = index === filtered.length - 1 && filtered.length > 1
        ? "premium-route-badge-secondary"
        : index === 0 && filtered.length === 3
          ? "premium-route-badge-carrier"
          : "premium-route-badge-primary";
      span.textContent = part;
      badge.appendChild(span);
    });
  };

  if (premiumTTLCount > 0) {
    const premiumNames = Array.from(new Set(premiumSegments.map(s => s.line).filter(Boolean))).join(" / ");
    const asnList = Array.from(new Set(premiumSegments.map(s => s.asn).filter(Boolean))).join(" / ");
    const carriers = Array.from(new Set(premiumSegments.map(s => s.carrier).filter(c => c !== "other")));
    const primaryCarrier: RouteCarrier = carriers.length === 1 ? carriers[0] : "other";
    const carrierPrefix = carriers.length === 1 ? carrierShortName(primaryCarrier) : (carriers.length > 1 ? "多网" : "");
    const fallbackSVG = premiumTTLCount >= 2
      ? '<svg viewBox="0 0 24 24" aria-hidden="true"><path d="M4 17 9.5 8.5 14.5 14.5 20 7"/><circle cx="4" cy="17" r="1.8" class="svg-dot"/><circle cx="9.5" cy="8.5" r="1.8" class="svg-dot"/><circle cx="14.5" cy="14.5" r="1.8" class="svg-dot"/><circle cx="20" cy="7" r="1.8" class="svg-dot"/></svg>'
      : '<svg viewBox="0 0 24 24" aria-hidden="true"><path d="M4 12h16"/><circle cx="12" cy="12" r="2.2" class="svg-dot"/></svg>';
    const parts = carrierPrefix ? [carrierPrefix, "精品", `${premiumTTLCount}跳`] : ["精品", `${premiumTTLCount}跳`];

    const tierBadge = document.createElement("span");
    tierBadge.className = "premium-route-badge is-premium";
    appendBadgeContent(tierBadge, primaryCarrier, fallbackSVG, parts);
    tierBadge.title = `观测到${carrierPrefix || ""}精品线路 ${premiumNames}${asnList ? ` (${asnList})` : ""}，共命中 ${premiumTTLCount} 跳`;
    headingLeft.appendChild(tierBadge);
  } else if (egressSegments.length > 0) {
    const egressNames = Array.from(new Set(egressSegments.map(s => s.line).filter(Boolean))).slice(0, 2).join(" / ");
    const carriers = Array.from(new Set(egressSegments.map(s => s.carrier).filter(c => c !== "other")));
    const primaryCarrier: RouteCarrier = carriers.length === 1 ? carriers[0] : "other";
    const carrierPrefix = carriers.length === 1 ? carrierShortName(primaryCarrier) : "";
    const fallbackSVG = '<svg viewBox="0 0 24 24" aria-hidden="true"><path d="M4 12h10.5"/><path d="m11 8 4 4-4 4"/><path d="M16.5 5.5h2A1.5 1.5 0 0 1 20 7v10a1.5 1.5 0 0 1-1.5 1.5h-2"/></svg>';
    const egressTTLCount = premiumRouteSegmentTTLCount(egressSegments);
    const parts = carrierPrefix ? [carrierPrefix, "出口", `${egressTTLCount}跳`] : ["普通出口", `${egressTTLCount}跳`];

    const asnList = Array.from(new Set(egressSegments.map(s => s.asn).filter(Boolean))).join(" / ");
    const tierBadge = document.createElement("span");
    tierBadge.className = "premium-route-badge is-egress";
    appendBadgeContent(tierBadge, primaryCarrier, fallbackSVG, parts);
    tierBadge.title = `观测到${carrierPrefix || ""}普通出口（${egressNames}）${asnList ? ` · ${asnList}` : ""}；未观测到精品线路`;
    headingLeft.appendChild(tierBadge);
  } else if (hasTimeline) {
    const tierBadge = document.createElement("span");
    tierBadge.className = "premium-route-badge is-neutral";
    tierBadge.innerHTML = '<svg viewBox="0 0 24 24" aria-hidden="true"><path d="M4 12h16"/><circle cx="7" cy="12" r="1.6" class="svg-dot"/><circle cx="17" cy="12" r="1.6" class="svg-dot"/></svg><span>常规路由</span>';
    tierBadge.title = "已完成探测，未识别到支持的线路 ASN";
    headingLeft.appendChild(tierBadge);
  }

  heading.appendChild(headingLeft);

  if (hasTimeline) {
    const hopGroups = new Map<number, PremiumRouteHop[]>();
    for (const hop of observedHops) {
      const list = hopGroups.get(hop.ttl) || [];
      list.push(hop);
      hopGroups.set(hop.ttl, list);
    }

    const segmentAtTTL = (ttl: number) => mergedSegments.find(seg => ttl >= seg.hopStart && ttl <= seg.hopEnd);
    const stateAtTTL = (ttl: number) => {
      const responders = hopGroups.get(ttl) || [];
      const segment = segmentAtTTL(ttl);
      const isDestination = reached && (ttl === resolvedDestinationTTL || responders.some(h => h.destination || h.replyKind === "destination"));
      const isUnreachedEnd = !reached && ttl === pathEndTTL;
      const hasResponse = responders.some(h => Boolean(h.ip) && !h.timedOut);
      const isTimeout = responders.length > 0 && responders.every(h => h.timedOut || !h.ip);
      const isPremium = segment?.tier === "premium";
      const isEgress = segment?.tier === "egress";
      const weight = isPremium ? 1.18
        : isEgress ? 1.12
        : (isDestination || isUnreachedEnd) ? 1.05
        : isTimeout ? 0.72
        : hasResponse ? 0.94
        : 0.80;
      const minPx = isPremium ? 20 : isEgress ? 18 : (isDestination || isUnreachedEnd) ? 18 : isTimeout ? 10 : 14;
      return { responders, segment, isDestination, isUnreachedEnd, hasResponse, isTimeout, isPremium, isEgress, weight, minPx };
    };

    const states = Array.from({ length: pathEndTTL }, (_, idx) => stateAtTTL(idx + 1));
    for (const seg of mergedSegments) {
      const span = seg.hopEnd - seg.hopStart + 1;
      if (span === 1) {
        states[seg.hopStart - 1].weight = Math.max(states[seg.hopStart - 1].weight, 1.38);
      } else if (span === 2) {
        states[seg.hopStart - 1].weight = Math.max(states[seg.hopStart - 1].weight, 1.32);
      }
      let sumMin = 0;
      for (let t = seg.hopStart; t <= seg.hopEnd; t++) sumMin += states[t - 1].minPx;
      const minPillWidth = Math.min(64, Math.max(span >= 2 ? 56 : 36, seg.line.length * 7 + (span >= 2 ? 24 : 14)));
      if (sumMin < minPillWidth) {
        const extra = (minPillWidth - sumMin) / span;
        for (let t = seg.hopStart; t <= seg.hopEnd; t++) states[t - 1].minPx += extra;
      }
    }

    if (pathEndTTL >= 2) {
      states[0].weight *= 0.56;
      states[0].minPx = Math.max(10, states[0].minPx * 0.56);
      states[pathEndTTL - 1].weight *= 0.56;
      states[pathEndTTL - 1].minPx = Math.max(10, states[pathEndTTL - 1].minPx * 0.56);
    }

    const rangeMetrics = (start: number, end: number) => {
      let w = 0;
      let px = 0;
      for (let t = Math.max(1, start); t <= Math.min(pathEndTTL, end); t++) {
        w += states[t - 1].weight;
        px += states[t - 1].minPx;
      }
      return { w: Math.max(0.1, w), px };
    };

    const densePath = pathEndTTL > 18;
    const visual = document.createElement("div");
    visual.className = `premium-route-visual${densePath ? " is-dense" : ""}`;
    visual.setAttribute("role", "img");
    visual.setAttribute("aria-label", `路径共 ${pathEndTTL} 跳${reached ? `，第 ${resolvedDestinationTTL} 跳抵达目标` : "，未抵达目标"}`);

    const viewport = document.createElement("div");
    viewport.className = "premium-route-viewport";
    const track = document.createElement("div");
    track.className = "premium-route-track";
    const totalMinWidth = states.reduce((acc, s) => acc + s.minPx, 0);
    if (densePath) track.style.minWidth = `${Math.round(totalMinWidth)}px`;

    /* ---------------- 中行上排：精确对齐首尾圆点中心的范围括号线 + 胶囊 ---------------- */
    const labels = document.createElement("div");
    labels.className = "premium-route-labels";
    let cursor = 1;
    for (const seg of mergedSegments) {
      if (seg.hopStart > cursor) {
        const gapMetrics = rangeMetrics(cursor, seg.hopStart - 1);
        const gap = document.createElement("span");
        gap.className = "premium-route-label-gap";
        gap.style.flex = `${gapMetrics.w} 1 0px`;
        if (densePath) gap.style.minWidth = `${gapMetrics.px.toFixed(1)}px`;
        labels.appendChild(gap);
      }
      const segMetrics = rangeMetrics(seg.hopStart, seg.hopEnd);
      const isMultiSpan = seg.hopEnd > seg.hopStart;
      const alignClass = !isMultiSpan && seg.hopStart === 1
        ? "is-edge-start"
        : !isMultiSpan && seg.hopEnd === pathEndTTL
          ? "is-edge-end"
          : "";

      const chipWrap = document.createElement("span");
      chipWrap.className = [
        "premium-route-chip-slot",
        isMultiSpan ? "is-span" : "is-single",
        seg.tier === "egress" ? "is-egress" : "is-premium",
        alignClass,
      ].filter(Boolean).join(" ");
      chipWrap.style.flex = `${segMetrics.w} 1 0px`;
      if (densePath) chipWrap.style.minWidth = `${segMetrics.px.toFixed(1)}px`;

      if (isMultiSpan) {
        const spanLine = document.createElement("i");
        spanLine.className = "premium-route-span-line";
        spanLine.setAttribute("aria-hidden", "true");
        spanLine.style.left = seg.hopStart === 1 && pathEndTTL >= 2
          ? "5px"
          : `${((0.5 * states[seg.hopStart - 1].weight / segMetrics.w) * 100).toFixed(2)}%`;
        spanLine.style.right = seg.hopEnd === pathEndTTL && pathEndTTL >= 2
          ? "6px"
          : `${((0.5 * states[seg.hopEnd - 1].weight / segMetrics.w) * 100).toFixed(2)}%`;
        chipWrap.appendChild(spanLine);
      }

      const chipMask = document.createElement("span");
      chipMask.className = "premium-route-chip-mask";

      const chip = document.createElement("span");
      chip.className = `premium-route-chip ${seg.tier === "egress" ? "is-egress" : "is-premium"} ${seg.carrier}`;
      chip.textContent = seg.line;
      const tierText = seg.tier === "egress" ? "普通出口" : "精品线路";
      const hopRangeText = seg.hopStart === seg.hopEnd ? `TTL ${seg.hopStart}` : `TTL ${seg.hopStart}–${seg.hopEnd}`;
      chip.title = `${seg.line} · ${tierText} · ${seg.asn} · ${hopRangeText}`;

      chipMask.appendChild(chip);
      chipWrap.appendChild(chipMask);
      labels.appendChild(chipWrap);
      cursor = Math.max(cursor, seg.hopEnd + 1);
    }
    if (cursor <= pathEndTTL) {
      const tailMetrics = rangeMetrics(cursor, pathEndTTL);
      const gap = document.createElement("span");
      gap.className = "premium-route-label-gap";
      gap.style.flex = `${tailMetrics.w} 1 0px`;
      if (densePath) gap.style.minWidth = `${tailMetrics.px.toFixed(1)}px`;
      labels.appendChild(gap);
    }

    /* ---------------- 中行下排：100% 全宽实心圆点轨迹，最后一跳用目标 SVG 标识抵达/未抵达 ---------------- */
    const rail = document.createElement("div");
    rail.className = "premium-route-rail";
    for (let ttl = 1; ttl <= pathEndTTL; ttl++) {
      const s = states[ttl - 1];
      const node = document.createElement("span");
      node.className = [
        "premium-route-hop",
        pathEndTTL >= 2 && ttl === 1 ? "is-edge-first" : "",
        pathEndTTL >= 2 && ttl === pathEndTTL ? "is-edge-last" : "",
        s.isPremium ? "is-premium" : "",
        s.isEgress ? "is-egress" : "",
        s.isTimeout ? "is-timeout" : "",
        s.hasResponse ? "is-replied" : "",
        s.isDestination ? "is-destination" : "",
        s.isUnreachedEnd ? "is-unreached-end" : "",
        s.responders.length > 1 ? "has-multiple" : "",
      ].filter(Boolean).join(" ");
      node.style.flex = `${s.weight} 1 0px`;
      if (densePath) node.style.minWidth = `${s.minPx.toFixed(1)}px`;

      const responderDetails = s.responders
        .filter(h => h.ip || h.asn)
        .map(h => [h.ip, normalizeRouteASN(h.asn), cleanRouteLineText(h.line), h.ripeStatus ? `RIPE ${h.ripeStatus}` : ""].filter(Boolean).join(" · "));
      const stateLabel = s.isDestination
        ? "抵达目标"
        : s.isUnreachedEnd
          ? (maxHops && pathEndTTL >= maxHops ? `已达最大跳数 (${maxHops}) · 未抵达目标` : "未抵达目标")
          : s.isPremium
            ? `精品线路 (${s.segment?.line || ""})`
            : s.isEgress
              ? `普通出口 (${s.segment?.line || ""})`
              : s.isTimeout
                ? "无响应 (*)"
                : s.hasResponse
                  ? "常规经转节点"
                  : "未获跳点信息";
      node.title = `TTL ${ttl} · ${stateLabel}${responderDetails.length ? `\n${responderDetails.join("\n")}` : ""}`;

      const dotTrack = document.createElement("span");
      dotTrack.className = "premium-route-hop-track";

      if (s.isDestination) {
        // 抵达目标：双层同心圆环 + 上下左右短刻度线（简化 🎯 靶标，颜色跟随该跳点本身线路层级）
        dotTrack.innerHTML = '<svg class="premium-route-hop-target-svg is-reached" viewBox="0 0 24 24" aria-hidden="true"><circle cx="12" cy="12" r="7.2" class="target-bg"/><circle cx="12" cy="12" r="7.2" class="target-ring"/><circle cx="12" cy="12" r="2.9" class="target-inner-ring"/><path d="M12 2.2v3.1M12 18.7v3.1M2.2 12h3.1M18.7 12h3.1" class="target-ticks"/></svg>';
      } else if (s.isUnreachedEnd) {
        // 未抵达 / 达到上限：虚线断开靶环
        dotTrack.innerHTML = '<svg class="premium-route-hop-target-svg is-unreached" viewBox="0 0 24 24" aria-hidden="true"><circle cx="12" cy="12" r="7.2" class="target-bg"/><circle cx="12" cy="12" r="7.2" stroke-dasharray="3 2.5" class="target-ring"/><path d="M9.4 9.4l5.2 5.2M14.6 9.4l-5.2 5.2" class="target-stop"/></svg>';
      } else {
        const dot = document.createElement("i");
        dot.className = "premium-route-hop-dot";
        dotTrack.appendChild(dot);
      }

      const number = document.createElement("small");
      const showTick = !densePath || ttl === 1 || ttl === pathEndTTL || s.isPremium || s.isEgress || s.isDestination || s.isUnreachedEnd || ttl % 5 === 0;
      number.textContent = showTick ? String(ttl).padStart(2, "0") : "";
      if (!showTick) number.className = "is-muted-tick";

      node.append(dotTrack, number);
      rail.appendChild(node);
    }

    if (mergedSegments.length > 0) track.appendChild(labels);
    track.appendChild(rail);
    viewport.appendChild(track);
    visual.appendChild(viewport);

    /* ---------------- 底行：共 N 跳 · 通俗出口说明 · 核对状态（无右下角旗帜） ---------------- */
    const footer = document.createElement("div");
    footer.className = "premium-route-meta";

    const pathDesc = document.createElement("span");
    pathDesc.className = "premium-route-meta-desc";
    pathDesc.textContent = routePlainSummaryText(
      mergedSegments,
      pathEndTTL,
      premiumSegments.length > 0,
      egressSegments.length > 0,
    );
    footer.appendChild(pathDesc);

    if (!reached) {
      const unreachedSep = document.createElement("span");
      unreachedSep.className = "premium-route-meta-sep";
      unreachedSep.textContent = " · ";
      const unreachedText = document.createElement("span");
      unreachedText.className = `premium-route-meta-state ${status === "timeout" || (maxHops && pathEndTTL >= maxHops) ? "is-warning" : "is-muted"}`;
      unreachedText.textContent = maxHops && pathEndTTL >= maxHops && (status === "incomplete" || status === "no_route" || status === "timeout")
        ? "达上限未抵达"
        : status === "cancelled"
          ? "已取消"
          : "未抵达目标";
      if (error) unreachedText.title = error;
      footer.append(unreachedSep, unreachedText);
    }

    if (verification && (premiumTTLCount > 0 || egressSegments.length > 0)) {
      const verifyLabel = premiumRouteVerificationLabel(verification);
      const verifyIcon = document.createElement("span");
      verifyIcon.className = `premium-route-meta-verify ${verification}`;
      verifyIcon.setAttribute("role", "img");
      verifyIcon.setAttribute("aria-label", verifyLabel);
      verifyIcon.innerHTML = verification === "confirmed"
        ? '<svg viewBox="0 0 24 24" aria-hidden="true"><path d="M12 3 19 5.8v5.4c0 4.4-2.9 7.8-7 9.8-4.1-2-7-5.4-7-9.8V5.8L12 3Z"/><path d="m9 12.2 2.1 2.1 4-4.2"/></svg>'
        : verification === "conflict"
          ? '<svg viewBox="0 0 24 24" aria-hidden="true"><path d="M12 3 19 5.8v5.4c0 4.4-2.9 7.8-7 9.8-4.1-2-7-5.4-7-9.8V5.8L12 3Z"/><path d="m9.5 9.5 5 5M14.5 9.5l-5 5"/></svg>'
          : verification === "partial"
            ? '<svg viewBox="0 0 24 24" aria-hidden="true"><path d="M12 3 19 5.8v5.4c0 4.4-2.9 7.8-7 9.8-4.1-2-7-5.4-7-9.8V5.8L12 3Z"/><path d="M12 8.6v4.4M12 15.9h.01"/></svg>'
            : '<svg viewBox="0 0 24 24" aria-hidden="true"><path d="M12 3 19 5.8v5.4c0 4.4-2.9 7.8-7 9.8-4.1-2-7-5.4-7-9.8V5.8L12 3Z"/><path d="M9.5 12h5"/></svg>';
      verifyIcon.title = `RIPE RIS 起源 ASN 复核：${confirmed}/${premiumTTLCount || mergedSegments.length} 处吻合 · ${verifyLabel}`;
      footer.appendChild(verifyIcon);
    }

    row.append(heading, visual, footer);
  } else {
    const summary = document.createElement("div");
    summary.className = "premium-route-summary";
    const empty = document.createElement("span");
    empty.className = "premium-route-empty";
    if (status === "cancelled") empty.textContent = "探测已取消";
    else if (status === "no_route" || status === "timeout" || status === "error" || status === "incomplete") empty.textContent = "未收到可识别的路由响应";
    else if (asnDataReady === false && checked) empty.textContent = "线路识别数据暂不可用";
    else if (status === "reached") empty.textContent = "目标已抵达，未观测到目标线路";
    else empty.textContent = "线路待检测";
    if (error) empty.title = error;
    summary.appendChild(empty);
    heading.appendChild(summary);
    row.appendChild(heading);
  }

  container.appendChild(row);
}

function renderCDNCard(item: ScanResult, container: ParentNode = resultCards) {
  const key = resultKey(item);
  const title = formatEndpoint(item);
  const location = [item.country, item.dataCenter, item.city].filter(Boolean).join(" / ") || "位置未知";
  const card = createResultCard(key, title, isCardFieldVisible("location") ? location : "");
  const identity = card.card.querySelector(".result-card-identity");
  prependCloudflareCardMark(identity, cloudflareIPBadge(item));

  if (isCardFieldVisible("speed")) appendCardField(card.fields, "下载速度", createSpeedValue(item), "metric metric-speed");
  if (isCardFieldVisible("http")) appendCardField(card.fields, "延迟", item.latencyMs > 0 ? `${item.latencyMs} ms` : "—", "metric");
  if (isCardFieldVisible("tcp")) appendCardField(card.fields, "TCP 延迟", item.tcpLatencyMs > 0 ? `${item.tcpLatencyMs} ms` : "—", "metric");
  if (isCardFieldVisible("type")) appendNetworkTypeCardField(card.fields, "网络类型", item.ispType, "未知");
  if (isCardFieldVisible("company")) appendCardField(card.fields, "ISP / Company", item.ispOrg || "—", "wide");
  if (isCardFieldVisible("asn")) appendCardField(card.fields, "ASN / 线路", compactASNLineText(item.ispAsn, item.ispLine));
  if (isCardFieldVisible("location")) appendCardField(card.fields, "数据中心", item.dataCenter || "未知");
  if (isCardFieldVisible("tls")) appendCardField(card.fields, "TLS", item.tls ? "已启用" : "未启用");
  if (isCardFieldVisible("native")) appendCardField(card.fields, "IP 属性", item.ipNativeKnown ? (item.ipNative ? "原生" : "广播") : "未知");
  if (isCardFieldVisible("proxyip")) appendCardField(card.fields, "ProxyIP 状态", proxyIPCardStatus(item));
  appendPremiumRouteField(card.fields, item.premiumRouteStatus, item.premiumRouteError, item.premiumRouteASNDataReady, item.premiumRouteSegments, item.premiumRouteEvidenceLevel, item.premiumRouteVerification, item.premiumRoutePosition, item.premiumRouteMatchedTTLCount, item.premiumRouteMatchedResponders, item.premiumRouteRIPEConfirmedTTLs, item.premiumRouteDestinationTTL, item.premiumRouteHopDetails, item.premiumRouteMaxHops);
  const footer = document.createElement("footer");
  footer.className = "result-card-footer";
  footer.textContent = t("信息来源：IP 情报");
  card.card.appendChild(footer);
  attachResultCard(card.card);
  container.appendChild(card.card);
}

function renderProxyIPCard(item: ProxyIPWorkerResult, container: ParentNode = resultCards) {
  const key = resultKey(item);
  const verdict = proxyIPVerdict(item);
  const relayFamily = item.candidate_ip_family || ipFamilyLabel(item.candidate);
  // Available candidates and skipped official IPs are identified by the
  // cloud icon and its corner marker; keep header pills for exceptional states.
  const statusLabel = item.runtime_error || (!item.success && !item.skipped) ? verdict.label : "";
  const card = createResultCard(key, item.candidate || "未知候选", `${relayFamily} · 中转地址`, statusLabel, statusLabel ? verdict.tone : "");
  const identity = card.card.querySelector(".result-card-identity");
  prependCloudflareCardMark(identity, cloudflareStatusBadge(
    item.cloudflare_ip_known === true, item.cloudflare_official === true,
    item.cloudflare_cdn_checked === true, item.cloudflare_cdn_ok === true, item.cloudflare_cdn_colo || "",
    "preferred", hasLocalPreferredIPEvidence(item),
  ));
  const exits = workerExitRecords(item);
  const exitLocation = exits.map(exit => [exit.country, exit.region, exit.city].filter(Boolean).join(" / ")).filter(Boolean)[0] || "未获取";
  const colo = item.colo || exits.map(exit => exit.colo).find(Boolean) || "未获取";
  const coloLabel = item.probe_source === "local-cdn-trace" || item.probe_source === "local-cdn-scan" ? "Cloudflare 返回机房（CF POP）" : "探测机房（CF POP）";
  const relayNetwork = [item.candidate_org, item.candidate_asn ? (/^as/i.test(item.candidate_asn) ? item.candidate_asn.toUpperCase() : `AS${item.candidate_asn}`) : ""].filter(Boolean).join(" · ") || "未获取";

  appendCardGroup(card.fields, "中转节点");
  if (isCardFieldVisible("family")) appendCardField(card.fields, "IP 版本", relayFamily);
  if (isCardFieldVisible("candidateNetworkType")) appendNetworkTypeCardField(card.fields, "网络类型", item.candidate_network_type);
  if (isCardFieldVisible("candidateOrg")) appendCardField(card.fields, "中转网络", relayNetwork, "wide");

  appendCardGroup(card.fields, "出口信息");
  if (isCardFieldVisible("stack")) appendCardField(card.fields, "出口能力", ({ dual_stack: "双栈", ipv4_only: "仅 IPv4", ipv6_only: "仅 IPv6" } as Record<string, string>)[item.inferred_stack || ""] || "未知");
  if (isCardFieldVisible("ipv4")) appendCardField(card.fields, "公网出口 IPv4", workerExitByFamily(item, "IPv4"));
  if (isCardFieldVisible("ipv6")) appendCardField(card.fields, "公网出口 IPv6", workerExitByFamily(item, "IPv6"));
  if (isCardFieldVisible("location")) appendCardField(card.fields, "出口位置", exitLocation);
  if (isCardFieldVisible("colo")) appendCardField(card.fields, coloLabel, colo);
  if (isCardFieldVisible("company")) appendCardField(card.fields, "出口网络", workerExitCompanySummary(item), "wide");
  if (isCardFieldVisible("asn")) appendCardField(card.fields, "出口 ASN", workerExitASNDetails(item));
  if (isCardFieldVisible("tcp")) appendCardField(card.fields, "中转 TCP 建连均值", workerRTT(item.responseTime), "metric");
  appendPremiumRouteField(card.fields, item.premium_route_status, item.premium_route_error, item.premium_route_asn_data_ready, item.premium_route_segments, item.premium_route_evidence_level, item.premium_route_verification, item.premium_route_position, item.premium_route_matched_ttl_count, item.premium_route_matched_responders, item.premium_route_ripe_confirmed_ttls, item.premium_route_destination_ttl, item.premium_route_hop_details, item.premium_route_max_hops);

  const stage = document.createElement("footer");
  stage.className = "result-card-footer result-card-stage";
  const fullStageMessage = item.runtime_error || item.message || workerStageSummary(item);
  stage.textContent = compactProxyIPMessage(fullStageMessage);
  stage.title = fullStageMessage;
  card.card.appendChild(stage);
  attachResultCard(card.card);
  container.appendChild(card.card);
}

function appendMihomoBrandLogo(brand: string): SVGSVGElement {
  const ns = "http://www.w3.org/2000/svg";
  const svg = document.createElementNS(ns, "svg");
  svg.setAttribute("viewBox", "0 0 24 24");
  svg.setAttribute("aria-hidden", "true");
  svg.classList.add("mihomo-brand-logo");
  svg.dataset.brand = brand;
  const addPath = (d: string, className = "") => { const el = document.createElementNS(ns, "path"); el.setAttribute("d", d); if (className) el.classList.add(className); svg.appendChild(el); return el; };
  const addText = (text: string, size = "13") => { const el = document.createElementNS(ns, "text"); el.setAttribute("x", "12"); el.setAttribute("y", "17"); el.setAttribute("text-anchor", "middle"); el.setAttribute("font-size", size); el.setAttribute("font-weight", "800"); el.textContent = text; svg.appendChild(el); };
  switch (brand) {
    case "youtube": {
      const rect = document.createElementNS(ns, "rect"); rect.setAttribute("x", "2"); rect.setAttribute("y", "5"); rect.setAttribute("width", "20"); rect.setAttribute("height", "14"); rect.setAttribute("rx", "4"); rect.classList.add("brand-mark-bg"); svg.appendChild(rect);
      addPath("m10 9 6 3-6 3z", "brand-mark-fg"); break;
    }
    case "netflix": addText("N", "21"); break;
    case "disney": addText("D+", "11"); break;
    case "gemini": addPath("M12 1.8 14.8 9.2 22.2 12 14.8 14.8 12 22.2 9.2 14.8 1.8 12 9.2 9.2z"); break;
    case "tiktok": {
      const note = "M14 3v11.2a4.1 4.1 0 1 1-3-3.9V7.2c-1.1-.3-2.2-.4-3.3-.2v8.1a4.1 4.1 0 1 1-3-3.9V8.4c3.1-.8 6.2-.4 9.3 1.2V3h3c.4 2 1.7 3.3 4 3.8v3c-2.4-.3-4.5-1.2-7-3.1z";
      addPath(note, "brand-mark-cyan").setAttribute("transform", "translate(-1.2 0.7)");
      addPath(note, "brand-mark-pink").setAttribute("transform", "translate(1.2 -0.7)");
      addPath(note, "brand-mark-base"); break;
    }
    case "x": addText("𝕏", "16"); break;
    case "muse": addText("M", "17"); break;
    case "cloudflare": addPath("M5 17h13a3 3 0 0 0 .2-6 6.5 6.5 0 0 0-12.4-1.5A3.8 3.8 0 0 0 5 17Z"); break;
    case "openai": addPath("M12 2.8 16 5l3.8 2.3v4.5l-3.8 2.3-4 2.2-4-2.2-3.8-2.3V7.3L8 5z M8 5l8 14 M16 5 8 19 M4.2 7.3 19.8 16.7 M19.8 7.3 4.2 16.7"); break;
    default: addText("•", "18");
  }
  return svg;
}

function appendMihomoTagStrip(item: MihomoResult): HTMLElement | null {
  // Show available platforms, plus useful partial states for ChatGPT Web and
  // YouTube nodes whose videos work but whose region does not support Premium.
  const youtubeState = mihomoYouTubeState(item);
  const visibleTags = mihomoServiceTags(item).filter(tag =>
    tag.brand && tag.brand !== "cloudflare" && (
      tag.tone === "success" ||
      (tag.brand === "youtube" && youtubeState === "no-premium") ||
      (tag.brand === "openai" && item.openAIWeb)
    )
  );
  if (!visibleTags.length) return null;
  const strip = document.createElement("div");
  strip.className = "result-card-tags mihomo-result-brand-tags";
  strip.setAttribute("aria-label", "已解锁服务");
  for (const tag of visibleTags) {
    const isYouTube = tag.brand === "youtube";
    const isNoPremium = isYouTube && youtubeState === "no-premium";
    const chip = document.createElement("span");
    chip.className = `result-service-tag ${tag.tone} mihomo-brand-chip${isYouTube ? isNoPremium ? " youtube-no-premium" : " youtube-premium" : ""}`;
    chip.title = `${tag.text} · ${tag.title}`;
    chip.setAttribute("role", "img");
    chip.setAttribute("aria-label", tag.text);
    const image = document.createElement("img");
    image.className = "mihomo-brand-image";
    image.alt = "";
    image.decoding = "async";
    image.dataset.brand = tag.brand!;
    image.dataset.format = "svg";
    image.src = `/platform-icons/${encodeURIComponent(tag.brand!)}.svg`;
    image.addEventListener("error", () => {
      if (image.dataset.format === "svg") {
        image.dataset.format = "png";
        image.src = `/platform-icons/${encodeURIComponent(tag.brand || "")}.png`;
        return;
      }
      image.replaceWith(appendMihomoBrandLogo(tag.brand || ""));
    });
    chip.appendChild(image);
    if (isYouTube) {
      // Keep the status badge outside the logo tile so it remains readable
      // without changing the YouTube icon's available area.
      const brandWrap = document.createElement("span");
      brandWrap.className = `mihomo-brand-wrap${isNoPremium ? " youtube-no-premium" : " youtube-premium"}`;
      const stateLabel = document.createElement("span");
      stateLabel.className = "mihomo-brand-state";
      stateLabel.textContent = isNoPremium ? `YT${mihomoYouTubeRegion(item) ? `-${mihomoYouTubeRegion(item)}` : ""}` : "premium";
      stateLabel.setAttribute("aria-hidden", "true");
      brandWrap.appendChild(stateLabel);
      brandWrap.appendChild(chip);
      strip.appendChild(brandWrap);
    } else {
      strip.appendChild(chip);
    }
  }
  return strip;
}

function createCardCopyButton(label: string, getText: () => string): HTMLButtonElement {
  const btn = document.createElement("button");
  btn.type = "button";
  btn.className = "result-card-mini-btn";
  btn.textContent = label;
  btn.addEventListener("click", async event => {
    event.stopPropagation();
    const content = getText();
    if (!content) { addToast("该项暂无可复制内容", "warning"); return; }
    if (await copyText(content)) {
      btn.classList.add("copied");
      const prev = btn.textContent || label;
      btn.textContent = "已复制";
      setTimeout(() => { btn.classList.remove("copied"); btn.textContent = prev; }, 1200);
    }
  });
  return btn;
}

function mihomoDiagnosticStatus(status: string): string {
  const labels: Record<string, string> = {
    available: "通过", reachable: "可连接", partial: "部分通过", restricted: "受限",
    unavailable: "不可用", suspect: "待复核", unknown: "待确认", error: "检测异常",
    failed: "失败", transport_error: "连接失败", not_logged_in: "未登录", not_tested: "未检测",
  };
  return labels[status] || "待确认";
}

function mihomoDiagnosticServiceValue(item: MihomoResult, key: string): string {
  const check = item.checks?.[key];
  if (!check || check.status === "not_tested") return "未检测";
  if (key === "google_country") return item.googleCountry || check.value?.replace(/^Google Country version\s*=\s*/i, "") || "未识别";
  if (key === "youtube") {
    if (!item.youtube) return mihomoDiagnosticStatus(check.status);
    const unsupported = /[ˣ⁻]$/.test(item.youtube);
    const region = item.youtube.replace(/[ˣ⁻]$/, "");
    if (region === "CN" && unsupported) return check.status === "restricted" ? "CN · 受限" : "CN · Premium 不支持";
    if (region === "CN") return "CN · 地区标记";
    if (!region) return unsupported ? "Premium 不支持 · 地区未确认" : mihomoDiagnosticStatus(check.status);
    return `${region} · Premium ${unsupported ? "不支持" : "可用"}`;
  }
  if (key === "netflix") {
    if (check.status === "available" && item.netflix) return item.netflixRegion ? `${item.netflixRegion} · 标题可访问` : "标题可访问";
    return check.status === "unavailable" || check.status === "restricted" ? "标题不可访问" : mihomoDiagnosticStatus(check.status);
  }
  if (key === "disney") {
    if (item.disneyKnown && item.disney) return `地区支持${item.disneyRegion ? ` · ${item.disneyRegion}` : ""}`;
    if (item.disneyBanned) return "IP 被拒绝";
    if (item.disneySoon) return `即将开放${item.disneyRegion ? ` · ${item.disneyRegion}` : ""}`;
    if (item.disneyKnown) return `地区不支持${item.disneyRegion ? ` · ${item.disneyRegion}` : ""}`;
    return mihomoDiagnosticStatus(check.status);
  }
  if (key === "gemini") {
    const region = (item.gemini || "").match(/^([A-Z]{2})/);
    return `${region ? `${region[1]} · ` : ""}${mihomoDiagnosticStatus(check.status)}`;
  }
  if (key === "tiktok") return item.tiktok ? `地区 ${item.tiktok}` : mihomoDiagnosticStatus(check.status);
  if (key === "openai_web") return item.openAIWeb ? "网页可访问" : mihomoDiagnosticStatus(check.status);
  if (key === "openai_ios") return mihomoDiagnosticStatus(check.status);
  if (key === "openai_cookies") return mihomoDiagnosticStatus(check.status);
  if (key === "openai_api") return mihomoDiagnosticStatus(check.status);
  return mihomoDiagnosticStatus(check.status);
}

function appendMihomoDiagnostics(container: HTMLElement, item: MihomoResult) {
  const rows: Array<{ label: string; value: string; detail?: string }> = [];
  if (item.error?.trim()) rows.push({ label: "节点错误", value: item.error.trim() });
  if ((item.googleLatencyMs || 0) > 0) rows.push({ label: "Google 204 耗时", value: `${item.googleLatencyMs} ms` });

  const diagnosticChecks: Array<[string, string]> = [
    ["ChatGPT", "openai_web"], ["客户端信号", "openai_ios"], ["Cookie", "openai_cookies"], ["OpenAI API", "openai_api"],
    ["Google 地区", "google_country"], ["YouTube", "youtube"], ["Netflix", "netflix"], ["Disney+", "disney"],
    ["Gemini", "gemini"], ["TikTok", "tiktok"], ["X", "x"], ["Muse AI", "muse"],
  ];
  for (const [label, key] of diagnosticChecks) {
    const check = item.checks?.[key];
    if (!check || check.status === "not_tested") continue;
    const value = mihomoDiagnosticServiceValue(item, key);
    const detail = (check.detail || "").trim();
    rows.push({ label, value, detail: detail && detail !== value ? detail : undefined });
  }

  for (const [key, label] of [["transport", "代理传输"], ["cloudflare", "Cloudflare Trace"], ["speed", "Server 下载测速"]] as const) {
    const check = item.checks?.[key];
    if (!check || check.status === "available" || check.status === "reachable" || check.status === "not_tested") continue;
    const value = (check.value || mihomoDiagnosticStatus(check.status)).trim();
    const detail = (check.detail || "").trim();
    rows.push({ label, value, detail: detail && detail !== value ? detail : undefined });
  }

  if (item.disneyReason?.trim() && !rows.some(row => row.label === "Disney+" && row.detail)) {
    const row = rows.find(entry => entry.label === "Disney+");
    if (row) row.detail = [item.disneyStage, item.disneyReason].filter(Boolean).join(" · ");
  }
  if (!rows.length) return;

  const disclosure = document.createElement("details");
  disclosure.className = "mihomo-diagnostics";
  const summary = document.createElement("summary");
  summary.textContent = "服务检测与错误详情";
  const body = document.createElement("div");
  body.className = "mihomo-diagnostics-body";
  for (const row of rows) {
    const field = document.createElement("div");
    field.className = "result-card-field mihomo-diagnostic-field";
    const label = document.createElement("small");
    label.textContent = row.label;
    const value = document.createElement("strong");
    value.textContent = row.value;
    field.append(label, value);
    if (row.detail) {
      const detail = document.createElement("span");
      detail.className = "mihomo-diagnostic-detail";
      detail.textContent = row.detail;
      field.appendChild(detail);
    }
    body.appendChild(field);
  }
  disclosure.append(summary, body);
  disclosure.addEventListener("click", event => event.stopPropagation());
  container.appendChild(disclosure);
}

type MihomoTransportDetail = { label: string; value: string };

function mihomoExtractProxyIP(path?: string): { path: string; proxyIP: string } {
  const rawPath = (path || "").trim();
  if (!rawPath) return { path: "", proxyIP: "" };

  // Mihomo transport paths may contain query-like parameters that are not
  // standard URL query strings (for example escaped DoH URLs).
  const match = rawPath.match(/(?:^|[?&])proxyip=([^&#\s]*)/i);
  if (!match) return { path: rawPath, proxyIP: "" };

  let proxyIP = match[1].trim();
  try {
    proxyIP = decodeURIComponent(proxyIP.replace(/\+/g, "%20"));
  } catch {
    // Keep the original value if it contains malformed percent escapes.
  }

  const cleanedPath = rawPath
    .replace(/(?:[?&])proxyip=[^&#\s]*/ig, "")
    .replace(/\?&/g, "?")
    .replace(/&&+/g, "&")
    .replace(/[?&]$/g, "")
    .trim();

  return { path: cleanedPath, proxyIP };
}

function mihomoTransportDetailEntries(item: MihomoResult): MihomoTransportDetail[] {
  const network = (item.network || "").trim().toLowerCase();
  const { path } = mihomoExtractProxyIP(item.path);
  const details: MihomoTransportDetail[] = [];
  const add = (label: string, value?: string) => {
    const normalized = (value || "").trim();
    if (normalized) details.push({ label, value: normalized });
  };

  // Show only the most useful transport-specific parameters; never expose
  // client fingerprints as a primary transport detail.
  if (network === "xhttp") {
    add("Path", path);
    add("Mode", item.mode);
    if (!details.length) add("ALPN", item.alpn);
  } else if (network === "ws" || network === "httpupgrade" || network === "http-upgrade") {
    add("Path", path);
    add("ALPN", item.alpn);
  } else if (network === "grpc") {
    add("Service", item.serviceName);
    add("ALPN", item.alpn);
  } else if (network === "tcp") {
    add("Flow", item.flow);
    add("ALPN", item.alpn);
    if (!details.length) add("Cipher", item.cipher);
  } else {
    add("Path", path);
    add("Mode", item.mode);
    add("Service", item.serviceName);
    add("Flow", item.flow);
    add("ALPN", item.alpn);
    add("Cipher", item.cipher);
  }

  return details.slice(0, 2);
}

function createMihomoTransportDetails(item: MihomoResult): HTMLElement {
  const entries = mihomoTransportDetailEntries(item);
  const container = document.createElement("div");
  container.className = "mihomo-transport-params";
  if (!entries.length) {
    container.textContent = "无额外参数";
    return container;
  }

  // Keep multi-row or unusually long values compact by default. The small
  // disclosure icon sits beside the first visible value, not on a separate line.
  const shouldCollapse = entries.length > 1 || entries.some(entry => entry.value.length > 64);
  if (shouldCollapse) container.classList.add("is-collapsed");

  entries.forEach((entry, index) => {
    const row = document.createElement("div");
    row.className = "mihomo-transport-param";
    const label = document.createElement("span");
    label.className = "mihomo-transport-param-label";
    label.textContent = entry.label;
    const value = document.createElement("span");
    value.className = "mihomo-transport-param-value";
    const valueText = document.createElement("span");
    valueText.className = "mihomo-transport-param-value-text";
    valueText.textContent = entry.value;
    valueText.title = entry.value;
    value.appendChild(valueText);

    if (shouldCollapse && index === 0) {
      const toggle = document.createElement("button");
      toggle.type = "button";
      toggle.className = "mihomo-transport-params-toggle";
      toggle.setAttribute("aria-label", "展开参数");
      toggle.setAttribute("aria-expanded", "false");
      toggle.innerHTML = '<svg viewBox="0 0 16 16" aria-hidden="true"><path d="m3.5 5.75 4.5 4.5 4.5-4.5"></path></svg>';
      toggle.addEventListener("click", event => {
        event.stopPropagation();
        const expanded = container.classList.toggle("is-expanded");
        container.classList.toggle("is-collapsed", !expanded);
        toggle.setAttribute("aria-expanded", String(expanded));
        toggle.setAttribute("aria-label", expanded ? "收起参数" : "展开参数");
      });
      value.appendChild(toggle);
    }

    row.append(label, value);
    container.appendChild(row);
  });

  return container;
}

function renderMihomoCard(item: MihomoResult, container: ParentNode = resultCards) {
  const key = resultKey(item);
  const title = item.name || `${item.server}:${item.port}`;
  const subtitle = "";
  const passed = mihomoLivenessPassed(item);
  const speedState = mihomoSpeedPresentation(item);
  const speedPassed = speedState.status === "测速成功";
  // Successful states are represented by compact indicators inside the Host card;
  // keep the text badge only for liveness/configuration exceptions.
  const status = passed ? ""
    : item.transportStatus === "failed" ? "测活失败"
      : item.transportStatus === "error" ? "配置错误" : "未完成";
  const tone = !passed && (item.transportStatus === "failed" || item.transportStatus === "error") ? "failed" : !passed ? "unknown" : "";
  const card = createResultCard(key, title, subtitle, status, tone);
  card.card.classList.add("mihomo-result-card");

  // Place successful platform-unlock marks directly below the node title and
  // copy control, before the route and Host information.
  const brandStrip = appendMihomoTagStrip(item);
  if (brandStrip) card.card.insertBefore(brandStrip, card.fields);

  // The route selector reuses the CDN route badge and is placed after
  // liveness / speed measurements, not above the node configuration.
  const dualRouteField = createMihomoDualRouteField(item);

  const routeOverview = document.createElement("section");
  routeOverview.className = "mihomo-route-overview";
  appendMihomoRouteSummary(routeOverview, item);
  // Keep the existing CF / ordinary-exit summary in its original position.
  card.card.insertBefore(routeOverview, card.fields);

  const identifiers = document.createElement("div");
  identifiers.className = "mihomo-identity-grid";
  const host = (item.host || "").trim();
  const sni = (item.sni || "").trim();
  const hasIdentityFields = Boolean(host || sni || item.protocol);

  if (hasIdentityFields) {
    identifiers.classList.add("has-host");
    const identityHeader = document.createElement("div");
    identityHeader.className = "mihomo-identity-header";

    // Keep Host/SNI values on the left and place the compact status marks plus
    // protocol on the right. The two columns stretch to the same row height.
    const identityValues = document.createElement("div");
    identityValues.className = "mihomo-identity-values";
    if (host) appendMihomoHostField(identityValues, host, "Host");
    if (sni && sni !== host) appendMihomoHostField(identityValues, sni, "SNI");
    identityHeader.appendChild(identityValues);

    const identityMeta = document.createElement("div");
    identityMeta.className = "mihomo-identity-meta";
    if (item.protocol) {
      const protocol = document.createElement("span");
      protocol.className = "mihomo-protocol-chip";
      protocol.textContent = item.protocol.toUpperCase();
      protocol.title = "代理协议";
      identityMeta.appendChild(protocol);
    }
    if (identityMeta.childElementCount) identityHeader.appendChild(identityMeta);
    identifiers.appendChild(identityHeader);
  }
  if (identifiers.childElementCount) card.card.insertBefore(identifiers, card.fields);

  const connectionHeading = document.createElement("div");
  connectionHeading.className = "result-card-group-title mihomo-connection-config-heading";
  const connectionHeadingLabel = document.createElement("span");
  connectionHeadingLabel.textContent = "连接配置";
  connectionHeading.appendChild(connectionHeadingLabel);
  if (passed || speedPassed) {
    const statusRow = document.createElement("div");
    statusRow.className = "mihomo-connection-status";
    statusRow.setAttribute("role", "group");
    statusRow.setAttribute("aria-label", "节点检测状态");
    if (passed) {
      const heartbeat = document.createElement("span");
      heartbeat.className = "mihomo-connection-status-icon";
      heartbeat.setAttribute("role", "img");
      heartbeat.setAttribute("aria-label", "测活通过");
      heartbeat.title = "测活通过";
      heartbeat.innerHTML = '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M13 2L3 14h9l-1 8 10-12h-9l1-8z"></path></svg>';
      statusRow.appendChild(heartbeat);
    }
    if (speedPassed) {
      const speed = document.createElement("span");
      speed.className = "mihomo-connection-status-icon";
      speed.setAttribute("role", "img");
      speed.setAttribute("aria-label", "下载测速成功");
      speed.title = "下载测速成功";
      speed.innerHTML = '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><rect x="2" y="2" width="20" height="8" rx="2"></rect><rect x="2" y="14" width="20" height="8" rx="2"></rect><line x1="6" y1="6" x2="6.01" y2="6"></line><line x1="6" y1="18" x2="6.01" y2="18"></line></svg>';
      statusRow.appendChild(speed);
    }
    connectionHeading.appendChild(statusRow);
  }
  card.fields.appendChild(connectionHeading);
  const connectionConfig = document.createElement("div");
  connectionConfig.className = "mihomo-connection-config-grid";

  const serverField = appendCardField(
    connectionConfig,
    "Server",
    createMihomoEndpointValue(item.server || "—"),
    "mihomo-config-server",
  );
  if (item.serverOverride) markMihomoFieldReplaced(serverField, "Server");
  appendMihomoFieldNetworkBadge(serverField, item.serverNetworkType, item.serverIPInfoSource);
  appendCardField(connectionConfig, "端口", String(item.port || "—"), "mihomo-config-port");

  const pathProxyIP = mihomoExtractProxyIP(item.path).proxyIP;
  const proxyIPValue = pathProxyIP || item.proxyIP || "";
  if (proxyIPValue) {
    connectionConfig.classList.add("has-proxyip");
    const proxyIPField = appendCardField(
      connectionConfig,
      "ProxyIP",
      createMihomoEndpointValue(proxyIPValue),
      "mihomo-config-proxyip",
    );
    if (item.proxyIPOverride) markMihomoFieldReplaced(proxyIPField, "ProxyIP");
    appendMihomoFieldNetworkBadge(proxyIPField, item.proxyIPNetworkType, item.proxyIPInfoSource);
  } else {
    connectionConfig.classList.add("without-proxyip");
  }

  const transportSummary = [item.network?.toUpperCase(), item.reality ? "REALITY" : item.tls ? "TLS" : ""]
    .filter(Boolean).join(" · ") || "—";
  appendCardField(connectionConfig, "传输方式", transportSummary, "mihomo-config-transport");
  appendCardField(connectionConfig, "传输参数", createMihomoTransportDetails(item), "mihomo-config-parameters wide");
  card.fields.appendChild(connectionConfig);

  appendCardGroup(card.fields, "测活与测速");
  const latency = mihomoLivenessPassed(item) && item.latencyMs > 0 ? `${item.latencyMs} ms` : "—";
  const numericSpeed = numericValue(item.speedMBps);
  const hasNumericSpeed = numericSpeed !== null && numericSpeed > 0;
  const measurementRow = document.createElement("div");
  measurementRow.className = "mihomo-measurement-row";
  appendCardField(measurementRow, "测活", latency, `metric mihomo-measurement-liveness ${passed ? "is-success" : tone === "failed" ? "is-failed" : "is-unknown"}`);
  appendCardField(measurementRow, "下载测速", speedState.text, `metric metric-speed mihomo-measurement-speed ${speedState.tone}${hasNumericSpeed ? " has-numeric" : ""}`);
  const cloudflareText = item.cloudflare ? "可达"
    : item.cloudflareChecked ? `未通过${item.cloudflareStatusCode ? ` · HTTP ${item.cloudflareStatusCode}` : ""}`
      : "未验证";
  appendCardField(measurementRow, "Cloudflare 可达", cloudflareText, `metric metric-cloudflare ${item.cloudflare ? "is-success" : item.cloudflareChecked ? "is-failed" : "is-unknown"}`);
  card.fields.appendChild(measurementRow);

  // Keep a visual divider and section heading between measurements and route paths.
  // Reuse the existing result-card group title styling for consistency with other sections.
  if (dualRouteField) {
    const routeHeading = document.createElement("div");
    routeHeading.className = "result-card-group-title mihomo-route-heading";
    routeHeading.textContent = "线路检测";
    card.fields.appendChild(routeHeading);
    card.fields.appendChild(dualRouteField);
  }

  const ipDetails = document.createElement("details");
  ipDetails.className = "mihomo-route-details";
  const ipDetailsSummary = document.createElement("summary");
  ipDetailsSummary.textContent = "IP 路径详情";
  const ipDetailsBody = document.createElement("div");
  ipDetailsBody.className = "mihomo-route-details-body";
  const normalRoute = document.createElement("section");
  normalRoute.className = "mihomo-route-detail-group";
  const normalTitle = document.createElement("strong");
  normalTitle.textContent = "普通出口（非 CF 回显）";
  normalTitle.title = "当前连接访问非 CF 回显服务时，对端观察到的公网 IP；目标网站分流不同时，实际出口可能不同。";
  normalRoute.appendChild(normalTitle);
  const normalGrid = document.createElement("div");
  normalGrid.className = "mihomo-route-detail-grid";
  appendCardField(normalGrid, "出口 IP", item.nonCFExitIP || "未获取");
  appendCardField(normalGrid, "IP 回显服务", item.nonCFExitProbeSource || "未获取");
  appendCardField(normalGrid, "国家 / 地区", mihomoExitCountryText(item));
  appendCardField(normalGrid, "网络类型", item.nonCFExitNetworkType || "未获取");
  appendCardField(normalGrid, "IP 情报来源", item.nonCFExitIPInfoSource || "未获取");
  appendCardField(normalGrid, "ASN", item.nonCFExitASN || "未获取");
  appendCardField(normalGrid, "网络组织", item.nonCFExitOrg || "未获取", "wide");
  normalRoute.appendChild(normalGrid);
  ipDetailsBody.appendChild(normalRoute);

  const cfRoute = document.createElement("section");
  cfRoute.className = "mihomo-route-detail-group";
  const cfTitle = document.createElement("strong");
  cfTitle.textContent = "CF 侧出口（Trace 实际观察）";
  cfTitle.title = "Cloudflare Trace 看到的最终来源 IP；经过多层反代时，不一定等于配置中的 ProxyIP。";
  cfRoute.appendChild(cfTitle);
  const cfGrid = document.createElement("div");
  cfGrid.className = "mihomo-route-detail-grid";
  appendCardField(cfGrid, "Trace 观察 IP", item.cfExitIP || "未获取");
  appendCardField(cfGrid, "国家 / 地区", mihomoCFExitCountryText(item));
  appendCardField(cfGrid, "网络类型", item.cfExitNetworkType || "未获取");
  appendCardField(cfGrid, "Cloudflare POP", item.cfColo || "—");
  appendCardField(cfGrid, "ASN", item.cfExitASN || "未获取");
  appendCardField(cfGrid, "网络组织", item.cfExitOrg || "未获取", "wide");
  appendCardField(cfGrid, "IP 情报来源", mihomoExitNetworkSourceText(item), "wide");
  cfRoute.appendChild(cfGrid);
  ipDetailsBody.appendChild(cfRoute);
  ipDetails.append(ipDetailsSummary, ipDetailsBody);
  card.fields.appendChild(ipDetails);

  appendMihomoDiagnostics(card.card, item);

  const footer = document.createElement("footer");
  footer.className = "result-card-footer";
  footer.appendChild(createCardCopyButton("复制 YAML", () => mihomoNodeConfigText(item)));
  footer.appendChild(createCardCopyButton("复制 URI", () => item.shareURI || ""));
  footer.appendChild(createCardCopyButton("复制入口", () => mihomoCandidateText(item)));
  footer.appendChild(createCardCopyButton("复制摘要", () => mihomoShareSummaryText(item)));
  card.card.appendChild(footer);
  attachResultCard(card.card);
  container.appendChild(card.card);
}

function setResultMode(mode: "cdn" | "proxyip" | "mihomo", resetFilter = true) {
  const selectedFilter = resetFilter ? "all" : resultFilter.value;
  byId<HTMLElement>("mobileSortTools").hidden = false;
  byId<HTMLElement>("resultColumnSettings").hidden = false;
  closeResultColumnMenu();
  byId<HTMLElement>("resultTools").dataset.sortHidden = "false";
  updateResultSortOptions();
  const isProxy = mode === "proxyip";
  const isMihomo = mode === "mihomo";
  const currentMihomoMode = (lastMihomoSummary && lastMihomoSummary.mode) || mihomoMode;
  const proxyIPMode = isMihomo && currentMihomoMode === "proxyip";
  byId<HTMLElement>("metricTotalLabel").textContent = isProxy ? "候选地址" : proxyIPMode ? "注入任务" : isMihomo ? "代理节点" : "检测目标";
  byId<HTMLElement>("metricTotalHint").textContent = isProxy ? "检测服务解析后" : proxyIPMode ? "每个候选独立注入" : isMihomo ? "Mihomo 解析节点" : "IP × 端口";
  byId<HTMLElement>("metricAliveLabel").textContent = isProxy ? "有效" : proxyIPMode ? "替换成功" : isMihomo ? "测活通过" : "可用";
  byId<HTMLElement>("metricAliveHint").textContent = isProxy ? "本地或在线兜底确认" : proxyIPMode ? "Trace 与 Server 分别通过" : isMihomo ? "测活通过" : "连接检测通过";
  if (isProxy || isMihomo) byId<HTMLElement>("metricQualifiedLimit").hidden = true;
  byId<HTMLElement>("metricQualifiedLabel").textContent = isProxy ? "双栈" : proxyIPMode ? "服务通过" : isMihomo ? "服务项通过" : "达标";
  byId<HTMLElement>("metricQualifiedHint").textContent = isProxy ? "同时支持 IPv4 和 IPv6" : proxyIPMode ? "至少一项平台检测通过" : isMihomo ? "至少一项服务检测通过" : "达到最低速度";
  const resultHint = byId<HTMLElement>("resultHint");
  const fullHint = isProxy
    ? "首先通过 Cloudflare Trace 检测候选；未确认项再使用本地 IPv4/IPv6 出口探针；仍未确认才交由在线 API 兜底。官方 CDN IP 会跳过。此检测不测速。"
    : proxyIPMode
      ? "只显示 ProxyIP 注入结果，原节点基准仅计入汇总；每个候选地址都会独立注入并执行 Trace + Google 204 测活。"
      : isMihomo
        ? "测活通过后继续测速和平台检测；出口 IP 信息仅供参考。"
        : "ProxyIP 状态独立于 CDN 连通性；异常或不支持的地址显示为未检测。";
  resultHint.textContent = isProxy
    ? "本地检测优先 · 在线 API 按需兜底 · 显示出口协议栈与 ASN"
    : isMihomo
      ? "查看测活、平台检测、出口位置和网络信息；卡片内可查看详情"
      : "TXT：IP:端口#名称 · 显示机房、网络类型、速度和延迟";
  resultHint.title = fullHint;
  clearChildren(resultFilter);
  const all = document.createElement("option"); all.value = "all"; all.textContent = isProxy ? "全部候选" : isMihomo ? "全部节点" : "可用";
  resultFilter.appendChild(all);
  if (isMihomo) {
    const alive = document.createElement("option");
    alive.value = "alive";
    alive.textContent = proxyIPMode ? "测活通过（仅注入节点）" : "测活通过";
    resultFilter.appendChild(alive);
  }
  const qualified = document.createElement("option"); qualified.value = "qualified"; qualified.textContent = isProxy ? "仅可用" : isMihomo ? "有可用服务" : "达标";
  resultFilter.appendChild(qualified);
  if (isMihomo) {
    for (const optionData of [
      ["youtube-premium", "仅 YT Premium 可用"],
      ["youtube-no-premium", "仅 YT Premium 不支持"],
      ["youtube-exclude-no-premium", "排除 YT Premium 不支持"],
    ]) {
      const option = document.createElement("option");
      option.value = optionData[0];
      option.textContent = optionData[1];
      resultFilter.appendChild(option);
    }
  }
  {
    const routeHit = document.createElement("option");
    routeHit.value = "route-hit";
    routeHit.textContent = "命中精品线路";
    resultFilter.appendChild(routeHit);
  }
  if (isProxy) {
    for (const optionData of [
      ["proxy-valid", "仅可用"],
      ["proxy-invalid", "仅无效"],
      ["proxy-skipped", "仅官方 IP"],
      ["proxy-untested", "仅异常 / 未检测"],
    ]) {
      const option = document.createElement("option");
      option.value = optionData[0];
      option.textContent = optionData[1];
      resultFilter.appendChild(option);
    }
  } else if (!isMihomo) {
    for (const optionData of [
      ["proxyip-valid", "ProxyIP 可用"],
      ["proxyip-invalid", "ProxyIP 无效"],
      ["proxyip-skipped", "ProxyIP 官方 IP"],
      ["proxyip-untested", "ProxyIP 异常 / 未检测"],
    ]) {
      const option = document.createElement("option");
      option.value = optionData[0];
      option.textContent = optionData[1];
      resultFilter.appendChild(option);
    }
  }
  resultFilter.value = Array.from(resultFilter.options).some(option => option.value === selectedFilter) ? selectedFilter : "all";
  byId<HTMLButtonElement>("checkCdnProxyIPButton").hidden = isProxy || isMihomo || !lastSummary || !lastSummary.results.some(item => !(item.cloudflareIPKnown && item.cloudflareOfficial) && item.proxyIPStatus !== "valid");
  renderResultTableHead();
  renderResultColumnSettings();
  setActionButtonLabel(byId<HTMLButtonElement>("copyResults"), isProxy ? "复制 IP" : isMihomo ? "复制 YAML" : "复制 TXT");
  byId<HTMLButtonElement>("copyMihomoEndpoints").hidden = !isMihomo;
  setActionButtonLabel(byId<HTMLButtonElement>("downloadTxt"), isProxy ? "TXT" : isMihomo ? "YAML" : "TXT");
  byId<HTMLButtonElement>("copySelectedResults").textContent = isMihomo ? "复制选中 YAML" : "复制选中";
  byId<HTMLElement>("workspaceGrid").dataset.taskMode = mode;
  renderCountryFilterMenu();
  updateResultActions();
}

function proxyCheckProviderLabel(provider: string): string {
  switch (provider.toLowerCase()) {
    case "local-go": return "本地 IPv4/IPv6 探针";
    case "local-cdn-trace": return "本地 Cloudflare Trace";
    case "local-cdn-scan": return "复用 CDN 扫描";
    case "wasmer": return "内置 Wasmer OTC API";
    case "cloudflarebestip": return "自建 CloudflareBestIP Worker";
    case "toicf": return "ToiCF Worker";
    case "otc": return "自定义旧版 OTC API";
    case "otc-api": return "OTC 共享 API";
    default: return "自动识别 API";
  }
}

function detectProxyCheckProvider(endpoint: URL | null): string {
  if (!endpoint || endpoint.hostname.toLowerCase() === "proxyip.wasmer.app") return "内置 Wasmer OTC API";
  if (otcSharedAPIHosts.has(endpoint.hostname.toLowerCase())) return "OTC 共享 API";
  if (endpoint.pathname.replace(/\/+$/, "").endsWith("/probe") || endpoint.searchParams.has("candidate") || endpoint.searchParams.has("candidates")) {
    return "ToiCF Worker（按接口路径识别）";
  }
  return `自动识别（${endpoint.hostname}）`;
}

type ProxyIPVerdict = { label: string; tone: "success" | "failed" | "unknown" };
function proxyIPVerdict(item: ProxyIPWorkerResult): ProxyIPVerdict {
  if (item.skipped) return { label: "官方 IP", tone: "unknown" };
  if (item.runtime_error) return { label: "异常", tone: "unknown" };
  if (!item.success) return { label: "无效", tone: "failed" };
  return { label: "可用", tone: "success" };
}

function proxyIPStatusPill(item: ProxyIPWorkerResult): HTMLElement {
  const verdict = proxyIPVerdict(item);
  const pill = document.createElement("span");
  const state = item.skipped ? "skipped" : item.runtime_error ? "error" : item.success ? "valid" : "invalid";
  pill.className = `proxyip-status-pill ${state}`;
  pill.textContent = verdict.label;
  pill.title = item.runtime_error || item.skip_reason || item.message || verdict.label;
  return pill;
}

function compactProxyIPMessage(message: string): string {
  const full = (message || "").trim();
  if (!full) return "";
  // Keep the card footer concise for this common upstream verdict. The full
  // explanation remains available in the footer title tooltip.
  if (/检测到有效优选/.test(full)) {
    const summary = ["有效优选"];
    if (/官方边缘 IP/.test(full)) summary.push("官方边缘 IP");
    if (/(?:中国\s*)?TCP\s*直连可达/.test(full)) summary.push("TCP 可达");
    if (/反代未经目标验证|反代未经过目标验证|反代未验证/.test(full)) summary.push("反代未验证");
    return summary.join(" · ");
  }
  let compact = full;
  const sanMatch = compact.match(/(证书\s*SAN\/CN\s*[：:]\s*)([^)）;；\r\n]+)/i);
  if (sanMatch) {
    const names = Array.from(new Set(sanMatch[2].split(/[,，、;；\s]+/).map(value => value.trim()).filter(Boolean)));
    const preview = names.slice(0, 2).join("、");
    const summary = `${sanMatch[1]}${preview || "存在其他域名"}${names.length > 2 ? ` 等 ${names.length} 项` : ""}`;
    compact = compact.replace(sanMatch[0], summary);
  }
  const maxLength = 176;
  if (compact.length > maxLength) compact = `${compact.slice(0, maxLength - 1).replace(/\s+$/, "")}…`;
  return compact;
}

function renderProxyIPRow(item: ProxyIPWorkerResult, container: ParentNode) {
  const row = document.createElement("tr");
  attachResultRow(row, item);
  const officialKnown = item.cloudflare_ip_known === true;
  const verdict = proxyIPVerdict(item);
  const candidateValue = document.createElement("span");
  candidateValue.className = "result-endpoint-value proxyip-endpoint-value";
  const candidateText = document.createElement("span");
  candidateText.textContent = item.candidate || "—";
  candidateValue.append(cloudflareStatusBadge(
    officialKnown, item.cloudflare_official === true,
    item.cloudflare_cdn_checked === true, item.cloudflare_cdn_ok === true, item.cloudflare_cdn_colo || "",
    "preferred", hasLocalPreferredIPEvidence(item),
  ), candidateText);
  appendModeCell(row, "candidate", candidateValue, item.candidate || "");
  appendModeCell(row, "status", proxyIPStatusPill(item), item.runtime_error || item.skip_reason || item.message || verdict.label);
  appendModeCell(row, "family", item.candidate_ip_family || ipFamilyLabel(item.candidate));
  appendModeCell(row, "candidateNetworkType", networkTypeTableValue(item.candidate_network_type), item.candidate_network_type || "中转 IP 网络类型来自 IP 情报分类；未获取时不推断");
  const relayNetwork = [item.candidate_org, item.candidate_asn ? (/^as/i.test(item.candidate_asn) ? item.candidate_asn.toUpperCase() : `AS${item.candidate_asn}`) : ""].filter(Boolean).join(" · ");
  appendModeCell(row, "candidateOrg", relayNetwork || "未获取", relayNetwork || "中转地址的 IP 情报未获取；不影响有效性判定");
  appendModeCell(row, "stack", ({ dual_stack: "双栈", ipv4_only: "仅 IPv4", ipv6_only: "仅 IPv6" } as Record<string, string>)[item.inferred_stack || ""] || "未知");
  appendModeCell(row, "ipv4", workerExitByFamily(item, "IPv4"));
  appendModeCell(row, "ipv6", workerExitByFamily(item, "IPv6"));
  const exits = workerExitRecords(item);
  const exitLocations = exits.map(exit => [exit.country, exit.region, exit.city].filter(Boolean).join(" / ")).filter(Boolean);
  const locationValue = Array.from(new Set(exitLocations)).join("; ") || "未获取";
  appendModeCell(row, "location", locationValue, locationValue);
  const localProbeSource = item.probe_source === "local-cdn-trace" || item.probe_source === "local-cdn-scan" || item.probe_source === "local-go";
  const coloTooltip = item.probe_source === "local-cdn-scan"
    ? `复用前一轮 CDN 扫描的 Cloudflare 边缘连通结果；${item.colo || "该次扫描返回的 POP"} 来自本机网络，不是 Worker 执行机房。`
    : item.probe_source === "local-cdn-trace"
      ? `直接连接候选 IP，并以 speed.cloudflare.com 作为 TLS SNI / HTTP Host；${item.colo || "Trace"} 是候选返回的 Cloudflare POP，不是 Worker 执行机房。`
      : item.probe_source === "local-go"
      ? `直接连接候选 IP；${item.colo || "探针返回的 POP"} 是出口探针提供的信息，不代表 Worker 执行机房。`
      : item.colo ? `在线检测服务返回的机房（POP）：${item.colo}` : "在线检测服务未提供机房信息";
  appendModeCell(row, "colo", item.colo || (localProbeSource ? "本机网络" : "未获取"), coloTooltip);
  const companyValue = workerExitCompanySummary(item);
  appendModeCell(row, "company", companyValue, companyValue);
  const asnValue = workerExitASNDetails(item);
  appendModeCell(row, "asn", asnValue, asnValue);
  appendModeCell(row, "tcp", workerRTT(item.responseTime));
  const routeTTLCount = proxyIPPremiumRouteTTLCount(item);
  const routeText = premiumRouteCompactText(routeTTLCount, item.premium_route_verification, item.premium_route_segments, item.premium_route_status);
  const routeValue = document.createElement("span");
  routeValue.className = routeTTLCount >= 2 ? "premium-route-table-value is-strong" : routeTTLCount > 0 ? "premium-route-table-value" : "premium-route-table-value is-muted";
  routeValue.textContent = routeText;
  const routeDetails = (item.premium_route_segments || []).map(segment => `${segment.line || segment.asn} TTL ${segment.hopStart}${segment.hopEnd !== segment.hopStart ? `-${segment.hopEnd}` : ""} · ${premiumRoutePositionLabel(segment.position)} · ${premiumRouteVerificationLabel(segment.ripeStatus)}`).join("；");
  appendModeCell(row, "route", routeValue, routeDetails || routeText);
  appendRowCopyButton(row, resultKey(item));
  container.appendChild(row);
}

function renderProxyIPSummary(summary: ProxyIPTaskSummary) {
  setMetricOutcomeTone(summary.serviceError || (summary.total > (summary.skipped || 0) && summary.success === 0) ? "error" : summary.stopped || summary.runtimeErrors || summary.resolveErrors ? "warning" : "neutral");
  clearPendingResultRender();
  setResultSkeleton(false);
  lastProxyIPSummary = summary;
  setResultMode("proxyip", false);
  byId<HTMLElement>("metricTotal").textContent = summary.total.toLocaleString();
  byId<HTMLElement>("metricAlive").textContent = summary.success.toLocaleString();
  byId<HTMLElement>("metricQualified").textContent = (summary.results || []).filter(item => item.success && item.dual_stack).length.toLocaleString();
  setMetricDuration(summary.elapsedSeconds);
  byId<HTMLElement>("metricOutput").textContent = summary.serviceError || ((summary.runtimeErrors || summary.resolveErrors) ? `探测异常 ${summary.runtimeErrors || 0} · 解析失败 ${summary.resolveErrors || 0}` : summary.stopped ? "任务已停止" : "ProxyIP 检测完成");
  clearChildren(resultBody);
  clearChildren(resultCards);
  const items = sortedProxyIPResults(filteredProxyIPResults());
  const allResults = summary.results || [];
  const invalidCount = summary.invalid ?? allResults.filter(item => !item.success && !item.runtime_error && !item.skipped).length;
  const skippedCount = summary.skipped ?? allResults.filter(item => Boolean(item.skipped)).length;
  const untestedCount = allResults.filter(item => Boolean(item.runtime_error)).length + Math.max(0, summary.total - allResults.length);
  setResultCount(items.length === allResults.length
    ? `${items.length} 条结果`
    : `${items.length}/${allResults.length} 条结果`);
  if (!items.length) {
    const emptyText = summary.serviceError || (resultFilter.value === "proxy-valid" && summary.success === 0
      ? `未发现可用 ProxyIP。候选 ${summary.total} 个 · 无效 ${invalidCount} 个 · 官方 IP ${skippedCount} 个 · 异常/未检测 ${untestedCount} 个；可切换筛选查看详情。`
      : summary.total === 0 ? "检测服务未解析出候选；检查输入和 DNS 接口。" : "当前筛选条件下没有可显示的结果。");
    renderEmptyResultState(emptyText, "proxyip");
  } else {
    startVirtualResultRender(
      items,
      resultView,
      visibleResultColumnCount("proxyip"),
      resultView === "cards" ? renderProxyIPCard : renderProxyIPRow,
    );
  }
  if (summary.serviceError) addLog(`检测服务错误：${summary.serviceError}`);
  if (summary.provider) {
    const providerBaseLabel = proxyCheckProviderLabel(summary.provider);
    const providerLabel = (summary.localChecked || 0) > 0
      ? (summary.workerFallback || 0) > 0
        ? `本地两阶段优先 · 在线 API 兜底（${providerBaseLabel}）`
        : (summary.localChecked || 0) > (summary.localSuccess || 0)
          ? "本地两阶段检测（未确认项保留异常）"
          : "本地两阶段检测"
      : (summary.workerFallback || 0) > 0
        ? `在线 API 检测（${providerBaseLabel}；本地未执行或未解析出候选）`
        : providerBaseLabel;
    const hasLocalUnconfirmed = (summary.localChecked || 0) > (summary.localSuccess || 0) || untestedCount > 0;
    const fallbackHint = (summary.workerFallback || 0) > 0
      ? "本地未确认的候选已交给所选在线 API 兜底。"
      : hasLocalUnconfirmed
        ? "未确认项保留为异常，不会直接判为无效；当前未执行在线 API 兜底。"
        : "候选已由本地探测确认，无需在线 API。";
    byId<HTMLElement>("resultHint").textContent = `${providerLabel}：首先通过 Cloudflare Trace；未确认的候选再使用本地 IPv4/IPv6 出口探针。${fallbackHint}出口 IP 来自成功探针的实际响应。线路信息显示在各条可用结果中。`;
    const summaryStatus = summary.serviceError || (summary.stopped ? "任务已停止" : `可用 ${summary.success} · 无效 ${invalidCount} · 跳过 ${skippedCount} · 异常/未检测 ${untestedCount}`);
    byId<HTMLElement>("metricOutput").textContent = `${providerLabel} · ${summaryStatus}`;
  }
  updateResultActions();
  scheduleResponsiveColumnVisibility();
}

function proxyIPCSV(items: ProxyIPWorkerResult[]): string {
  const rows: (string | number | boolean)[][] = [["中转地址", "ProxyIP 状态", "探测方式", "中转 IP 版本", "中转网络类型", "Cloudflare 官方 CDN 网段", "中转网络 / ASN", "出口能力", "出口 IPv4", "出口 IPv6", "出口网络", "出口 ASN", "出口位置", "探测机房（CF POP）", "中转 TCP 建连均值", "线路等级", "线路证据", "命中 TTL 数", "响应 IP 数", "RIPE 吻合 TTL 数", "RIPE 复核", "线路位置（估算）", "分阶段耗时", "说明"]];
  for (const item of items) {
    const known = item.cloudflare_ip_known === true;
    const status = item.skipped ? "跳过（官方 IP）" : item.runtime_error ? "异常 / 未检测" : item.success ? "可用" : "无效";
    const exits = workerExitRecords(item);
    const probeSource = item.probe_source === "local-cdn-scan" ? "复用 CDN 扫描" : item.probe_source === "local-cdn-trace" ? "本地 Cloudflare Trace" : item.probe_source === "local-go" ? "本地 IPv4/IPv6 探针" : item.probe_source === "online-api-fallback" ? "在线 API 兜底" : item.skipped ? "官方 IP 跳过" : item.runtime_error ? "未确认" : "在线 API";
    rows.push([item.candidate, status, probeSource, item.candidate_ip_family || ipFamilyLabel(item.candidate), item.candidate_network_type || "未获取", known ? item.cloudflare_official ? "官方网段" : "非官方网段" : "未知", [item.candidate_org || "", item.candidate_asn ? (/^as/i.test(item.candidate_asn) ? item.candidate_asn.toUpperCase() : `AS${item.candidate_asn}`) : ""].filter(Boolean).join(" · "), item.inferred_stack || "", workerExitByFamily(item, "IPv4"), workerExitByFamily(item, "IPv6"), workerExitCompanySummary(item), workerExitASNDetails(item), exits.map(exit => [exit.country, exit.region, exit.city].filter(Boolean).join(" / ")).filter(Boolean).join("; "), item.colo || (item.probe_source === "local-go" ? "本机网络（无 Worker POP）" : ""), workerRTT(item.responseTime), item.premium_route_evidence_level === "multi_hop" ? "多跳" : item.premium_route_evidence_level === "single_hop" ? "单跳线索" : "", (item.premium_route_segments || []).map(segment => `${segment.line || segment.asn} TTL${segment.hopStart}${segment.hopEnd !== segment.hopStart ? `-${segment.hopEnd}` : ""} ${premiumRoutePositionLabel(segment.position)} ${premiumRouteVerificationLabel(segment.ripeStatus)}`).join(" | "), proxyIPPremiumRouteTTLCount(item), item.premium_route_matched_responders || 0, item.premium_route_ripe_confirmed_ttls || 0, premiumRouteVerificationLabel(item.premium_route_verification), premiumRoutePositionLabel(item.premium_route_position), workerStageSummary(item), item.skip_reason || item.runtime_error || item.message || ""]);
  }
  return "\uFEFF" + rows.map(row => row.map(csvCell).join(",")).join("\r\n");
}

function renderCDNRow(item: ScanResult, columns: CDNColumnSpec[], container: ParentNode) {
  const row = document.createElement("tr");
  attachResultRow(row, item);
  const endpoint = formatEndpoint(item);
  const locationCompact = compactCDNLocation(item);
  const nativeLabel = item.ipNativeKnown ? (item.ipNative ? "原生" : "广播") : "未知";
  const speed = createSpeedValue(item);

  for (const column of columns) {
    switch (column.key) {
      case "endpoint": {
        const valEl = document.createElement("span");
        valEl.className = "result-endpoint-value";
        const address = document.createElement("span");
        address.textContent = endpoint;
        valEl.append(cloudflareIPBadge(item), address);
        const ownership = !item.cloudflareIPKnown ? t("边缘 IP 归属未知") : item.cloudflareOfficial ? t("Cloudflare 官方边缘 IP") : t("非官方 IP");
        appendCDNCell(row, "endpoint", valEl, `${endpoint} · ${ownership}`);
        break;
      }
      case "proxyip": appendCDNCell(row, "proxyip", proxyIPStatusLabel(item), proxyIPStatusDescription(item)); break;
      case "location": {
        const locationValue = document.createElement("span");
        locationValue.className = "result-location-value";
        locationValue.textContent = locationCompact;
        const fullLocation = [locationCompact, item.region].filter(Boolean).join(" · ");
        appendCDNCell(row, "location", locationValue, fullLocation || "地区信息未获取");
        break;
      }
      case "type": appendCDNCell(row, "type", networkTypeTableValue(item.ispType, "未知"), item.ispType || item.ispSource ? t("网络信息已补充") : t("网络类型未查询")); break;
      case "native": appendCDNCell(row, "native", nativeLabel, item.ipNativeKnown
        ? t(item.ipNative ? "IP 位置与 ASN 国家一致" : "IP 位置与 ASN 国家不一致")
        : t("缺少 IP 位置或 ASN 国家信息")); break;
      case "tcp": appendCDNCell(row, "tcp", `${item.tcpLatencyMs} ms`); break;
      case "http": appendCDNCell(row, "http", `${item.latencyMs} ms`); break;
      case "speed": appendCDNCell(row, "speed", speed); break;
      case "status": {
        const cell = appendCDNCell(row, "status", item.qualified ? "达标" : "可用");
        if (cell) cell.className = item.qualified ? "status-success" : "status-neutral";
        break;
      }
      case "tls": appendCDNCell(row, "tls", item.tls ? "TLS" : "NoTLS"); break;
      case "company": appendCDNCell(row, "company", item.ispOrg || "—", item.ispOrg || "Company 未查询"); break;
      case "asn": appendCDNCell(row, "asn", compactASNLineText(item.ispAsn, item.ispLine), compactASNLineText(item.ispAsn, item.ispLine) === "—" ? "ASN 未查询" : compactASNLineText(item.ispAsn, item.ispLine)); break;
      case "route": {
        const ttlCount = premiumRouteMatchedTTLCount(item);
        const routeText = premiumRouteCompactText(ttlCount, item.premiumRouteVerification, item.premiumRouteSegments, item.premiumRouteStatus);
        const routeClass = ttlCount >= 2 ? "premium-route-table-value is-strong" : ttlCount > 0 ? "premium-route-table-value" : "premium-route-table-value is-muted";
        const routeValue = document.createElement("span");
        routeValue.className = routeClass;
        routeValue.textContent = routeText;
        const details = (item.premiumRouteSegments || []).map(segment => `${segment.line || segment.asn} TTL ${segment.hopStart}${segment.hopEnd !== segment.hopStart ? `-${segment.hopEnd}` : ""} · ${premiumRoutePositionLabel(segment.position)} · ${premiumRouteVerificationLabel(segment.ripeStatus)}`).join("；");
        appendCDNCell(row, "route", routeValue, details || item.premiumRouteError || routeText);
        break;
      }
    }
  }
  appendRowCopyButton(row, resultKey(item));
  container.appendChild(row);
}

function setMetricOutcomeTone(tone: "neutral" | "warning" | "error") {
  const metricCard = byId<HTMLElement>("metricTime").closest<HTMLElement>(".metric-card");
  if (!metricCard) return;
  metricCard.classList.toggle("is-warning", tone === "warning");
  metricCard.classList.toggle("is-error", tone === "error");
}

function renderSummary(summary: ScanSummary) {
  const resultHint = byId<HTMLElement>("resultHint");
  resultHint.textContent = "TXT：IP:端口#名称 · 显示机房、网络类型、速度和延迟；线路信息显示在各条可用结果中";
  resultHint.title = "连接检测通过后才执行逐跳线路检测；线路卡片展示本次观测到的目标网络区段。";
  setMetricOutcomeTone(summary.stopped ? "warning" : summary.total > 0 && summary.alive === 0 ? "error" : "neutral");
  clearPendingResultRender();
  setResultSkeleton(false);
  const proxyCheckButton = byId<HTMLButtonElement>("checkCdnProxyIPButton");
  proxyCheckButton.hidden = taskMode !== "cdn" || !summary.results.some(item => !(item.cloudflareIPKnown && item.cloudflareOfficial) && item.proxyIPStatus !== "valid");
  proxyCheckButton.disabled = running;
  if (!running) setCDNProxyIPButtonState(summary.results.some(item => item.proxyIPStatus) ? "recheck" : "check");
  renderCountryFilterMenu();
  const speedNotRun = summary.alive > 0 && summary.results.length > 0 && !summary.results.some(item => item.speedTested);
  const requestLimit = lastScanRequestNum > 0 ? lastScanRequestNum : Number(value("requestNum"));
  const downloadAll = lastScanRequestNum > 0 ? lastScanDownloadTestAll : checked("downloadTestAll");
  const reachedLimit = !summary.stopped && !speedNotRun && !downloadAll && requestLimit > 0 && summary.qualified >= requestLimit;
  const limitBadge = byId<HTMLElement>("metricQualifiedLimit");
  limitBadge.hidden = !reachedLimit;
  limitBadge.title = reachedLimit ? `已达到达标目标（${requestLimit} 个），测速提前结束` : "";
  byId<HTMLElement>("metricTotal").textContent = summary.total.toLocaleString();
  byId<HTMLElement>("metricAlive").textContent = summary.alive.toLocaleString();
  byId<HTMLElement>("metricQualifiedLabel").textContent = speedNotRun ? "测速状态" : "达标";
  byId<HTMLElement>("metricQualifiedHint").textContent = speedNotRun
    ? "下载测速未执行，仅完成连通性检测"
    : reachedLimit
      ? `已达达标目标（${requestLimit}）`
      : "达到速度阈值";
  byId<HTMLElement>("metricQualified").textContent = speedNotRun ? "未测速" : summary.qualified.toLocaleString();
  setMetricDuration(summary.elapsedSeconds);
  byId<HTMLElement>("metricOutput").textContent = summary.outputFile || "请使用下方下载按钮导出结果";
  clearChildren(resultBody);
  clearChildren(resultCards);
  const columns = visibleCDNColumns();
  const items = sortedResults(filteredResults());
  const proxyIPFilterLabels: Record<string, string> = {
    "proxyip-valid": "ProxyIP 可用",
    "proxyip-invalid": "ProxyIP 无效",
    "proxyip-skipped": "官方 IP（已跳过）",
    "proxyip-untested": "ProxyIP 异常 / 未检测",
  };
  const cdnFacetCount = selectedResultFacetCount("cdn");
  setResultCount(cdnFacetCount > 0
    ? `${items.length} / ${summary.results.length} 条筛选结果`
    : resultFilter.value === "qualified"
      ? speedNotRun ? `${items.length} 条测速达标结果（本次未测速）` : `${items.length} 条达标 / ${summary.results.length} 条可用`
      : proxyIPFilterLabels[resultFilter.value]
        ? `${items.length} 条${proxyIPFilterLabels[resultFilter.value]} / ${summary.results.length} 条结果`
        : `${items.length} 条可用`);
  if (!items.length) {
    const emptyMsg = cdnFacetCount > 0 ? "没有符合当前多维筛选条件的结果；可以清除部分筛选条件。" : resultFilter.value.startsWith("proxyip-") ? "没有符合当前 ProxyIP 状态的结果。" : summary.alive === 0 ? "没有发现可用节点" : resultFilter.value === "qualified" ? speedNotRun ? "本次已关闭下载测速，没有进行优选达标判定；切换到「可用」查看连通性结果。" : "没有达到速度阈值的节点；切换到「可用」可查看完整结果。" : "没有可展示的检测结果";
    renderEmptyResultState(emptyMsg, "cdn");
    updateResultActions();
    return;
  }
  startVirtualResultRender(
    items,
    resultView,
    columns.length,
    resultView === "cards" ? renderCDNCard : (item, container) => renderCDNRow(item, columns, container),
  );
  updateResultActions();
  scheduleResponsiveColumnVisibility();
}

function appendRowCopyButton(row: HTMLTableRowElement, key: string) {
  const cell = row.cells.item(0);
  if (!cell) return;
  cell.classList.add("result-action-anchor");
  const button = document.createElement("button");
  button.type = "button";
  button.className = "result-row-copy";
  button.dataset.copyResult = key;
  button.setAttribute("aria-label", taskMode === "mihomo" ? "复制完整 Mihomo 节点 YAML" : "复制此节点");
  button.title = taskMode === "mihomo" ? "复制完整 Mihomo 节点 YAML" : "复制节点";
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
    return mihomoNodeConfigText(item);
  }
  return "";
}

async function copySingleResult(key: string, button?: HTMLButtonElement) {
  const content = itemCopyText(key);
  if (!content) {
    if (taskMode === "mihomo") addToast("该节点未生成可导出的 YAML 配置", "warning");
    return;
  }
  const copied = await copyText(content);
  if (!copied) { addToast("复制失败", "warning"); return; }
  addToast(taskMode === "mihomo" ? "已复制完整 Mihomo 节点 YAML" : "已复制节点", "success");
  if (button) {
    button.classList.add("copied");
    button.setAttribute("aria-label", "已复制");
    button.title = "已复制";
    setTimeout(() => {
      button.classList.remove("copied");
      button.setAttribute("aria-label", taskMode === "mihomo" ? "复制完整 Mihomo 节点 YAML" : "复制此节点");
      button.title = taskMode === "mihomo" ? "复制完整 Mihomo 节点 YAML" : "复制此节点";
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
  const rows: (string | number | boolean)[][] = [[
    "节点", "检测模式", "协议", "当前 Server", "端口", "Server 候选", "Server 网络类型", "ProxyIP", "ProxyIP 国家代码", "ProxyIP 网络类型",
    "节点测活", "Cloudflare CDN", "CF出口IP网段", "ProxyIP出口对照", "测活结果", "Google 策略地区",
    "非Cloudflare出口IP", "非Cloudflare出口国家", "非Cloudflare出口国家代码", "非Cloudflare出口网络类型", "非Cloudflare出口ASN", "非Cloudflare出口网络组织", "非Cloudflare出口情报来源", "非CF IP回显服务",
    "Cloudflare观察IP", "Cloudflare国家", "Cloudflare国家代码", "Cloudflare POP", "Cloudflare网络类型", "Cloudflare ASN", "Cloudflare网络组织", "Cloudflare情报来源",
    "ChatGPT首页", "OpenAI Web地区检测", "OpenAI Cookie地区标记", "OpenAI 客户端地区信号", "OpenAI客户端综合判断", "ChatGPT登录态", "OpenAI API端点", "YouTube地区 / Premium", "Netflix", "Netflix地区", "Disney+支持地区", "Disney+地区", "Disney+检测阶段", "Disney+服务端判定依据", "Gemini地区 / 功能", "TikTok地区", "X 首页", "Muse AI", "Server 下载测速状态", "Server 速度MB/s", "测活延迟ms", "当前模式检测目标通过", "错误 / 说明"
  ]];
  for (const item of items) rows.push([
    item.name,
    item.baseline ? "原节点基准" : item.proxyIP && item.serverOverride ? "ProxyIP 注入 · Server 兜底" : item.serverOverride ? "Server 替换" : item.proxyIP ? "ProxyIP 注入" : "原订阅节点",
    item.protocol, item.server, item.port, item.serverCandidate || "", item.serverNetworkType || "", item.proxyIP || "", item.proxyIPCountryCode || "", item.proxyIPNetworkType || "",
    mihomoTransportTitle(item), mihomoCheckText(item, "cloudflare", item.cloudflare ? "Trace 成功" : "未通过"),
    !item.cfExitIPKnown ? "未知" : item.cfExitIPOfficial ? "Cloudflare 官方 CDN 网段" : "非 Cloudflare 官方网段",
    item.proxyIPExitComparison === "changed" ? "与原节点出口不同" : item.proxyIPExitComparison === "same" ? "与原节点出口相同（仅作对照）" : "无基准",
    mihomoCheckText(item, "google", item.google ? "测活通过" : "未检测"), mihomoCheckText(item, "google_country", item.googleCountry || "无法判定"),
    item.nonCFExitIP || "", item.nonCFExitCountry || "", item.nonCFExitCountryCode || "", item.nonCFExitNetworkType || "", item.nonCFExitASN || "", item.nonCFExitOrg || "", item.nonCFExitIPInfoSource || "", item.nonCFExitProbeSource || "",
    item.cfExitIP || "", item.cfExitCountry || item.cfLocation || "", item.cfExitCountryCode || "", item.cfColo || "", item.cfExitNetworkType || "", item.cfExitASN || "", item.cfExitOrg || "", item.cfExitIPInfoSource || "",
    mihomoCheckText(item, "chatgpt", item.chatGPT ? "首页 HTTP 可访问" : "未通过"),
    mihomoCheckText(item, "openai_web", item.openAIWeb ? "至少一项地区检测通过" : "未检测"),
    mihomoCheckText(item, "openai_cookies"),
    mihomoCheckText(item, "openai_ios"),
    mihomoCheckText(item, "openai_client", item.openAIClient ? "两项均通过" : "未确认客户端可用"),
    mihomoCheckText(item, "chatgpt_session", item.chatGPTSession ? "已登录" : "未检测到登录态"),
    mihomoCheckText(item, "openai_api", item.openAIAPI ? "服务端响应（未验证 Key）" : "未通过"),
    mihomoCheckText(item, "youtube", item.youtube || "未检测"),
    mihomoCheckText(item, "netflix", item.netflix ? (item.netflixRegion ? `${item.netflixRegion} · 标题可访问` : "标题可访问") : (item.netflixStatus ? `HTTP ${item.netflixStatus}` : "未检测")), item.netflixRegion || "",
    mihomoCheckText(item, "disney", item.disneyKnown ? (item.disney ? "地区支持" : item.disneyBanned ? "IP 被拒绝" : item.disneySoon ? "即将开放" : "地区不支持") : "无法判定"), item.disneyRegion || "", item.disneyStage || "", item.disneyReason || "",
    mihomoCheckText(item, "gemini", item.gemini || "未检测"), mihomoCheckText(item, "tiktok", item.tiktok || "未检测"), mihomoCheckText(item, "x", item.x ? "首页可访问" : "未检测"), mihomoCheckText(item, "muse", item.muse || "未检测"),
    mihomoSpeedPresentation(item).status, item.speedMBps || "", item.latencyMs, item.success, item.error || "",
  ]);
  return "\uFEFF" + rows.map(row => row.map(csvCell).join(",")).join("\r\n");
}

async function copyText(text: string): Promise<boolean> {
  if (!text) return false;
  try {
    const androidBridge = (window as unknown as { wails?: { copyToClipboard?: (val: string) => boolean } }).wails;
    if (androidBridge && typeof androidBridge.copyToClipboard === "function") {
      if (androidBridge.copyToClipboard(text)) return true;
    }
  } catch { /* fallback */ }

  try {
    if (navigator.clipboard && typeof navigator.clipboard.writeText === "function") {
      await navigator.clipboard.writeText(text);
      return true;
    }
  } catch { /* fallback */ }

  try {
    if (await ScanService.CopyToClipboard(text)) return true;
  } catch { /* fallback */ }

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
    return document.execCommand("copy");
  } catch {
    return false;
  } finally {
    if (textarea && textarea.parentNode) textarea.parentNode.removeChild(textarea);
  }
}

async function readTextFromClipboard(): Promise<string | null> {
  try {
    const androidBridge = (window as unknown as { wails?: { getClipboardText?: () => string } }).wails;
    if (androidBridge && typeof androidBridge.getClipboardText === "function") {
      const value = androidBridge.getClipboardText();
      if (typeof value === "string" && value.length > 0) return value;
    }
  } catch { /* fall through to the browser clipboard API */ }

  try {
    if (navigator.clipboard && typeof navigator.clipboard.readText === "function") {
      return await navigator.clipboard.readText();
    }
  } catch { /* older WebViews may deny clipboard reads */ }
  return null;
}

type CustomSourceEditorSelection = { start: number; end: number };
const customSourceEditorSelections = new WeakMap<HTMLButtonElement, CustomSourceEditorSelection>();

function captureCustomSourceEditorSelection(button: HTMLButtonElement): void {
  const targetID = button.dataset.customSourceEditorTarget || "";
  if (targetID !== "directIP" && targetID !== "customSourceURLInput" && targetID !== "customSourceFilePathInput") return;
  const editor = byId<HTMLTextAreaElement>(targetID);
  customSourceEditorSelections.set(button, { start: editor.selectionStart, end: editor.selectionEnd });
}

customSourceDialog.querySelectorAll<HTMLButtonElement>("[data-custom-source-editor-action]").forEach(button => {
  // Capture before mobile WebViews move focus away from the textarea.
  button.addEventListener("pointerdown", () => captureCustomSourceEditorSelection(button));
  button.addEventListener("touchstart", () => captureCustomSourceEditorSelection(button), { passive: true });
  button.addEventListener("mousedown", event => {
    captureCustomSourceEditorSelection(button);
    event.preventDefault();
  });
});

customSourceDialog.addEventListener("click", event => {
  const button = (event.target as HTMLElement | null)?.closest<HTMLButtonElement>("[data-custom-source-editor-action]");
  if (!button) return;
  event.preventDefault();
  event.stopPropagation();

  const targetID = button.dataset.customSourceEditorTarget || "";
  const editor = targetID === "directIP" || targetID === "customSourceURLInput" || targetID === "customSourceFilePathInput"
    ? byId<HTMLTextAreaElement>(targetID)
    : null;
  if (!editor) return;

  const savedSelection = customSourceEditorSelections.get(button);
  const selectionStart = savedSelection?.start ?? editor.selectionStart;
  const selectionEnd = savedSelection?.end ?? editor.selectionEnd;
  const action = button.dataset.customSourceEditorAction;
  if (action === "select-all") {
    editor.focus();
    editor.setSelectionRange(0, editor.value.length);
    return;
  }
  if (action === "copy") {
    const selectedText = editor.value.slice(selectionStart, selectionEnd);
    const text = selectedText || editor.value;
    void copyText(text).then(copied => {
      addToast(copied ? "文本已复制。" : "复制失败。", copied ? "success" : "warning");
    });
    return;
  }
  if (action === "clear") {
    editor.value = "";
    editor.focus();
    editor.setSelectionRange(0, 0);
    editor.dispatchEvent(new Event("input", { bubbles: true }));
    return;
  }
  if (action === "paste") {
    const session = customSourceDialogSession;
    editor.focus();
    editor.setSelectionRange(selectionStart, selectionEnd);
    void readTextFromClipboard().then(text => {
      if (session !== customSourceDialogSession || customSourceDialog.hidden) return;
      if (text === null) {
        addToast("无法读取剪贴板，请检查系统剪贴板权限。", "warning");
        return;
      }
      if (!text) {
        addToast("剪贴板中没有可粘贴的文本。", "warning");
        return;
      }
      editor.setRangeText(text, selectionStart, selectionEnd, "end");
      editor.dispatchEvent(new Event("input", { bubbles: true }));
    });
  }
});

function mihomoCandidatePasses(item: MihomoResult): boolean {
  if (item.baseline || !mihomoLivenessPassed(item)) return false;
  return mihomoLivenessPassed(item);
}

function mihomoServerEndpoint(item: MihomoResult): string {
  const host = item.server.indexOf(":") >= 0 && item.server.indexOf("[") !== 0 ? `[${item.server}]` : item.server;
  return host && item.port ? `${host}:${item.port}` : host;
}

function mihomoCandidateText(item: MihomoResult): string {
  return item.proxyIP || mihomoServerEndpoint(item);
}

function mihomoNodeConfigText(item: MihomoResult): string {
  return item.proxyConfigYAML || "";
}

function mihomoNodeConfigsYaml(items: MihomoResult[]): string {
  const sections = items.map(mihomoNodeConfigText).filter(Boolean).map(section => section.replace(/^proxies:\r?\n/, ""));
  return sections.length ? `proxies:\n${sections.join("")}` : "";
}

async function copyMihomoEndpoints() {
  const items = filteredMihomoResults().filter(mihomoCandidatePasses);
  const content = items.map(mihomoCandidateText).filter(Boolean).join("\n");
  if (!content) {
    addToast("没有可复制的候选入口地址", "warning");
    return;
  }
  if (await copyText(content)) addToast(`已复制 ${items.length} 个入口地址（仅 IP:端口）`, "success");
  else addToast("复制入口地址失败", "warning");
}

async function copyMihomoURIs(items: MihomoResult[], label = "节点 URI") {
  // Keep URI export aligned with the exact same filtered result set as YAML,
  // endpoint and CSV export, even if a caller passes a stale selection array.
  const visibleKeys = new Set(filteredMihomoResults().map(resultKey));
  const visibleItems = items.filter(item => visibleKeys.has(resultKey(item)));
  const supported = visibleItems.map(item => (item.shareURI || "").trim()).filter(Boolean);
  if (!supported.length) {
    const message = `URI 复制失败：当前筛选后的 ${visibleItems.length} 个检测结果中，没有包含 shareURI 的节点。请检查后端任务构建及结果回传；详情见日志。`;
    addLog(message);
    addToast(message, "warning");
    return;
  }
  const content = supported.join("\n");
  if (await copyText(content)) {
    const message = `已复制 ${supported.length} 个 ${label}`;
    addLog(message);
    addToast(message, "success");
  } else {
    addLog(`复制 ${label} 失败：剪贴板写入不可用。`);
    addToast("复制 URI 失败", "warning");
  }
}

function selectedMihomoResults(): MihomoResult[] {
  const items = filteredMihomoResults();
  if (!selectedResultKeys.size) return items;
  const keys = new Set(selectedResultKeys);
  return items.filter(item => keys.has(resultKey(item)));
}

async function copyResults() {
  const selected = selectedResultKeys.size > 0;
  const cdnItems = sortedResults(filteredResults()).filter(item => !selected || selectedResultKeys.has(resultKey(item)));
  const proxyItems = filteredProxyIPResults().filter(item => item.success && (!selected || selectedResultKeys.has(resultKey(item))));
  const mihomoItems = filteredMihomoResults().filter(item => mihomoCandidatePasses(item) && (!selected || selectedResultKeys.has(resultKey(item))));
  const content = taskMode === "cdn"
    ? edgeTunnelText(cdnItems)
    : taskMode === "proxyip"
      ? proxyItems.map(item => item.candidate).join("\n")
      : mihomoNodeConfigsYaml(mihomoItems);
  if (!content) { addToast(taskMode === "mihomo" ? "没有可导出的完整节点 YAML" : "没有可复制的结果", "warning"); return; }
  const copied = await copyText(content);
  const button = byId<HTMLButtonElement>("copyResults");
  const original = getActionButtonLabel(button) || "复制 TXT";
  setActionButtonLabel(button, copied ? "已复制" : "失败");
  setTimeout(() => { setActionButtonLabel(button, original); }, 1400);
  if (copied) addToast(taskMode === "mihomo" ? `已复制 ${mihomoItems.length} 个${selected ? "选中" : "可用"}节点 YAML` : "已复制检测结果", "success");
  else addLog("复制检测结果失败：剪贴板写入不可用。");
}

async function downloadResults(kind: "txt" | "csv") {
  let saveFormat: string = kind;
  const suffix = resultFilter.value === "qualified" ? "qualified" : resultFilter.value === "alive" ? "alive" : "all";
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
    filename = kind === "txt" ? `CloudflareBestIP-Mihomo-${suffix}.yaml` : `CloudflareBestIP-Mihomo-${suffix}.csv`;
    if (kind === "txt") saveFormat = "yaml";
    content = kind === "txt" ? mihomoNodeConfigsYaml(items.filter(mihomoCandidatePasses)) : mihomoCSV(items);
  }
  try {
    const path = await ScanService.SaveResults(content, filename, saveFormat) as string;
    if (path) addLog(`检测结果已保存：${path}`);
  } catch (error) {
    addLog(`保存结果失败：${String(error)}`);
  }
}

function readOptions(): ScanOptions {
  return {
    inputFile: value("inputFile").trim(),
    inputFiles: taskMode === "cdn" && activeLibraryCategory !== "custom" && selectedLibraryIDs.length > 0 ? [...selectedLibraryIDs] : [],
    inputSources: taskMode === "cdn" && activeLibraryCategory === "custom" ? selectedCustomInputSources().map(item => item.source) : [],
    customSources: [...customInputSources], selectedCustomSourceIDs: [...selectedCustomSourceIDs], libraryCategory: activeLibraryCategory,
    directIP: value("directIP").trim(), manualIPSelected,
    sniDomain: value("sniDomain").trim(), httpHost: value("httpHost").trim(), probePath: value("probePath").trim(), tcpAttempts: Number(value("tcpAttempts")), speedTestRounds: Number(value("speedTestRounds")),
    port: firstSelectedDefaultPort(), defaultPorts: selectedDefaultPorts(), customHttpsPorts: [...selectedCustomHTTPSPorts], customHttpsPortStart: Number(value("customHttpsPortStart")) || 0, customHttpsPortEnd: Number(value("customHttpsPortEnd")) || 0, maxThreads: Number(value("maxThreads")),
    speedTestThreads: Number(value("speedTestThreads")), premiumRouteConcurrency: Number(value("premiumRouteConcurrency")), ipInfoConcurrency: Number(value("ipInfoConcurrency")), proxyIPLocalConcurrency: proxyIPLocalConcurrencyValue(), speedLimit: Number(value("speedLimit")),
    requestNum: Number(value("requestNum")), availableTargets: Math.max(0, Math.trunc(Number(value("availableTargets")) || 0)), enableTLS: checked("enableTLS"),
    tcpLimit: Number(value("tcpLimit")), httpLimit: Number(value("httpLimit")),
    lossLimit: Number(value("lossLimit")), speedTestURL: value("speedTestURL").trim(),
    multipleNum: Number(value("multipleNum")), countries: value("countries").trim(),
    excludedCountries: value("excludedCountries").trim(), cidrSamples: Number(value("cidrSamples")), maxCandidates: Number(value("maxCandidates")),
    downloadTestAll: checked("downloadTestAll"), downloadTestEnabled: checked("downloadTestEnabled"), autoProxyIPCheck: false, premiumRouteTraceEnabled: checked("premiumRouteTraceEnabled"),
    proxyIPPremiumRouteTraceEnabled: checked("proxyIPPremiumRouteTraceEnabled"), mihomoPremiumRouteTraceEnabled: checked("mihomoPremiumRouteTraceEnabled"),
    useIPv6: officialIPv6CIDRSelected() || checked("useIPv6"), ipInfoAPIKey: value("ipInfoAPIKey").trim(),
    ipInfoAPIKeyProxyCheck: value("ipInfoAPIKeyProxyCheck").trim(),
    ipInfoAPIKeyIPLocate: value("ipInfoAPIKeyIPLocate").trim(),
    ipInfoAPIKeyIPData: value("ipInfoAPIKeyIPData").trim(),
    mihomoMediaCheck: checked("mihomoMediaCheck"), mihomoSpeedTest: checked("mihomoSpeedTest"),
    mihomoSpeedTestURL: mihomoSpeedPreset.value === "random" ? "random" : (mihomoSpeedURLInput.value.trim() || defaultMihomoSpeedTestURL),
    mihomoSpeedConcurrency: Math.min(1000, Math.max(1, Math.trunc(Number(value("mihomoSpeedConcurrency")) || 2))),
    mihomoLivenessTimeoutMs: Math.min(15000, Math.max(1000, Math.trunc(Number(value("mihomoLivenessTimeoutMs")) || 6000))),
    mihomoSpeedTimeoutMs: Math.min(15000, Math.max(1000, Math.trunc(Number(value("mihomoSpeedTimeoutMs")) || 10000))),
    mihomoSpeedMaxBytesMB: Math.min(100, Math.max(1, Math.trunc(Number(value("mihomoSpeedMaxBytesMB")) || 20))),
    mihomoServerFallbackCandidates: byId<HTMLTextAreaElement>("mihomoServerFallbackCandidates").value,
    mihomoMode, mihomoConcurrency: Math.min(1000, Math.max(1, Math.trunc(Number(value("mihomoConcurrency")) || 100))),
  };
}

function librarySupportsMode(library: IPLibraryInfo, mode: string): boolean {
  return !library.modes?.length || library.modes.includes(mode);
}

function libraryDisplayCategory(library: IPLibraryInfo): CDNLibraryCategory {
  if (["official-cidr", "line-cidr", "line-cidr-bundle", "cidr-blind-scan-bundle"].includes(library.category)) return "cidr";
  if (["optimized-line", "optimized-line-bundle"].includes(library.category)) return "optimized";
  if (library.category === "tri-network-cdn") return "tri-network";
  return "community";
}

function isVisibleCDNLibrary(library: IPLibraryInfo): boolean {
  // The official CIDR action is a bounded IPv4 + IPv6 bundle. Large aggregate
  // bundles are intentionally hidden: users can select individual sources in
  // the active category and let the scan engine merge only those choices.
  return librarySupportsMode(library, "cdn")
    && !["vps-line-bundle", "carrier-cidr-bundle", "optimized-line-bundle"].includes(library.id);
}

function librarySearchText(library: IPLibraryInfo): string {
  const description = library.description.replace(/\bAS\d+\b/gi, "");
  // Keep ASN/technical aliases searchable without exposing them in the visible list.
  return [library.label, description, library.provider, library.region, ...(library.tags || [])]
    .filter(Boolean).join(" ").toLocaleLowerCase();
}

function libraryHasTag(library: IPLibraryInfo, tag: string): boolean {
  if (tag === "all") return true;
  const text = librarySearchText(library);
  const matchers: Record<string, RegExp> = {
    "IPv4": /ipv4/i,
    "IPv6": /ipv6/i,
    "盲扫": /cidr|盲扫/i,
    "移动": /移动|china mobile|cmin2|\bcmi\b/i,
    "电信": /电信|telecom|cn2/i,
    "联通": /联通|unicom|cuii|cug|9929|10099/i,
    "VPS 机房": /vps|dmit|搬瓦工|bandwagon|it7|机房/i,
    "综合扫描": /综合扫描|精品线路|扫描池|OTC 扫描/i,
    "三网": /三网|电信|联通|移动/i,
    "社区聚合": /社区|cmliu|svip|cleanip|lancelot|ipdb|otc/i,
    "地区列表": /日本|香港|新加坡|地区|区域/i,
    "OTC": /otc|danfeng/i,
    "社区来源": /社区|xgonce|cfnew|ipdb|byjoey/i,
    "三网优化": /运营商|运营商网段|精品线路|cmin2|cmi|cn2|9929|10099|58453|58807|4809|4134|4837|9808|移动|电信|联通/i,
    "三网优选": /运营商|运营商网段|精品线路|cmin2|cmi|cn2|9929|10099|58453|58807|4809|4134|4837|9808|移动|电信|联通/i,
    "精品线路出口": /出口 ASN|CMIN2|CMI|CN2|CUII|CUG|CTGNet|10099|9929|DMIT|Bandwagon|AS58807|AS58453|AS4809|AS10099|AS23764|AS906|AS25820/i,
    "运营商原生宽带": /运营商原生网络|运营商原生宽带|net_type=isp/i,
    "家宽/住宅候选": /家宽候选|住宅候选|residential/i,
    "商业专线": /商业专线|企业网络|net_type=business/i,
    "政务网络": /政务网络|公共网络|net_type=government/i,
    "教育科研": /高校教育|科研网络|net_type=education/i,
    "日本": /日本|\bjp\b/i,
    "香港": /香港|\bhk\b/i,
    "新加坡": /新加坡|\bsg\b/i,
  };
  const matcher = matchers[tag];
  return matcher ? matcher.test(text) : (library.tags || []).some(item => item.toLocaleLowerCase() === tag.toLocaleLowerCase());
}

const sparseOptimizedSourceIDs = new Set([
  "ip_TG-CMIN2.txt", "ip_TG-CMI.txt", "ip_TG-CN2.txt", "ip_TG-9929.txt", "ip_TG-10099.txt",
]);
const carrierCIDRSourceIDs = new Set([
  "ip_AS58807_CMIN2_CIDR.txt",
  "ip_AS58453_CMI_CIDR.txt",
  "ip_AS4809_CN2_CIDR.txt",
  "ip_AS9929_9929_CIDR.txt",
  "ip_AS10099_CUG_CIDR.txt",
  "ip_AS4812_CN2_CIDR.txt",
  "ip_AS4134_163_CIDR.txt",
  "ip_AS4837_Unicom169_CIDR.txt",
  "ip_AS9808_MobileBackbone_CIDR.txt",
  "ip_AS4538_CERNET_CIDR.txt",
  "ip_AS7497_CSTNET_CIDR.txt",
]);
const vpsCIDRSourceIDs = new Set([
  "ip_AS906_DMIT_CIDR.txt",
  "ip_AS25820_IT7_CIDR.txt",
  "ip_AS4229_Zenlayer_CIDR.txt",
  "ip_AS20473_Vultr_CIDR.txt",
  "ip_AS16276_OVH_CIDR.txt",
  "ip_AS24940_Hetzner_CIDR.txt",
  "ip_AS14061_DigitalOcean_CIDR.txt",
  "ip_AS63473_HostHatch_CIDR.txt",
]);
const preferredVPSCIDRSourceIDs = new Map([
  ["ip_AS906_DMIT_CIDR.txt", 0],
  ["ip_AS25820_IT7_CIDR.txt", 1],
  ["ip_AS4229_Zenlayer_CIDR.txt", 2],
  ["ip_AS20473_Vultr_CIDR.txt", 3],
  ["ip_AS16276_OVH_CIDR.txt", 4],
  ["ip_AS24940_Hetzner_CIDR.txt", 5],
  ["ip_AS14061_DigitalOcean_CIDR.txt", 6],
  ["ip_AS63473_HostHatch_CIDR.txt", 7],
]);

function isCarrierCIDRSource(library: IPLibraryInfo): boolean {
  return carrierCIDRSourceIDs.has(library.id);
}

function isVPSCIDRSource(library: IPLibraryInfo): boolean {
  return vpsCIDRSourceIDs.has(library.id);
}
const preferredOptimizedSourceIDs = new Map([
  ["ip_TG-DMIT-CF.txt", 0],
  ["ip_TG-Bandwagon-CF.txt", 1],
]);
const secondaryOptimizedSourceIDs = new Set([
  "ip_TG-CMIN2.txt", "ip_TG-CMI.txt", "ip_TG-CN2.txt", "ip_TG-9929.txt", "ip_TG-10099.txt",
]);

function isSecondaryCDNSource(library: IPLibraryInfo): boolean {
  return temporarilyUnavailableOptimizedSources.has(library.id) || secondaryOptimizedSourceIDs.has(library.id);
}

function cdnLibraryPriority(library: IPLibraryInfo): number {
  if (library.id === "cidr-blind-scan-bundle") return -30;
  if (library.category === "official-cidr") return -20;
  if (temporarilyUnavailableOptimizedSources.has(library.id)) return 100;
  if (library.category === "line-cidr" || library.category === "line-cidr-bundle") {
    return 10 + (preferredVPSCIDRSourceIDs.get(library.id) ?? 20);
  }
  if (library.category === "optimized-line") {
    const preferred = preferredOptimizedSourceIDs.get(library.id);
    if (preferred !== undefined) return preferred;
    if (secondaryOptimizedSourceIDs.has(library.id)) return 20;
    return 8; // Other VPS / upstream-provided optimized candidates.
  }
  if (library.category === "optimized-line-bundle") return 5;
  return 10;
}

function filteredCDNLibraries(): IPLibraryInfo[] {
  const query = librarySearchInput.value.trim().toLocaleLowerCase();
  return libraries.filter(isVisibleCDNLibrary)
    .filter(library => libraryDisplayCategory(library) === activeLibraryCategory)
    .filter(library => !query || librarySearchText(library).includes(query))
    .sort((a, b) => cdnLibraryPriority(a) - cdnLibraryPriority(b));
}

function libraryCategoryLabel(category: typeof activeLibraryCategory): string {
  const labels: Record<CDNLibraryCategory, string> = {
    cidr: "网段盲扫",
    optimized: "精品线路",
    "tri-network": "三网优选",
    community: "社区优选",
    custom: "自定义",
  };
  return labels[category];
}

function formatCustomInputHistorySourceLabel(source: CustomInputSource): string {
  const label = customInputSourceLabel(source);
  if (source.kind === "manual") return `自定义 - 手动 IP - ${label}`;
  if (source.kind === "file") return `自定义 - 文件 - ${label}`;
  return `自定义 - 订阅链接 - ${label}`;
}

function proxyIPHistorySourceLabel(fallbackLabel: string): string {
  const quickSourceNames: Record<string, string> = {
    "优选 IP": "CDN 优选结果",
    "上次 ProxyIP 结果": "上次 ProxyIP 结果",
  };
  const quickParts = fallbackLabel.split(" + ").map(item => item.trim()).filter(Boolean);
  if (quickParts.length && quickParts.every(item => quickSourceNames[item])) {
    return quickParts.map(item => `快捷来源 - ${quickSourceNames[item]}`).join("、");
  }

  if (activeProxyIPTag === "__custom__") {
    const selected = new Set(selectedProxyIPCustomSourceIDs);
    const labels = customInputSources
      .filter(source => selected.has(source.id))
      .map(formatCustomInputHistorySourceLabel);
    return labels.join("、") || (fallbackLabel && fallbackLabel !== "未选择来源" ? `自定义 - ${fallbackLabel}` : "来源未记录");
  }

  const categoryByTag: Record<string, string> = {
    "精品线路出口": "精品线路",
    "社区来源": "社区优选",
    "三网优选": "三网优选",
    "运营商原生宽带": "运营商原生宽带",
    "家宽/住宅候选": "家宽 / 住宅候选",
    "商业专线": "商业专线",
    "政务网络": "政务网络",
    "教育科研": "教育科研",
    "日本": "地区候选",
    "香港": "地区候选",
    "新加坡": "地区候选",
    "OTC": "社区优选",
  };
  const fallbackCategory = activeProxyIPTag === "all"
    ? "内置 IP 库"
    : categoryByTag[activeProxyIPTag] || activeProxyIPTag;
  const labels = selectedProxyIPLibraryIDs.map(id => {
    if (id === "default" || id === "all") return "内置候选 - 默认列表";
    if (id === "__scan_current__") return "快捷来源 - 上次 CDN 扫描结果";
    const library = libraries.find(item => item.id === id);
    let category = fallbackCategory;
    if (activeProxyIPTag === "all" && library) {
      if (libraryHasTag(library, "运营商原生宽带")) category = "运营商原生宽带";
      else if (libraryHasTag(library, "家宽/住宅候选")) category = "家宽 / 住宅候选";
      else if (libraryHasTag(library, "商业专线")) category = "商业专线";
      else if (libraryHasTag(library, "政务网络")) category = "政务网络";
      else if (libraryHasTag(library, "教育科研")) category = "教育科研";
      else if (library.category === "tri-network-cdn" || libraryHasTag(library, "三网优选")) category = "三网优选";
      else if (library.category === "optimized-line" || library.category === "optimized-line-bundle") category = "精品线路";
      else if (library.category === "community-cdn" || library.category === "proxyip-community") category = "社区优选";
    }
    return `${category} - ${proxyIPLibraryLabelForID(id)}`;
  });
  return labels.join("、") || (fallbackLabel && fallbackLabel !== "未选择来源" ? `${fallbackCategory} - ${fallbackLabel}` : "来源未记录");
}

function renderLibraryCategoryFilters() {
  const cdnLibraries = libraries.filter(isVisibleCDNLibrary);
  const options: Array<{ category: CDNLibraryCategory; label: string }> = [
    { category: "cidr", label: "网段盲扫" },
    { category: "optimized", label: "精品线路" },
    { category: "tri-network", label: "三网优选" },
    { category: "community", label: "社区优选" },
    { category: "custom", label: "自定义" },
  ];
  clearChildren(libraryCategoryFilters);
  for (const item of options) {
    const count = item.category === "custom"
      ? selectedCustomSourcePayload("cdn").count
      : cdnLibraries.filter(library => libraryDisplayCategory(library) === item.category).length;
    const button = document.createElement("button");
    button.type = "button";
    button.className = `source-category-chip source-category-chip-main${activeLibraryCategory === item.category ? " active" : ""}`;
    button.dataset.libraryCategory = item.category;
    button.textContent = item.label;
    button.setAttribute("aria-pressed", activeLibraryCategory === item.category ? "true" : "false");
    button.title = `${count} 个来源`;
    libraryCategoryFilters.appendChild(button);
  }
}

function renderTagFilterButtons(container: HTMLElement, items: IPLibraryInfo[], activeTag: string,
  choices: string[], dataKey: "libraryTag" | "proxyipTag", includeEmpty = false) {
  clearChildren(container);
  const allButton = document.createElement("button");
  allButton.type = "button";
  allButton.className = `source-category-chip${activeTag === "all" ? " active" : ""}`;
  allButton.dataset[dataKey] = "all";
  allButton.textContent = "全部";
  allButton.setAttribute("aria-pressed", activeTag === "all" ? "true" : "false");
  container.appendChild(allButton);
  for (const tag of choices) {
    const count = items.filter(item => libraryHasTag(item, tag)).length;
    if (!count && !includeEmpty) continue;
    const button = document.createElement("button");
    button.type = "button";
    button.className = `source-category-chip${activeTag === tag ? " active" : ""}`;
    button.dataset[dataKey] = tag;
    button.textContent = tag;
    button.title = `${count} 个来源`;
    button.setAttribute("aria-pressed", activeTag === tag ? "true" : "false");
    container.appendChild(button);
  }
}

function selectedLibraryLabel(id: string): string {
  if (id === "all") return "官方网段盲扫（IPv4 + IPv6）";
  if (id === "__local") return "选择来源";
  const canonicalLabels: Record<string, string> = {
    "ip_CFV4_CIDR.txt": "Cloudflare 官方 IPv4",
    "ip_CFV6_CIDR.txt": "Cloudflare 官方 IPv6",
  };
  const catalogLabel = libraries.find(item => item.id === id)?.label?.trim();
  if (canonicalLabels[id] && (!catalogLabel || catalogLabel === id)) return canonicalLabels[id];
  return catalogLabel || canonicalLabels[id] || id;
}

function setLibraryPickerSummary() {
  const isCustom = activeLibraryCategory === "custom";
  const selectedCount = isCustom ? selectedCustomSourcePayload("cdn").count : selectedLibraryIDs.length;
  const label = isCustom
    ? `已选择 ${selectedCount} 项`
    : isCategoryPresetSelected(activeLibraryCategory)
      ? `${libraryCategoryLabel(activeLibraryCategory)} · 全部（${selectedLibraryIDs.length}）`
      : selectedLibraryIDs.length === 1
        ? selectedLibraryLabel(selectedLibraryIDs[0])
        : "选择来源";
  libraryPickerLabel.textContent = label;
  libraryPickerTrigger.setAttribute("aria-label", `选择 IP 地址库来源：${label}`);
  updateScanPresetStatus();
}

function sourceProviderShortName(library: IPLibraryInfo): string {
  if (library.provider === "sinspired/tg-proxy-fetcher") return "OTC + DanFeng";
  if (library.provider === "Cloudflare") return "Cloudflare 官方";
  if (library.provider === "LancelotRar") return "Lancelot 社区";
  return library.provider || "社区数据源";
}

const carrierCIDRHints: Record<string, string> = {
  "ip_AS58807_CMIN2_CIDR.txt": "CMIN2 · AS58807",
  "ip_AS58453_CMI_CIDR.txt": "CMI · AS58453",
  "ip_AS4809_CN2_CIDR.txt": "CN2 · AS4809",
  "ip_AS9929_9929_CIDR.txt": "CUII · AS9929",
  "ip_AS10099_CUG_CIDR.txt": "CUG · AS10099",
  "ip_AS4812_CN2_CIDR.txt": "AS4812",
  "ip_AS4134_163_CIDR.txt": "AS4134 · 163 骨干",
  "ip_AS4837_Unicom169_CIDR.txt": "AS4837 · 169 骨干",
  "ip_AS9808_MobileBackbone_CIDR.txt": "AS9808 · 移动骨干",
  "ip_AS4538_CERNET_CIDR.txt": "CERNET · AS4538",
  "ip_AS7497_CSTNET_CIDR.txt": "CSTNET · AS7497",
};

const vpsCIDRHints: Record<string, string> = {
  "ip_AS906_DMIT_CIDR.txt": "DMIT · AS906",
  "ip_AS25820_IT7_CIDR.txt": "IT7 · AS25820",
  "ip_AS4229_Zenlayer_CIDR.txt": "Zenlayer · AS4229",
  "ip_AS20473_Vultr_CIDR.txt": "Vultr · AS20473",
  "ip_AS16276_OVH_CIDR.txt": "OVHcloud · AS16276",
  "ip_AS24940_Hetzner_CIDR.txt": "Hetzner · AS24940",
  "ip_AS14061_DigitalOcean_CIDR.txt": "DigitalOcean · AS14061",
  "ip_AS63473_HostHatch_CIDR.txt": "HostHatch · AS63473",
};

function libraryOptionHint(library: IPLibraryInfo): string {
  const availabilityHint = temporarilyUnavailableOptimizedSources.has(library.id)
    ? "本轮暂无预筛候选"
    : sparseOptimizedSourceIDs.has(library.id) ? "候选较少" : "";
  const annotate = (detail: string) => [detail, availabilityHint].filter(Boolean).join(" · ");
  const provider = sourceProviderShortName(library);
  if (library.id === "cidr-blind-scan-bundle") return "Cloudflare 官方 IPv4 + IPv6 网段";
  if (library.category === "line-cidr-bundle") return "运营商网段 · 选择具体网络";
  if (library.category === "optimized-line-bundle") return annotate("移动、电信、联通及云服务商 IP");
  if (library.category === "official-cidr") {
    return library.id === "ip_CFV4_CIDR.txt"
      ? "Cloudflare 官方 IPv4 网段"
      : "Cloudflare 官方 IPv6 网段";
  }
  if (library.category === "line-cidr") {
    if (isVPSCIDRSource(library)) return vpsCIDRHints[library.id] || `${library.provider || "VPS"} · ${library.label}网段`;
    return carrierCIDRHints[library.id] || `${library.provider || "运营商"} · ${library.label}地址段`;
  }
  if (library.format === "CIDR") return "该网络公布的 CIDR 网段";
  if (library.category === "optimized-line") {
    const routeHints: Record<string, string> = {
      "ip_TG-CMIN2.txt": "中国移动国际 · CMIN2 · AS58807 IP",
      "ip_TG-CMI.txt": "中国移动国际 · CMI · AS58453 IP",
      "ip_TG-CN2.txt": "中国电信 · CN2 · AS4809 IP",
      "ip_TG-9929.txt": "中国联通 · CUII · AS9929 IP",
      "ip_TG-10099.txt": "中国联通 · CUG · AS10099 IP",
      "ip_TG-DMIT-CF.txt": "DMIT · AS906 IP",
      "ip_TG-Bandwagon-CF.txt": "BandwagonHost / IT7 · AS25820 IP",
      "ip_TG-Aeza-CF.txt": "Aeza · AS210644 IP",
      "ip_TG-ByteVirt-CF.txt": "ByteVirt · AS212336 IP",
      "ip_TG-DigitalOcean-CF.txt": "DigitalOcean · AS14061 IP",
      "ip_TG-AWS-14618-CF.txt": "Amazon AWS · AS14618 IP",
      "ip_TG-AWS-16509-CF.txt": "Amazon AWS · AS16509 IP",
      "ip_TG-OVH-CF.txt": "OVH · AS16276 IP",
      "ip_TG-Hetzner-CF.txt": "Hetzner · AS24940 IP",
      "ip_TG-Vultr-CF.txt": "Vultr · AS20473 IP",
    };
    return annotate(routeHints[library.id] || library.description || `${provider} · IP 地址`);
  }
  if (library.category === "tri-network-cdn") return annotate(`${provider} · 三网测速样本`);
  if (library.id === "ip_TG-CFBest.txt") return annotate(`${provider} · TXT · 日常精选 IP:端口`);
  if (library.id === "ip_TG-Scan.txt") return annotate(`${provider} · TXT · 汇总扫描池`);
  const format = library.format || "IP 列表";
  return annotate(`${provider} · ${format} · 上游候选`);
}

function cidrFallbackForOptimizedSource(id: string): { id: string; label: string } | null {
  const single: Record<string, { id: string; label: string }> = {
    "ip_TG-CMIN2.txt": { id: "ip_AS58807_CMIN2_CIDR.txt", label: "CMIN2 网段" },
    "ip_TG-CMI.txt": { id: "ip_AS58453_CMI_CIDR.txt", label: "CMI 网段" },
    "ip_TG-CN2.txt": { id: "ip_AS4809_CN2_CIDR.txt", label: "CN2 网段" },
    "ip_TG-9929.txt": { id: "ip_AS9929_9929_CIDR.txt", label: "联通 9929 网段" },
    "ip_TG-10099.txt": { id: "ip_AS10099_CUG_CIDR.txt", label: "联通 10099 网段" },
    "ip_TG-DMIT-CF.txt": { id: "ip_AS906_DMIT_CIDR.txt", label: "DMIT 网段" },
    "ip_TG-Bandwagon-CF.txt": { id: "ip_AS25820_IT7_CIDR.txt", label: "搬瓦工相关网段" },
  };
  // Do not fall back to a giant merged carrier-CIDR pool. Each optimized
  // source has its own matching carrier prefix source above.
  return single[id] || null;
}

function persistLibrarySelectionByCategory(): void {
  try {
    window.localStorage.setItem(librarySelectionStorageKey, JSON.stringify(savedLibraryByCategory));
  } catch {
    // Category memory is a convenience; storage may be unavailable in private or restricted WebViews.
  }
}

function categoryPresetLibraryIDs(category: CDNLibraryCategory): string[] {
  if (!["optimized", "tri-network", "community"].includes(category)) return [];
  return libraries.filter(isVisibleCDNLibrary)
    .filter(library => libraryDisplayCategory(library) === category)
    .sort((a, b) => cdnLibraryPriority(a) - cdnLibraryPriority(b))
    .map(library => library.id);
}

function isCategoryPresetSelected(category: CDNLibraryCategory): boolean {
  const allIDs = categoryPresetLibraryIDs(category);
  return allIDs.length > 0
    && selectedLibraryIDs.length === allIDs.length
    && allIDs.every(id => selectedLibraryIDs.includes(id));
}

function normalizeCategoryLibrarySelection(ids: string[], category: CDNLibraryCategory): string[] {
  const valid = Array.from(new Set(ids)).filter(id => {
    const library = libraries.find(item => item.id === id && librarySupportsMode(item, "cdn"));
    return Boolean(library && libraryDisplayCategory(library) === category);
  });
  const allIDs = categoryPresetLibraryIDs(category);
  if (allIDs.length > 0 && valid.length === allIDs.length && allIDs.every(id => valid.includes(id))) return allIDs;
  return valid.slice(0, 1);
}

function rememberCurrentCategoryLibrary(): void {
  // Defaults and the source catalogue are restored in multiple startup passes.
  // They must not overwrite the user's category history before settings load.
  if (!settingsReady || activeLibraryCategory === "custom") return;
  savedLibraryByCategory[activeLibraryCategory] = [...selectedLibraryIDs];
  persistLibrarySelectionByCategory();
}

function rememberedLibraryForCategory(category: CDNLibraryCategory): string[] {
  const selected = savedLibraryByCategory[category] || [];
  if (!selected.length) return [];
  const librariesForSelection = selected.map(id => libraries.find(item => item.id === id && librarySupportsMode(item, "cdn")));
  const valid = librariesForSelection.filter((item): item is IPLibraryInfo => Boolean(item)
    && libraryDisplayCategory(item!) === category);
  if (valid.length !== selected.length) {
    delete savedLibraryByCategory[category];
    persistLibrarySelectionByCategory();
    return [];
  }
  if (category === "cidr" && valid.some(item => item.id === "cidr-blind-scan-bundle")) return ["cidr-blind-scan-bundle"];
  const normalized = normalizeCategoryLibrarySelection(valid.map(item => item.id), category);
  savedLibraryByCategory[category] = normalized;
  persistLibrarySelectionByCategory();
  return normalized;
}

function libraryScanExplanation(library: IPLibraryInfo): string {
  if (library.category === "cidr-blind-scan-bundle") return "Cloudflare 官方 IPv4 + IPv6 网段";
  if (library.category === "official-cidr" || library.category === "line-cidr") return libraryOptionHint(library);
  if (library.category === "line-cidr-bundle") return "运营商网段 · 选择具体网络";
  if (library.category === "optimized-line-bundle") return "移动、电信、联通及云服务商 IP。";
  if (library.category === "optimized-line") {
    if (library.id === "ip_TG-CMIN2.txt") return "中国移动国际 · CMIN2 · AS58807 IP";
    if (library.id === "ip_TG-CMI.txt") return "中国移动国际 · CMI · AS58453 IP";
    if (library.id === "ip_TG-CN2.txt") return "中国电信 · CN2 · AS4809 IP";
    if (library.id === "ip_TG-9929.txt") return "中国联通 · CUII · AS9929 IP";
    if (library.id === "ip_TG-10099.txt") return "中国联通 · CUG · AS10099 IP";
    if (library.id === "ip_TG-DMIT-CF.txt") return "DMIT · AS906 IP";
    if (library.id === "ip_TG-Bandwagon-CF.txt") return "BandwagonHost / IT7 · AS25820 IP";
    if (library.id === "ip_TG-Aeza-CF.txt") return "Aeza · AS210644 IP";
    if (library.id === "ip_TG-ByteVirt-CF.txt") return "ByteVirt · AS212336 IP";
    if (library.id === "ip_TG-DigitalOcean-CF.txt") return "DigitalOcean · AS14061 IP";
    if (library.id === "ip_TG-AWS-14618-CF.txt") return "Amazon AWS · AS14618 IP";
    if (library.id === "ip_TG-AWS-16509-CF.txt") return "Amazon AWS · AS16509 IP";
    if (library.id === "ip_TG-OVH-CF.txt") return "OVH · AS16276 IP";
    if (library.id === "ip_TG-Hetzner-CF.txt") return "Hetzner · AS24940 IP";
    if (library.id === "ip_TG-Vultr-CF.txt") return "Vultr · AS20473 IP";
    return library.description || `${library.label} · IP 地址`;
  }
  if (library.category === "tri-network-cdn") return "三网测速样本。";
  if (library.id === "ip_TG-Scan.txt") return "OTC / DanFeng 混合扫描候选，本机复测。";
  if (library.id === "ip_TG-CFBest.txt") return "频道日常发布的 Cloudflare 候选，本机复测。";
  return "社区候选；本机重新测速。";
}

function officialIPv6CIDRSelected(): boolean {
  return selectedLibraryIDs.some(id => id.toLowerCase() === "ip_cfv6_cidr.txt" || id.toLowerCase() === "cidr-blind-scan-bundle");
}

function officialIPv4OnlySelected(): boolean {
  const hasIPv4 = selectedLibraryIDs.some(id => id.toLowerCase() === "ip_cfv4_cidr.txt");
  const hasIPv6 = selectedLibraryIDs.some(id => id.toLowerCase() === "ip_cfv6_cidr.txt" || id.toLowerCase() === "cidr-blind-scan-bundle");
  return hasIPv4 && !hasIPv6;
}

function syncCDNIPv6OptionUI(): void {
  const input = byId<HTMLInputElement>("useIPv6");
  const hint = byId<HTMLElement>("useIPv6Hint");
  if (!input) return;
  const forced = officialIPv6CIDRSelected();
  input.checked = forced || useIPv6Preference;
  input.disabled = running || forced;
  if (hint) {
    hint.textContent = forced
      ? "已选择官方 IPv6 网段，IPv6 自动开启。"
      : "扫描 IPv6 候选；选择官方 IPv6 网段时自动开启。";
  }
}

function setSelectedLibraries(ids: string[], applyDefaults = false) {
  const unique = Array.from(new Set(ids.map(id => migrateLibrarySourceID(id.trim())).filter(Boolean)));
  if (unique.includes("cidr-blind-scan-bundle")) {
    selectedLibraryIDs = ["cidr-blind-scan-bundle"];
    activeLibraryCategory = "cidr";
  } else {
    const valid = unique.flatMap(id => {
      const library = libraries.find(item => item.id === id && librarySupportsMode(item, "cdn"));
      return library ? [{ id, category: libraryDisplayCategory(library) }] : [];
    });
    const category = valid[0]?.category;
    selectedLibraryIDs = category
      ? normalizeCategoryLibrarySelection(valid.filter(item => item.category === category).map(item => item.id), category)
      : [];
    if (category) activeLibraryCategory = category;
  }

  if (!useIPv6PreferenceExplicit) useIPv6Preference = !officialIPv4OnlySelected() || officialIPv6CIDRSelected();
  rememberCurrentCategoryLibrary();
  persistLibraryPickerState();
  if (settingsReady) persistActiveLibraryCategory(activeLibraryCategory);
  renderLibraryCategoryFilters();
  inputFile.value = selectedLibraryIDs[0] || "";
  renderCDNLibraryOptions();
  setLibraryPickerSummary();
  syncCDNIPv6OptionUI();
  updateCustomSourceDescription();
  if (applyDefaults && selectedLibraryIDs.length) applyLibraryAutoDefaults(selectedLibraryIDs);
  scheduleSettingsSave();
}

function syncRenderedCDNPickerSelection(): void {
  for (const option of Array.from(libraryOptionList.querySelectorAll<HTMLButtonElement>("[data-library-source]"))) {
    const selected = selectedLibraryIDs.length === 1 && selectedLibraryIDs[0] === (option.dataset.librarySource || "");
    option.setAttribute("aria-pressed", selected ? "true" : "false");
    option.classList.toggle("active", selected);
    const check = option.querySelector<HTMLElement>(".source-picker-option-check");
    if (check) check.hidden = !selected;
  }
  for (const checkbox of Array.from(libraryOptionList.querySelectorAll<HTMLInputElement>("[data-custom-source-id]"))) {
    const id = checkbox.dataset.customSourceId || "";
    checkbox.checked = manualListSelectionIsChecked(id, "cdn");
    checkbox.closest<HTMLElement>(".custom-library-source")?.classList.toggle("selected", checkbox.checked);
  }
  const merge = libraryOptionList.querySelector<HTMLButtonElement>("[data-select-category-all]");
  if (merge) {
    const category = merge.dataset.selectCategoryAll as CDNLibraryCategory | undefined;
    const selected = Boolean(category && isCategoryPresetSelected(category));
    merge.setAttribute("aria-pressed", selected ? "true" : "false");
    merge.classList.toggle("active", selected);
    const hint = merge.querySelector("small");
    if (hint) hint.textContent = `${category ? categoryPresetLibraryIDs(category).length : 0} 个来源 · 一键合并`;
    const check = merge.querySelector<HTMLElement>(".source-picker-option-check");
    if (check) check.hidden = !selected;
  }
  updateCustomSelectionSummary();
}

function applyPickerLibrarySelection(ids: string[], applyDefaults = false): void {
  const unique = Array.from(new Set(ids.map(id => migrateLibrarySourceID(id.trim())).filter(Boolean)));
  if (unique.includes("cidr-blind-scan-bundle")) {
    selectedLibraryIDs = ["cidr-blind-scan-bundle"];
    activeLibraryCategory = "cidr";
  } else {
    const valid = unique.flatMap(id => {
      const library = libraries.find(item => item.id === id && librarySupportsMode(item, "cdn"));
      return library ? [{ id, category: libraryDisplayCategory(library) }] : [];
    });
    const category = valid[0]?.category;
    selectedLibraryIDs = category
      ? normalizeCategoryLibrarySelection(valid.filter(item => item.category === category).map(item => item.id), category)
      : [];
    if (category) activeLibraryCategory = category;
  }
  if (!useIPv6PreferenceExplicit) useIPv6Preference = !officialIPv4OnlySelected() || officialIPv6CIDRSelected();
  rememberCurrentCategoryLibrary();
  persistLibraryPickerState();
  if (settingsReady) persistActiveLibraryCategory(activeLibraryCategory);
  inputFile.value = selectedLibraryIDs[0] || "";
  librarySelectionValue.value = selectedLibraryIDs[0] || "__local";
  renderLibraryCategoryFilters();
  setLibraryPickerSummary();
  syncCDNIPv6OptionUI();
  updateCustomSourceDescription();
  syncRenderedCDNPickerSelection();
  if (applyDefaults && selectedLibraryIDs.length) applyLibraryAutoDefaults(selectedLibraryIDs);
  scheduleSettingsSave();
}

function createSourcePickerCheckIcon(): SVGSVGElement {
  const svg = document.createElementNS("http://www.w3.org/2000/svg", "svg");
  svg.setAttribute("viewBox", "0 0 16 16");
  svg.setAttribute("aria-hidden", "true");
  svg.setAttribute("focusable", "false");
  const path = document.createElementNS("http://www.w3.org/2000/svg", "path");
  path.setAttribute("d", "m3 8.5 3.1 3.1L13 4.8");
  path.setAttribute("fill", "none");
  path.setAttribute("stroke", "currentColor");
  path.setAttribute("stroke-width", "2");
  path.setAttribute("stroke-linecap", "round");
  path.setAttribute("stroke-linejoin", "round");
  svg.appendChild(path);
  return svg;
}

function renderCDNLibraryOptions() {
  const isCustomCategory = activeLibraryCategory === "custom";
  libraryOptionList.setAttribute("role", "group");
  libraryOptionList.removeAttribute("aria-multiselectable");
  libraryOptionList.setAttribute("aria-label", isCustomCategory ? "自定义来源" : "IP 地址来源列表");
  // CIDR sections use a simple block flow on every platform. This avoids
  // legacy WebView flex-layout quirks and keeps mobile order identical to desktop.
  libraryOptionList.classList.toggle("is-cidr-sections", !isCustomCategory && activeLibraryCategory === "cidr");
  librarySearchInput.hidden = false;
  librarySearchInput.placeholder = isCustomCategory ? "搜索文件名、路径或链接…" : "搜索名称或线路：CMIN2、CN2、DMIT、搬瓦工、OTC…";
  librarySearchInput.setAttribute("aria-label", isCustomCategory ? "搜索自定义来源名称、路径或链接" : "搜索来源名称、线路或运营商");
  if (isCustomCategory) {
    clearChildren(libraryOptionList);
    renderCustomLibraryOptions();
    librarySelectionValue.value = "__local";
    return;
  }
  const filtered = filteredCDNLibraries();
  clearChildren(libraryOptionList);

  const appendHeading = (
    labelText: string,
    className = "source-picker-section-heading",
    parent: HTMLElement = libraryOptionList,
  ) => {
    const heading = document.createElement("div");
    heading.className = className;
    heading.textContent = labelText;
    parent.appendChild(heading);
  };
  const addVisibleOption = (
    id: string,
    labelText: string,
    hintText: string,
    secondary = false,
    parent: HTMLElement = libraryOptionList,
  ) => {
    const isSelected = selectedLibraryIDs.length === 1 && selectedLibraryIDs[0] === id;
    const row = document.createElement("button");
    row.type = "button";
    row.className = `source-picker-option source-picker-single-option${isSelected ? " active" : ""}${secondary ? " secondary" : ""}`;
    row.dataset.librarySource = id;
    row.setAttribute("aria-pressed", isSelected ? "true" : "false");
    row.setAttribute("aria-label", hintText ? `${labelText}；${hintText}` : labelText);
    row.title = hintText ? `${labelText} — ${hintText}` : labelText;
    const text = document.createElement("span");
    text.className = "source-picker-option-text";
    const title = document.createElement("strong");
    title.className = "source-picker-option-title";
    title.textContent = labelText;
    text.appendChild(title);
    if (hintText) {
      const hint = document.createElement("small");
      hint.className = "source-picker-option-hint";
      hint.textContent = hintText;
      text.appendChild(hint);
    }
    const check = document.createElement("span");
    check.className = "source-picker-option-check";
    check.appendChild(createSourcePickerCheckIcon());
    check.hidden = !isSelected;
    row.append(text, check);
    parent.appendChild(row);
  };

  if (["optimized", "tri-network", "community"].includes(activeLibraryCategory)) {
    const categoryLibraries = libraries.filter(isVisibleCDNLibrary)
      .filter(library => libraryDisplayCategory(library) === activeLibraryCategory)
      .sort((a, b) => cdnLibraryPriority(a) - cdnLibraryPriority(b));
    const ids = categoryLibraries.map(item => item.id);
    const mergeRow = document.createElement("button");
    mergeRow.type = "button";
    mergeRow.className = `source-category-merge-option${isCategoryPresetSelected(activeLibraryCategory) ? " active" : ""}`;
    mergeRow.dataset.selectCategoryAll = activeLibraryCategory;
    mergeRow.setAttribute("aria-pressed", isCategoryPresetSelected(activeLibraryCategory) ? "true" : "false");
    const copy = document.createElement("span");
    copy.className = "source-category-merge-copy";
    const strong = document.createElement("strong");
    strong.textContent = "检测本分类全部";
    const small = document.createElement("small");
    small.textContent = `${ids.length} 个来源 · 一键合并`;
    copy.append(strong, small);
    const check = document.createElement("span");
    check.className = "source-picker-option-check";
    check.appendChild(createSourcePickerCheckIcon());
    check.hidden = !isCategoryPresetSelected(activeLibraryCategory);
    mergeRow.append(copy, check);
    libraryOptionList.appendChild(mergeRow);
    if (ids.length) {
      const separator = document.createElement("div");
      separator.className = "source-picker-soft-divider";
      separator.setAttribute("aria-hidden", "true");
      libraryOptionList.appendChild(separator);
    }
  }

  if (activeLibraryCategory === "cidr") {
    const blindScan = filtered.find(library => library.id === "cidr-blind-scan-bundle");
    const officialV4 = filtered.find(library => library.id.toLowerCase() === "ip_cfv4_cidr.txt");
    const officialV6 = filtered.find(library => library.id.toLowerCase() === "ip_cfv6_cidr.txt");
    const carrier = filtered.filter(isCarrierCIDRSource);
    const vps = filtered.filter(isVPSCIDRSource);
    const appendSection = (
      labelText: string,
      tone: "official" | "vps" | "carrier",
      renderItems: (section: HTMLElement) => void,
    ) => {
      const section = document.createElement("div");
      section.className = `source-picker-section source-picker-section--${tone}`;
      appendHeading(labelText, "source-picker-section-heading", section);
      renderItems(section);
      libraryOptionList.appendChild(section);
    };
    // Keep one canonical order for desktop and mobile: official, VPS/data-center, carrier.
    if (blindScan || officialV4 || officialV6) {
      appendSection("Cloudflare 官方网段", "official", section => {
        if (blindScan) addVisibleOption(blindScan.id, "官方网段盲扫（IPv4 + IPv6）", libraryOptionHint(blindScan), false, section);
        if (officialV4) addVisibleOption(officialV4.id, "官方 IPv4 网段", libraryOptionHint(officialV4), false, section);
        if (officialV6) addVisibleOption(officialV6.id, "官方 IPv6 网段", libraryOptionHint(officialV6), false, section);
      });
    }
    if (vps.length) {
      appendSection("VPS / 机房网段", "vps", section => {
        for (const library of vps) addVisibleOption(library.id, library.label, libraryOptionHint(library), false, section);
      });
    }
    if (carrier.length) {
      appendSection("运营商网段", "carrier", section => {
        for (const library of carrier) addVisibleOption(library.id, library.label, libraryOptionHint(library), false, section);
      });
    }
  } else {
    for (const library of filtered) {
      const secondary = isSecondaryCDNSource(library);
      addVisibleOption(library.id, library.label, libraryOptionHint(library), secondary);
    }
  }
  librarySelectionValue.value = selectedLibraryIDs[0] || "__local";

  if (filtered.length === 0) {
    const empty = document.createElement("div");
    empty.className = "source-picker-empty";
    empty.textContent = /otc/i.test(librarySearchInput.value) && activeLibraryCategory !== "community"
      ? "OTC 优选和 OTC 扫描位于“社区优选”分类，请切换分类后搜索。"
      : "当前分类下没有匹配的来源，请更换搜索词或切换分类。";
    libraryOptionList.appendChild(empty);
  }
}

function scrollSelectedCDNLibraryOptionIntoView(): void {
  if (activeLibraryCategory === "custom") return;
  const selected = libraryOptionList.querySelector<HTMLElement>(
    "[data-library-source].active, [data-select-category-all].active",
  );
  if (!selected) return;
  const listRect = libraryOptionList.getBoundingClientRect();
  const selectedRect = selected.getBoundingClientRect();
  if (selectedRect.top < listRect.top) {
    libraryOptionList.scrollTop -= listRect.top - selectedRect.top;
  } else if (selectedRect.bottom > listRect.bottom) {
    libraryOptionList.scrollTop += selectedRect.bottom - listRect.bottom;
  }
}

function proxyIPLibraryPriority(library: IPLibraryInfo): number {
  const id = library.id.toLowerCase();
  if (id.includes("proxyip-carrier") || id.includes("proxyip-exit-dmit") || id.includes("proxyip-exit-bandwagon")) return 0;
  if (id.includes("proxyip-biz") || id.includes("proxyip-gov") || id.includes("proxyip-edu") || id === "ip_tg-proxyip.txt" || id.includes("proxyip-cf")) return 1;
  if (["proxyip-exit-cmin2", "proxyip-exit-cmi", "proxyip-exit-cn2", "proxyip-exit-9929", "proxyip-exit-10099"].some(token => id.includes(token))) return 3;
  return 2;
}

function filteredProxyIPLibraries(): IPLibraryInfo[] {
  if (activeProxyIPTag === "__custom__") return [];
  const query = proxyipLibrarySearchInput.value.trim().toLocaleLowerCase();
  return libraries.filter(item => librarySupportsMode(item, "proxyip"))
    .filter(item => libraryHasTag(item, activeProxyIPTag))
    .filter(item => !query || librarySearchText(item).includes(query))
    .sort((a, b) => proxyIPLibraryPriority(a) - proxyIPLibraryPriority(b));
}

const proxyIPTagChoices = [
  "精品线路出口", "社区来源", "运营商原生宽带", "家宽/住宅候选", "商业专线", "政务网络", "教育科研",
  "三网优选", "日本", "香港", "新加坡", "OTC",
];

function previousProxyIPCandidateEndpoints(): string[] {
  return mergeCandidateInputs((lastProxyIPSummary?.results || [])
    .filter(item => item.success && !item.skipped)
    .map(item => item.candidate));
}

function proxyIPCandidatePresetsActive(): boolean {
  const optimizedAvailable = qualifiedCDNCandidateEndpoints().length > 0;
  const previousAvailable = previousProxyIPCandidateEndpoints().length > 0;
  if (taskMode === "proxyip") return proxyIPUseOptimizedCandidates && optimizedAvailable;
  if (taskMode === "mihomo" && mihomoMode !== "original") {
    return (mihomoUseOptimizedCandidates && optimizedAvailable)
      || (mihomoUsePreviousProxyIPCandidates && previousAvailable);
  }
  return false;
}

function updateProxyIPCustomPickerLabel(): void {
  const count = selectedCustomSourcePayload("proxyip").count;
  proxyipCustomPickerLabel.textContent = count ? `已选择 ${count} 项` : "选择自定义来源";
  proxyipCustomPickerTrigger.title = count ? `已选择 ${count} 项` : "选择自定义来源";
}

function positionProxyIPCustomPickerPanel(): void {
  if (!proxyIPCustomPickerOpen || proxyipCustomPickerPanel.hidden) return;
  const anchor = document.querySelector<HTMLElement>(".proxyip-custom-picker-anchor");
  if (!anchor) return;

  const viewport = window.visualViewport;
  const viewportTop = (viewport && viewport.offsetTop) || 0;
  const viewportHeight = Math.max(1, (viewport && viewport.height) || window.innerHeight);
  const edge = 8;
  const safeBottom = visibleActionDockTop(viewportTop + viewportHeight - edge, 8);
  const anchorRect = anchor.getBoundingClientRect();
  const availableAbove = Math.max(0, anchorRect.top - viewportTop - edge - 6);
  const availableBelow = Math.max(0, safeBottom - anchorRect.bottom - 6);
  const preferredHeight = Math.max(96, Math.min(480, viewportHeight * 0.72));

  // Reset the cap before measuring so a previous, smaller viewport does not
  // permanently reduce the measured content height after orientation changes.
  proxyipCustomPickerPanel.style.maxHeight = `${preferredHeight}px`;
  const contentHeight = Math.min(preferredHeight, Math.max(80, proxyipCustomPickerPanel.scrollHeight));
  const openAbove = availableBelow < Math.min(contentHeight, 180) && availableAbove > availableBelow;
  const available = openAbove ? availableAbove : availableBelow;
  const panelMaxHeight = Math.max(48, Math.min(contentHeight, available - 8));

  proxyipCustomPickerPanel.classList.toggle("opens-above", openAbove);
  proxyipCustomPickerPanel.style.maxHeight = `${panelMaxHeight}px`;
}

let proxyIPPickerPositionFrame = 0;
function scheduleProxyIPCustomPickerPosition(): void {
  if (!proxyIPCustomPickerOpen || proxyIPPickerPositionFrame) return;
  proxyIPPickerPositionFrame = window.requestAnimationFrame(() => {
    proxyIPPickerPositionFrame = 0;
    positionProxyIPCustomPickerPanel();
  });
}

window.addEventListener("resize", scheduleProxyIPCustomPickerPosition);
window.addEventListener("orientationchange", scheduleProxyIPCustomPickerPosition);
document.addEventListener("scroll", scheduleProxyIPCustomPickerPosition, true);
if (window.visualViewport) {
  window.visualViewport.addEventListener("resize", scheduleProxyIPCustomPickerPosition);
  window.visualViewport.addEventListener("scroll", scheduleProxyIPCustomPickerPosition);
}

function setProxyIPCustomPickerOpen(open: boolean): void {
  const shouldOpen = open && activeProxyIPTag === "__custom__" && !proxyIPCandidatePresetsActive() && !running;
  if (shouldOpen) void refreshCustomSourceFileStatuses();
  proxyIPCustomPickerOpen = shouldOpen;
  proxyipCustomPickerPanel.hidden = !shouldOpen;
  proxyipCustomPickerTrigger.setAttribute("aria-expanded", String(shouldOpen));
  byId<HTMLElement>("proxyipLibrarySelectRow").classList.toggle("picker-open", shouldOpen);
  byId<HTMLElement>("proxyipLibrarySelectRow").closest<HTMLElement>(".proxyip-library-field")?.classList.toggle("is-picker-open", shouldOpen);
  if (shouldOpen) scheduleProxyIPCustomPickerPosition();
  else {
    proxyipCustomPickerPanel.classList.remove("opens-above");
    proxyipCustomPickerPanel.style.removeProperty("max-height");
  }
}

function updateProxyIPCandidatePresetButtons(): void {
  const optimized = byId<HTMLButtonElement>("useOptimizedProxyCandidates");
  const previous = byId<HTMLButtonElement>("usePreviousProxyCandidates");
  const cdnSummary = reusableCDNSummary();
  const optimizedCount = qualifiedCDNCandidateEndpoints().length;
  const previousCount = previousProxyIPCandidateEndpoints().length;
  const optimizedPreference = taskMode === "proxyip" ? proxyIPUseOptimizedCandidates : mihomoUseOptimizedCandidates;
  const optimizedSelected = optimizedPreference && optimizedCount > 0;
  const previousSelected = mihomoUsePreviousProxyIPCandidates && previousCount > 0;

  optimized.textContent = `使用优选 IP（${optimizedCount}）`;
  optimized.classList.toggle("active", optimizedSelected);
  optimized.setAttribute("aria-pressed", String(optimizedSelected));
  previous.textContent = `使用上次 ProxyIP 结果（${previousCount}）`;
  previous.classList.toggle("active", previousSelected);
  previous.setAttribute("aria-pressed", String(previousSelected));
  previous.hidden = taskMode !== "mihomo" || mihomoMode === "original";
  optimized.disabled = running || optimizedCount === 0;
  previous.disabled = running || previousCount === 0 || previous.hidden;

  const locked = proxyIPCandidatePresetsActive();
  byId<HTMLInputElement>("proxyipLibrarySearch").disabled = locked || running;
  proxyipLibrarySelect.disabled = locked || running;
  proxyipCustomPickerTrigger.disabled = locked || running;
  proxyipCustomSearchInput.disabled = locked || running;
  const hint = byId<HTMLElement>("proxyipCandidatePresetHint");
  if (hint) {
    hint.textContent = locked
      ? "快捷来源已启用；关闭后可选择下方来源。"
      : optimizedCount === 0
        ? "当前没有可复用的 CDN 候选；可选择其他来源。"
        : cdnSummary && !cdnDownloadTestEnabled(cdnSummary)
          ? "CDN 未开启下载测速，自动复用全部可用 IP；开启测速后仅复用达标结果。"
          : "按标签选择内置来源，或在自定义中多选。";
  }
  if (locked || running) setProxyIPCustomPickerOpen(false);
}

function activateProxyIPCustomSourceView(openDialog = false): void {
  proxyIPUseOptimizedCandidates = false;
  mihomoUseOptimizedCandidates = false;
  mihomoUsePreviousProxyIPCandidates = false;
  activeProxyIPTag = "__custom__";
  proxyipLibrarySearchInput.value = "";
  proxyipCustomSearchInput.value = "";
  setProxyIPCustomPickerOpen(false);
  updateProxyIPCandidatePresetButtons();
  renderProxyIPLibraryFilters();
  renderProxyIPLibraryOptions();
  if (openDialog) openCustomSourceDialog();
  scheduleSettingsSave();
}

function renderProxyIPLibraryFilters() {
  const sources = libraries.filter(item => librarySupportsMode(item, "proxyip"));
  renderTagFilterButtons(proxyipLibraryFilters, sources, activeProxyIPTag, proxyIPTagChoices, "proxyipTag", true);
  const custom = document.createElement("button");
  custom.type = "button";
  custom.className = `source-category-chip${activeProxyIPTag === "__custom__" ? " active" : ""}`;
  custom.dataset.proxyipTag = "__custom__";
  custom.textContent = "自定义";
  custom.title = `${customInputSources.length} 个自定义来源`;
  custom.setAttribute("aria-pressed", activeProxyIPTag === "__custom__" ? "true" : "false");
  proxyipLibraryFilters.appendChild(custom);
  const locked = proxyIPCandidatePresetsActive();
  for (const chip of Array.from(proxyipLibraryFilters.querySelectorAll<HTMLButtonElement>("button"))) {
    chip.disabled = locked || running;
    chip.setAttribute("aria-disabled", String(locked || running));
  }
}

function proxyIPLibraryLabelForID(id: string): string {
  if (id === "default" || id === "all") return "默认内置候选";
  if (id === "__scan_current__") return "上次 CDN 扫描结果";
  return libraries.find(item => item.id === id)?.label || id;
}

function proxyIPSelectionLabel(): string {
  const labels: string[] = [];
  if (activeProxyIPTag === "__custom__") {
    for (const id of selectedProxyIPCustomSourceIDs) {
      const source = customInputSources.find(item => item.id === id);
      if (source) labels.push(customInputSourceLabel(source));
    }
  } else {
    labels.push(...selectedProxyIPLibraryIDs.map(proxyIPLibraryLabelForID));
  }
  if (!labels.length) return "未选择来源";
  return labels.length === 1 ? labels[0] : `已选择 ${labels.length} 项`;
}

function renderProxyIPLibraryOptions(clearCandidatesOnSelectionChange = false, requestedSelection?: string) {
  const isCustomView = activeProxyIPTag === "__custom__";
  const query = (isCustomView ? proxyipCustomSearchInput.value : proxyipLibrarySearchInput.value).trim().toLocaleLowerCase();
  const nativeSelectWrap = byId<HTMLElement>("proxyipNativeSelectWrap");
  nativeSelectWrap.hidden = isCustomView;
  proxyipLibrarySelect.hidden = isCustomView;
  proxyipCustomPickerTrigger.hidden = !isCustomView;
  proxyipLibrarySearchInput.hidden = isCustomView;
  const selectRow = byId<HTMLElement>("proxyipLibrarySelectRow");
  selectRow.classList.toggle("custom-view", isCustomView);
  const locked = proxyIPCandidatePresetsActive();
  proxyipLibrarySelect.disabled = locked || running;
  proxyipLibrarySearchInput.disabled = locked || running;
  proxyipCustomSearchInput.disabled = locked || running;
  if (!isCustomView) setProxyIPCustomPickerOpen(false);

  if (isCustomView) {
    clearChildren(proxyipLibraryOptions);
    const appendHeading = (label: string) => {
      const heading = document.createElement("div");
      heading.className = "custom-library-section-heading";
      heading.textContent = label;
      proxyipLibraryOptions.appendChild(heading);
    };
    const appendCustomOption = (id: string, label: string, hint = "") => {
      const checked = selectedProxyIPCustomSourceIDs.includes(id);
      const row = document.createElement("div");
      row.className = `custom-library-source${checked ? " selected" : ""}`;
      const selectLabel = document.createElement("label");
      selectLabel.className = "custom-library-source-select";
      const checkbox = document.createElement("input");
      checkbox.type = "checkbox";
      checkbox.dataset.proxyipCustomSourceId = id;
      checkbox.checked = checked;
      checkbox.setAttribute("aria-label", `选择 ${label}`);
      const copy = document.createElement("span");
      copy.className = "custom-library-source-copy";
      const source = customInputSources.find(item => item.id === id);
      if (source) {
        copy.appendChild(createCustomSourceTitleLine(source, label));
      } else {
        const title = document.createElement("strong");
        title.textContent = label;
        copy.appendChild(title);
      }
      if (hint) {
        const small = document.createElement("small");
        if (source?.kind === "url") small.className = "custom-source-url-value";
        else if (source?.kind === "file") small.className = "custom-source-file-value";
        small.textContent = hint;
        small.title = source ? customInputSourceDetails(source) : hint;
        small.setAttribute("aria-label", source?.kind === "url" ? `订阅链接：${customInputSourceDetails(source)}` : hint);
        small.dir = "ltr";
        copy.appendChild(small);
      }
      selectLabel.append(checkbox, createCustomSourceCheckboxUI(), copy);
      if (source) row.append(selectLabel, createCustomSourceActions(source));
      else row.append(selectLabel);
      proxyipLibraryOptions.appendChild(row);
    };

    const allManualLists = manualIPLists();
    const matchesQuery = (item: CustomInputSource) => !query
      || `${customInputSourceLabel(item)} ${customInputSourceDetails(item)} ${item.source}`.toLocaleLowerCase().includes(query);
    const manualLists = allManualLists.filter(matchesQuery);
    if (manualLists.length) {
      appendHeading(`手动 IP 列表 · ${query ? `${manualLists.length}/${allManualLists.length}` : allManualLists.length}`);
      for (const item of manualLists) appendCustomOption(item.id, customInputSourceLabel(item), customInputSourceDetails(item));
    }

    const allLocalFiles = customInputSources.filter(item => item.kind === "file");
    const allLinks = customInputSources.filter(item => item.kind === "url");
    const matchesNonManualQuery = (item: CustomInputSource) => !query
      || `${customInputSourceLabel(item)} ${customInputSourceDetails(item)}`.toLocaleLowerCase().includes(query);
    const localFiles = allLocalFiles.filter(matchesNonManualQuery);
    const links = allLinks.filter(matchesNonManualQuery);
    const sectionCount = (visible: CustomInputSource[], total: CustomInputSource[]) => query
      ? `${visible.length}/${total.length}` : String(total.length);
    if (localFiles.length) {
      appendHeading(`本地文件 · ${sectionCount(localFiles, allLocalFiles)}`);
      for (const item of localFiles) appendCustomOption(item.id, customInputSourceLabel(item), customInputSourceDetails(item));
    }
    if (links.length) {
      appendHeading(`链接 · ${sectionCount(links, allLinks)}`);
      for (const item of links) appendCustomOption(item.id, customInputSourceLabel(item), customInputSourceDetails(item));
    }
    if (!manualLists.length && !localFiles.length && !links.length) {
      const empty = document.createElement("div");
      empty.className = "custom-source-empty";
      empty.textContent = query ? "没有匹配的自定义来源。" : "还没有自定义来源，点击 + 添加。";
      proxyipLibraryOptions.appendChild(empty);
    }

    const footer = document.createElement("div");
    footer.className = "custom-library-source-footer";
    const count = document.createElement("span");
    count.textContent = `已选择 ${selectedCustomSourcePayload("proxyip").count} 项`;
    count.dataset.proxyipCustomSelectionSummary = "true";
    const add = document.createElement("button");
    add.type = "button";
    add.className = "custom-library-source-add custom-library-source-add-icon";
    add.setAttribute("aria-label", "添加自定义来源");
    add.title = "添加自定义来源";
    add.innerHTML = '<svg viewBox="0 0 24 24" aria-hidden="true" focusable="false"><path d="M12 5v14M5 12h14"/></svg>';
    add.dataset.openCustomSourceDialog = "true";
    add.addEventListener("click", event => {
      event.preventDefault();
      event.stopPropagation();
      openCustomSourceDialog();
    });
    const footerActions = createCustomSourceFooterActions("proxyip", add);
    footer.append(count, footerActions);
    proxyipLibraryOptions.appendChild(footer);
    updateSelectedCustomSourceActions(proxyipLibraryOptions, "proxyip");
    updateProxyIPCustomPickerLabel();
    proxyipCustomPickerPanel.hidden = !proxyIPCustomPickerOpen;
    proxyipCustomPickerTrigger.setAttribute("aria-expanded", String(proxyIPCustomPickerOpen));
    if (proxyIPCustomPickerOpen) scheduleProxyIPCustomPickerPosition();
  } else {
    const filtered = filteredProxyIPLibraries();
    const requestedRaw = requestedSelection || selectedProxyIPLibraryIDs[0] || savedProxyIPLibrary || "__scan_current__";
    const requested = requestedRaw === "edgetunnel-example" ? "__scan_current__" : requestedRaw;
    clearChildren(proxyipLibrarySelect);
    const addOption = (value: string, label: string, disabled = false) => {
      const option = document.createElement("option");
      option.value = value;
      option.textContent = label;
      option.disabled = disabled;
      proxyipLibrarySelect.appendChild(option);
    };
    if (activeProxyIPTag === "all") {
      addOption("default", "全部来源（自动合并去重）");
      addOption("__scan_current__", "使用上次 CDN 扫描结果");
    }
    for (const library of filtered) addOption(library.id, library.label);
    if (!filtered.length && activeProxyIPTag !== "all") addOption("__no_filter_matches__", "当前标签暂无来源", true);

    const isSpecial = activeProxyIPTag === "all" && ["default", "__scan_current__"].includes(requested);
    const isVisible = filtered.some(item => item.id === requested);
    const selected = isSpecial || isVisible
      ? requested
      : activeProxyIPTag === "all" ? "__scan_current__" : (filtered[0]?.id || "__no_filter_matches__");
    const valid = Array.from(proxyipLibrarySelect.options).some(option => option.value === selected && !option.disabled);
    proxyipLibrarySelect.value = valid ? selected : "__no_filter_matches__";
    selectedProxyIPLibraryIDs = valid ? [selected] : [];
    if (valid) savedProxyIPLibrary = selected;
  }
}

function updateSourceDescription(library: IPLibraryInfo) {
  sourceDescription.textContent = libraryScanExplanation(library);
  const details = library.description.replace(/\s{2,}/g, " ").trim();
  sourceDescription.title = [details, library.sourceUrl ? `数据源：${library.sourceUrl}` : ""].filter(Boolean).join("\n");
}

function migrateLibrarySourceID(sourceID: string): string {
  const legacySourceIDs: Record<string, string> = {
    // Retired aggregate selections migrate to the bounded official scan;
    // individual carrier CIDRs remain independently selectable.
    "all": "cidr-blind-scan-bundle",
    "carrier-cidr-bundle": "cidr-blind-scan-bundle",
    // Old mixed line bundles now migrate to the corresponding OTC curated
    // source. CIDR sources retain their own IDs and live in a separate category.
    "premium-line-bundle": "optimized-line-bundle",
    "vps-line-bundle": "optimized-line-bundle",
    "mobile-line-bundle": "ip_TG-CMIN2.txt",
    "telecom-line-bundle": "ip_TG-CN2.txt",
    "unicom-line-bundle": "ip_TG-9929.txt",
    "dmit-line-bundle": "ip_TG-DMIT-CF.txt",
    "bandwagon-line-bundle": "ip_TG-Bandwagon-CF.txt",
  };
  return legacySourceIDs[sourceID] || sourceID;
}

function selectSource(file: string) {
  const library = libraries.find(item => item.id === file);
  if (library && !librarySupportsMode(library, "cdn")) {
    setSelectedLibraries([], false);
    sourceDescription.textContent = `「${library.label}」是 ProxyIP / Mihomo 专用候选库，不能作为 CDN 入口来源；请在 ProxyIP 或 Mihomo 页面选择该库。`;
    if (library.sourceUrl) sourceDescription.title = `数据源：${library.sourceUrl}`;
    return;
  }
  if (library || ["all", "cidr-blind-scan-bundle", "carrier-cidr-bundle", "optimized-line-bundle"].includes(file)) {
    setSelectedLibraries([file], false);
    return;
  }
  inputFile.value = "";
  addCustomInputSources([file], false);
  renderCDNLibraryOptions();
  setLibraryPickerSummary();
  updateCustomSourceDescription();
}

function recommendedScanPreset(sourceIDs: string[]): {
  maxThreads: number; speedTestThreads: number; requestNum: number; availableTargets: number;
  maxCandidates: number; cidrSamples: number; downloadTestEnabled: boolean; description: string;
} {
  const id = sourceIDs[0] || "";
  const library = libraries.find(item => item.id === id);
  if (library?.category === "cidr-blind-scan-bundle") return {
    maxThreads: 1000, speedTestThreads: 8, requestNum: 200, availableTargets: 0,
    maxCandidates: 120000, cidrSamples: 100000,
    downloadTestEnabled: false, description: "Cloudflare 官方 IPv4 + IPv6 网段盲扫",
  };
  if (library?.category === "official-cidr") {
    const isV6 = library.id === "ip_CFV6_CIDR.txt";
    return {
      maxThreads: 1000, speedTestThreads: 8, requestNum: 200, availableTargets: 0,
      maxCandidates: isV6 ? 120000 : 65000,
      cidrSamples: isV6 ? 100000 : 65000,
      downloadTestEnabled: false,
      description: isV6 ? "官方 IPv6 大地址空间盲扫" : "官方 IPv4 网段盲扫",
    };
  }
  if (library?.category === "line-cidr" || library?.category === "line-cidr-bundle") return {
    maxThreads: 1000, speedTestThreads: 8, requestNum: 200, availableTargets: 0,
    maxCandidates: 120000, cidrSamples: 100000,
    downloadTestEnabled: false, description: "运营商 CIDR 大样本盲扫",
  };
  if (library?.category === "optimized-line-bundle") return {
    maxThreads: 900, speedTestThreads: 12, requestNum: 150, availableTargets: 0,
    maxCandidates: 10000, cidrSamples: 64,
    downloadTestEnabled: true, description: "多线路 OTC 预筛候选复测",
  };
  if (library?.category === "optimized-line") return {
    maxThreads: 400, speedTestThreads: 10, requestNum: 100, availableTargets: 0,
    maxCandidates: 5000, cidrSamples: 64,
    downloadTestEnabled: true, description: "单线路 OTC 预筛候选复测",
  };
  if (library?.id === "ip_TG-CFBest.txt" || library?.id === "ip_BestCF.txt") return {
    maxThreads: 200, speedTestThreads: 10, requestNum: 80, availableTargets: 0,
    maxCandidates: 1000, cidrSamples: 64,
    downloadTestEnabled: true, description: "高命中社区优选小样本复测",
  };
  if (library?.id === "ip_TG-Scan.txt" || library?.id === "txt.zip" || library?.id === "cm.txt") return {
    maxThreads: 400, speedTestThreads: 10, requestNum: 120, availableTargets: 0,
    maxCandidates: 10000, cidrSamples: 64,
    downloadTestEnabled: true, description: "社区多线路候选池",
  };
  if (library?.category === "community-cdn") return {
    maxThreads: 200, speedTestThreads: 10, requestNum: 100, availableTargets: 0,
    maxCandidates: 5000, cidrSamples: 64,
    downloadTestEnabled: true, description: "社区预选 IP 候选复测",
  };
  return {
    maxThreads: 200, speedTestThreads: 10, requestNum: 100, availableTargets: 0,
    maxCandidates: 5000, cidrSamples: 64,
    downloadTestEnabled: true, description: "通用候选扫描",
  };
}

function persistManualScanPresetOverrides() {
  try {
    window.localStorage.setItem(scanPresetOverrideStorageKey, JSON.stringify([...manualScanPresetOverrides]));
  } catch { /* Some embedded WebViews may disable local storage. */ }
}

function hydrateManualScanPresetOverrides() {
  manualScanPresetOverrides.clear();
  try {
    const raw = window.localStorage.getItem(scanPresetOverrideStorageKey);
    if (raw !== null) {
      const parsed = JSON.parse(raw);
      if (Array.isArray(parsed)) {
        for (const item of parsed) {
          if ((scanPresetFieldIDs as readonly string[]).includes(item)) {
            manualScanPresetOverrides.add(item as ScanPresetFieldID);
          }
        }
      }
    }
  } catch { /* Fall back to an empty manual-override set. */ }
  // Never infer manual edits by comparing with generic app defaults: those
  // values may be an automatically applied preset from a previous source.
  // Persist an empty set too, so future launches keep that distinction.
  persistManualScanPresetOverrides();
  scanPresetOverridesReady = true;
  updateScanPresetStatus();
}

function markManualScanPresetOverride(id: ScanPresetFieldID) {
  if (!scanPresetOverridesReady) return;
  manualScanPresetOverrides.add(id);
  persistManualScanPresetOverrides();
  updateScanPresetStatus();
}

function updateScanPresetStatus() {
  if (!scanPresetStatus || !applyRecommendedPresetButton) return;
  const id = selectedLibraryIDs[0] || "";
  if (!id || activeLibraryCategory === "custom") {
    scanPresetStatus.textContent = "选择来源后自动匹配参数；手动调整始终优先";
    applyRecommendedPresetButton.disabled = running || !id;
    applyRecommendedPresetButton.dataset.presetState = "idle";
    return;
  }
  const recommended = recommendedScanPreset(selectedLibraryIDs);
  const changedCount = manualScanPresetOverrides.size;
  const presetAlreadyApplied = changedCount === 0;
  scanPresetStatus.textContent = presetAlreadyApplied
    ? `${recommended.description} · 已应用推荐参数`
    : `${recommended.description} · 保留 ${changedCount} 项手动设置`;
  applyRecommendedPresetButton.dataset.presetState = presetAlreadyApplied ? "applied" : "overridden";
  applyRecommendedPresetButton.disabled = running;
  applyRecommendedPresetButton.title = "清除手动覆盖，并将当前来源的推荐参数应用到所有参数项";
}

function applyLibraryAutoDefaults(sourceIDs: string[], force = false) {
  const defaults = recommendedScanPreset(sourceIDs);
  const numericFields: Array<Exclude<ScanPresetFieldID, "downloadTestEnabled">> = [
    "maxThreads", "speedTestThreads", "requestNum", "availableTargets", "maxCandidates", "cidrSamples",
  ];
  for (const id of numericFields) {
    if (force || !manualScanPresetOverrides.has(id)) setValue(id, defaults[id]);
  }
  if (force || !manualScanPresetOverrides.has("downloadTestEnabled")) {
    byId<HTMLInputElement>("downloadTestEnabled").checked = defaults.downloadTestEnabled;
  }
  syncCDNTestOptionsUI();
  updateScanPresetStatus();
  scheduleSettingsSave();
}

applyRecommendedPresetButton.addEventListener("click", () => {
  if (running) return;
  manualScanPresetOverrides.clear();
  persistManualScanPresetOverrides();
  applyLibraryAutoDefaults(selectedLibraryIDs, true);
  addToast("已采用当前来源的推荐参数", "success");
});

for (const id of scanPresetFieldIDs) {
  if (id === "downloadTestEnabled") continue;
  const input = byId<HTMLInputElement>(id);
  input.addEventListener("input", () => markManualScanPresetOverride(id));
  input.addEventListener("change", () => markManualScanPresetOverride(id));
}

async function loadLibraries() {
  try {
    libraries = await ScanService.GetIPLibraries() as IPLibraryInfo[];
    const formerCommunitySelection = savedLibraryByCategory.community;
    if (formerCommunitySelection?.length) {
      const formerLibrary = libraries.find(item => item.id === formerCommunitySelection[0]);
      if (formerLibrary && libraryDisplayCategory(formerLibrary) === "tri-network" && !savedLibraryByCategory["tri-network"]) {
        savedLibraryByCategory["tri-network"] = [...formerCommunitySelection];
        delete savedLibraryByCategory.community;
        persistLibrarySelectionByCategory();
      }
    }
    inputFile.value = migrateLibrarySourceID(inputFile.value.trim());
    const visibleCDNSources = libraries.filter(isVisibleCDNLibrary);
    const bundledSourceCount = visibleCDNSources.filter(item => item.category.endsWith("-bundle")).length;
    byId<HTMLElement>("libraryCount").textContent = `· 内置 ${visibleCDNSources.length} 项来源`;
    byId<HTMLElement>("libraryCount").title = `${visibleCDNSources.length - bundledSourceCount} 个单项 IP 源 + ${bundledSourceCount} 个综合来源`;
    renderLibraryCategoryFilters();
    renderProxyIPLibraryFilters();
    renderProxyIPLibraryOptions();
    const currentInput = inputFile.value.trim();
    if (activeLibraryCategory === "custom") {
      selectedLibraryIDs = [];
      inputFile.value = "";
      renderLibraryCategoryFilters();
      renderCDNLibraryOptions();
      setLibraryPickerSummary();
      updateCustomSourceDescription();
    } else if (selectedLibraryIDs.length) setSelectedLibraries(selectedLibraryIDs, false);
    else if (currentInput && currentInput !== "__multi__") selectSource(currentInput);
    else if (customInputSources.length) { setSelectedLibraries([], false); }
    else setSelectedLibraries(["cidr-blind-scan-bundle"], false);
  } catch (error) {
    libraries = [];
    byId<HTMLElement>("libraryCount").textContent = "加载失败";
    librarySelectionValue.value = "__local";
    addLog(`读取内置 IP 库清单失败：${String(error)}`);
    selectSource(inputFile.value || fallbackOptions.inputFile);
  }
}
function applyDefaults(defaults: ScanOptions) {
  const keys: Array<keyof ScanOptions> = ["maxThreads", "speedTestThreads", "premiumRouteConcurrency", "ipInfoConcurrency", "speedLimit", "requestNum", "availableTargets", "sniDomain", "httpHost", "probePath", "tcpAttempts", "speedTestRounds", "tcpLimit", "httpLimit", "lossLimit", "speedTestURL", "multipleNum", "cidrSamples", "maxCandidates", "countries", "excludedCountries", "ipInfoAPIKey", "ipInfoAPIKeyProxyCheck", "ipInfoAPIKeyIPLocate", "ipInfoAPIKeyIPData"];
  for (const key of keys) {
    const val = defaults[key] !== undefined && defaults[key] !== null ? defaults[key] : fallbackOptions[key];
    setValue(key, val as string | number);
  }
  const localProxyConcurrency = normalizeProxyIPLocalConcurrency(defaults.proxyIPLocalConcurrency ?? fallbackOptions.proxyIPLocalConcurrency);
  for (const id of proxyIPLocalConcurrencyInputIDs) setValue(id, localProxyConcurrency);
  const configuredPorts = Array.isArray(defaults.defaultPorts) && defaults.defaultPorts.length > 0
    ? defaults.defaultPorts : fallbackOptions.defaultPorts;
  for (const input of Array.from(document.querySelectorAll<HTMLInputElement>("[data-default-port]"))) {
    input.checked = configuredPorts.includes(Number(input.dataset.defaultPort));
  }
  selectedCustomHTTPSPorts = Array.from(new Set((Array.isArray(defaults.customHttpsPorts) ? defaults.customHttpsPorts : [])
    .map(Number).filter(port => Number.isSafeInteger(port) && port >= 1 && port <= 65535
      && !cloudflareHTTPPortSet.has(port) && !cloudflareHTTPSPortSet.has(port)))).sort((a, b) => a - b);
  renderCustomHTTPSPortChips();
  setValue("customHttpsPortStart", defaults.customHttpsPortStart || "");
  setValue("customHttpsPortEnd", defaults.customHttpsPortEnd || "");
  const storedInputFiles = Array.isArray(defaults.inputFiles) ? defaults.inputFiles : [];
  const hasStructuredCustomSources = Array.isArray(defaults.customSources);
  const rawCustomSources: Array<Partial<CustomInputSource> | string> = hasStructuredCustomSources
    ? (defaults.customSources || [])
    : (Array.isArray(defaults.inputSources) ? defaults.inputSources : []);
  const normalizedCustomSources = rawCustomSources.flatMap(raw => {
    const source = typeof raw === "string" ? raw : (typeof raw.source === "string" ? raw.source : "");
    if (typeof raw === "object" && raw.kind === "manual") {
      const candidates = parseManualCandidateInput(source);
      if (!candidates.length) return [];
      const name = typeof raw.name === "string" ? raw.name.trim().slice(0, 48) : "";
      const id = typeof raw.id === "string" && raw.id.trim() ? raw.id : manualIPListID(name);
      return [{ id, source: candidates.join("\n"), kind: "manual" as const, name }];
    }
    const normalized = normalizeCustomInputSource(source);
    if (!normalized) return [];
    return [{ ...normalized, id: typeof raw === "object" && typeof raw.id === "string" && raw.id.trim() ? raw.id : normalized.id }];
  });
  const savedInputFile = typeof defaults.inputFile === "string" ? defaults.inputFile.trim() : "";
  const legacyInputFile = savedInputFile ? migrateLibrarySourceID(savedInputFile) : "";
  let requestedCategory = ["cidr", "optimized", "tri-network", "community", "custom"].includes(String(defaults.libraryCategory))
    ? defaults.libraryCategory as CDNLibraryCategory : undefined;
  if (!requestedCategory && !hasStructuredCustomSources && rawCustomSources.length > 0) requestedCategory = "custom";
  let restoredLibraries = requestedCategory === "custom" ? [] : storedInputFiles.length
    ? storedInputFiles.map(migrateLibrarySourceID)
    : legacyInputFile
      ? (legacyInputFile === "all" || libraries.some(item => item.id === legacyInputFile) ? [legacyInputFile] : [])
      : (rawCustomSources.length ? [] : [fallbackOptions.inputFile]);
  const legacyCustomSource = !hasStructuredCustomSources && !restoredLibraries.length && legacyInputFile && !["all", "__multi__", "__local"].includes(legacyInputFile) && !libraries.some(item => item.id === legacyInputFile)
    ? [legacyInputFile] : [];
  if (!requestedCategory && legacyCustomSource.length) {
    requestedCategory = "custom";
    restoredLibraries = [];
  }
  customSourceFileStatus = { ...(defaults.customSourceFileStatus || {}) };
  customInputSources = [];
  const seenSources = new Set<string>();
  for (const entry of [...normalizedCustomSources, ...legacyCustomSource.flatMap(source => {
    const normalized = normalizeCustomInputSource(source);
    return normalized ? [normalized] : [];
  })]) {
    const key = entry.kind === "manual" ? `manual:${entry.id}` : `${entry.kind}:${entry.source.toLocaleLowerCase()}`;
    if (!seenSources.has(key)) {
      seenSources.add(key);
      customInputSources.push(entry);
    }
  }
  const storedSelectedIDs = Array.isArray(defaults.selectedCustomSourceIDs)
    ? defaults.selectedCustomSourceIDs.filter((id): id is string => typeof id === "string")
    : customInputSources.map(item => item.id);
  const validCustomIDs = new Set(customInputSources.map(item => item.id));
  selectedCustomSourceIDs = Array.from(new Set(storedSelectedIDs.filter(id => validCustomIDs.has(id))));
  if (legacyCustomSource.length && !Array.isArray(defaults.selectedCustomSourceIDs)) {
    selectedCustomSourceIDs = customInputSources.map(item => item.id);
  }
  setSelectedLibraries(restoredLibraries, false);
  const restoredSelectionCategory = selectedLibraryIDs.length
    ? (() => {
      const selectedLibrary = libraries.find(item => item.id === selectedLibraryIDs[0]);
      return selectedLibrary ? libraryDisplayCategory(selectedLibrary) : undefined;
    })()
    : undefined;

  // Restore category and selected source as one historical choice. The
  // atomic snapshot is authoritative; for installations upgraded from older
  // versions, pair the last active category with that category's own saved
  // selection before consulting the older ScanOptions inputFiles value.
  if (persistedLibraryPickerState) {
    activeLibraryCategory = persistedLibraryPickerState.activeCategory;
    if (activeLibraryCategory === "custom") {
      selectedLibraryIDs = [];
    } else {
      const requestedIDs = persistedLibraryPickerState.selectedLibraryIDs.map(migrateLibrarySourceID);
      const validIDs = requestedIDs.filter(id => {
        const library = libraries.find(item => item.id === id && librarySupportsMode(item, "cdn"));
        return Boolean(library && libraryDisplayCategory(library) === activeLibraryCategory);
      });
      selectedLibraryIDs = requestedIDs.length === validIDs.length
        ? normalizeCategoryLibrarySelection(validIDs, activeLibraryCategory)
        : [];
      savedLibraryByCategory[activeLibraryCategory] = [...selectedLibraryIDs];
    }
  } else if (persistedActiveLibraryCategory) {
    activeLibraryCategory = persistedActiveLibraryCategory;
    if (activeLibraryCategory === "custom") {
      selectedLibraryIDs = [];
    } else {
      const remembered = rememberedLibraryForCategory(activeLibraryCategory);
      if (remembered.length) {
        selectedLibraryIDs = remembered;
      } else if (restoredSelectionCategory !== activeLibraryCategory) {
        // Do not display a stale source from another category merely because
        // an older app-settings record saved inputFiles independently.
        selectedLibraryIDs = [];
      }
    }
  } else if (requestedCategory === "custom" && restoredLibraries.length === 0) {
    activeLibraryCategory = "custom";
  } else if (restoredSelectionCategory) {
    activeLibraryCategory = restoredSelectionCategory;
  } else {
    activeLibraryCategory = requestedCategory || activeLibraryCategory;
    if (activeLibraryCategory !== "custom") {
      const remembered = rememberedLibraryForCategory(activeLibraryCategory);
      if (remembered.length) selectedLibraryIDs = remembered;
    }
  }
  if (activeLibraryCategory === "custom") {
    selectedLibraryIDs = [];
    inputFile.value = "";
    librarySelectionValue.value = "__local";
    renderLibraryCategoryFilters();
    renderCDNLibraryOptions();
    setLibraryPickerSummary();
    updateCustomSourceDescription();
  } else {
    inputFile.value = selectedLibraryIDs[0] || "";
    librarySelectionValue.value = selectedLibraryIDs[0] || "__local";
  }
  const structuredDefaultManual = customInputSources.find(item => item.id === "__manual_ip__" && item.kind === "manual");
  const legacyManualValue = (defaults.directIP || structuredDefaultManual?.source || "").trim();
  setValue("directIP", legacyManualValue);
  syncLegacyDefaultManualSource(legacyManualValue);
  manualIPSelected = defaults.manualIPSelected !== undefined ? defaults.manualIPSelected : Boolean(legacyManualValue);
  selectedCustomSourceIDs = selectedCustomSourceIDs.filter(id => id !== "__manual_ip__");
  renderLibraryCategoryFilters();
  renderCDNLibraryOptions();
  setLibraryPickerSummary();
  if (activeLibraryCategory === "custom") updateCustomSourceDescription();
  else if (selectedLibraryIDs.length) {
    const selectedLibrary = libraries.find(item => item.id === selectedLibraryIDs[0]);
    if (selectedLibrary) updateSourceDescription(selectedLibrary);
  }
  if (settingsReady) scheduleSettingsSave();
  byId<HTMLInputElement>("enableTLS").checked = defaults.enableTLS;
  byId<HTMLInputElement>("downloadTestAll").checked = defaults.downloadTestAll;
  byId<HTMLInputElement>("downloadTestEnabled").checked = defaults.downloadTestEnabled !== false;
  byId<HTMLInputElement>("premiumRouteTraceEnabled").checked = defaults.premiumRouteTraceEnabled === true;
  byId<HTMLInputElement>("proxyIPPremiumRouteTraceEnabled").checked = defaults.proxyIPPremiumRouteTraceEnabled === true;
  byId<HTMLInputElement>("mihomoPremiumRouteTraceEnabled").checked = defaults.mihomoPremiumRouteTraceEnabled === true;
  useIPv6Preference = useIPv6PreferenceExplicit
    ? defaults.useIPv6 === true
    : (!officialIPv4OnlySelected() || officialIPv6CIDRSelected());
  syncCDNIPv6OptionUI();
  syncCDNTestOptionsUI();
}

type PersistedMihomoSubscriptionState = {
  version: 1;
  input: string;
  nodes: SubscriptionNode[];
  profiles: SubscriptionProfile[];
};

// Remote subscription nodes are deliberately not cached: only their original
// URL stays in the raw textarea and they are fetched again on launch. This
// staging slot carries local card edits while remote sources are refreshed.
let pendingLocalSubscriptionState: PersistedMihomoSubscriptionState | null = null;

function isRemoteSubscriptionSource(source: string | undefined): boolean {
  return /^https?:\/\//i.test((source || "").trim());
}

function rawRemoteSubscriptionLinks(rawInput: string): string[] {
  const links: string[] = [];
  const seen = new Set<string>();
  for (const line of rawInput.split(/\r?\n/)) {
    const candidate = line.trim();
    if (!isRemoteSubscriptionSource(candidate) || seen.has(candidate)) continue;
    seen.add(candidate);
    links.push(candidate);
  }
  return links;
}

function containsRemoteSubscriptionLink(rawInput: string): boolean {
  return rawRemoteSubscriptionLinks(rawInput).length > 0;
}

function serializeMihomoSubscriptionState(): string {
  const input = subscriptionInput.value.trim();
  if (subscriptionParsedInput !== input) return "";
  const hasRemoteLinks = containsRemoteSubscriptionLink(input);
  // Never persist expanded remote nodes. For mixed input, retain only local
  // nodes/profiles; an empty local list is meaningful because it records that
  // the user deleted all local cards while preserving remote URLs.
  const nodes = hasRemoteLinks
    ? subscriptionNodes.filter(node => !isRemoteSubscriptionSource(node.source))
    : subscriptionNodes;
  const profiles = hasRemoteLinks
    ? subscriptionProfiles.filter(profile => !isRemoteSubscriptionSource(profile.source))
    : subscriptionProfiles;
  if (!input && !nodes.length && !profiles.length) return "";
  const state: PersistedMihomoSubscriptionState = { version: 1, input, nodes, profiles };
  const serialized = JSON.stringify(state);
  // Keep under the Go settings-store limit in UTF-8 bytes, not UTF-16 code units.
  return new TextEncoder().encode(serialized).byteLength <= 5 * 1024 * 1024 ? serialized : "";
}

function restoreMihomoSubscriptionState(serialized?: string): boolean {
  if (!serialized) return false;
  try {
    const input = subscriptionInput.value.trim();
    const state = JSON.parse(serialized) as PersistedMihomoSubscriptionState;
    if (state.version !== 1 || state.input !== input || !Array.isArray(state.nodes)) return false;
    if (!state.nodes.every(node => node && typeof node.configYAML === "string" && node.configYAML.trim() && typeof node.server === "string")) return false;
    const profiles = Array.isArray(state.profiles) ? state.profiles : [];
    if (containsRemoteSubscriptionLink(input)) {
      pendingLocalSubscriptionState = {
        version: 1,
        input,
        nodes: state.nodes.filter(node => !isRemoteSubscriptionSource(node.source)),
        profiles: profiles.filter(profile => !isRemoteSubscriptionSource(profile.source)),
      };
      // Continue with a fresh remote fetch; parsing merges only the local edits.
      return false;
    }
    pendingLocalSubscriptionState = null;
    subscriptionNodes = state.nodes;
    subscriptionProfiles = profiles;
    subscriptionParsedInput = input;
    renderSubscriptionChips();
    setSubscriptionCardsMode(subscriptionNodes.length > 0);
    if (subscriptionNodes.length) {
      // The single node/source summary is rendered above the source tabs.
      // Keep the adjacent parse hint for transient progress and error states only.
      subscriptionParseStatus.textContent = "";
      subscriptionParseStatus.hidden = true;
    } else {
      subscriptionParseStatus.textContent = "已恢复上次订阅状态：所有节点均已移除，不会自动重新导入。";
      subscriptionParseStatus.hidden = false;
    }
    syncMihomoReplacementAvailability();
    return true;
  } catch {
    pendingLocalSubscriptionState = null;
    return false;
  }
}

async function loadAppSettings() {
  try {
    const settings = await ScanService.GetDefaults() as ScanOptions;
    const tcpAttemptsMigrationKey = "cloudflare-best-ip.tcp-attempts-default-v2";
    let migrateTCPAttempts = false;
    try {
      if (!window.localStorage.getItem(tcpAttemptsMigrationKey)) {
        // The previous GUI default was 4. Migrate that legacy default to 2
        // once; users can still explicitly choose 3–10 samples afterwards.
        if (settings.tcpAttempts === 4) {
          settings.tcpAttempts = 2;
          migrateTCPAttempts = true;
        }
        window.localStorage.setItem(tcpAttemptsMigrationKey, "1");
      }
    } catch { /* settings migration must not block startup */ }
    applyDefaults({ ...fallbackOptions, ...settings });
    hydrateManualScanPresetOverrides();
    let savedEndpoint = normalizeProxyCheckEndpoint(settings.workerEndpoint || "");
    const retiredEndpoints = [
      "https://check.proxyip.cmliussss.net",
      "https://cfproxy.hstn.me",
      "https://proxyip.thsite.top",
      "https://cfproxy.cu.ma",
    ];
    const retiredEndpoint = retiredEndpoints.some(endpoint => sameProxyCheckEndpoint(savedEndpoint, endpoint));
    if (retiredEndpoint) savedEndpoint = "";
    const isBuiltInEndpoint = !savedEndpoint || sameProxyCheckEndpoint(savedEndpoint, defaultProxyIPWorkerEndpoint);
    const preserveEndpoint = !isBuiltInEndpoint;
    const savedAPIChoice = settings.workerAPIChoice && settings.workerAPIChoice in proxyIPAPIChoices ? settings.workerAPIChoice : "wasmer";
    byId<HTMLSelectElement>("workerAPIChoice").value = savedAPIChoice;
    setValue("workerEndpoint", preserveEndpoint ? savedEndpoint : "");
    setValue("workerToken", preserveEndpoint ? (settings.workerToken || "") : "");
    syncWorkerEndpointVisibility();
    const legacyProxyCandidates = parseManualCandidateInput(settings.proxyIPCandidates || "");
    if (legacyProxyCandidates.length) {
      const sharedManualCandidates = mergeCandidateInputs(
        parseManualCandidateInput(byId<HTMLTextAreaElement>("directIP").value),
        legacyProxyCandidates,
      );
      setValue("directIP", sharedManualCandidates.join("\n"));
      syncLegacyDefaultManualSource(sharedManualCandidates.join("\n"));
    }
    byId<HTMLTextAreaElement>("mihomoServerFallbackCandidates").value = settings.mihomoServerFallbackCandidates || "";
    byId<HTMLTextAreaElement>("subscriptionInput").value = settings.subscriptionInput || "";
    const subscriptionStateRestored = restoreMihomoSubscriptionState(settings.mihomoSubscriptionState);
    byId<HTMLInputElement>("mihomoMediaCheck").checked = settings.mihomoMediaCheck !== undefined ? settings.mihomoMediaCheck : true;
    byId<HTMLInputElement>("mihomoSpeedTest").checked = settings.mihomoSpeedTest !== undefined ? settings.mihomoSpeedTest : false;
    byId<HTMLInputElement>("mihomoSpeedConcurrency").value = String(Math.min(1000, Math.max(1, settings.mihomoSpeedConcurrency || 2)));
    byId<HTMLInputElement>("mihomoConcurrency").value = String(Math.min(1000, Math.max(1, settings.mihomoConcurrency || 100)));
    byId<HTMLInputElement>("mihomoLivenessTimeoutMs").value = String(Math.min(15000, Math.max(1000, settings.mihomoLivenessTimeoutMs || 6000)));
    byId<HTMLInputElement>("mihomoSpeedTimeoutMs").value = String(Math.min(15000, Math.max(1000, settings.mihomoSpeedTimeoutMs || 10000)));
    byId<HTMLInputElement>("mihomoSpeedMaxBytesMB").value = String(Math.min(100, Math.max(1, legacyMihomoSpeedTestURLs.has(settings.mihomoSpeedTestURL || "") ? 50 : (settings.mihomoSpeedMaxBytesMB || 20))));
    syncMihomoSpeedPresetFromURL((legacyMihomoSpeedTestURLs.has(settings.mihomoSpeedTestURL || "") ? defaultMihomoSpeedTestURL : settings.mihomoSpeedTestURL) || defaultMihomoSpeedTestURL);
    syncMihomoSpeedTargetUI();
    setMihomoMode(settings.mihomoMode === "proxyip" || settings.mihomoMode === "server" ? settings.mihomoMode : "original", false);
    savedProxyIPLibrary = settings.proxyIPLibrary || "__scan_current__";
    if (savedProxyIPLibrary === "edgetunnel-example") savedProxyIPLibrary = "__scan_current__";
    if (Array.isArray(settings.proxyIPLibraryIDs)) {
      selectedProxyIPLibraryIDs = Array.from(new Set(settings.proxyIPLibraryIDs.filter((id): id is string => typeof id === "string" && (
        id === "default" || id === "all" || id === "__scan_current__" || libraries.some(item => item.id === id && librarySupportsMode(item, "proxyip"))
      )))).map(id => id === "all" ? "default" : id).slice(0, 1);
    } else {
      const legacy = savedProxyIPLibrary === "edgetunnel-example" ? "__scan_current__" : savedProxyIPLibrary;
      selectedProxyIPLibraryIDs = legacy && legacy !== "__custom_only__" ? [legacy] : [];
    }
    if (Array.isArray(settings.proxyIPCustomSourceIDs)) {
      const validCustom = new Set(customInputSources.map(item => item.id));
      selectedProxyIPCustomSourceIDs = Array.from(new Set(settings.proxyIPCustomSourceIDs.filter((id): id is string => typeof id === "string" && (id === "__manual_ip__" || validCustom.has(id)))));
    } else {
      selectedProxyIPCustomSourceIDs = [];
    }
    if (legacyProxyCandidates.length) {
      selectedProxyIPCustomSourceIDs = Array.from(new Set([...selectedProxyIPCustomSourceIDs, "__manual_ip__"]));
    }
    proxyIPUseOptimizedCandidates = settings.proxyIPUseOptimizedCandidates !== false;
    mihomoUseOptimizedCandidates = settings.mihomoUseOptimizedCandidates !== false;
    mihomoUsePreviousProxyIPCandidates = settings.mihomoUsePreviousProxyIPCandidates !== false;
    if (!selectedProxyIPLibraryIDs.length && !selectedProxyIPCustomSourceIDs.length && !Array.isArray(settings.proxyIPLibraryIDs)) {
      selectedProxyIPLibraryIDs = ["__scan_current__"];
    }
    const savedProxyIPTag = settings.proxyIPLibraryTag;
    activeProxyIPTag = savedProxyIPTag === "__custom__" || savedProxyIPTag === "all" || proxyIPTagChoices.includes(savedProxyIPTag || "")
      ? (savedProxyIPTag || "all") : (selectedProxyIPCustomSourceIDs.length && !selectedProxyIPLibraryIDs.length ? "__custom__" : "all");
    const optimizedCandidatesAvailable = qualifiedCDNCandidateEndpoints().length > 0;
    const previousCandidatesAvailable = previousProxyIPCandidateEndpoints().length > 0;
    const savedModeHasQuickPreset = settings.taskMode === "proxyip"
      ? proxyIPUseOptimizedCandidates && optimizedCandidatesAvailable
      : settings.taskMode === "mihomo" && (settings.mihomoMode === "proxyip" || settings.mihomoMode === "server")
        ? ((mihomoUseOptimizedCandidates && optimizedCandidatesAvailable)
          || (mihomoUsePreviousProxyIPCandidates && previousCandidatesAvailable))
        : false;
    if (savedModeHasQuickPreset) activeProxyIPTag = "all";
    persistActiveLibraryCategory(activeLibraryCategory);
    updateProxyIPCandidatePresetButtons();
    renderProxyIPLibraryFilters();
    renderProxyIPLibraryOptions();
    if (settings.taskMode === "proxyip") setTaskMode("proxyip");
    else if (settings.taskMode === "mihomo") setTaskMode("mihomo");
    settingsReady = true;
    if (migrateTCPAttempts) scheduleSettingsSave();
    // If the persisted derived node state was stale/missing, reparse the raw
    // mixed input so URL subscriptions and hand-entered nodes survive restart.
    if (!subscriptionStateRestored && subscriptionInput.value.trim()) {
      void parseSubscriptionInput(false).then(() => scheduleSettingsSave());
    }
  } catch (error) {
    applyDefaults(fallbackOptions);
    hydrateManualScanPresetOverrides();
    byId<HTMLSelectElement>("workerAPIChoice").value = "wasmer";
    setValue("workerEndpoint", "");
    setValue("workerToken", "");
    syncWorkerEndpointVisibility();
    settingsReady = true;
    addLog(`读取配置失败，已使用默认配置：${String(error)}`);
  }
}

function collectAppSettings(): ScanOptions {
  return {
    ...readOptions(),
    workerEndpoint: normalizeProxyCheckEndpoint(workerEndpointInput.value),
    workerToken: workerEndpointInput.value.trim() ? workerTokenInput.value.trim() : "",
    workerProvider: "auto",
    workerAPIChoice: workerAPIChoiceSelect.value as ScanOptions["workerAPIChoice"],
    proxyIPCandidates: "",
    mihomoServerFallbackCandidates: byId<HTMLTextAreaElement>("mihomoServerFallbackCandidates").value,
    subscriptionInput: byId<HTMLTextAreaElement>("subscriptionInput").value,
    mihomoSubscriptionState: serializeMihomoSubscriptionState(),
    proxyIPLibrary: selectedProxyIPLibraryIDs[0] || savedProxyIPLibrary || "__custom_only__",
    proxyIPLibraryIDs: [...selectedProxyIPLibraryIDs],
    proxyIPCustomSourceIDs: [...selectedProxyIPCustomSourceIDs],
    proxyIPLibraryTag: activeProxyIPTag,
    proxyIPUseOptimizedCandidates,
    mihomoUseOptimizedCandidates,
    mihomoUsePreviousProxyIPCandidates,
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
  settingsSaveTimer = setTimeout(() => {
    settingsSaveTimer = undefined;
    void saveAppSettings();
  }, 350);
}

async function startScan() {
  if (running) return;
  restoreLiveLibrarySelection();
  const options = readOptions();
  options.locale = getCurrentLocale();
  // Manual IPs and custom files/URLs belong exclusively to the custom
  // category. The IP text box is shared across categories, so its contents
  // must not silently become extra targets for a built-in library scan.
  const isCustomCategory = activeLibraryCategory === "custom";
  const selectedCDNManualLists = isCustomCategory ? selectedManualIPLists("cdn") : [];
  const selectedCDNManualCandidates = mergeCandidateInputs(...selectedCDNManualLists.map(item => parseManualCandidateInput(item.source)));
  const hasSelectedManualIP = isCustomCategory && selectedCDNManualCandidates.length > 0;
  const hasSelectedBuiltInLibrary = !isCustomCategory && options.inputFiles.length > 0;
  const hasSelectedCustomSource = isCustomCategory && options.inputSources.length > 0;
  if (!hasSelectedManualIP && !hasSelectedBuiltInLibrary && !hasSelectedCustomSource) {
    addLog("请至少选择一个 IP 库、勾选自定义来源，或输入需要直接检测的 IP。");
    focusMobileControl("libraryPickerTrigger");
    return;
  }
  const invalidOption = firstInvalidCDNOption();
  if (invalidOption) {
    addLog(`检测参数无效：${invalidOption.label}${invalidOption.reason}。`);
    focusMobileControl(invalidOption.id);
    return;
  }
  const selectedCarrierCIDRs = options.inputFiles
    .map(id => libraries.find(library => library.id === id))
    .filter((library): library is IPLibraryInfo => library !== undefined
      && isCarrierCIDRSource(library));
  if (selectedCarrierCIDRs.length > 0) {
    const selectedNames = selectedCarrierCIDRs.map(library => library.label).filter(Boolean);
    const warningLines = [
      "网海茫茫，抽样寻针；扫描耗时，未必有获。",
      "网络有界，运营有规；宽带运营商或目标运营商，可能限速、封禁。",
      selectedNames.length ? `本次选择：${selectedNames.join("、")}` : "",
      "继续即表示你已了解风险，并愿意自行承担后果。",
    ].filter(Boolean);
    const accepted = await showMobileNetworkConfirm(warningLines, {
      kicker: "扫描前提醒",
      title: "运营商网段扫描提醒",
      cancelLabel: "取消扫描",
      continueLabel: "确认并继续",
      poetic: true,
    });
    if (!accepted) {
      addLog("已取消运营商网段盲扫；本次检测未启动，已有结果保持不变。");
      return;
    }
  }
  const hadPreviousResults = lastSummary !== null;
  const cdnHistoryLibraryLabels = isCustomCategory
    ? [
        ...selectedCustomInputSources().map(formatCustomInputHistorySourceLabel),
        ...selectedCDNManualLists.map(formatCustomInputHistorySourceLabel),
      ]
    : options.inputFiles.map(id => `${libraryCategoryLabel(activeLibraryCategory)} - ${selectedLibraryLabel(id)}`);
  const cdnHistoryLibraryLabel = Array.from(new Set(cdnHistoryLibraryLabels.filter(Boolean))).join("、")
    || (hasSelectedManualIP ? "自定义 - 手动 IP - 默认列表" : "来源未记录");
  activeRunRouteDetectionEnabled = options.premiumRouteTraceEnabled === true;
  beginResultRun("cdn", hadPreviousResults, cdnHistoryLibraryLabel);
  lastScanRequestNum = options.requestNum;
  lastScanDownloadTestAll = options.downloadTestAll;
  byId<HTMLElement>("metricQualifiedLimit").hidden = true;
  setResultMode("cdn");
  updateResultActions();
  resetRunLogs();
  setResultRunPlaceholder("cdn", hadPreviousResults, "正在执行连接检测、测速及后续信息补充。");
  byId<HTMLElement>("dockProgress").style.width = "0%";
  startButton.style.setProperty("--scan-progress", "0%");
  mobileDockPercent.textContent = "0%";
  byId<HTMLElement>("dockPercent").textContent = "0%";
  setRunning(true, true);
  activateResultsView(true);
  addLog("正在准备测速任务...");
  // Keep the full picker state in settings, but send only the active
  // category's effective sources to the scanner.
  const scanOptions: ScanOptions = {
    ...options,
    inputFile: "",
    inputFiles: isCustomCategory ? [] : [...options.inputFiles],
    inputSources: isCustomCategory ? [...options.inputSources] : [],
    // These are persisted picker metadata, not executable scan inputs.
    // The effective custom inputs are already represented by inputSources
    // and the explicitly enabled directIP value above.
    customSources: [],
    selectedCustomSourceIDs: [],
    directIP: hasSelectedManualIP ? selectedCDNManualCandidates.join("\n") : "",
    manualIPSelected: hasSelectedManualIP,
  };
  try {
    await saveAppSettings();
    setRunning(true);
    await ScanService.Start(scanOptions as Parameters<typeof ScanService.Start>[0]);
    addLog("检测任务已接收，正在准备 IP 列表。");
  } catch (error) {
    finishResultRun("cdn", hadPreviousResults);
    lastRunEndedWithoutSummary = true;
    setRunning(false);
    if (hadPreviousResults) showPreservedResultSummary("cdn", "CDN 检测启动失败；本次没有生成新结果，已恢复上次结果。");
    else showInterruptedResultState("cdn", "CDN 检测启动失败，尚未生成结果。请查看日志后重试。");
    setMobileTab("config");
    scrollWorkspaceIntoView("config");
    addLog(`启动失败：${String(error)}`);
    dispatchSystemNotification("CDN 检测启动失败", String(error));
  }
}

function validateIPInfoConcurrency(): boolean {
  const concurrency = Number(value("ipInfoConcurrency"));
  if (!Number.isSafeInteger(concurrency) || concurrency < 1 || concurrency > 64) {
    addLog("运营商信息查询并发无效：请输入 1–64 之间的整数。");
    focusMobileControl("ipInfoConcurrency");
    return false;
  }
  return true;
}

async function startProxyIPScan() {
  if (running || !validateIPInfoConcurrency()) return;
  restoreLiveLibrarySelection();
  // Normalize and validate the endpoint synchronously before taking the UI
  // into a running state. No remote work has started if this check fails.
  let endpoint = normalizeProxyCheckEndpoint(selectedProxyCheckEndpoint());
  const token = selectedProxyCheckToken();
  let endpointURL: URL | null = null;
  if (endpoint) {
    try {
      endpointURL = parseProxyCheckEndpoint(endpoint);
      endpoint = endpointURL.href;
    } catch (error) {
      const message = error instanceof Error ? error.message : String(error);
      addLog(`检测服务地址无效：${message}`);
      focusMobileControl("workerEndpoint");
      return;
    }
  }

  const hadPreviousResults = lastProxyIPSummary !== null;
  const routeTraceEnabled = checked("proxyIPPremiumRouteTraceEnabled");
  activeRunRouteDetectionEnabled = routeTraceEnabled;
  let sourceLabel = proxyIPSelectionLabel();

  // Show immediate feedback before awaiting address-book downloads / parsing.
  // This also makes failures during candidate preparation visible as a task
  // outcome instead of leaving the user with an apparently unresponsive button.
  beginResultRun("proxyip", hadPreviousResults, proxyIPHistorySourceLabel(sourceLabel || "来源未记录"));
  updateScanResultImportButton();
  resultSort = null;
  setResultMode("proxyip");
  updateSortHeaders();
  resetRunLogs();
  setResultRunPlaceholder("proxyip", hadPreviousResults, "正在读取候选地址库并准备检测任务。");
  byId<HTMLElement>("dockProgress").style.width = "0%";
  startButton.style.setProperty("--scan-progress", "0%");
  mobileDockPercent.textContent = "0%";
  byId<HTMLElement>("dockPercent").textContent = "0%";
  byId<HTMLElement>("dockState").textContent = "正在读取 ProxyIP 候选来源";
  byId<HTMLElement>("dockDetail").textContent = "正在下载、解析所选地址库并合并候选地址…";
  byId<HTMLElement>("proxyipStatus").textContent = "正在读取所选候选来源…";
  proxyIPProgressTotal = 0;
  setRunning(true, true);
  activateResultsView(true);

  const manualCandidates: string[] = [];
  let libraryCandidates: string[] = [];
  let libraryReadError = "";
  try {
    const selected = await readSelectedProxyIPLibraryCandidates();
    libraryCandidates = selected.candidates;
    sourceLabel = selected.label;
  } catch (error) {
    libraryReadError = error instanceof Error ? error.message : String(error);
    byId<HTMLElement>("proxyipStatus").textContent = `候选来源读取失败：${libraryReadError}`;
    finishPreflightDeclined(
      "proxyip",
      `候选来源读取失败：${libraryReadError}。本次 ProxyIP 检测未启动。`,
      true,
    );
    return;
  }

  const candidates = mergeCandidateInputs(manualCandidates, libraryCandidates);
  const input = candidates.join("\n");
  if (!input.trim()) {
    const message = "候选地址为空，请先完成 CDN 优选、上次 ProxyIP 检测，或关闭快捷来源后选择地址库 / 添加自定义 IP。";
    byId<HTMLElement>("proxyipStatus").textContent = message;
    finishPreflightDeclined("proxyip", message, true);
    return;
  }

  proxyIPProgressTotal = candidates.length;
  byId<HTMLElement>("metricTotal").textContent = proxyIPProgressTotal.toLocaleString();
  byId<HTMLElement>("metricAlive").textContent = "0";
  byId<HTMLElement>("metricQualified").textContent = "0";
  currentHistoryLibraryLabelByMode.proxyip = proxyIPHistorySourceLabel(sourceLabel || "来源未记录");

  // The remote ProxyIP API may rely on the current system proxy. Keep the
  // button in its preparing state while the mobile confirmation is displayed.
  if (!(await confirmMobileNetworkCaveat("proxyip", false))) {
    finishPreflightDeclined(
      "proxyip",
      "已取消网络环境 / 流量确认；本次 ProxyIP 检测没有启动，旧结果保持不变。",
      false,
    );
    return;
  }

  const detectedProvider = detectProxyCheckProvider(endpointURL);
  addLog(`检测 API：${detectedProvider}。候选优先级按手动输入、所选地址库排列；实际连通性由远程 ProxyIP 检测服务判定。${libraryReadError ? `地址库读取异常：${libraryReadError}。` : ""}${manualCandidates.length
    ? `手动候选 ${manualCandidates.length} 个优先，随后尝试「${sourceLabel}」中的 ${libraryCandidates.length} 个地址。`
    : `直接使用所选地址库「${sourceLabel}」中的 ${libraryCandidates.length} 个地址。`}`);

  try {
    await saveAppSettings();
    setRunning(true);
    await ScanService.CheckProxyIPInput(`@start|${JSON.stringify({ endpoint, token, provider: "auto", input, routeTraceEnabled, locale: getCurrentLocale() })}`);
    byId<HTMLElement>("proxyipStatus").textContent = "ProxyIP 检测任务已启动。可使用底部停止按钮取消。";
  } catch (error) {
    finishResultRun("proxyip", hadPreviousResults);
    lastRunEndedWithoutSummary = true;
    setRunning(false);
    const message = `ProxyIP 任务启动失败：${String(error)}`;
    if (hadPreviousResults) showPreservedResultSummary("proxyip", "ProxyIP 任务启动失败；本次没有生成新结果，已恢复上次结果。");
    else showInterruptedResultState("proxyip", "ProxyIP 任务启动失败，尚未生成结果。请查看日志后重试。");
    setMobileTab("config");
    scrollWorkspaceIntoView("config");
    addLog(message);
    dispatchSystemNotification("ProxyIP 任务启动失败", String(error));
  }
}

async function startCDNProxyIPCheck(): Promise<boolean> {
  const routeTraceEnabled = checked("premiumRouteTraceEnabled");
  activeRunRouteDetectionEnabled = routeTraceEnabled;
  const previousCDN = reusableCDNSummary();
  if (running || !previousCDN || !previousCDN.results.length) {
    addLog("未确认项验证无法启动：CDN 结果不可用或已有检测任务运行。");
    return false;
  }
  // Keep CDN's ProxyIP follow-up on the same endpoint normalization path as ProxyIP scans.
  let endpoint = normalizeProxyCheckEndpoint(selectedProxyCheckEndpoint());
  const token = selectedProxyCheckToken();
  let endpointURL: URL | null = null;
  if (endpoint) {
    try {
      endpointURL = parseProxyCheckEndpoint(endpoint);
      endpoint = endpointURL.href;
    } catch (error) {
      const message = error instanceof Error ? error.message : String(error);
      addLog(`检测服务地址无效：${message}`);
      focusMobileControl("workerEndpoint");
      return false;
    }
  }
  const eligible = previousCDN.results.filter(item =>
    !(item.cloudflareIPKnown && item.cloudflareOfficial) && item.proxyIPStatus !== "valid",
  );
  const candidates = Array.from(new Set(eligible.map(formatEndpoint)));
  if (!candidates.length) {
    addLog("当前 CDN 结果均已确认或无需检测，没有需要补充验证的候选地址。");
    return false;
  }
  // Only results from the default CDN Trace probe can be reused. Custom SNI
  // scans are not equivalent and must be independently checked by ProxyIP.
  const traceConfirmedCandidates = previousCDN.proxyIPTraceCompatible
    ? Object.fromEntries(eligible
      .filter(item => item.tls === true)
      .map(item => [formatEndpoint(item), item.dataCenter] as const)
      .filter(([candidate]) => candidate.length > 0))
    : {};
  try {
    lastRunPreservedPreviousResults = false;
    lastRunEndedWithoutSummary = false;
    // Change both the inline action and the main dock immediately; settings
    // persistence must not delay the first visible acknowledgement.
    setCDNProxyIPButtonState("loading");
    setRunning(true, true);
    byId<HTMLElement>("dockState").textContent = "CDN ProxyIP 检测准备中";
    byId<HTMLElement>("dockDetail").textContent = `正在准备验证 ${candidates.length} 个 CDN 地址的反代能力`;
    byId<HTMLElement>("metricOutput").textContent = "ProxyIP 检测准备中";
    addLog(`手动验证 ${candidates.length} 个尚未确认的 CDN 候选；优先进行本地检测，必要时才使用在线 API 兜底（${detectProxyCheckProvider(endpointURL)}）。`);
    const routeTraceIPs = routeTraceEnabled
      ? previousCDN.results.filter(item => !item.premiumRouteStatus).map(item => item.ip)
      : [];
    await saveAppSettings();
    setRunning(true);
    byId<HTMLElement>("dockState").textContent = "CDN ProxyIP 检测中";
    byId<HTMLElement>("dockDetail").textContent = `正在检测 ${candidates.length} 个 CDN 地址的反代能力`;
    byId<HTMLElement>("metricOutput").textContent = "ProxyIP 检测进行中";
    await ScanService.CheckProxyIPInput(`@start|${JSON.stringify({ endpoint, token, provider: "auto", input: candidates.join("\n"), mode: "cdn", routeTraceIPs, routeTraceEnabled, traceConfirmedCandidates, locale: getCurrentLocale() })}`);
    return true;
  } catch (error) {
    setRunning(false);
    setCDNProxyIPButtonState("check");
    addLog(`CDN ProxyIP 检测启动失败：${String(error)}`);
    dispatchSystemNotification("CDN ProxyIP 检测启动失败", String(error));
    return false;
  }
}

function parseManualCandidateInput(value: string): string[] {
  return Array.from(new Set(value.split(/[\s,;]+/).map(item => item.trim()).filter(Boolean)));
}

// Decimal-string arithmetic keeps exact CIDR counts (including IPv6 /64 and
// larger ranges) without BigInt, which may be unavailable in older WebViews.
const manualIPPowerOfTwo: string[] = ["1"];

function addManualIPCounts(left: string, right: string): string {
  let i = left.length - 1;
  let j = right.length - 1;
  let carry = 0;
  let result = "";
  while (i >= 0 || j >= 0 || carry > 0) {
    const a = i >= 0 ? left.charCodeAt(i) - 48 : 0;
    const b = j >= 0 ? right.charCodeAt(j) - 48 : 0;
    const sum = a + b + carry;
    result = String(sum % 10) + result;
    carry = Math.floor(sum / 10);
    i -= 1;
    j -= 1;
  }
  return result;
}

function manualIPPowerOfTwoCount(exponent: number): string {
  while (manualIPPowerOfTwo.length <= exponent) {
    const previous = manualIPPowerOfTwo[manualIPPowerOfTwo.length - 1];
    manualIPPowerOfTwo.push(addManualIPCounts(previous, previous));
  }
  return manualIPPowerOfTwo[exponent];
}

function isManualIPv4Address(value: string): boolean {
  const octets = value.split(".");
  return octets.length === 4 && octets.every(part => /^\d{1,3}$/.test(part) && Number(part) <= 255);
}

function isManualIPv6Address(value: string): boolean {
  if (!value.includes(":") || value.includes("%") || value.includes(":::")) return false;
  const compressionIndex = value.indexOf("::");
  if (compressionIndex >= 0 && value.indexOf("::", compressionIndex + 2) >= 0) return false;
  if (compressionIndex < 0 && (value.startsWith(":") || value.endsWith(":"))) return false;
  const groups = value.split(":" ).filter(Boolean);
  let groupCount = 0;
  for (let index = 0; index < groups.length; index += 1) {
    const group = groups[index];
    if (group.includes(".")) {
      if (index !== groups.length - 1 || !isManualIPv4Address(group)) return false;
      groupCount += 2;
    } else {
      if (!/^[0-9a-f]{1,4}$/i.test(group)) return false;
      groupCount += 1;
    }
  }
  return compressionIndex >= 0 ? groupCount < 8 : groupCount === 8;
}

function normalizeManualIPCountToken(raw: string): string {
  let token = raw.toLowerCase();
  const bracketed = token.match(/^\[([^\]]+)\](?::\d+)?(?:\/(\d+))?$/);
  if (bracketed) token = bracketed[1] + (bracketed[2] ? `/${bracketed[2]}` : "");
  // A port is only stripped from dotted IPv4/domain-style tokens. Unbracketed
  // IPv6 is left intact because its colons are part of the address.
  const colonCount = (token.match(/:/g) || []).length;
  if (!token.startsWith("[") && token.includes(".") && colonCount === 1 && /:\d+(?:\/\d+)?$/.test(token)) {
    token = token.replace(/:\d+(?=\/|$)/, "");
  }
  return token;
}

// Count addresses represented by plain IPs, IPv4 wildcards and CIDR prefixes.
// Exact duplicate tokens are counted once; overlapping but differently written
// ranges are not merged, so this remains an estimate of the entered rules.
function estimateManualIPCount(value: string): string {
  const tokens = parseManualCandidateInput(value);
  const seen = new Set<string>();
  let total = "0";
  for (const raw of tokens) {
    const duplicateKey = raw.toLowerCase();
    if (seen.has(duplicateKey)) continue;
    seen.add(duplicateKey);
    const token = normalizeManualIPCountToken(raw);

    const slash = token.lastIndexOf("/");
    let count = "1";
    if (slash >= 0) {
      const host = token.slice(0, slash);
      const prefixText = token.slice(slash + 1);
      if (!/^\d+$/.test(prefixText)) continue;
      const prefix = Number(prefixText);
      if (host.includes(":")) {
        if (!isManualIPv6Address(host) || prefix < 0 || prefix > 128) continue;
        count = manualIPPowerOfTwoCount(128 - prefix);
      } else {
        if (!isManualIPv4Address(host) || prefix < 0 || prefix > 32) continue;
        count = manualIPPowerOfTwoCount(32 - prefix);
      }
    } else if (token.includes(".")) {
      const octets = token.split(".");
      const wildcardPattern = /^(?:x|\*|\+|\?)$/;
      if (octets.length === 4 && octets.every(part => wildcardPattern.test(part) || (/^\d{1,3}$/.test(part) && Number(part) <= 255))) {
        const wildcardCount = octets.filter(part => wildcardPattern.test(part)).length;
        count = manualIPPowerOfTwoCount(wildcardCount * 8);
      }
    } else if (token.includes(":")) {
      // A literal IPv6 address represents one candidate; CIDR expansion is
      // handled above. Keep unsupported host text at the legacy estimate of 1.
      if (isManualIPv6Address(token)) count = "1";
    }
    total = addManualIPCounts(total, count);
  }
  return total;
}

function formatManualIPCount(value: string): string {
  return value.replace(/\B(?=(\d{3})+(?!\d))/g, ",");
}

function updateManualIPCount(): void {
  const counter = byId<HTMLElement>("manualIPCount");
  if (!counter) return;
  const count = estimateManualIPCount(byId<HTMLTextAreaElement>("directIP").value);
  const label = t("预计 {count} 个 IP").replace("{count}", formatManualIPCount(count));
  counter.textContent = label;
  counter.title = label;
}

function mergeCandidateInputs(...groups: string[][]): string[] {
  const result: string[] = [];
  const seen = new Set<string>();
  for (const group of groups) {
    for (const raw of group) {
      const candidate = raw.trim();
      const key = candidate.toLowerCase();
      if (!candidate || seen.has(key)) continue;
      seen.add(key);
      result.push(candidate);
    }
  }
  return result;
}

async function readSelectedProxyIPLibraryCandidates(): Promise<{ candidates: string[]; label: string }> {
  const quickGroups: string[][] = [];
  const quickLabels: string[] = [];
  if (taskMode === "proxyip" && proxyIPUseOptimizedCandidates) {
    const optimized = qualifiedCDNCandidateEndpoints();
    if (optimized.length) {
      quickGroups.push(optimized);
      quickLabels.push("优选 IP");
    }
  }
  if (taskMode === "mihomo") {
    if (mihomoUseOptimizedCandidates) {
      const optimized = qualifiedCDNCandidateEndpoints();
      if (optimized.length) {
        quickGroups.push(optimized);
        quickLabels.push("优选 IP");
      }
    }
    if (mihomoUsePreviousProxyIPCandidates) {
      const previous = previousProxyIPCandidateEndpoints();
      if (previous.length) {
        quickGroups.push(previous);
        quickLabels.push("上次 ProxyIP 结果");
      }
    }
  }
  if (quickGroups.length) {
    const candidates = mergeCandidateInputs(...quickGroups);
    if (!candidates.length) {
      throw new Error("快捷来源当前没有可用地址；请先完成对应检测，或关闭上方快捷来源按钮后选择地址库。");
    }
    return { candidates, label: quickLabels.join(" + ") };
  }

  const customView = activeProxyIPTag === "__custom__";
  const libraryIDs = customView ? [] : [...selectedProxyIPLibraryIDs];
  const customIDs = customView ? [...selectedProxyIPCustomSourceIDs] : [];
  const label = proxyIPSelectionLabel();
  const candidates: string[] = [];
  const failures: string[] = [];

  const selectedManualLists = customInputSources.filter(item => item.kind === "manual" && customIDs.includes(item.id));
  for (const list of selectedManualLists) candidates.push(...parseManualCandidateInput(list.source));

  const customSources = customInputSources.filter(item => item.kind !== "manual" && customIDs.includes(item.id)).map(item => item.source);
  if (customSources.length) {
    try {
      const response = await ScanService.CheckProxyIPInput(`@custom|${JSON.stringify(customSources)}`) as ProxyIPCheckItem[];
      candidates.push(...response.map(item => item.candidate).filter(Boolean));
    } catch (error) {
      failures.push(`自定义来源：${error instanceof Error ? error.message : String(error)}`);
    }
  }

  for (const id of libraryIDs) {
    try {
      if (id === "__scan_current__") {
        const previousCDN = reusableCDNSummary();
        if (!previousCDN?.results?.length) throw new Error("尚无可复用的 CDN 扫描结果；请先完成一次 CDN 检测。");
        candidates.push(...previousCDN.results.map(item => `${item.ip.includes(":") ? `[${item.ip}]` : item.ip}:${item.port}`));
        continue;
      }
      if (id === "default" || id === "all") {
        const response = await ScanService.CheckProxyIPInput("@default") as ProxyIPCheckItem[];
        candidates.push(...response.map(item => item.candidate).filter(Boolean));
        continue;
      }
      const port = firstSelectedDefaultPort();
      const response = await ScanService.CheckProxyIPInput(`@library|${port}|${id}`) as ProxyIPCheckItem[];
      candidates.push(...response.map(item => item.candidate).filter(Boolean));
    } catch (error) {
      failures.push(`${proxyIPLibraryLabelForID(id)}：${error instanceof Error ? error.message : String(error)}`);
    }
  }

  const merged = mergeCandidateInputs(candidates);
  if (!merged.length && failures.length) throw new Error(`候选来源读取失败：${failures.join("；")}`);
  if (!merged.length) throw new Error("没有可用候选地址，请勾选来源或添加手动 IP。");
  if (failures.length) addLog(`部分 ProxyIP 来源读取失败：${failures.join("；")}`);
  return { candidates: merged, label };
}

async function loadSelectedMihomoCandidates(mode: MihomoMode): Promise<{ candidates: string[]; sourceLabel: string }> {
  const manual: string[] = [];
  // Keep the UI-side candidate cap in sync with the backend. A small legacy
  // cap of three silently discarded the rest of a user's available ProxyIP
  // list before Mihomo could try the sequential fallback chain.
  const limit = mode === "proxyip" ? 50 : Number.MAX_SAFE_INTEGER;
  const prioritizedManual = manual.slice(0, limit);
  let library: string[] = [];
  let label = proxyIPSelectionLabel();
  let libraryError = "";
  if (prioritizedManual.length < limit) {
    try {
      const selected = await readSelectedProxyIPLibraryCandidates();
      library = selected.candidates.slice(0, Math.max(0, limit - prioritizedManual.length));
      label = selected.label;
    } catch (error) {
      libraryError = error instanceof Error ? error.message : String(error);
      if (!prioritizedManual.length) throw error;
    }
  }
  const merged = mergeCandidateInputs(prioritizedManual, library);
  if (!merged.length) throw new Error(libraryError || "没有可用候选地址，请粘贴 IP 或选择有效的地址库。");
  byId<HTMLElement>("proxyipLibraryStatus").textContent = `${manual.length ? `手动候选 ${prioritizedManual.length} 个优先；` : ""}使用「${label}」${library.length ? `补充 ${library.length} 个` : ""}${libraryError ? `；地址库读取失败，已仅使用手动候选：${libraryError}` : ""}`;
  if (libraryError) addLog(`部分 ProxyIP 来源读取失败；Mihomo 将继续使用手动候选：${libraryError}`);
  return { candidates: merged, sourceLabel: label || "来源未记录" };
}

function syncSubscriptionTextFromCards(statusMessage?: string) {
  // The textarea is an immutable raw-input view, not a YAML serializer for the
  // parsed cards. Card edits/deletes update subscriptionNodes and the local
  // persisted state; switching back to text always shows exactly what the user
  // entered (including original remote subscription URLs).
  subscriptionParsedInput = subscriptionInput.value.trim();
  subscriptionParseRevision++;
  if (subscriptionParseTimer) clearTimeout(subscriptionParseTimer);
  scheduleSettingsSave();
  if (statusMessage) {
    subscriptionParseStatus.textContent = statusMessage;
    subscriptionParseStatus.hidden = false;
  }
}

function buildMihomoInputFromSubscriptionNodes(nodes: SubscriptionNode[]): string {
  const rawURIs = nodes.map(node => node.rawURI?.trim() || "").filter(Boolean);
  const yamlNodes = nodes.filter(node => !node.rawURI?.trim() && node.configYAML?.trim());
  const parts: string[] = [];
  if (rawURIs.length) parts.push(rawURIs.join("\n"));
  if (yamlNodes.length) {
    const entries = yamlNodes.map(node => node.configYAML.trim().split(/\r?\n/).map((line, index) =>
      index === 0 ? `  - ${line}` : `    ${line}`
    ).join("\n"));
    parts.push(`proxies:\n${entries.join("\n")}`);
  }
  return parts.join("\n---\n");
}

function buildMihomoSubscriptionInputGroups(nodes: SubscriptionNode[]): MihomoSubscriptionInputGroup[] {
  const grouped = new Map<string, SubscriptionNode[]>();
  for (const node of nodes) {
    const source = (node.source || "本地配置").trim() || "本地配置";
    const items = grouped.get(source) || [];
    items.push(node);
    grouped.set(source, items);
  }
  const groups: MihomoSubscriptionInputGroup[] = [];
  for (const [source, items] of grouped) {
    const rawURIs = items.map(node => node.rawURI?.trim() || "").filter(Boolean);
    const yamlNodes = items.filter(node => !node.rawURI?.trim() && node.configYAML?.trim());
    const parts: string[] = [];
    if (rawURIs.length) parts.push(rawURIs.join("\n"));
    if (yamlNodes.length) {
      const entries = yamlNodes.map(node => node.configYAML.trim().split(/\r?\n/).map((line, index) =>
        index === 0 ? `  - ${line}` : `    ${line}`
      ).join("\n"));
      parts.push(`proxies:\n${entries.join("\n")}`);
    }
    const data = parts.join("\n---\n").trim();
    if (data) groups.push({ source, data });
  }
  return groups;
}

function cdnDownloadTestEnabled(summary: ScanSummary): boolean {
  if (typeof summary.speedTestEnabled === "boolean") return summary.speedTestEnabled;
  // Older cached summaries did not expose this setting. A real sample or a
  // recorded speed error means a speed test ran; all-zero, error-free samples
  // are the legacy representation of a disabled download test.
  return summary.results.some(item => item.speedTested && (item.downloadSpeed > 0 || Boolean(item.speedError)));
}

function reusableCDNCandidateResults(summary: ScanSummary): ScanResult[] {
  const results = summary.results || [];
  return cdnDownloadTestEnabled(summary) ? results.filter(item => item.qualified) : results;
}

function qualifiedCDNCandidateEndpoints(): string[] {
  const summary = reusableCDNSummary();
  if (!summary?.results?.length) return [];
  return sortedResults(reusableCDNCandidateResults(summary))
    .map(item => {
      const host = item.ip.includes(":") ? `[${item.ip}]` : item.ip;
      return item.port ? `${host}:${item.port}` : host;
    });
}

function defaultMihomoServerFallbackCandidates(): string[] {
  // Last resort only: reuse the first CDN candidates that match the current
  // test mode (qualified when tested, otherwise all connectivity-available).
  const summary = reusableCDNSummary();
  if (!summary?.results?.length) return [];
  const ranked = sortedResults(reusableCDNCandidateResults(summary));
  return Array.from(new Set(ranked.map(item => {
    const host = item.ip.includes(":") ? `[${item.ip}]` : item.ip;
    return item.port ? `${host}:${item.port}` : host;
  }))).slice(0, 12);
}

function setMihomoPreparationProgress(percent: number, state: string, detail: string) {
  const next = Math.max(mihomoProgressMax, Math.min(14, Math.max(0, Math.round(percent))));
  mihomoProgressMax = next;
  byId<HTMLElement>("dockProgress").style.width = `${next}%`;
  startButton.style.setProperty("--scan-progress", `${next}%`);
  mobileDockPercent.textContent = `${next}%`;
  byId<HTMLElement>("dockPercent").textContent = `${next}%`;
  byId<HTMLElement>("dockState").textContent = state;
  byId<HTMLElement>("dockDetail").textContent = detail;
}

async function startMihomoScan() {
  if (running || !validateIPInfoConcurrency()) return;
  restoreLiveLibrarySelection();
  mihomoProgressMax = 0;
  const subscription = subscriptionInput.value.trim();
  const hasCurrentParsedNodes = subscriptionNodes.length > 0 && subscriptionParsedInput === subscription;
  if (!subscription && !hasCurrentParsedNodes) {
    addLog("请先填写订阅 URL、节点 URI、Base64 或 Mihomo YAML，或通过节点卡片添加订阅。");
    focusMobileControl("subscriptionInput");
    return;
  }
  if (subscriptionParseTimer) clearTimeout(subscriptionParseTimer);
  const needsSubscriptionParse = Boolean(subscription && subscriptionParsedInput !== subscription);
  const hadPreviousResults = lastMihomoSummary !== null;
  setResultMode("mihomo");
  resetRunLogs();
  setResultRunPlaceholder("mihomo", hadPreviousResults, "正在准备订阅、代理节点和检测任务。");
  byId<HTMLElement>("dockProgress").style.width = "0%";
  startButton.style.setProperty("--scan-progress", "0%");
  mobileDockPercent.textContent = "0%";
  byId<HTMLElement>("dockPercent").textContent = "0%";
  setRunning(true, true);
  activateResultsView(true);
  if (needsSubscriptionParse) {
    byId<HTMLElement>("dockState").textContent = "下载并解析订阅";
    byId<HTMLElement>("dockDetail").textContent = "正在获取订阅内容，随后解析 URI / YAML 节点…";
  }
  if (needsSubscriptionParse) {
    try {
      await parseSubscriptionInput(true);
    } catch (error) {
      finishPreflightDeclined("mihomo", `订阅获取或解析失败：${String(error)}；本次 Mihomo 实测未启动。`);
      return;
    }
  } else {
    try {
      await subscriptionParsePromise;
    } catch (error) {
      finishPreflightDeclined("mihomo", `订阅解析失败：${String(error)}；本次 Mihomo 实测未启动。`);
      return;
    }
  }
  if (!subscriptionNodes.length) {
    finishPreflightDeclined("mihomo", "没有可用于检测的节点；Mihomo 实测未启动，已恢复上次结果（如有）。");
    focusMobileControl("subscriptionInput");
    return;
  }
  if (starting) {
    setMihomoPreparationProgress(9, "订阅解析完成", `已识别 ${subscriptionNodes.length} 个节点，正在准备真实代理检测…`);
  }
  let replacementCandidates: string[] = [];
  let mihomoHistoryLibraryLabel = "未使用 IP 库（原始订阅节点）";
  if (mihomoMode !== "original") {
    setMihomoPreparationProgress(10, "加载替换候选", "正在合并手动候选与所选地址库…");
    try {
      const preparedCandidates = await loadSelectedMihomoCandidates(mihomoMode);
      replacementCandidates = preparedCandidates.candidates;
      mihomoHistoryLibraryLabel = preparedCandidates.sourceLabel;
      setMihomoPreparationProgress(12, "候选准备完成", `已准备 ${replacementCandidates.length} 个候选，正在校验检测参数…`);
    } catch (error) {
      finishPreflightDeclined("mihomo", `读取所选候选地址库失败：${String(error)}；本次 Mihomo 实测未启动。`);
      focusMobileControl(activeProxyIPTag === "__custom__" ? "proxyipCustomPickerTrigger" : "proxyipLibrarySelect");
      return;
    }
  }
  const mihomoConcurrency = Number(value("mihomoConcurrency"));
  if (!Number.isSafeInteger(mihomoConcurrency) || mihomoConcurrency < 1 || mihomoConcurrency > 1000) {
    finishPreflightDeclined("mihomo", "节点并发数无效：请输入 1–1000 之间的整数。Mihomo 实测未启动。");
    focusMobileControl("mihomoConcurrency");
    return;
  }
  const mihomoSpeedEnabled = checked("mihomoSpeedTest");
  const mihomoSpeedConcurrency = Number(value("mihomoSpeedConcurrency"));
  if (mihomoSpeedEnabled && (!Number.isSafeInteger(mihomoSpeedConcurrency) || mihomoSpeedConcurrency < 1 || mihomoSpeedConcurrency > 1000)) {
    finishPreflightDeclined("mihomo", "下载测速并发数无效：请输入 1–1000 之间的整数。Mihomo 实测未启动。");
    focusMobileControl("mihomoSpeedConcurrency");
    return;
  }
  const numericLimits = [
    ["mihomoLivenessTimeoutMs", 1000, 15000, "代理拨号超时"],
    ["mihomoSpeedTimeoutMs", 1000, 15000, "下载阶段超时"],
    ["mihomoSpeedMaxBytesMB", 1, 100, "单节点下载上限"],
  ] as const;
  for (const [id, minValue, maxValue, label] of numericLimits) {
    if (!mihomoSpeedEnabled && id !== "mihomoLivenessTimeoutMs") continue;
    const parsed = Number(value(id));
    if (!Number.isSafeInteger(parsed) || parsed < minValue || parsed > maxValue) {
      finishPreflightDeclined("mihomo", `${label}无效：请输入 ${minValue}–${maxValue} 范围内的整数。Mihomo 实测未启动。`);
      focusMobileControl(id);
      return;
    }
  }
  beginResultRun("mihomo", hadPreviousResults, mihomoMode === "original"
    ? mihomoHistoryLibraryLabel
    : proxyIPHistorySourceLabel(mihomoHistoryLibraryLabel));
  setResultMode("mihomo");
  setResultRunPlaceholder("mihomo", hadPreviousResults, "正在执行真实代理测活、测速及服务检测。");
  byId<HTMLElement>("dockProgress").style.width = `${mihomoProgressMax}%`;
  startButton.style.setProperty("--scan-progress", `${mihomoProgressMax}%`);
  mobileDockPercent.textContent = `${mihomoProgressMax}%`;
  byId<HTMLElement>("dockPercent").textContent = `${mihomoProgressMax}%`;
  setRunning(true, true);
  activateResultsView(true);
  addLog(mihomoMode === "proxyip"
    ? "正在解析订阅节点并生成 ProxyIP 注入组合…"
    : mihomoMode === "server"
      ? "正在解析订阅并生成 Server 地址替换组合…"
      : "正在解析订阅原始节点并启动真实代理检测…");
  try {
    const options = collectAppSettings();
    activeRunRouteDetectionEnabled = options.mihomoPremiumRouteTraceEnabled === true;
    options.locale = getCurrentLocale();
    options.taskMode = "mihomo";
    if (mihomoMode !== "original") options.proxyIPCandidates = replacementCandidates.join("\n");
    if (mihomoMode === "proxyip" && !(options.mihomoServerFallbackCandidates || "").trim()) {
      const automaticFallbacks = defaultMihomoServerFallbackCandidates();
      if (automaticFallbacks.length) {
        options.mihomoServerFallbackCandidates = automaticFallbacks.join("\n");
        addLog(`未手动填写 Server 兜底候选，自动使用上次 CDN 优选结果中排名靠前的 ${automaticFallbacks.length} 个 IP（仅作为最后一层回退）。`);
      }
    }
    if (subscriptionNodes.length && subscriptionParsedInput === subscriptionInput.value.trim()) {
      // Keep source boundaries: each original subscription URL is evaluated
      // independently for EdgeTunnel eligibility. Mixing URL contents into
      // one flattened YAML would either hide valid EdgeTunnel subscriptions
      // or let one source influence another source's replacement permission.
      const groups = buildMihomoSubscriptionInputGroups(subscriptionNodes);
      if (!groups.length) throw new Error("已识别节点缺少可执行的 YAML/URI 配置");
      options.mihomoSubscriptionGroups = JSON.stringify(groups);
      options.subscriptionInput = buildMihomoInputFromSubscriptionNodes(subscriptionNodes);
    }
    await saveAppSettings();
    setRunning(true);
    await ScanService.Start(options as Parameters<typeof ScanService.Start>[0]);
  } catch (error) {
    finishResultRun("mihomo", hadPreviousResults);
    lastRunEndedWithoutSummary = true;
    setRunning(false);
    if (hadPreviousResults) showPreservedResultSummary("mihomo", "Mihomo 任务启动失败；本次没有生成新结果，已恢复上次结果。");
    else showInterruptedResultState("mihomo", "Mihomo 任务启动失败，尚未生成结果。请查看日志后重试。");
    setMobileTab("config");
    scrollWorkspaceIntoView("config");
    addLog(`Mihomo 任务启动失败：${String(error)}`);
    dispatchSystemNotification("Mihomo 任务启动失败", String(error));
  }
}

function updateMihomoModePills(): void {
  const modes: Array<[string, MihomoMode]> = [
    ["mihomoModeOriginal", "original"],
    ["mihomoModeProxyIP", "proxyip"],
    ["mihomoModeServer", "server"],
  ];
  for (const [id, mode] of modes) {
    byId<HTMLInputElement>(id).closest("label")?.classList.toggle("is-active", mihomoMode === mode);
  }
  const descriptions: Record<MihomoMode, string> = {
    original: "直接检测原节点，不修改配置。",
    proxyip: "注入 ProxyIP 出口后检测；订阅少于 10 个节点时逐节点尝试。",
    server: "替换入口 IP，生成组合检测；订阅少于 10 个节点时逐节点尝试。",
  };
  byId<HTMLElement>("mihomoModeDescription").textContent = descriptions[mihomoMode];
}

function setMihomoMode(mode: MihomoMode, save = true) {
  const eligibility = mode === "original" ? null : mihomoReplacementEligibility(mode);
  if (mode !== "original" && eligibility?.parsed && eligibility.eligibleCount === 0) {
    mode = "original";
    addToast("当前订阅仅支持源节点检测，替换模式暂不可用。", "warning");
  }
  mihomoMode = mode;
  byId<HTMLInputElement>("mihomoModeOriginal").checked = mode === "original";
  byId<HTMLInputElement>("mihomoModeProxyIP").checked = mode === "proxyip";
  byId<HTMLInputElement>("mihomoModeServer").checked = mode === "server";
  updateMihomoModePills();

  const showCandidates = taskMode === "proxyip" || (taskMode === "mihomo" && mode !== "original");
  byId<HTMLElement>("mihomoSettings").classList.toggle("has-candidate-source", taskMode === "mihomo" && showCandidates);
  document.querySelectorAll<HTMLElement>(".mihomo-candidate-only").forEach(element => {
    element.hidden = !showCandidates;
  });
  document.querySelectorAll<HTMLElement>(".mihomo-proxyip-server-fallback-only").forEach(element => {
    element.hidden = !(taskMode === "mihomo" && mode === "proxyip");
  });

  if (taskMode === "mihomo") {
    byId<HTMLElement>("mihomoCandidateHint").textContent = mode === "server"
      ? "入口地址来自快捷来源或所选地址库；自定义地址在添加自定义中管理。"
      : "最多 50 个候选；可用快捷来源或自定义来源。";
    byId<HTMLElement>("proxyipStatus").textContent = "";
    byId<HTMLElement>("proxyipLibraryStatus").textContent = "";
    byId<HTMLElement>("dockDetail").textContent = mode === "proxyip" ? "注入传输参数 · Mihomo 真实代理测活" : mode === "server" ? "客户端 Server 地址替换 · Mihomo 并发实测" : "订阅原始节点 · 并发实测";
    updateModeToolbar();
  }
  syncMihomoReplacementAvailability();
  const speedLabel = byId<HTMLElement>("mihomoSpeedTestLabel");
  speedLabel.textContent = t("Server 下载测速");
  syncMihomoSpeedTargetUI();
  updateProxyIPCandidatePresetButtons();
  renderProxyIPLibraryFilters();
  renderProxyIPLibraryOptions();
  updateScanResultImportButton();
  if (save) scheduleSettingsSave();
}

function setTaskMode(mode: "cdn" | "proxyip" | "mihomo") {
  if (running) return;
  const modeChanged = taskMode !== mode;
  taskMode = mode;
  if (modeChanged) {
    resultSort = null;
    setProxyIPCustomPickerOpen(false);
  }
  if (modeChanged && isCompactWorkspace()) {
    setMobileTab("config");
    scrollWorkspaceIntoView("config");
  }
  const panel = byId<HTMLElement>("configurationPanel");
  panel.dataset.taskMode = mode;
  byId<HTMLFormElement>("scanForm").hidden = mode !== "cdn";
  byId<HTMLElement>("proxyipConfig").hidden = mode === "cdn";
  // The candidate-source panel is shared with Mihomo, but this concurrency
  // control only applies to standalone ProxyIP detection.
  document.querySelectorAll<HTMLElement>(".proxyip-mode-only").forEach(element => {
    element.hidden = mode !== "proxyip";
  });
  updateModeToolbar();
  document.querySelectorAll<HTMLElement>(".worker-only").forEach(element => { element.hidden = mode !== "proxyip"; });
  syncWorkerEndpointVisibility();
  byId<HTMLElement>("mihomoSettings").hidden = mode !== "mihomo";
  byId<HTMLElement>("proxyipStatus").textContent = "";
  if (mode === "proxyip" || mode === "mihomo") {
    if (mode === "proxyip") byId<HTMLElement>("mihomoCandidateHint").textContent = "默认使用优选 IP；关闭快捷按钮后可选择其他来源。";
    const remembered = selectedProxyIPLibraryIDs.find(id => id !== "default" && id !== "all" && id !== "__scan_current__");
    if (remembered) {
      const selectedSource = libraries.find(item => item.id === remembered && librarySupportsMode(item, "proxyip"));
      if (selectedSource && activeProxyIPTag !== "__custom__" && !libraryHasTag(selectedSource, activeProxyIPTag)) activeProxyIPTag = "all";
    }
    if (proxyIPCandidatePresetsActive()) activeProxyIPTag = "all";
    updateProxyIPCandidatePresetButtons();
    renderProxyIPLibraryFilters();
    renderProxyIPLibraryOptions();
  }
  byId<HTMLElement>("proxyipLibraryStatus").textContent = "";
  setMihomoMode(mihomoMode, false);
  setResultMode(mode);
  if (mode === "cdn" && lastSummary) renderSummary(lastSummary);
  else if (mode === "proxyip" && lastProxyIPSummary) renderProxyIPSummary(lastProxyIPSummary);
  else if (mode === "mihomo" && lastMihomoSummary) renderMihomoSummary(lastMihomoSummary);
  else {
    setResultSkeleton(true, running ? "loading" : "idle");
    setResultCount("等待检测结果", false);
  }
  startButtonLabel.textContent = mode === "proxyip" ? "开始筛选" : mode === "mihomo" ? "开始代理实测" : "开始测速";
  byId<HTMLElement>("dockDetail").textContent = mode === "proxyip" ? "公共探针或自建 Worker · 默认候选可直接开始" : mode === "mihomo" ? (mihomoMode === "proxyip" ? "注入传输参数 · Mihomo 真实代理测活" : mihomoMode === "server" ? "客户端 Server 地址替换 · Mihomo 并发实测" : "订阅原始节点 · 并发实测") : "配置参数后开始测速";
  updateModeToolbar();
  updateScanResultImportButton();
  setRunning(false);
}

/* --------------------------------------------------------------------------
   Theme & Color System (Unified Light/Dark Hierarchy + High Contrast + rAF)
   -------------------------------------------------------------------------- */
type ThemeMode = "system" | "light" | "dark";
const themeModes: ThemeMode[] = ["system", "light", "dark"];
const themeLabels: Record<ThemeMode, string> = { system: "主题：系统", light: "主题：浅色", dark: "主题：深色" };
const featherThemeIcons: Record<ThemeMode, string> = {
  system: '<rect x="2" y="3" width="20" height="14" rx="2"></rect><path d="M8 21h8M12 17v4"></path>',
  light: '<circle cx="12" cy="12" r="4"></circle><path d="M12 2v2m0 16v2M4.93 4.93l1.42 1.42m11.3 11.3 1.42 1.42M2 12h2m16 0h2M4.93 19.07l1.42-1.42m11.3-11.3 1.42-1.42"></path>',
  dark: '<path d="M20.985 12.486A9 9 0 1 1 11.514 3.015a7 7 0 0 0 9.471 9.471z"></path>',
};

function updateThemeControls(mode: ThemeMode) {
  const accessibleLabel = `当前${themeLabels[mode]}，点击切换主题`;
  for (const id of ["mobileThemeToggle", "themeToggle"]) {
    const button = byId<HTMLButtonElement>(id);
    if (!button) continue;
    button.setAttribute("aria-label", accessibleLabel);
    button.title = `${themeLabels[mode]}，点击切换`;
    const icon = button.querySelector<SVGElement>(".theme-icon");
    if (icon) icon.innerHTML = featherThemeIcons[mode];
    button.dataset.themeMode = mode;
  }
  document.querySelectorAll<HTMLButtonElement>(".theme-mode-chip[data-theme-option]").forEach(btn => {
    const active = btn.dataset.themeOption === mode;
    btn.classList.toggle("active", active);
    btn.setAttribute("aria-pressed", String(active));
  });
}

const themeMetaEl = document.querySelector<HTMLMetaElement>('meta[name="theme-color"]');
function updateThemeMetaColor(bgHex?: string) {
  if (themeMetaEl && bgHex) themeMetaEl.setAttribute("content", bgHex);
}

let nativeAppearanceTimer = 0;
let pendingNativeTheme = false;
let pendingNativeStatusBarColor = "";
let pendingNativeNavigationBarColor = "";
function scheduleNativeAppearance(isDark: boolean, statusBarColor: string, navigationBarColor: string) {
  if (!isMobileRuntime) return;
  pendingNativeTheme = isDark;
  pendingNativeStatusBarColor = statusBarColor;
  pendingNativeNavigationBarColor = navigationBarColor;
  if (nativeAppearanceTimer) window.clearTimeout(nativeAppearanceTimer);
  nativeAppearanceTimer = window.setTimeout(() => {
    nativeAppearanceTimer = 0;
    try {
      const result = ScanService.SetMobileAppearance(
        pendingNativeTheme,
        pendingNativeStatusBarColor,
        pendingNativeNavigationBarColor,
      );
      if (result && typeof result.catch === "function") result.catch(() => { });
    } catch {
      // Browser preview has no native mobile bridge.
    }
  }, 80);
}

let refreshSeededTheme: (() => void) | null = null;
function refreshLegacyLogDrawerHeader() {
  const root = document.documentElement;
  if (!isMobileRuntime || !root.classList.contains("no-flex-gap") || !logDrawerHeader) return;

  // Older Android WebViews can lose this static header spacing after the root
  // theme attributes and native system-bar appearance are updated. Reapply it
  // inline so the drawer title keeps its original mobile spacing without
  // changing the stylesheet behavior on modern WebViews.
  logDrawerHeader.style.paddingTop = "0.25rem";
  logDrawerHeader.style.paddingRight = "0.125rem";
  logDrawerHeader.style.paddingBottom = "0.6875rem";
  logDrawerHeader.style.paddingLeft = "0.125rem";
  logDrawerHeader.style.flexShrink = "0";
  void logDrawerHeader.offsetHeight;
}

function applyTheme(mode: ThemeMode) {
  document.documentElement.dataset.theme = mode;
  updateThemeControls(mode);
  const prefersDark = window.matchMedia ? window.matchMedia("(prefers-color-scheme: dark)").matches : false;
  const isDark = mode === "dark" || (mode === "system" && prefersDark);
  effectiveTheme = isDark ? "dark" : "light";
  document.documentElement.dataset.effectiveTheme = effectiveTheme;
  if (refreshSeededTheme) refreshSeededTheme();
  refreshLegacyLogDrawerHeader();
  try { localStorage.setItem("cfbestip.theme", mode); } catch { /* ignore */ }
  if (settingsReady) scheduleSettingsSave();
}

let themeMode: ThemeMode = "system";
try {
  const savedTheme = localStorage.getItem("cfbestip.theme");
  if (savedTheme === "system" || savedTheme === "light" || savedTheme === "dark") themeMode = savedTheme;
} catch { /* ignore */ }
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

let lastResultResizeWidth = window.innerWidth;
let resultResizeTimer = 0;
let resultResizeFrame = 0;
window.addEventListener("resize", () => {
  if (resultResizeFrame) cancelAnimationFrame(resultResizeFrame);
  resultResizeFrame = requestAnimationFrame(() => {
    resultResizeFrame = 0;
    resultSection.style.setProperty("--result-content-width", `${resultSection.clientWidth}px`);
  });
  if (window.innerWidth === lastResultResizeWidth) return;
  lastResultResizeWidth = window.innerWidth;
  window.clearTimeout(resultResizeTimer);
  resultResizeTimer = setTimeout(() => {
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

// Single source of truth for both desktop rail and mobile topbar accent pickers.
// index.html only provides the two .accent-swatch-grid mount points; this renderer
// creates the same preset set in every picker so their options cannot drift apart.
const THEME_PRESETS: Array<{ seed: string; name: string }> = [
  // 淡雅自然
  { seed: "#3A76A8", name: "海盐" },
  { seed: "#96A7A2", name: "雾青" },
  { seed: "#A36F55", name: "陶土" },
  { seed: "#3D7A62", name: "松针" },

  // 宝石个性
  { seed: "#078B70", name: "翡翠" },
  { seed: "#00B8AD", name: "电青" },
  { seed: "#7652B5", name: "紫罗兰" },
  { seed: "#A93466", name: "莓果" },

  // 高能表达
  { seed: "#FE0166", name: "玫焰" },
  { seed: "#B4D600", name: "青柠" },
  { seed: "#00C853", name: "矩阵" },
  { seed: "#C62836", name: "中国红" },
];
const THEME_ACCENT_STORAGE_KEY = "cfbestip.accent.v2.hex";

function renderAllAccentSwatches(): HTMLButtonElement[] {
  const buttons: HTMLButtonElement[] = [];
  document.querySelectorAll<HTMLElement>(".accent-swatch-grid").forEach(grid => {
    clearChildren(grid);
    for (const preset of THEME_PRESETS) {
      const btn = document.createElement("button");
      btn.type = "button";
      btn.className = "accent-swatch";
      btn.dataset.seed = preset.seed;
      // Keep the Chinese source string here; localizeAccentSwatches() applies
      // the active locale explicitly for dynamically generated controls.
      btn.title = `${preset.name} · ${preset.seed}`;
      const chip = document.createElement("span");
      chip.style.backgroundColor = preset.seed;
      const label = document.createElement("small");
      label.textContent = preset.name;
      btn.append(chip, label);
      grid.appendChild(btn);
      buttons.push(btn);
    }
  });
  return buttons;
}

function localizeAccentSwatches() {
  document.querySelectorAll<HTMLButtonElement>(".accent-swatch[data-seed]").forEach(button => {
    const preset = THEME_PRESETS.find(item => item.seed === button.dataset.seed);
    if (!preset) return;
    const label = button.querySelector<HTMLElement>("small");
    if (label) label.textContent = t(preset.name);
    button.title = t(`${preset.name} · ${preset.seed}`);
  });
}

function normalizeThemeHex(val: string, fallback = "#3A76A8"): string {
  const normalized = val.trim().replace(/^#/, "");
  return /^[0-9a-fA-F]{6}$/.test(normalized) ? `#${normalized.toUpperCase()}` : fallback;
}

function rgbToHex(rgb: [number, number, number]): string {
  return `#${rgb.map(v => Math.max(0, Math.min(255, v)).toString(16).padStart(2, "0")).join("").toUpperCase()}`;
}

function hexToRgb(hex: string): [number, number, number] {
  const val = normalizeThemeHex(hex).slice(1);
  return [parseInt(val.slice(0, 2), 16), parseInt(val.slice(2, 4), 16), parseInt(val.slice(4, 6), 16)];
}

function hexToHsl(hex: string): { h: number; s: number; l: number } {
  const rgb = hexToRgb(hex);
  const r = rgb[0] / 255;
  const g = rgb[1] / 255;
  const b = rgb[2] / 255;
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
  return [Math.round((rgb[0] + m) * 255), Math.round((rgb[1] + m) * 255), Math.round((rgb[2] + m) * 255)];
}

function hexToHsv(hex: string): { h: number; s: number; v: number } {
  const rgb = hexToRgb(hex);
  const r = rgb[0] / 255;
  const g = rgb[1] / 255;
  const b = rgb[2] / 255;
  const max = Math.max(r, g, b);
  const min = Math.min(r, g, b);
  const delta = max - min;
  let h = 0;
  if (delta !== 0) {
    if (max === r) h = ((g - b) / delta) % 6;
    else if (max === g) h = (b - r) / delta + 2;
    else h = (r - g) / delta + 4;
    h *= 60;
    if (h < 0) h += 360;
  }
  const s = max === 0 ? 0 : delta / max;
  return { h, s, v: max };
}

function hsvToRgb(h: number, s: number, v: number): [number, number, number] {
  const hue = ((h % 360) + 360) % 360;
  const sat = Math.max(0, Math.min(1, s));
  const val = Math.max(0, Math.min(1, v));
  const c = val * sat;
  const x = c * (1 - Math.abs((hue / 60) % 2 - 1));
  const m = val - c;
  let rgb: [number, number, number];
  if (hue < 60) rgb = [c, x, 0];
  else if (hue < 120) rgb = [x, c, 0];
  else if (hue < 180) rgb = [0, c, x];
  else if (hue < 240) rgb = [0, x, c];
  else if (hue < 300) rgb = [x, 0, c];
  else rgb = [c, 0, x];
  return [Math.round((rgb[0] + m) * 255), Math.round((rgb[1] + m) * 255), Math.round((rgb[2] + m) * 255)];
}

function relativeLuminance(rgb: [number, number, number]): number {
  const channels = rgb.map(v => {
    const channel = v / 255;
    return channel <= 0.04045 ? channel / 12.92 : Math.pow((channel + 0.055) / 1.055, 2.4);
  });
  return 0.2126 * channels[0] + 0.7152 * channels[1] + 0.0722 * channels[2];
}

function contrastRatio(a: number, b: number): number {
  const lighter = Math.max(a, b);
  const darker = Math.min(a, b);
  return (lighter + 0.05) / (darker + 0.05);
}

function createThemeRoles(seedHex: string, isDark: boolean, explicitHue?: number): { vars: Record<string, string>; bgHex: string; mobileTopbarHex: string; mobilePageBgHex: string } {
  const seed = hexToHsl(seedHex);
  const isNeutral = seed.s < 0.04;
  const hue = isNeutral ? (explicitHue !== undefined ? explicitHue : 215) : seed.h;
  const clamp = (v: number, min: number, max: number) => Math.max(min, Math.min(max, v));
  const hsl = (s: number, l: number) => `hsl(${hue.toFixed(1)}, ${(s * 100).toFixed(1)}%, ${(l * 100).toFixed(1)}%)`;
  const hsla = (s: number, l: number, a: number) => `hsla(${hue.toFixed(1)}, ${(s * 100).toFixed(1)}%, ${(l * 100).toFixed(1)}%, ${a})`;

  const surfaceS = isNeutral
    ? (isDark ? 0.014 : 0.005)
    : isDark
      ? clamp(seed.s * 0.13, 0.028, 0.092)
      : clamp(seed.s * 0.052, 0.008, 0.042);

  const bgRgb = hslToRgb(hue, surfaceS * 0.85, isDark ? 0.084 : 0.955);

  const surface = isDark ? {
    bg: hsl(surfaceS * 0.85, 0.084),
    panel: hsl(surfaceS * 0.92, 0.126),
    panel2: hsl(surfaceS * 1.00, 0.162),
    inset: hsl(surfaceS * 0.80, 0.098),
    toolbar: hsl(surfaceS * 0.95, 0.148),
    stage: hsl(surfaceS * 0.98, 0.148),
    hover: hsl(surfaceS * 1.08, 0.198),
    chrome: hsla(surfaceS * 0.90, 0.092, 0.94),
    sidebar: hsla(surfaceS * 0.85, 0.112, 0.96),
    dock: hsla(surfaceS * 0.90, 0.118, 0.94),
    floating: hsl(surfaceS * 0.95, 0.185),
    selected: hsl(surfaceS * 1.08, 0.182),
    line: hsl(surfaceS * 0.95, 0.235),
    ink: hsl(Math.min(surfaceS * 0.7, 0.04), 0.935),
    muted: hsl(Math.min(surfaceS * 0.7, 0.04), 0.665),
  } : {
    bg: hsl(surfaceS * 0.65, 0.955),
    panel: hsl(surfaceS * 0.35, 0.994),
    panel2: hsl(surfaceS * 0.85, 0.948),
    inset: hsl(surfaceS * 0.75, 0.936),
    toolbar: hsl(surfaceS * 0.90, 0.942),
    stage: hsl(surfaceS * 0.70, 0.955),
    hover: hsl(surfaceS * 1.10, 0.916),
    chrome: hsla(surfaceS * 0.50, 0.972, 0.92),
    sidebar: hsla(surfaceS * 0.55, 0.952, 0.96),
    dock: hsla(surfaceS * 0.50, 0.974, 0.93),
    floating: hsl(surfaceS * 0.35, 0.996),
    selected: hsl(surfaceS * 1.15, 0.926),
    line: hsl(surfaceS * 0.90, 0.865),
    ink: hsl(Math.min(surfaceS * 1.4, 0.055), 0.165),
    muted: hsl(Math.min(surfaceS * 1.1, 0.045), 0.430),
  };

  const panelLum = relativeLuminance(hslToRgb(hue, surfaceS * (isDark ? 0.92 : 0.35), isDark ? 0.126 : 0.994));
  const textS = isNeutral ? 0.12 : (isDark ? clamp(seed.s * 0.82, 0.28, 0.82) : clamp(seed.s * 0.88, 0.26, 0.86));
  let textL = isDark ? clamp(seed.l * 0.42 + 0.44, 0.62, 0.78) : clamp(seed.l * 0.72, 0.28, 0.44);
  for (let i = 0; i < 36; i++) {
    const lum = relativeLuminance(hslToRgb(hue, textS, textL));
    if (contrastRatio(lum, panelLum) >= 4.6) break;
    textL = isDark ? clamp(textL + 0.015, 0.55, 0.86) : clamp(textL - 0.015, 0.18, 0.52);
  }
  const accentRgb = hslToRgb(hue, textS, textL);
  const accentRgbText = accentRgb.join(", ");

  const trackS = isNeutral ? 0.16 : clamp(seed.s * 0.80, 0.30, 0.82);
  const trackL = isDark ? clamp(seed.l * 0.40 + 0.24, 0.42, 0.54) : clamp(seed.l * 0.56, 0.34, 0.46);

  const isTruePastel = seed.l >= 0.78 && seed.s >= 0.18;
  let btnS: number;
  let btnL: number;
  let accentContrast: string;
  let btnBorder: string;

  if (isTruePastel) {
    btnS = clamp(seed.s * 0.80, 0.34, 0.80);
    btnL = isDark ? clamp(seed.l, 0.75, 0.84) : clamp(seed.l * 0.88, 0.74, 0.80);
    accentContrast = rgbToHex(hslToRgb(hue, clamp(seed.s * 0.45, 0.18, 0.45), 0.17));
    btnBorder = `rgba(${accentRgbText}, ${isDark ? 0.32 : 0.30})`;
  } else {
    btnS = isNeutral ? 0.18 : clamp(seed.s * 0.88, 0.26, 0.86);
    btnL = isDark ? clamp(seed.l * 0.76 + 0.06, 0.32, 0.44) : clamp(seed.l * 0.84, 0.28, 0.44);
    for (let i = 0; i < 36; i++) {
      const lum = relativeLuminance(hslToRgb(hue, btnS, btnL));
      if (contrastRatio(1.0, lum) >= 4.55) break;
      btnL = clamp(btnL - 0.015, 0.18, 0.50);
    }
    accentContrast = "#FFFFFF";
    btnBorder = `rgba(${accentRgbText}, 0.22)`;
  }

  const accentBtnRgb = hslToRgb(hue, btnS, btnL);
  const accentBtnRgbText = accentBtnRgb.join(", ");

  const btnHoverL = clamp(btnL + (isTruePastel ? (isDark ? 0.04 : -0.04) : (isDark ? 0.05 : -0.045)), 0.16, 0.88);
  const accentSoft = `rgba(${accentRgbText}, ${isDark ? 0.15 : 0.10})`;
  const accentBorder = `rgba(${accentRgbText}, ${isDark ? 0.32 : 0.26})`;
  const accentGlow = `rgba(${accentRgbText}, ${isDark ? 0.09 : 0.075})`;
  const ambientGlow = `rgba(${accentRgbText}, ${isDark ? 0.05 : 0.045})`;

  const topGlowRatio = isDark ? 0.04 : 0.025;
  const statusBarRgb: [number, number, number] = [
    Math.round(bgRgb[0] * (1 - topGlowRatio) + accentRgb[0] * topGlowRatio),
    Math.round(bgRgb[1] * (1 - topGlowRatio) + accentRgb[1] * topGlowRatio),
    Math.round(bgRgb[2] * (1 - topGlowRatio) + accentRgb[2] * topGlowRatio),
  ];
  const bgHex = rgbToHex(statusBarRgb);

  // Android's native status bar must exactly match the mobile brand header.
  // Resolve the translucent CSS chrome against the page surface, then use the
  // same opaque value in CSS and the native system bar.
  const topbarAlpha = isDark ? 0.94 : 0.92;
  const topbarRgb = hslToRgb(hue, surfaceS * (isDark ? 0.90 : 0.50), isDark ? 0.092 : 0.972);
  const pageBgRgb = hslToRgb(hue, surfaceS * (isDark ? 0.85 : 0.65), isDark ? 0.084 : 0.955);
  const mobilePageBgHex = rgbToHex(pageBgRgb);
  const mobileTopbarRgb = topbarRgb.map((channel, index) =>
    Math.round(channel * topbarAlpha + pageBgRgb[index] * (1 - topbarAlpha))
  ) as [number, number, number];
  const mobileTopbarHex = rgbToHex(mobileTopbarRgb);

  const vars: Record<string, string> = {
    "--bg": surface.bg, "--panel": surface.panel, "--panel2": surface.panel2,
    "--surface-page": surface.bg, "--surface-card": surface.panel, "--surface-inset": surface.inset,
    "--surface-toolbar": surface.toolbar, "--surface-stage": surface.stage, "--surface-hover": surface.hover,
    "--surface-selected": surface.selected, "--surface-header": surface.chrome, "--surface-chrome": surface.chrome,
    "--surface-mobile-topbar": mobileTopbarHex,
    "--surface-titlebar": surface.chrome, "--surface-sidebar": surface.sidebar, "--surface-rail": surface.sidebar,
    "--surface-dock": surface.dock, "--surface-floating": surface.floating, "--surface-modal": surface.floating,
    "--surface-chrome-glass": hsla(surfaceS * (isDark ? 0.90 : 0.50), isDark ? 0.092 : 0.980, isDark ? 0.86 : 0.78),
    "--surface-dock-glass": hsla(surfaceS * (isDark ? 1.00 : 0.45), isDark ? 0.130 : 0.990, isDark ? 0.84 : 0.76),
    "--surface-card-glass": isDark ? surface.panel : hsla(surfaceS * 0.40, 0.995, 0.76),
    "--surface-stage-glass": isDark ? surface.stage : hsla(surfaceS * 0.75, 0.955, 0.80),
    "--glass-edge": isDark ? surface.line : "rgba(255, 255, 255, 0.86)",
    "--glass-rim-shadow": isDark
      ? "0 4px 16px rgba(0, 0, 0, 0.30)"
      : `0 0 0 1px rgba(18, 28, 45, 0.075), 0 6px 20px rgba(18, 28, 45, 0.065), 0 1px 4px rgba(${accentRgbText}, 0.06)`,
    "--line": surface.line, "--ink": surface.ink, "--text": surface.ink, "--muted": surface.muted, "--text-secondary": surface.muted,
    "--accent-seed": seedHex,
    "--accent": hsl(textS, textL),
    "--accent-hover": hsl(textS, clamp(textL + (isDark ? 0.05 : -0.05), 0.16, 0.88)),
    "--accent-track": hsl(trackS, trackL),
    "--accent-btn": hsl(btnS, btnL),
    "--accent-btn-rgb": accentBtnRgbText,
    "--accent-btn-hover": hsl(btnS, btnHoverL),
    "--accent-btn-border": btnBorder,
    "--accent-soft": accentSoft,
    "--accent-border": accentBorder,
    "--accent-contrast": accentContrast,
    "--accent-rgb": accentRgbText,
    "--accent-glow": accentGlow,
    "--ambient-glow": ambientGlow,
    "--status-running": hsl(textS, textL),
    "--status-running-soft": accentSoft,
    "--status-running-border": accentBorder,
    "--success": isDark ? "#79CFA0" : "#24724E",
    "--warning": isDark ? "#E8BE74" : "#9A6318",
    "--danger": isDark ? "#F28F96" : "#B43C44",
    "--success-soft": isDark ? "rgba(121,207,160,.15)" : "rgba(36,114,78,.10)",
    "--warning-soft": isDark ? "rgba(232,190,116,.15)" : "rgba(154,99,24,.10)",
    "--danger-soft": isDark ? "rgba(242,143,150,.15)" : "rgba(180,60,68,.10)",
    "--success-border": isDark ? "rgba(121,207,160,.30)" : "rgba(36,114,78,.24)",
    "--warning-border": isDark ? "rgba(232,190,116,.30)" : "rgba(154,99,24,.24)",
    "--danger-border": isDark ? "rgba(242,143,150,.30)" : "rgba(180,60,68,.24)",
    "--control-bg": surface.inset, "--control-bg-hover": surface.hover, "--control-bg-selected": accentSoft,
    "--control-border": surface.line, "--control-text": surface.ink, "--control-muted": surface.muted,
    "--shadow-soft": isDark ? "rgba(0,0,0,.34)" : "rgba(20,28,38,.07)",
  };
  return { vars, bgHex, mobileTopbarHex, mobilePageBgHex };
}

type AccentPickerDOMCache = {
  swatches: HTMLButtonElement[];
  currents: HTMLElement[];
  values: HTMLElement[];
  spectra: Array<{ el: HTMLElement; marker: HTMLElement | null }>;
  hues: HTMLInputElement[];
  hexes: HTMLInputElement[];
};

const builtSwatches = renderAllAccentSwatches();
// Swatches are created after initI18n() has performed its initial DOM walk.
// Localize them explicitly now and whenever the user changes language.
localizeAccentSwatches();
window.addEventListener("app:locale-changed", localizeAccentSwatches);

const pickerCache: AccentPickerDOMCache = {
  swatches: builtSwatches,
  currents: Array.from(document.querySelectorAll<HTMLElement>(".accent-picker-current")),
  values: Array.from(document.querySelectorAll<HTMLElement>(".accent-picker-value")),
  spectra: Array.from(document.querySelectorAll<HTMLElement>(".accent-spectrum")).map(el => ({
    el,
    marker: el.querySelector<HTMLElement>(".accent-spectrum-marker"),
  })),
  hues: Array.from(document.querySelectorAll<HTMLInputElement>(".accent-hue")),
  hexes: Array.from(document.querySelectorAll<HTMLInputElement>(".accent-hex")),
};

let themeSeed = "#3A76A8";
let pickerHue = hexToHsv(themeSeed).h;
let pickerHsvS = hexToHsv(themeSeed).s;
let pickerHsvV = hexToHsv(themeSeed).v;
let pendingSeedHex: string | null = null;
let seedFrameId = 0;

function syncHsvStateFromHex(hex: string) {
  const hsv = hexToHsv(hex);
  if (hsv.s > 0.02 && hsv.v > 0.02) pickerHue = hsv.h;
  pickerHsvS = hsv.s;
  pickerHsvV = hsv.v;
}

function updateSeedControls(hex: string) {
  for (const button of pickerCache.swatches) {
    button.setAttribute("aria-pressed", String(normalizeThemeHex(button.dataset.seed || "") === hex));
  }
  for (const current of pickerCache.currents) {
    current.style.backgroundColor = hex;
    current.title = `当前主题色：${hex}`;
  }
  for (const valEl of pickerCache.values) {
    valEl.textContent = hex;
    valEl.style.setProperty("--swatch-color", hex);
  }
  for (const item of pickerCache.spectra) {
    item.el.style.backgroundImage = `linear-gradient(to top, #000, transparent), linear-gradient(to right, #fff, hsl(${Math.round(pickerHue)}, 100%, 50%))`;
    if (item.marker) {
      item.marker.style.left = `${pickerHsvS * 100}%`;
      item.marker.style.top = `${(1 - pickerHsvV) * 100}%`;
    }
    item.el.setAttribute("aria-valuetext", hex);
  }
  for (const input of pickerCache.hues) input.value = String(Math.round(pickerHue));
  for (const input of pickerCache.hexes) {
    if (input.value.toUpperCase() !== hex) input.value = hex;
  }
}

function applyThemeSeedImmediate(val: string, persist = true, preserveHue = false) {
  themeSeed = normalizeThemeHex(val, themeSeed);
  if (!preserveHue) syncHsvStateFromHex(themeSeed);
  const root = document.documentElement;
  root.dataset.accent = "seed";
  root.dataset.accentSeed = themeSeed.slice(1).toLowerCase();
  const result = createThemeRoles(themeSeed, effectiveTheme === "dark", preserveHue ? pickerHue : undefined);
  const keys = Object.keys(result.vars);
  for (let i = 0; i < keys.length; i++) {
    root.style.setProperty(keys[i], result.vars[keys[i]]);
  }
  updateSeedControls(themeSeed);
  updateThemeMetaColor(result.bgHex);
  scheduleNativeAppearance(effectiveTheme === "dark", result.mobileTopbarHex, result.mobilePageBgHex);
  if (persist) {
    try { localStorage.setItem(THEME_ACCENT_STORAGE_KEY, themeSeed); } catch { /* ignore */ }
    if (settingsReady) scheduleSettingsSave();
  }
}

function applyThemeSeed(val: string, persist = true, preserveHue = false) {
  if (persist) {
    if (seedFrameId) { window.cancelAnimationFrame(seedFrameId); seedFrameId = 0; }
    pendingSeedHex = null;
    applyThemeSeedImmediate(val, true, preserveHue);
    return;
  }
  pendingSeedHex = normalizeThemeHex(val, themeSeed);
  if (seedFrameId) return;
  seedFrameId = window.requestAnimationFrame(() => {
    seedFrameId = 0;
    if (pendingSeedHex) {
      const target = pendingSeedHex;
      pendingSeedHex = null;
      applyThemeSeedImmediate(target, false, true);
    }
  });
}

function setSpectrumFromPointer(spectrum: HTMLElement, clientX: number, clientY: number) {
  const rect = spectrum.getBoundingClientRect();
  if (!rect.width || !rect.height) return;
  pickerHsvS = Math.max(0, Math.min(1, (clientX - rect.left) / rect.width));
  pickerHsvV = 1 - Math.max(0, Math.min(1, (clientY - rect.top) / rect.height));
  applyThemeSeed(rgbToHex(hsvToRgb(pickerHue, pickerHsvS, pickerHsvV)), false, true);
}

try {
  const savedHexV2 = localStorage.getItem(THEME_ACCENT_STORAGE_KEY);
  if (savedHexV2 && /^#?[0-9a-fA-F]{6}$/.test(savedHexV2.trim())) {
    themeSeed = normalizeThemeHex(savedHexV2);
  }
} catch { /* ignore */ }
syncHsvStateFromHex(themeSeed);
refreshSeededTheme = () => applyThemeSeedImmediate(themeSeed, false, true);
applyThemeSeedImmediate(themeSeed, false, false);
try { localStorage.setItem(THEME_ACCENT_STORAGE_KEY, themeSeed); } catch { /* ignore */ }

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
  const viewportWidth = Math.max(1, Math.floor((viewport && viewport.width) || window.innerWidth));
  const viewportHeight = Math.max(1, Math.floor((viewport && viewport.height) || window.innerHeight));
  const offsetLeft = Math.floor((viewport && viewport.offsetLeft) || 0);
  const offsetTop = Math.floor((viewport && viewport.offsetTop) || 0);
  const edge = 12;

  panel.style.visibility = "hidden";
  panel.style.left = "0px";
  panel.style.right = "auto";
  panel.style.top = "0px";
  panel.style.bottom = "auto";
  const availableWidth = Math.max(1, viewportWidth - edge * 2);
  const availableHeight = Math.max(80, viewportHeight - edge * 2);
  panel.classList.toggle("is-compact", availableWidth < 268);
  panel.style.width = `${Math.min(276, availableWidth)}px`;
  panel.style.maxWidth = `${availableWidth}px`;
  panel.style.maxHeight = `${availableHeight}px`;

  const panelRect = panel.getBoundingClientRect();
  const triggerRect = trigger.getBoundingClientRect();
  const panelWidth = Math.max(1, Math.min(panelRect.width || 276, viewportWidth - edge * 2));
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
  document.body.appendChild(binding.panel);
  positionAccentPanel(binding);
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
      applyThemeSeed(button.dataset.seed || "#3A76A8", true, false);
      closeAccentPicker();
    });
  });

  const spectrum = panel.querySelector<HTMLElement>(".accent-spectrum");
  if (spectrum) {
    let dragging = false;
    const stopDragging = () => {
      if (!dragging) return;
      dragging = false;
      applyThemeSeed(pendingSeedHex || themeSeed, true, true);
    };

    if (typeof window.PointerEvent !== "undefined") {
      spectrum.addEventListener("pointerdown", event => {
        dragging = true;
        if (typeof spectrum.setPointerCapture === "function") spectrum.setPointerCapture(event.pointerId);
        setSpectrumFromPointer(spectrum, event.clientX, event.clientY);
      });
      spectrum.addEventListener("pointermove", event => {
        if (dragging) setSpectrumFromPointer(spectrum, event.clientX, event.clientY);
      });
      spectrum.addEventListener("pointerup", stopDragging);
      spectrum.addEventListener("pointercancel", stopDragging);
    } else {
      spectrum.addEventListener("mousedown", event => {
        dragging = true;
        setSpectrumFromPointer(spectrum, event.clientX, event.clientY);
      });
      window.addEventListener("mousemove", event => {
        if (dragging) setSpectrumFromPointer(spectrum, event.clientX, event.clientY);
      });
      window.addEventListener("mouseup", stopDragging);
      spectrum.addEventListener("touchstart", event => {
        const touch = event.touches[0];
        if (!touch) return;
        event.preventDefault();
        dragging = true;
        setSpectrumFromPointer(spectrum, touch.clientX, touch.clientY);
      }, { passive: false });
      spectrum.addEventListener("touchmove", event => {
        const touch = event.touches[0];
        if (!dragging || !touch) return;
        event.preventDefault();
        setSpectrumFromPointer(spectrum, touch.clientX, touch.clientY);
      }, { passive: false });
      spectrum.addEventListener("touchend", stopDragging);
      spectrum.addEventListener("touchcancel", stopDragging);
    }

    spectrum.addEventListener("keydown", event => {
      if (["ArrowUp", "ArrowDown", "ArrowLeft", "ArrowRight"].indexOf(event.key) < 0) return;
      event.preventDefault();
      const step = event.shiftKey ? 0.1 : 0.025;
      pickerHsvS = Math.max(0, Math.min(1, pickerHsvS + (event.key === "ArrowRight" ? step : event.key === "ArrowLeft" ? -step : 0)));
      pickerHsvV = Math.max(0, Math.min(1, pickerHsvV + (event.key === "ArrowUp" ? step : event.key === "ArrowDown" ? -step : 0)));
      applyThemeSeed(rgbToHex(hsvToRgb(pickerHue, pickerHsvS, pickerHsvV)), true, true);
    });
  }

  const hueInput = panel.querySelector<HTMLInputElement>(".accent-hue");
  if (hueInput) {
    hueInput.addEventListener("input", () => {
      pickerHue = Number(hueInput.value);
      applyThemeSeed(rgbToHex(hsvToRgb(pickerHue, pickerHsvS, pickerHsvV)), false, true);
    });
    hueInput.addEventListener("change", () => applyThemeSeed(pendingSeedHex || themeSeed, true, true));
  }
  const hexInput = panel.querySelector<HTMLInputElement>(".accent-hex");
  if (hexInput) {
    hexInput.addEventListener("input", () => {
      if (/^#?[0-9a-fA-F]{6}$/.test(hexInput.value.trim())) applyThemeSeed(hexInput.value, false, false);
    });
    hexInput.addEventListener("change", () => {
      hexInput.value = normalizeThemeHex(hexInput.value, themeSeed);
      applyThemeSeed(hexInput.value, true, false);
    });
  }
});

/* --------------------------------------------------------------------------
   Font Scale & In-Popover Theme Mode Sync (Desktop Large Screen + Mobile)
   -------------------------------------------------------------------------- */
const FONT_SCALE_MIN = 0.85;
const FONT_SCALE_MAX = 1.35;
const FONT_SCALE_STEP = 0.05;
const FONT_SCALE_STORAGE_KEY = isMobileRuntime
  ? "cfbestip.fontScale.mobile.v1"
  : "cfbestip.fontScale.desktop.v1";
const defaultFontScale = 1.0;

function normalizeFontScale(raw: number): number {
  if (!Number.isFinite(raw)) return defaultFontScale;
  const clamped = Math.max(FONT_SCALE_MIN, Math.min(FONT_SCALE_MAX, raw));
  const steps = Math.round(clamped / FONT_SCALE_STEP);
  return Number((steps * FONT_SCALE_STEP).toFixed(2));
}

const fontRanges = Array.from(document.querySelectorAll<HTMLInputElement>(".font-scale-range"));
const fontSteps = Array.from(document.querySelectorAll<HTMLButtonElement>(".font-scale-step[data-font-delta]"));
const fontPresets = Array.from(document.querySelectorAll<HTMLButtonElement>(".font-scale-preset[data-font-scale]"));
const fontResets = Array.from(document.querySelectorAll<HTMLButtonElement>(".font-scale-reset"));

let currentFontScale = defaultFontScale;
try {
  const savedScale = localStorage.getItem(FONT_SCALE_STORAGE_KEY);
  if (savedScale) currentFontScale = normalizeFontScale(Number(savedScale));
} catch { /* ignore */ }

function applyFontScale(scale: number, persist = true) {
  currentFontScale = normalizeFontScale(scale);
  const percent = Math.round(currentFontScale * 100);
  document.documentElement.style.fontSize = percent === 100 ? "" : `${percent}%`;
  document.documentElement.dataset.fontScale = String(percent);

  for (const input of fontRanges) input.value = String(percent);
  for (const btn of fontPresets) {
    const presetPercent = Math.round(Number(btn.dataset.fontScale || "1") * 100);
    btn.setAttribute("aria-pressed", String(presetPercent === percent));
  }
  for (const btn of fontSteps) {
    const delta = Number(btn.dataset.fontDelta || "0");
    btn.disabled = delta < 0 ? currentFontScale <= FONT_SCALE_MIN + 0.001 : currentFontScale >= FONT_SCALE_MAX - 0.001;
  }
  const isDefault = Math.abs(currentFontScale - defaultFontScale) < 0.001;
  for (const btn of fontResets) btn.hidden = isDefault;

  if (persist) {
    try { localStorage.setItem(FONT_SCALE_STORAGE_KEY, String(currentFontScale)); } catch { /* ignore */ }
  }
  scheduleResponsiveColumnVisibility();
  if (activeAccentPicker) {
    window.requestAnimationFrame(() => {
      if (activeAccentPicker) positionAccentPanel(activeAccentPicker);
    });
  }
}

for (const input of fontRanges) {
  input.addEventListener("input", () => applyFontScale(Number(input.value) / 100, false));
  input.addEventListener("change", () => applyFontScale(Number(input.value) / 100, true));
}
for (const btn of fontSteps) {
  btn.addEventListener("click", () => {
    applyFontScale(currentFontScale + Number(btn.dataset.fontDelta || "0"), true);
  });
}
for (const btn of fontPresets) {
  btn.addEventListener("click", () => {
    applyFontScale(Number(btn.dataset.fontScale || "1"), true);
  });
}
for (const btn of fontResets) {
  btn.addEventListener("click", () => applyFontScale(defaultFontScale, true));
}
document.querySelectorAll<HTMLButtonElement>(".theme-mode-chip[data-theme-option]").forEach(btn => {
  btn.addEventListener("click", () => {
    const next = btn.dataset.themeOption;
    if (next === "system" || next === "light" || next === "dark") {
      themeMode = next;
      applyTheme(themeMode);
    }
  });
});

applyFontScale(currentFontScale, false);
updateThemeControls(themeMode);

const closeAccentPickerOutside = (event: Event) => {
  if (!activeAccentPicker) return;
  const target = event.target as Node | null;
  if (target && (activeAccentPicker.panel.contains(target) || activeAccentPicker.picker.contains(target))) return;
  closeAccentPicker();
};
document.addEventListener("pointerdown", closeAccentPickerOutside);
if (typeof window.PointerEvent === "undefined") {
  document.addEventListener("mousedown", closeAccentPickerOutside);
  document.addEventListener("touchstart", closeAccentPickerOutside);
}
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
  const viewportTop = (window.visualViewport && window.visualViewport.offsetTop) || 0;
  const viewportBottom = viewportTop + ((window.visualViewport && window.visualViewport.height) || window.innerHeight);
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

/* --------------------------------------------------------------------------
   Navigation, Events & Initialization
   -------------------------------------------------------------------------- */
const helpPage = byId<HTMLElement>("helpPage");
const helpOpenButton = byId<HTMLButtonElement>("openHelpCenter");
const helpBackButton = byId<HTMLButtonElement>("helpPageBack");
const helpPageContent = byId<HTMLElement>("helpPageContent");
const helpTabs = Array.from(document.querySelectorAll<HTMLButtonElement>("[data-help-tab]"));
const helpPanels = Array.from(document.querySelectorAll<HTMLElement>("[data-help-panel]"));
let helpPreviousFocus: HTMLElement | null = null;
type HelpSection = "project" | "clinic";

function setHelpSection(section: HelpSection, moveFocus = false) {
  helpTabs.forEach(tab => {
    const active = tab.dataset.helpTab === section;
    tab.classList.toggle("active", active);
    tab.setAttribute("aria-selected", String(active));
    tab.tabIndex = active ? 0 : -1;
  });
  helpPanels.forEach(panel => {
    const active = panel.dataset.helpPanel === section;
    panel.classList.toggle("active", active);
    panel.hidden = !active;
  });
  helpPageContent.scrollTop = 0;
  if (moveFocus) helpPageContent.focus();
}

function openHelpCenter(section: HelpSection = "clinic") {
  if (!helpPage.hidden) {
    setHelpSection(section);
    return;
  }
  helpPreviousFocus = document.activeElement instanceof HTMLElement ? document.activeElement : helpOpenButton;
  setHelpSection(section);
  helpPage.hidden = false;
  document.querySelector<HTMLElement>(".app-shell")?.classList.add("help-open");
  helpOpenButton.setAttribute("aria-expanded", "true");
  helpBackButton.focus();
}

function closeHelpCenter() {
  if (helpPage.hidden) return;
  helpPage.hidden = true;
  document.querySelector<HTMLElement>(".app-shell")?.classList.remove("help-open");
  helpOpenButton.setAttribute("aria-expanded", "false");
  const restoreTarget = helpPreviousFocus && helpPreviousFocus.isConnected ? helpPreviousFocus : helpOpenButton;
  helpPreviousFocus = null;
  restoreTarget.focus();
}

helpOpenButton.addEventListener("click", () => openHelpCenter());
helpBackButton.addEventListener("click", closeHelpCenter);
helpTabs.forEach(tab => {
  tab.addEventListener("click", () => {
    const section = tab.dataset.helpTab === "clinic" ? "clinic" : "project";
    setHelpSection(section);
  });
  tab.addEventListener("keydown", event => {
    if (event.key !== "ArrowLeft" && event.key !== "ArrowRight" && event.key !== "Home" && event.key !== "End") return;
    event.preventDefault();
    const current = helpTabs.indexOf(tab);
    const next = event.key === "Home" ? 0 : event.key === "End" ? helpTabs.length - 1
      : (current + (event.key === "ArrowRight" ? 1 : -1) + helpTabs.length) % helpTabs.length;
    helpTabs[next]?.focus();
    helpTabs[next]?.click();
  });
});

document.addEventListener("keydown", event => {
  if (helpPage.hidden) return;
  if (event.key === "Escape") {
    event.preventDefault();
    event.stopImmediatePropagation();
    closeHelpCenter();
    return;
  }
  if (event.key !== "Tab") return;
  const focusable = Array.from(helpPage.querySelectorAll<HTMLElement>(
    'a[href], button:not([disabled]), input:not([disabled]), select:not([disabled]), textarea:not([disabled]), [tabindex]:not([tabindex="-1"])'
  )).filter(element => !element.hidden && element.getClientRects().length > 0);
  if (!focusable.length) {
    event.preventDefault();
    helpBackButton.focus();
    return;
  }
  const first = focusable[0];
  const last = focusable[focusable.length - 1];
  if (event.shiftKey && (document.activeElement === first || !helpPage.contains(document.activeElement))) {
    event.preventDefault();
    last.focus();
  } else if (!event.shiftKey && (document.activeElement === last || !helpPage.contains(document.activeElement))) {
    event.preventDefault();
    first.focus();
  }
}, true);

const taskModeButtons = Array.from(document.querySelectorAll<HTMLButtonElement>(".task-mode-switch button"));
taskModeButtons.forEach(button => {
  button.addEventListener("click", () => {
    const mode = button.dataset.mode === "proxyip" ? "proxyip" : button.dataset.mode === "mihomo" ? "mihomo" : "cdn";
    setTaskMode(mode);
    scheduleSettingsSave();
  });
  button.addEventListener("keydown", event => {
    const currentIndex = taskModeButtons.indexOf(button);
    let nextIndex = currentIndex;
    if (event.key === "ArrowRight" || event.key === "ArrowDown") nextIndex = (currentIndex + 1) % taskModeButtons.length;
    else if (event.key === "ArrowLeft" || event.key === "ArrowUp") nextIndex = (currentIndex - 1 + taskModeButtons.length) % taskModeButtons.length;
    else if (event.key === "Home") nextIndex = 0;
    else if (event.key === "End") nextIndex = taskModeButtons.length - 1;
    else return;
    event.preventDefault();
    const nextButton = taskModeButtons[nextIndex];
    if (nextButton.disabled) return;
    nextButton.focus();
    nextButton.click();
  });
});

window.addEventListener("keydown", event => {
  if (!helpPage.hidden) return;
  if (!event.altKey || event.ctrlKey || event.metaKey || event.shiftKey || event.repeat) return;
  const target = event.target as HTMLElement | null;
  if (target && target.closest("input, textarea, select, [contenteditable='true'], [role='textbox']")) return;

  const key = event.key.toLowerCase();
  if (key === "l") {
    event.preventDefault();
    if (logDrawerBackdrop.hidden) openLogDrawer();
    else closeLogDrawer();
    return;
  }
  const mode = key === "1" ? "cdn" : key === "2" ? "proxyip" : key === "3" ? "mihomo" : null;
  if (!mode) return;
  event.preventDefault();
  const button = taskModeButtons.find(item => item.dataset.mode === mode);
  if (!button || button.disabled) return;
  if (taskMode !== mode) {
    setTaskMode(mode);
    scheduleSettingsSave();
  }
  button.focus();
});

document.addEventListener("keydown", event => {
  if (event.key === "Tab" || event.key.indexOf("Arrow") === 0 || event.altKey) {
    document.documentElement.classList.add("is-keyboard-navigation");
  }
}, true);
const clearKeyboardNavigation = () => {
  document.documentElement.classList.remove("is-keyboard-navigation");
};
document.addEventListener("pointerdown", clearKeyboardNavigation, true);
document.addEventListener("mousedown", clearKeyboardNavigation, true);
document.addEventListener("touchstart", clearKeyboardNavigation, { capture: true, passive: true });

function setLibraryPickerOpen(open: boolean) {
  if (open && activeLibraryCategory === "custom") void refreshCustomSourceFileStatuses();
  libraryPickerPanel.hidden = !open;
  libraryPickerTrigger.setAttribute("aria-expanded", open ? "true" : "false");
  libraryPickerTrigger.closest<HTMLElement>(".source-group")?.classList.toggle("is-picker-open", open);
}

libraryPickerTrigger.addEventListener("click", () => {
  const opening = libraryPickerPanel.hidden;
  setLibraryPickerOpen(opening);
  if (opening) {
    renderCDNLibraryOptions();
    requestAnimationFrame(scrollSelectedCDNLibraryOptionIntoView);
  }
});

libraryOptionList.addEventListener("click", event => {
  event.stopPropagation();
  const target = event.target as HTMLElement | null;
  if (handleCustomSourceVisibleSelection(event, libraryOptionList, "cdn")) return;
  if (handleSelectedCustomSourceAction(event)) return;
  if (target?.closest("[data-custom-source-action]")) {
    void handleCustomSourceRowAction(event);
    return;
  }
  const mergeCategory = target?.closest<HTMLButtonElement>("[data-select-category-all]");
  if (mergeCategory) {
    const category = mergeCategory.dataset.selectCategoryAll as CDNLibraryCategory | undefined;
    if (!category || !["optimized", "tri-network", "community"].includes(category)) return;
    const categoryIDs = categoryPresetLibraryIDs(category);
    applyPickerLibrarySelection(categoryIDs, categoryIDs.length > 0);
    setLibraryPickerOpen(false);
    return;
  }
  const libraryOption = target?.closest<HTMLButtonElement>("[data-library-source]");
  if (libraryOption) {
    const id = libraryOption.dataset.librarySource || "";
    if (!id) return;
    applyPickerLibrarySelection([id], true);
    setLibraryPickerOpen(false);
    return;
  }
  const addCustom = target?.closest<HTMLElement>("[data-open-custom-source-dialog]");
  if (addCustom) {
    openCustomSourceDialog();
    return;
  }
  const removeCustom = target?.closest<HTMLButtonElement>("[data-remove-custom-source]");
  if (removeCustom) {
    const id = removeCustom.dataset.removeCustomSource || "";
    customInputSources = customInputSources.filter(item => item.id !== id);
    if (id === "__manual_ip__") {
      byId<HTMLTextAreaElement>("directIP").value = "";
      manualIPSelected = false;
    }
    selectedCustomSourceIDs = selectedCustomSourceIDs.filter(item => item !== id);
    selectedProxyIPCustomSourceIDs = selectedProxyIPCustomSourceIDs.filter(item => item !== id);
    updateProxyIPCustomPickerLabel();
    renderLibraryCategoryFilters();
    renderProxyIPLibraryFilters();
    renderProxyIPLibraryOptions();
    renderCDNLibraryOptions();
    setLibraryPickerSummary();
    updateCustomSourceDescription();
    scheduleSettingsSave();
    return;
  }
});

libraryOptionList.addEventListener("change", event => {
  event.stopPropagation();
  const target = event.target as HTMLElement | null;
  const checkbox = target?.closest<HTMLInputElement>("[data-custom-source-id]");
  if (!checkbox) return;
  const id = checkbox.dataset.customSourceId || "";
  if (id === "__manual_ip__") {
    manualIPSelected = checkbox.checked;
  } else {
    const selected = new Set(selectedCustomSourceIDs);
    if (checkbox.checked) selected.add(id); else selected.delete(id);
    selectedCustomSourceIDs = customInputSources.map(item => item.id).filter(id => selected.has(id) && id !== "__manual_ip__");
  }
  renderLibraryCategoryFilters();
  setLibraryPickerSummary();
  updateCustomSourceDescription();
  syncRenderedCDNPickerSelection();
  scheduleSettingsSave();
});

updateManualIPCount();
window.addEventListener("app:locale-changed", updateManualIPCount);
byId<HTMLTextAreaElement>("directIP").addEventListener("input", () => {
  updateManualIPCount();
  // Editing is separate from enabling: the explicit "加入当前模式" action
  // or the list checkbox controls whether manual candidates are scanned.
  if (activeLibraryCategory === "custom" && !libraryPickerPanel.hidden) renderCDNLibraryOptions();
  if (taskMode === "proxyip" || taskMode === "mihomo") renderProxyIPLibraryOptions();
  renderLibraryCategoryFilters();
  updateCustomSourceDescription();
  if (customSourceDialog.hidden) scheduleSettingsSave();
});

document.addEventListener("click", event => {
  const picker = byId<HTMLElement>("libraryPicker");
  if (!picker) return;
  const path = typeof event.composedPath === "function" ? event.composedPath() : [];
  const target = event.target as Node | null;
  const inside = path.includes(picker) || Boolean(target && picker.contains(target));
  if (!inside) setLibraryPickerOpen(false);
});

document.addEventListener("keydown", event => {
  if (event.key !== "Escape") return;
  if (!customSourceDialog.hidden) {
    closeCustomSourceDialog();
    return;
  }
  if (proxyIPCustomPickerOpen) {
    setProxyIPCustomPickerOpen(false);
    proxyipCustomPickerTrigger.focus();
    return;
  }
  if (!libraryPickerPanel.hidden) {
    setLibraryPickerOpen(false);
    libraryPickerTrigger.focus();
  }
});

librarySelectionValue.addEventListener("change", () => {
  const selected = librarySelectionValue.value;
  if (selected === "all" || selected === "premium-line-bundle" || selected === "optimized-line-bundle" || selected === "carrier-cidr-bundle" || selected === "cidr-blind-scan-bundle" || libraries.some(item => item.id === selected && librarySupportsMode(item, "cdn"))) {
    setSelectedLibraries([selected], true);
    scheduleSettingsSave();
  } else if (selected === "__local") {
    selectedLibraryIDs = [];
    if (!useIPv6PreferenceExplicit) useIPv6Preference = true;
    syncCDNIPv6OptionUI();
    inputFile.value = "";
    sourceDescription.textContent = "请在自定义分类中管理本地文件和 HTTP(S) 链接。";
    sourceDescription.removeAttribute("title");
    if (activeLibraryCategory === "custom") updateCustomSourceDescription();
    setLibraryPickerSummary();
    renderCDNLibraryOptions();
    scheduleSettingsSave();
  }
});

libraryCategoryFilters.addEventListener("click", event => {
  const button = (event.target as HTMLElement | null)?.closest<HTMLButtonElement>("[data-library-category]");
  if (!button) return;
  const rawCategory = button.dataset.libraryCategory || "cidr";
  if (!["cidr", "optimized", "tri-network", "community", "custom"].includes(rawCategory)) return;
  const nextCategory = rawCategory as typeof activeLibraryCategory;
  if (nextCategory === activeLibraryCategory) return;

  // Save the selection in the category being left, then restore the last
  // selection for the category being entered. Each category has its own slot.
  rememberCurrentCategoryLibrary();
  activeLibraryCategory = nextCategory;
  persistActiveLibraryCategory(activeLibraryCategory);
  librarySearchInput.value = "";

  if (nextCategory === "custom") {
    void refreshCustomSourceFileStatuses();
    selectedLibraryIDs = [];
    inputFile.value = "";
    librarySelectionValue.value = "__local";
    if (!useIPv6PreferenceExplicit) useIPv6Preference = true;
    renderLibraryCategoryFilters();
    renderCDNLibraryOptions();
    setLibraryPickerSummary();
    syncCDNIPv6OptionUI();
    updateCustomSourceDescription();
    persistLibrarySelectionByCategory();
    persistLibraryPickerState();
    scheduleSettingsSave();
    return;
  }

  const remembered = rememberedLibraryForCategory(nextCategory);
  if (remembered.length) {
    selectedLibraryIDs = remembered;
    inputFile.value = remembered[0];
    librarySelectionValue.value = remembered[0];
  } else {
    selectedLibraryIDs = [];
    if (inputFile.value === "all" || libraries.some(item => item.id === inputFile.value)) inputFile.value = "";
    librarySelectionValue.value = "__local";
    sourceDescription.textContent = `已切换到「${libraryCategoryLabel(nextCategory)}」，请选择该分类下的来源。`;
    sourceDescription.removeAttribute("title");
  }

  if (!useIPv6PreferenceExplicit) useIPv6Preference = !officialIPv4OnlySelected() || officialIPv6CIDRSelected();
  renderLibraryCategoryFilters();
  renderCDNLibraryOptions();
  setLibraryPickerSummary();
  syncCDNIPv6OptionUI();
  if (selectedLibraryIDs.length) {
    const library = libraries.find(item => item.id === selectedLibraryIDs[0]);
    if (library) updateSourceDescription(library);
    applyLibraryAutoDefaults(selectedLibraryIDs);
  }
  persistLibrarySelectionByCategory();
  persistLibraryPickerState();
  scheduleSettingsSave();
});

librarySearchInput.addEventListener("input", () => {
  renderCDNLibraryOptions();
});

proxyipLibraryFilters.addEventListener("click", event => {
  event.stopPropagation();
  const button = (event.target as HTMLElement | null)?.closest<HTMLButtonElement>("[data-proxyip-tag]");
  if (!button || button.disabled || proxyIPCandidatePresetsActive()) return;
  const nextTag = button.dataset.proxyipTag || "all";
  if (nextTag === activeProxyIPTag) return;
  proxyIPUseOptimizedCandidates = false;
  mihomoUseOptimizedCandidates = false;
  mihomoUsePreviousProxyIPCandidates = false;
  activeProxyIPTag = nextTag;
  proxyipLibrarySearchInput.value = "";
  proxyipCustomSearchInput.value = "";
  setProxyIPCustomPickerOpen(false);
  updateProxyIPCandidatePresetButtons();
  renderProxyIPLibraryFilters();
  renderProxyIPLibraryOptions();
  scheduleSettingsSave();
});

proxyipLibrarySearchInput.addEventListener("input", () => {
  renderProxyIPLibraryOptions(true);
});

proxyipCustomSearchInput.addEventListener("input", () => {
  renderProxyIPLibraryOptions(true);
});

function syncRenderedProxyIPPickerSelection(): void {
  for (const checkbox of Array.from(proxyipLibraryOptions.querySelectorAll<HTMLInputElement>("[data-proxyip-custom-source-id]"))) {
    checkbox.checked = selectedProxyIPCustomSourceIDs.includes(checkbox.dataset.proxyipCustomSourceId || "");
    checkbox.closest<HTMLElement>(".custom-library-source")?.classList.toggle("selected", checkbox.checked);
  }
  const count = proxyipLibraryOptions.querySelector<HTMLElement>("[data-proxyip-custom-selection-summary]");
  if (count) count.textContent = `已选择 ${selectedCustomSourcePayload("proxyip").count} 项`;
  updateSelectedCustomSourceActions(proxyipLibraryOptions, "proxyip");
  updateProxyIPCustomPickerLabel();
}

proxyipCustomPickerTrigger.addEventListener("click", event => {
  event.stopPropagation();
  if (proxyipCustomPickerTrigger.disabled || activeProxyIPTag !== "__custom__") return;
  const opening = proxyipCustomPickerPanel.hidden;
  if (opening) renderProxyIPLibraryOptions();
  setProxyIPCustomPickerOpen(opening);
});

document.addEventListener("click", event => {
  const anchor = byId<HTMLElement>("proxyipLibrarySelectRow").closest<HTMLElement>(".proxyip-custom-picker-anchor");
  const path = typeof event.composedPath === "function" ? event.composedPath() : [];
  const target = event.target as Node | null;
  const inside = Boolean(anchor && (path.includes(anchor) || (target && anchor.contains(target))));
  if (!inside) setProxyIPCustomPickerOpen(false);
});

proxyipLibrarySelect.addEventListener("change", () => {
  const nextSelection = proxyipLibrarySelect.value || "__scan_current__";
  if (nextSelection === "__no_filter_matches__") return;
  const previousSelection = selectedProxyIPLibraryIDs[0] || savedProxyIPLibrary;
  selectedProxyIPLibraryIDs = [nextSelection];
  savedProxyIPLibrary = nextSelection;
  if (previousSelection !== nextSelection) {
    proxyipLibraryStatus.textContent = `已选择「${proxyIPSelectionLabel()}」。`;
  }
  scheduleSettingsSave();
});

proxyipLibraryOptions.addEventListener("click", event => {
  event.stopPropagation();
  const target = event.target as HTMLElement | null;
  if (handleCustomSourceVisibleSelection(event, proxyipLibraryOptions, "proxyip")) return;
  if (handleSelectedCustomSourceAction(event)) return;
  if (target?.closest("[data-custom-source-action]")) {
    void handleCustomSourceRowAction(event);
    return;
  }
  const removeCustom = target?.closest<HTMLButtonElement>("[data-remove-custom-source]");
  if (removeCustom) {
    const id = removeCustom.dataset.removeCustomSource || "";
    customInputSources = customInputSources.filter(item => item.id !== id);
    if (id === "__manual_ip__") {
      byId<HTMLTextAreaElement>("directIP").value = "";
      manualIPSelected = false;
    }
    selectedCustomSourceIDs = selectedCustomSourceIDs.filter(item => item !== id);
    selectedProxyIPCustomSourceIDs = selectedProxyIPCustomSourceIDs.filter(item => item !== id);
    updateProxyIPCustomPickerLabel();
    renderLibraryCategoryFilters();
    renderProxyIPLibraryFilters();
    renderProxyIPLibraryOptions();
    renderCDNLibraryOptions();
    setLibraryPickerSummary();
    updateCustomSourceDescription();
    scheduleSettingsSave();
    return;
  }
  if (target?.closest("[data-open-custom-source-dialog]")) {
    activateProxyIPCustomSourceView(true);
    return;
  }
});

proxyipLibraryOptions.addEventListener("change", event => {
  event.stopPropagation();
  const customCheckbox = (event.target as HTMLElement | null)?.closest<HTMLInputElement>("[data-proxyip-custom-source-id]");
  if (!customCheckbox) return;
  const previous = selectedProxyIPCustomSourceIDs.join("|");
  const id = customCheckbox.dataset.proxyipCustomSourceId || "";
  const selected = new Set(selectedProxyIPCustomSourceIDs);
  if (customCheckbox.checked) selected.add(id); else selected.delete(id);
  selectedProxyIPCustomSourceIDs = Array.from(selected);
  syncRenderedProxyIPPickerSelection();
  const next = selectedProxyIPCustomSourceIDs.join("|");
  if (previous !== next) {
    proxyipLibraryStatus.textContent = `已选择「${proxyIPSelectionLabel()}」。`;
  }
  scheduleSettingsSave();
});

// Built-in ProxyIP/Mihomo sources use the original native single-select; only Custom uses checkboxes.

startButton.addEventListener("click", () => {
  triggerHapticFeedback("selection");
  if (taskMode === "proxyip") void startProxyIPScan();
  else if (taskMode === "mihomo") void startMihomoScan();
  else void startScan();
});
byId<HTMLButtonElement>("checkCdnProxyIPButton").addEventListener("click", () => {
  triggerHapticFeedback("selection");
  void startCDNProxyIPCheck();
});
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
byId<HTMLInputElement>("mihomoModeServer").addEventListener("change", () => setMihomoMode("server"));

stopButton.addEventListener("click", async () => {
  if (!running || stopping) return;
  triggerHapticFeedback("selection");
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
  else addLog("复制日志失败：剪贴板不可用。");
  setTimeout(() => {
    button.textContent = previous;
    button.classList.remove("copied");
  }, 1400);
}

byId<HTMLButtonElement>("copyLog").addEventListener("click", () => { void copyLogHistory(); });
byId<HTMLButtonElement>("clearLog").addEventListener("click", () => { resetRunLogs(); });
resultFilter.addEventListener("change", () => {
  if (taskMode === "proxyip" && lastProxyIPSummary) renderProxyIPSummary(lastProxyIPSummary);
  else if (taskMode === "mihomo" && lastMihomoSummary) renderMihomoSummary(lastMihomoSummary);
  else if (taskMode === "cdn" && lastSummary) renderSummary(lastSummary);
});

function applyResultSort(key: ResultSortKey | null) {
  resultSort = key ? { key, direction: resultSort && resultSort.key === key ? resultSort.direction : resultSortDefaults[key] } : null;
  updateSortHeaders();
  if (taskMode === "cdn" && lastSummary) renderSummary(lastSummary);
  else if (taskMode === "proxyip" && lastProxyIPSummary) renderProxyIPSummary(lastProxyIPSummary);
  else if (taskMode === "mihomo" && lastMihomoSummary) renderMihomoSummary(lastMihomoSummary);
}

resultSortSelect.addEventListener("change", () => {
  const key = resultSortSelect.value === "none" ? null : resultSortSelect.value as ResultSortKey;
  applyResultSort(key);
});
resultHead.addEventListener("click", event => {
  const button = (event.target as HTMLElement).closest<HTMLButtonElement>("button[data-sort]");
  if (!button) return;
  const key = button.dataset.sort as ResultSortKey;
  const direction: 1 | -1 = resultSort && resultSort.key === key
    ? (resultSort.direction === 1 ? -1 : 1)
    : resultSortDefaults[key];
  resultSort = { key, direction };
  updateSortHeaders();
  if (taskMode === "cdn" && lastSummary) renderSummary(lastSummary);
  else if (taskMode === "proxyip" && lastProxyIPSummary) renderProxyIPSummary(lastProxyIPSummary);
  else if (taskMode === "mihomo" && lastMihomoSummary) renderMihomoSummary(lastMihomoSummary);
});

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
  ensureResultKeyRendered(key);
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
  setTimeout(() => card.classList.remove("result-card-opened"), 1300);
}
resultBody.addEventListener("dblclick", event => {
  if ((event.target as HTMLElement).closest("button, a, input, select")) return;
  const row = (event.target as HTMLElement).closest<HTMLTableRowElement>("tr[data-result-key]");
  const key = row ? row.dataset.resultKey : "";
  if (key) openResultCardForRow(key);
});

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

function startMobileLongPressSelection(origin: HTMLElement, selector: string) {
  if (origin.closest("button, a, input, select, textarea")) return;
  const target = origin.closest<HTMLElement>(selector);
  if (!target) return;
  window.clearTimeout(longPressTimer);
  longPressTimer = setTimeout(() => {
    mobileSelectionMode = true;
    selectResultRow(target, null, true);
    suppressNextResultClick = true;
  }, 480);
}
function beginMobileLongPressSelection(event: PointerEvent, selector: string) {
  if (event.pointerType !== "touch") return;
  startMobileLongPressSelection(event.target as HTMLElement, selector);
}
function beginMobileTouchLongPressSelection(event: TouchEvent, selector: string) {
  startMobileLongPressSelection(event.target as HTMLElement, selector);
}

if (typeof window.PointerEvent !== "undefined") {
  resultBody.addEventListener("pointerdown", event => beginMobileLongPressSelection(event, "tr[data-result-key]"));
  resultCards.addEventListener("pointerdown", event => beginMobileLongPressSelection(event, "[data-result-key]"));
  for (const eventName of ["pointerup", "pointercancel", "pointermove", "pointerleave"]) {
    resultBody.addEventListener(eventName, () => window.clearTimeout(longPressTimer));
    resultCards.addEventListener(eventName, () => window.clearTimeout(longPressTimer));
  }
} else {
  resultBody.addEventListener("touchstart", event => beginMobileTouchLongPressSelection(event, "tr[data-result-key]"), { passive: true });
  resultCards.addEventListener("touchstart", event => beginMobileTouchLongPressSelection(event, "[data-result-key]"), { passive: true });
  for (const eventName of ["touchend", "touchcancel", "touchmove", "touchleave"]) {
    resultBody.addEventListener(eventName, () => window.clearTimeout(longPressTimer));
    resultCards.addEventListener(eventName, () => window.clearTimeout(longPressTimer));
  }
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
byId<HTMLButtonElement>("copySelectedURIs").addEventListener("click", () => {
  const keys = new Set(selectedResultKeys);
  const items = filteredMihomoResults();
  void copyMihomoURIs(items.filter(item => keys.has(resultKey(item))), "选中节点 URI");
});

window.addEventListener("keydown", event => {
  const target = event.target as HTMLElement | null;
  const inEditable = Boolean(target && target.closest("input, textarea, select, [contenteditable='true']"));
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
byId<HTMLButtonElement>("copyMihomoURIs").addEventListener("click", () => { void copyMihomoURIs(selectedMihomoResults(), selectedResultKeys.size ? "选中节点 URI" : "节点 URI"); });
byId<HTMLButtonElement>("copyMihomoEndpoints").addEventListener("click", () => { void copyMihomoEndpoints(); });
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

const mobileTabButtons = Array.from(document.querySelectorAll<HTMLButtonElement>("#mobileTabs [data-tab]"));
mobileTabButtons.forEach(button => {
  button.addEventListener("click", () => {
    const tab = button.dataset.tab === "results" ? "results" : "config";
    setMobileTab(tab);
    scrollWorkspaceIntoView(tab);
  });
  button.addEventListener("keydown", event => {
    const currentIndex = mobileTabButtons.indexOf(button);
    let nextIndex = currentIndex;
    if (event.key === "ArrowRight" || event.key === "ArrowDown") nextIndex = (currentIndex + 1) % mobileTabButtons.length;
    else if (event.key === "ArrowLeft" || event.key === "ArrowUp") nextIndex = (currentIndex - 1 + mobileTabButtons.length) % mobileTabButtons.length;
    else if (event.key === "Home") nextIndex = 0;
    else if (event.key === "End") nextIndex = mobileTabButtons.length - 1;
    else return;
    event.preventDefault();
    const nextButton = mobileTabButtons[nextIndex];
    const tab = nextButton.dataset.tab === "results" ? "results" : "config";
    setMobileTab(tab, true);
    scrollWorkspaceIntoView(tab);
  });
});
setMobileTab("config");

const mobileTabsElement = byId<HTMLElement>("mobileTabs");
const updateMobileNavigationDensity = () => {
  const scrollTop = Math.max(0, window.scrollY || document.documentElement.scrollTop || document.body.scrollTop || 0);
  mobileTabsElement.classList.toggle("is-compact", scrollTop > 72);
  document.documentElement.classList.toggle("has-page-scroll", scrollTop > 10);
};
window.addEventListener("scroll", updateMobileNavigationDensity, { passive: true });
window.addEventListener("resize", () => {
  const activeTab = workspaceGrid.dataset.mobileTab === "results" ? "results" : "config";
  setMobileTab(activeTab);
  updateMobileNavigationDensity();
});
updateMobileNavigationDensity();

function mihomoSpeedPresentation(item: MihomoResult): { text: string; tone: string; detail: string; status: string } {
  const speed = numericValue(item.speedMBps);
  const check = item.checks?.speed;
  if (speed !== null && speed > 0) {
    const text = `${speed.toFixed(2)} MB/s`;
    return { text, tone: "success", detail: check?.detail || `下载速度：${text}`, status: "测速成功" };
  }
  if (check?.status === "failed" || item.speedTested === true) {
    const text = check?.value?.includes("取消") ? "测速已取消" : "测速失败";
    return { text, tone: "failed", detail: [check?.value, check?.detail].filter(Boolean).join("：") || "测速已执行，但未获得有效下载速度", status: text };
  }
  if (check?.status === "available") {
    return { text: check.value || "测速完成", tone: "success", detail: check.detail || check.value || "测速通过", status: "测速成功" };
  }
  const detail = [check?.value, check?.detail].filter(Boolean).join("；");
  return { text: "未测速", tone: "unknown", detail: detail || "未执行下载测速（测速关闭或节点未通过测活门槛）", status: "未测速" };
}


function renderMihomoRow(item: MihomoResult, container: ParentNode) {
  const row = document.createElement("tr");
  attachResultRow(row, item);
  const nameLabel = document.createElement("div");
  nameLabel.className = "mihomo-list-node-name";
  const primaryName = document.createElement("span");
  primaryName.textContent = item.name || `${item.server}:${item.port}`;
  const metadata = document.createElement("small");
  metadata.className = "mihomo-list-node-meta";
  metadata.textContent = [
    item.protocol, item.network?.toUpperCase(), item.reality ? "REALITY" : item.tls ? "TLS" : "",
    item.host ? `Host ${item.host}` : "", item.sni ? `SNI ${item.sni}` : "",
    item.serviceName ? `Service ${item.serviceName}` : item.path ? `Path ${item.path}` : "",
    item.mode ? `Mode ${item.mode}` : "",
  ].filter(Boolean).join(" · ");
  metadata.title = metadata.textContent;
  nameLabel.append(primaryName);
  if (metadata.textContent) nameLabel.append(metadata);
  appendModeCell(row, "name", nameLabel, `${item.protocol} ${item.server}:${item.port}`);
  appendModeCell(row, "proxy", item.baseline ? "原节点基准" : item.serverOverride ? `Server ${mihomoServerEndpoint(item)}` : item.proxyIP ? `ProxyIP ${item.proxyIP}` : "原订阅节点");
  const transportText = mihomoTransportListText(item);
  const transportTitle = mihomoTransportTitle(item);
  const transportTone = item.transportStatus === "connected" ? "success" : item.transportStatus === "failed" || item.transportStatus === "error" ? "failed" : "unknown";
  appendModeCell(row, "transport", mihomoResultChip(transportText, transportTone, transportTitle), transportTitle);
  const isProxyIPMode = (lastMihomoSummary?.mode || mihomoMode) === "proxyip";
  const cloudflareText = isProxyIPMode ? "—" : item.cloudflare ? "CDN 可达"
    : !item.cloudflareChecked ? "未验证" : item.cloudflareStatusCode ? `HTTP ${item.cloudflareStatusCode} · 未通过` : "Trace 未通过";
  if (!isProxyIPMode) {
    const cloudflareTone = item.cloudflare ? "success" : item.cloudflareChecked ? "failed" : "unknown";
    const cloudflareChip = mihomoResultChip(cloudflareText, cloudflareTone, cloudflareText);
    cloudflareChip.classList.add("mihomo-cloudflare-status");
    appendModeCell(row, "cloudflare", cloudflareChip, cloudflareText);
  }
  const openAITag = mihomoOpenAITag(item);
  const openAITagTone = openAITag === "GPT⁺" ? "success" : openAITag === "GPT" ? "partial" : openAITag === "GPT ×" ? "failed" : "unknown";
  const openAITagTitle = `ChatGPT 状态：${openAITag}`;
  appendModeCell(row, "chatgpt", mihomoResultChip(openAITag, openAITagTone, openAITagTitle), openAITagTitle);
  const platformTags = mihomoServiceTags(item).filter(tag => tag.text.indexOf("Cloudflare") !== 0 && tag.text.indexOf("ChatGPT") !== 0);
  const platformContainer = document.createElement("div");
  platformContainer.className = "mihomo-list-tags";
  for (const tag of platformTags) {
    const chip = document.createElement("span");
    chip.className = `result-service-tag ${tag.tone}`;
    const compactLabel = tag.text.startsWith("YouTube") ? "YT"
      : tag.text.startsWith("Netflix") ? "NF"
        : tag.text.startsWith("Disney+") ? "D+"
          : tag.text.startsWith("Gemini") ? "GM"
            : tag.text.startsWith("TikTok") ? "TT" : tag.text;
    chip.textContent = compactLabel;
    chip.title = `${tag.text} · ${tag.title}`;
    chip.setAttribute("aria-label", tag.text);
    platformContainer.appendChild(chip);
  }
  appendModeCell(row, "platforms", platformContainer.childElementCount ? platformContainer : "未检测", mihomoPlatforms(item));
  const routeParts: string[] = [];
  if (item.serverRouteEvidence) routeParts.push(`server·${mihomoRouteEvidenceSummary(item.serverRouteEvidence)}`);
  if (item.proxyIPRouteEvidence) routeParts.push(`proxyip·${mihomoRouteEvidenceSummary(item.proxyIPRouteEvidence)}`);
  const routeSummary = routeParts.join("|") || "未检测";
  const routeCell = document.createElement("div");
  routeCell.className = "mihomo-route-list-cell";
  routeCell.textContent = routeSummary;
  appendModeCell(row, "route", routeCell, routeSummary);
  const exitSummary = [item.nonCFExitIP, mihomoExitLocationText(item)].filter(Boolean).join(" / ") || "未获取";
  appendModeCell(row, "exit", exitSummary, exitSummary);
  appendModeCell(row, "exitType", item.nonCFExitNetworkType || "未获取", item.nonCFExitIPInfoSource ? `非 Cloudflare 出口 IP 情报来源：${item.nonCFExitIPInfoSource}` : "非 Cloudflare 出口网络类型尚未获取");
  appendModeCell(row, "exitNetwork", [item.nonCFExitASN, item.nonCFExitOrg].filter(Boolean).join(" · ") || "未获取", [item.nonCFExitASN, item.nonCFExitOrg, item.nonCFExitIPInfoSource].filter(Boolean).join(" · ") || "ASN / 网络组织信息尚未获取");
  appendModeCell(row, "latency", mihomoLivenessPassed(item) && item.latencyMs > 0 ? `${item.latencyMs} ms` : "—");
  const speedState = mihomoSpeedPresentation(item);
  const serverSpeedChip = mihomoResultChip(speedState.text, speedState.tone, speedState.detail);
  serverSpeedChip.classList.add("mihomo-speed-chip");
  appendModeCell(row, "speed", serverSpeedChip, speedState.detail);
  appendRowCopyButton(row, resultKey(item));
  container.appendChild(row);
}

function renderMihomoSummary(summary: MihomoSummary) {
  setMetricOutcomeTone(summary.serviceError || (summary.total > 0 && summary.success === 0) ? "error" : summary.stopped || summary.transportFailures ? "warning" : "neutral");
  clearPendingResultRender();
  setResultSkeleton(false);
  lastMihomoSummary = summary;
  setResultMode("mihomo", false);
  const candidateTotal = summary.candidateTotal !== undefined ? summary.candidateTotal : summary.total;
  const candidateSuccess = summary.candidateSuccess !== undefined ? summary.candidateSuccess : summary.success;
  const candidateRejected = summary.candidateRejected !== undefined ? summary.candidateRejected : Math.max(0, candidateTotal - candidateSuccess - (summary.candidateUntested || 0));
  const candidateUntested = summary.candidateUntested || 0;
  const candidateTransportFailures = summary.candidateTransportFailures !== undefined ? summary.candidateTransportFailures : (summary.transportFailures || 0);
  const baselineTotal = summary.baselineTotal || 0;
  const summaryMode = summary.mode || mihomoMode;
  const baselineInfo = summaryMode === "proxyip" ? "" : (baselineTotal ? `；原节点基准 ${summary.baselineSuccess || 0}/${baselineTotal}` : "");
  const sourceOnlyRun = candidateTotal === 0 && baselineTotal > 0;
  const displayTotal = summaryMode === "proxyip" ? candidateTotal : sourceOnlyRun ? baselineTotal : candidateTotal;
  const displaySuccess = summaryMode === "proxyip" ? candidateSuccess : sourceOnlyRun ? (summary.baselineSuccess || 0) : candidateSuccess;
  byId<HTMLElement>("metricTotal").textContent = displayTotal.toLocaleString();
  byId<HTMLElement>("metricAlive").textContent = displaySuccess.toLocaleString();
  const mode = summaryMode;
  const servicePassCount = summary.results.filter(item => mihomoHasServicePass(item) && (mode !== "proxyip" || !item.baseline)).length;
  byId<HTMLElement>("metricQualified").textContent = servicePassCount.toLocaleString();
  setMetricDuration(summary.elapsedSeconds);
  const noAliveNodes = mode === "proxyip"
    ? candidateSuccess === 0
    : summary.results.length > 0 && !summary.results.some(mihomoLivenessPassed);
  byId<HTMLElement>("metricOutput").textContent = noAliveNodes ? (mode === "proxyip"
    ? sourceOnlyRun ? `没有生成注入任务；原节点基准通过 ${summary.baselineSuccess || 0}/${baselineTotal}` : "没有 ProxyIP 替换成功的节点"
    : "没有获取到存活节点") : summary.serviceError || (sourceOnlyRun
    ? `当前来源不支持替换，仅检测原节点：${summary.baselineSuccess || 0}/${summary.baselineTotal} 个测活通过`
    : mode === "proxyip"
      ? `独立 ProxyIP 注入通过 ${candidateSuccess}/${candidateTotal} · 失败 ${candidateRejected} · 未完成 ${candidateUntested}${baselineInfo}`
      : summary.transportFailures ? `节点测活失败 ${summary.transportFailures} 个${baselineInfo}` : summary.stopped ? "任务已停止" : "Mihomo 实测完成");
  clearChildren(resultBody);
  clearChildren(resultCards);
  const items = sortedMihomoResults(filteredMihomoResults());
  const passLabel = sourceOnlyRun
    ? `${summary.baselineSuccess || 0}/${summary.baselineTotal} 个原节点测活通过（没有符合替换条件的节点）`
    : mode === "proxyip"
      ? `${candidateSuccess}/${candidateTotal} 个独立 ProxyIP 注入任务通过`
      : mode === "server"
        ? `${candidateSuccess}/${candidateTotal} 个 Server 替换组合测活通过`
        : `${candidateSuccess}/${candidateTotal} 个原节点测活通过`;
  const resultDenominator = mode === "proxyip" && candidateTotal > 0 ? candidateTotal : summary.results.length;
  const youtubeFilterLabels: Record<string, string> = {
    "youtube-premium": "仅 YT Premium 可用",
    "youtube-no-premium": "仅 YT Premium 不支持",
    "youtube-exclude-no-premium": "排除 YT Premium 不支持",
  };
  const youtubeFilterLabel = youtubeFilterLabels[resultFilter.value] || "";
  setResultCount(noAliveNodes ? (mode === "proxyip" ? "0 个 ProxyIP 替换成功" : "0 个存活节点") : `${items.length} / ${resultDenominator} 项 · ${passLabel}${baselineInfo}${youtubeFilterLabel ? ` · ${youtubeFilterLabel}` : ""}`);
  byId<HTMLElement>("resultHint").textContent = mode === "proxyip"
    ? sourceOnlyRun
      ? "当前来源没有符合条件的 ProxyIP 替换任务；原节点只保留统计数据，不显示在结果列表。"
      : "仅显示测活通过的 ProxyIP 注入节点。Server 下载按来源、协议、Host、UUID、Server 和端口分组，每组最多抽测 3 条有效路径并取平均速度；每个候选独立执行 Trace + Google 204 测活。"
    : "测活通过后继续测速和平台检测；出口 IP 信息仅供参考。";
  if (noAliveNodes) {
    // Failed-only batches do not add noise as individual cards/rows. Reuse the
    // same calm empty-state surface shown while a scan is running.
    setResultSkeleton(true, "idle");
    const skeleton = byId<HTMLElement>("resultSkeleton");
    skeleton.classList.add("is-empty");
    const title = byId<HTMLElement>("resultSkeletonTitle");
    const hint = byId<HTMLElement>("resultSkeletonHint");
    title.textContent = mode === "proxyip" ? "没有 ProxyIP 替换成功的节点" : "没有获取到存活节点";
    hint.textContent = mode === "proxyip"
      ? sourceOnlyRun
        ? `没有生成 ProxyIP 注入任务；原节点基准测活通过 ${summary.baselineSuccess || 0}/${baselineTotal}。原节点结果仅用于诊断，不混入替换结果。`
        : `已测试 ${candidateTotal} 个注入任务；原节点基准通过 ${summary.baselineSuccess || 0}/${baselineTotal}，但没有 ProxyIP 替换结果通过。请查看日志中的 Trace、Google 204 和备用候选失败原因。`
      : "请检查订阅链接、节点地址、UUID、Host、SNI 和本机网络环境后重试。";
    skeleton.setAttribute("aria-label", `${title.textContent}。${hint.textContent}`);
  } else if (!items.length) {
    const emptyMsg = summary.serviceError || (selectedResultFacetCount("mihomo") > 0
      ? "没有符合当前多维筛选条件的节点；可以清除部分筛选条件后重试。"
      : resultFilter.value === "alive"
        ? "没有测活通过的节点。"
        : resultFilter.value === "qualified"
          ? mode === "proxyip" ? "没有检测到有可用服务的注入节点。" : "没有检测到有可用服务的节点。"
          : resultFilter.value.startsWith("youtube-")
            ? "没有符合 YouTube Premium 筛选条件的节点。"
            : "没有可展示的 Mihomo 检测结果。");
    renderEmptyResultState(emptyMsg, "mihomo");
  } else {
    startVirtualResultRender(
      items,
      resultView,
      visibleResultColumnCount("mihomo"),
      resultView === "cards" ? renderMihomoCard : renderMihomoRow,
    );
  }
  updateResultActions();
  scheduleResponsiveColumnVisibility();
  void candidateTransportFailures;
}

const eventData = <T,>(event: unknown): T => {
  if (event && typeof event === "object" && "data" in event) return (event as { data: T }).data;
  return event as T;
};

// Wails v3 exposes the native IME inset watcher on both Android and iOS. Keep
// visualViewport as a geometry fallback for browser previews and older runtimes.
Events.On("common:keyboard", event => {
  const payload = eventData<{ visible?: boolean; height?: number }>(event);
  if (typeof payload?.visible !== "boolean") return;
  customSourceNativeKeyboardVisible = payload.visible;
  syncCustomSourceVisualViewport();
});

let pendingAppUpdate: AppUpdateInfo | null = null;
let openUpdateOnResume = false;
// The first desktop update result belongs to this application launch. Prompt once;
// later six-hour background checks may refresh the badge without reopening a
// dialog the user has already dismissed.
let desktopStartupUpdatePrompted = false;
const updateBackdrop = document.getElementById("mobileUpdateBackdrop");
const updateDialog = document.getElementById("mobileUpdateDialog");
const updateCurrentVersion = document.getElementById("mobileUpdateCurrentVersion");
const updateVersion = document.getElementById("mobileUpdateVersion");
const updateMeta = document.getElementById("mobileUpdateMeta");
const updateHint = document.getElementById("mobileUpdateHint");
const updateNotes = document.getElementById("mobileUpdateNotes");
const updateDownload = document.getElementById("mobileUpdateDownload") as HTMLButtonElement | null;
const updateInstall = document.getElementById("mobileUpdateInstall") as HTMLButtonElement | null;
const updateCancel = document.getElementById("mobileUpdateCancel") as HTMLButtonElement | null;
const desktopUpdateProgressEl = document.getElementById("mobileUpdateProgress");
const updateProgressLabel = document.getElementById("mobileUpdateProgressLabel");
const updateProgressValue = document.getElementById("mobileUpdateProgressValue");
const updateProgressBar = document.getElementById("mobileUpdateProgressBar") as HTMLElement | null;
const updateProgressDetail = document.getElementById("mobileUpdateProgressDetail");
const updateFootnote = document.getElementById("mobileUpdateFootnote");
let desktopUpdateStatus: "idle" | "preparing" | "downloading" | "verifying" | "installing" | "ready" | "error" | "cancelled" = "idle";
let desktopUpdateBusy = false;
let desktopUpdateCancelPending = false;
let desktopUpdaterAvailable = false;
let desktopUpdaterUnavailableReason = "";
let desktopUpdatePercent: number | null = null;
let desktopUpdateDetail = "";
updateNotes?.addEventListener("click", event => {
  const target = event.target as Element | null;
  const anchor = target?.closest<HTMLAnchorElement>("a[href]");
  if (!anchor) return;
  event.preventDefault();
  void ScanService.OpenInBrowser(anchor.href).catch(error => {
    addLog(`打开更新日志链接失败：${String(error)}`);
  });
});
const updateTriggers = Array.from(document.querySelectorAll<HTMLButtonElement>("[data-update-trigger]"));
const updateLater = byId<HTMLButtonElement>("mobileUpdateLater");
const cdnLineFallbackBackdrop = byId<HTMLDivElement>("cdnLineFallbackBackdrop");
const cdnLineFallbackAccept = byId<HTMLButtonElement>("cdnLineFallbackAccept");
const cdnLineFallbackCancel = byId<HTMLButtonElement>("cdnLineFallbackCancel");
let pendingCDNCIDRFallbackChoice: { optimizedID: string; cidrID: string; optimizedLabel: string; cidrLabel: string } | null = null;

function closeCDNLineFallback(accepted: boolean) {
  const pending = pendingCDNCIDRFallbackChoice;
  if (!pending) return;
  pendingCDNCIDRFallbackChoice = null;
  if (cdnLineFallbackBackdrop) cdnLineFallbackBackdrop.hidden = true;
  if (accepted) {
    setSelectedLibraries([pending.cidrID], true);
    scheduleSettingsSave();
    addLog(`已切换至 ${pending.cidrLabel}，即将改用 CIDR 扫描。`);
    window.setTimeout(() => { void startScan(); }, 80);
    return;
  }
  temporarilyUnavailableOptimizedSources.add(pending.optimizedID);
  setSelectedLibraries([], false);
  renderCDNLibraryOptions();
  setLibraryPickerSummary();
  addLog(`已暂时将「${pending.optimizedLabel}」精品线路候选降级（仅本次会话）；可改选 CIDR 网段，或重启后再次尝试。`);
}

cdnLineFallbackAccept?.addEventListener("click", () => closeCDNLineFallback(true));
cdnLineFallbackCancel?.addEventListener("click", () => closeCDNLineFallback(false));
cdnLineFallbackBackdrop?.addEventListener("click", event => {
  if (event.target === cdnLineFallbackBackdrop) closeCDNLineFallback(false);
});

const triggerUpdateHaptic = () => triggerHapticFeedback("selection");

let mobileNetworkConfirmResolver: ((accepted: boolean) => void) | null = null;
let mobileNetworkConfirmReturnFocus: HTMLElement | null = null;
let mobileNetworkConfirmTimeout: number | undefined;
const mobileNetworkConfirmBackdrop = byId<HTMLElement>("mobileNetworkConfirmBackdrop");
const mobileNetworkConfirmKicker = byId<HTMLElement>("mobileNetworkConfirmKicker");
const mobileNetworkConfirmTitle = byId<HTMLElement>("mobileNetworkConfirmTitle");
const mobileNetworkConfirmMessage = byId<HTMLElement>("mobileNetworkConfirmMessage");
const mobileNetworkConfirmCancel = byId<HTMLButtonElement>("mobileNetworkConfirmCancel");
const mobileNetworkConfirmContinue = byId<HTMLButtonElement>("mobileNetworkConfirmContinue");
if (mobileNetworkConfirmBackdrop && mobileNetworkConfirmBackdrop.parentElement !== document.body) {
  document.body.appendChild(mobileNetworkConfirmBackdrop);
}
let networkPreflightActive = false;
let lastObservedMobileVPNAt = 0;

function finishMobileNetworkConfirm(accepted: boolean): void {
  // Always settle an outstanding Promise, even if another UI path has already
  // hidden the backdrop. An unresolved Promise would keep the preflight lock
  // active and suppress every subsequent warning on older WebViews.
  const resolve = mobileNetworkConfirmResolver;
  mobileNetworkConfirmResolver = null;
  if (mobileNetworkConfirmTimeout !== undefined) {
    window.clearTimeout(mobileNetworkConfirmTimeout);
    mobileNetworkConfirmTimeout = undefined;
  }
  if (mobileNetworkConfirmBackdrop) mobileNetworkConfirmBackdrop.hidden = true;
  const returnFocus = mobileNetworkConfirmReturnFocus && document.documentElement.contains(mobileNetworkConfirmReturnFocus)
    ? mobileNetworkConfirmReturnFocus
    : null;
  mobileNetworkConfirmReturnFocus = null;
  // Release the preflight gate at the same time as the user's choice. The
  // async caller also clears it in finally; this synchronous release protects
  // old WebViews whose Promise continuation may be delayed or interrupted.
  networkPreflightActive = false;
  // Resolve before returning focus so a focus failure or legacy WebView quirk
  // can never leave the awaiting scan start suspended.
  resolve?.(accepted);
  if (returnFocus) {
    try { returnFocus.focus(); } catch { /* Some legacy WebViews reject focus during layout. */ }
  }
}

type MobileNetworkConfirmPresentation = {
  kicker?: string;
  title?: string;
  cancelLabel?: string;
  continueLabel?: string;
  poetic?: boolean;
};

function showMobileNetworkConfirm(
  lines: string[],
  presentation: MobileNetworkConfirmPresentation = {},
): Promise<boolean> {
  if (!mobileNetworkConfirmBackdrop || !mobileNetworkConfirmKicker || !mobileNetworkConfirmTitle
    || !mobileNetworkConfirmMessage || !mobileNetworkConfirmCancel || !mobileNetworkConfirmContinue) {
    throw new Error("Mobile network confirmation dialog markup is unavailable");
  }
  if (mobileNetworkConfirmResolver) finishMobileNetworkConfirm(false);
  mobileNetworkConfirmKicker.textContent = t(presentation.kicker || "网络提醒");
  mobileNetworkConfirmTitle.textContent = t(presentation.title || "网络环境提醒");
  mobileNetworkConfirmCancel.textContent = t(presentation.cancelLabel || "取消");
  mobileNetworkConfirmContinue.textContent = t(presentation.continueLabel || "继续检测");
  mobileNetworkConfirmReturnFocus = document.activeElement instanceof HTMLElement ? document.activeElement : null;
  // Use APIs supported by older Android System WebView versions. The
  // replaceChildren polyfill also covers third-party components that need it.
  while (mobileNetworkConfirmMessage.firstChild) {
    mobileNetworkConfirmMessage.removeChild(mobileNetworkConfirmMessage.firstChild);
  }
  for (const [index, line] of lines.entries()) {
    const paragraph = document.createElement("p");
    if (presentation.poetic && index < 2) paragraph.className = "mobile-network-confirm-verse";
    paragraph.textContent = t(line);
    mobileNetworkConfirmMessage.appendChild(paragraph);
  }
  return new Promise(resolve => {
    // Install the resolver before making the dialog visible so an immediate
    // tap/back action cannot race ahead of Promise initialization.
    mobileNetworkConfirmResolver = resolve;
    mobileNetworkConfirmBackdrop.hidden = false;
    // Safety release for WebViews that swallow a tap or Android back action.
    mobileNetworkConfirmTimeout = window.setTimeout(() => finishMobileNetworkConfirm(false), 120000);
    window.setTimeout(() => {
      if (!mobileNetworkConfirmBackdrop.hidden && mobileNetworkConfirmResolver === resolve) {
        try { mobileNetworkConfirmCancel.focus(); } catch { /* Focus is optional. */ }
      }
    }, 0);
  });
}

mobileNetworkConfirmCancel?.addEventListener("click", () => {
  triggerHapticFeedback("selection");
  finishMobileNetworkConfirm(false);
});
mobileNetworkConfirmContinue?.addEventListener("click", () => {
  triggerHapticFeedback("selection");
  finishMobileNetworkConfirm(true);
});
mobileNetworkConfirmBackdrop?.addEventListener("click", event => {
  if (event.target === mobileNetworkConfirmBackdrop) finishMobileNetworkConfirm(false);
});
document.addEventListener("keydown", event => {
  if (!mobileNetworkConfirmBackdrop || mobileNetworkConfirmBackdrop.hidden) return;
  if (event.key === "Escape") {
    event.preventDefault();
    finishMobileNetworkConfirm(false);
  } else if (event.key === "Tab") {
    const active = document.activeElement;
    if (event.shiftKey && active === mobileNetworkConfirmCancel) {
      event.preventDefault();
      mobileNetworkConfirmContinue?.focus();
    } else if (!event.shiftKey && active === mobileNetworkConfirmContinue) {
      event.preventDefault();
      mobileNetworkConfirmCancel?.focus();
    }
  }
});

let lastHapticAt = 0;
function triggerHapticFeedback(kind: "selection" | "impact" | "notification" = "selection") {
  if (!isMobileRuntime) return;
  const now = Date.now();
  if (now - lastHapticAt < 90) return;
  lastHapticAt = now;
  try { void Events.Emit("app:haptic", {}).catch(() => undefined); } catch { /* Haptics are optional. */ }
}

async function confirmMobileNetworkCaveat(
  task: "cdn" | "mihomo" | "proxyip" | "proxyip-route",
  speedTest: boolean,
  suppliedDiagnostics?: MobileNetworkDiagnostics | null,
  warnOnCellular = true,
): Promise<boolean> {
  // Both desktop and mobile must check active VPN/TUN adapters before local probes.
  // A desktop diagnostic payload has mobile=false; that must not disable the
  // VPN/TUN warning on Windows and other desktop platforms.
  const mobileRuntime = isMobileRuntime || suppliedDiagnostics?.mobile === true;
  if (networkPreflightActive) return false;
  networkPreflightActive = true;
  try {
    let diagnostics: MobileNetworkDiagnostics | null = suppliedDiagnostics || null;
    let nativeMobile = diagnostics?.mobile === true;
    let diagnosticsTimeout: number | undefined;
    if (!diagnostics) {
      try {
        // ProxyIP's remote API still uses the current system proxy. Its mobile
        // data warning is checked before that request; VPN/TUN warnings for
        // local probes are sent by Go after remote work and data downloads.
        const defaults = await Promise.race<ScanOptions | null>([
          ScanService.GetDefaults() as Promise<ScanOptions>,
          new Promise<null>(resolve => {
            diagnosticsTimeout = window.setTimeout(() => resolve(null), 4000);
          }),
        ]);
        if (defaults) {
          diagnostics = defaults.networkDiagnostics || null;
          nativeMobile = diagnostics?.mobile === true;
        } else {
          nativeMobile = isMobileRuntime;
        }
      } catch {
        // Still warn on mobile when native diagnostics are unavailable.
        nativeMobile = isMobileRuntime;
      } finally {
        if (diagnosticsTimeout !== undefined) window.clearTimeout(diagnosticsTimeout);
      }
    }
    const vpnSignal = diagnostics?.vpnLikely === true || diagnostics?.type === "vpn";
    if (!nativeMobile && !isMobileRuntime && !vpnSignal) return true;

    if (!diagnostics || diagnostics.available !== true) {
      // Do not block desktop scans when adapter inspection is unavailable.
      if ((!mobileRuntime && !vpnSignal) || task === "proxyip") return true;
      return await showMobileNetworkConfirm([
        "无法读取设备网络状态。",
        "请检查 VPN/TUN 是否开启；隧道可能影响检测结果。",
        "是否仍要继续？",
      ]);
    }

    const cellular = warnOnCellular && diagnostics.type === "cellular";
    if (vpnSignal) lastObservedMobileVPNAt = Date.now();
    // A few Android ROMs briefly omit TRANSPORT_VPN from consecutive network
    // snapshots. Retain a recent positive signal for 20 seconds so cancelling
    // the first warning does not make the next immediate launch miss it.
    const recentlyObservedVPN = Date.now() - lastObservedMobileVPNAt <= 20000;
    const vpn = (vpnSignal || recentlyObservedVPN) && task !== "proxyip";
    if (!cellular && !vpn) return true;

    const lines: string[] = [];
    if (vpn) {
      lines.push("检测到活动的 VPN / TUN 网卡。");
      const adapters = Array.isArray(diagnostics.interfaces) ? diagnostics.interfaces.filter(Boolean) : [];
      if (adapters.length) lines.push(`需留意的隧道网卡：${adapters.join("、")}`);
      lines.push("隧道可能接管检测流量，使出口 IP、延迟和路由跳数反映 VPN 路径，而非本机网络路径。");
      lines.push("建议暂时关闭该 VPN/TUN，或确认检测目标未经过隧道。");
    }
    if (cellular) {
      lines.push("当前使用移动数据网络，检测会消耗流量。");
      if (speedTest) lines.push("已启用下载测速，流量消耗可能明显增加。");
    }
    lines.push("仍要继续检测吗？");
    return await showMobileNetworkConfirm(lines);
  } catch {
    // If the UI can still render, make the diagnostic limitation visible.
    // Do not silently bypass the preflight on mobile.
    if (mobileRuntime) {
      const fallbackLines = [
        "网络状态读取失败，无法排除 VPN/TUN 对检测的影响。",
        "是否仍要继续检测？",
      ];
      try {
        return await showMobileNetworkConfirm(fallbackLines);
      } catch (dialogError) {
        // Emergency-only fallback for WebViews where the custom dialog itself
        // cannot render. Prefer the in-app dialog whenever it is available.
        console.warn("移动网络提醒弹窗无法显示，回退到系统确认框", dialogError);
        try { return window.confirm(fallbackLines.map(line => t(line)).join("\n\n")); }
        catch { return false; }
      }
    }
    return true;
  } finally {
    networkPreflightActive = false;
  }
}

function renderDesktopUpdaterProgress() {
  if (!desktopUpdateProgressEl || isMobileRuntime) return;
  desktopUpdateProgressEl.hidden = desktopUpdateStatus === "idle";
  desktopUpdateProgressEl.dataset.state = desktopUpdateStatus;
  desktopUpdateProgressEl.classList.toggle("is-indeterminate", desktopUpdateStatus === "preparing" || (desktopUpdateStatus === "downloading" && desktopUpdatePercent === null));
  if (updateProgressLabel) {
    const labels: Record<typeof desktopUpdateStatus, string> = {
      idle: "等待更新",
      preparing: "正在准备下载",
      downloading: "正在下载更新",
      verifying: "正在校验更新文件",
      installing: "正在准备替换程序",
      ready: "更新已准备就绪",
      error: "更新未能完成",
      cancelled: "更新已停止",
    };
    updateProgressLabel.textContent = labels[desktopUpdateStatus];
  }
  if (updateProgressValue) updateProgressValue.textContent = desktopUpdatePercent === null ? "" : `${Math.round(desktopUpdatePercent)}%`;
  if (updateProgressBar) updateProgressBar.style.width = desktopUpdatePercent === null ? "34%" : `${Math.max(0, Math.min(100, desktopUpdatePercent))}%`;
  if (updateProgressDetail) updateProgressDetail.textContent = desktopUpdateDetail;
  if (updateInstall) {
    updateInstall.hidden = isMobileRuntime || !desktopUpdaterAvailable || (desktopUpdateBusy && desktopUpdateStatus !== "ready");
    updateInstall.disabled = desktopUpdateBusy;
    updateInstall.textContent = desktopUpdateStatus === "ready"
      ? "重启并应用"
      : desktopUpdateStatus === "error" || desktopUpdateStatus === "cancelled"
        ? "重新开始应用内更新"
        : "应用内更新";
  }
  if (updateCancel) {
    updateCancel.hidden = isMobileRuntime || !desktopUpdaterAvailable || !desktopUpdateBusy;
    updateCancel.disabled = desktopUpdateCancelPending;
    updateCancel.textContent = desktopUpdateCancelPending ? "正在停止…" : "停止更新";
  }
}

function updateByteLabel(value: number): string {
  if (!Number.isFinite(value) || value < 0) return "0 B";
  if (value < 1024) return `${Math.round(value)} B`;
  if (value < 1024 * 1024) return `${(value / 1024).toFixed(1)} KB`;
  if (value < 1024 * 1024 * 1024) return `${(value / (1024 * 1024)).toFixed(1)} MB`;
  return `${(value / (1024 * 1024 * 1024)).toFixed(2)} GB`;
}

function setDesktopUpdaterError(message: string) {
  desktopUpdateBusy = false;
  desktopUpdateCancelPending = false;
  desktopUpdateStatus = "error";
  desktopUpdateDetail = message || "请检查网络连接，或改用浏览器下载。";
  renderDesktopUpdaterProgress();
}

const openUpdateModal = () => {
  if (!pendingAppUpdate || !updateBackdrop) return;
  updateBackdrop.hidden = false;
  renderDesktopUpdaterProgress();
  // Some older Android WebViews can throw when focus is moved into a freshly
  // displayed fixed-position dialog. Showing the dialog must not depend on it.
  try { updateLater?.focus(); } catch { /* Keep the update dialog visible. */ }
};

const closeUpdateModal = () => {
  if (updateBackdrop) updateBackdrop.hidden = true;
};

updateLater.addEventListener("click", () => {
  triggerUpdateHaptic();
  closeUpdateModal();
});
updateTriggers.forEach(trigger => {
  trigger.addEventListener("click", () => {
    if (!pendingAppUpdate) return;
    triggerUpdateHaptic();
    openUpdateModal();
  });
});

if (updateDownload) {
  updateDownload.addEventListener("click", () => {
    const update = pendingAppUpdate;
    if (!update?.downloadURL) return;
    triggerUpdateHaptic();
    updateDownload.disabled = true;
    ScanService.OpenInBrowser(update.downloadURL).then(() => {
      closeUpdateModal();
    }, error => {
      addLog(`打开更新下载链接失败：${String(error)}`);
    }).finally(() => {
      if (updateDownload) updateDownload.disabled = false;
    });
  });
}

if (updateInstall) {
  updateInstall.hidden = isMobileRuntime;
  updateInstall.addEventListener("click", () => {
    if (isMobileRuntime) return;
    triggerUpdateHaptic();
    if (desktopUpdateStatus === "ready") {
      updateInstall.disabled = true;
      try {
        void Events.Emit("app:update-restart-request", {}).catch(error => {
          updateInstall.disabled = false;
          setDesktopUpdaterError(`请求重启失败：${String(error)}`);
        });
      } catch (error) {
        updateInstall.disabled = false;
        setDesktopUpdaterError(`请求重启失败：${String(error)}`);
      }
      return;
    }
    if (desktopUpdateBusy) return;
    desktopUpdateBusy = true;
    desktopUpdateCancelPending = false;
    desktopUpdateStatus = "preparing";
    desktopUpdatePercent = null;
    desktopUpdateDetail = "正在连接更新源，随后下载并校验当前平台的更新文件。";
    renderDesktopUpdaterProgress();
    try {
      void Events.Emit("app:update-install-request", {}).catch(error => {
        setDesktopUpdaterError(`无法启动应用内更新：${String(error)}`);
      });
    } catch (error) {
      setDesktopUpdaterError(`无法启动应用内更新：${String(error)}`);
    }
  });
}

if (updateCancel) {
  updateCancel.addEventListener("click", () => {
    if (!desktopUpdateBusy || desktopUpdateCancelPending) return;
    triggerUpdateHaptic();
    desktopUpdateCancelPending = true;
    updateCancel.disabled = true;
    updateCancel.textContent = "正在停止…";
    try {
      void Events.Emit("app:update-cancel-request", {}).catch(error => {
        desktopUpdateCancelPending = false;
        setDesktopUpdaterError(`停止更新失败：${String(error)}`);
      });
    } catch (error) {
      desktopUpdateCancelPending = false;
      setDesktopUpdaterError(`停止更新失败：${String(error)}`);
    }
  });
}

if (updateBackdrop) {
  updateBackdrop.addEventListener("click", event => {
    if (event.target === updateBackdrop) {
      triggerUpdateHaptic();
      closeUpdateModal();
    }
  });
}

document.addEventListener("keydown", event => {
  if (event.key !== "Escape") return;
  if (cdnLineFallbackBackdrop && !cdnLineFallbackBackdrop.hidden) {
    triggerUpdateHaptic();
    closeCDNLineFallback(false);
    return;
  }
  if (updateBackdrop && !updateBackdrop.hidden) {
    triggerUpdateHaptic();
    closeUpdateModal();
  }
});

document.addEventListener("visibilitychange", () => {
  if (document.visibilityState === "visible" && openUpdateOnResume) {
    openUpdateOnResume = false;
    openUpdateModal();
  }
});

function showAppUpdate(info: AppUpdateInfo) {
  // Do not make the whole update UI depend on the download URL or Markdown
  // renderer. Older embedded WebViews may fail while rendering rich release
  // notes even though the native update check has already succeeded.
  if (!info || !info.hasUpdate || !updateBackdrop) return;
  const isNewRelease = !pendingAppUpdate || pendingAppUpdate.latestVersion !== info.latestVersion;
  pendingAppUpdate = info;
  if (isNewRelease && !isMobileRuntime && desktopUpdateStatus !== "idle") {
    desktopUpdateStatus = "idle";
    desktopUpdateBusy = false;
    desktopUpdateCancelPending = false;
    desktopUpdatePercent = null;
    desktopUpdateDetail = "";
  }

  const latestVersion = info.latestVersion ? `v${info.latestVersion}` : "新版本";
  const isIOSUpdate = info.platform === "ios";
  const isUnsignedIPA = isIOSUpdate && /unsigned/i.test(info.fileName || "");

  // Apply the version indicator before parsing release notes. This keeps the
  // version badge usable even if a legacy WebView cannot run the Markdown code.
  if (updateVersion) updateVersion.textContent = latestVersion;
  if (updateCurrentVersion) updateCurrentVersion.textContent = `当前 ${info.currentVersion ? `v${info.currentVersion.replace(/^v/i, "")}` : appVersionLabel}`;
  updateDialog?.classList.toggle("desktop-update-dialog", !isMobileRuntime);
  if (updateInstall) updateInstall.hidden = isMobileRuntime || !desktopUpdaterAvailable || desktopUpdateBusy;
  if (updateCancel) updateCancel.hidden = isMobileRuntime || !desktopUpdaterAvailable || !desktopUpdateBusy;
  if (updateFootnote) updateFootnote.textContent = isMobileRuntime
    ? "稍后再更新也没关系，版本号旁的更新提示会保留。"
    : desktopUpdaterAvailable
      ? "稍后关闭不会清除更新提示；更新准备完成后，可随时重启并应用。"
      : desktopUpdaterUnavailableReason
        ? `${desktopUpdaterUnavailableReason}；仍可使用浏览器下载。`
        : "稍后关闭不会清除更新提示；仍可使用浏览器下载。";
  updateTriggers.forEach(trigger => {
    trigger.disabled = false;
    trigger.classList.add("has-update");
    trigger.title = `发现 ${latestVersion}，点击查看更新信息`;
    trigger.setAttribute("aria-label", `发现新版本 ${latestVersion}，点击查看更新信息`);
  });

  if (updateMeta) {
    while (updateMeta.firstChild) updateMeta.removeChild(updateMeta.firstChild);
    const metadata = [
      { label: "发布", value: info.publishDate },
      { label: "大小", value: info.assetSize },
      { label: "架构", value: info.arch },
    ].filter(item => Boolean(item.value && item.value.trim()));
    metadata.forEach((entry, index) => {
      if (index > 0) {
        const divider = document.createElement("span");
        divider.className = "mobile-update-meta-divider";
        divider.setAttribute("aria-hidden", "true");
        updateMeta.appendChild(divider);
      }
      const item = document.createElement("span");
      item.className = "mobile-update-meta-item";
      const label = document.createElement("span");
      label.className = "mobile-update-meta-label";
      label.textContent = entry.label;
      const value = document.createElement("strong");
      value.className = "mobile-update-meta-value";
      value.textContent = entry.value;
      item.appendChild(label);
      item.appendChild(value);
      updateMeta.appendChild(item);
    });
    updateMeta.hidden = metadata.length === 0;
  }
  if (updateHint) {
    updateHint.hidden = !isUnsignedIPA;
    updateHint.textContent = isUnsignedIPA
      ? "此 IPA 未使用项目方证书签名。下载后需自行签名并安装，详见项目 iOS 安装指南。"
      : "";
  }
  if (updateDownload) {
    updateDownload.textContent = isIOSUpdate ? "下载 IPA" : info.platform === "android" ? "下载 APK" : "浏览器下载";
    updateDownload.disabled = !info.downloadURL;
    if (!info.downloadURL) updateDownload.title = "当前更新信息缺少下载地址";
    else updateDownload.removeAttribute("title");
  }

  if (isMobileRuntime) {
    if (document.visibilityState === "visible") openUpdateModal();
    else openUpdateOnResume = true;
  }

  if (updateNotes) {
    const releaseNotes = info.releaseNotes || "新版本已经发布，建议及时更新。";
    try {
      updateNotes.style.whiteSpace = "normal";
      updateNotes.innerHTML = markdownToHTML(releaseNotes);
    } catch (error) {
      // Plain text is preferable to suppressing the version badge and dialog.
      updateNotes.textContent = releaseNotes;
      updateNotes.style.whiteSpace = "pre-wrap";
      console.warn("更新说明渲染失败，已回退为纯文本", error);
    }
  }
  renderDesktopUpdaterProgress();
}

if (isMobileRuntime && appVersion !== "dev" && appVersion !== "unknown") {
  setTimeout(() => {
    ScanService.CheckMobileUpdate(appVersion).then(info => {
      const updateInfo = eventData<AppUpdateInfo>(info);
      if (updateInfo?.hasUpdate) showAppUpdate(updateInfo);
    }).catch(error => {
      console.debug("移动端检查更新失败", error);
    });
  }, 3000);
}

try {
  Events.On("wails:updater:check-started", () => {
    // The same Wails event is also emitted by silent background polling.
    // Only reflect it in the dialog after the user explicitly starts an install.
    if (!desktopUpdateBusy) return;
    desktopUpdateStatus = "preparing";
    desktopUpdatePercent = null;
    desktopUpdateDetail = "正在确认当前可用版本。";
    renderDesktopUpdaterProgress();
  });
  Events.On("wails:updater:no-update", () => {
    if (!desktopUpdateBusy) return;
    setDesktopUpdaterError("检查时发现该版本已不再提供，请改用浏览器下载或稍后重试。");
  });
  Events.On("wails:updater:download-started", () => {
    desktopUpdateBusy = true;
    desktopUpdateStatus = "downloading";
    desktopUpdatePercent = null;
    desktopUpdateDetail = "正在下载当前设备对应的更新文件。";
    renderDesktopUpdaterProgress();
  });
  Events.On("wails:updater:download-progress", event => {
    const progress = eventData<{ written?: number; total?: number; rate?: number }>(event) || {};
    const written = Number(progress.written || 0);
    const total = Number(progress.total || 0);
    const rate = Number(progress.rate || 0);
    desktopUpdateBusy = true;
    desktopUpdateStatus = "downloading";
    desktopUpdatePercent = total > 0 ? Math.min(99, written / total * 100) : null;
    desktopUpdateDetail = total > 0
      ? `${updateByteLabel(written)} / ${updateByteLabel(total)}${rate > 0 ? ` · ${updateByteLabel(rate)}/s` : ""}`
      : `${updateByteLabel(written)} 已下载${rate > 0 ? ` · ${updateByteLabel(rate)}/s` : ""}`;
    renderDesktopUpdaterProgress();
  });
  Events.On("wails:updater:download-complete", () => {
    desktopUpdateStatus = "verifying";
    desktopUpdatePercent = 100;
    desktopUpdateDetail = "下载完成，正在检查文件完整性。";
    renderDesktopUpdaterProgress();
  });
  Events.On("wails:updater:verifying", () => {
    desktopUpdateStatus = "verifying";
    desktopUpdatePercent = 100;
    desktopUpdateDetail = "正在验证更新包及其校验信息。";
    renderDesktopUpdaterProgress();
  });
  Events.On("wails:updater:installing", () => {
    desktopUpdateStatus = "installing";
    desktopUpdatePercent = 100;
    desktopUpdateDetail = "更新文件已验证，正在准备替换程序文件。";
    renderDesktopUpdaterProgress();
  });
  Events.On("wails:updater:update-ready", () => {
    desktopUpdateBusy = false;
    desktopUpdateStatus = "ready";
    desktopUpdatePercent = 100;
    desktopUpdateDetail = "更新已安全暂存。点击“重启并应用”完成更新。";
    renderDesktopUpdaterProgress();
  });
  Events.On("wails:updater:error", event => {
    // Ignore errors from silent polling and the expected context-cancel error.
    if (!desktopUpdateBusy || desktopUpdateCancelPending) return;
    const error = eventData<{ stage?: string; message?: string }>(event) || {};
    setDesktopUpdaterError(`${error.stage ? `${error.stage}：` : ""}${error.message || "更新失败，请改用浏览器下载。"}`);
  });
  Events.On("app:update-action-error", event => {
    desktopUpdateCancelPending = false;
    const message = eventData<string>(event) || "应用内更新操作失败。";
    // A failed helper launch must not discard the already-staged update.
    // Keep the restart action available so the user can retry without redownloading.
    if (desktopUpdateStatus === "ready") {
      desktopUpdateDetail = `重启操作未能完成：${message}`;
      renderDesktopUpdaterProgress();
      return;
    }
    setDesktopUpdaterError(message);
  });
  Events.On("app:update-cancelled", () => {
    desktopUpdateBusy = false;
    desktopUpdateCancelPending = false;
    desktopUpdateStatus = "cancelled";
    desktopUpdatePercent = null;
    desktopUpdateDetail = "更新已停止。版本提示仍会保留，你可以稍后重新尝试。";
    renderDesktopUpdaterProgress();
  });
  Events.On("app:update-capability", event => {
    const capability = eventData<{ available?: boolean; reason?: string }>(event) || {};
    desktopUpdaterAvailable = Boolean(capability.available);
    desktopUpdaterUnavailableReason = capability.reason || "";
    if (updateInstall) {
      updateInstall.hidden = isMobileRuntime || !desktopUpdaterAvailable || desktopUpdateBusy;
      if (!desktopUpdaterAvailable && desktopUpdaterUnavailableReason) updateInstall.title = desktopUpdaterUnavailableReason;
      else updateInstall.removeAttribute("title");
    }
    if (updateCancel) updateCancel.hidden = isMobileRuntime || !desktopUpdaterAvailable || !desktopUpdateBusy;
    if (!isMobileRuntime && updateFootnote && pendingAppUpdate) {
      updateFootnote.textContent = desktopUpdaterAvailable
        ? "稍后关闭不会清除更新提示；更新准备完成后，可随时重启并应用。"
        : desktopUpdaterUnavailableReason
          ? `${desktopUpdaterUnavailableReason}；仍可使用浏览器下载。`
          : "稍后关闭不会清除更新提示；仍可使用浏览器下载。";
    }
  });
  Events.On("app:custom-source-files-dropped", event => {
    const payload = eventData<{ files?: string[] }>(event);
    const files = Array.isArray(payload?.files) ? payload.files.filter(path => typeof path === "string" && path.trim()) : [];
    if (!files.length || customSourceDialog.hidden || activeCustomSourceDialogTab !== "file") return;
    const status = byId<HTMLElement>("customSourceFileDropStatus");
    if (status) status.textContent = `已接收 ${files.length} 个文件，正在导入…`;
    const committed = addPendingCustomSourceInputs(files);
    if (status) status.textContent = committed ? `已导入 ${files.length} 个文件` : "支持 TXT、CSV、ZIP、LIST、DAT";
  });
  Events.On("app:update-available", event => {
    const info = eventData<AppUpdateInfo>(event);
    if (!info || !info.hasUpdate) return;
    showAppUpdate(info);
    if (!isMobileRuntime && !desktopStartupUpdatePrompted) {
      desktopStartupUpdatePrompted = true;
      if (document.visibilityState === "visible") openUpdateModal();
      else openUpdateOnResume = true;
    }
  });
  void Events.Emit("app:update-ui-ready", {});
  Events.On("scan:network-preflight", event => {
    const request = eventData<ScanNetworkPreflightRequest>(event);
    void confirmMobileNetworkCaveat(
      request.task,
      request.speedTest,
      request.diagnostics,
      request.warnOnCellular,
    ).then(accepted => {
      try {
        if (accepted) void Events.Emit("scan:network-preflight-continue", {}).catch(() => undefined);
        else void Events.Emit("scan:network-preflight-cancel", {}).catch(() => undefined);
      } catch { /* Go's preflight timeout will safely skip local probing. */ }
    }).catch(() => {
      try { void Events.Emit("scan:network-preflight-cancel", {}).catch(() => undefined); }
      catch { /* Go's preflight timeout will safely skip local probing. */ }
    });
  });
  Events.On("scan:state", event => {
    const isRunning = Boolean(eventData<{ running: boolean }>(event).running);
    const endedWithoutSummary = !isRunning ? finishResultRunWithoutSummary() : null;
    setRunning(isRunning);
    if (endedWithoutSummary) {
      const message = lastRunPreservedPreviousResults
        ? "检测任务异常中断或未返回完成结果；已恢复上次检测数据。"
        : "检测任务异常中断，未能生成结果。请查看日志后重试。";
      if (lastRunPreservedPreviousResults) showPreservedResultSummary(endedWithoutSummary, message);
      else showInterruptedResultState(endedWithoutSummary, message);
    }
    if (!isRunning && pendingCDNCIDRFallback) {
      const pending = pendingCDNCIDRFallback;
      pendingCDNCIDRFallback = null;
      window.setTimeout(() => {
        const cidrLibrary = libraries.find(item => item.id === pending.cidrID && librarySupportsMode(item, "cdn"));
        if (!cidrLibrary) {
          temporarilyUnavailableOptimizedSources.add(pending.optimizedID);
          setSelectedLibraries([], false);
          renderCDNLibraryOptions();
          addLog(`当前 ${pending.optimizedLabel} 优选候选为空，且未配置对应 CIDR 来源；该精品线路已在本次会话暂时降级。`);
          return;
        }
        pendingCDNCIDRFallbackChoice = pending;
        if (cdnLineFallbackBackdrop) {
          const title = byId<HTMLElement>("cdnLineFallbackTitle");
          const description = byId<HTMLElement>("cdnLineFallbackDescription");
          if (title) title.textContent = `${pending.optimizedLabel} 暂无预筛候选`;
          if (description) description.textContent = `当前「${pending.optimizedLabel}」没有可用候选。可改用「${pending.cidrLabel}」CIDR 扫描。`;
          cdnLineFallbackBackdrop.hidden = false;
          cdnLineFallbackAccept?.focus();
        } else {
          closeCDNLineFallback(false);
        }
      }, 0);
    }
  });
  Events.On("scan:progress", event => {
    const progress = eventData<ScanProgress>(event);
    if (progress.phase.startsWith("mihomo-inspect-") && !starting) return;
    updateProgress(progress);
  });
  Events.On("scan:log", event => {
    const entry = eventData<{ message: string; level?: string }>(event);
    if (entry.level === "debug") {
      if (typeof console !== "undefined" && typeof console.debug === "function") {
        console.debug("[scan:debug]", entry.message);
      }
      return;
    }
    addLog(entry.message);
  });
  Events.On("scan:error", event => {
    const message = eventData<{ message: string }>(event).message;
    activeRunHasError = true;
    addLog(`错误：${message}`);
    setMetricOutcomeTone("error");
    byId<HTMLElement>("metricOutput").textContent = activeRunHadPreviousResults ? t("执行失败 · 原结果已保留") : "执行失败";
    const selectedID = selectedLibraryIDs[0] || "";
    const fallback = cidrFallbackForOptimizedSource(selectedID);
    const isNoPrefilterMatch = message.includes("共享结构化表没有匹配的入口线路候选")
      || message.includes("当前线路没有预筛候选");
    if (taskMode === "cdn" && isNoPrefilterMatch && fallback) {
      const cidrLibrary = libraries.find(item => item.id === fallback.id);
      pendingCDNCIDRFallback = {
        optimizedID: selectedID,
        cidrID: fallback.id,
        optimizedLabel: selectedLibraryLabel(selectedID),
        cidrLabel: cidrLibrary?.label || fallback.label,
      };
    }
  });
  Events.On("scan:complete", event => {
    const summary = eventData<ScanSummary>(event);
    const replacePrevious = hasNewResultOutcome(summary);
    const hadPrevious = lastSummary !== null;
    finishResultRun("cdn", !replacePrevious && hadPrevious);
    if (!replacePrevious && hadPrevious) {
      setRunning(false);
      addLog(t("本次未产生新结果，已保留上次检测结果。"));
      showPreservedResultSummary("cdn", summary.serviceError
        ? `CDN 检测异常：${summary.serviceError}；上次完成结果已恢复。`
        : "本次 CDN 检测已取消或停止，未生成可替换结果；上次完成结果已恢复。");
      activateResultsView(true);
      if (summary.serviceError) notifyCDNTaskCompletion(summary);
      return;
    }
    if (!replacePrevious && summary.serviceError) {
      setRunning(false);
      const message = `CDN 检测异常：${summary.serviceError}；本次未生成新结果。`;
      addLog(message);
      showInterruptedResultState("cdn", message);
      notifyCDNTaskCompletion(summary);
      activateResultsView(true);
      return;
    }
    lastSummary = summary;
    resultFilter.value = "all";
    if (summary.results?.length) {
      lastCompletedCDNSummary = summary;
      saveCachedCDNCandidates(summary);
    } else {
      lastCompletedCDNSummary = null;
      try { window.localStorage.removeItem(cachedCDNCandidatesKey); } catch { /* ignore unavailable storage */ }
    }
    setRunning(false);
    if (!summary.stopped) applyCDNProxyIPEvidence(summary);
    if (replacePrevious || summary.results?.length) saveResultHistorySnapshot("cdn", summary);
    renderSummary(summary);
    const speedNotRun = summary.alive > 0 && summary.results.length > 0 && !summary.results.some(item => item.speedTested);
    addLog(summary.stopped && summary.total === 0
      ? "已取消检测，尚未开始候选探测。"
      : summary.stopped
        ? `已停止：共检测 ${summary.total} 个 IP:端口目标，发现 ${summary.alive} 个可用目标，保留 ${summary.results.length} 条结果。`
        : speedNotRun
          ? `完成：${summary.alive}/${summary.total} 个可用；已关闭下载测速。`
          : `完成：${summary.alive}/${summary.total} 个可用，${summary.qualified} 个达标。`);
    byId<HTMLElement>("dockState").textContent = summary.stopped && summary.total === 0 ? "已取消 · 未开始检测" : summary.stopped ? "已停止 · 结果已保留" : speedNotRun ? "连通性检测完成" : "测速完成";
    byId<HTMLElement>("dockDetail").textContent = `${summary.results.length} 条结果 · ${formatElapsedDuration(summary.elapsedSeconds)}${speedNotRun ? " · 未测速" : ""}`;
    byId<HTMLElement>("metricOutput").textContent = summary.outputFile || "尚未生成结果文件";
    if (!summary.stopped) updateProgress({ phase: "complete", done: 1, total: 1, alive: summary.alive, qualified: summary.qualified });
    activateResultsView(true);
    if (!summary.stopped) {
      const proxyIPValid = summary.results.filter(item => item.proxyIPStatus === "valid").length;
      const officialSkipped = summary.results.filter(item => item.proxyIPStatus === "skipped").length;
      if (summary.proxyIPTraceCompatible) {
        addLog(`默认 Cloudflare Trace 已完成：${proxyIPValid} 个第三方地址直接标记为 ProxyIP 可用，${officialSkipped} 个官方 IP 跳过；未额外调用 ProxyIP 检测服务。`);
      } else {
        addLog("当前 CDN 探测配置不是默认 HTTPS Cloudflare Trace；第三方地址不会自动标记为 ProxyIP 可用，可按需验证未确认项。");
      }
      saveResultHistorySnapshot("cdn", summary);
      notifyCDNTaskCompletion(summary);
    } else {
      notifyCDNTaskCompletion(summary);
    }
  });
  Events.On("proxyip:complete", event => {
    const summary = eventData<ProxyIPTaskSummary>(event);
    if (summary.mode !== "cdn") {
      const replacePrevious = hasNewResultOutcome(summary);
      const hadPrevious = lastProxyIPSummary !== null;
      finishResultRun("proxyip", !replacePrevious && hadPrevious);
      if (!replacePrevious && hadPrevious) {
        setRunning(false);
        addLog(t("本次未产生新结果，已保留上次检测结果。"));
        showPreservedResultSummary("proxyip", summary.serviceError
          ? `ProxyIP 检测异常：${summary.serviceError}；上次完成结果已恢复。`
          : "本次 ProxyIP 检测已取消或停止，未生成可替换结果；上次完成结果已恢复。");
        activateResultsView(true);
        if (summary.serviceError) notifyProxyIPTaskCompletion(summary);
        return;
      }
    }
    if (summary.mode === "cdn" && lastSummary) {
      const notificationCDNSummary = lastSummary;
      const resultsByCandidate = new Map((summary.results || []).map(item => [normalizeCandidateKey(item.candidate), item]));
      const routeEvidence = summary.premiumRouteEvidence || {};
      for (const item of lastSummary.results) {
        const route = routeEvidence[item.ip];
        if (route) {
          item.premiumRouteStatus = route.status || "incomplete";
          item.premiumRouteError = route.error;
          item.premiumRouteASNDataReady = route.asnDataReady;
          item.premiumRouteEvidenceLevel = route.evidenceLevel;
          item.premiumRouteVerification = route.verification;
          item.premiumRoutePosition = route.position;
          item.premiumRouteMatchedTTLCount = route.matchedTTLCount;
          item.premiumRouteMatchedResponders = route.matchedResponderCount;
          item.premiumRouteRIPEConfirmedTTLs = route.ripeConfirmedTTLCount;
          item.premiumRouteSegments = route.segments || [];
        }
        const result = resultsByCandidate.get(normalizeCandidateKey(formatEndpoint(item)));
        item.proxyIPPreferredChecked = result?.cloudflare_cdn_checked === true;
        item.proxyIPPreferredOK = item.proxyIPPreferredChecked && result?.cloudflare_cdn_ok === true;
        item.proxyIPPreferredColo = item.proxyIPPreferredOK ? (result?.cloudflare_cdn_colo || "") : "";
        if (item.cloudflareIPKnown && item.cloudflareOfficial) {
          item.proxyIPStatus = "skipped";
          item.proxyIPMessage = "Cloudflare 官方公布的 CDN 网段不需要作为第三方 ProxyIP 探测";
          continue;
        }
        item.proxyIPProvider = summary.provider || "OTC";
        if (!result || result.runtime_error) {
          item.proxyIPStatus = "untested";
          item.proxyIPMessage = result?.runtime_error || summary.serviceError || result?.message || "未收到检测结果";
        } else {
          item.proxyIPStatus = result.success ? "valid" : "invalid";
          item.proxyIPMessage = result.message || (result.success ? "ProxyIP 探测通过" : "ProxyIP 探测未通过");
        }
      }
      saveCachedCDNCandidates(lastSummary);
      saveResultHistorySnapshot("cdn", lastSummary);
      if (lastSummary.results.length) lastCompletedCDNSummary = lastSummary;
      setRunning(false);
      const valid = lastSummary.results.filter(item => item.proxyIPStatus === "valid").length;
      const invalid = lastSummary.results.filter(item => item.proxyIPStatus === "invalid").length;
      const skipped = lastSummary.results.filter(item => item.proxyIPStatus === "skipped").length;
      const untested = lastSummary.results.filter(item => item.proxyIPStatus === "untested").length;
      setCDNProxyIPButtonState("recheck");
      byId<HTMLElement>("dockState").textContent = summary.serviceError ? "ProxyIP 检测异常 · 原结果已保留" : "CDN ProxyIP 检测完成";
      byId<HTMLElement>("dockDetail").textContent = `有效 ${valid} · 无效 ${invalid} · 异常 ${untested} · 跳过 ${skipped} · ${formatElapsedDuration(summary.elapsedSeconds)}`;
      byId<HTMLElement>("metricOutput").textContent = `ProxyIP：有效 ${valid} / 无效 ${invalid} / 异常 ${untested} / 跳过 ${skipped}`;
      addLog(summary.serviceError
        ? `CDN ProxyIP 检测服务异常：${summary.serviceError}；无法确认的地址保持未检测。`
        : `CDN ProxyIP 检测完成：有效 ${valid} 个、无效 ${invalid} 个、异常 ${untested} 个、跳过 ${skipped} 个。`);
      renderSummary(lastSummary);
      activateResultsView(true);
      notifyCDNAndProxyIPTaskCompletion(notificationCDNSummary, summary);
      return;
    }
    if ((summary.results || []).length || !summary.serviceError) saveResultHistorySnapshot("proxyip", summary);
    renderProxyIPSummary(summary);
    setRunning(false);
    const checkedCount = summary.results ? summary.results.length : 0;
    const localInfo = (summary.localChecked || 0) > 0
      ? `；本地检测通过 ${summary.localSuccess || 0}/${summary.localChecked}，在线兜底 ${summary.workerFallback || 0}（通过 ${summary.workerFallbackSuccess || 0}）`
      : (summary.workerFallback || 0) > 0 ? `；在线 API 兜底 ${summary.workerFallback} 个` : "";
    addLog(summary.serviceError
      ? `检测服务请求异常：已收到 ${checkedCount}/${summary.total} 个候选结果。原因：${summary.serviceError}`
      : summary.stopped
        ? `ProxyIP 检测已停止：已完成 ${checkedCount}/${summary.total} 个候选，其中 ${summary.success} 个可用；跳过 ${summary.skipped || 0} 个官方 IP。${localInfo}`
        : (summary.runtimeErrors || summary.resolveErrors || summary.skipped)
          ? `ProxyIP 检测已完成：${checkedCount}/${summary.total} 个候选已返回；可用 ${summary.success}、无效 ${summary.invalid || 0}、跳过 ${summary.skipped || 0}、异常 ${summary.runtimeErrors || 0}、解析失败 ${summary.resolveErrors || 0}${localInfo}。`
          : `ProxyIP 检测完成：${summary.success}/${summary.total} 个候选可用${localInfo}。`);
    byId<HTMLElement>("dockState").textContent = summary.serviceError ? "检测服务异常 · 结果已保留" : summary.stopped ? "已停止 · 结果已保留" : "ProxyIP 检测完成";
    byId<HTMLElement>("dockDetail").textContent = `${checkedCount}/${summary.total} 个候选${summary.skipped ? ` · 跳过 ${summary.skipped}` : ""}${summary.runtimeErrors ? ` · 探测异常 ${summary.runtimeErrors}` : ""}${summary.resolveErrors ? ` · 解析失败 ${summary.resolveErrors}` : ""}${summary.localChecked ? ` · 本地 ${summary.localSuccess || 0}/${summary.localChecked}` : ""}${summary.workerFallback ? ` · 在线兜底 ${summary.workerFallback}` : ""} · ${formatElapsedDuration(summary.elapsedSeconds)}`;
    byId<HTMLElement>("metricOutput").textContent = summary.serviceError || ((summary.runtimeErrors || summary.resolveErrors || summary.skipped) ? `可用 ${summary.success} · 无效 ${summary.invalid || 0} · 跳过 ${summary.skipped || 0} · 异常 ${summary.runtimeErrors || 0} · 解析失败 ${summary.resolveErrors || 0}` : "ProxyIP 检测完成");
    byId<HTMLElement>("proxyipStatus").textContent = summary.serviceError || (summary.stopped ? `ProxyIP 检测已停止，已保留已完成结果。${localInfo}` : (summary.runtimeErrors || summary.resolveErrors || summary.skipped) ? `检测完成：可用 ${summary.success}、无效 ${summary.invalid || 0}、跳过官方 IP ${summary.skipped || 0}、探测异常 ${summary.runtimeErrors || 0}、解析失败 ${summary.resolveErrors || 0}；异常项未计为无效${localInfo}。` : `ProxyIP 检测完成：${summary.success}/${summary.total} 个候选可用${localInfo}。`);
    const percent = summary.total > 0 ? Math.round(checkedCount / summary.total * 100) : (summary.stopped ? 0 : 100);
    byId<HTMLElement>("dockProgress").style.width = `${percent}%`;
    startButton.style.setProperty("--scan-progress", `${percent}%`);
    mobileDockPercent.textContent = `${percent}%`;
    byId<HTMLElement>("dockPercent").textContent = `${percent}%`;
    activateResultsView(true);
    notifyProxyIPTaskCompletion(summary);
  });
  Events.On("mihomo:complete", event => {
    const summary = eventData<MihomoSummary>(event);
    const replacePrevious = hasNewResultOutcome(summary);
    const hadPrevious = lastMihomoSummary !== null;
    finishResultRun("mihomo", !replacePrevious && hadPrevious);
    if (!replacePrevious && hadPrevious) {
      setRunning(false);
      addLog(t("本次未产生新结果，已保留上次检测结果。"));
      showPreservedResultSummary("mihomo", summary.serviceError
        ? `Mihomo 实测异常：${summary.serviceError}；上次完成结果已恢复。`
        : "本次 Mihomo 实测已取消或停止，未生成可替换结果；上次完成结果已恢复。");
      activateResultsView(true);
      if (summary.serviceError) notifyMihomoTaskCompletion(summary);
      return;
    }
    if (summary.results.length || !summary.serviceError) saveResultHistorySnapshot("mihomo", summary);
    renderMihomoSummary(summary);
    setRunning(false);
    const candSuccess = summary.candidateSuccess !== undefined ? summary.candidateSuccess : summary.success;
    const candTotal = summary.candidateTotal !== undefined ? summary.candidateTotal : summary.total;
    addLog(summary.stopped && summary.total === 0
      ? "已取消 Mihomo 检测，尚未开始节点探测。"
      : summary.stopped
        ? `Mihomo 实测已停止：完成 ${summary.results.length}/${summary.total} 项；测活通过 ${candSuccess}/${candTotal}。`
        : summary.mode === "proxyip"
          ? `Mihomo ProxyIP 注入实测完成：测活通过 ${summary.candidateSuccess || 0}/${summary.candidateTotal || 0}；未通过 ${summary.candidateRejected || 0}；未完成 ${summary.candidateUntested || 0}。`
          : `Mihomo 实测完成：测活通过 ${candSuccess}/${candTotal}${summary.baselineTotal ? `；原节点基准 ${summary.baselineSuccess || 0}/${summary.baselineTotal}` : ""}；测活失败 ${summary.transportFailures || 0} 项（已跳过后续检测）。`);
    byId<HTMLElement>("dockState").textContent = summary.stopped && summary.total === 0 ? "已取消 · 未开始检测" : summary.stopped ? "已停止 · 结果已保留" : "Mihomo 实测完成";
    byId<HTMLElement>("dockDetail").textContent = `${summary.results.length} 个节点 · ${formatElapsedDuration(summary.elapsedSeconds)}`;
    byId<HTMLElement>("metricOutput").textContent = summary.serviceError || "Mihomo 实测完成";
    byId<HTMLElement>("dockProgress").style.width = "100%";
    startButton.style.setProperty("--scan-progress", "100%");
    mobileDockPercent.textContent = "100%";
    byId<HTMLElement>("dockPercent").textContent = "100%";
    activateResultsView(true);
    notifyMihomoTaskCompletion(summary);
  });
} catch (error) {
  addLog(`事件监听初始化失败：${String(error)}`);
}

window.addEventListener("pagehide", () => { void saveAppSettings(); });
window.addEventListener("error", event => addLog(`前端异常：${event.message}`));
window.addEventListener("unhandledrejection", event => addLog(`异步异常：${String(event.reason)}`));

const subscriptionInput = byId<HTMLTextAreaElement>("subscriptionInput");
const subscriptionInputStage = byId<HTMLElement>("subscriptionInputStage");
const subscriptionOutput = byId<HTMLElement>("subscriptionOutput");
const subscriptionChips = byId<HTMLElement>("subscriptionChips");
const subscriptionParseStatus = byId<HTMLElement>("subscriptionParseStatus");
const subscriptionNodeEditor = byId<HTMLElement>("subscriptionNodeEditor");
document.body.appendChild(subscriptionNodeEditor);
const subscriptionNodeEditorInput = byId<HTMLTextAreaElement>("subscriptionNodeEditorInput");
const subscriptionEditorFormatHint = byId<HTMLElement>("subscriptionEditorFormatHint");
const subscriptionURIEditor = byId<HTMLElement>("subscriptionURIEditor");
const subscriptionURIHighlight = byId<HTMLElement>("subscriptionURIHighlight");
const subscriptionBase64Toggle = byId<HTMLButtonElement>("subscriptionBase64Toggle");
const subscriptionEditorFormatButtons = Array.from(document.querySelectorAll<HTMLButtonElement>("[data-subscription-editor-format]"));
const saveSubscriptionNodeButton = byId<HTMLButtonElement>("saveSubscriptionNode");
let editingSubscriptionFormat: "yaml" | "uri" = "yaml";
let editingSubscriptionDrafts: { yaml: string; uri: string } = { yaml: "", uri: "" };
let editingSubscriptionURIAvailable = false;
let editingSubscriptionUsesRawURI = false;
let editingSubscriptionURIDecoded = false;
type SubscriptionBase64Edit = { kind: "vmess" | "ss-userinfo" | "ss-whole"; original: string; prefix: string; suffix: string; urlSafe: boolean; padded: boolean };
let editingSubscriptionBase64Edit: SubscriptionBase64Edit | null = null;
type SubscriptionBase64ImportEdit = { original: string; decoded: string };
let editingSubscriptionBase64Import: SubscriptionBase64ImportEdit | null = null;
const inspectSubscriptionButton = byId<HTMLButtonElement>("inspectSubscription");
const subscriptionViewToggle = byId<HTMLButtonElement>("subscriptionViewToggle");
let subscriptionNodes: SubscriptionNode[] = [];
let subscriptionProfiles: SubscriptionProfile[] = [];
let subscriptionParseTimer: ReturnType<typeof setTimeout> | undefined;
let subscriptionParseRevision = 0;
let subscriptionParsedInput = "";
let subscriptionParsePromise: Promise<void> = Promise.resolve();
let editingSubscriptionNodeReference: SubscriptionNode | null = null;
const subscriptionProfileRefreshRevisions = new Map<string, number>();

function subscriptionNodeLooksLikeEdgeTunnel(node: SubscriptionNode): boolean {
  const scheme = node.scheme.toLowerCase();
  const network = (node.network || "").toLowerCase();
  const effectiveHost = (node.host || node.sni || "").trim();
  const pathTransport = ["ws", "websocket", "http", "xhttp", "splithttp", "httpupgrade", "grpc"].includes(network);
  return (scheme === "vless" || scheme === "trojan") && node.hasCredential === true && Boolean(node.credentialID?.trim() && effectiveHost) && node.tls === true && pathTransport;
}

function subscriptionEdgeTunnelCandidateNodes(nodes: SubscriptionNode[], manualSource: boolean, smallSubscription = false): SubscriptionNode[] {
  const identities = new Map<string, number>();
  const identityOf = (node: SubscriptionNode) => `${node.scheme.toLowerCase()}|${(node.credentialID || "").toLowerCase()}|${(node.host || node.sni || "").toLowerCase()}`;
  for (const node of nodes) {
    if (!subscriptionNodeLooksLikeEdgeTunnel(node)) continue;
    const identity = identityOf(node);
    identities.set(identity, (identities.get(identity) || 0) + 1);
  }
  return nodes.filter(node => {
    if (smallSubscription) {
      const network = (node.network || "").toLowerCase();
      return node.hasPath && ["ws", "websocket", "http", "grpc", "xhttp", "splithttp", "httpupgrade", "http-upgrade"].includes(network);
    }
    if (!subscriptionNodeLooksLikeEdgeTunnel(node)) return false;
    if (manualSource || (identities.get(identityOf(node)) || 0) >= 2) return true;
    const network = (node.network || "").toLowerCase();
    return (network === "xhttp" || network === "splithttp") && Boolean((node.host || node.sni || "").trim());
  });
}

function mihomoReplacementEligibility(mode: "proxyip" | "server"): { parsed: boolean; eligibleCount: number; totalCount: number } {
  const parsed = subscriptionParsedInput === subscriptionInput.value.trim() && subscriptionNodes.length > 0;
  if (!parsed) return { parsed: false, eligibleCount: 0, totalCount: 0 };
  const sources = new Set(subscriptionNodes.map(node => (node.source || "本地配置").trim() || "本地配置"));
  const totalCount = sources.size;
  const eligibleSources = new Set(subscriptionProfiles
    .filter(profile => profile.isEdgeTunnel || (profile.cloudflareServerTargetCount || 0) > 0)
    .map(profile => (profile.source || "本地配置").trim() || "本地配置"));
  if (mode === "proxyip") {
    for (const source of sources) {
      const sourceNodes = subscriptionNodes.filter(node => ((node.source || "本地配置").trim() || "本地配置") === source);
      const isSubscriptionURL = /^https?:\/\//i.test(source);
      const smallSubscription = isSubscriptionURL && sourceNodes.length < 10;
      // Let the backend attempt every node in a small subscription. It will
      // report node-specific transport-path failures instead of disabling the
      // whole mode before the user can start the run.
      if (smallSubscription || subscriptionEdgeTunnelCandidateNodes(sourceNodes, !isSubscriptionURL).length > 0) eligibleSources.add(source);
    }
  }
  // Any manually supplied node may try a client-side Server override. A small
  // subscription link (<10 parsed nodes) may also try every node independently.
  if (mode === "server") {
    for (const source of sources) {
      const sourceNodes = subscriptionNodes.filter(node => ((node.source || "本地配置").trim() || "本地配置") === source);
      if (!/^https?:\/\//i.test(source) || sourceNodes.length < 10) eligibleSources.add(source);
    }
  }
  const eligibleCount = eligibleSources.size;
  return { parsed: totalCount > 0, eligibleCount, totalCount };
}

function syncMihomoReplacementAvailability() {
  const proxyIPState = mihomoReplacementEligibility("proxyip");
  const serverState = mihomoReplacementEligibility("server");
  const activeState = mihomoMode === "server" ? serverState : proxyIPState;
  for (const [id, state] of [["mihomoModeProxyIP", proxyIPState], ["mihomoModeServer", serverState]] as const) {
    const disabled = state.parsed && state.eligibleCount === 0;
    const input = byId<HTMLInputElement>(id);
    input.disabled = disabled;
    input.closest("label")?.classList.toggle("is-disabled", disabled);
    input.closest("label")?.setAttribute("aria-disabled", String(disabled));
  }
  const notice = byId<HTMLElement>("mihomoReplacementNotice");
  const partial = activeState.parsed && activeState.eligibleCount < activeState.totalCount;
  notice.hidden = !activeState.parsed || !partial;
  if (activeState.parsed && activeState.eligibleCount === 0) {
    notice.textContent = mihomoMode === "server"
      ? "当前来源没有可替换节点；仅可测试源节点。"
      : "当前订阅达到 10 个节点；ProxyIP 仅对识别出的 EdgeTunnel 参数组或 Cloudflare CDN Server 执行。少于 10 个节点时会逐节点尝试支持 Path 注入的节点。Server 替换对少于 10 个节点的订阅逐节点开放。";
  } else if (partial) {
    notice.textContent = mihomoMode === "server"
      ? "部分来源不具备 Server 替换条件：手动输入节点可逐节点替换；少于 10 个节点的订阅逐节点替换；较大订阅仅对 EdgeTunnel 参数组或 Cloudflare 官方 CDN Server 替换。"
      : "部分来源不具备 ProxyIP 条件：少于 10 个节点的订阅会逐节点尝试支持 Path 注入的节点；较大订阅仅对共享参数组、疑似 EdgeTunnel XHTTP 节点及 Cloudflare CDN Server 尝试注入。";
  }
  if (activeState.parsed && activeState.eligibleCount === 0 && mihomoMode !== "original") {
    mihomoMode = "original";
    byId<HTMLInputElement>("mihomoModeOriginal").checked = true;
    byId<HTMLInputElement>("mihomoModeProxyIP").checked = false;
    byId<HTMLInputElement>("mihomoModeServer").checked = false;
    document.querySelectorAll<HTMLElement>(".mihomo-candidate-only").forEach(element => { element.hidden = true; });
    byId<HTMLElement>("mihomoSettings").classList.remove("has-candidate-source");
  }
  updateMihomoModePills();
}

function subscriptionGroupAsYAML(nodes: SubscriptionNode[]): string {
  const entries = nodes.filter(node => node.configYAML?.trim()).map(node => node.configYAML.trim().split(/\r?\n/).map((line, index) =>
    index === 0 ? `  - ${line}` : `    ${line}`
  ).join("\n"));
  return entries.length ? `proxies:\n${entries.join("\n")}` : "";
}

async function refreshSubscriptionProfileForSource(sourceValue: string) {
  const source = (sourceValue || "本地配置").trim() || "本地配置";
  const revision = (subscriptionProfileRefreshRevisions.get(source) || 0) + 1;
  subscriptionProfileRefreshRevisions.set(source, revision);
  const nodes = subscriptionNodes.filter(node => (node.source || "本地配置").trim() === source);
  subscriptionProfiles = subscriptionProfiles.filter(profile => (profile.source || "本地配置").trim() !== source);
  if (!nodes.length) {
    syncMihomoReplacementAvailability();
    return;
  }
  const data = subscriptionGroupAsYAML(nodes);
  if (!data) return;
  try {
    const info = await ScanService.InspectSubscription(data) as SubscriptionInfo;
    if (subscriptionProfileRefreshRevisions.get(source) !== revision) return;
    const profile = info.profiles?.[0];
    if (profile) subscriptionProfiles.push({ ...profile, source });
  } catch (error) {
    addLog(`更新订阅「${source}」共享参数失败：${String(error)}`);
  }
  if (subscriptionProfileRefreshRevisions.get(source) === revision) {
    renderSubscriptionChips();
    syncMihomoReplacementAvailability();
  }
  scheduleSettingsSave();
}

const workerAPIChoiceSelect = byId<HTMLSelectElement>("workerAPIChoice");
const workerEndpointInput = byId<HTMLInputElement>("workerEndpoint");
const workerTokenInput = byId<HTMLInputElement>("workerToken");
const workerAPISourceInfoButton = byId<HTMLButtonElement>("workerAPISourceInfo");
const workerAPISourceDialog = byId<HTMLDialogElement>("workerAPISourceDialog");
let workerAPISourceDialogFallback = false;
function closeWorkerAPISourceDialog(): void {
  if (!workerAPISourceDialog.hasAttribute("open")) return;
  if (workerAPISourceDialogFallback) {
    workerAPISourceDialog.removeAttribute("open");
    workerAPISourceDialog.classList.remove("is-fallback-open");
    document.documentElement.classList.remove("worker-api-dialog-fallback");
    workerAPISourceDialogFallback = false;
  } else {
    const nativeDialog = workerAPISourceDialog as HTMLDialogElement & { close?: () => void };
    if (typeof nativeDialog.close === "function") {
      try { nativeDialog.close(); }
      catch {
        workerAPISourceDialog.removeAttribute("open");
      }
    } else {
      workerAPISourceDialog.removeAttribute("open");
    }
  }
  workerAPISourceInfoButton.focus();
}
function openWorkerAPISourceDialog(): void {
  if (workerAPISourceDialog.hasAttribute("open")) return;
  const nativeDialog = workerAPISourceDialog as HTMLDialogElement & { showModal?: () => void };
  if (typeof nativeDialog.showModal === "function") {
    try {
      nativeDialog.showModal();
      workerAPISourceDialogFallback = false;
      return;
    } catch {
      // Older Android WebViews may expose the element but not implement showModal reliably.
    }
  }
  workerAPISourceDialogFallback = true;
  workerAPISourceDialog.setAttribute("open", "");
  workerAPISourceDialog.classList.add("is-fallback-open");
  document.documentElement.classList.add("worker-api-dialog-fallback");
  byId<HTMLButtonElement>("closeWorkerAPISourceDialog").focus();
}
workerAPISourceInfoButton.addEventListener("click", openWorkerAPISourceDialog);
byId<HTMLButtonElement>("closeWorkerAPISourceDialog").addEventListener("click", closeWorkerAPISourceDialog);
workerAPISourceDialog.addEventListener("click", event => {
  if (event.target === workerAPISourceDialog) closeWorkerAPISourceDialog();
});
document.addEventListener("keydown", event => {
  if (!workerAPISourceDialogFallback) return;
  if (event.key === "Escape") {
    closeWorkerAPISourceDialog();
    return;
  }
  if (event.key !== "Tab") return;
  const focusable = Array.from(workerAPISourceDialog.querySelectorAll<HTMLElement>(
    'button:not(:disabled), a[href], [tabindex]:not([tabindex="-1"])',
  )).filter(element => !element.hasAttribute("hidden"));
  if (!focusable.length) {
    event.preventDefault();
    byId<HTMLButtonElement>("closeWorkerAPISourceDialog").focus();
    return;
  }
  const first = focusable[0];
  const last = focusable[focusable.length - 1];
  if (event.shiftKey && document.activeElement === first) {
    event.preventDefault();
    last.focus();
  } else if (!event.shiftKey && document.activeElement === last) {
    event.preventDefault();
    first.focus();
  }
});
function normalizeProxyCheckEndpoint(value: string): string {
  // Normalize pasted full-width characters and remove invisible direction/zero-width marks.
  // These characters can be present even when the input visually looks like a plain hostname.
  let endpoint = String(value ?? "")
    .normalize("NFKC")
    .replace(/[\u0000-\u001F\u007F-\u009F\u200B-\u200F\u202A-\u202E\u2060-\u206F\uFEFF]/g, "")
    .trim();
  if (!endpoint) return "";
  if (endpoint.startsWith("//")) return `https:${endpoint}`;

  // Normalize complete or partially typed HTTP(S) schemes (http:host, https:/host).
  const httpMatch = endpoint.match(/^(https?):(.*)$/i);
  if (httpMatch) {
    const hostAndPath = httpMatch[2].replace(/^\/+/, "");
    return hostAndPath ? `${httpMatch[1].toLowerCase()}://${hostAndPath}` : `${httpMatch[1].toLowerCase()}://`;
  }

  // Preserve other explicit schemes so validation can reject them with a useful message.
  if (/^[a-z][a-z\d+.-]*:\/\//i.test(endpoint)) return endpoint;
  // A bare domain, IPv4/IPv6 host, optional port, or host/path defaults to HTTPS.
  return `https://${endpoint}`;
}

function parseProxyCheckEndpoint(value: string): URL {
  const raw = String(value ?? "");
  const normalized = normalizeProxyCheckEndpoint(raw);
  if (!normalized) throw new Error("请填写 API 域名或完整 HTTP(S) 地址");

  let parsed: URL;
  try {
    // Supply an explicit base for older embedded WebViews. Absolute HTTP(S) URLs
    // remain absolute; the base only prevents relative-URL constructor failures.
    parsed = new URL(normalized, window.location.href);
  } catch (error) {
    const detail = error instanceof Error ? error.message : String(error);
    throw new Error(`无法解析 API 地址（原始值：${JSON.stringify(raw)}；规范化后：${JSON.stringify(normalized)}）：${detail}`);
  }

  if (parsed.protocol !== "https:" && parsed.protocol !== "http:") {
    throw new Error("API 地址只支持 http:// 或 https:// 协议");
  }
  if (!parsed.hostname || parsed.hostname.toLowerCase() === "http" || parsed.hostname.toLowerCase() === "https") {
    throw new Error(`API 地址缺少有效域名（当前值：${JSON.stringify(normalized)}），请填写例如 check.test.domain.com`);
  }
  if (/[\s]/.test(parsed.hostname)) {
    throw new Error(`API 域名中含有空格（当前值：${JSON.stringify(normalized)}）`);
  }
  return parsed;
}

function sameProxyCheckEndpoint(left: string, right: string): boolean {
  try {
    const a = parseProxyCheckEndpoint(left);
    const b = parseProxyCheckEndpoint(right);
    return a.protocol === b.protocol && a.hostname.toLowerCase() === b.hostname.toLowerCase() &&
      (a.port || "443") === (b.port || "443");
  } catch {
    return normalizeProxyCheckEndpoint(left).replace(/\/$/, "") === normalizeProxyCheckEndpoint(right).replace(/\/$/, "");
  }
}
function selectedProxyCheckEndpoint(): string {
  const customEndpoint = normalizeProxyCheckEndpoint(workerEndpointInput.value);
  return customEndpoint || proxyIPAPIChoices[workerAPIChoiceSelect.value as NonNullable<ScanOptions["workerAPIChoice"]>] || defaultProxyIPWorkerEndpoint;
}
function selectedProxyCheckToken(): string {
  return workerEndpointInput.value.trim() ? workerTokenInput.value.trim() : "";
}
function syncWorkerEndpointVisibility(): void {
  const hasCustomEndpoint = Boolean(workerEndpointInput.value.trim());
  const isProxyIPMode = taskMode === "proxyip";
  byId<HTMLElement>("workerEndpointField").hidden = !isProxyIPMode;
  byId<HTMLElement>("workerAPIChoiceField").hidden = !isProxyIPMode;
  byId<HTMLElement>("workerAdvanced").hidden = !isProxyIPMode || !hasCustomEndpoint;
}
workerAPIChoiceSelect.addEventListener("change", scheduleSettingsSave);
const copyWorkerSourceButton = byId<HTMLButtonElement>("copyWorkerSource");
copyWorkerSourceButton.addEventListener("click", async () => {
  copyWorkerSourceButton.disabled = true;
  try {
    const response = await fetch("/worker-api.js", { cache: "no-store" });
    if (!response.ok) throw new Error(`读取源码失败（HTTP ${response.status}）`);
    const source = await response.text();
    if (!(await copyText(source))) throw new Error("当前 WebView 不支持剪贴板写入，请打开源码链接手动复制");
    addLog("已复制本项目独立 ProxyIP Worker 源码。");
    addToast("已复制 Worker 源码", "success");
    byId<HTMLElement>("copyWorkerSourceText").textContent = "已复制";
    copyWorkerSourceButton.setAttribute("aria-label", "已复制 Worker 源码");
  } catch (error) {
    addLog(`复制 Worker 源码失败：${String(error)}`);
    byId<HTMLElement>("copyWorkerSourceText").textContent = "复制失败";
    copyWorkerSourceButton.setAttribute("aria-label", "复制 Worker 源码失败");
  } finally {
    copyWorkerSourceButton.disabled = false;
  }
});

const useOptimizedProxyCandidatesButton = byId<HTMLButtonElement>("useOptimizedProxyCandidates");
const usePreviousProxyCandidatesButton = byId<HTMLButtonElement>("usePreviousProxyCandidates");
const addProxyIPCustomSourceButton = byId<HTMLButtonElement>("addProxyIPCustomSource");
const proxyipLibraryStatus = byId<HTMLElement>("proxyipLibraryStatus");

function refreshProxyIPCandidateSourceUI(): void {
  updateProxyIPCandidatePresetButtons();
  renderProxyIPLibraryFilters();
  renderProxyIPLibraryOptions();
  scheduleSettingsSave();
}

useOptimizedProxyCandidatesButton.addEventListener("click", () => {
  if (running || qualifiedCDNCandidateEndpoints().length === 0) return;
  if (taskMode === "proxyip") proxyIPUseOptimizedCandidates = !proxyIPUseOptimizedCandidates;
  else if (taskMode === "mihomo") mihomoUseOptimizedCandidates = !mihomoUseOptimizedCandidates;
  else return;
  if (proxyIPCandidatePresetsActive()) activeProxyIPTag = "all";
  proxyipLibraryStatus.textContent = proxyIPCandidatePresetsActive()
    ? "快捷来源已启用；关闭后可选择下方来源。"
    : "可按标签选择内置来源，或在自定义中多选。";
  refreshProxyIPCandidateSourceUI();
});

usePreviousProxyCandidatesButton.addEventListener("click", () => {
  if (running || taskMode !== "mihomo" || previousProxyIPCandidateEndpoints().length === 0) return;
  mihomoUsePreviousProxyIPCandidates = !mihomoUsePreviousProxyIPCandidates;
  if (proxyIPCandidatePresetsActive()) activeProxyIPTag = "all";
  proxyipLibraryStatus.textContent = proxyIPCandidatePresetsActive()
    ? "快捷来源已启用；关闭后可选择下方来源。"
    : "可按标签选择内置来源，或在自定义中多选。";
  refreshProxyIPCandidateSourceUI();
});

addProxyIPCustomSourceButton.addEventListener("click", () => {
  if (running) return;
  activateProxyIPCustomSourceView(true);
});

workerEndpointInput.addEventListener("input", () => {
  syncWorkerEndpointVisibility();
  scheduleSettingsSave();
});
workerEndpointInput.addEventListener("blur", () => {
  const normalized = normalizeProxyCheckEndpoint(workerEndpointInput.value);
  if (normalized !== workerEndpointInput.value) {
    workerEndpointInput.value = normalized;
    scheduleSettingsSave();
  }
  syncWorkerEndpointVisibility();
});
workerTokenInput.addEventListener("input", scheduleSettingsSave);

function createSubscriptionIconButton(kind: "edit" | "remove", label: string, onClick: (event: MouseEvent) => void) {
  const button = document.createElement("button");
  button.type = "button";
  button.className = `subscription-icon-button subscription-icon-${kind}`;
  button.setAttribute("aria-label", label);
  button.title = label;
  const svg = document.createElementNS("http://www.w3.org/2000/svg", "svg");
  svg.setAttribute("viewBox", "0 0 24 24");
  svg.setAttribute("aria-hidden", "true");
  svg.setAttribute("fill", "none");
  svg.setAttribute("stroke", "currentColor");
  svg.setAttribute("stroke-width", "1.8");
  svg.setAttribute("stroke-linecap", "round");
  svg.setAttribute("stroke-linejoin", "round");
  const paths = kind === "edit"
    ? ['<path d="M12 20h9"/>', '<path d="M16.5 3.5a2.12 2.12 0 0 1 3 3L8 18l-4 1 1-4Z"/>']
    : ['<path d="M3 6h18"/>', '<path d="M8 6V4h8v2"/>', '<path d="m19 6-1 14H6L5 6"/>', '<path d="M10 11v5M14 11v5"/>'];
  svg.innerHTML = paths.join("");
  button.appendChild(svg);
  button.addEventListener("click", onClick);
  return button;
}

function renderSubscriptionChips() {
  subscriptionChips.textContent = "";
  if (!subscriptionNodes.length) {
    subscriptionChips.hidden = true;
    return;
  }
  subscriptionChips.hidden = false;
  const currentSourceCounts = new Map<string, number>();
  for (const node of subscriptionNodes) {
    const source = (node.source || "inline").trim() || "inline";
    currentSourceCounts.set(source, (currentSourceCounts.get(source) || 0) + 1);
  }
  subscriptionProfiles = subscriptionProfiles.filter(profile => currentSourceCounts.get(profile.source || "inline") === profile.nodeCount);
  const summaryRow = document.createElement("div");
  summaryRow.className = "subscription-chip-summary-row";
  summaryRow.setAttribute("role", "group");
  summaryRow.setAttribute("aria-label", "节点识别摘要");
  const summary = document.createElement("div");
  summary.className = "subscription-chip-summary";
  summary.setAttribute("role", "status");
  const sourceCount = currentSourceCounts.size;
  const edgeProfileCount = subscriptionProfiles.filter(profile => profile.isEdgeTunnel).length;
  summary.textContent = `已识别 ${subscriptionNodes.length} 个节点 · ${sourceCount} 个来源${edgeProfileCount ? ` · ${edgeProfileCount} 个 EdgeTunnel 风格来源` : ""}`;
  const summaryToggleButton = document.createElement("button");
  summaryToggleButton.type = "button";
  summaryToggleButton.className = "subscription-chip-summary-toggle";
  summaryToggleButton.setAttribute("aria-label", "展开节点来源说明");
  summaryToggleButton.setAttribute("aria-expanded", "false");
  summaryToggleButton.setAttribute("aria-controls", "subscriptionSummaryHelp");
  summaryToggleButton.title = "展开节点来源说明";
  summaryToggleButton.innerHTML = '<svg viewBox="0 0 16 16" aria-hidden="true" focusable="false"><path d="m4.5 6.25 3.5 3.5 3.5-3.5"/></svg>';
  const summaryHelp = document.createElement("div");
  summaryHelp.className = "subscription-chip-summary-help";
  summaryHelp.id = "subscriptionSummaryHelp";
  summaryHelp.setAttribute("role", "region");
  summaryHelp.setAttribute("aria-label", "节点来源识别说明");
  summaryHelp.hidden = true;
  const guidanceItems: Array<{ tab: "local" | "subscription"; title: string; text: string }> = [];
  const renderSummaryHelp = (tab: "local" | "subscription") => {
    const visibleItems = guidanceItems.filter(item => item.tab === tab);
    summaryHelp.textContent = "";
    summaryHelp.hidden = true;
    summaryToggleButton.setAttribute("aria-expanded", "false");
    summaryToggleButton.setAttribute("aria-label", "展开节点来源说明");
    summaryToggleButton.title = "展开节点来源说明";
    summaryToggleButton.hidden = visibleItems.length === 0;
    for (const item of visibleItems) {
      const itemElement = document.createElement("section");
      itemElement.className = "subscription-chip-summary-help-item";
      const title = document.createElement("strong");
      title.textContent = item.title;
      const text = document.createElement("span");
      text.textContent = item.text;
      itemElement.append(title, text);
      summaryHelp.appendChild(itemElement);
    }
  };
  summaryToggleButton.addEventListener("click", event => {
    event.stopPropagation();
    const expanded = summaryToggleButton.getAttribute("aria-expanded") !== "true";
    summaryToggleButton.setAttribute("aria-expanded", String(expanded));
    summaryToggleButton.setAttribute("aria-label", expanded ? "收起节点来源说明" : "展开节点来源说明");
    summaryToggleButton.title = expanded ? "收起节点来源说明" : "展开节点来源说明";
    summaryHelp.hidden = !expanded;
  });
  summaryRow.append(summary, summaryToggleButton);

  const groups = new Map<string, { source: string; nodes: Array<{ node: SubscriptionNode; index: number }> }>();
  subscriptionNodes.forEach((node, index) => {
    const source = (node.source || "inline").trim() || "inline";
    const group = groups.get(source) || { source, nodes: [] };
    group.nodes.push({ node, index });
    groups.set(source, group);
  });

  const localCount = Array.from(groups.values()).filter(group => !/^https?:\/\//i.test(group.source)).reduce((sum, group) => sum + group.nodes.length, 0);
  const subscriptionCount = subscriptionNodes.length - localCount;
  const sourceTabs = document.createElement("div");
  sourceTabs.className = "subscription-source-tabs";
  sourceTabs.setAttribute("role", "tablist");
  sourceTabs.setAttribute("aria-label", "配置来源");
  const localTab = document.createElement("button");
  localTab.type = "button";
  localTab.className = "subscription-source-tab";
  localTab.setAttribute("role", "tab");
  const createSourceTabContent = (label: string, count: number) => {
    const content = document.createElement("span");
    content.className = "subscription-source-tab-content";
    const title = document.createElement("span");
    title.className = "subscription-source-tab-label";
    title.textContent = label;
    const separator = document.createElement("span");
    separator.className = "subscription-source-tab-separator";
    separator.textContent = "·";
    const countBadge = document.createElement("span");
    countBadge.className = "subscription-source-tab-count";
    countBadge.textContent = String(count);
    content.append(title, separator, countBadge);
    return content;
  };
  localTab.append(createSourceTabContent("本地配置", localCount));
  const subscriptionTab = document.createElement("button");
  subscriptionTab.type = "button";
  subscriptionTab.className = "subscription-source-tab";
  subscriptionTab.setAttribute("role", "tab");
  subscriptionTab.append(createSourceTabContent("订阅", subscriptionCount));
  const localPane = document.createElement("section");
  localPane.className = "subscription-source-pane";
  localPane.id = "subscriptionLocalPane";
  localPane.setAttribute("role", "tabpanel");
  const subscriptionPane = document.createElement("section");
  subscriptionPane.className = "subscription-source-pane";
  subscriptionPane.id = "subscriptionRemotePane";
  subscriptionPane.setAttribute("role", "tabpanel");
  localTab.setAttribute("aria-controls", localPane.id);
  subscriptionTab.setAttribute("aria-controls", subscriptionPane.id);
  localTab.disabled = localCount === 0;
  subscriptionTab.disabled = subscriptionCount === 0;
  const tabStorageKey = "cfbestip.subscription-source-tab.v1";
  let activeSourceTab: "local" | "subscription" = "local";
  try {
    const savedTab = window.localStorage.getItem(tabStorageKey);
    if (savedTab === "subscription" && subscriptionCount > 0) activeSourceTab = "subscription";
    else if (savedTab === "local" && localCount > 0) activeSourceTab = "local";
    else if (localCount === 0) activeSourceTab = "subscription";
  } catch { if (localCount === 0) activeSourceTab = "subscription"; }
  const activateSourceTab = (tab: "local" | "subscription") => {
    activeSourceTab = tab;
    const localActive = tab === "local";
    localTab.classList.toggle("active", localActive);
    subscriptionTab.classList.toggle("active", !localActive);
    localTab.setAttribute("aria-selected", String(localActive));
    subscriptionTab.setAttribute("aria-selected", String(!localActive));
    localPane.hidden = !localActive;
    subscriptionPane.hidden = localActive;
    // The info panel follows the active source tab. Close any open panel and
    // render only guidance belonging to the currently visible source type.
    renderSummaryHelp(tab);
    try { window.localStorage.setItem(tabStorageKey, tab); } catch { /* storage unavailable */ }
  };
  localTab.addEventListener("click", () => activateSourceTab("local"));
  subscriptionTab.addEventListener("click", () => activateSourceTab("subscription"));
  sourceTabs.append(localTab, subscriptionTab);
  // Keep the recognition summary directly beneath the source switcher so the
  // heading/actions and source tabs read as one control group.
  subscriptionChips.append(sourceTabs, summaryRow, summaryHelp, localPane, subscriptionPane);
  activateSourceTab(activeSourceTab);

  const createNodeActions = (index: number) => {
    const actions = document.createElement("span");
    actions.className = "subscription-node-actions";
    actions.append(
      createSubscriptionIconButton("edit", "编辑节点", event => {
        event.stopPropagation();
        editSubscriptionNode(index);
      }),
      createSubscriptionIconButton("remove", "删除节点", async event => {
        event.stopPropagation();
        const source = subscriptionNodes[index]?.source || "本地配置";
        subscriptionNodes.splice(index, 1);
        await refreshSubscriptionProfileForSource(source);
        syncSubscriptionTextFromCards("已删除解析节点；文本模式保留原始输入。");
        renderSubscriptionChips();
        if (!subscriptionNodes.length) setSubscriptionCardsMode(false);
        syncMihomoReplacementAvailability();
        scheduleSettingsSave();
      })
    );
    return actions;
  };

  const createNodeCard = (node: SubscriptionNode, index: number, compact = false, editable = true) => {
    const card = document.createElement("article");
    card.className = compact ? "subscription-node-pill" : "subscription-node-card";
    const main = document.createElement(editable ? "button" : "div");
    if (main instanceof HTMLButtonElement) {
      main.type = "button";
      main.title = "编辑此节点的完整 Mihomo 参数";
    } else {
      main.title = "订阅来源为只读；请编辑原始订阅链接或在上游修改节点";
      main.setAttribute("aria-readonly", "true");
    }
    main.className = compact ? "subscription-node-pill-main" : "subscription-node-card-main";
    const titleLine = document.createElement("span");
    titleLine.className = "subscription-node-title-line";
    if (node.cloudflareServer) {
      const cloudMark = cloudflareStatusBadge(true, true);
      cloudMark.classList.add("subscription-cloud-mark");
      cloudMark.title = "Server 命中 Cloudflare 官方 CDN 网段，可单独参与替换";
      cloudMark.setAttribute("aria-label", "Cloudflare 官方 CDN Server");
      titleLine.appendChild(cloudMark);
    }
    const title = document.createElement("strong");
    title.textContent = node.name || `${node.scheme.toUpperCase()} 节点 ${index + 1}`;
    titleLine.appendChild(title);
    const identifiers = document.createElement("span");
    identifiers.className = "subscription-node-identifiers";
    identifiers.textContent = [
      node.host ? `Host ${node.host}` : "",
      node.uuid ? `UUID ${node.uuid}` : "",
    ].filter(Boolean).join(" · ");
    const endpoint = document.createElement("span");
    endpoint.className = "subscription-chip-endpoint";
    endpoint.textContent = `${node.scheme.toUpperCase()} · ${node.server}:${node.port}`;
    const metadata = document.createElement("span");
    metadata.className = "subscription-node-metadata";
    metadata.textContent = [
      node.network?.toUpperCase(), node.tls ? (node.reality ? "REALITY" : "TLS") : "",
      node.sni ? `SNI ${node.sni}` : "",
      node.serviceName ? `gRPC ${node.serviceName}` : node.path ? `Path ${node.path}` : "",
      node.mode ? `Mode ${node.mode}` : "",
    ].filter(Boolean).join(" · ");
    main.append(titleLine);
    if (identifiers.textContent) main.appendChild(identifiers);
    main.appendChild(endpoint);
    if (metadata.textContent) main.appendChild(metadata);
    if (editable) {
      main.addEventListener("click", () => editSubscriptionNode(index));
      card.append(main, createNodeActions(index));
    } else {
      card.append(main);
      card.classList.add("subscription-node-readonly");

      const inspector = document.createElement("details");
      inspector.className = "subscription-node-inspect";
      const inspectorSummary = document.createElement("summary");
      inspectorSummary.textContent = "查看完整参数 / 复制";
      const inspectorActions = document.createElement("div");
      inspectorActions.className = "subscription-node-inspect-actions";
      const nodeYAML = (node.configYAML || "").trim();
      // Make the copied snippet a valid, standalone Mihomo proxy section.
      const yaml = nodeYAML
        ? `proxies:\n${nodeYAML.split(/\r?\n/).map((line, lineIndex) => lineIndex === 0 ? `  - ${line}` : `    ${line}`).join("\n")}`
        : "";
      const uri = (node.rawURI || node.shareURI || "").trim();
      const createCopyButton = (label: string, value: string) => {
        const button = document.createElement("button");
        button.type = "button";
        button.className = "subscription-copy-button";
        button.textContent = `复制 ${label}`;
        button.disabled = !value;
        button.title = value ? `复制当前节点的 ${label}` : `当前节点没有可复制的 ${label}`;
        button.addEventListener("click", async event => {
          event.stopPropagation();
          if (!value) return;
          if (await copyText(value)) addToast(`已复制节点 ${label}`, "success");
          else addToast(`复制节点 ${label} 失败；当前 WebView 不支持剪贴板写入`, "error");
        });
        return button;
      };
      inspectorActions.append(createCopyButton("YAML", yaml), createCopyButton("URI", uri));

      const yamlBlock = document.createElement("pre");
      yamlBlock.className = "subscription-node-inspect-code";
      yamlBlock.textContent = yaml || "没有生成 Mihomo YAML。";
      inspector.append(inspectorSummary, inspectorActions, yamlBlock);
      if (uri) {
        const uriLabel = document.createElement("span");
        uriLabel.className = "subscription-node-inspect-label";
        uriLabel.textContent = "分享 URI";
        const uriBlock = document.createElement("pre");
        uriBlock.className = "subscription-node-inspect-code subscription-node-inspect-uri";
        uriBlock.textContent = uri;
        inspector.append(uriLabel, uriBlock);
      } else {
        const uriHint = document.createElement("span");
        uriHint.className = "subscription-node-inspect-label";
        uriHint.textContent = "该节点未能生成分享 URI；仍可复制上方 YAML。";
        inspector.appendChild(uriHint);
      }
      card.appendChild(inspector);
    }
    return card;
  };

  const appendSubscriptionNodeCard = (nodeList: HTMLElement, node: SubscriptionNode, index: number, editable = true) => {
    // Legacy WebViews can mishandle flex/grid gaps and even inline-block line-box
    // spacing. Use a true block row with box padding there; modern browsers keep
    // the compact inline wrapping layout. Inline styles make this fallback
    // independent of stylesheet ordering and old selector support.
    const wrapper = document.createElement("div");
    wrapper.className = "subscription-node-card-wrap";
    const legacyLayout = document.documentElement.classList.contains("no-flex-gap");
    if (legacyLayout) {
      wrapper.style.display = "block";
      wrapper.style.width = "100%";
      wrapper.style.boxSizing = "border-box";
      wrapper.style.paddingBottom = "8px";
      wrapper.style.margin = "0";
    } else {
      wrapper.style.display = "inline-block";
      wrapper.style.verticalAlign = "top";
      wrapper.style.maxWidth = "100%";
      wrapper.style.marginRight = "6px";
      wrapper.style.paddingBottom = "8px";
    }
    wrapper.appendChild(createNodeCard(node, index, false, editable));
    nodeList.appendChild(wrapper);
  };

  const createSourceNodeToggle = (count: number, nodeList: HTMLElement) => {
    const toggle = document.createElement("button");
    toggle.type = "button";
    toggle.className = "subscription-source-toggle";
    toggle.setAttribute("aria-expanded", "false");
    nodeList.hidden = true;
    const update = (expanded: boolean) => {
      nodeList.hidden = !expanded;
      toggle.setAttribute("aria-expanded", String(expanded));
      toggle.textContent = expanded ? `收起 ${count} 个节点` : `展开 ${count} 个节点`;
    };
    update(false);
    toggle.addEventListener("click", () => update(nodeList.hidden));
    return toggle;
  };

  const groupProtocols = (group: { source: string; nodes: Array<{ node: SubscriptionNode; index: number }> }, known?: string[]) => {
    const protocols = known?.length
      ? known
      : Array.from(new Set(group.nodes.map(({ node }) => (node.scheme || "").toUpperCase()).filter(Boolean)));
    return protocols.join(" / ");
  };

  groups.forEach(group => {
    const isSubscription = /^https?:\/\//i.test(group.source);
    const profile = subscriptionProfiles.find(item => (item.source || "inline") === group.source && item.nodeCount === group.nodes.length);
    if (!isSubscription && !profile) {
      const sourceCard = document.createElement("section");
      sourceCard.className = "subscription-source-card";
      const heading = document.createElement("div");
      heading.className = "subscription-source-heading";
      const sourceInfo = document.createElement("div");
      sourceInfo.className = "subscription-source-info";
      const sourceTitle = document.createElement("strong");
      sourceTitle.textContent = "本地配置";
      const sourceMeta = document.createElement("small");
      const protocols = groupProtocols(group);
      sourceMeta.textContent = `${group.nodes.length} 个节点${protocols ? ` · ${protocols}` : ""}`;
      sourceInfo.append(sourceTitle, sourceMeta);

      const nodeList = document.createElement("div");
      nodeList.className = "subscription-source-nodes";
      group.nodes.forEach(({ node, index }) => appendSubscriptionNodeCard(nodeList, node, index));
      heading.append(sourceInfo, createSourceNodeToggle(group.nodes.length, nodeList));

      const likelyEdgeCount = subscriptionEdgeTunnelCandidateNodes(group.nodes.map(({ node }) => node), true).length;
      guidanceItems.push({
        tab: "local",
        title: "本地节点",
        text: `${likelyEdgeCount} 个 EdgeTunnel 候选可尝试 ProxyIP；其他节点仅检测原入口。`,
      });
      sourceCard.append(heading, nodeList);
      localPane.appendChild(sourceCard);
      return;
    }
    const sourceCard = document.createElement("section");
    sourceCard.className = "subscription-source-card";
    const heading = document.createElement("div");
    heading.className = "subscription-source-heading";
    const sourceInfo = document.createElement("div");
    sourceInfo.className = "subscription-source-info";
    const sourceTitle = document.createElement("strong");
    try { sourceTitle.textContent = new URL(group.source).host; } catch { sourceTitle.textContent = profile ? "本地配置 · 共享参数" : "订阅来源"; }
    const sourceMeta = document.createElement("small");
    const protocols = groupProtocols(group, profile?.protocols);
    sourceMeta.textContent = `${group.nodes.length} 个节点${protocols ? ` · ${protocols}` : ""}`;
    sourceInfo.append(sourceTitle, sourceMeta);
    // Remote subscriptions are represented by their original URL in the raw
    // input. Their downloaded nodes are display-only and cannot be edited or
    // removed as independent cards; remove the URL in raw mode to unsubscribe.
    if (profile) {
      const isManualSource = !isSubscription;
      const smallSubscription = isSubscription && group.nodes.length < 10;
      const canReplaceShared = profile.isEdgeTunnel;
      const cloudflareTargets = profile.cloudflareServerTargetCount || 0;
      const likelyEdgeCount = subscriptionEdgeTunnelCandidateNodes(group.nodes.map(({ node }) => node), isManualSource, smallSubscription).length;
      const proxyTargetCount = smallSubscription ? group.nodes.length : canReplaceShared ? group.nodes.length : likelyEdgeCount + cloudflareTargets;
      const profileTitle = isManualSource
        ? canReplaceShared
          ? `本地 EdgeTunnel 共享参数 · ${group.nodes.length} 个节点`
          : proxyTargetCount > 0
            ? `本地混合配置 · ${proxyTargetCount} 个 ProxyIP 候选`
            : "本地配置 · 未发现 ProxyIP 候选"
        : smallSubscription && proxyTargetCount > 0
          ? `小型订阅 · ${proxyTargetCount} 个节点逐一尝试替换`
          : canReplaceShared
            ? `EdgeTunnel 共享订阅 · ${group.nodes.length} 个节点`
            : proxyTargetCount > 0
              ? `混合订阅 · ${proxyTargetCount} 个 ProxyIP 候选`
              : "普通订阅 · 仅检测原节点";
      const profileValues = [
        profile.sharedUUID ? `${profile.sharedCredentialLabel || "共享凭据"} ${profile.sharedUUID}` : "",
        profile.sharedHost ? `Host ${profile.sharedHost}` : "",
        profile.sharedSNI ? `SNI ${profile.sharedSNI}` : "",
        profile.sharedNetwork ? `Network ${profile.sharedNetwork}` : "",
        profile.sharedServiceName ? `gRPC ${profile.sharedServiceName}` : profile.sharedPath ? `Path ${profile.sharedPath}` : "",
        profile.sharedMode ? `Mode ${profile.sharedMode}` : "",
        profile.sharedALPN ? `ALPN ${profile.sharedALPN}` : "",
      ].filter(Boolean);
      const profileText = [
        profileValues.length ? profileValues.join(" · ") : "无共享参数",
        canReplaceShared
          ? "同组共享 Host 与凭据；Path、传输方式可不同。"
          : proxyTargetCount > 0
            ? "按 Host + 凭据识别 EdgeTunnel；Trace 通过但 Google 失败时尝试组内 Server。"
            : "未识别到 EdgeTunnel 候选；只检测原节点。",
      ].join("\n");
      guidanceItems.push({ tab: isSubscription ? "subscription" : "local", title: profileTitle, text: profileText });
    }
    const nodeList = document.createElement("div");
    nodeList.className = "subscription-source-nodes";
    group.nodes.forEach(({ node, index }) => appendSubscriptionNodeCard(nodeList, node, index, !isSubscription));
    heading.append(sourceInfo, createSourceNodeToggle(group.nodes.length, nodeList));
    const sourcePane = isSubscription ? subscriptionPane : localPane;
    sourceCard.append(heading, nodeList);
    sourcePane.appendChild(sourceCard);
  });

  // The source panes have now populated their guidance. Refresh the info
  // panel for the initially active tab; switching tabs refreshes it in place.
  renderSummaryHelp(activeSourceTab);

  const addCard = document.createElement("button");
  addCard.type = "button";
  addCard.className = "subscription-add-card";
  addCard.setAttribute("aria-label", "添加节点或订阅链接");
  addCard.setAttribute("aria-haspopup", "dialog");
  addCard.innerHTML = '<svg viewBox="0 0 24 24" aria-hidden="true"><path d="M12 5v14M5 12h14"/></svg><span>添加节点 / 订阅</span>';
  addCard.addEventListener("click", event => {
    event.preventDefault();
    const editor = document.createElement("div");
    editor.className = "subscription-add-editor";
    const input = document.createElement("textarea");
    input.rows = 3;
    input.spellcheck = false;
    input.autocapitalize = "off";
    input.setAttribute("autocorrect", "off");
    input.placeholder = "粘贴代理节点或订阅链接，支持多行输入";
    const actions = document.createElement("div");
    actions.className = "subscription-add-editor-actions";
    const cancel = document.createElement("button");
    cancel.type = "button";
    cancel.className = "button button-secondary";
    cancel.textContent = "取消";
    cancel.addEventListener("click", () => renderSubscriptionChips());
    const parse = document.createElement("button");
    parse.type = "button";
    parse.className = "button button-primary";
    parse.textContent = "识别并添加";
    parse.addEventListener("click", async () => {
      const value = input.value.trim();
      if (!value) { input.focus(); return; }
      parse.disabled = true;
      parse.textContent = "正在识别…";
      try {
        const info = await ScanService.InspectSubscription(value) as SubscriptionInfo;
        if (!info.nodes?.length) throw new Error("没有识别到可用节点");
        const existing = new Set(subscriptionNodes.map(node => `${node.source}|${node.configYAML}`));
        const additions = info.nodes.filter(node => !existing.has(`${node.source}|${node.configYAML}`));
        subscriptionNodes.push(...additions);
        const rawInput = subscriptionInput.value.trim();
        const knownLinks = new Set(rawRemoteSubscriptionLinks(rawInput));
        const addedRemoteLinks = Array.from(new Set(additions
          .map(node => (node.source || "").trim())
          .filter(source => isRemoteSubscriptionSource(source) && !knownLinks.has(source))));
        if (addedRemoteLinks.length) subscriptionInput.value = [rawInput, ...addedRemoteLinks].filter(Boolean).join("\n");
        const addedSources = Array.from(new Set(additions.map(node => (node.source || "本地配置").trim() || "本地配置")));
        for (const source of addedSources) await refreshSubscriptionProfileForSource(source);
        syncSubscriptionTextFromCards(`已添加 ${additions.length} 个节点；文本模式保留原始输入。`);
        renderSubscriptionChips();
        syncMihomoReplacementAvailability();
      } catch (error) {
        parse.disabled = false;
        parse.textContent = "识别并添加";
        addToast(`添加失败：${String(error)}`, "error");
      }
    });
    actions.append(cancel, parse);
    editor.append(input, actions);
    addCard.replaceWith(editor);
    input.focus();
  });
  subscriptionChips.appendChild(addCard);
}

function setSubscriptionCardsMode(enabled: boolean) {
  const cardsVisible = enabled && subscriptionNodes.length > 0;
  subscriptionInputStage.hidden = cardsVisible;
  subscriptionChips.hidden = !cardsVisible;
  // In card mode both parse controls are hidden; hide their wrapper too so its
  // reserved top margin does not leave an oversized gap above the source tabs.
  const parseActions = subscriptionParseStatus.closest<HTMLElement>(".subscription-parse-actions");
  if (parseActions) parseActions.hidden = cardsVisible;
  inspectSubscriptionButton.hidden = cardsVisible;
  subscriptionViewToggle.innerHTML = cardsVisible
    ? '<svg viewBox="0 0 24 24" aria-hidden="true"><path d="m8 6-6 6 6 6M16 6l6 6-6 6M14 4l-4 16"/></svg>'
    : '<svg viewBox="0 0 24 24" aria-hidden="true"><rect x="3" y="3" width="8" height="8" rx="1.5"/><rect x="13" y="3" width="8" height="8" rx="1.5"/><rect x="3" y="13" width="8" height="8" rx="1.5"/><rect x="13" y="13" width="8" height="8" rx="1.5"/></svg>';
  const label = cardsVisible ? "切换到文本编辑模式" : "切换到卡片模式";
  subscriptionViewToggle.setAttribute("aria-label", label);
  subscriptionViewToggle.title = label;
}

subscriptionViewToggle.addEventListener("click", async () => {
  if (subscriptionInputStage.hidden) {
    // The textarea is always the raw source (local input + original URLs).
    // Local card edits are synchronized only at the moment they are saved;
    // merely switching views never expands a subscription URL into nodes.
    setSubscriptionCardsMode(false);
    subscriptionInput.focus();
    return;
  }
  if (subscriptionParseTimer) clearTimeout(subscriptionParseTimer);
  if (subscriptionParsedInput !== subscriptionInput.value.trim()) await parseSubscriptionInput(true);
  if (subscriptionNodes.length) {
    renderSubscriptionChips();
    setSubscriptionCardsMode(true);
  }
});

// Decode only URI component payloads for editing. Encoded structural delimiters
// (%26, %23, %3F) remain escaped so they cannot become query/fragment separators.
function decodeSubscriptionURIComponent(value: string): string {
  const protectedTokens: string[] = [];
  const protectedValue = value.replace(/%(26|23|3f)/gi, match => {
    const token = `\uE000${protectedTokens.length}\uE001`;
    protectedTokens.push(match.toUpperCase());
    return token;
  });
  let decoded = protectedValue;
  try { decoded = decodeURIComponent(protectedValue); } catch {
    // Keep malformed percent sequences visible rather than dropping or repairing them.
  }
  return decoded.replace(/\uE000(\d+)\uE001/g, (_match, index: string) => protectedTokens[Number(index)] || _match);
}

function encodeSubscriptionURIComponent(value: string): string {
  return encodeURIComponent(value)
    .replace(/%2F/gi, "/")
    .replace(/%3A/gi, ":")
    .replace(/%40/gi, "@");
}

function transformSubscriptionURI(uri: string, decode: boolean): string {
  const hashIndex = uri.indexOf("#");
  const beforeFragment = hashIndex >= 0 ? uri.slice(0, hashIndex) : uri;
  const fragment = hashIndex >= 0 ? uri.slice(hashIndex + 1) : "";
  const queryIndex = beforeFragment.indexOf("?");
  const authority = queryIndex >= 0 ? beforeFragment.slice(0, queryIndex) : beforeFragment;
  const query = queryIndex >= 0 ? beforeFragment.slice(queryIndex + 1) : "";
  const transform = decode ? decodeSubscriptionURIComponent : encodeSubscriptionURIComponent;
  const transformedQuery = queryIndex >= 0
    ? query.split("&").map(part => {
        const equalsIndex = part.indexOf("=");
        if (equalsIndex < 0) return transform(part);
        return `${transform(part.slice(0, equalsIndex))}=${transform(part.slice(equalsIndex + 1))}`;
      }).join("&")
    : "";
  const transformedFragment = hashIndex >= 0 ? transform(fragment) : "";
  return `${authority}${queryIndex >= 0 ? `?${transformedQuery}` : ""}${hashIndex >= 0 ? `#${transformedFragment}` : ""}`;
}

function transformSubscriptionURIList(value: string, decode: boolean): string {
  return value.split(/(\r?\n)/).map(part =>
    part.includes("://") ? transformSubscriptionURI(part, decode) : part
  ).join("");
}

function decodeSubscriptionBase64(value: string): string {
  const normalized = value.replace(/-/g, "+").replace(/_/g, "/");
  const padded = normalized + "=".repeat((4 - normalized.length % 4) % 4);
  const binary = atob(padded);
  let escaped = "";
  for (let index = 0; index < binary.length; index++) {
    const hex = binary.charCodeAt(index).toString(16);
    escaped += `%${hex.length < 2 ? "0" : ""}${hex}`;
  }
  return decodeURIComponent(escaped);
}

// A whole-subscription Base64 payload decodes to one or more share URIs.
// Do not confuse it with Base64 embedded inside vmess:// or ss:// links.
function decodeSubscriptionBase64Import(value: string): string | null {
  const compact = value.replace(/[\s\uFEFF]+/g, "");
  if (!compact || !/^[A-Za-z0-9+/_-]+={0,2}$/.test(compact) || compact.length < 8) return null;
  try {
    const decoded = decodeSubscriptionBase64(compact).replace(/^\uFEFF/, "").trim();
    const uriPattern = /(?:^|\r?\n)\s*(?:vless|vmess|trojan|ss|hysteria2|hy2|tuic|socks5?|https?):\/\//im;
    return uriPattern.test(decoded) ? decoded : null;
  } catch {
    return null;
  }
}

function encodeSubscriptionBase64(value: string, urlSafe: boolean, padded: boolean): string {
  const encoded = btoa(unescape(encodeURIComponent(value)));
  let result = urlSafe ? encoded.replace(/\+/g, "-").replace(/\//g, "_") : encoded;
  if (!padded) result = result.replace(/=+$/, "");
  return result;
}

function findSubscriptionBase64Payload(uri: string): SubscriptionBase64Edit | null {
  const vmess = uri.match(/^(vmess:\/\/)([^#\s]+)(#.*)?$/i);
  if (vmess) {
    try {
      decodeSubscriptionBase64(vmess[2]);
      return { kind: "vmess", original: vmess[2], prefix: vmess[1], suffix: vmess[3] || "", urlSafe: /[-_]/.test(vmess[2]), padded: vmess[2].endsWith("=") };
    } catch { return null; }
  }
  const ss = uri.match(/^(ss:\/\/)([^#\s]+)(#.*)?$/i);
  if (!ss) return null;
  const authority = ss[2];
  const at = authority.indexOf("@");
  const token = at >= 0 ? authority.slice(0, at) : authority;
  try {
    decodeSubscriptionBase64(token);
    return { kind: at >= 0 ? "ss-userinfo" : "ss-whole", original: token, prefix: ss[1], suffix: `${at >= 0 ? authority.slice(at) : ""}${ss[3] || ""}`, urlSafe: /[-_]/.test(token), padded: token.endsWith("=") };
  } catch { return null; }
}

function decodeSubscriptionBase64ForEditing(uri: string): { value: string; edit: SubscriptionBase64Edit } | null {
  const edit = findSubscriptionBase64Payload(uri);
  if (!edit) return null;
  const decoded = decodeSubscriptionBase64(edit.original);
  return { value: edit.kind === "vmess" ? `${edit.prefix}${decoded}${edit.suffix}` : `${edit.prefix}${decoded}${edit.suffix}`, edit };
}

function encodeSubscriptionBase64AfterEditing(value: string, edit: SubscriptionBase64Edit): string {
  const prefix = edit.prefix;
  if (!value.startsWith(prefix)) throw new Error("URI 协议头已被修改，无法自动恢复 Base64；请先恢复协议头");
  const rest = value.slice(prefix.length);
  let decodedText = rest;
  if (edit.kind === "vmess") {
    const fragmentIndex = rest.lastIndexOf("#");
    decodedText = fragmentIndex >= 0 ? rest.slice(0, fragmentIndex) : rest;
    const suffix = fragmentIndex >= 0 ? rest.slice(fragmentIndex) : "";
    return `${prefix}${encodeSubscriptionBase64(decodedText, edit.urlSafe, edit.padded)}${suffix}`;
  }
  if (edit.kind === "ss-userinfo") {
    const at = rest.lastIndexOf("@");
    if (at < 0) throw new Error("SS 节点缺少 @ 分隔符，无法恢复 Base64 用户信息");
    decodedText = rest.slice(0, at);
    return `${prefix}${encodeSubscriptionBase64(decodedText, edit.urlSafe, edit.padded)}${rest.slice(at)}`;
  }
  const fragmentIndex = rest.lastIndexOf("#");
  decodedText = fragmentIndex >= 0 ? rest.slice(0, fragmentIndex) : rest;
  const suffix = fragmentIndex >= 0 ? rest.slice(fragmentIndex) : "";
  return `${prefix}${encodeSubscriptionBase64(decodedText, edit.urlSafe, edit.padded)}${suffix}`;
}

function updateSubscriptionBase64Toggle() {
  const visible = editingSubscriptionFormat === "uri";
  subscriptionBase64Toggle.hidden = !visible;
  const current = subscriptionNodeEditorInput.value.trim();
  const hasWholeSubscription = Boolean(editingSubscriptionBase64Import || decodeSubscriptionBase64Import(current));
  const hasEmbeddedPayload = Boolean(editingSubscriptionBase64Edit || findSubscriptionBase64Payload(current));
  subscriptionBase64Toggle.disabled = !visible || (!hasWholeSubscription && !hasEmbeddedPayload);
  subscriptionBase64Toggle.textContent = editingSubscriptionBase64Import ? "恢复原始 Base64" : editingSubscriptionBase64Edit ? "恢复 Base64" : "解码导入";
  subscriptionBase64Toggle.title = editingSubscriptionBase64Import
    ? "恢复粘贴前的 Base64 原文"
    : editingSubscriptionBase64Edit
      ? "恢复 URI 内嵌的 Base64 字段"
      : "解码整份 Base64 节点订阅；也支持解码 VMess / Shadowsocks URI 内嵌的 Base64 字段";
}

function appendURIHighlightText(parent: Node, text: string, className = "") {
  if (!text) return;
  if (!className) {
    parent.appendChild(document.createTextNode(text));
    return;
  }
  const span = document.createElement("span");
  span.className = className;
  span.textContent = text;
  parent.appendChild(span);
}

function renderSubscriptionURIHighlight(value: string) {
  const visible = editingSubscriptionFormat === "uri";
  subscriptionURIEditor.classList.toggle("is-uri", visible);
  if (!visible) {
    subscriptionURIHighlight.textContent = "";
    return;
  }

  const fragment = document.createDocumentFragment();
  const lines = value.split("\n");
  lines.forEach((line, lineIndex) => {
    if (lineIndex) fragment.appendChild(document.createTextNode("\n"));
    let cursor = 0;
    const scheme = line.match(/^[a-zA-Z][a-zA-Z0-9+.-]*:\/\//);
    if (scheme) {
      appendURIHighlightText(fragment, scheme[0], "uri-hl-scheme");
      cursor = scheme[0].length;
    }

    const fragmentIndex = line.indexOf("#", cursor);
    const queryIndex = line.indexOf("?", cursor);
    let bodyEnd = line.length;
    if (queryIndex >= 0) bodyEnd = queryIndex;
    if (fragmentIndex >= 0 && fragmentIndex < bodyEnd) bodyEnd = fragmentIndex;
    appendURIHighlightText(fragment, line.slice(cursor, bodyEnd), "uri-hl-authority");
    cursor = bodyEnd;

    if (cursor < line.length && line[cursor] === "?") {
      appendURIHighlightText(fragment, "?", "uri-hl-separator");
      cursor++;
      const queryEnd = fragmentIndex >= cursor ? fragmentIndex : line.length;
      const query = line.slice(cursor, queryEnd);
      const params = query.split("&");
      params.forEach((param, index) => {
        if (index) appendURIHighlightText(fragment, "&", "uri-hl-separator");
        const equals = param.indexOf("=");
        if (equals < 0) {
          appendURIHighlightText(fragment, param, "uri-hl-key");
        } else {
          appendURIHighlightText(fragment, param.slice(0, equals), "uri-hl-key");
          appendURIHighlightText(fragment, "=", "uri-hl-equals");
          appendURIHighlightText(fragment, param.slice(equals + 1), "uri-hl-value");
        }
      });
      cursor = queryEnd;
    }
    if (cursor < line.length && line[cursor] === "#") {
      // Keep the URI fragment delimiter visible, but style the node name
      // as a compact inline label without changing text metrics or editing.
      appendURIHighlightText(fragment, "#", "uri-hl-fragment-marker");
      appendURIHighlightText(fragment, line.slice(cursor + 1), "uri-hl-fragment-name");
      cursor = line.length;
    }
    if (cursor < line.length) appendURIHighlightText(fragment, line.slice(cursor));
  });
  subscriptionURIHighlight.textContent = "";
  subscriptionURIHighlight.appendChild(fragment);
  // Keep an extra line when the user has just entered a trailing newline.
  if (value.endsWith("\n")) subscriptionURIHighlight.appendChild(document.createTextNode("\u00a0"));
  subscriptionURIHighlight.scrollTop = subscriptionNodeEditorInput.scrollTop;
  subscriptionURIHighlight.scrollLeft = subscriptionNodeEditorInput.scrollLeft;
}
async function setSubscriptionEditorFormat(format: "yaml" | "uri") {
  if (format === "uri" && !editingSubscriptionURIAvailable) return;
  if (format !== editingSubscriptionFormat) {
    editingSubscriptionDrafts[editingSubscriptionFormat] = subscriptionNodeEditorInput.value;
    const editorValue = subscriptionNodeEditorInput.value.trim();
    const activeValue = editingSubscriptionFormat === "uri" && editingSubscriptionURIDecoded
      ? transformSubscriptionURIList(editorValue, false)
      : editorValue;
    const nodeReference = editingSubscriptionNodeReference;
    if (!activeValue || !nodeReference) return;
    for (const button of subscriptionEditorFormatButtons) button.disabled = true;
    subscriptionEditorFormatHint.textContent = "正在根据当前编辑内容同步另一种格式…";
    try {
      const info = await ScanService.InspectSubscription(activeValue) as SubscriptionInfo;
      if (editingSubscriptionNodeReference !== nodeReference || subscriptionNodeEditor.hidden) return;
      if (info.nodes.length !== 1) throw new Error(`当前内容解析出 ${info.nodes.length} 个节点，无法同步单节点编辑格式`);
      const parsed = info.nodes[0];
      if (format === "yaml") {
        editingSubscriptionDrafts.yaml = parsed.configYAML;
      } else {
        const yamlUnchanged = activeValue === (nodeReference.configYAML || "").trim();
        editingSubscriptionUsesRawURI = yamlUnchanged && Boolean(nodeReference.rawURI);
        editingSubscriptionDrafts.uri = yamlUnchanged
          ? (nodeReference.rawURI || nodeReference.shareURI || "")
          : (parsed.shareURI || parsed.rawURI || "");
        editingSubscriptionURIAvailable = Boolean(editingSubscriptionDrafts.uri.trim());
        if (!editingSubscriptionURIAvailable) throw new Error("当前 YAML 节点无法转换为可编辑 URI，请继续使用 YAML 格式");
      }
    } catch (error) {
      addToast(`编辑格式同步失败：${String(error)}`, "warning");
      return;
    } finally {
      for (const button of subscriptionEditorFormatButtons) {
        button.disabled = button.dataset.subscriptionEditorFormat === "uri" && !editingSubscriptionURIAvailable;
      }
    }
  }
  editingSubscriptionFormat = format;
  if (format === "uri") {
    const encodedURI = editingSubscriptionDrafts.uri;
    subscriptionNodeEditorInput.value = transformSubscriptionURIList(encodedURI, true);
    editingSubscriptionURIDecoded = true;
    editingSubscriptionDrafts.uri = subscriptionNodeEditorInput.value;
  } else {
    subscriptionNodeEditorInput.value = editingSubscriptionDrafts.yaml;
    editingSubscriptionURIDecoded = false;
  }
  renderSubscriptionURIHighlight(subscriptionNodeEditorInput.value);
  for (const button of subscriptionEditorFormatButtons) {
    const active = button.dataset.subscriptionEditorFormat === format;
    button.classList.toggle("active", active);
    button.setAttribute("aria-pressed", String(active));
    button.disabled = button.dataset.subscriptionEditorFormat === "uri" && !editingSubscriptionURIAvailable;
    if (button.dataset.subscriptionEditorFormat === "uri") {
      button.textContent = editingSubscriptionUsesRawURI ? "原始 URI" : "分享 URI";
      button.title = editingSubscriptionUsesRawURI
        ? "编辑输入时保留的原始 URI"
        : editingSubscriptionURIAvailable
          ? "按当前编辑内容重新生成的分享 URI；部分 YAML 专有字段不能通过 URI 表达"
          : "当前节点无法生成可编辑的分享 URI";
    }
  }
  updateSubscriptionBase64Toggle();
  subscriptionEditorFormatHint.textContent = format === "yaml"
    ? "当前 YAML 与上一格式同步；编辑后切换格式会重新解析当前内容。保存前会校验单节点配置。"
    : editingSubscriptionUsesRawURI
      ? "参数值和节点备注已解码为可读文本；保存时会重新进行 URI 编码，结构性分隔符保持安全。"
      : editingSubscriptionURIAvailable
        ? "参数值已解码为可读文本；保存时会重新进行 URI 编码。部分 YAML 专有字段无法通过 URI 表达。"
        : "当前节点没有可编辑的 URI 表示，请使用 YAML 编辑。";
}

function editSubscriptionNode(index: number) {
  const node = subscriptionNodes[index];
  if (!node) return;
  if (isRemoteSubscriptionSource(node.source)) {
    addToast("订阅解析节点为只读；请在原始文本中编辑订阅链接，或修改订阅上游配置。", "warning");
    return;
  }
  subscriptionEditorPreviousFocus = document.activeElement instanceof HTMLElement ? document.activeElement : null;
  editingSubscriptionNodeReference = node;
  editingSubscriptionDrafts = {
    yaml: node.configYAML || "",
    uri: node.rawURI || node.shareURI || "",
  };
  editingSubscriptionUsesRawURI = Boolean(node.rawURI);
  editingSubscriptionBase64Edit = null;
  editingSubscriptionBase64Import = null;
  editingSubscriptionURIDecoded = false;
  editingSubscriptionURIAvailable = Boolean(editingSubscriptionDrafts.uri.trim());
  editingSubscriptionFormat = "yaml";
  subscriptionNodeEditorInput.value = editingSubscriptionDrafts.yaml;
  renderSubscriptionURIHighlight(subscriptionNodeEditorInput.value);
  byId<HTMLElement>("subscriptionNodeEditorTitle").textContent = `编辑节点 · ${node.name || node.server}`;
  void setSubscriptionEditorFormat("yaml");
  const modalSurface = "var(--surface-modal, #ffffff)";
  const modalInk = "var(--ink, #222)";
  const editorForm = subscriptionNodeEditor.querySelector<HTMLElement>(".subscription-editor-form");
  if (editorForm) {
    editorForm.style.setProperty("background", modalSurface, "important");
    editorForm.style.setProperty("background-color", modalSurface, "important");
    editorForm.style.setProperty("color", modalInk, "important");
  }
  subscriptionNodeEditor.hidden = false;
  subscriptionNodeEditor.setAttribute("aria-hidden", "false");
  document.documentElement.classList.add("subscription-editor-open");
  subscriptionNodeEditorInput.focus();
}

subscriptionNodeEditorInput.addEventListener("input", () => {
  if (editingSubscriptionFormat === "uri") {
    renderSubscriptionURIHighlight(subscriptionNodeEditorInput.value);
    if (!editingSubscriptionBase64Edit) updateSubscriptionBase64Toggle();
  }
});
subscriptionNodeEditorInput.addEventListener("scroll", () => {
  if (editingSubscriptionFormat !== "uri") return;
  subscriptionURIHighlight.scrollTop = subscriptionNodeEditorInput.scrollTop;
  subscriptionURIHighlight.scrollLeft = subscriptionNodeEditorInput.scrollLeft;
});

subscriptionBase64Toggle.addEventListener("click", () => {
  if (editingSubscriptionFormat !== "uri") return;
  const current = subscriptionNodeEditorInput.value.trim();
  if (editingSubscriptionBase64Import) {
    subscriptionNodeEditorInput.value = editingSubscriptionBase64Import.original;
    editingSubscriptionDrafts.uri = editingSubscriptionBase64Import.original;
    editingSubscriptionBase64Import = null;
    editingSubscriptionURIDecoded = false;
    renderSubscriptionURIHighlight(subscriptionNodeEditorInput.value);
    updateSubscriptionBase64Toggle();
    subscriptionEditorFormatHint.textContent = "已恢复粘贴前的 Base64 原文。";
    return;
  }
  const imported = decodeSubscriptionBase64Import(current);
  if (imported) {
    editingSubscriptionBase64Import = { original: current, decoded: imported };
    editingSubscriptionBase64Edit = null;
    editingSubscriptionURIDecoded = true;
    const readable = transformSubscriptionURIList(imported, true);
    subscriptionNodeEditorInput.value = readable;
    editingSubscriptionDrafts.uri = readable;
    renderSubscriptionURIHighlight(readable);
    updateSubscriptionBase64Toggle();
    subscriptionEditorFormatHint.textContent = "已解码整份节点订阅。保存时直接按普通 URI 解析，不会重新编码整份订阅；如果包含多个节点，单节点编辑器会提示数量不匹配，请在订阅输入区导入多节点内容。";
    subscriptionNodeEditorInput.focus();
    return;
  }
  if (editingSubscriptionBase64Edit) {
    try {
      const encoded = encodeSubscriptionBase64AfterEditing(current, editingSubscriptionBase64Edit);
      subscriptionNodeEditorInput.value = encoded;
      editingSubscriptionDrafts.uri = encoded;
      editingSubscriptionBase64Edit = null;
      renderSubscriptionURIHighlight(encoded);
      updateSubscriptionBase64Toggle();
      subscriptionEditorFormatHint.textContent = "已恢复 URI 内嵌的 Base64 编码；保存时将按原始 URI 格式校验。";
    } catch (error) {
      addToast(`Base64 编码失败：${String(error)}`, "warning");
    }
    return;
  }
  const decoded = decodeSubscriptionBase64ForEditing(current);
  if (!decoded) {
    addToast("未识别到 Base64 节点订阅或 VMess / Shadowsocks 内嵌 Base64 内容。", "warning");
    return;
  }
  editingSubscriptionBase64Edit = decoded.edit;
  subscriptionNodeEditorInput.value = decoded.value;
  editingSubscriptionDrafts.uri = decoded.value;
  renderSubscriptionURIHighlight(decoded.value);
  updateSubscriptionBase64Toggle();
  subscriptionEditorFormatHint.textContent = "已解码 URI 内嵌的 Base64 字段；保存时会自动恢复对应字段的编码。";
  subscriptionNodeEditorInput.focus();
});

// Pasting a whole Base64 subscription into the raw-URI editor decodes it in
// place. The original payload remains available through the restore action.
subscriptionNodeEditorInput.addEventListener("paste", () => {
  if (editingSubscriptionFormat !== "uri") return;
  editingSubscriptionBase64Import = null;
  window.setTimeout(() => {
    if (editingSubscriptionFormat !== "uri" || editingSubscriptionBase64Import) return;
    const current = subscriptionNodeEditorInput.value.trim();
    const decoded = decodeSubscriptionBase64Import(current);
    if (!decoded) {
      if (current.indexOf("://") >= 0) {
        const readable = transformSubscriptionURIList(current, true);
        editingSubscriptionURIDecoded = true;
        subscriptionNodeEditorInput.value = readable;
        editingSubscriptionDrafts.uri = readable;
        renderSubscriptionURIHighlight(readable);
      }
      updateSubscriptionBase64Toggle();
      return;
    }
    editingSubscriptionBase64Import = { original: current, decoded };
    editingSubscriptionBase64Edit = null;
    editingSubscriptionURIDecoded = true;
    const readable = transformSubscriptionURIList(decoded, true);
    subscriptionNodeEditorInput.value = readable;
    editingSubscriptionDrafts.uri = readable;
    renderSubscriptionURIHighlight(readable);
    updateSubscriptionBase64Toggle();
    subscriptionEditorFormatHint.textContent = "检测到整份 Base64 节点订阅，已自动解码。保存时直接解析普通 URI，不会重新编码整份订阅。";
  }, 0);
});

for (const button of subscriptionEditorFormatButtons) {
  button.addEventListener("click", () => {
    const format = button.dataset.subscriptionEditorFormat;
    if (format === "yaml" && editingSubscriptionBase64Import) {
      editingSubscriptionDrafts.uri = subscriptionNodeEditorInput.value;
      editingSubscriptionBase64Import = null;
      updateSubscriptionBase64Toggle();
    }
    if (format === "yaml" && editingSubscriptionBase64Edit) {
      try {
        const encoded = encodeSubscriptionBase64AfterEditing(subscriptionNodeEditorInput.value, editingSubscriptionBase64Edit);
        editingSubscriptionDrafts.uri = encoded;
        subscriptionNodeEditorInput.value = encoded;
        editingSubscriptionBase64Edit = null;
      } catch (error) {
        addToast(`切换格式前恢复 Base64 失败：${String(error)}`, "warning");
        return;
      }
    }
    if (format === "yaml" || format === "uri") void setSubscriptionEditorFormat(format);
  });
}

let subscriptionEditorPreviousFocus: HTMLElement | null = null;

function closeSubscriptionNodeEditor() {
  if (subscriptionNodeEditor.hidden) return;
  subscriptionNodeEditor.hidden = true;
  subscriptionNodeEditor.setAttribute("aria-hidden", "true");
  document.documentElement.classList.remove("subscription-editor-open");
  editingSubscriptionNodeReference = null;
  if (subscriptionEditorPreviousFocus && subscriptionEditorPreviousFocus.isConnected) {
    subscriptionEditorPreviousFocus.focus();
  }
  subscriptionEditorPreviousFocus = null;
}

for (const button of Array.from(subscriptionNodeEditor.querySelectorAll<HTMLButtonElement>("[data-subscription-editor-close]"))) {
  button.addEventListener("click", closeSubscriptionNodeEditor);
}
subscriptionNodeEditor.addEventListener("click", event => {
  if (event.target === subscriptionNodeEditor) closeSubscriptionNodeEditor();
});
document.addEventListener("keydown", event => {
  if (subscriptionNodeEditor.hidden) return;
  if (event.key === "Escape") {
    event.preventDefault();
    closeSubscriptionNodeEditor();
    return;
  }
  if (event.key !== "Tab") return;
  const focusable = Array.from(subscriptionNodeEditor.querySelectorAll<HTMLElement>(
    'a[href], button:not([disabled]), textarea:not([disabled]), input:not([disabled]), select:not([disabled]), [tabindex]:not([tabindex="-1"])'
  )).filter(element => element.getClientRects().length > 0);
  if (!focusable.length) {
    event.preventDefault();
    subscriptionNodeEditorInput.focus();
    return;
  }
  const first = focusable[0];
  const last = focusable[focusable.length - 1];
  if (event.shiftKey && (document.activeElement === first || !subscriptionNodeEditor.contains(document.activeElement))) {
    event.preventDefault();
    last.focus();
  } else if (!event.shiftKey && (document.activeElement === last || !subscriptionNodeEditor.contains(document.activeElement))) {
    event.preventDefault();
    first.focus();
  }
});

saveSubscriptionNodeButton.addEventListener("click", async () => {
  const nodeReference = editingSubscriptionNodeReference;
  const initialIndex = nodeReference ? subscriptionNodes.indexOf(nodeReference) : -1;
  if (initialIndex < 0) {
    addToast("节点列表已变化，请关闭编辑器后重新选择节点。", "warning");
    closeSubscriptionNodeEditor();
    return;
  }
  editingSubscriptionDrafts[editingSubscriptionFormat] = subscriptionNodeEditorInput.value;
  let editedValue = subscriptionNodeEditorInput.value.trim();
  if (editingSubscriptionFormat === "uri") {
    try {
      if (editingSubscriptionBase64Edit) {
        editedValue = encodeSubscriptionBase64AfterEditing(editedValue, editingSubscriptionBase64Edit);
      }
      if (editingSubscriptionURIDecoded) editedValue = transformSubscriptionURIList(editedValue, false);
      editedValue = editedValue.trim();
    } catch (error) {
      addToast(`URI 编码失败：${String(error)}`, "error");
      subscriptionNodeEditorInput.focus();
      return;
    }
  }
  if (!editedValue) {
    addToast("节点内容不能为空", "warning");
    subscriptionNodeEditorInput.focus();
    return;
  }
  const originalLabel = saveSubscriptionNodeButton.textContent;
  saveSubscriptionNodeButton.disabled = true;
  saveSubscriptionNodeButton.textContent = "正在验证…";
  try {
    const info = await ScanService.InspectSubscription(editedValue) as SubscriptionInfo;
    if (info.nodes.length !== 1) throw new Error(`编辑内容应当只包含一个节点，当前解析出 ${info.nodes.length} 个`);
    const currentIndex = subscriptionNodes.indexOf(nodeReference!);
    if (currentIndex < 0) throw new Error("节点列表在编辑期间发生变化，请重新打开节点编辑器");
    const previousSource = subscriptionNodes[currentIndex].source || "本地配置";
    const updatedNode = { ...info.nodes[0], source: previousSource };
    subscriptionNodes[currentIndex] = updatedNode;
    editingSubscriptionNodeReference = updatedNode;
    editingSubscriptionBase64Import = null;
    editingSubscriptionBase64Edit = null;
    await refreshSubscriptionProfileForSource(previousSource);
    syncSubscriptionTextFromCards(`已更新本地解析节点；文本模式保留原始输入：${updatedNode.name || updatedNode.server}`);
    renderSubscriptionChips();
    syncMihomoReplacementAvailability();
    closeSubscriptionNodeEditor();
  } catch (error) {
    addToast(`节点编辑失败：${String(error)}`, "error");
  } finally {
    saveSubscriptionNodeButton.disabled = false;
    saveSubscriptionNodeButton.textContent = originalLabel || "保存修改";
  }
});

async function parseSubscriptionInput(manual = false) {
  const input = subscriptionInput.value.trim();
  const revision = ++subscriptionParseRevision;
  if (!input) {
    pendingLocalSubscriptionState = null;
    inspectSubscriptionButton.disabled = false;
    subscriptionNodes = [];
    subscriptionProfiles = [];
    subscriptionParsedInput = "";
    renderSubscriptionChips();
    subscriptionParseStatus.textContent = "输入节点会自动转换为卡片；订阅链接解析后显示来源卡片及节点。";
    subscriptionParseStatus.hidden = false;
    subscriptionOutput.hidden = true;
    setSubscriptionCardsMode(false);
    syncMihomoReplacementAvailability();
    scheduleSettingsSave();
    return;
  }
  // Blur/change handlers must not re-fetch an unchanged raw source: doing so
  // would overwrite edits made to local cards while the textarea stayed raw.
  if (!manual && subscriptionParsedInput === input) {
    inspectSubscriptionButton.disabled = false;
    return;
  }
  // An explicit refresh of unchanged mixed input refreshes remote URLs but
  // keeps local card edits. If the raw text changed, the input handler clears
  // this staged state and the new text becomes authoritative.
  if (manual && subscriptionParsedInput === input && containsRemoteSubscriptionLink(input)) {
    pendingLocalSubscriptionState = {
      version: 1,
      input,
      nodes: subscriptionNodes.filter(node => !isRemoteSubscriptionSource(node.source)),
      profiles: subscriptionProfiles.filter(profile => !isRemoteSubscriptionSource(profile.source)),
    };
  }
  inspectSubscriptionButton.disabled = true;
  subscriptionParseStatus.textContent = "正在识别订阅来源和节点参数…";
  subscriptionParseStatus.hidden = false;
  subscriptionParsePromise = (async () => {
    try {
      const info = await ScanService.InspectSubscription(input) as SubscriptionInfo;
      if (revision !== subscriptionParseRevision) return;
      const parsedNodes = info.nodes || [];
      const parsedProfiles = info.profiles || [];
      if (pendingLocalSubscriptionState?.input === input) {
        const remoteNodes = parsedNodes.filter(node => isRemoteSubscriptionSource(node.source));
        const remoteProfiles = parsedProfiles.filter(profile => isRemoteSubscriptionSource(profile.source));
        subscriptionNodes = [...remoteNodes, ...pendingLocalSubscriptionState.nodes];
        subscriptionProfiles = [...remoteProfiles, ...pendingLocalSubscriptionState.profiles];
        pendingLocalSubscriptionState = null;
      } else {
        subscriptionNodes = parsedNodes;
        subscriptionProfiles = parsedProfiles;
        if (pendingLocalSubscriptionState && pendingLocalSubscriptionState.input !== input) pendingLocalSubscriptionState = null;
      }
      subscriptionParsedInput = input;
      renderSubscriptionChips();
      setSubscriptionCardsMode(subscriptionNodes.length > 0);
      if (subscriptionNodes.length) {
        // The combined result summary above the source tabs is the only
        // persistent success message; don't repeat it beside the parse button.
        subscriptionParseStatus.textContent = "";
        subscriptionParseStatus.hidden = true;
      } else {
        subscriptionParseStatus.textContent = "未识别到可用节点。";
        subscriptionParseStatus.hidden = false;
      }
      syncMihomoReplacementAvailability();
      scheduleSettingsSave();
      subscriptionOutput.hidden = true;
      subscriptionOutput.textContent = "";
    } catch (error) {
      if (revision !== subscriptionParseRevision) return;
      if (manual) {
        if (pendingLocalSubscriptionState?.input === input) {
          subscriptionNodes = pendingLocalSubscriptionState.nodes;
          subscriptionProfiles = pendingLocalSubscriptionState.profiles;
          pendingLocalSubscriptionState = null;
          subscriptionParsedInput = input;
        } else {
          subscriptionNodes = [];
          subscriptionProfiles = [];
          subscriptionParsedInput = "";
        }
        renderSubscriptionChips();
        setSubscriptionCardsMode(subscriptionNodes.length > 0);
        subscriptionOutput.hidden = false;
        subscriptionOutput.textContent = `解析失败：${String(error)}`;
        syncMihomoReplacementAvailability();
        scheduleSettingsSave();
      }
      subscriptionParseStatus.textContent = manual ? "解析失败，请检查订阅链接或节点格式。" : "检测到输入变化；部分内容尚未构成可解析的订阅。";
      subscriptionParseStatus.hidden = false;
    } finally {
      if (revision === subscriptionParseRevision) inspectSubscriptionButton.disabled = false;
    }
  })();
  await subscriptionParsePromise;
}

function scheduleSubscriptionParse(manual = false) {
  if (subscriptionParseTimer) clearTimeout(subscriptionParseTimer);
  if (manual) {
    void parseSubscriptionInput(true);
    return;
  }
  subscriptionParseTimer = setTimeout(() => { void parseSubscriptionInput(false); }, 850);
}

subscriptionInput.addEventListener("input", () => {
  pendingLocalSubscriptionState = null;
  setSubscriptionCardsMode(false);
  subscriptionParseRevision++;
  subscriptionChips.hidden = true;
  inspectSubscriptionButton.disabled = false;
  subscriptionParseStatus.textContent = "输入已变化；粘贴内容会自动识别，手动输入将在离开输入框后识别。";
  subscriptionParseStatus.hidden = false;
  syncMihomoReplacementAvailability();
  scheduleSettingsSave();
});
subscriptionInput.addEventListener("blur", () => scheduleSubscriptionParse(false));
subscriptionInput.addEventListener("paste", () => scheduleSubscriptionParse(false));
inspectSubscriptionButton.addEventListener("click", () => scheduleSubscriptionParse(true));

const cachedSummaryPrefix = "cfbestip.cached-summary.v1.";
const cachedCDNCandidatesKey = "cfbestip.cached-cdn-candidates.v3";
const legacyCachedCDNCandidatesKey = "cfbestip.cached-cdn-candidates.v2";
type CachedCDNCandidate = Pick<ScanResult, "ip" | "port" | "tls" | "dataCenter" | "cloudflareIPKnown" | "cloudflareOfficial" | "qualified" | "speedTested" | "speedPartial" | "downloadSpeed" | "latencyMs" | "tcpLatencyMs">;
type LegacyCachedCDNCandidate = Omit<CachedCDNCandidate, "tls" | "dataCenter"> & { tls?: boolean; dataCenter?: string };
type CachedCDNCandidateSnapshot = { version: 3; proxyIPTraceCompatible: boolean; candidates: CachedCDNCandidate[] };

function saveCachedCDNCandidates(summary: ScanSummary) {
  if (!summary.results?.length) return;
  // Keep a compact copy separate from the full result view. It remains small
  // even when scan details contain large ISP / speed-test payloads.
  const candidates: CachedCDNCandidate[] = summary.results.slice(0, 10000).map(item => ({
    ip: item.ip, port: item.port, tls: item.tls === true, dataCenter: item.dataCenter || "",
    cloudflareIPKnown: item.cloudflareIPKnown === true,
    cloudflareOfficial: item.cloudflareOfficial === true,
    qualified: item.qualified === true,
    speedTested: item.speedTested === true,
    speedPartial: item.speedPartial === true,
    downloadSpeed: Number.isFinite(item.downloadSpeed) ? item.downloadSpeed : 0,
    latencyMs: Number.isFinite(item.latencyMs) ? item.latencyMs : 0,
    tcpLatencyMs: Number.isFinite(item.tcpLatencyMs) ? item.tcpLatencyMs : 0,
  }));
  try {
    const snapshot: CachedCDNCandidateSnapshot = {
      version: 3,
      proxyIPTraceCompatible: summary.proxyIPTraceCompatible === true,
      candidates,
    };
    window.localStorage.setItem(cachedCDNCandidatesKey, JSON.stringify(snapshot));
  } catch {
    // Discard an older compact cache rather than silently reusing stale IPs.
    try { window.localStorage.removeItem(cachedCDNCandidatesKey); } catch { /* storage unavailable */ }
  }
}

function readCachedCDNCandidateSummary(): ScanSummary | null {
  try {
    const raw = window.localStorage.getItem(cachedCDNCandidatesKey)
      || window.localStorage.getItem(legacyCachedCDNCandidatesKey);
    if (!raw) return null;
    const parsed: unknown = JSON.parse(raw);
    let candidates: Array<CachedCDNCandidate | LegacyCachedCDNCandidate>;
    let traceCompatible = false;
    if (Array.isArray(parsed)) {
      // v2 caches retain the candidate list but not the actual TLS/POP or
      // probe target. Keep them usable as candidates, but never reuse them as
      // positive Trace evidence.
      candidates = parsed as LegacyCachedCDNCandidate[];
    } else {
      const snapshot = parsed as CachedCDNCandidateSnapshot;
      if (snapshot?.version !== 3 || !Array.isArray(snapshot.candidates)) return null;
      candidates = snapshot.candidates;
      traceCompatible = snapshot.proxyIPTraceCompatible === true;
    }
    if (!candidates.length || !candidates.every(item => typeof item?.qualified === "boolean")) return null;
    const results = candidates.filter(item => typeof item?.ip === "string" && item.ip.trim() && Number.isFinite(Number(item.port)) && Number(item.port) > 0)
      .map(item => ({
        ip: item.ip, port: Number(item.port),
        tls: typeof item.tls === "boolean" ? item.tls : Number(item.port) === 443,
        dataCenter: typeof item.dataCenter === "string" ? item.dataCenter : "", region: "", country: "", city: "",
        ipNative: false, ipNativeKnown: false,
        cloudflareIPKnown: item.cloudflareIPKnown === true, cloudflareOfficial: item.cloudflareOfficial === true,
        speedTested: item.speedTested === true, speedPartial: item.speedPartial === true,
        downloadSpeed: Number(item.downloadSpeed) || 0, latencyMs: Number(item.latencyMs) || 0,
        tcpLatencyMs: Number(item.tcpLatencyMs) || 0, qualified: item.qualified === true,
      } as ScanResult));
    if (!results.length) return null;
    const qualified = results.filter(item => item.qualified).length;
    const summary: ScanSummary = {
      stopped: true, total: results.length, alive: results.length, qualified,
      proxyIPTraceCompatible: traceCompatible,
      outputFile: "", elapsedSeconds: 0, results,
    };
    applyCDNProxyIPEvidence(summary);
    return summary;
  } catch {
    return null;
  }
}

function readCachedCDNSummary(): ScanSummary | null {
  // Read the previous full-summary cache first during one-time migration.
  // New versions persist complete snapshots in IndexedDB instead.
  try {
    const raw = window.localStorage.getItem(cachedSummaryPrefix + "cdn");
    if (raw) {
      const summary = JSON.parse(raw) as ScanSummary;
      if (Array.isArray(summary.results) && summary.results.length > 0) {
        applyCDNProxyIPEvidence(summary);
        return summary;
      }
    }
  } catch { /* continue with the compact candidate cache */ }
  return readCachedCDNCandidateSummary();
}

// A stopped run can still contain useful completed targets. Keep the most
// recent non-empty result independently from the in-progress view state so
// switching to ProxyIP/Mihomo or starting another CDN run does not lose it.
function reusableCDNSummary(): ScanSummary | null {
  if (lastCompletedCDNSummary?.results?.length) return lastCompletedCDNSummary;
  if (lastSummary?.results?.length) {
    lastCompletedCDNSummary = lastSummary;
    saveCachedCDNCandidates(lastSummary);
    return lastCompletedCDNSummary;
  }
  const cached = readCachedCDNSummary();
  if (cached) lastCompletedCDNSummary = cached;
  return cached;
}

function cloneResultHistorySummary<T extends ResultHistorySummary>(summary: T): T {
  // JSON cloning is intentionally retained for immutable historical snapshots;
  // unlike v1, the clone is no longer truncated to 400 rows.
  return JSON.parse(JSON.stringify(summary)) as T;
}

function persistResultHistory(mode: ResultMode) {
  const key = resultHistoryStoragePrefix + mode;
  const metadata = resultHistoryByMode[mode].map(entry => ({
    id: entry.id,
    mode: entry.mode,
    savedAt: entry.savedAt,
    libraryLabel: entry.libraryLabel,
    premiumRouteCount: entry.premiumRouteCount,
    resultCount: entry.resultCount,
    summaryText: entry.summaryText,
    storageStatus: entry.storageStatus || "pending",
    legacyLimited: entry.legacyLimited === true,
  }));
  try {
    if (metadata.length) window.localStorage.setItem(key, JSON.stringify(metadata));
    else window.localStorage.removeItem(key);
  } catch {
    // The index is small, but some WebViews disable localStorage entirely.
    // Keep the live session usable; IndexedDB still retains the full snapshots.
  }
}

function resultHistoryFallbackKey(entry: Pick<ResultHistoryEntry, "mode" | "id">): string {
  return `${resultHistoryFallbackPrefix}${entry.mode}.${entry.id}`;
}

function persistResultHistoryFallback(entry: ResultHistoryEntry): boolean {
  if (!entry.summary) return false;
  try {
    // Older WebViews may not expose IndexedDB. Use localStorage only as a
    // conservative fallback: avoid pushing multi-megabyte snapshots into a
    // synchronous storage API or exhausting the space used by app settings.
    const serialized = JSON.stringify({ version: 2, summary: entry.summary, librarySnapshot: entry.librarySnapshot });
    if (serialized.length > 1_500_000) return false;
    window.localStorage.setItem(resultHistoryFallbackKey(entry), serialized);
    entry.storageStatus = "localstorage";
    return true;
  } catch {
    return false;
  }
}

function readResultHistoryFallback(entry: Pick<ResultHistoryEntry, "mode" | "id">): ResultHistorySummary | null {
  try {
    const raw = window.localStorage.getItem(resultHistoryFallbackKey(entry));
    if (!raw) return null;
    const parsed = JSON.parse(raw) as { summary?: unknown } | unknown;
    const summary = parsed && typeof parsed === "object" && "summary" in parsed ? (parsed as { summary: unknown }).summary : parsed;
    return isValidResultHistorySummary(entry.mode, summary) ? summary : null;
  } catch { return null; }
}

function readResultHistoryLibrarySnapshotFallback(entry: Pick<ResultHistoryEntry, "mode" | "id">): ResultHistoryLibrarySnapshot | undefined {
  try {
    const raw = window.localStorage.getItem(resultHistoryFallbackKey(entry));
    if (!raw) return undefined;
    const parsed = JSON.parse(raw) as { librarySnapshot?: ResultHistoryLibrarySnapshot };
    const snapshot = parsed?.librarySnapshot;
    return snapshot && snapshot.version === 1 && snapshot.mode === entry.mode ? snapshot : undefined;
  } catch { return undefined; }
}

function removeResultHistoryFallback(entry: Pick<ResultHistoryEntry, "mode" | "id">) {
  try { window.localStorage.removeItem(resultHistoryFallbackKey(entry)); } catch { /* storage may be unavailable */ }
}

function readLegacyResultHistorySummary(entry: Pick<ResultHistoryEntry, "mode" | "id">): ResultHistorySummary | null {
  try {
    const raw = window.localStorage.getItem(legacyResultHistoryStoragePrefix + entry.mode);
    if (!raw) return null;
    const parsed = JSON.parse(raw) as unknown;
    if (!Array.isArray(parsed)) return null;
    const legacy = parsed.find(item => item && typeof item === "object" && (item as { id?: unknown }).id === entry.id) as { summary?: unknown } | undefined;
    return legacy && isValidResultHistorySummary(entry.mode, legacy.summary) ? legacy.summary : null;
  } catch { return null; }
}

function updateResultHistoryStorageStatus() {
  const entries = resultHistoryByMode[taskMode] || [];
  const hasSessionOnly = entries.some(entry => entry.storageStatus === "session");
  const hasPending = entries.some(entry => entry.storageStatus === "pending");
  const hasFallback = entries.some(entry => entry.storageStatus === "localstorage");
  if (hasSessionOnly) {
    resultHistoryStorageStatus.textContent = "部分完整快照未能写入本机存储；当前会话仍可查看，建议立即下载备份。";
    resultHistoryStorageStatus.classList.add("is-warning");
    resultHistoryStorageStatus.parentElement?.classList.add("is-warning");
  } else if (hasPending) {
    resultHistoryStorageStatus.textContent = "正在保存完整检测结果…";
    resultHistoryStorageStatus.classList.remove("is-warning");
    resultHistoryStorageStatus.parentElement?.classList.remove("is-warning");
  } else if (hasFallback) {
    resultHistoryStorageStatus.textContent = "完整结果已保存到本机兼容存储；保留最近 5 次。";
    resultHistoryStorageStatus.classList.remove("is-warning");
    resultHistoryStorageStatus.parentElement?.classList.remove("is-warning");
  } else if (entries.length) {
    resultHistoryStorageStatus.textContent = "完整结果已保存在本机数据库；保留最近 5 次。";
    resultHistoryStorageStatus.classList.remove("is-warning");
    resultHistoryStorageStatus.parentElement?.classList.remove("is-warning");
  } else {
    resultHistoryStorageStatus.textContent = "完整结果保存在本机；每种检测仅保留最近 5 次。";
    resultHistoryStorageStatus.classList.remove("is-warning");
    resultHistoryStorageStatus.parentElement?.classList.remove("is-warning");
  }
}

async function persistResultHistorySnapshot(entry: ResultHistoryEntry): Promise<void> {
  if (!entry.summary) return;
  entry.storageStatus = "pending";
  updateResultHistoryStorageStatus();
  const saved = await putResultHistoryRecord(entry);
  let fallbackSaved = false;
  if (saved) {
    entry.storageStatus = "indexeddb";
    removeResultHistoryFallback(entry);
  } else if (persistResultHistoryFallback(entry)) {
    fallbackSaved = true;
  } else {
    entry.storageStatus = "session";
    if (!resultStorageWarningShown) {
      resultStorageWarningShown = true;
      addToast("本机存储不可用或空间不足。完整结果暂时只保留在当前会话，请下载备份。", "warning");
    }
  }
  if (saved || fallbackSaved) {
    // The active result summary owns the live data. Keep the history payload
    // on disk and release this second in-memory copy on large runs.
    entry.summary = undefined;
  }
  persistResultHistory(entry.mode);
  updateResultHistoryStorageStatus();
  if (!resultHistoryBackdrop.hidden) renderResultHistoryList();
}

function persistSelectedHistory(mode: ResultMode) {
  try {
    const key = resultHistorySelectionPrefix + mode;
    const id = selectedHistoryIdByMode[mode];
    if (id) window.localStorage.setItem(key, id);
    else window.localStorage.removeItem(key);
  } catch { /* session state remains available */ }
}

function selectedHistoryEntry(mode: ResultMode): ResultHistoryEntry | null {
  const selectedID = selectedHistoryIdByMode[mode];
  return selectedID ? resultHistoryByMode[mode].find(item => item.id === selectedID) || null : null;
}

function latestHistoryEntry(mode: ResultMode = taskMode): ResultHistoryEntry | null {
  const entries = resultHistoryByMode[mode] || [];
  if (!entries.length) return null;
  return entries.reduce((latest, entry) => {
    if (entry.savedAt > latest.savedAt) return entry;
    if (entry.savedAt === latest.savedAt && entry.id.localeCompare(latest.id) > 0) return entry;
    return latest;
  });
}

function isShowingHistoryResult(mode: ResultMode = taskMode): boolean {
  const selected = selectedHistoryEntry(mode);
  if (!selected) return false;
  // Viewing the newest snapshot is equivalent to viewing the current completed
  // result, not switching back to an older historical result.
  const latest = latestHistoryEntry(mode);
  return Boolean(latest && selected.id !== latest.id);
}

function resultHistoryModeLabel(mode: ResultMode): string {
  return mode === "cdn" ? "CDN IP 检测" : mode === "proxyip" ? "ProxyIP 检测" : "Mihomo 实测";
}

function resultHistorySummaryTextFor(mode: ResultMode, summary: ResultHistorySummary): string {
  if (mode === "cdn") {
    const item = summary as ScanSummary;
    return `目标 ${item.total.toLocaleString()} · 可用 ${item.alive.toLocaleString()} · 达标 ${item.qualified.toLocaleString()} · 结果 ${item.results.length.toLocaleString()} 条`;
  }
  if (mode === "proxyip") {
    const item = summary as ProxyIPTaskSummary;
    return `候选 ${item.total.toLocaleString()} · 可用 ${item.success.toLocaleString()} · 结果 ${(item.results || []).length.toLocaleString()} 条`;
  }
  const item = summary as MihomoSummary;
  const total = item.candidateTotal !== undefined ? item.candidateTotal : item.total;
  const success = item.candidateSuccess !== undefined ? item.candidateSuccess : item.success;
  return `测活通过 ${success.toLocaleString()} / ${total.toLocaleString()} · 结果 ${item.results.length.toLocaleString()} 个节点`;
}

function resultHistorySummaryText(entry: ResultHistoryEntry): string {
  if (entry.summaryText) return entry.summaryText;
  return entry.summary ? resultHistorySummaryTextFor(entry.mode, entry.summary) : `结果 ${entry.resultCount.toLocaleString()} 条`;
}

function isPremiumRouteHistoryRank(rank: number | null): boolean {
  return rank !== null && rank >= 1000;
}

function calculateResultHistoryPremiumRouteCount(mode: ResultMode, summary: ResultHistorySummary): number {
  if (mode === "cdn") {
    const item = summary as ScanSummary;
    return (item.results || []).filter(result => isPremiumRouteHistoryRank(premiumRouteSortRank(result))).length;
  }
  if (mode === "proxyip") {
    const item = summary as ProxyIPTaskSummary;
    return (item.results || []).filter(result => isPremiumRouteHistoryRank(proxyIPPremiumRouteSortRank(result))).length;
  }
  const item = summary as MihomoSummary;
  if (Number.isFinite(item.premiumRouteMatches)) return Math.max(0, Math.trunc(item.premiumRouteMatches || 0));
  return (item.results || []).filter(result => isPremiumRouteHistoryRank(mihomoPremiumRouteSortRank(result))).length;
}

function resultHistoryPremiumRouteCount(entry: ResultHistoryEntry): number {
  if (Number.isFinite(entry.premiumRouteCount)) return Math.max(0, Math.trunc(entry.premiumRouteCount || 0));
  return entry.summary ? calculateResultHistoryPremiumRouteCount(entry.mode, entry.summary) : 0;
}

function formatResultHistoryDate(timestamp: number): string {
  try {
    return new Date(timestamp).toLocaleString(undefined, { year: "numeric", month: "2-digit", day: "2-digit", hour: "2-digit", minute: "2-digit" });
  } catch { return new Date(timestamp).toLocaleString(); }
}

function captureResultHistoryLibrarySnapshot(mode: ResultMode, includeAllCustomSources = false): ResultHistoryLibrarySnapshot {
  const customSelection = new Set(mode === "cdn" ? selectedCustomSourceIDs : selectedProxyIPCustomSourceIDs);
  const customSourceSnapshot = customInputSources
    .filter(source => includeAllCustomSources || customSelection.has(source.id))
    .map(source => ({ ...source }));
  return {
    version: 1,
    mode,
    ...(mode === "cdn" ? {
      libraryCategory: activeLibraryCategory,
      selectedLibraryIDs: [...selectedLibraryIDs],
      selectedCustomSourceIDs: [...selectedCustomSourceIDs],
      customSources: customSourceSnapshot,
      directIP: byId<HTMLTextAreaElement>("directIP").value,
      manualIPSelected,
    } : mode === "proxyip" ? {
      proxyIPLibraryIDs: [...selectedProxyIPLibraryIDs],
      proxyIPCustomSourceIDs: [...selectedProxyIPCustomSourceIDs],
      customSources: customSourceSnapshot,
      activeProxyIPTag,
      proxyIPUseOptimizedCandidates,
      mihomoUseOptimizedCandidates,
      mihomoUsePreviousProxyIPCandidates,
    } : {
      subscriptionInput: subscriptionInput.value,
      mihomoMode,
      mihomoServerFallbackCandidates: byId<HTMLTextAreaElement>("mihomoServerFallbackCandidates").value,
    }),
  };
}

let liveLibraryStateBeforeHistory: ResultHistoryLibrarySnapshot | null = null;
let viewingHistoricalLibrary = false;
let historyLibraryDisabledStates: Array<{ element: HTMLButtonElement | HTMLInputElement | HTMLTextAreaElement | HTMLSelectElement; disabled: boolean }> = [];

function setHistoryLibraryReadOnly(readOnly: boolean) {
  if (readOnly) {
    const selector = [
      "#libraryPickerTrigger", "#libraryCategoryFilters button", "#librarySearch",
      "#libraryOptionList button", "#libraryOptionList input", "#applyRecommendedPreset",
      "#proxyipLibraryFilters button", "#proxyipLibrarySelectRow select",
      "#proxyipLibraryOptions button", "#proxyipLibraryOptions input",
      "#proxyipCustomPickerTrigger", "#proxyipCustomPickerPanel button", "#proxyipCustomPickerPanel input",
      "#directIP", "#subscriptionInput", "#mihomoServerFallbackCandidates",
    ].join(",");
    historyLibraryDisabledStates = Array.from(document.querySelectorAll<HTMLButtonElement | HTMLInputElement | HTMLTextAreaElement | HTMLSelectElement>(selector))
      .map(element => ({ element, disabled: element.disabled }));
    historyLibraryDisabledStates.forEach(item => { item.element.disabled = true; });
    return;
  }
  historyLibraryDisabledStates.forEach(item => { item.element.disabled = item.disabled; });
  historyLibraryDisabledStates = [];
}

function renderHistoricalLibrarySelection(snapshot: ResultHistoryLibrarySnapshot) {
  if (!liveLibraryStateBeforeHistory) liveLibraryStateBeforeHistory = captureResultHistoryLibrarySnapshot(snapshot.mode, true);
  viewingHistoricalLibrary = true;
  if (snapshot.mode === "cdn") {
    if (snapshot.libraryCategory) activeLibraryCategory = snapshot.libraryCategory;
    selectedLibraryIDs = [...(snapshot.selectedLibraryIDs || [])];
    selectedCustomSourceIDs = [...(snapshot.selectedCustomSourceIDs || [])];
    if (snapshot.customSources) customInputSources = snapshot.customSources.map(source => ({ ...source }));
    if (typeof snapshot.directIP === "string") byId<HTMLTextAreaElement>("directIP").value = snapshot.directIP;
    manualIPSelected = snapshot.manualIPSelected === true;
    renderLibraryCategoryFilters();
    renderCDNLibraryOptions();
    setLibraryPickerSummary();
    updateCustomSourceDescription();
  } else if (snapshot.mode === "proxyip") {
    selectedProxyIPLibraryIDs = [...(snapshot.proxyIPLibraryIDs || [])];
    selectedProxyIPCustomSourceIDs = [...(snapshot.proxyIPCustomSourceIDs || [])];
    if (snapshot.customSources) customInputSources = snapshot.customSources.map(source => ({ ...source }));
    if (snapshot.activeProxyIPTag) activeProxyIPTag = snapshot.activeProxyIPTag;
    if (typeof snapshot.proxyIPUseOptimizedCandidates === "boolean") proxyIPUseOptimizedCandidates = snapshot.proxyIPUseOptimizedCandidates;
    if (typeof snapshot.mihomoUseOptimizedCandidates === "boolean") mihomoUseOptimizedCandidates = snapshot.mihomoUseOptimizedCandidates;
    if (typeof snapshot.mihomoUsePreviousProxyIPCandidates === "boolean") mihomoUsePreviousProxyIPCandidates = snapshot.mihomoUsePreviousProxyIPCandidates;
    renderProxyIPLibraryOptions();
  } else {
    subscriptionInput.value = snapshot.subscriptionInput || "";
    if (snapshot.mihomoMode) mihomoMode = snapshot.mihomoMode;
    byId<HTMLTextAreaElement>("mihomoServerFallbackCandidates").value = snapshot.mihomoServerFallbackCandidates || "";
  }
  if (snapshot.mode === "cdn") {
    sourceDescription.textContent = `历史记录来源快照（只读） · ${sourceDescription.textContent}`;
  } else if (snapshot.mode === "proxyip") {
    byId<HTMLElement>("proxyipLibraryStatus").textContent = `历史记录来源快照（只读） · ${proxyIPSelectionLabel()}`;
  }
  document.body.classList.add("is-viewing-history-library");
  setHistoryLibraryReadOnly(true);
}

function restoreLiveLibrarySelection() {
  if (!viewingHistoricalLibrary || !liveLibraryStateBeforeHistory) return;
  const snapshot = liveLibraryStateBeforeHistory;
  if (snapshot.mode === "cdn") {
    if (snapshot.libraryCategory) activeLibraryCategory = snapshot.libraryCategory;
    selectedLibraryIDs = [...(snapshot.selectedLibraryIDs || [])];
    selectedCustomSourceIDs = [...(snapshot.selectedCustomSourceIDs || [])];
    if (snapshot.customSources) customInputSources = snapshot.customSources.map(source => ({ ...source }));
    if (typeof snapshot.directIP === "string") byId<HTMLTextAreaElement>("directIP").value = snapshot.directIP;
    manualIPSelected = snapshot.manualIPSelected === true;
    renderLibraryCategoryFilters();
    renderCDNLibraryOptions();
    setLibraryPickerSummary();
    updateCustomSourceDescription();
  } else if (snapshot.mode === "proxyip") {
    selectedProxyIPLibraryIDs = [...(snapshot.proxyIPLibraryIDs || [])];
    selectedProxyIPCustomSourceIDs = [...(snapshot.proxyIPCustomSourceIDs || [])];
    if (snapshot.customSources) customInputSources = snapshot.customSources.map(source => ({ ...source }));
    if (snapshot.activeProxyIPTag) activeProxyIPTag = snapshot.activeProxyIPTag;
    if (typeof snapshot.proxyIPUseOptimizedCandidates === "boolean") proxyIPUseOptimizedCandidates = snapshot.proxyIPUseOptimizedCandidates;
    if (typeof snapshot.mihomoUseOptimizedCandidates === "boolean") mihomoUseOptimizedCandidates = snapshot.mihomoUseOptimizedCandidates;
    if (typeof snapshot.mihomoUsePreviousProxyIPCandidates === "boolean") mihomoUsePreviousProxyIPCandidates = snapshot.mihomoUsePreviousProxyIPCandidates;
    renderProxyIPLibraryOptions();
  } else {
    subscriptionInput.value = snapshot.subscriptionInput || "";
    if (snapshot.mihomoMode) mihomoMode = snapshot.mihomoMode;
    byId<HTMLTextAreaElement>("mihomoServerFallbackCandidates").value = snapshot.mihomoServerFallbackCandidates || "";
  }
  setHistoryLibraryReadOnly(false);
  liveLibraryStateBeforeHistory = null;
  viewingHistoricalLibrary = false;
  document.body.classList.remove("is-viewing-history-library");
}

function saveResultHistorySnapshot(mode: ResultMode, data: ResultHistorySummary, legacyLimited = false) {
  const now = Date.now();
  let entryID = currentHistoryRunIdByMode[mode];
  let existing = entryID ? resultHistoryByMode[mode].find(item => item.id === entryID) : undefined;
  // Capture counts and route matches from the full, untruncated result set.
  const premiumRouteCount = calculateResultHistoryPremiumRouteCount(mode, data);
  const snapshot = cloneResultHistorySummary(data);
  const libraryLabel = currentHistoryLibraryLabelByMode[mode] || "来源未记录";
  if (!entryID || !existing) {
    resultHistoryIDCounter++;
    entryID = `${mode}-${now.toString(36)}-${resultHistoryIDCounter.toString(36)}`;
    existing = {
      id: entryID,
      mode,
      savedAt: now,
      libraryLabel,
      librarySnapshot: captureResultHistoryLibrarySnapshot(mode),
      premiumRouteCount,
      resultCount: resultHistoryResultCount(mode, snapshot),
      summaryText: resultHistorySummaryTextFor(mode, snapshot),
      summary: snapshot,
      storageStatus: "pending",
      legacyLimited,
    };
    resultHistoryByMode[mode].unshift(existing);
  } else {
    existing.summary = snapshot;
    existing.libraryLabel = libraryLabel || existing.libraryLabel || "来源未记录";
    existing.librarySnapshot = captureResultHistoryLibrarySnapshot(mode);
    existing.premiumRouteCount = premiumRouteCount;
    existing.resultCount = resultHistoryResultCount(mode, snapshot);
    existing.summaryText = resultHistorySummaryTextFor(mode, snapshot);
    existing.legacyLimited = existing.legacyLimited || legacyLimited;
    existing.storageStatus = "pending";
  }
  currentHistoryRunIdByMode[mode] = entryID;
  const beforeTrim = [...resultHistoryByMode[mode]];
  resultHistoryByMode[mode] = resultHistoryByMode[mode]
    .sort((a, b) => b.savedAt - a.savedAt || b.id.localeCompare(a.id))
    .slice(0, resultHistoryLimit);
  const keptIDs = new Set(resultHistoryByMode[mode].map(item => item.id));
  beforeTrim.forEach(item => {
    if (!keptIDs.has(item.id)) {
      removeResultHistoryFallback(item);
      void deleteResultHistoryRecord(item.id);
    }
  });
  // A fresh result becomes the active view. Keep exactly the newest five
  // records; the potentially large payload lives in IndexedDB, not localStorage.
  selectedHistoryIdByMode[mode] = null;
  persistSelectedHistory(mode);
  persistResultHistory(mode);
  void persistResultHistorySnapshot(existing);
  syncResultHistoryControls();
  updateResultHistoryStorageStatus();
}

function syncResultHistoryControls() {
  const entries = resultHistoryByMode[taskMode] || [];
  resultHistoryButton.hidden = entries.length === 0;
  resultHistoryButton.disabled = running;
  resultHistoryButton.title = `历史检测结果（${entries.length}）`;
  resultHistoryButton.setAttribute("aria-label", resultHistoryButton.title);
  resultHistoryButton.setAttribute("aria-expanded", String(!resultHistoryBackdrop.hidden));
  const showingHistory = !running && isShowingHistoryResult(taskMode);
  runState.classList.toggle("history", showingHistory);
}

type ResultHistoryLibraryGroup = { category: string; names: string[] };

function parseResultHistoryLibrarySource(label: string): { category: string; name: string } {
  const value = label.trim();
  // Manual IP lists have appeared with both hyphen and middle-dot separators
  // in older saved snapshots. Normalize them into one stable display group.
  const manualMatch = value.match(/^自定义\s*[-–—]\s*手动(?:\s*IP)?\s*(?:[-–—·]\s*)(.+)$/i);
  if (manualMatch) return { category: "自定义-手动 IP", name: manualMatch[1].trim() };

  const customMatch = value.match(/^自定义\s*[-–—]\s*(订阅链接|链接|文件)\s*[-–—·]\s*(.+)$/i);
  if (customMatch) {
    const category = customMatch[1] === "订阅链接" || customMatch[1] === "链接" ? "链接" : "文件";
    return { category, name: customMatch[2].trim() };
  }

  const genericMatch = value.match(/^(.+?)\s*[-–—]\s*(.+)$/);
  if (genericMatch) return { category: genericMatch[1].trim(), name: genericMatch[2].trim() };
  // Keep standalone source descriptions (for example an original Mihomo
  // subscription) as plain text instead of inventing a category for them.
  return { category: "", name: value };
}

function resultHistoryLibraryGroups(label?: string): ResultHistoryLibraryGroup[] {
  const value = (label || "未记录（旧历史）").trim();
  if (!value || value === "来源未记录" || value === "未记录（旧历史）") return [];
  const grouped = new Map<string, string[]>();
  for (const part of value.split("、").map(item => item.trim()).filter(Boolean)) {
    const parsed = parseResultHistoryLibrarySource(part);
    const names = grouped.get(parsed.category) || [];
    if (!names.includes(parsed.name)) names.push(parsed.name);
    grouped.set(parsed.category, names);
  }
  const priority: Record<string, number> = { "自定义-手动 IP": 0, "链接": 1, "文件": 2 };
  return Array.from(grouped, ([category, names]) => ({ category, names }))
    .sort((a, b) => (priority[a.category] ?? 10) - (priority[b.category] ?? 10));
}

function resultHistoryLibraryDisplayText(label?: string): string {
  const groups = resultHistoryLibraryGroups(label);
  if (!groups.length) return label || "未记录（旧历史）";
  return groups.map(group => group.category
    ? `${group.category} [${group.names.join("、")}]`
    : group.names.join("、")).join(" | ");
}

function appendResultHistoryLibraryMarkup(container: HTMLElement, label?: string): void {
  const groups = resultHistoryLibraryGroups(label);
  if (groups.length === 1 && !groups[0].category) {
    const value = document.createElement("span");
    value.className = "result-history-item-source-value";
    value.textContent = groups[0].names.join("、");
    container.appendChild(value);
    return;
  }
  if (!groups.length) {
    const value = document.createElement("span");
    value.className = "result-history-item-source-value";
    value.textContent = label || "未记录（旧历史）";
    container.appendChild(value);
    return;
  }

  groups.forEach((group, index) => {
    if (index > 0) {
      const separator = document.createElement("span");
      separator.className = "result-history-source-separator";
      separator.textContent = "|";
      container.appendChild(separator);
    }
    const groupElement = document.createElement("span");
    groupElement.className = "result-history-source-group";
    if (group.category) {
      const category = document.createElement("span");
      category.className = "result-history-source-category";
      category.textContent = group.category;
      groupElement.appendChild(category);
    }
    const names = document.createElement("span");
    names.className = "result-history-source-names";
    const opening = document.createElement("span");
    opening.className = "result-history-source-bracket";
    opening.textContent = "[";
    names.appendChild(opening);
    group.names.forEach(name => {
      const chip = document.createElement("span");
      chip.className = "result-history-source-name";
      chip.textContent = name;
      chip.title = name;
      names.appendChild(chip);
    });
    const closing = document.createElement("span");
    closing.className = "result-history-source-bracket";
    closing.textContent = "]";
    names.appendChild(closing);
    groupElement.appendChild(names);
    container.appendChild(groupElement);
  });
}

function renderResultHistoryList() {
  clearChildren(resultHistoryList);
  const entries = [...(resultHistoryByMode[taskMode] || [])].sort((a, b) => b.savedAt - a.savedAt || b.id.localeCompare(a.id));
  const modeTitle = resultHistoryModeLabel(taskMode);
  const latestID = entries[0]?.id || "";
  resultHistoryHint.textContent = `${modeTitle} · 最近 ${resultHistoryLimit} 次完整检测`;
  updateResultHistoryStorageStatus();
  if (!entries.length) {
    const empty = document.createElement("p");
    empty.className = "result-history-empty";
    empty.textContent = "当前检测页还没有历史记录。";
    resultHistoryList.appendChild(empty);
    return;
  }
  for (const entry of entries) {
    const button = document.createElement("button");
    button.type = "button";
    button.className = "result-history-item";
    const current = selectedHistoryIdByMode[taskMode] === entry.id;
    const latest = entry.id === latestID;
    button.classList.toggle("is-current", current);
    button.classList.toggle("is-latest", latest);
    const title = document.createElement("span");
    title.className = "result-history-item-title";
    title.textContent = modeTitle;
    if (latest) {
      const tag = document.createElement("span");
      tag.className = "result-history-current-tag is-latest-tag";
      tag.textContent = "最新";
      title.appendChild(tag);
    }
    if (current) {
      const tag = document.createElement("span");
      tag.className = "result-history-current-tag";
      tag.textContent = "当前查看";
      title.appendChild(tag);
    }
    const time = document.createElement("span");
    time.className = "result-history-item-time";
    time.textContent = formatResultHistoryDate(entry.savedAt);
    const source = document.createElement("span");
    source.className = "result-history-item-source";
    const sourcePrefix = document.createElement("span");
    sourcePrefix.className = "result-history-item-source-prefix";
    sourcePrefix.textContent = "IP 库：";
    source.appendChild(sourcePrefix);
    appendResultHistoryLibraryMarkup(source, entry.libraryLabel);
    const libraryDisplayText = resultHistoryLibraryDisplayText(entry.libraryLabel);
    const summary = document.createElement("span");
    summary.className = "result-history-item-summary";
    summary.textContent = `${resultHistorySummaryText(entry)} · 精品线路命中 ${resultHistoryPremiumRouteCount(entry).toLocaleString()}`;
    const storage = document.createElement("span");
    storage.className = "result-history-item-storage";
    if (entry.storageStatus === "session") {
      storage.textContent = "仅当前会话";
      storage.classList.add("is-warning");
    } else if (entry.storageStatus === "localstorage") {
      storage.textContent = "兼容存储";
      storage.classList.add("is-fallback");
    } else if (entry.storageStatus === "indexeddb") {
      storage.textContent = "本机数据库";
      storage.classList.add("is-persistent");
    } else {
      storage.textContent = "正在保存";
      storage.classList.add("is-saving");
    }
    const legacyNote = document.createElement("span");
    legacyNote.className = "result-history-item-legacy-warning";
    legacyNote.hidden = !entry.legacyLimited;
    legacyNote.textContent = "旧版最多保存 400 条，此记录可能不完整";
    button.append(title, time, source, summary);
    if (entry.storageStatus !== "indexeddb") button.append(storage);
    button.append(legacyNote);
    const legacyAria = entry.legacyLimited ? "，注意：旧版最多保存 400 条，此记录可能不完整" : "";
    button.setAttribute("aria-label", `${modeTitle}，${latest ? "最新记录，" : ""}${formatResultHistoryDate(entry.savedAt)}，IP 库：${libraryDisplayText}，${resultHistorySummaryText(entry)}，精品线路命中 ${resultHistoryPremiumRouteCount(entry)}${legacyAria}`);
    button.setAttribute("aria-pressed", String(current));
    button.addEventListener("click", () => { void showResultHistoryEntry(entry, button); });
    const listItem = document.createElement("div");
    listItem.setAttribute("role", "listitem");
    listItem.appendChild(button);
    resultHistoryList.appendChild(listItem);
  }
}

function openResultHistory() {
  if (running || !resultHistoryByMode[taskMode].length) return;
  renderResultHistoryList();
  resultHistoryBackdrop.hidden = false;
  resultHistoryButton.setAttribute("aria-expanded", "true");
  updateResultHistoryStorageStatus();
  resultHistoryCloseButton.focus();
}

function closeResultHistory(restoreFocus = true) {
  if (resultHistoryBackdrop.hidden) return;
  resultHistoryBackdrop.hidden = true;
  resultHistoryButton.setAttribute("aria-expanded", "false");
  if (restoreFocus && !resultHistoryButton.hidden) resultHistoryButton.focus();
}

function clearResultHistoryFilters(mode: ResultMode) {
  selectedCountryFilters.delete(mode);
  if (mode === "cdn") Object.values(selectedCDNFacetFilters).forEach(values => values.clear());
  else if (mode === "proxyip") Object.values(selectedProxyIPFacetFilters).forEach(values => values.clear());
  else {
    Object.values(selectedMihomoFacetFilters).forEach(values => values.clear());
    Object.values(selectedMihomoUnlockFilters).forEach(values => values.clear());
  }
}

async function loadResultHistorySummary(entry: ResultHistoryEntry): Promise<ResultHistorySummary | null> {
  if (entry.summary) return entry.summary;
  const indexed = await getResultHistoryRecord(entry.id);
  if (indexed && isValidResultHistorySummary(entry.mode, indexed)) {
    entry.summary = indexed;
    entry.storageStatus = "indexeddb";
    return indexed;
  }
  const fallback = readResultHistoryFallback(entry) || readLegacyResultHistorySummary(entry);
  if (fallback) {
    entry.summary = fallback;
    entry.storageStatus = "localstorage";
    return fallback;
  }
  entry.storageStatus = "session";
  updateResultHistoryStorageStatus();
  return null;
}

async function showResultHistoryEntry(entry: ResultHistoryEntry, button?: HTMLButtonElement) {
  if (running || entry.mode !== taskMode) return;
  let loadFailed = false;
  if (button) {
    button.disabled = true;
    button.classList.add("is-loading");
  }
  resultHistoryHint.textContent = "正在读取完整检测结果…";
  try {
    const summary = await loadResultHistorySummary(entry);
    if (!summary) {
      loadFailed = true;
      resultHistoryHint.textContent = "无法读取这条完整记录。可能是浏览器清理了本机数据，或旧版存储已达到容量上限。";
      updateResultHistoryStorageStatus();
      addToast("历史完整结果读取失败；当前记录未能从本机存储恢复。", "warning");
      return;
    }
    const snapshot = cloneResultHistorySummary(summary);
    restoreLiveLibrarySelection();
    entry.librarySnapshot = entry.librarySnapshot
      || await getResultHistoryLibrarySnapshot(entry.id, entry.mode)
      || readResultHistoryLibrarySnapshotFallback(entry);
    if (entry.librarySnapshot) renderHistoricalLibrarySelection(entry.librarySnapshot);
    else addToast("这条历史记录没有保存 IP 库选择快照，当前 IP 库保持不变。", "warning");
    if (entry.storageStatus === "indexeddb" || entry.storageStatus === "localstorage") entry.summary = undefined;
    selectedHistoryIdByMode[entry.mode] = entry.id;
    persistSelectedHistory(entry.mode);
    clearResultHistoryFilters(entry.mode);
    resultFilter.value = "all";
    resultSort = null;
    resultSortSelect.value = "none";
    selectedResultKeys.clear();
    selectionAnchorKey = "";
    mobileSelectionMode = false;
    activeResultScanMode = null;
    activeRunHadPreviousResults = false;
    lastRunPreservedPreviousResults = false;
    lastRunEndedWithoutSummary = false;
    // Historical snapshots stay immutable; a later scan creates its own entry.
    currentHistoryRunIdByMode[entry.mode] = null;
    if (entry.mode === "cdn") {
      lastSummary = snapshot as ScanSummary;
      lastCompletedCDNSummary = lastSummary;
      setResultMode("cdn", true);
      renderSummary(lastSummary);
    } else if (entry.mode === "proxyip") {
      lastProxyIPSummary = snapshot as ProxyIPTaskSummary;
      setResultMode("proxyip", true);
      renderProxyIPSummary(lastProxyIPSummary);
    } else {
      lastMihomoSummary = snapshot as MihomoSummary;
      setResultMode("mihomo", true);
      renderMihomoSummary(lastMihomoSummary);
    }
    updateSortHeaders();
    updateSelectionUI();
    // setRunning derives the status from the selected entry: the newest entry
    // is shown as a normal completed result, while older entries are historical.
    setRunning(false);
    closeResultHistory(false);
    syncResultHistoryControls();
    updateResultActions();
  } finally {
    if (button) {
      button.disabled = false;
      button.classList.remove("is-loading");
    }
    if (!resultHistoryBackdrop.hidden && !loadFailed) {
      resultHistoryHint.textContent = `${resultHistoryModeLabel(taskMode)} · 最近 ${resultHistoryLimit} 次完整检测`;
      updateResultHistoryStorageStatus();
    }
  }
}

resultHistoryButton.addEventListener("click", openResultHistory);
resultHistoryCloseButton.addEventListener("click", () => closeResultHistory());
resultHistoryBackdrop.addEventListener("click", event => {
  if (event.target === resultHistoryBackdrop) closeResultHistory();
});
document.addEventListener("keydown", event => {
  if (event.key === "Escape" && !resultHistoryBackdrop.hidden) {
    event.preventDefault();
    closeResultHistory();
  }
});

async function restoreCachedSummaries() {
  const modes: ResultMode[] = ["cdn", "proxyip", "mihomo"];
  const indexedDBAvailable = Boolean(await openResultDatabase());

  // Migrate v1 inline snapshots (which may already contain the old 400-row
  // truncation) into IndexedDB without applying any further truncation.
  for (const mode of modes) {
    if (!resultHistoryByMode[mode].length && indexedDBAvailable) {
      const storedRecords = await listResultHistoryRecords(mode);
      resultHistoryByMode[mode] = storedRecords.map(record => ({
        id: record.id,
        mode,
        savedAt: record.savedAt,
        libraryLabel: record.libraryLabel,
        librarySnapshot: record.librarySnapshot,
        premiumRouteCount: record.premiumRouteCount,
        resultCount: record.resultCount,
        summaryText: record.summaryText,
        storageStatus: "indexeddb",
        legacyLimited: record.legacyLimited === true,
      }));
      if (resultHistoryByMode[mode].length) persistResultHistory(mode);
    }
    const entries = resultHistoryByMode[mode];
    const preferredID = (selectedHistoryEntry(mode) || latestHistoryEntry(mode))?.id || "";
    let migratedLegacy = false;
    let migrationComplete = true;
    for (const entry of entries) {
      if (entry.summary) {
        const saved = indexedDBAvailable && await putResultHistoryRecord(entry);
        if (saved) {
          entry.storageStatus = "indexeddb";
          removeResultHistoryFallback(entry);
          if (entry.id !== preferredID) entry.summary = undefined;
        } else if (persistResultHistoryFallback(entry)) {
          if (entry.id !== preferredID) entry.summary = undefined;
        } else {
          entry.storageStatus = "session";
          migrationComplete = false;
        }
        migratedLegacy = true;
      } else {
        const fallback = readResultHistoryFallback(entry);
        if (fallback) {
          entry.summary = fallback;
          entry.storageStatus = "localstorage";
        }
      }
    }
    if (migratedLegacy) {
      persistResultHistory(mode);
      if (migrationComplete) {
        try { window.localStorage.removeItem(legacyResultHistoryStoragePrefix + mode); } catch { /* old storage may be unavailable */ }
      }
    }
    const keepIDs = new Set(entries.map(entry => entry.id));
    await pruneStoredResultHistory(mode, keepIDs);
  }

  const loadPreferredHistory = async (mode: ResultMode): Promise<ResultHistorySummary | null> => {
    let entry = selectedHistoryEntry(mode) || latestHistoryEntry(mode);
    if (!entry) return null;
    let summary = await loadResultHistorySummary(entry);
    if (!summary && selectedHistoryEntry(mode)) {
      // A stale selection should not block loading the latest valid snapshot.
      selectedHistoryIdByMode[mode] = null;
      persistSelectedHistory(mode);
      entry = latestHistoryEntry(mode);
      if (entry) summary = await loadResultHistorySummary(entry);
    }
    return summary;
  };

  lastSummary = await loadPreferredHistory("cdn") as ScanSummary | null;
  if (!lastSummary) {
    lastSummary = readCachedCDNSummary();
    if (lastSummary) saveResultHistorySnapshot("cdn", lastSummary, lastSummary.results.length >= 400);
  }
  const compactCachedSummary = readCachedCDNCandidateSummary();
  lastCompletedCDNSummary = lastSummary?.results?.length ? lastSummary : compactCachedSummary;
  if (lastSummary?.results?.length && !compactCachedSummary) saveCachedCDNCandidates(lastSummary);

  lastProxyIPSummary = await loadPreferredHistory("proxyip") as ProxyIPTaskSummary | null;
  if (!lastProxyIPSummary) {
    try {
      const raw = window.localStorage.getItem(cachedSummaryPrefix + "proxyip");
      lastProxyIPSummary = raw ? JSON.parse(raw) as ProxyIPTaskSummary : null;
      if (lastProxyIPSummary) saveResultHistorySnapshot("proxyip", lastProxyIPSummary, (lastProxyIPSummary.results || []).length >= 400);
    } catch { lastProxyIPSummary = null; }
  }

  lastMihomoSummary = await loadPreferredHistory("mihomo") as MihomoSummary | null;
  if (!lastMihomoSummary) {
    try {
      const raw = window.localStorage.getItem(cachedSummaryPrefix + "mihomo");
      lastMihomoSummary = raw ? JSON.parse(raw) as MihomoSummary : null;
      if (lastMihomoSummary) saveResultHistorySnapshot("mihomo", lastMihomoSummary, lastMihomoSummary.results.length >= 400);
    } catch { lastMihomoSummary = null; }
  }

  // Load the selected record if one was explicitly chosen; otherwise the
  // latest snapshot is the normal current result. Only this one payload per
  // mode is kept in memory at startup; older history items load on demand.
  const selectedCDNHistory = selectedHistoryEntry("cdn") || latestHistoryEntry("cdn");
  const selectedProxyHistory = selectedHistoryEntry("proxyip") || latestHistoryEntry("proxyip");
  const selectedMihomoHistory = selectedHistoryEntry("mihomo") || latestHistoryEntry("mihomo");
  if (selectedCDNHistory && lastSummary) selectedCDNHistory.summary = lastSummary;
  if (selectedProxyHistory && lastProxyIPSummary) selectedProxyHistory.summary = lastProxyIPSummary;
  if (selectedMihomoHistory && lastMihomoSummary) selectedMihomoHistory.summary = lastMihomoSummary;

  if (!selectedHistoryEntry("cdn")) selectedHistoryIdByMode.cdn = null;
  if (!selectedHistoryEntry("proxyip")) selectedHistoryIdByMode.proxyip = null;
  if (!selectedHistoryEntry("mihomo")) selectedHistoryIdByMode.mihomo = null;
  persistSelectedHistory("cdn");
  persistSelectedHistory("proxyip");
  persistSelectedHistory("mihomo");
  currentHistoryRunIdByMode.cdn = null;
  currentHistoryRunIdByMode.proxyip = null;
  currentHistoryRunIdByMode.mihomo = null;
  if (taskMode === "cdn" && lastSummary) renderSummary(lastSummary);
  else if (taskMode === "proxyip" && lastProxyIPSummary) renderProxyIPSummary(lastProxyIPSummary);
  else if (taskMode === "mihomo" && lastMihomoSummary) renderMihomoSummary(lastMihomoSummary);
  setRunning(false);
  syncResultHistoryControls();
  updateResultHistoryStorageStatus();
  // A compact candidate cache remains a fallback for candidate reuse only;
  // restored result history and all exports use the complete IndexedDB payload.
  updateResultActions();
}

setTaskMode("cdn");
updateModeToolbar();
updateResultActions();
updateSortHeaders();
applyDefaults(fallbackOptions);
setResultSkeleton(true, "idle");
byId<HTMLSelectElement>("workerAPIChoice").value = "wasmer";
setValue("workerEndpoint", "");
syncWorkerEndpointVisibility();
void (async () => {
  // Restore saved source IDs only after the catalogue is loaded. Running both
  // in parallel can make a built-in CIDR ID look like an unknown custom file.
  await loadLibraries();
  await loadAppSettings();
  persistLibraryPickerState();
  // Apply source-specific recommendations after saved settings and the source
  // catalog are both ready; fields marked as manually edited remain untouched.
  if (selectedLibraryIDs.length) applyLibraryAutoDefaults(selectedLibraryIDs);
  if (subscriptionInput.value.trim() && subscriptionParsedInput !== subscriptionInput.value.trim()) await parseSubscriptionInput(false);
  renderProxyIPLibraryOptions();
  await restoreCachedSummaries();
  await saveAppSettings();
})();
