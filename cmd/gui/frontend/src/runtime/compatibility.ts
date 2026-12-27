/** Runtime feature detection and platform classification. Keep fallbacks compatible with Chrome 64 WebView. */
export function supportsFlexGap(): boolean {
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

export function applyCompatibilityClasses(): void {
  if (!supportsFlexGap()) document.documentElement.classList.add("no-flex-gap");
}

export interface RuntimeInfo {
  isTouchMac: boolean;
  isIOSRuntime: boolean;
  isMobileRuntime: boolean;
  isWindowsDesktop: boolean;
}

export function detectRuntime(): RuntimeInfo {
  const isTouchMac = navigator.platform === "MacIntel" && navigator.maxTouchPoints > 1;
  const isIOSRuntime = /iPhone|iPad|iPod/i.test(navigator.userAgent) || isTouchMac;
  const isMobileRuntime = /Android/i.test(navigator.userAgent) || isIOSRuntime;
  const isWindowsDesktop = /Windows NT/i.test(navigator.userAgent) && !isMobileRuntime;
  document.documentElement.classList.toggle("is-mobile", isMobileRuntime);
  document.documentElement.classList.toggle("is-ios", isIOSRuntime);
  document.documentElement.classList.toggle("is-desktop", !isMobileRuntime);
  return { isTouchMac, isIOSRuntime, isMobileRuntime, isWindowsDesktop };
}
