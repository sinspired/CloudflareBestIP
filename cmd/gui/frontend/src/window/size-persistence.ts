import { Window } from "@wailsio/runtime";

const WINDOW_SIZE_ENABLED_KEY = "cfbestip.remember-window-size.v1";
const WINDOW_SIZE_STORAGE_KEY = "cfbestip.window-size.v1";

export function setupWindowSizePersistence(isMobileRuntime: boolean): void {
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
