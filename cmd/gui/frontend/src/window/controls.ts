import { Window } from "@wailsio/runtime";

export function setupWindowControls(isMobileRuntime: boolean, isWindowsDesktop: boolean): void {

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
