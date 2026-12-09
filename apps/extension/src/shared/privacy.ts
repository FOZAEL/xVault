// SPDX-License-Identifier: AGPL-3.0-only
import { useEffect } from "react";

/**
 * Privacy screen: blur the page when the window loses focus or is hidden, and
 * keep it blurred until the person deliberately uses the page again (moves the
 * mouse over it, clicks, scrolls or types). Getting focus back is not enough:
 * screen-capture tools hand focus back to the browser before they freeze the
 * screen, which would otherwise unblur the vault just in time for the capture.
 * Best effort only: the operating system takes screenshots, not the browser.
 */
export function usePrivacyScreen(enabled = true) {
  useEffect(() => {
    if (!enabled) return;
    const root = document.documentElement;
    const hide = () => root.classList.add("xv-privacy");
    const onBlur = () => hide();
    const onVisibility = () => document.visibilityState === "hidden" && hide();
    const reveal = (e: Event) => {
      if (!e.isTrusted || !root.classList.contains("xv-privacy")) return;
      if (document.visibilityState !== "visible" || !document.hasFocus()) return;
      root.classList.remove("xv-privacy");
    };
    if (document.visibilityState === "hidden" || !document.hasFocus()) hide();
    window.addEventListener("blur", onBlur);
    document.addEventListener("visibilitychange", onVisibility);
    const opts = { capture: true, passive: true } as const;
    for (const ev of ["pointermove", "pointerdown", "keydown", "wheel", "touchstart"]) window.addEventListener(ev, reveal, opts);
    return () => {
      window.removeEventListener("blur", onBlur);
      document.removeEventListener("visibilitychange", onVisibility);
      for (const ev of ["pointermove", "pointerdown", "keydown", "wheel", "touchstart"]) window.removeEventListener(ev, reveal, opts);
      root.classList.remove("xv-privacy");
    };
  }, [enabled]);
}
