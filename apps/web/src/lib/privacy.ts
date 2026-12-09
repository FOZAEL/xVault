// SPDX-License-Identifier: AGPL-3.0-only
import { useEffect } from "react";

/** Blur the page while the window is not focused or is hidden. */
export function usePrivacyScreen(enabled = true) {
  useEffect(() => {
    if (!enabled) return;
    const root = document.documentElement;
    const update = () => root.classList.toggle("xv-privacy", document.visibilityState === "hidden" || !document.hasFocus());
    update();
    window.addEventListener("blur", update);
    window.addEventListener("focus", update);
    document.addEventListener("visibilitychange", update);
    return () => {
      window.removeEventListener("blur", update);
      window.removeEventListener("focus", update);
      document.removeEventListener("visibilitychange", update);
      root.classList.remove("xv-privacy");
    };
  }, [enabled]);
}
