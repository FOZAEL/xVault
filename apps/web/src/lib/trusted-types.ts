// SPDX-License-Identifier: AGPL-3.0-only
//
// Trusted Types: the CSP header (nginx.conf) makes the browser refuse every
// string that would become HTML or script (innerHTML, eval-like sinks, script
// and worker URLs) unless it passes this policy. The only thing xVault needs
// is loading its own worker scripts, so that is all the policy allows. Any
// injected markup or foreign script URL throws instead of running.
type TT = { createPolicy: (name: string, rules: { createScriptURL?: (s: string) => string }) => unknown };

const tt = (globalThis as unknown as { trustedTypes?: TT }).trustedTypes;
if (tt) {
  tt.createPolicy("default", {
    createScriptURL(url: string) {
      const u = new URL(url, location.href);
      if (u.origin !== location.origin) throw new TypeError(`Blocked script URL from another origin: ${u.origin}`);
      return u.href;
    },
  });
}
