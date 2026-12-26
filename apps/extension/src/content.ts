// SPDX-License-Identifier: AGPL-3.0-only
//
// Content script. It never sees the vault: it finds login fields, shows a small
// xVault button next to them, and opens an extension-owned iframe (frame.html)
// for the menu and the save prompt. Credentials reach this script only when the
// user picks a login, and only for the page's own site (checked in background).
import type { ContentCommand, ContentRequest } from "./shared/messages";

(() => {
  if ((window as unknown as { __xvault?: boolean }).__xvault) return;
  (window as unknown as { __xvault?: boolean }).__xvault = true;

  const isTop = window === window.top;
  const pageId = crypto.randomUUID(); // one per page load, so the background can tell a new page from the same one
  const send = (m: ContentRequest) => chrome.runtime.sendMessage(m).catch(() => {});

  // --- field detection ---------------------------------------------------------

  function visible(el: HTMLElement): boolean {
    if (!el.isConnected) return false;
    const r = el.getBoundingClientRect();
    if (r.width < 8 || r.height < 8) return false;
    const s = getComputedStyle(el);
    return s.visibility !== "hidden" && s.display !== "none" && Number(s.opacity) > 0.1;
  }

  const textLike = (el: Element): el is HTMLInputElement =>
    el instanceof HTMLInputElement && ["text", "email", "tel", ""].includes(el.type) && !el.disabled && !el.readOnly;

  /** The open modal dialog on top, if any. Fields behind it are covered and must not be filled. */
  function activeModal(): Element | null {
    const dialogs = [...document.querySelectorAll("dialog[open], [role=dialog], [role=alertdialog], [aria-modal=true]")]
      .filter((d) => d instanceof HTMLElement && visible(d) && d.querySelector("input"));
    return dialogs[dialogs.length - 1] ?? null;
  }

  /** Not covered by something else: the element under its centre is the field (or part of it). */
  function topmost(el: HTMLElement): boolean {
    const r = el.getBoundingClientRect();
    const x = r.left + Math.min(r.width / 2, 40), y = r.top + r.height / 2;
    if (x < 0 || y < 0 || x > innerWidth || y > innerHeight) return true; // off screen: cannot tell
    const root = el.getRootNode() as Document | ShadowRoot;
    const hit = (root.elementFromPoint ? root.elementFromPoint(x, y) : document.elementFromPoint(x, y)) as Element | null;
    if (!hit) return true;
    if (hit === el || el.contains(hit)) return true;
    if (hit instanceof HTMLLabelElement && hit.control === el) return true;
    // Decorations drawn over the field inside the same small wrapper (floating labels, icons).
    const wrap = el.parentElement?.parentElement;
    return !!wrap && wrap.contains(hit) && !hit.querySelector?.("input") && wrap.getBoundingClientRect().height < r.height * 3;
  }

  /** A field the user can see and type into right now. */
  function usable(el: HTMLInputElement): boolean {
    if (el.disabled || el.readOnly || !visible(el)) return false;
    const modal = activeModal();
    if (modal && !modal.contains(el)) return false;
    return topmost(el);
  }

  function scopeFor(hint?: Element | null): ParentNode {
    return activeModal() ?? (hint instanceof HTMLInputElement ? hint.form : null) ?? document;
  }

  function passwordFields(root: ParentNode = scopeFor()): HTMLInputElement[] {
    return [...root.querySelectorAll<HTMLInputElement>("input[type=password]")].filter(usable);
  }

  function isOtp(el: HTMLInputElement) {
    const k = `${el.autocomplete} ${el.name} ${el.id} ${el.placeholder}`.toLowerCase();
    return el.autocomplete === "one-time-code" || /\b(otp|totp|2fa|mfa|one.?time|verification|auth.?code)\b/.test(k);
  }

  function usernameFor(pw: HTMLInputElement | null): HTMLInputElement | null {
    const scope: ParentNode = pw?.form ?? scopeFor(pw);
    const inputs = [...scope.querySelectorAll("input")].filter((i) => textLike(i) && !isOtp(i) && !isSearch(i) && usable(i));
    const byHint = inputs.find((i) => /username|email/.test(i.autocomplete) || /user|login|email|account/i.test(`${i.name} ${i.id}`));
    if (byHint) return byHint;
    if (!pw) return inputs[0] ?? null;
    // Closest text input before the password field in document order.
    let best: HTMLInputElement | null = null;
    for (const i of inputs) if (i.compareDocumentPosition(pw) & Node.DOCUMENT_POSITION_FOLLOWING) best = i;
    return best;
  }

  const isSearch = (el: HTMLInputElement) => el.type === "search" || el.getAttribute("role") === "combobox" || /search|query|\bq\b/i.test(`${el.name} ${el.id} ${el.placeholder}`);

  /** Username-first step (email or username only, password on the next screen). */
  function usernameFirstField(): HTMLInputElement | null {
    return usernameCandidates()[0] ?? null;
  }

  function usernameCandidates(): HTMLInputElement[] {
    return [...scopeFor().querySelectorAll("input")].filter((i): i is HTMLInputElement => textLike(i) && !isOtp(i) && !isSearch(i) && usable(i) &&
      (/username|email|webauthn/.test(i.autocomplete) || /^(user(name)?|login|email|identifier|session\[username_or_email\])$/i.test(i.name || i.id)));
  }

  // --- is this really a sign-in page? --------------------------------------------
  // The panel opens by itself, so it needs more than "there is an input": profile,
  // settings, newsletter and sign-up forms have email and password fields too.

  const SIGN_IN_TEXT = /(^|[^a-z])(log|sign)[-_ ]?(in|on)([^a-z]|$)/i;
  const SIGN_IN_ID = /login|logon|sign[-_]?in|signon/i;
  const OTHER_PAGE = /(^|\/)(settings?|preferences|profile|sign[-_]?up|register|registration|join)(\/|$)/i;

  function signInUrl(): boolean {
    return SIGN_IN_TEXT.test(location.pathname + location.hash) || /(^|\/)(auth|sso|oauth2?)(\/|$)/i.test(location.pathname) ||
      /^(login|signin|auth|sso|accounts?|id)\./i.test(location.hostname);
  }

  /** The page offers to sign out, so the user is already signed in. */
  function signedIn(): boolean {
    for (const el of document.querySelectorAll<HTMLElement>("a, button, [role=menuitem], [role=button], form[action]")) {
      const to = el instanceof HTMLAnchorElement ? el.href : el.getAttribute("action");
      if (to && /(\/(log|sign)[-_]?(out|off)(\.\w+)?\/?|[?&]\w+=(logout|signout))([?&#]|$)/i.test(to)) return true;
      const text = el instanceof HTMLFormElement ? "" : (el.textContent ?? "");
      if (text.length < 40 && /^\s*(log|sign)[ -]?(out|off)\s*$/i.test(text)) return true;
    }
    return false;
  }

  const textFields = (root: ParentNode) => [...root.querySelectorAll("input")].filter((i) => textLike(i) && !isOtp(i) && !isSearch(i) && usable(i)).length;

  function isSignInPassword(pw: HTMLInputElement): boolean {
    if (isNewPassword(pw)) return false;
    const group = pw.form ?? scopeFor(pw);
    // Two password fields: a sign-up or change-password form. Many text fields: some other form.
    return passwordFields(group).length === 1 && (textFields(group) <= 3 || signInUrl());
  }

  /** The username step of a sign-in, not just any email field. */
  function isSignInStep(el: HTMLInputElement): boolean {
    if (OTHER_PAGE.test(location.pathname)) return false;
    const group = el.form ?? activeModal();
    if (group && textFields(group) > 2) return false;
    if (/username|webauthn/.test(el.autocomplete) || signInUrl()) return true;
    if (!group) return false;
    if (SIGN_IN_ID.test(`${group.id} ${group.getAttribute("name") ?? ""} ${group.getAttribute("action") ?? ""}`)) return true;
    return [...group.querySelectorAll("button, input[type=submit], h1, h2, h3")].some((b) => SIGN_IN_TEXT.test(b instanceof HTMLInputElement ? b.value : (b.textContent ?? "").slice(0, 80)));
  }

  function isSignInPage(): boolean {
    if (OTHER_PAGE.test(location.pathname)) return false;
    const pws = passwordFields();
    const found = pws.length ? pws.some(isSignInPassword) : usernameCandidates().some(isSignInStep);
    return found && !signedIn();
  }

  /** A field xVault should decorate: a password field, or the username field of a login form. */
  function isLoginField(el: EventTarget | null): el is HTMLInputElement {
    if (!(el instanceof HTMLInputElement) || !usable(el)) return false;
    if (el.type === "password") return !isNewPassword(el);
    if (!textLike(el) || isOtp(el) || isSearch(el)) return false;
    const pw = passwordFields(el.form ?? scopeFor(el))[0] ?? null;
    if (pw) return usernameFor(pw) === el;
    // Username-first flows (email page, then password page).
    return usernameCandidates().includes(el) && isSignInStep(el);
  }

  const isNewPassword = (el: HTMLInputElement) => el.autocomplete === "new-password";

  // --- UI host (closed shadow root, so the page cannot read or restyle it) -------

  const host = document.createElement("xvault-ui");
  host.style.cssText = "all:initial;position:absolute;top:0;left:0;width:0;height:0;z-index:2147483647;";
  const shadow = host.attachShadow({ mode: "closed" });
  const style = document.createElement("style");
  style.textContent = `
    .btn{position:absolute;width:22px;height:22px;border:0;border-radius:6px;padding:0;cursor:pointer;
      background:#0f172a url("${chrome.runtime.getURL("icons/32.png")}") center/16px no-repeat;box-shadow:0 1px 3px rgba(0,0,0,.25);opacity:.9}
    .btn:hover{opacity:1}
    iframe{position:absolute;border:0;border-radius:12px;box-shadow:0 12px 32px rgba(0,0,0,.22);color-scheme:normal;background:transparent}
    iframe.save,iframe.panel{position:fixed;top:16px;right:16px;width:360px;height:150px}`;
  shadow.append(style);
  let mounted = false;
  const mount = () => {
    if (!mounted) {
      document.documentElement.append(host);
      mounted = true;
    }
  };

  const button = document.createElement("button");
  button.className = "btn";
  button.type = "button";
  button.title = "Fill with xVault";
  button.setAttribute("aria-label", "Fill with xVault");
  let anchor: HTMLInputElement | null = null;
  let menu: HTMLIFrameElement | null = null;
  let save: HTMLIFrameElement | null = null;
  let panel: HTMLIFrameElement | null = null;
  const seenPw = new WeakSet<HTMLInputElement>();

  function place(el: HTMLElement, field: HTMLInputElement, below: boolean) {
    const r = field.getBoundingClientRect();
    const x = window.scrollX, y = window.scrollY;
    if (below) {
      el.style.left = `${Math.max(4, r.left + x)}px`;
      el.style.top = `${r.bottom + y + 4}px`;
    } else {
      el.style.left = `${r.right + x - 26}px`;
      el.style.top = `${r.top + y + (r.height - 22) / 2}px`;
    }
  }

  function showButton(field: HTMLInputElement) {
    if (field.getBoundingClientRect().width < 80) return;
    anchor = field;
    mount();
    place(button, field, false);
    if (!button.isConnected) shadow.append(button);
  }

  function hideButton() {
    button.remove();
  }

  function openMenu() {
    if (!anchor) return;
    closeMenu();
    send({ type: "openMenu" });
    menu = document.createElement("iframe");
    menu.src = chrome.runtime.getURL("frame.html#menu");
    menu.style.width = "320px";
    menu.style.height = "220px";
    menu.setAttribute("allow", "");
    mount();
    place(menu, anchor, true);
    shadow.append(menu);
  }

  function closeMenu() {
    menu?.remove();
    menu = null;
  }

  button.addEventListener("mousedown", (e) => e.preventDefault()); // keep focus in the field
  button.addEventListener("click", (e) => {
    if (!e.isTrusted) return;
    e.preventDefault();
    e.stopPropagation();
    if (menu) closeMenu();
    else openMenu();
  });

  document.addEventListener("focusin", (e) => {
    const t = e.composedPath()[0] ?? e.target;
    if (isLoginField(t)) showButton(t);
  }, true);
  document.addEventListener("mousedown", (e) => {
    if (e.composedPath().includes(host)) return;
    closeMenu();
    if (!isLoginField(e.target)) hideButton();
  }, true);
  document.addEventListener("keydown", (e) => {
    if (e.key === "Escape") closeMenu();
  }, true);
  window.addEventListener("resize", () => {
    if (anchor && button.isConnected) place(button, anchor, false);
    if (anchor && menu) place(menu, anchor, true);
  });

  // --- filling -----------------------------------------------------------------

  function setValue(el: HTMLInputElement, value: string) {
    el.focus();
    const setter = Object.getOwnPropertyDescriptor(HTMLInputElement.prototype, "value")?.set;
    setter ? setter.call(el, value) : (el.value = value);
    el.dispatchEvent(new Event("input", { bubbles: true, composed: true }));
    el.dispatchEvent(new Event("change", { bubbles: true }));
  }

  function fill(cmd: Extract<ContentCommand, { type: "fill" }>) {
    // Prefer the form the user is working in; otherwise the first visible login form.
    closeMenu(); // our own menu must not count as something covering the fields
    // Only visible, uncovered fields count: an open dialog wins over the page behind it.
    const a = anchor && anchor.isConnected && usable(anchor) ? anchor : null;
    const focusForm = a?.form ?? (document.activeElement instanceof HTMLInputElement && usable(document.activeElement) ? document.activeElement.form : null);
    const pw = passwordFields(focusForm ?? scopeFor(a)).find((p) => !isNewPassword(p)) ?? null;
    const user = (pw ? usernameFor(pw) : null) ?? (a && a.type !== "password" ? a : null) ?? (pw ? null : usernameFirstField());
    let filled = false;
    if (user && cmd.username) {
      setValue(user, cmd.username);
      filled = true;
    }
    if (pw && cmd.password) {
      setValue(pw, cmd.password);
      filled = true;
      seenPw.add(pw);
    }
    if (!filled && cmd.totp) {
      const otp = [...scopeFor().querySelectorAll("input")].find((i) => textLike(i) && isOtp(i) && usable(i));
      if (otp) setValue(otp, cmd.totp);
    }
    closeMenu();
  }

  // --- save prompts --------------------------------------------------------------

  let lastSubmit = "";
  function captureSubmit(scope: ParentNode | null) {
    const pw = passwordFields(scope ?? document).find((p) => p.value);
    if (!pw) return;
    // Sign-up and change-password forms: save the new password.
    const fields = passwordFields(scope ?? document).filter((p) => p.value);
    const password = (fields.find(isNewPassword) ?? fields[fields.length - 1] ?? pw).value;
    const username = usernameFor(pw)?.value ?? "";
    const key = `${username}\u0000${password}`;
    if (key === lastSubmit) return;
    lastSubmit = key;
    send({ type: "submitted", username, password });
  }

  document.addEventListener("submit", (e) => e.isTrusted && captureSubmit(e.target as HTMLFormElement), true);
  document.addEventListener("click", (e) => {
    if (!e.isTrusted) return;
    const b = (e.target as Element | null)?.closest?.("button, input[type=submit], [role=button]");
    if (b && passwordFields(b.closest("form") ?? document).some((p) => p.value)) captureSubmit(b.closest("form"));
  }, true);
  document.addEventListener("keydown", (e) => {
    if (e.isTrusted && e.key === "Enter" && e.target instanceof HTMLInputElement && e.target.type === "password") captureSubmit(e.target.form);
  }, true);

  function showPanel(height: number) {
    if (!isTop || save) return;
    panel?.remove();
    panel = document.createElement("iframe");
    panel.className = "panel";
    panel.style.height = `${height}px`;
    panel.src = chrome.runtime.getURL("frame.html#panel");
    mount();
    shadow.append(panel);
  }

  function showSave() {
    if (!isTop || save) return;
    panel?.remove();
    panel = null;
    save = document.createElement("iframe");
    save.className = "save";
    save.src = chrome.runtime.getURL("frame.html#save");
    mount();
    shadow.append(save);
  }

  // --- messages from the background --------------------------------------------

  chrome.runtime.onMessage.addListener((msg: ContentCommand, sender, reply) => {
    if (sender.id !== chrome.runtime.id || sender.tab) return false;
    switch (msg.type) {
      case "fill": fill(msg); break;
      case "hideMenu": closeMenu(); break;
      case "showSave": showSave(); break;
      case "hideSave": save?.remove(); save = null; break;
      case "showMenu": openMenu(); break;
      case "showPanel": showPanel(msg.height); break;
      case "hidePanel": panel?.remove(); panel = null; break;
      case "ping": break;
    }
    reply(true);
    return false;
  });

  // Tell the background how many login forms are here (for the toolbar badge).
  let reported = "";
  const report = () => {
    const pws = passwordFields();
    const n = pws.length || (usernameFirstField() ? 1 : 0);
    const signIn = n > 0 && isSignInPage();
    if (`${n} ${signIn}` !== reported) {
      reported = `${n} ${signIn}`;
      send({ type: "forms", count: n, signIn, page: pageId });
    }
    // Second step of a username-first login: a new, empty password field appeared.
    const fresh = pws.find((p) => !seenPw.has(p) && !p.value && !isNewPassword(p));
    if (fresh) {
      pws.forEach((p) => seenPw.add(p));
      send({ type: "passwordStep" });
    }
  };
  if (document.readyState === "complete") report();
  else addEventListener("load", report, { once: true });
  let t = 0;
  new MutationObserver(() => {
    clearTimeout(t);
    t = window.setTimeout(report, 400);
  }).observe(document.documentElement, { childList: true, subtree: true, attributes: true, attributeFilter: ["style", "class", "hidden", "open", "aria-hidden"] });
})();
