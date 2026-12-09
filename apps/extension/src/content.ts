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

  function passwordFields(root: ParentNode = document): HTMLInputElement[] {
    return [...root.querySelectorAll<HTMLInputElement>("input[type=password]")].filter((i) => visible(i) && !i.disabled);
  }

  function isOtp(el: HTMLInputElement) {
    const k = `${el.autocomplete} ${el.name} ${el.id} ${el.placeholder}`.toLowerCase();
    return el.autocomplete === "one-time-code" || /\b(otp|totp|2fa|mfa|one.?time|verification|auth.?code)\b/.test(k);
  }

  function usernameFor(pw: HTMLInputElement | null): HTMLInputElement | null {
    const scope: ParentNode = pw?.form ?? document;
    const inputs = [...scope.querySelectorAll("input")].filter((i) => textLike(i) && visible(i) && !isOtp(i));
    const byHint = inputs.find((i) => /username|email/.test(i.autocomplete) || /user|login|email|account/i.test(`${i.name} ${i.id}`));
    if (byHint) return byHint;
    if (!pw) return inputs[0] ?? null;
    // Closest text input before the password field in document order.
    let best: HTMLInputElement | null = null;
    for (const i of inputs) if (i.compareDocumentPosition(pw) & Node.DOCUMENT_POSITION_FOLLOWING) best = i;
    return best;
  }

  /** A field xVault should decorate: a password field, or the username field of a login form. */
  function isLoginField(el: EventTarget | null): el is HTMLInputElement {
    if (!(el instanceof HTMLInputElement) || !visible(el)) return false;
    if (el.type === "password") return !isNewPassword(el);
    if (!textLike(el) || isOtp(el)) return false;
    const pw = passwordFields(el.form ?? document)[0] ?? null;
    if (pw) return usernameFor(pw) === el;
    // Username-first flows (email page, then password page).
    return /username|email/.test(el.autocomplete) || /^(user(name)?|login|email|identifier)$/i.test(el.name || el.id);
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
    iframe.save{position:fixed;top:16px;right:16px;width:360px;height:150px}`;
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
    const focusForm = anchor?.form ?? (document.activeElement as HTMLInputElement | null)?.form ?? null;
    const pw = (focusForm ? passwordFields(focusForm) : passwordFields()).find((p) => !isNewPassword(p)) ?? null;
    const user = usernameFor(pw) ?? (anchor && anchor.type !== "password" ? anchor : null);
    let filled = false;
    if (user && cmd.username) {
      setValue(user, cmd.username);
      filled = true;
    }
    if (pw && cmd.password) {
      setValue(pw, cmd.password);
      filled = true;
    }
    if (!filled && cmd.totp) {
      const otp = [...document.querySelectorAll("input")].find((i) => textLike(i) && visible(i) && isOtp(i));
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

  function showSave() {
    if (!isTop || save) return;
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
      case "ping": break;
    }
    reply(true);
    return false;
  });

  // Tell the background how many login forms are here (for the toolbar badge).
  let reported = -1;
  const report = () => {
    const n = passwordFields().length;
    if (n !== reported) {
      reported = n;
      send({ type: "forms", count: n });
    }
  };
  report();
  let t = 0;
  new MutationObserver(() => {
    clearTimeout(t);
    t = window.setTimeout(report, 400);
  }).observe(document.documentElement, { childList: true, subtree: true });
})();
