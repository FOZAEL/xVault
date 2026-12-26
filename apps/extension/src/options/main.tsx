// SPDX-License-Identifier: AGPL-3.0-only
import { StrictMode, useEffect, useState } from "react";
import { createRoot } from "react-dom/client";
import { CheckCircle2, ChevronRight } from "lucide-react";
import { send, type Status } from "../shared/messages";
import { Button, ErrorText, Field, Input, Logo, Switch } from "../shared/ui";
import "../shared/styles.css";

function Options() {
  const [status, setStatus] = useState<Status | null>(null);
  const [url, setUrl] = useState("");
  const [lockAfter, setLockAfter] = useState(15);
  const [panel, setPanel] = useState(true);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  const [saved, setSaved] = useState("");
  useEffect(() => {
    send<Status>({ type: "status" }).then((s) => {
      setStatus(s);
      setUrl(s.serverUrl ?? "");
      setLockAfter(s.lockAfterMinutes);
      setPanel(s.panelEnabled);
    });
  }, []);

  return (
    <div className="mx-auto max-w-lg space-y-8 px-6 py-12">
      <Logo className="text-lg" />
      <form
        className="space-y-4 rounded-2xl border border-zinc-200 p-6 dark:border-zinc-800"
        onSubmit={async (e) => {
          e.preventDefault();
          setBusy(true);
          setError("");
          setSaved("");
          try {
            const origin = new URL(url.trim()).origin;
            // The extension may only talk to the server you choose: ask Chrome for exactly that origin.
            const granted = await chrome.permissions.request({ origins: [`${origin}/*`] });
            if (!granted) throw new Error("xVault needs permission to reach your server.");
            const r = await send<{ origin: string; sealed: boolean }>({ type: "setServer", url: origin });
            setUrl(r.origin);
            setSaved(r.sealed ? "Connected. The server is sealed: unseal it in the web vault before signing in." : "Connected. Open the xVault toolbar button to unlock.");
            setStatus(await send<Status>({ type: "status" }));
          } catch (err) {
            setError(err instanceof Error ? err.message : String(err));
          } finally {
            setBusy(false);
          }
        }}
      >
        <div>
          <h1 className="font-semibold">Server</h1>
          <p className="text-sm text-zinc-500">The address of your own xVault server, such as https://vault.example.com.</p>
        </div>
        <Field label="Server URL">
          <Input type="url" required placeholder="https://" value={url} onChange={(e) => setUrl(e.target.value)} />
        </Field>
        <ErrorText>{error}</ErrorText>
        {saved && <p className="flex items-start gap-2 text-sm text-emerald-700 dark:text-emerald-400"><CheckCircle2 className="mt-0.5 size-4 shrink-0" />{saved}</p>}
        <Button type="submit" loading={busy}>{status?.configured ? "Change server" : "Connect"}</Button>
      </form>

      <div className="space-y-4 rounded-2xl border border-zinc-200 p-6 dark:border-zinc-800">
        <div>
          <h2 className="font-semibold">Auto-lock</h2>
          <p className="text-sm text-zinc-500">Lock after this many minutes without using xVault. It also locks when your computer locks or the browser closes.</p>
        </div>
        <div className="flex items-end gap-3">
          <Field label="Minutes">
            <Input type="number" min={1} max={480} value={lockAfter} onChange={(e) => setLockAfter(+e.target.value)} className="w-28" />
          </Field>
          <Button variant="secondary" onClick={async () => { await send({ type: "setLockAfter", minutes: lockAfter }); setSaved("Auto-lock saved."); }}>Save</Button>
        </div>
      </div>
      <div className="space-y-3 rounded-2xl border border-zinc-200 p-6 dark:border-zinc-800">
        <label className="flex cursor-pointer items-center justify-between gap-6">
          <span>
            <span className="block font-semibold">Login page panel</span>
            <span className="block text-sm text-zinc-500">On sign-in pages of sites where you have a saved login, show a small panel at the top right with Fill, or Unlock when xVault is locked. Closing it hides it on that site until the browser restarts.</span>
          </span>
          <Switch checked={panel} onChange={async (e) => {
            setPanel(e.target.checked);
            await send({ type: "setPanelEnabled", enabled: e.target.checked });
          }} />
        </label>
        <Button variant="secondary" size="sm" onClick={async () => {
          await chrome.storage.local.remove(["panelNever", "saveNever"]);
          await chrome.storage.session.remove(["xv.panelSnoozed", "xv.saveSnoozed"]);
          setSaved("xVault will ask again on every site.");
        }}>Ask again on sites I closed or chose "Never" for</Button>
      </div>
      <BrowserManager />
      <p className="text-xs text-zinc-400">xVault is free software under the AGPL-3.0. Your vault is encrypted on this device before anything is sent to your server.</p>
    </div>
  );
}

type Pm = { state: "unknown" | "on" | "off" | "managed" | "other_extension" };

/** Turn the browser's own password saving off, so it stops keeping a second, weaker copy. */
function BrowserManager() {
  const [pm, setPm] = useState<Pm["state"]>("unknown");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  const read = async () => {
    if (!(await chrome.permissions.contains({ permissions: ["privacy"] }))) return setPm("unknown");
    const d = await chrome.privacy.services.passwordSavingEnabled.get({});
    if (d.levelOfControl === "not_controllable") setPm("managed");
    else if (d.levelOfControl === "controlled_by_other_extensions") setPm("other_extension");
    else setPm(d.value ? "on" : "off");
  };
  useEffect(() => {
    read();
  }, []);
  const set = async (off: boolean) => {
    setBusy(true);
    setError("");
    try {
      if (!(await chrome.permissions.request({ permissions: ["privacy"] }))) throw new Error("Chrome did not allow the change.");
      if (off) await chrome.privacy.services.passwordSavingEnabled.set({ value: false });
      else await chrome.privacy.services.passwordSavingEnabled.clear({});
      await chrome.storage.local.set({ browserPmHintDismissed: true });
      await read();
    } catch (e) {
      setError(e instanceof Error ? e.message : String(e));
    } finally {
      setBusy(false);
    }
  };
  const status: Record<Pm["state"], string> = {
    unknown: "",
    on: "Your browser still offers to save passwords.",
    off: "Turned off. Your browser no longer offers to save passwords; xVault does instead.",
    managed: "Your organization controls this setting, so xVault cannot change it.",
    other_extension: "Another extension controls this setting.",
  };
  return (
    <div className="space-y-4 rounded-2xl border border-zinc-200 p-6 dark:border-zinc-800">
      <div>
        <h2 className="font-semibold">Browser password manager</h2>
        <p className="text-sm text-zinc-500">
          Two password managers offering to save and fill at once is confusing, and the browser keeps its own copy of every password.
          Turn the browser's one off and let xVault do it.
        </p>
      </div>
      {status[pm] && <p className={pm === "off" ? "flex items-start gap-2 text-sm text-emerald-700 dark:text-emerald-400" : "text-sm text-zinc-600 dark:text-zinc-300"}>{pm === "off" && <CheckCircle2 className="mt-0.5 size-4 shrink-0" />}{status[pm]}</p>}
      <ErrorText>{error}</ErrorText>
      <div className="flex flex-wrap gap-2">
        {pm !== "off" && pm !== "managed" && <Button loading={busy} onClick={() => set(true)}>Turn off browser password saving</Button>}
        {pm === "off" && <Button variant="secondary" loading={busy} onClick={() => set(false)}>Turn it back on</Button>}
      </div>
      <p className="text-xs text-zinc-500">
        This stops new offers to save. Passwords the browser already saved stay there: export them, import them in the xVault web vault
        (Import passwords), then delete them from the browser.
      </p>
      <details className="group rounded-xl bg-zinc-50 p-4 text-sm dark:bg-zinc-900">
        <summary className="flex cursor-pointer list-none items-center gap-1 font-medium">
          <ChevronRight className="size-4 transition group-open:rotate-90" /> Do it by hand, or in another browser
        </summary>
        <dl className="mt-3 space-y-3">
          {[
            ["Chrome", "chrome://password-manager/settings: turn off Offer to save passwords and Sign in automatically. Export passwords: Download file. After importing, Delete all Google Password Manager data on the same page."],
            ["Edge", "edge://settings/passwords (newer versions: Wallet > Passwords > Settings): turn off Offer to save passwords. Export from the ••• menu next to Saved passwords."],
            ["Brave", "brave://password-manager/settings: turn off Offer to save passwords. Export: Download file."],
            ["Opera / Vivaldi", "Settings > Autofill > Passwords (opera://settings/passwords or vivaldi://settings/passwords): turn off Offer to save passwords, then export."],
            ["Firefox", "about:preferences#privacy > Logins and Passwords: untick Ask to save passwords and Fill usernames and passwords automatically. Export: about:logins > ••• > Export passwords."],
            ["Safari / Apple Passwords", "Safari > Settings > AutoFill: untick User names and passwords. Export: Passwords app > File > Export All Passwords to File (older macOS: Safari > File > Export > Passwords)."],
          ].map(([b, t]) => (
            <div key={b}>
              <dt className="font-medium">{b}</dt>
              <dd className="text-zinc-600 dark:text-zinc-400">{t}</dd>
            </div>
          ))}
        </dl>
      </details>
    </div>
  );
}

createRoot(document.getElementById("root")!).render(<StrictMode><Options /></StrictMode>);
