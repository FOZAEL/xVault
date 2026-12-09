// SPDX-License-Identifier: AGPL-3.0-only
import { StrictMode, useEffect, useState } from "react";
import { createRoot } from "react-dom/client";
import { CheckCircle2 } from "lucide-react";
import { send, type Status } from "../shared/messages";
import { Button, ErrorText, Field, Input, Logo } from "../shared/ui";
import "../shared/styles.css";

function Options() {
  const [status, setStatus] = useState<Status | null>(null);
  const [url, setUrl] = useState("");
  const [lockAfter, setLockAfter] = useState(15);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  const [saved, setSaved] = useState("");
  useEffect(() => {
    send<Status>({ type: "status" }).then((s) => {
      setStatus(s);
      setUrl(s.serverUrl ?? "");
      setLockAfter(s.lockAfterMinutes);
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
      <p className="text-xs text-zinc-400">xVault is free software under the AGPL-3.0. Your vault is encrypted on this device before anything is sent to your server.</p>
    </div>
  );
}

createRoot(document.getElementById("root")!).render(<StrictMode><Options /></StrictMode>);
