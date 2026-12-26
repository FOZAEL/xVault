// SPDX-License-Identifier: AGPL-3.0-only
// In-page UI, shown inside an extension-owned iframe so the page cannot read it.
// #menu: logins for this site, next to a login field. #save: save/update prompt.
import { StrictMode, useEffect, useState } from "react";
import { createRoot } from "react-dom/client";
import { KeyRound, Lock, ShieldAlert, X } from "lucide-react";
import { send, type ItemSummary } from "../shared/messages";
import { Button, Favicon, Logo } from "../shared/ui";
import "../shared/styles.css";

document.documentElement.style.background = "transparent";

function Card({ children }: { children: React.ReactNode }) {
  return <div className="flex h-screen flex-col overflow-hidden rounded-xl border border-zinc-200 bg-white text-sm dark:border-zinc-800 dark:bg-zinc-950">{children}</div>;
}

function Menu() {
  const [state, setState] = useState<{ locked: boolean; items: ItemSummary[]; site: string | null; insecure: boolean } | null>(null);
  const [error, setError] = useState("");
  useEffect(() => {
    send<typeof state>({ type: "menuItems" }).then(setState, (e: Error) => setError(e.message));
    const close = (e: KeyboardEvent) => e.key === "Escape" && send({ type: "closeMenu" });
    window.addEventListener("keydown", close);
    return () => window.removeEventListener("keydown", close);
  }, []);
  return (
    <Card>
      <div className="flex h-10 shrink-0 items-center border-b border-zinc-100 px-3 dark:border-zinc-800">
        <Logo className="text-xs" />
        <span className="ml-2 truncate text-xs text-zinc-400">{state?.site}</span>
        <button type="button" aria-label="Close" onClick={() => send({ type: "closeMenu" })} className="ml-auto grid size-6 place-items-center rounded text-zinc-400 hover:bg-zinc-100 dark:hover:bg-zinc-800">
          <X className="size-3.5" />
        </button>
      </div>
      <div className="min-h-0 flex-1 overflow-y-auto py-1">
        {error && <p className="px-3 py-2 text-xs text-red-600">{error}</p>}
        {state?.insecure && (
          <p className="mx-2 mb-1 flex items-center gap-1.5 rounded-md bg-amber-50 px-2 py-1.5 text-xs text-amber-800 dark:bg-amber-950/50 dark:text-amber-300">
            <ShieldAlert className="size-3.5 shrink-0" /> This page is not using HTTPS.
          </p>
        )}
        {state?.locked && (
          <div className="flex items-center gap-2 px-3 py-3 text-xs text-zinc-500">
            <Lock className="size-4" /> Vault locked. Click the xVault toolbar icon to unlock.
          </div>
        )}
        {state && !state.locked && !state.items.length && <p className="px-3 py-3 text-xs text-zinc-500">No saved logins for this site.</p>}
        {state?.items.map((i) => (
          <button key={i.id} type="button" onClick={() => send({ type: "fillFromMenu", id: i.id }).catch((e: Error) => setError(e.message))}
            className="flex w-full items-center gap-2.5 px-3 py-1.5 text-left hover:bg-zinc-50 dark:hover:bg-zinc-900">
            <Favicon name={i.name} />
            <span className="min-w-0">
              <span className="block truncate font-medium">{i.name}</span>
              <span className="block truncate text-xs text-zinc-500">{i.subtitle || "No username"}</span>
            </span>
            <KeyRound className="ml-auto size-3.5 shrink-0 text-zinc-300" />
          </button>
        ))}
      </div>
    </Card>
  );
}

function Save() {
  const [p, setP] = useState<{ site: string; username: string; update: boolean } | null>(null);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  useEffect(() => {
    send<typeof p>({ type: "pendingSave" }).then((x) => (x ? setP(x) : send({ type: "dismissSave" })));
  }, []);
  if (!p) return null;
  return (
    <Card>
      <div className="flex items-center px-4 pt-3">
        <Logo className="text-xs" />
        <button type="button" aria-label="Close" onClick={() => send({ type: "dismissSave" })} className="ml-auto grid size-6 place-items-center rounded text-zinc-400 hover:bg-zinc-100 dark:hover:bg-zinc-800">
          <X className="size-3.5" />
        </button>
      </div>
      <div className="flex-1 px-4 py-2">
        <p className="font-medium">{p.update ? "Update the saved password?" : "Save this login?"}</p>
        <p className="truncate text-xs text-zinc-500">{p.username || "No username"} on {p.site}</p>
        {error && <p className="pt-1 text-xs text-red-600">{error}</p>}
      </div>
      <div className="flex items-center justify-end gap-2 px-4 pb-3">
        <button type="button" onClick={() => send({ type: "dismissSave", never: true })} className="mr-auto text-xs text-zinc-400 hover:text-zinc-600 dark:hover:text-zinc-200">Never for this site</button>
        <Button size="sm" variant="ghost" onClick={() => send({ type: "dismissSave" })}>Not now</Button>
        <Button size="sm" loading={busy} onClick={async () => {
          setBusy(true);
          try {
            await send({ type: "confirmSave" });
          } catch (e) {
            setError(e instanceof Error ? e.message : String(e));
            setBusy(false);
          }
        }}>{p.update ? "Update" : "Save"}</Button>
      </div>
    </Card>
  );
}

/** Top-right panel on login pages: Fill when unlocked, Unlock when locked. */
function Panel() {
  const [state, setState] = useState<{ locked: boolean; site: string; items: ItemSummary[] } | null>(null);
  const [error, setError] = useState("");
  useEffect(() => {
    send<typeof state>({ type: "panelState" }).then(setState, (e: Error) => setError(e.message));
  }, []);
  if (!state && !error) return null;
  return (
    <Card>
      <div className="flex h-11 shrink-0 items-center px-4">
        <Logo className="text-xs" />
        <span className="ml-2 truncate text-xs text-zinc-400">{state?.site}</span>
        <button type="button" aria-label="Close" title="Close" onClick={() => send({ type: "closePanel" })}
          className="ml-auto grid size-6 place-items-center rounded text-zinc-400 hover:bg-zinc-100 dark:hover:bg-zinc-800">
          <X className="size-3.5" />
        </button>
      </div>
      {error && <p className="px-4 text-xs text-red-600">{error}</p>}
      {state?.locked && (
        <div className="flex flex-1 flex-col px-4 pb-3">
          <p className="font-medium">Log in with xVault</p>
          <p className="text-xs text-zinc-500">Unlock xVault to fill your saved login for this site.</p>
          <div className="mt-auto flex items-center justify-between gap-2 pt-3">
            <button type="button" onClick={() => send({ type: "closePanel", never: true })} className="text-xs text-zinc-400 hover:text-zinc-600 dark:hover:text-zinc-200">Never on this site</button>
            <Button size="sm" onClick={() => send({ type: "openUnlock" }).catch((e: Error) => setError(e.message))}><Lock className="size-3.5" /> Unlock</Button>
          </div>
        </div>
      )}
      {state && !state.locked && (
        <div className="min-h-0 flex-1 overflow-y-auto px-2 pb-2">
          {state.items.map((i) => (
            <div key={i.id} className="flex items-center gap-2.5 rounded-lg px-2 py-1.5 hover:bg-zinc-50 dark:hover:bg-zinc-900">
              <Favicon name={i.name} />
              <span className="min-w-0 flex-1">
                <span className="block truncate font-medium">{i.name}</span>
                <span className="block truncate text-xs text-zinc-500">{i.subtitle || "No username"}</span>
              </span>
              <Button size="sm" onClick={() => send({ type: "fillFromPanel", id: i.id }).catch((e: Error) => setError(e.message))}>
                <KeyRound className="size-3.5" /> Fill
              </Button>
            </div>
          ))}
        </div>
      )}
      {state && !state.locked && (
        <button type="button" onClick={() => send({ type: "closePanel", never: true })} className="shrink-0 self-start px-4 pb-2.5 text-xs text-zinc-400 hover:text-zinc-600 dark:hover:text-zinc-200">Never on this site</button>
      )}
    </Card>
  );
}

const view = location.hash === "#save" ? <Save /> : location.hash === "#panel" ? <Panel /> : <Menu />;
createRoot(document.getElementById("root")!).render(<StrictMode>{view}</StrictMode>);
