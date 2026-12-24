// SPDX-License-Identifier: AGPL-3.0-only
import { StrictMode, useCallback, useEffect, useMemo, useRef, useState } from "react";
import { createRoot } from "react-dom/client";
import { Archive, ArchiveRestore, ArrowLeft, Check, Trash2, ChevronsUpDown, ExternalLink, Fingerprint, KeyRound, Layers, Lock, Plus, RefreshCw, Search, Send, Settings, Star, User, Users, Wand2 } from "lucide-react";
import { PASSKEY_PRF_SALT, TEMPLATES, fromB64url, toB64url, generatePassphrase, generatePassword, templateFor, type Item } from "@xvault/crypto";
import { iconFor } from "../shared/icons";
import { send, type ItemSummary, type Status, type WorkspaceSummary } from "../shared/messages";
import { Button, CopyButton, ErrorText, Favicon, Field, Input, ItemIdContext, Logo, PasswordInput, copySecret, cx } from "../shared/ui";
import { usePrivacyScreen } from "../shared/privacy";
import { SlideToConfirm } from "../shared/SlideToConfirm";
import "../shared/styles.css";

type ListData = { all: ItemSummary[]; suggested: string[]; site: string | null; workspaces: WorkspaceSummary[] };
const ALL = "all";

type View = { name: "list" } | { name: "item"; id: string } | { name: "add" } | { name: "generator" } | { name: "send" };

function Popup() {
  const [status, setStatus] = useState<Status | null>(null);
  const refresh = useCallback(() => send<Status>({ type: "status" }).then(setStatus), []);
  useEffect(() => {
    refresh();
  }, [refresh]);
  if (!status) return <div className="h-[480px]" />;
  if (!status.configured) return <NotConfigured />;
  if (status.locked) return <Unlock status={status} onDone={refresh} />;
  return <Vault status={status} onLock={refresh} />;
}

function Shell({ children, header }: { children: React.ReactNode; header?: React.ReactNode }) {
  return (
    <div className="flex h-[520px] w-[360px] flex-col">
      <header className="flex h-12 shrink-0 items-center gap-2 border-b border-zinc-200 px-3 dark:border-zinc-800">{header ?? <Logo />}</header>
      <main className="min-h-0 flex-1 overflow-y-auto">{children}</main>
    </div>
  );
}

function NotConfigured() {
  return (
    <Shell>
      <div className="space-y-4 p-5 text-sm">
        <p className="text-zinc-600 dark:text-zinc-400">Connect the extension to your own xVault server to get started.</p>
        <Button className="w-full" onClick={() => chrome.runtime.openOptionsPage()}>
          <Settings className="size-4" /> Set server address
        </Button>
      </div>
    </Shell>
  );
}

function Unlock({ status, onDone }: { status: Status; onDone: () => void }) {
  const [email, setEmail] = useState(status.email ?? "");
  const [password, setPassword] = useState("");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  return (
    <Shell header={<><Logo /><span className="ml-auto truncate text-xs text-zinc-400">{new URL(status.serverUrl!).host}</span></>}>
      <form
        className="space-y-3 p-5"
        onSubmit={async (e) => {
          e.preventDefault();
          setBusy(true);
          setError("");
          try {
            await send({ type: "unlock", email: email.trim(), password });
            setPassword("");
            onDone();
          } catch (err) {
            setError(err instanceof Error ? err.message : String(err));
          } finally {
            setBusy(false);
          }
        }}
      >
        <div className="flex flex-col items-center gap-2 pb-2 pt-4 text-center">
          <span className="grid size-11 place-items-center rounded-full bg-zinc-100 dark:bg-zinc-900"><Lock className="size-5 text-zinc-500" /></span>
          <h1 className="text-base font-semibold">Your vault is locked</h1>
        </div>
        <Field label="Email">
          <Input type="email" autoComplete="username" value={email} onChange={(e) => setEmail(e.target.value)} required autoFocus={!email} />
        </Field>
        <Field label="Master password">
          <PasswordInput autoComplete="current-password" value={password} onChange={(e) => setPassword(e.target.value)} required autoFocus={!!email} />
        </Field>
        <ErrorText>{error}</ErrorText>
        <Button type="submit" className="w-full" loading={busy}>{busy ? "Unlocking…" : "Unlock"}</Button>
        <PasskeyButton onDone={onDone} onError={setError} />
        <p className="text-center text-[11px] text-zinc-400">Your password never leaves this device. Unlocking takes a few seconds on purpose.</p>
      </form>
    </Shell>
  );
}

const IN_WINDOW = location.hash === "#passkey";
const NOT_ALLOWED = "The passkey prompt was closed or timed out.";

/**
 * Unlock with a passkey (YubiKey, Windows Hello, phone). Chrome lets the extension use the passkeys of your
 * xVault server's domain. The ceremony runs in a small window, because the toolbar popup closes as soon as the
 * system passkey dialog takes focus.
 */
function PasskeyButton({ onDone, onError }: { onDone: () => void; onError: (e: string) => void }) {
  const [busy, setBusy] = useState(false);
  const started = useRef(false);
  const run = useCallback(async () => {
    if (!IN_WINDOW) {
      await chrome.windows.create({ url: chrome.runtime.getURL("popup.html#passkey"), type: "popup", width: 380, height: 600 });
      window.close();
      return;
    }
    setBusy(true);
    onError("");
    try {
      const begin = await send<{ challenge_id: string; options: { challenge: string; rpId: string; timeout: number } }>({ type: "passkeyBegin" });
      if (!begin?.options?.challenge || !begin.options.rpId) {
        throw new Error("Could not start passkey unlock. Reload the xVault extension in chrome://extensions and make sure your xVault server is up to date.");
      }
      const o = begin.options;
      const cred = (await navigator.credentials.get({
        publicKey: {
          challenge: fromB64url(o.challenge) as Uint8Array<ArrayBuffer>,
          rpId: o.rpId,
          timeout: o.timeout,
          userVerification: "required",
          extensions: { prf: { eval: { first: PASSKEY_PRF_SALT as Uint8Array<ArrayBuffer> } } } as AuthenticationExtensionsClientInputs,
        },
      })) as PublicKeyCredential | null;
      if (!cred) throw new Error("No passkey was chosen.");
      const prf = (cred.getClientExtensionResults() as { prf?: { results?: { first?: ArrayBuffer } } }).prf?.results?.first;
      if (!prf) throw new Error("This passkey cannot unlock a vault (no PRF support). Use a YubiKey 5, Windows Hello or a recent phone.");
      const r = cred.response as AuthenticatorAssertionResponse;
      if (!r.userHandle) throw new Error("This passkey did not say which account it belongs to.");
      const b = (x: ArrayBuffer) => toB64url(new Uint8Array(x));
      await send({
        type: "passkeyUnlock", challenge_id: begin.challenge_id, credential_id: b(cred.rawId), client_data_json: b(r.clientDataJSON),
        authenticator_data: b(r.authenticatorData), signature: b(r.signature), user_handle: b(r.userHandle), prf: b(prf),
      });
      onDone();
      window.close();
    } catch (e) {
      onError(e instanceof DOMException && e.name === "NotAllowedError" ? NOT_ALLOWED : e instanceof Error ? e.message : String(e));
    } finally {
      setBusy(false);
    }
  }, [onDone, onError]);
  useEffect(() => {
    if (IN_WINDOW && !started.current) {
      started.current = true;
      run();
    }
  }, [run]);
  if (typeof PublicKeyCredential !== "function") return null;
  return (
    <Button type="button" variant="secondary" className="w-full" loading={busy} onClick={run}>
      <Fingerprint className="size-4" /> Unlock with a passkey
    </Button>
  );
}

function Vault({ status, onLock }: { status: Status; onLock: () => void }) {
  const [view, setView] = useState<View>({ name: "list" });
  usePrivacyScreen();
  const [tab, setTab] = useState<chrome.tabs.Tab | null>(null);
  const [data, setData] = useState<ListData | null>(null);
  const [wsFilter, setWsFilter] = useState<string>(ALL);
  useEffect(() => {
    chrome.storage.local.get("popupWorkspace").then((r) => r.popupWorkspace && setWsFilter(r.popupWorkspace as string));
  }, []);
  const chooseWs = (id: string) => {
    setWsFilter(id);
    chrome.storage.local.set({ popupWorkspace: id });
  };
  const [error, setError] = useState("");
  const load = useCallback(async (pageUrl?: string) => {
    try {
      setData(await send({ type: "list", pageUrl }));
    } catch (e) {
      if (e instanceof Error && e.message === "locked") onLock();
      else setError(e instanceof Error ? e.message : String(e));
    }
  }, [onLock]);
  useEffect(() => {
    chrome.tabs.query({ active: true, currentWindow: true }).then(([t]) => {
      setTab(t ?? null);
      load(t?.url);
    });
  }, [load]);

  const lock = async () => {
    await send({ type: "lock" });
    onLock();
  };

  if (view.name === "item") return <ItemDetail id={view.id} canFill={!!data?.suggested.includes(view.id)} onBack={() => setView({ name: "list" })} />;
  if (view.name === "add") return <AddItem tab={tab} workspaces={data?.workspaces ?? []} defaultWs={wsFilter} onBack={() => { setView({ name: "list" }); load(tab?.url); }} />;
  if (view.name === "send") return <SendView onBack={() => setView({ name: "list" })} />;
  if (view.name === "generator") return <GeneratorView onBack={() => setView({ name: "list" })} />;

  return (
    <Shell
      header={
        <>
          <Logo />
          <div className="ml-auto flex items-center">
            <IconBtn title="Generator" onClick={() => setView({ name: "generator" })}><Wand2 className="size-4" /></IconBtn>
            <IconBtn title="Send text by link" onClick={() => setView({ name: "send" })}><Send className="size-4" /></IconBtn>
            <IconBtn title="Add item" onClick={() => setView({ name: "add" })}><Plus className="size-4" /></IconBtn>
            <IconBtn title="Sync" onClick={async () => { await send({ type: "sync" }).catch(() => {}); load(tab?.url); }}><RefreshCw className="size-4" /></IconBtn>
            <IconBtn title="Open web vault" onClick={() => chrome.tabs.create({ url: status.serverUrl! })}><ExternalLink className="size-4" /></IconBtn>
            <IconBtn title="Lock" onClick={lock}><Lock className="size-4" /></IconBtn>
          </div>
        </>
      }
    >
      <ErrorText>{error}</ErrorText>
      <BrowserPmHint />
      {data && <ItemList data={data} ws={data.workspaces.some((w) => w.id === wsFilter) ? wsFilter : ALL} onWs={chooseWs} open={(id) => setView({ name: "item", id })} />}
    </Shell>
  );
}

/** One-time nudge to switch off the browser's own password saving (done in options). */
function BrowserPmHint() {
  const [show, setShow] = useState(false);
  useEffect(() => {
    (async () => {
      const { browserPmHintDismissed } = await chrome.storage.local.get("browserPmHintDismissed");
      if (browserPmHintDismissed) return;
      if (await chrome.permissions.contains({ permissions: ["privacy"] })) {
        const d = await chrome.privacy.services.passwordSavingEnabled.get({});
        if (!d.value || d.levelOfControl === "not_controllable") return;
      }
      setShow(true);
    })();
  }, []);
  if (!show) return null;
  const dismiss = () => {
    chrome.storage.local.set({ browserPmHintDismissed: true });
    setShow(false);
  };
  return (
    <div className="mx-3 mt-3 rounded-xl border border-amber-200 bg-amber-50 p-3 text-xs text-amber-900 dark:border-amber-900/60 dark:bg-amber-950/40 dark:text-amber-200">
      <p>Your browser is still saving passwords too. Turn it off so only xVault keeps them.</p>
      <div className="mt-2 flex gap-2">
        <Button size="sm" onClick={() => { chrome.runtime.openOptionsPage(); dismiss(); }}>Turn it off</Button>
        <Button size="sm" variant="ghost" onClick={dismiss}>Not now</Button>
      </div>
    </div>
  );
}

function IconBtn({ children, title, onClick }: { children: React.ReactNode; title: string; onClick: () => void }) {
  return (
    <button type="button" title={title} aria-label={title} onClick={onClick}
      className="grid size-8 place-items-center rounded-md text-zinc-500 hover:bg-zinc-100 hover:text-zinc-900 dark:hover:bg-zinc-800 dark:hover:text-zinc-100">
      {children}
    </button>
  );
}

function ItemList({ data, ws, onWs, open }: { data: ListData; ws: string; onWs: (id: string) => void; open: (id: string) => void }) {
  const [q, setQ] = useState("");
  const inWs = useMemo(() => (ws === ALL ? data.all : data.all.filter((i) => i.workspaceId === ws)), [data, ws]);
  const suggested = useMemo(() => inWs.filter((i) => data.suggested.includes(i.id)), [data, inWs]);
  const results = useMemo(() => {
    const s = q.trim().toLowerCase();
    const list = s ? inWs.filter((i) => `${i.name} ${i.subtitle} ${i.urls.join(" ")} ${i.workspace}`.toLowerCase().includes(s)) : inWs.filter((i) => !i.archived); // archived: only found by search (and still offered on their site)
    return [...list].sort((a, b) => Number(b.favorite) - Number(a.favorite));
  }, [q, inWs]);
  return (
    <div>
      <div className="sticky top-0 z-10 space-y-2 bg-white p-3 pb-2 dark:bg-zinc-950">
        {data.workspaces.length > 1 && (
          <WorkspacePicker workspaces={data.workspaces} value={ws} onChange={onWs} allowAll />
        )}
        <div className="relative">
          <Search className="pointer-events-none absolute left-2.5 top-1/2 size-4 -translate-y-1/2 text-zinc-400" />
          <Input autoFocus placeholder="Search vault" value={q} onChange={(e) => setQ(e.target.value)} className="pl-8" />
        </div>
      </div>
      {!q && data.site && (
        <Section title={`For ${data.site}`}>
          {suggested.length ? suggested.map((i) => <Row key={i.id} item={i} onClick={() => open(i.id)} fill />) : (
            <p className="px-4 pb-2 text-xs text-zinc-400">No saved logins for this site.</p>
          )}
        </Section>
      )}
      <Section title={q ? `${results.length} result${results.length === 1 ? "" : "s"}` : "All items"}>
        {results.map((i) => <Row key={i.id} item={i} showWs={ws === ALL && data.workspaces.length > 1} onClick={() => open(i.id)} />)}
        {!results.length && <p className="px-4 pb-4 text-xs text-zinc-400">Nothing here yet.</p>}
      </Section>
    </div>
  );
}

function WorkspacePicker({ workspaces, value, onChange, allowAll }: { workspaces: WorkspaceSummary[]; value: string; onChange: (id: string) => void; allowAll?: boolean }) {
  const [open, setOpen] = useState(false);
  const options = [...(allowAll ? [{ id: ALL, name: "All workspaces", kind: "all" as const, role: "" }] : []), ...workspaces];
  const current = options.find((o) => o.id === value) ?? options[0]!;
  const IconFor = (k: string) => (k === "all" ? Layers : k === "personal" ? User : Users);
  const CurIcon = IconFor(current.kind);
  useEffect(() => {
    if (!open) return;
    const esc = (e: KeyboardEvent) => e.key === "Escape" && (e.preventDefault(), setOpen(false));
    window.addEventListener("keydown", esc, true);
    return () => window.removeEventListener("keydown", esc, true);
  }, [open]);
  return (
    <div className="relative" onBlur={(e) => !e.currentTarget.contains(e.relatedTarget as Node) && setOpen(false)}>
      <button type="button" aria-haspopup="listbox" aria-expanded={open} onClick={() => setOpen((o) => !o)}
        className={cx("flex h-9 w-full items-center gap-2 rounded-lg border border-zinc-200 px-2.5 text-left text-sm font-medium hover:bg-zinc-50 focus-visible:outline-2 focus-visible:outline-emerald-500 dark:border-zinc-800 dark:hover:bg-zinc-900", open && "bg-zinc-50 dark:bg-zinc-900")}>
        <CurIcon className="size-4 shrink-0 text-zinc-400" />
        <span className="min-w-0 flex-1 truncate">{current.name}</span>
        <ChevronsUpDown className="size-3.5 shrink-0 text-zinc-400" />
      </button>
      {open && (
        <div role="listbox" className="absolute inset-x-0 top-full z-20 mt-1 max-h-60 overflow-y-auto rounded-xl border border-zinc-200 bg-white p-1 shadow-lg shadow-zinc-900/10 dark:border-zinc-800 dark:bg-zinc-900 dark:shadow-black/40">
          {options.map((o) => {
            const I = IconFor(o.kind);
            const sel = o.id === current.id;
            return (
              <button key={o.id} type="button" role="option" aria-selected={sel}
                onClick={() => { onChange(o.id); setOpen(false); }}
                className={cx("flex w-full items-center gap-2 rounded-lg px-2 py-1.5 text-left text-sm hover:bg-zinc-100 focus-visible:bg-zinc-100 focus-visible:outline-none dark:hover:bg-zinc-800 dark:focus-visible:bg-zinc-800", sel ? "font-medium" : "text-zinc-600 dark:text-zinc-300")}>
                <I className="size-4 shrink-0 text-zinc-400" />
                <span className="min-w-0 flex-1 truncate">{o.name}</span>
                {o.role === "viewer" && <span className="text-[11px] text-zinc-400">view only</span>}
                {sel && <Check className="size-3.5 shrink-0 text-emerald-500" />}
              </button>
            );
          })}
        </div>
      )}
    </div>
  );
}

function Section({ title, children }: { title: string; children: React.ReactNode }) {
  return (
    <section className="pb-2">
      <h2 className="px-4 pb-1 pt-2 text-[11px] font-medium uppercase tracking-wide text-zinc-400">{title}</h2>
      {children}
    </section>
  );
}

function Row({ item, onClick, fill, showWs }: { item: ItemSummary; onClick: () => void; fill?: boolean; showWs?: boolean }) {
  const [err, setErr] = useState("");
  return (
    <div className="group flex items-center gap-3 px-3 py-1.5 hover:bg-zinc-50 dark:hover:bg-zinc-900">
      <button type="button" onClick={onClick} className="flex min-w-0 flex-1 items-center gap-3 text-left">
        <Favicon name={item.name} />
        <span className="min-w-0">
          <span className="flex items-center gap-1 truncate text-sm font-medium">
            {item.name}
            {item.favorite && <Star className="size-3 fill-amber-400 text-amber-400" />}
          </span>
          <span className="block truncate text-xs text-zinc-500">{err || [item.subtitle || templateFor(item.type).label, showWs ? item.workspace : "", item.archived ? "Archived" : ""].filter(Boolean).join(" · ")}</span>
        </span>
      </button>
      {item.canFill && item.urls.length > 0 && (
        <button type="button" title={`Open ${item.urls[0]} and fill`} aria-label={`Open ${item.name} and fill`}
          onClick={async () => {
            try {
              await send({ type: "openAndFill", id: item.id });
              window.close();
            } catch (e) {
              setErr(e instanceof Error ? e.message : String(e));
            }
          }}
          className="grid size-8 shrink-0 place-items-center rounded-md text-zinc-400 opacity-70 hover:bg-zinc-100 hover:text-zinc-900 hover:opacity-100 group-hover:opacity-100 dark:hover:bg-zinc-800 dark:hover:text-zinc-100">
          <ExternalLink className="size-4" />
        </button>
      )}
      {fill && item.canFill && (
        <Button size="sm" variant="secondary" onClick={async () => {
          try {
            await send({ type: "fillActiveTab", id: item.id });
            window.close();
          } catch (e) {
            setErr(e instanceof Error ? e.message : String(e));
          }
        }}>Fill</Button>
      )}
    </div>
  );
}

function ItemDetail({ id, canFill, onBack }: { id: string; canFill: boolean; onBack: () => void }) {
  const [state, setState] = useState<{ item: Item; summary: ItemSummary } | null>(null);
  const [error, setError] = useState("");
  const [confirmTrash, setConfirmTrash] = useState(false);
  useEffect(() => {
    send<{ item: Item; summary: ItemSummary }>({ type: "get", id }).then(setState, (e: Error) => setError(e.message));
  }, [id]);
  if (!state) return <Shell header={<BackHeader onBack={onBack} title="" />}><ErrorText>{error}</ErrorText></Shell>;
  const { item, summary } = state;
  const t = templateFor(item.type);
  const defs = t.fields.filter((f) => item.fields?.[f.key]);
  return (
    <ItemIdContext.Provider value={id}>
    <Shell header={<BackHeader onBack={onBack} title={item.name} />}>
      <div className="space-y-3 p-4">
        <div className="flex items-center gap-3">
          <Favicon name={item.name} />
          <div className="min-w-0">
            <div className="truncate font-semibold">{item.name}</div>
            <div className="text-xs text-zinc-500">{t.label} · {summary.workspace}</div>
          </div>
        </div>
        <div className="divide-y divide-zinc-100 rounded-xl border border-zinc-200 dark:divide-zinc-800 dark:border-zinc-800">
          {defs.map((f) => f.kind === "totp" ? (
            <TotpRow key={f.key} id={id} label={f.label} />
          ) : (
            <ValueRow key={f.key} label={f.label} value={item.fields![f.key]!} secret={f.kind === "hidden" || f.kind === "multiline-hidden"} />
          ))}
          {(item.urls ?? []).map((u, i) => <ValueRow key={`u${i}`} label={i ? "" : "Website"} value={u} />)}
          {(item.custom ?? []).filter((c) => c.value).map((c, i) => <ValueRow key={`c${i}`} label={c.name} value={c.value} secret={c.kind === "hidden"} />)}
        </div>
        {item.notes && <p className="whitespace-pre-wrap rounded-xl bg-zinc-50 p-3 text-xs text-zinc-600 dark:bg-zinc-900 dark:text-zinc-300">{item.notes}</p>}
        <ErrorText>{error}</ErrorText>
        <Button variant="secondary" className="w-full" onClick={async () => {
          try {
            await send({ type: "setArchived", id, archived: !summary.archived });
            onBack();
          } catch (e) {
            setError(e instanceof Error ? e.message : String(e));
          }
        }}>{summary.archived ? <><ArchiveRestore className="size-4" /> Unarchive</> : <><Archive className="size-4" /> Archive</>}</Button>
        {confirmTrash ? (
          <div className="space-y-2">
            <p className="text-xs text-zinc-500">Moves "{item.name}" to Trash. You can restore it from the web vault for 30 days.</p>
            <SlideToConfirm label="Slide to move to trash" onConfirm={async () => {
              try {
                await send({ type: "trashItem", id });
                onBack();
              } catch (e) {
                setError(e instanceof Error ? e.message : String(e));
                setConfirmTrash(false);
              }
            }} />
            <button type="button" onClick={() => setConfirmTrash(false)} className="w-full text-center text-xs text-zinc-400 hover:text-zinc-600 dark:hover:text-zinc-200">Cancel</button>
          </div>
        ) : (
          <Button variant="ghost" className="w-full text-red-600" onClick={() => setConfirmTrash(true)}><Trash2 className="size-4" /> Move to trash</Button>
        )}
        {canFill && summary.canFill && (
          <Button className="w-full" onClick={async () => {
            try {
              await send({ type: "fillActiveTab", id });
              window.close();
            } catch (e) {
              setError(e instanceof Error ? e.message : String(e));
            }
          }}><KeyRound className="size-4" /> Fill on this page</Button>
        )}
      </div>
    </Shell>
    </ItemIdContext.Provider>
  );
}

function BackHeader({ onBack, title }: { onBack: () => void; title: string }) {
  return (
    <>
      <button type="button" onClick={onBack} aria-label="Back" className="grid size-8 place-items-center rounded-md text-zinc-500 hover:bg-zinc-100 dark:hover:bg-zinc-800">
        <ArrowLeft className="size-4" />
      </button>
      <span className="truncate text-sm font-medium">{title}</span>
    </>
  );
}

function ValueRow({ label, value, secret }: { label: string; value: string; secret?: boolean }) {
  const [show, setShow] = useState(false);
  const multiline = value.includes("\n");
  return (
    <div className="flex items-start gap-2 px-3 py-2">
      <div className="min-w-0 flex-1">
        {label && <div className="text-[11px] text-zinc-400">{label}</div>}
        <button type="button" onClick={() => secret && setShow((s) => !s)}
          className={cx("block w-full truncate text-left text-sm", secret && "font-mono", multiline && show && "whitespace-pre-wrap break-all")}>
          {secret && !show ? "••••••••••••" : multiline && !show ? value.split("\n")[0] : value}
        </button>
      </div>
      <CopyButton value={value} />
    </div>
  );
}

function TotpRow({ id, label }: { id: string; label: string }) {
  const [code, setCode] = useState<{ code: string; remaining: number } | null>(null);
  useEffect(() => {
    let alive = true;
    const tick = () => send<{ code: string; remaining: number }>({ type: "totp", id }).then((c) => alive && setCode(c), () => {});
    tick();
    const t = setInterval(tick, 1000);
    return () => {
      alive = false;
      clearInterval(t);
    };
  }, [id]);
  return (
    <div className="flex items-center gap-2 px-3 py-2">
      <div className="min-w-0 flex-1">
        <div className="text-[11px] text-zinc-400">{label}</div>
        <div className="font-mono text-base tracking-widest">{code ? `${code.code.slice(0, 3)} ${code.code.slice(3)}` : "··· ···"}</div>
      </div>
      {code && <span className="text-xs tabular-nums text-zinc-400">{code.remaining}s</span>}
      {code && <CopyButton value={code.code} />}
    </div>
  );
}

function AddItem({ tab, workspaces, defaultWs, onBack }: { tab: chrome.tabs.Tab | null; workspaces: WorkspaceSummary[]; defaultWs: string; onBack: () => void }) {
  const writable = workspaces.filter((w) => w.role !== "viewer");
  const [wsId, setWsId] = useState(() => (writable.find((w) => w.id === defaultWs) ?? writable.find((w) => w.kind === "personal") ?? writable[0])?.id ?? "");
  const origin = (() => {
    try {
      const u = new URL(tab?.url ?? "");
      return u.protocol.startsWith("http") ? u.origin : "";
    } catch {
      return "";
    }
  })();
  const [type, setType] = useState<string | null>(null);
  const [name, setName] = useState("");
  const [url, setUrl] = useState("");
  const [fields, setFields] = useState<Record<string, string>>({});
  const [notes, setNotes] = useState("");
  const [vaultOnly, setVaultOnly] = useState(false);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");

  if (!type) {
    return (
      <Shell header={<BackHeader onBack={onBack} title="New item" />}>
        <div className="grid grid-cols-2 gap-1.5 p-3">
          {TEMPLATES.map((t) => {
            const Icon = iconFor(t.type);
            return (
              <button key={t.type} type="button"
                onClick={() => {
                  setType(t.type);
                  const init: Record<string, string> = {};
                  for (const f of t.fields) if (f.generate === "password") init[f.key] = generatePassword(20);
                  setFields(init);
                  if (t.urls && origin) {
                    setUrl(origin);
                    setName(new URL(origin).hostname.replace(/^www\./, ""));
                  }
                }}
                className="flex items-center gap-2 rounded-lg border border-zinc-200 px-2.5 py-2 text-left text-sm hover:bg-zinc-50 dark:border-zinc-800 dark:hover:bg-zinc-900">
                <Icon className="size-4 shrink-0 text-zinc-400" />
                <span className="truncate">{t.label}</span>
              </button>
            );
          })}
        </div>
      </Shell>
    );
  }

  const t = templateFor(type);
  const setField = (k: string, v: string) => setFields((f) => ({ ...f, [k]: v }));
  return (
    <Shell header={<BackHeader onBack={() => setType(null)} title={`New ${t.label.toLowerCase()}`} />}>
      <form className="space-y-3 p-4" onSubmit={async (e) => {
        e.preventDefault();
        setBusy(true);
        try {
          const clean = Object.fromEntries(Object.entries(fields).filter(([, v]) => v.trim() !== ""));
          await send({ type: "addItem", workspaceId: wsId || undefined, item: { v: 2, type, name: name.trim() || t.label, fields: clean, urls: t.urls && url.trim() ? [url.trim()] : undefined, notes: notes || undefined, vault_only: vaultOnly || undefined } });
          onBack();
        } catch (err) {
          setError(err instanceof Error ? err.message : String(err));
          setBusy(false);
        }
      }}>
        <Field label="Name"><Input value={name} onChange={(e) => setName(e.target.value)} required autoFocus={!name} /></Field>
        {t.urls && <Field label="Website"><Input value={url} onChange={(e) => setUrl(e.target.value)} placeholder="https://" /></Field>}
        {t.fields.map((f) => (
          <Field key={f.key} label={f.label}>
            <FieldInput kind={f.kind} options={f.options} placeholder={f.placeholder} value={fields[f.key] ?? ""} onChange={(v) => setField(f.key, v)}
              onGenerate={f.generate ? () => setField(f.key, f.generate === "passphrase" ? generatePassphrase(6) : generatePassword(20)) : undefined} />
          </Field>
        ))}
        <Field label="Notes">
          <textarea value={notes} onChange={(e) => setNotes(e.target.value)} rows={type === "note" ? 8 : 3}
            className="w-full rounded-lg border border-zinc-200 bg-white px-3 py-2 text-sm outline-none focus:border-zinc-400 dark:border-zinc-800 dark:bg-zinc-900" />
        </Field>
        {writable.length > 1 && (
          <Field label="Workspace">
            <WorkspacePicker workspaces={writable} value={wsId} onChange={setWsId} />
          </Field>
        )}
        <label className="flex items-start gap-2 text-xs text-zinc-500">
          <input type="checkbox" checked={vaultOnly} onChange={(e) => setVaultOnly(e.target.checked)} className="mt-0.5 accent-emerald-600" />
          <span><span className="font-medium text-zinc-700 dark:text-zinc-300">Vault only.</span> Hide from this extension after saving; open it in the web vault.</span>
        </label>
        <ErrorText>{error}</ErrorText>
        <Button type="submit" className="w-full" loading={busy}>Save to {writable.find((w) => w.id === wsId)?.name ?? "vault"}</Button>
      </form>
    </Shell>
  );
}

function FieldInput({ kind, value, onChange, options, placeholder, onGenerate }: {
  kind: string; value: string; onChange: (v: string) => void; options?: string[]; placeholder?: string; onGenerate?: () => void;
}) {
  const cls = "w-full rounded-lg border border-zinc-200 bg-white px-3 py-2 text-sm outline-none focus:border-zinc-400 dark:border-zinc-800 dark:bg-zinc-900";
  if (kind === "select")
    return (
      <select value={value} onChange={(e) => onChange(e.target.value)} className={cx(cls, "h-9 py-0")}>
        <option value="">Choose…</option>
        {options?.map((o) => <option key={o} value={o}>{o}</option>)}
      </select>
    );
  if (kind === "multiline" || kind === "multiline-hidden")
    return <textarea value={value} onChange={(e) => onChange(e.target.value)} rows={4} className={cx(cls, kind === "multiline-hidden" && "font-mono text-xs")} placeholder={placeholder} spellCheck={false} />;
  if (kind === "hidden")
    return (
      <div className="flex gap-1.5">
        <div className="flex-1"><PasswordInput value={value} onChange={(e) => onChange(e.target.value)} placeholder={placeholder} autoComplete="off" /></div>
        {onGenerate && <Button type="button" variant="secondary" title="Generate" onClick={onGenerate}><Wand2 className="size-4" /></Button>}
      </div>
    );
  const type = kind === "date" ? "date" : kind === "email" ? "email" : kind === "url" ? "url" : kind === "number" ? "number" : "text";
  return <Input type={type} value={value} onChange={(e) => onChange(e.target.value)} placeholder={kind === "month" ? "MM/YY" : placeholder} spellCheck={false} />;
}

function GeneratorView({ onBack }: { onBack: () => void }) {
  const [mode, setMode] = useState<"password" | "passphrase">("password");
  const [length, setLength] = useState(20);
  const [words, setWords] = useState(6);
  const [symbols, setSymbols] = useState(true);
  const [n, setN] = useState(0);
  const value = useMemo(
    () => (mode === "password" ? generatePassword(length, { symbols }) : generatePassphrase(words)),
    // eslint-disable-next-line react-hooks/exhaustive-deps
    [mode, length, words, symbols, n],
  );
  return (
    <Shell header={<BackHeader onBack={onBack} title="Generator" />}>
      <div className="space-y-4 p-4">
        <div className="break-all rounded-xl border border-zinc-200 bg-zinc-50 p-3 font-mono text-sm dark:border-zinc-800 dark:bg-zinc-900">{value}</div>
        <div className="grid grid-cols-2 gap-1 rounded-lg bg-zinc-100 p-1 text-sm dark:bg-zinc-900">
          {(["password", "passphrase"] as const).map((m) => (
            <button key={m} type="button" onClick={() => setMode(m)}
              className={cx("rounded-md py-1.5 capitalize", mode === m ? "bg-white shadow-sm dark:bg-zinc-800" : "text-zinc-500")}>{m}</button>
          ))}
        </div>
        {mode === "password" ? (
          <>
            <label className="block space-y-1 text-xs text-zinc-500">Length: {length}
              <input type="range" min={8} max={64} value={length} onChange={(e) => setLength(+e.target.value)} className="w-full accent-emerald-600" />
            </label>
            <label className="flex items-center gap-2 text-sm"><input type="checkbox" checked={symbols} onChange={(e) => setSymbols(e.target.checked)} className="accent-emerald-600" /> Symbols</label>
          </>
        ) : (
          <label className="block space-y-1 text-xs text-zinc-500">Words: {words}
            <input type="range" min={4} max={12} value={words} onChange={(e) => setWords(+e.target.value)} className="w-full accent-emerald-600" />
          </label>
        )}
        <div className="flex gap-2">
          <Button variant="secondary" className="flex-1" onClick={() => setN((x) => x + 1)}><RefreshCw className="size-4" /> New</Button>
          <Button className="flex-1" onClick={() => copySecret(value)}>Copy</Button>
        </div>
      </div>
    </Shell>
  );
}

const SEND_LIFETIMES = [
  { label: "1 hour", hours: 1 },
  { label: "1 day", hours: 24 },
  { label: "7 days", hours: 168 },
  { label: "31 days", hours: 744 },
];

/** Share text with someone who has no account. Files are sent from the web vault. */
function SendView({ onBack }: { onBack: () => void }) {
  const [text, setText] = useState("");
  const [name, setName] = useState("");
  const [hidden, setHidden] = useState(false);
  const [hours, setHours] = useState(168);
  const [once, setOnce] = useState(false);
  const [password, setPassword] = useState("");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  const [link, setLink] = useState("");
  const [copied, setCopied] = useState(false);

  if (link)
    return (
      <Shell header={<BackHeader onBack={onBack} title="Your link is ready" />}>
        <div className="space-y-4 p-4">
          <p className="text-sm text-zinc-500">Anyone with this whole link can open it{password ? " once they also enter the password. Send the password another way" : ""}.</p>
          <div className="break-all rounded-xl border border-zinc-200 bg-zinc-50 p-3 font-mono text-xs dark:border-zinc-800 dark:bg-zinc-900" data-testid="send-link">{link}</div>
          <Button className="w-full" onClick={async () => { await navigator.clipboard.writeText(link); setCopied(true); setTimeout(() => setCopied(false), 1500); }}>
            {copied ? <><Check className="size-4" /> Copied</> : "Copy link"}
          </Button>
        </div>
      </Shell>
    );
  return (
    <Shell header={<BackHeader onBack={onBack} title="Send text by link" />}>
      <form className="space-y-3 p-4"
        onSubmit={async (e) => {
          e.preventDefault();
          setBusy(true);
          setError("");
          try {
            const r = await send<{ link: string }>({ type: "createSend", text, name, hidden, hours, maxViews: once ? 1 : null, password });
            setLink(r.link);
          } catch (err) {
            setError(err instanceof Error ? err.message : String(err));
          } finally {
            setBusy(false);
          }
        }}>
        <Field label="Text">
          <textarea autoFocus required rows={4} maxLength={100000} value={text} onChange={(e) => setText(e.target.value)}
            className="w-full rounded-lg border border-zinc-200 bg-white px-3 py-2 font-mono text-sm outline-none focus:border-zinc-400 dark:border-zinc-800 dark:bg-zinc-900 dark:focus:border-zinc-600" />
        </Field>
        <Field label="Name (optional, they see it)"><Input value={name} maxLength={200} onChange={(e) => setName(e.target.value)} /></Field>
        <div className="space-y-1">
        <span className="text-xs font-medium text-zinc-600 dark:text-zinc-400">Delete after</span>
        <div className="grid grid-cols-4 gap-1 rounded-lg bg-zinc-100 p-1 text-xs dark:bg-zinc-900" role="group" aria-label="Delete after">
          {SEND_LIFETIMES.map((l) => (
            <button key={l.hours} type="button" aria-pressed={hours === l.hours} onClick={() => setHours(l.hours)}
              className={cx("rounded-md py-1.5", hours === l.hours ? "bg-white shadow-sm dark:bg-zinc-800" : "text-zinc-500")}>{l.label}</button>
          ))}
        </div>
        </div>
        <Field label="Password (optional)"><PasswordInput autoComplete="new-password" value={password} onChange={(e) => setPassword(e.target.value)} /></Field>
        <label className="flex items-center gap-2 text-sm"><input type="checkbox" checked={once} onChange={(e) => setOnce(e.target.checked)} className="accent-emerald-600" /> Can be opened only once</label>
        <label className="flex items-center gap-2 text-sm"><input type="checkbox" checked={hidden} onChange={(e) => setHidden(e.target.checked)} className="accent-emerald-600" /> Keep the text covered at first</label>
        <ErrorText>{error}</ErrorText>
        <Button type="submit" className="w-full" loading={busy}>Create link</Button>
      </form>
    </Shell>
  );
}

createRoot(document.getElementById("root")!).render(<StrictMode><Popup /></StrictMode>);
