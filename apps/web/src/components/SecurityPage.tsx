// SPDX-License-Identifier: AGPL-3.0-only
import { useEffect, useState } from "react";
import { ArrowLeft, DatabaseBackup, Download, Fingerprint, History, KeyRound, Plus, ShieldCheck, Trash2 } from "lucide-react";
import { api, type BackupInfo, type PasskeyInfo } from "../lib/api";
import { addPasskey, passkeysSupported } from "../lib/passkey";
import type { Session } from "../lib/session";
import { ActivityLog } from "./Activity";
import { Modal } from "./Modal";
import { SlideToConfirm } from "./SlideToConfirm";
import { Badge, Button, ErrorText, Field, Input, PasswordInput, Spinner, cx, errMsg } from "./ui";

type Tab = "activity" | "passkeys" | "backups";

export function SecurityPage({ session, onBack }: { session: Session; onBack: () => void }) {
  const [tab, setTab] = useState<Tab>("activity");
  const tabs: { id: Tab; label: string; icon: typeof History }[] = [
    { id: "activity", label: "Activity", icon: History },
    { id: "passkeys", label: "Passkeys", icon: Fingerprint },
    ...(session.isOwner ? [{ id: "backups" as Tab, label: "Backups", icon: DatabaseBackup }] : []),
  ];
  return (
    <div className="min-w-0 flex-1 overflow-y-auto">
      <div className="mx-auto max-w-4xl space-y-6 p-8">
        <div className="flex items-center gap-3">
          <Button variant="ghost" size="sm" className="w-9 px-0" onClick={onBack} aria-label="Back to vault"><ArrowLeft className="size-4" /></Button>
          <ShieldCheck className="size-5 text-emerald-600" />
          <h1 className="text-xl font-semibold tracking-tight">Security</h1>
        </div>
        <div role="tablist" className="flex gap-1 border-b border-zinc-200 dark:border-zinc-800">
          {tabs.map((t) => (
            <button key={t.id} role="tab" aria-selected={tab === t.id} onClick={() => setTab(t.id)}
              className={cx("-mb-px flex items-center gap-2 border-b-2 px-3 py-2 text-sm",
                tab === t.id ? "border-zinc-900 font-medium text-zinc-900 dark:border-white dark:text-white" : "border-transparent text-zinc-500 hover:text-zinc-800 dark:hover:text-zinc-200")}>
              <t.icon className="size-4" /> {t.label}
            </button>
          ))}
        </div>
        {tab === "activity" && <ActivityLog />}
        {tab === "passkeys" && <Passkeys session={session} />}
        {tab === "backups" && <Backups />}
      </div>
    </div>
  );
}

function Passkeys({ session }: { session: Session }) {
  const [list, setList] = useState<PasskeyInfo[] | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [adding, setAdding] = useState(false);
  const [removing, setRemoving] = useState<PasskeyInfo | null>(null);
  const load = () => api.passkeys().then((r) => setList(r.passkeys), (e) => setError(errMsg(e)));
  useEffect(() => void load(), []);
  const supported = passkeysSupported();
  return (
    <div className="space-y-4">
      <p className="max-w-2xl text-sm text-zinc-500">
        Unlock with a YubiKey, Windows Hello, Touch ID or a phone instead of typing your master password. The passkey's secret (WebAuthn PRF) unlocks your keys on
        this device; the server only checks the signature and never sees that secret. The same passkey also unlocks the browser extension. Your master password keeps working, and you need it to add a passkey.
      </p>
      {!supported && <ErrorText error="Passkeys need a browser with WebAuthn and the vault on HTTPS." />}
      <ErrorText error={error} />
      {!list ? <Spinner /> : (
        <div className="divide-y divide-zinc-100 overflow-hidden rounded-xl border border-zinc-200 dark:divide-zinc-800 dark:border-zinc-800">
          {list.map((p) => (
            <div key={p.id} className="flex items-center gap-3 px-4 py-3">
              <KeyRound className="size-4 text-zinc-400" />
              <div className="min-w-0 flex-1">
                <div className="truncate text-sm font-medium">{p.name}</div>
                <div className="text-xs text-zinc-500">
                  Added {new Date(p.created_at).toLocaleDateString()} · {p.last_used_at ? `last used ${new Date(p.last_used_at).toLocaleString()}` : "not used yet"}
                </div>
              </div>
              <Button variant="ghost" size="sm" className="text-red-600" onClick={() => setRemoving(p)} aria-label={`Remove ${p.name}`}><Trash2 className="size-4" /></Button>
            </div>
          ))}
          {list.length === 0 && <div className="px-4 py-6 text-center text-sm text-zinc-500">No passkeys yet.</div>}
        </div>
      )}
      <Button onClick={() => setAdding(true)} disabled={!supported}><Plus className="size-4" /> Add a passkey</Button>
      {adding && <AddPasskeyModal session={session} onClose={() => setAdding(false)} onAdded={() => { setAdding(false); load(); }} />}
      {removing && (
        <Modal title="Remove passkey?" onClose={() => setRemoving(null)}>
          <div className="space-y-4">
            <p className="text-sm text-zinc-500">"{removing.name}" will no longer unlock xVault. You can add it again later.</p>
            <SlideToConfirm label="Slide to remove" onConfirm={async () => {
              try {
                await api.deletePasskey(removing.id);
              } catch (e) {
                setError(errMsg(e));
              }
              setRemoving(null);
              load();
            }} />
          </div>
        </Modal>
      )}
    </div>
  );
}

function AddPasskeyModal({ session, onClose, onAdded }: { session: Session; onClose: () => void; onAdded: () => void }) {
  const [name, setName] = useState(() => {
    const ua = navigator.userAgent;
    return ua.includes("Windows") ? "Windows Hello or security key" : ua.includes("Mac") ? "Mac or security key" : "Security key";
  });
  const [pw, setPw] = useState("");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  return (
    <Modal title="Add a passkey" onClose={onClose}>
      <form className="space-y-4" onSubmit={async (e) => {
        e.preventDefault();
        setBusy(true);
        setError(null);
        try {
          await addPasskey(session.account, name.trim(), pw);
          onAdded();
        } catch (err) {
          setError(err instanceof DOMException && err.name === "NotAllowedError" ? "The passkey prompt was closed or timed out." : errMsg(err));
          setBusy(false);
        }
      }}>
        <Field label="Name"><Input value={name} onChange={(e) => setName(e.target.value)} maxLength={60} required /></Field>
        <Field label="Master password"><PasswordInput value={pw} onChange={(e) => setPw(e.target.value)} autoComplete="current-password" required autoFocus /></Field>
        <p className="text-xs text-zinc-500">Your browser asks you to touch the key or confirm with your PIN or fingerprint, usually twice.</p>
        <ErrorText error={error} />
        <div className="flex justify-end gap-2">
          <Button type="button" variant="ghost" onClick={onClose}>Cancel</Button>
          <Button type="submit" loading={busy}><Fingerprint className="size-4" /> Add passkey</Button>
        </div>
      </form>
    </Modal>
  );
}

const size = (n: number) => (n < 1024 ? `${n} B` : n < 1 << 20 ? `${(n / 1024).toFixed(1)} KB` : `${(n / (1 << 20)).toFixed(1)} MB`);

function Backups() {
  const [data, setData] = useState<{ backups: BackupInfo[]; interval_hours: number; keep: number; dir: string } | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);
  const load = () => api.backups().then(setData, (e) => setError(errMsg(e)));
  useEffect(() => void load(), []);
  if (!data) return error ? <ErrorText error={error} /> : <Spinner />;
  return (
    <div className="space-y-4">
      <p className="max-w-2xl text-sm text-zinc-500">
        {data.interval_hours > 0 ? `The server backs up every ${data.interval_hours} hours and keeps the last ${data.keep}.` : "Scheduled backups are off (XVAULT_BACKUP_INTERVAL_HOURS=0)."}{" "}
        Each backup is encrypted with the server's sealed key, so it opens only with your unseal shares, and it is read back right after it is written to prove it
        restores. Download one now and then and keep it off this server.
      </p>
      <div className="flex gap-2">
        <Button loading={busy} onClick={async () => {
          setBusy(true);
          setError(null);
          try {
            await api.runBackup();
          } catch (e) {
            setError(errMsg(e));
          }
          setBusy(false);
          load();
        }}><DatabaseBackup className="size-4" /> Back up now</Button>
      </div>
      <ErrorText error={error} />
      <div className="divide-y divide-zinc-100 overflow-hidden rounded-xl border border-zinc-200 dark:divide-zinc-800 dark:border-zinc-800">
        {data.backups.map((b) => (
          <div key={b.name} className="flex items-center gap-3 px-4 py-3">
            <div className="min-w-0 flex-1">
              <div className="flex items-center gap-2 text-sm font-medium">
                {new Date(b.created).toLocaleString()}
                {b.verified ? <Badge tone="ok">Restore test passed</Badge> : <Badge tone="danger">{b.error ? "Restore test failed" : "Not checked"}</Badge>}
              </div>
              <div className="text-xs text-zinc-500">
                {size(b.size)} · {Object.values(b.rows ?? {}).reduce((a, n) => a + n, 0)} rows · {b.attachments} attachment{b.attachments === 1 ? "" : "s"}
                {b.error && <span className="text-red-600"> · {b.error}</span>}
              </div>
            </div>
            <Button variant="ghost" size="sm" aria-label={`Download backup from ${new Date(b.created).toLocaleString()}`} onClick={async () => {
              try {
                const blob = await api.downloadBackup(b.name);
                const a = document.createElement("a");
                a.href = URL.createObjectURL(blob);
                a.download = b.name;
                a.click();
                setTimeout(() => URL.revokeObjectURL(a.href), 10_000);
              } catch (e) {
                setError(errMsg(e));
              }
            }}><Download className="size-4" /></Button>
          </div>
        ))}
        {data.backups.length === 0 && <div className="px-4 py-6 text-center text-sm text-zinc-500">No backups yet.</div>}
      </div>
      <details className="rounded-xl border border-zinc-200 p-4 text-sm dark:border-zinc-800">
        <summary className="cursor-pointer font-medium">How to restore</summary>
        <ol className="mt-3 list-decimal space-y-1.5 pl-5 text-zinc-600 dark:text-zinc-400">
          <li>Deploy xVault fresh (new, empty database). Do not initialize it.</li>
          <li>Copy the backup into the api container's /data volume, then run <code className="rounded bg-zinc-100 px-1 dark:bg-zinc-800">xvault restore /data/xvault-….xvbak</code> in the api container (Dokploy: the container's Terminal).</li>
          <li>Restart the api container and unseal with the shares of the server the backup came from. The data loads during the unseal; everyone signs in again.</li>
        </ol>
      </details>
    </div>
  );
}
