// SPDX-License-Identifier: AGPL-3.0-only
import { useEffect, useState } from "react";
import { ArrowLeft, Check, Eye, FileText, Hourglass, Link2, Lock, Paperclip, Pause, Play, Plus, Send as SendIcon, Trash2 } from "lucide-react";
import {
  MAX_ATTACHMENT, MAX_SEND_TEXT, encryptAttachment, newSendId, openSendOwnerData, randomBytes, sealSend, sendLink, toB64url, wipe,
  type SendContent, type SendOwnerData,
} from "@xvault/crypto";
import { api, type SendInfo } from "../lib/api";
import { formatSize } from "../lib/format";
import type { Session } from "../lib/session";
import { Modal } from "./Modal";
import { SlideToConfirm } from "./SlideToConfirm";
import { Badge, Button, ErrorText, Field, Input, PasswordInput, Spinner, Textarea, cx, errMsg } from "./ui";

interface Row {
  rec: SendInfo;
  own: SendOwnerData | null;
}

const LIFETIMES = [
  { label: "1 hour", hours: 1 },
  { label: "1 day", hours: 24 },
  { label: "3 days", hours: 72 },
  { label: "7 days", hours: 168 },
  { label: "14 days", hours: 336 },
  { label: "31 days", hours: 744 },
];

function timeLeft(iso: string): string {
  const min = Math.max(0, Math.round((Date.parse(iso) - Date.now()) / 60_000));
  if (min < 60) return `${min} min left`;
  if (min < 48 * 60) return `${Math.round(min / 60)} hours left`;
  return `${Math.round(min / 1440)} days left`;
}

const usedUp = (r: SendInfo) => r.max_views !== null && r.views >= r.max_views;

/** A link is copied to be pasted elsewhere, often minutes later, so unlike a password it stays on the clipboard. */
function CopyLink({ link, primary }: { link: string; primary?: boolean }) {
  const [done, setDone] = useState(false);
  return (
    <Button
      size="sm"
      variant={primary ? "primary" : "secondary"}
      onClick={async () => {
        await navigator.clipboard.writeText(link);
        setDone(true);
        setTimeout(() => setDone(false), 1500);
      }}
    >
      {done ? <Check className="size-4 text-emerald-500" /> : <Link2 className="size-4" />} {done ? "Copied" : "Copy link"}
    </Button>
  );
}

export function SendsPage({ session, onBack }: { session: Session; onBack: () => void }) {
  const [rows, setRows] = useState<Row[] | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [creating, setCreating] = useState(false);
  const [deleting, setDeleting] = useState<Row | null>(null);

  const open = (rec: SendInfo): Row => {
    try {
      return { rec, own: openSendOwnerData(session.account, rec.id, rec.owner_data) };
    } catch {
      return { rec, own: null };
    }
  };
  useEffect(() => {
    const load = () => api.sends().then((r) => setRows(r.sends.map(open))).catch((e) => setError(errMsg(e)));
    load();
    const t = window.setInterval(load, 30_000); // view counts change while the page is open
    return () => window.clearInterval(t);
  }, []);

  return (
    <div className="min-w-0 flex-1 overflow-y-auto">
      <div className="mx-auto max-w-4xl space-y-6 p-8">
        <div className="flex items-center gap-3">
          <Button variant="ghost" size="sm" className="w-9 px-0" onClick={onBack} aria-label="Back to vault"><ArrowLeft className="size-4" /></Button>
          <SendIcon className="size-5 text-emerald-600" />
          <h1 className="flex-1 text-xl font-semibold tracking-tight">Send</h1>
          <Button size="sm" onClick={() => setCreating(true)}><Plus className="size-4" /> New send</Button>
        </div>
        <p className="text-sm text-zinc-500">
          Share text or a file with anyone through an encrypted link. They don't need an account. The key is inside the link, so your server cannot read what you send.
        </p>
        <ErrorText error={error} />
        {!rows && !error && <Spinner label="Loading…" />}
        {rows?.length === 0 && (
          <div className="rounded-xl border border-dashed border-zinc-300 px-6 py-12 text-center text-sm text-zinc-500 dark:border-zinc-700">
            Nothing shared right now. Sends delete themselves when their time is up.
          </div>
        )}
        {!!rows?.length && (
          <ul className="divide-y divide-zinc-200 rounded-xl border border-zinc-200 bg-white dark:divide-zinc-800 dark:border-zinc-800 dark:bg-zinc-900">
            {rows.map((row) => {
              const { rec, own } = row;
              const Icon = rec.kind === "file" ? Paperclip : FileText;
              const pending = rec.kind === "file" && rec.file_size === null;
              return (
                <li key={rec.id} data-testid="send-row" className="flex flex-wrap items-center gap-3 px-4 py-3">
                  <Icon className="size-4 shrink-0 text-zinc-400" />
                  <div className="min-w-48 flex-1">
                    <div className="flex flex-wrap items-center gap-2">
                      <span className="truncate text-sm font-medium">{own?.name ?? "Unreadable send"}</span>
                      {rec.has_password && <Lock className="size-3.5 text-zinc-400" aria-label="Password protected" />}
                      {pending ? <Badge tone="warn">Upload not finished</Badge> : usedUp(rec) ? <Badge>{rec.kind === "file" ? "Download" : "View"} limit reached</Badge> : rec.disabled ? <Badge tone="warn">Paused</Badge> : <Badge tone="ok">Active</Badge>}
                    </div>
                    <div className="mt-0.5 flex flex-wrap gap-x-3 text-xs text-zinc-500">
                      <span className="inline-flex items-center gap-1"><Hourglass className="size-3" /> {timeLeft(rec.expires_at)}</span>
                      <span className="inline-flex items-center gap-1 tabular-nums"><Eye className="size-3" /> {rec.views}{rec.max_views ? ` of ${rec.max_views}` : ""} {rec.kind === "file" ? "downloads" : "views"}</span>
                      {own?.fileName && own.fileName !== own.name && <span className="truncate">{own.fileName}</span>}
                      {own?.note && <span className="truncate">{own.note}</span>}
                    </div>
                  </div>
                  {own && !pending && !usedUp(rec) && !rec.disabled && <CopyLink link={sendLink(location.origin, rec.id, own.secret)} />}
                  {!pending && !usedUp(rec) && (
                    <Button variant="ghost" size="sm" className="w-9 px-0" title={rec.disabled ? "Turn the link back on" : "Pause the link"} aria-label={rec.disabled ? "Turn the link back on" : "Pause the link"}
                      onClick={async () => {
                        try {
                          const next = open(await api.updateSend(rec.id, !rec.disabled));
                          setRows((rs) => rs?.map((x) => (x.rec.id === rec.id ? next : x)) ?? rs);
                        } catch (e) {
                          setError(errMsg(e));
                        }
                      }}>
                      {rec.disabled ? <Play className="size-4" /> : <Pause className="size-4" />}
                    </Button>
                  )}
                  <Button variant="ghost" size="sm" className="w-9 px-0" title="Delete" aria-label="Delete send" onClick={() => setDeleting(row)}><Trash2 className="size-4" /></Button>
                </li>
              );
            })}
          </ul>
        )}
      </div>
      {creating && <NewSend session={session} onClose={() => setCreating(false)} onCreated={(rec) => setRows((rs) => [open(rec), ...(rs ?? []).filter((x) => x.rec.id !== rec.id)])} />}
      {deleting && (
        <Modal title="Delete send" onClose={() => setDeleting(null)}>
          <p className="mb-4 text-sm text-zinc-500">"{deleting.own?.name ?? "This send"}" is erased from the server and its link stops working. Copies people already opened stay with them.</p>
          <SlideToConfirm label="Slide to delete" onConfirm={async () => {
            try {
              await api.deleteSend(deleting.rec.id);
              setRows((rs) => rs?.filter((x) => x.rec.id !== deleting.rec.id) ?? rs);
            } catch (e) {
              setError(errMsg(e));
            }
            setDeleting(null);
          }} />
        </Modal>
      )}
    </div>
  );
}

const pill = (on: boolean) =>
  cx("rounded-lg border px-3 py-1.5 text-sm transition-colors focus-visible:outline-2 focus-visible:outline-emerald-500",
    on ? "border-zinc-900 bg-zinc-900 text-white dark:border-white dark:bg-white dark:text-zinc-900" : "border-zinc-200 text-zinc-600 hover:bg-zinc-50 dark:border-zinc-800 dark:text-zinc-400 dark:hover:bg-zinc-800");

function Tick({ label, checked, onChange }: { label: string; checked: boolean; onChange: (v: boolean) => void }) {
  return (
    <label className="flex items-center gap-2.5 text-sm text-zinc-700 dark:text-zinc-300">
      <input type="checkbox" className="size-4 accent-emerald-600" checked={checked} onChange={(e) => onChange(e.target.checked)} /> {label}
    </label>
  );
}

function NewSend({ session, onClose, onCreated }: { session: Session; onClose: () => void; onCreated: (rec: SendInfo) => void }) {
  const [kind, setKind] = useState<"text" | "file">("text");
  const [name, setName] = useState("");
  const [text, setText] = useState("");
  const [hidden, setHidden] = useState(false);
  const [file, setFile] = useState<File | null>(null);
  const [hours, setHours] = useState<number | null>(168);
  const [until, setUntil] = useState("");
  const [maxViews, setMaxViews] = useState("");
  const [password, setPassword] = useState("");
  const [note, setNote] = useState("");
  const [showEmail, setShowEmail] = useState(false);
  const [busy, setBusy] = useState("");
  const [error, setError] = useState<string | null>(null);
  const [link, setLink] = useState<string | null>(null);

  const submit = async () => {
    setError(null);
    let created: string | null = null;
    try {
      if (kind === "text" && !text) throw new Error("Enter the text to share.");
      if (kind === "file" && !file) throw new Error("Choose a file to share.");
      if (file && kind === "file" && file.size > MAX_ATTACHMENT) throw new Error("Files are limited to 100 MB.");
      const expires = hours === null ? new Date(until) : new Date(Date.now() + hours * 3_600_000);
      if (Number.isNaN(expires.getTime())) throw new Error("Choose when the send is deleted.");
      if (expires.getTime() < Date.now() + 120_000 || expires.getTime() > Date.now() + 31 * 86_400_000) throw new Error("Choose a time within the next 31 days.");
      const limit = maxViews ? Number(maxViews) : null;
      if (limit !== null && (!Number.isInteger(limit) || limit < 1 || limit > 10_000)) throw new Error("The view limit must be a number from 1 to 10,000.");

      setBusy("Encrypting…");
      const id = newSendId();
      const content: SendContent = { v: 1, name: name.trim() || undefined, from: showEmail ? session.account.email : undefined };
      let blob: Uint8Array | null = null;
      if (kind === "text") {
        content.text = text;
        content.hidden = hidden || undefined;
      } else {
        const key = randomBytes(32);
        blob = encryptAttachment(key, id, new Uint8Array(await file!.arrayBuffer()));
        content.file = { name: file!.name, size: file!.size, mime: file!.type || "application/octet-stream", key: toB64url(key) };
        wipe(key);
      }
      const label = name.trim() || (kind === "file" ? file!.name : "Text");
      const s = await sealSend(session.account, id, content, { name: label, note: note.trim(), password: password || undefined });
      let rec = await api.createSend({ id, kind, access_key: s.access_key, has_password: !!password, data: s.data, owner_data: s.owner_data, max_views: limit, expires_at: expires.toISOString() });
      created = id;
      if (blob) {
        setBusy("Uploading…");
        rec = await api.uploadSendFile(id, blob);
      }
      onCreated(rec);
      setLink(sendLink(location.origin, id, s.secret));
    } catch (e) {
      if (created) api.deleteSend(created).catch(() => {}); // the upload failed: leave nothing half-made
      setError(errMsg(e));
    } finally {
      setBusy("");
    }
  };

  if (link)
    return (
      <Modal title="Your link is ready" onClose={onClose}>
        <div className="space-y-4">
          <p className="text-sm text-zinc-500">Anyone with this whole link can open it{password ? " once they also enter the password. Send the password another way" : ""}. You can copy it again from the list.</p>
          <Input readOnly value={link} aria-label="Send link" className="font-mono text-xs" onFocus={(e) => e.target.select()} />
          <div className="flex justify-end gap-2">
            <Button size="sm" variant="ghost" onClick={onClose}>Done</Button>
            <CopyLink link={link} primary />
          </div>
        </div>
      </Modal>
    );

  return (
    <Modal title="New send" onClose={() => !busy && onClose()}>
      <form
        className="-mx-6 max-h-[75vh] space-y-4 overflow-y-auto px-6"
        onSubmit={(e) => {
          e.preventDefault();
          submit();
        }}
      >
        <div className="flex gap-2" role="group" aria-label="What to share">
          <button type="button" aria-pressed={kind === "text"} className={cx(pill(kind === "text"), "flex flex-1 items-center justify-center gap-2")} onClick={() => setKind("text")}><FileText className="size-4" /> Text</button>
          <button type="button" aria-pressed={kind === "file"} className={cx(pill(kind === "file"), "flex flex-1 items-center justify-center gap-2")} onClick={() => setKind("file")}><Paperclip className="size-4" /> File</button>
        </div>
        {kind === "text" ? (
          <>
            <Field label="Text"><Textarea rows={4} autoFocus maxLength={MAX_SEND_TEXT} value={text} onChange={(e) => setText(e.target.value)} className="font-mono" /></Field>
            <Tick label="Keep the text covered until they choose to show it" checked={hidden} onChange={setHidden} />
          </>
        ) : (
          <Field label="File" hint="Up to 100 MB. The file and its name are encrypted before they leave this device.">
            <input type="file" onChange={(e) => setFile(e.target.files?.[0] ?? null)}
              className="block w-full rounded-lg border border-zinc-200 text-sm text-zinc-500 file:mr-3 file:h-10 file:border-0 file:bg-zinc-100 file:px-4 file:text-sm file:font-medium file:text-zinc-800 dark:border-zinc-800 dark:file:bg-zinc-800 dark:file:text-zinc-200" />
            {file && <span className="block text-xs text-zinc-500">{formatSize(file.size)}</span>}
          </Field>
        )}
        <Field label="Name (optional)" hint="The person you send it to sees this."><Input value={name} maxLength={200} onChange={(e) => setName(e.target.value)} /></Field>
        <div className="space-y-1.5">
          <span className="text-sm font-medium text-zinc-700 dark:text-zinc-300">Delete after</span>
          <div className="flex flex-wrap gap-1.5" role="group" aria-label="Delete after">
            {LIFETIMES.map((l) => <button key={l.hours} type="button" aria-pressed={hours === l.hours} className={pill(hours === l.hours)} onClick={() => setHours(l.hours)}>{l.label}</button>)}
            <button type="button" aria-pressed={hours === null} className={pill(hours === null)} onClick={() => setHours(null)}>Custom</button>
          </div>
          {hours === null && <Input type="datetime-local" aria-label="Delete at" value={until} onChange={(e) => setUntil(e.target.value)} />}
        </div>
        <Field label={kind === "file" ? "Download limit (optional)" : "View limit (optional)"} hint="The content is erased after this many. Use 1 for one-time links.">
          <Input type="number" min={1} max={10000} inputMode="numeric" placeholder="No limit" value={maxViews} onChange={(e) => setMaxViews(e.target.value)} />
        </Field>
        <Field label="Password (optional)" hint="Send it separately from the link."><PasswordInput autoComplete="new-password" value={password} onChange={(e) => setPassword(e.target.value)} /></Field>
        <Field label="Private note (optional)" hint="Only you see this."><Input value={note} maxLength={500} onChange={(e) => setNote(e.target.value)} /></Field>
        <Tick label="Show them my email address" checked={showEmail} onChange={setShowEmail} />
        <ErrorText error={error} />
        <div className="sticky bottom-0 -mx-6 flex justify-end gap-2 border-t border-zinc-200 bg-white px-6 pt-3 dark:border-zinc-800 dark:bg-zinc-900">
          <Button type="button" variant="ghost" onClick={onClose} disabled={!!busy}>Cancel</Button>
          <Button type="submit" loading={!!busy}>{busy || "Create link"}</Button>
        </div>
      </form>
    </Modal>
  );
}
