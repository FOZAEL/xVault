// SPDX-License-Identifier: AGPL-3.0-only
import { useRef, useState } from "react";
import { Archive, ArchiveRestore, ArrowRightLeft, Download, FileDown, History, Paperclip, Pencil, RotateCcw, Star, Trash2, X } from "lucide-react";
import {
  expiryState, itemExpiry, templateFor, toDotenv, type FieldDef, type Item, type ItemRecord,
} from "@xvault/crypto";
import { iconFor } from "../lib/icons";
import { Badge, Button, CopyButton, cx } from "./ui";
import { TotpCode } from "./Totp";
import { Modal } from "./Modal";
import { SlideToConfirm } from "./SlideToConfirm";

export interface Row {
  rec: ItemRecord;
  plain: Item | null;
}

export function ItemIcon({ type, className }: { type?: string; className?: string }) {
  const Icon = iconFor(type);
  return (
    <div className={cx("flex size-9 shrink-0 items-center justify-center rounded-lg border border-zinc-200 bg-white dark:border-zinc-800 dark:bg-zinc-900", className)}>
      <Icon className="size-4 text-zinc-500" />
    </div>
  );
}

export function ExpiryBadge({ item }: { item: Item }) {
  const st = expiryState(item);
  if (!st) return null;
  const d = itemExpiry(item)!;
  const label = st === "expired" ? "Expired" : st === "1d" ? "Expires today" : `Expires ${d.toLocaleDateString()}`;
  return <Badge tone={st === "expired" || st === "1d" ? "danger" : "warn"}>{label}</Badge>;
}

function fmtSize(n: number) {
  return n < 1024 ? `${n} B` : n < 1048576 ? `${(n / 1024).toFixed(1)} KB` : `${(n / 1048576).toFixed(1)} MB`;
}

function FieldRow({
  label, value, kind, reprompt, onReveal,
}: { label: string; value: string; kind: FieldDef["kind"] | "boolean"; reprompt?: boolean; onReveal: () => Promise<boolean> }) {
  const secret = kind === "hidden" || kind === "multiline-hidden";
  const [shown, setShown] = useState(!secret);
  const multi = kind === "multiline" || kind === "multiline-hidden";
  const toggle = async () => {
    if (!shown && reprompt && !(await onReveal())) return;
    setShown((s) => !s);
  };
  let body: React.ReactNode;
  if (kind === "totp") body = <TotpCode secret={value} />;
  else if (kind === "url")
    body = (
      <a href={/^https?:\/\//i.test(value) ? value : `https://${value}`} target="_blank" rel="noreferrer noopener" className="truncate text-sm text-emerald-700 hover:underline dark:text-emerald-400">
        {value}
      </a>
    );
  else if (kind === "date") body = <span className="text-sm">{new Date(value + "T00:00:00").toLocaleDateString()}</span>;
  else if (kind === "boolean") body = <span className="text-sm">{value === "true" ? "Yes" : "No"}</span>;
  else if (secret && !shown)
    body = (
      <button type="button" onClick={toggle} className="font-mono text-sm tracking-widest text-zinc-500 hover:text-zinc-800 dark:hover:text-zinc-200">
        ••••••••••••
      </button>
    );
  else
    body = (
      <div
        onClick={secret ? toggle : undefined}
        className={cx("text-sm", multi ? "max-h-64 overflow-auto whitespace-pre-wrap break-all font-mono text-xs" : "truncate", secret && "cursor-pointer font-mono")}
      >
        {value}
      </div>
    );
  return (
    <div className="flex items-start gap-3 border-b border-zinc-100 px-5 py-3 last:border-0 dark:border-zinc-800">
      <div className="min-w-0 flex-1">
        <div className="mb-0.5 text-xs text-zinc-500">{label}</div>
        {body}
      </div>
      {kind !== "totp" && kind !== "boolean" && (
        <CopyButton
          value={value}
          label={`Copy ${label.toLowerCase()}`}
        />
      )}
    </div>
  );
}

export function ItemView({
  row, canWrite, onEdit, onDelete, onRestore, onPurge, onFavorite, onArchive, onHistory, onMove, onAttach, onDownload, onRemoveAttachment, reprompt,
}: {
  onMove?: () => void;
  row: Row;
  canWrite: boolean;
  onEdit: () => void;
  onDelete: () => Promise<void>;
  onRestore: () => Promise<void>;
  onPurge: () => Promise<void>;
  onFavorite: () => Promise<void>;
  onArchive: () => Promise<void>;
  onHistory: () => void;
  onAttach: (f: File) => Promise<void>;
  onDownload: (id: string) => Promise<void>;
  onRemoveAttachment: (id: string) => Promise<void>;
  reprompt: () => Promise<boolean>;
}) {
  const p = row.plain;
  const [busy, setBusy] = useState<string | null>(null);
  const [confirm, setConfirm] = useState<"del" | "purge" | null>(null);
  const [err, setErr] = useState<string | null>(null);
  const fileRef = useRef<HTMLInputElement>(null);
  const run = (key: string, fn: () => Promise<void>) => async () => {
    setBusy(key);
    setErr(null);
    try {
      await fn();
    } catch (e) {
      setErr(e instanceof Error ? e.message : String(e));
    } finally {
      setBusy(null);
    }
  };
  if (!p) return <div className="p-8 text-sm text-zinc-500">This item could not be decrypted with your keys.</div>;
  const t = templateFor(p.type);
  const trashed = !!row.rec.deleted_at;
  const fields = t.fields.filter((f) => p.fields?.[f.key]);
  const dotenv = p.type === "secret" && p.custom?.length ? toDotenv(p) : "";

  return (
    <div className="mx-auto max-w-2xl p-8">
      <div className="flex items-start gap-4">
        <ItemIcon type={p.type} className="size-11" />
        <div className="min-w-0 flex-1">
          <h2 className="truncate text-xl font-semibold tracking-tight">{p.name || "Untitled"}</h2>
          <div className="mt-1 flex flex-wrap items-center gap-2 text-sm text-zinc-500">
            {t.label}
            {trashed && <Badge>In trash</Badge>}
            <ExpiryBadge item={p} />
            {p.vault_only && <Badge>Vault only</Badge>}
            {p.archived && <Badge>Archived</Badge>}
            {p.tags?.map((t) => <Badge key={t}>#{t}</Badge>)}
          </div>
        </div>
        <div className="flex gap-1">
          {trashed ? (
            canWrite && (
              <>
                <Button variant="secondary" size="sm" onClick={run("restore", onRestore)} loading={busy === "restore"}>
                  <RotateCcw className="size-4" /> Restore
                </Button>
                <Button variant="ghost" size="sm" onClick={() => setConfirm("purge")} loading={busy === "purge"} className="text-red-600">
                  Delete forever
                </Button>
              </>
            )
          ) : (
            <>
              <Button variant="ghost" size="sm" onClick={run("fav", onFavorite)} aria-label="Favorite" disabled={!canWrite}>
                <Star className={cx("size-4", p.favorite && "fill-amber-400 text-amber-400")} />
              </Button>
              {canWrite && (
                <Button variant="ghost" size="sm" onClick={run("archive", onArchive)} loading={busy === "archive"}
                  aria-label={p.archived ? "Unarchive" : "Archive"} title={p.archived ? "Unarchive (back to the main list)" : "Archive (hide from the main list; still filled on its site)"}>
                  {p.archived ? <ArchiveRestore className="size-4" /> : <Archive className="size-4" />}
                </Button>
              )}
              <Button variant="ghost" size="sm" onClick={onHistory} aria-label="History" title="History">
                <History className="size-4" />
              </Button>
              {canWrite && (
                <>
                  <Button variant="secondary" size="sm" onClick={onEdit}>
                    <Pencil className="size-4" /> Edit
                  </Button>
                  {onMove && (
                    <Button variant="ghost" size="sm" onClick={onMove} aria-label="Move to workspace" title="Move to workspace">
                      <ArrowRightLeft className="size-4" />
                    </Button>
                  )}
                  <Button variant="ghost" size="sm" onClick={() => setConfirm("del")} aria-label="Move to trash" title="Move to trash">
                    <Trash2 className="size-4" />
                  </Button>
                </>
              )}
            </>
          )}
        </div>
      </div>

      {err && <p className="mt-4 rounded-lg bg-red-50 px-3 py-2 text-sm text-red-700 dark:bg-red-950/50 dark:text-red-300">{err}</p>}

      {(fields.length > 0 || (p.urls?.length ?? 0) > 0) && (
        <div className="mt-6 overflow-hidden rounded-xl border border-zinc-200 bg-white dark:border-zinc-800 dark:bg-zinc-900">
          {fields.map((f) => (
            <FieldRow key={f.key} label={f.label} value={p.fields![f.key]!} kind={f.kind} reprompt={f.reprompt} onReveal={reprompt} />
          ))}
          {(p.urls ?? []).filter(Boolean).map((u, i) => (
            <FieldRow key={`u${i}`} label="Website" value={u} kind="url" onReveal={reprompt} />
          ))}
        </div>
      )}

      {(p.custom?.length ?? 0) > 0 && (
        <section className="mt-6">
          <div className="mb-2 flex items-center justify-between">
            <h3 className="text-xs font-medium uppercase tracking-wider text-zinc-400">Custom fields</h3>
            {dotenv && <CopyButton value={dotenv} label="Copy as .env" />}
          </div>
          <div className="overflow-hidden rounded-xl border border-zinc-200 bg-white dark:border-zinc-800 dark:bg-zinc-900">
            {p.custom!.map((c, i) => (
              <FieldRow key={i} label={c.name || "Unnamed"} value={c.value} kind={c.kind === "hidden" ? "hidden" : c.kind === "url" ? "url" : c.kind === "date" ? "date" : c.kind === "boolean" ? "boolean" : "text"} onReveal={reprompt} />
            ))}
          </div>
        </section>
      )}

      {p.notes && (
        <section className="mt-6">
          <h3 className="mb-2 text-xs font-medium uppercase tracking-wider text-zinc-400">Notes</h3>
          <div className="whitespace-pre-wrap rounded-xl border border-zinc-200 bg-white px-5 py-4 text-sm dark:border-zinc-800 dark:bg-zinc-900">{p.notes}</div>
        </section>
      )}

      <section className="mt-6">
        <div className="mb-2 flex items-center justify-between">
          <h3 className="text-xs font-medium uppercase tracking-wider text-zinc-400">Attachments</h3>
          {canWrite && !trashed && (
            <>
              <input
                ref={fileRef}
                type="file"
                className="hidden"
                onChange={(e) => {
                  const f = e.target.files?.[0];
                  e.target.value = "";
                  if (f) run("attach", () => onAttach(f))();
                }}
              />
              <Button variant="ghost" size="sm" onClick={() => fileRef.current?.click()} loading={busy === "attach"}>
                <Paperclip className="size-4" /> Add file
              </Button>
            </>
          )}
        </div>
        {(p.attachments?.length ?? 0) === 0 ? (
          <p className="text-sm text-zinc-500">No files. Files are encrypted on this device before upload (up to 100 MB).</p>
        ) : (
          <ul className="overflow-hidden rounded-xl border border-zinc-200 bg-white dark:border-zinc-800 dark:bg-zinc-900">
            {p.attachments!.map((a) => (
              <li key={a.id} className="flex items-center gap-3 border-b border-zinc-100 px-5 py-2.5 last:border-0 dark:border-zinc-800">
                <FileDown className="size-4 text-zinc-400" />
                <span className="min-w-0 flex-1 truncate text-sm">{a.name}</span>
                <span className="text-xs text-zinc-500">{fmtSize(a.size)}</span>
                <Button variant="ghost" size="sm" onClick={run(`dl${a.id}`, () => onDownload(a.id))} loading={busy === `dl${a.id}`} aria-label="Download">
                  <Download className="size-4" />
                </Button>
                {canWrite && !trashed && (
                  <Button variant="ghost" size="sm" onClick={run(`rm${a.id}`, () => onRemoveAttachment(a.id))} aria-label="Remove file">
                    <X className="size-4" />
                  </Button>
                )}
              </li>
            ))}
          </ul>
        )}
      </section>

      {(p.password_history?.length ?? 0) > 0 && (
        <section className="mt-6">
          <h3 className="mb-2 text-xs font-medium uppercase tracking-wider text-zinc-400">Password history</h3>
          <div className="overflow-hidden rounded-xl border border-zinc-200 bg-white dark:border-zinc-800 dark:bg-zinc-900">
            {p.password_history!.map((h, i) => (
              <FieldRow key={i} label={`Changed ${new Date(h.changed).toLocaleString()}`} value={h.password} kind="hidden" onReveal={reprompt} />
            ))}
          </div>
        </section>
      )}

      <p className="mt-6 text-xs text-zinc-400">
        Revision {row.rec.revision} · created {new Date(row.rec.created_at).toLocaleDateString()} · updated {new Date(row.rec.updated_at).toLocaleString()}
      </p>
      {confirm && (
        <Modal title={confirm === "del" ? "Move to trash?" : "Delete forever?"} onClose={() => setConfirm(null)}>
          <div className="space-y-4">
            <p className="text-sm text-zinc-600 dark:text-zinc-400">
              {confirm === "del"
                ? <>"{p.name || "Untitled"}" goes to Trash. You can restore it for 30 days.</>
                : <>"{p.name || "Untitled"}" and its history and attachments are deleted for good. This cannot be undone.</>}
            </p>
            <SlideToConfirm
              label={confirm === "del" ? "Slide to move to trash" : "Slide to delete forever"}
              onConfirm={async () => {
                const which = confirm;
                setConfirm(null);
                await run(which, which === "del" ? onDelete : onPurge)();
              }}
            />
          </div>
        </Modal>
      )}
    </div>
  );
}
