// SPDX-License-Identifier: AGPL-3.0-only
import { useCallback, useEffect, useMemo, useState } from "react";
import {
  FileText, Globe, KeyRound, Lock, LogOut, Plus, RotateCcw, Search, ShieldOff, Star, Trash2, Wand2, Pencil, Layers, UserCog,
} from "lucide-react";
import {
  decryptItem, encryptItem, uuidv7, deriveLogin, rewrapForNewPassword, wipe, DEFAULT_KDF,
  type ItemPlain, type ItemRecord, type ItemType, type KdfParams, type UnlockedWorkspace,
} from "@xvault/crypto";
import { api, setToken } from "../lib/api";
import { generatePassword, estimateBits } from "../lib/generator";
import type { Session } from "../lib/session";
import { Modal } from "../components/Modal";
import { Button, CopyButton, ErrorText, Field, Input, Logo, PasswordInput, Spinner, cx, errMsg } from "../components/ui";

type Filter = "all" | "favorites" | "login" | "note" | "trash";

interface Row {
  rec: ItemRecord;
  plain: ItemPlain | null; // null = failed to decrypt
}

const AUTO_LOCK_MS = 15 * 60 * 1000;

export function VaultScreen({ session, onLock, onSealed }: { session: Session; onLock: () => void; onSealed: () => void }) {
  const ws = session.account.workspaces[0] as UnlockedWorkspace;
  const [rows, setRows] = useState<Row[] | null>(null);
  const [filter, setFilter] = useState<Filter>("all");
  const [query, setQuery] = useState("");
  const [selected, setSelected] = useState<string | null>(null);
  const [editing, setEditing] = useState<{ id: string | null; draft: ItemPlain } | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [modal, setModal] = useState<"seal" | "password" | null>(null);

  const decrypt = useCallback(
    (rec: ItemRecord): Row => {
      const w = session.account.workspaces.find((x) => x.id === rec.workspace_id);
      try {
        return { rec, plain: w ? decryptItem(w, rec) : null };
      } catch {
        return { rec, plain: null };
      }
    },
    [session],
  );

  const load = useCallback(async () => {
    try {
      const res = await api.sync();
      setRows(res.items.map(decrypt));
    } catch (e) {
      setError(errMsg(e));
    }
  }, [decrypt]);

  useEffect(() => {
    load();
  }, [load]);

  // Auto-lock after inactivity.
  useEffect(() => {
    let t = window.setTimeout(onLock, AUTO_LOCK_MS);
    const reset = () => {
      window.clearTimeout(t);
      t = window.setTimeout(onLock, AUTO_LOCK_MS);
    };
    const evs = ["mousemove", "keydown", "mousedown", "touchstart"];
    evs.forEach((e) => window.addEventListener(e, reset, { passive: true }));
    return () => {
      window.clearTimeout(t);
      evs.forEach((e) => window.removeEventListener(e, reset));
    };
  }, [onLock]);

  const upsert = (rec: ItemRecord) =>
    setRows((rs) => {
      const r = decrypt(rec);
      const list = rs ?? [];
      return list.some((x) => x.rec.id === rec.id) ? list.map((x) => (x.rec.id === rec.id ? r : x)) : [...list, r];
    });

  const visible = useMemo(() => {
    const q = query.trim().toLowerCase();
    return (rows ?? [])
      .filter((r) => (filter === "trash" ? !!r.rec.deleted_at : !r.rec.deleted_at))
      .filter((r) => {
        if (!r.plain) return filter === "all";
        if (filter === "favorites") return !!r.plain.favorite;
        if (filter === "login" || filter === "note") return r.plain.type === filter;
        return true;
      })
      .filter((r) => {
        if (!q) return true;
        const p = r.plain;
        if (!p) return false;
        return [p.name, p.login?.username, ...(p.login?.urls ?? []), p.notes].some((s) => s?.toLowerCase().includes(q));
      })
      .sort((a, b) => (a.plain?.name ?? "").localeCompare(b.plain?.name ?? ""));
  }, [rows, filter, query]);

  const current = rows?.find((r) => r.rec.id === selected) ?? null;

  const save = async (id: string | null, draft: ItemPlain) => {
    if (id) {
      const row = rows!.find((r) => r.rec.id === id)!;
      const enc = encryptItem(ws, id, draft, row.rec.wrapped_item_key);
      upsert(await api.updateItem(id, { revision: row.rec.revision, ...enc }));
    } else {
      const newId = uuidv7();
      const enc = encryptItem(ws, newId, draft);
      upsert(await api.createItem({ id: newId, workspace_id: ws.id, ...enc }));
      setSelected(newId);
    }
    setEditing(null);
  };

  const counts = useMemo(() => {
    const live = (rows ?? []).filter((r) => !r.rec.deleted_at);
    return {
      all: live.length,
      favorites: live.filter((r) => r.plain?.favorite).length,
      login: live.filter((r) => r.plain?.type === "login").length,
      note: live.filter((r) => r.plain?.type === "note").length,
      trash: (rows ?? []).length - live.length,
    };
  }, [rows]);

  const nav: { id: Filter; label: string; icon: typeof Layers }[] = [
    { id: "all", label: "All items", icon: Layers },
    { id: "favorites", label: "Favorites", icon: Star },
    { id: "login", label: "Logins", icon: Globe },
    { id: "note", label: "Secure notes", icon: FileText },
    { id: "trash", label: "Trash", icon: Trash2 },
  ];

  return (
    <div className="flex h-full">
      {/* Sidebar */}
      <aside className="flex w-60 shrink-0 flex-col border-r border-zinc-200 bg-white px-3 py-4 dark:border-zinc-800 dark:bg-zinc-900">
        <Logo className="px-2" />
        <div className="mt-6 px-2 text-xs font-medium uppercase tracking-wider text-zinc-400">{ws.meta.name}</div>
        <nav className="mt-2 space-y-0.5">
          {nav.map((n) => (
            <button
              key={n.id}
              onClick={() => {
                setFilter(n.id);
                setSelected(null);
                setEditing(null);
              }}
              className={cx(
                "flex w-full items-center gap-2.5 rounded-lg px-2 py-1.5 text-sm",
                filter === n.id
                  ? "bg-zinc-100 font-medium text-zinc-900 dark:bg-zinc-800 dark:text-white"
                  : "text-zinc-600 hover:bg-zinc-50 dark:text-zinc-400 dark:hover:bg-zinc-800/50",
              )}
            >
              <n.icon className="size-4" />
              <span className="flex-1 text-left">{n.label}</span>
              <span className="text-xs text-zinc-400">{counts[n.id] || ""}</span>
            </button>
          ))}
        </nav>
        <div className="mt-auto space-y-0.5 border-t border-zinc-200 pt-3 dark:border-zinc-800">
          <div className="truncate px-2 pb-2 text-xs text-zinc-500">{session.account.email}</div>
          <Button variant="ghost" size="sm" className="w-full justify-start" onClick={() => setModal("password")}>
            <UserCog className="size-4" /> Change password
          </Button>
          {session.isOwner && (
            <Button variant="ghost" size="sm" className="w-full justify-start" onClick={() => setModal("seal")}>
              <ShieldOff className="size-4" /> Seal server
            </Button>
          )}
          <Button variant="ghost" size="sm" className="w-full justify-start" onClick={onLock}>
            <Lock className="size-4" /> Lock
          </Button>
        </div>
      </aside>

      {/* List */}
      <section className="flex w-80 shrink-0 flex-col border-r border-zinc-200 dark:border-zinc-800">
        <div className="flex gap-2 p-3">
          <div className="relative flex-1">
            <Search className="pointer-events-none absolute left-3 top-1/2 size-4 -translate-y-1/2 text-zinc-400" />
            <Input value={query} onChange={(e) => setQuery(e.target.value)} placeholder="Search vault" className="pl-9" />
          </div>
          <NewMenu
            onNew={(type) => {
              setSelected(null);
              setEditing({ id: null, draft: type === "login" ? { type, name: "", login: { username: "", password: "", urls: [""] } } : { type, name: "", notes: "" } });
            }}
          />
        </div>
        <div className="flex-1 overflow-y-auto px-2 pb-3">
          {!rows && <Spinner label="Decrypting…" />}
          {rows && visible.length === 0 && (
            <p className="px-3 py-10 text-center text-sm text-zinc-500">{filter === "trash" ? "Trash is empty." : query ? "No matches." : "No items yet."}</p>
          )}
          {visible.map((r) => (
            <button
              key={r.rec.id}
              onClick={() => {
                setSelected(r.rec.id);
                setEditing(null);
              }}
              className={cx(
                "flex w-full items-center gap-3 rounded-lg px-3 py-2.5 text-left",
                selected === r.rec.id ? "bg-zinc-100 dark:bg-zinc-800" : "hover:bg-zinc-50 dark:hover:bg-zinc-900",
              )}
            >
              <ItemIcon type={r.plain?.type} />
              <div className="min-w-0 flex-1">
                <div className="truncate text-sm font-medium">{r.plain?.name || (r.plain ? "Untitled" : "Unreadable item")}</div>
                <div className="truncate text-xs text-zinc-500">
                  {r.plain?.type === "login" ? r.plain.login?.username || r.plain.login?.urls?.[0] : r.plain?.notes?.split("\n")[0]}
                </div>
              </div>
              {r.plain?.favorite && <Star className="size-3.5 fill-amber-400 text-amber-400" />}
            </button>
          ))}
        </div>
      </section>

      {/* Detail */}
      <main className="min-w-0 flex-1 overflow-y-auto">
        <ErrorText error={error} />
        {editing ? (
          <ItemEditor
            initial={editing.draft}
            isNew={!editing.id}
            onCancel={() => setEditing(null)}
            onSave={(d) => save(editing.id, d)}
          />
        ) : current ? (
          <ItemView
            row={current}
            onEdit={() => current.plain && setEditing({ id: current.rec.id, draft: structuredClone(current.plain) })}
            onDelete={async () => {
              upsert(await api.deleteItem(current.rec.id));
              setSelected(null);
            }}
            onRestore={async () => upsert(await api.restoreItem(current.rec.id))}
            onFavorite={async () => {
              if (!current.plain) return;
              const d = { ...current.plain, favorite: !current.plain.favorite };
              await save(current.rec.id, d);
            }}
          />
        ) : (
          <div className="flex h-full flex-col items-center justify-center gap-2 text-sm text-zinc-500">
            <KeyRound className="size-8 text-zinc-300 dark:text-zinc-700" />
            Select an item, or create one with +.
          </div>
        )}
      </main>

      {modal === "seal" && <SealModal session={session} onClose={() => setModal(null)} onSealed={onSealed} />}
      {modal === "password" && <PasswordModal session={session} onClose={() => setModal(null)} />}
    </div>
  );
}

function ItemIcon({ type }: { type?: ItemType }) {
  const Icon = type === "note" ? FileText : type === "login" ? Globe : KeyRound;
  return (
    <div className="flex size-9 shrink-0 items-center justify-center rounded-lg border border-zinc-200 bg-white dark:border-zinc-800 dark:bg-zinc-900">
      <Icon className="size-4 text-zinc-500" />
    </div>
  );
}

function NewMenu({ onNew }: { onNew: (t: ItemType) => void }) {
  const [open, setOpen] = useState(false);
  return (
    <div className="relative">
      <Button className="w-10 px-0" onClick={() => setOpen((o) => !o)} aria-label="New item">
        <Plus className="size-4" />
      </Button>
      {open && (
        <div className="absolute right-0 z-10 mt-1 w-44 rounded-lg border border-zinc-200 bg-white p-1 shadow-lg dark:border-zinc-800 dark:bg-zinc-900">
          {(
            [
              ["login", "Login", Globe],
              ["note", "Secure note", FileText],
            ] as const
          ).map(([t, label, Icon]) => (
            <button
              key={t}
              className="flex w-full items-center gap-2 rounded-md px-2 py-1.5 text-sm hover:bg-zinc-100 dark:hover:bg-zinc-800"
              onClick={() => {
                setOpen(false);
                onNew(t);
              }}
            >
              <Icon className="size-4 text-zinc-500" /> {label}
            </button>
          ))}
        </div>
      )}
    </div>
  );
}

function FieldRow({ label, value, secret, mono, href }: { label: string; value?: string; secret?: boolean; mono?: boolean; href?: boolean }) {
  const [reveal, setReveal] = useState(false);
  if (!value) return null;
  return (
    <div className="group flex items-center gap-3 border-b border-zinc-100 px-5 py-3 last:border-0 dark:border-zinc-800">
      <div className="min-w-0 flex-1">
        <div className="text-xs text-zinc-500">{label}</div>
        {href ? (
          <a href={/^https?:\/\//.test(value) ? value : `https://${value}`} target="_blank" rel="noreferrer noopener" className="truncate text-sm text-emerald-700 hover:underline dark:text-emerald-400">
            {value}
          </a>
        ) : (
          <div
            className={cx("truncate text-sm", (mono || secret) && "font-mono", secret && !reveal && "cursor-pointer tracking-widest")}
            onClick={() => secret && setReveal((r) => !r)}
          >
            {secret && !reveal ? "••••••••••••" : value}
          </div>
        )}
      </div>
      <CopyButton value={value} label={`Copy ${label.toLowerCase()}`} />
    </div>
  );
}

function ItemView({
  row, onEdit, onDelete, onRestore, onFavorite,
}: { row: Row; onEdit: () => void; onDelete: () => Promise<void>; onRestore: () => Promise<void>; onFavorite: () => Promise<void> }) {
  const p = row.plain;
  const [busy, setBusy] = useState(false);
  const run = (fn: () => Promise<void>) => async () => {
    setBusy(true);
    try {
      await fn();
    } finally {
      setBusy(false);
    }
  };
  if (!p) {
    return <div className="p-8 text-sm text-zinc-500">This item could not be decrypted with your keys.</div>;
  }
  const trashed = !!row.rec.deleted_at;
  return (
    <div className="mx-auto max-w-2xl p-8">
      <div className="flex items-start gap-4">
        <ItemIcon type={p.type} />
        <div className="min-w-0 flex-1">
          <h2 className="truncate text-xl font-semibold tracking-tight">{p.name || "Untitled"}</h2>
          <p className="text-sm text-zinc-500">{p.type === "login" ? "Login" : "Secure note"}{trashed && " · in trash"}</p>
        </div>
        <div className="flex gap-1">
          {trashed ? (
            <Button variant="secondary" size="sm" onClick={run(onRestore)} loading={busy}>
              <RotateCcw className="size-4" /> Restore
            </Button>
          ) : (
            <>
              <Button variant="ghost" size="sm" onClick={run(onFavorite)} aria-label="Favorite">
                <Star className={cx("size-4", p.favorite && "fill-amber-400 text-amber-400")} />
              </Button>
              <Button variant="secondary" size="sm" onClick={onEdit}>
                <Pencil className="size-4" /> Edit
              </Button>
              <Button variant="ghost" size="sm" onClick={run(onDelete)} aria-label="Move to trash">
                <Trash2 className="size-4" />
              </Button>
            </>
          )}
        </div>
      </div>
      <div className="mt-6 overflow-hidden rounded-xl border border-zinc-200 bg-white dark:border-zinc-800 dark:bg-zinc-900">
        {p.type === "login" && (
          <>
            <FieldRow label="Username" value={p.login?.username} />
            <FieldRow label="Password" value={p.login?.password} secret />
            {(p.login?.urls ?? []).filter(Boolean).map((u, i) => (
              <FieldRow key={i} label="Website" value={u} href />
            ))}
          </>
        )}
        {p.type === "note" && p.notes && <div className="whitespace-pre-wrap px-5 py-4 text-sm">{p.notes}</div>}
        {p.type === "login" && <FieldRow label="Notes" value={p.notes} />}
      </div>
      <p className="mt-4 text-xs text-zinc-400">
        Revision {row.rec.revision} · updated {new Date(row.rec.updated_at).toLocaleString()}
      </p>
    </div>
  );
}

function ItemEditor({ initial, isNew, onSave, onCancel }: { initial: ItemPlain; isNew: boolean; onSave: (p: ItemPlain) => Promise<void>; onCancel: () => void }) {
  const [d, setD] = useState<ItemPlain>(initial);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const setLogin = (patch: Partial<NonNullable<ItemPlain["login"]>>) => setD((x) => ({ ...x, login: { ...x.login, ...patch } }));
  return (
    <form
      className="mx-auto max-w-2xl space-y-4 p-8"
      onSubmit={async (e) => {
        e.preventDefault();
        setBusy(true);
        setError(null);
        try {
          const clean = { ...d, login: d.login ? { ...d.login, urls: (d.login.urls ?? []).map((u) => u.trim()).filter(Boolean) } : undefined };
          await onSave(clean);
        } catch (err) {
          setError(errMsg(err));
        } finally {
          setBusy(false);
        }
      }}
    >
      <h2 className="text-xl font-semibold tracking-tight">
        {isNew ? "New" : "Edit"} {d.type === "login" ? "login" : "secure note"}
      </h2>
      <Field label="Name">
        <Input value={d.name} onChange={(e) => setD({ ...d, name: e.target.value })} required autoFocus />
      </Field>
      {d.type === "login" && (
        <>
          <Field label="Username">
            <Input value={d.login?.username ?? ""} onChange={(e) => setLogin({ username: e.target.value })} autoComplete="off" />
          </Field>
          <Field label="Password">
            <div className="flex gap-2">
              <div className="flex-1">
                <PasswordInput value={d.login?.password ?? ""} onChange={(e) => setLogin({ password: e.target.value })} autoComplete="new-password" />
              </div>
              <Button type="button" variant="secondary" onClick={() => setLogin({ password: generatePassword(20) })} title="Generate password">
                <Wand2 className="size-4" />
              </Button>
            </div>
          </Field>
          {(d.login?.urls ?? [""]).map((u, i) => (
            <Field key={i} label={i === 0 ? "Website" : `Website ${i + 1}`}>
              <Input
                value={u}
                placeholder="https://example.com"
                onChange={(e) => setLogin({ urls: (d.login?.urls ?? [""]).map((x, j) => (j === i ? e.target.value : x)) })}
              />
            </Field>
          ))}
          <Button type="button" variant="ghost" size="sm" onClick={() => setLogin({ urls: [...(d.login?.urls ?? []), ""] })}>
            <Plus className="size-4" /> Add website
          </Button>
        </>
      )}
      <Field label="Notes">
        <textarea
          value={d.notes ?? ""}
          onChange={(e) => setD({ ...d, notes: e.target.value })}
          rows={d.type === "note" ? 12 : 4}
          className="w-full rounded-lg border border-zinc-200 bg-white px-3 py-2 text-sm outline-none focus:border-zinc-400 dark:border-zinc-800 dark:bg-zinc-900"
        />
      </Field>
      <ErrorText error={error} />
      <div className="flex justify-end gap-2">
        <Button type="button" variant="secondary" onClick={onCancel}>
          Cancel
        </Button>
        <Button type="submit" loading={busy}>
          Save
        </Button>
      </div>
    </form>
  );
}

async function proveCurrentPassword(email: string, password: string) {
  const pre = await api.prelogin(email);
  const { authKey, wrapKey } = await deriveLogin(password, pre.salt, pre.kdf as KdfParams);
  wipe(wrapKey);
  return authKey;
}

function SealModal({ session, onClose, onSealed }: { session: Session; onClose: () => void; onSealed: () => void }) {
  const [pw, setPw] = useState("");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  return (
    <Modal title="Seal the server" onClose={onClose}>
      <p className="text-sm text-zinc-500">
        Sealing wipes the server's keys from memory and signs everyone out. Nobody can use the vault until {""}
        enough unseal shares are entered again. Use this if you think the server is compromised.
      </p>
      <form
        className="mt-4 space-y-4"
        onSubmit={async (e) => {
          e.preventDefault();
          setBusy(true);
          setError(null);
          try {
            await api.seal(await proveCurrentPassword(session.account.email, pw));
            setToken(null);
            onSealed();
          } catch (err) {
            setError(errMsg(err));
            setBusy(false);
          }
        }}
      >
        <Field label="Master password">
          <PasswordInput value={pw} onChange={(e) => setPw(e.target.value)} autoComplete="current-password" required autoFocus />
        </Field>
        <ErrorText error={error} />
        <div className="flex justify-end gap-2">
          <Button type="button" variant="secondary" onClick={onClose}>
            Cancel
          </Button>
          <Button type="submit" variant="danger" loading={busy}>
            <LogOut className="size-4" /> Seal now
          </Button>
        </div>
      </form>
    </Modal>
  );
}

function PasswordModal({ session, onClose }: { session: Session; onClose: () => void }) {
  const [cur, setCur] = useState("");
  const [pw, setPw] = useState("");
  const [pw2, setPw2] = useState("");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [done, setDone] = useState(false);
  return (
    <Modal title="Change master password" onClose={onClose}>
      {done ? (
        <div className="space-y-4">
          <p className="text-sm">Your master password was changed. Other devices were signed out. Your recovery key still works.</p>
          <Button className="w-full" onClick={onClose}>
            Done
          </Button>
        </div>
      ) : (
        <form
          className="space-y-4"
          onSubmit={async (e) => {
            e.preventDefault();
            setError(null);
            if (pw !== pw2) return setError("New passwords do not match.");
            if (estimateBits(pw) < 50) return setError("Choose a longer master password.");
            setBusy(true);
            try {
              const current_auth_key = await proveCurrentPassword(session.account.email, cur);
              const np = await rewrapForNewPassword(session.account, pw, DEFAULT_KDF);
              const res = await api.changePassword({ current_auth_key, ...np });
              setToken(res.token);
              session.token = res.token;
              setDone(true);
            } catch (err) {
              setError(errMsg(err));
            } finally {
              setBusy(false);
            }
          }}
        >
          <Field label="Current master password">
            <PasswordInput value={cur} onChange={(e) => setCur(e.target.value)} autoComplete="current-password" required autoFocus />
          </Field>
          <Field label="New master password">
            <PasswordInput value={pw} onChange={(e) => setPw(e.target.value)} autoComplete="new-password" required />
          </Field>
          <Field label="Confirm new master password">
            <PasswordInput value={pw2} onChange={(e) => setPw2(e.target.value)} autoComplete="new-password" required />
          </Field>
          <ErrorText error={error} />
          <Button type="submit" className="w-full" loading={busy}>
            Change password
          </Button>
        </form>
      )}
    </Modal>
  );
}
