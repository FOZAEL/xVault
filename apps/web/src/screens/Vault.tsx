// SPDX-License-Identifier: AGPL-3.0-only
import { useCallback, useEffect, useMemo, useState } from "react";
import { AlarmClock, Archive, ArrowDownUp, FileUp, ShieldAlert, ShieldCheck, Tag, KeyRound, Layers, Lock, Plus, Search, Settings2, ShieldOff, Star, Trash2, UserCog } from "lucide-react";
import {
  TEMPLATES, decryptItem, encryptItem, uuidv7, expiryState, searchText, templateFor, randomBytes, toB64url, fromB64url,
  encryptAttachment, decryptAttachment, MAX_ATTACHMENT, wipe, refreshWorkspaces, auditVault, visibleIssues, secretTag,
  type HealthIssue, type HealthKind,
  type Item, type ItemRecord, type UnlockedWorkspace,
} from "@xvault/crypto";
import { api } from "../lib/api";
import { usePrivacyScreen } from "../lib/privacy";
import { iconFor } from "../lib/icons";
import type { Session } from "../lib/session";
import { ItemEditor } from "../components/ItemEditor";
import { ItemIcon, ItemView, ExpiryBadge, type Row } from "../components/ItemView";
import { HistoryModal, PasswordModal, RepromptModal, SealModal, TypePicker } from "../components/VaultModals";
import { Button, CopiedContext, ErrorText, Input, Logo, Spinner, cx, errMsg } from "../components/ui";
import { ImportModal } from "../components/ImportModal";
import { SecurityPage } from "../components/SecurityPage";
import { HEALTH_LABEL, HEALTH_ORDER, HealthSummary, ItemHealth, checkBreaches } from "../components/Health";
import { MoveModal, NewWorkspaceModal, WorkspaceSettings, WorkspaceSwitcher } from "../components/Workspaces";

type Filter = { kind: "all" } | { kind: "favorites" } | { kind: "expiring" } | { kind: "trash" } | { kind: "archived" } | { kind: "type"; type: string } | { kind: "tag"; tag: string } | { kind: "health"; sub?: HealthKind };
type Sort = "name" | "used" | "updated" | "created";
const SORTS: { id: Sort; label: string }[] = [
  { id: "name", label: "Name" },
  { id: "used", label: "Last used" },
  { id: "updated", label: "Recently changed" },
  { id: "created", label: "Recently added" },
];
const SORT_KEY = "xv.sort";

const AUTO_LOCK_MS = 15 * 60 * 1000;
const sameFilter = (a: Filter, b: Filter) =>
  a.kind === b.kind && (a.kind !== "health" || (b as { sub?: string }).sub === a.sub) && (a.kind !== "type" || (b as { type: string }).type === a.type) && (a.kind !== "tag" || (b as { tag: string }).tag === a.tag);
const time = (s?: string | null) => (s ? Date.parse(s) : 0);

export function VaultScreen({ session, onLock, onSealed }: { session: Session; onLock: () => void; onSealed: () => void }) {
  const [workspaces, setWorkspaces] = useState<UnlockedWorkspace[]>(session.account.workspaces);
  usePrivacyScreen();
  const [wsId, setWsId] = useState(workspaces[0]!.id);
  const ws = (workspaces.find((w) => w.id === wsId) ?? workspaces[0]) as UnlockedWorkspace;
  const canWrite = ws.role !== "viewer";
  const [rows, setRows] = useState<Row[] | null>(null);
  const [filter, setFilter] = useState<Filter>({ kind: "all" });
  const [query, setQuery] = useState("");
  const [page, setPage] = useState<"vault" | "security">("vault");
  const [sort, setSortState] = useState<Sort>(() => (SORTS.some((x) => x.id === localStorage.getItem(SORT_KEY)) ? (localStorage.getItem(SORT_KEY) as Sort) : "name"));
  const setSort = (s: Sort) => {
    setSortState(s);
    localStorage.setItem(SORT_KEY, s);
  };
  const [selected, setSelected] = useState<string | null>(null);
  const [editing, setEditing] = useState<{ id: string | null; draft: Item } | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [modal, setModal] = useState<"seal" | "password" | "new" | "history" | "newws" | "wssettings" | "move" | "import" | null>(null);
  const [reprompt, setReprompt] = useState<((ok: boolean) => void) | null>(null);

  const decrypt = useCallback(
    (rec: ItemRecord): Row => {
      const w = workspaces.find((x) => x.id === rec.workspace_id);
      try {
        return { rec, plain: w ? decryptItem(w, rec) : null };
      } catch {
        return { rec, plain: null };
      }
    },
    [workspaces],
  );

  useEffect(() => {
    api
      .sync()
      .then((res) => setRows(res.items.map(decrypt)))
      .catch((e) => setError(errMsg(e)));
  }, [decrypt]);

  /** Re-reads memberships and workspace keys (after creating, sharing or rotating). */
  const refreshAccount = useCallback(async (selectId?: string) => {
    const res = await api.sync();
    const next = refreshWorkspaces(session.account, res.account);
    for (const old of session.account.workspaces) if (!next.some((n) => n.key === old.key)) wipe(old.key);
    session.account.workspaces = next;
    setWorkspaces(next);
    if (selectId) setWsId(selectId);
    else if (!next.some((w) => w.id === wsId)) setWsId(next[0]!.id);
  }, [session, wsId]);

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

  const wsRows = useMemo(() => (rows ?? []).filter((r) => r.rec.workspace_id === wsId), [rows, wsId]);
  const live = useMemo(() => wsRows.filter((r) => !r.rec.deleted_at), [wsRows]);
  const active = useMemo(() => live.filter((r) => !r.plain?.archived), [live]);

  // Vault health: checked across every workspace (a password reused in two workspaces is still reused).
  const [breaches, setBreaches] = useState<HealthIssue[]>([]);
  const [breachAt, setBreachAt] = useState<Date | null>(null);
  const issues = useMemo(() => {
    const all = (rows ?? []).filter((r) => r.plain && !r.rec.deleted_at);
    const map = new Map(all.map((r) => [r.rec.id, r.plain!]));
    const found = auditVault(all.map((r) => ({ id: r.rec.id, item: r.plain!, createdAt: r.rec.created_at })));
    // A breach result only stands while the item still has the password that was checked.
    const fresh = breaches.filter((b) => {
      const pw = map.get(b.itemId)?.fields?.password;
      return pw && b.key === `breached:${secretTag(pw)}`;
    });
    const ids = new Set(wsRows.map((r) => r.rec.id));
    return visibleIssues([...fresh, ...found], map).filter((i) => ids.has(i.itemId));
  }, [rows, wsRows, breaches]);
  const issuesFor = useMemo(() => {
    const m = new Map<string, HealthIssue[]>();
    for (const i of issues) m.set(i.itemId, [...(m.get(i.itemId) ?? []), i]);
    for (const l of m.values()) l.sort((a, b) => HEALTH_ORDER.indexOf(a.kind) - HEALTH_ORDER.indexOf(b.kind));
    return m;
  }, [issues]);

  const counts = useMemo(() => {
    const byType: Record<string, number> = {};
    const byTag = new Map<string, number>();
    for (const r of active) if (r.plain) byType[r.plain.type] = (byType[r.plain.type] ?? 0) + 1;
    for (const r of live) for (const t of r.plain?.tags ?? []) byTag.set(t, (byTag.get(t) ?? 0) + 1);
    return {
      all: active.length,
      favorites: active.filter((r) => r.plain?.favorite).length,
      expiring: active.filter((r) => r.plain && expiryState(r.plain)).length,
      archived: live.length - active.length,
      trash: wsRows.length - live.length,
      byType,
      tags: [...byTag.entries()].sort((a, b) => a[0].localeCompare(b[0])),
    };
  }, [active, live, wsRows]);

  const visible = useMemo(() => {
    const q = query.trim().toLowerCase();
    // Archived items stay out of the lists, but a search finds them (except in Trash).
    const base = filter.kind === "trash" ? wsRows.filter((r) => r.rec.deleted_at)
      : filter.kind === "archived" ? live.filter((r) => r.plain?.archived)
      : q || filter.kind === "tag" || filter.kind === "health" ? live : active;
    return base
      .filter((r) => {
        if (!r.plain) return filter.kind === "all" || filter.kind === "trash";
        if (filter.kind === "favorites") return !!r.plain.favorite;
        if (filter.kind === "expiring") return !!expiryState(r.plain);
        if (filter.kind === "type") return r.plain.type === filter.type;
        if (filter.kind === "tag") return !!r.plain.tags?.includes(filter.tag);
        if (filter.kind === "health") return (issuesFor.get(r.rec.id) ?? []).some((i) => !filter.sub || i.kind === filter.sub);
        return true;
      })
      .filter((r) => !q || (r.plain && searchText(r.plain).includes(q)))
      .sort((a, b) => {
        const byName = (a.plain?.name ?? "").localeCompare(b.plain?.name ?? "");
        if (sort === "used") return time(b.rec.last_used_at) - time(a.rec.last_used_at) || byName;
        if (sort === "updated") return time(b.rec.updated_at) - time(a.rec.updated_at) || byName;
        if (sort === "created") return time(b.rec.created_at) - time(a.rec.created_at) || byName;
        return byName;
      });
  }, [wsRows, live, active, filter, query, sort, issuesFor]);

  const current = wsRows.find((r) => r.rec.id === selected) ?? null;

  const saveItem = async (id: string | null, draft: Item) => {
    if (id) {
      const row = rows!.find((r) => r.rec.id === id)!;
      const prev = row.plain;
      const next = { ...draft };
      // Keep the old password in the login's history when it changes.
      const oldPw = prev?.fields?.password;
      if (prev && draft.type === "login" && oldPw && oldPw !== draft.fields?.password) {
        next.password_history = [{ password: oldPw, changed: new Date().toISOString() }, ...(prev.password_history ?? [])].slice(0, 10);
      }
      const enc = encryptItem(ws, id, next, row.rec.wrapped_item_key);
      upsert(await api.updateItem(id, { revision: row.rec.revision, ...enc }));
    } else {
      const newId = uuidv7();
      const enc = encryptItem(ws, newId, draft);
      upsert(await api.createItem({ id: newId, workspace_id: ws.id, ...enc }));
      setSelected(newId);
    }
    setEditing(null);
  };

  const askReprompt = () => new Promise<boolean>((resolve) => setReprompt(() => resolve));

  const attach = async (f: File) => {
    if (!current?.plain) return;
    if (f.size > MAX_ATTACHMENT) throw new Error("Files are limited to 100 MB.");
    const id = uuidv7();
    const key = randomBytes(32);
    const blob = encryptAttachment(key, id, new Uint8Array(await f.arrayBuffer()));
    await api.uploadAttachment(id, current.rec.id, blob);
    const ref = { id, name: f.name, size: f.size, mime: f.type || "application/octet-stream", key: toB64url(key) };
    wipe(key);
    await saveItem(current.rec.id, { ...current.plain, attachments: [...(current.plain.attachments ?? []), ref] });
  };

  const download = async (id: string) => {
    const a = current?.plain?.attachments?.find((x) => x.id === id);
    if (!a) return;
    const blob = await api.downloadAttachment(id);
    const key = fromB64url(a.key);
    const plain = decryptAttachment(key, id, blob);
    wipe(key);
    const url = URL.createObjectURL(new Blob([plain as BlobPart], { type: a.mime }));
    const link = document.createElement("a");
    link.href = url;
    link.download = a.name;
    link.click();
    setTimeout(() => URL.revokeObjectURL(url), 10_000);
  };

  const removeAttachment = async (id: string) => {
    if (!current?.plain) return;
    await saveItem(current.rec.id, { ...current.plain, attachments: (current.plain.attachments ?? []).filter((a) => a.id !== id) });
    await api.deleteAttachment(id).catch(() => {});
  };

  const usedTypes = TEMPLATES.filter((t) => counts.byType[t.type]);
  const navBtn = (f: Filter, label: string, Icon: typeof Layers, count?: number, tone?: "warn") => (
    <button
      key={label}
      onClick={() => {
        setPage("vault");
        setFilter(f);
        setSelected(null);
        setEditing(null);
      }}
      className={cx(
        "flex w-full items-center gap-2.5 rounded-lg px-2 py-1.5 text-sm",
        page === "vault" && sameFilter(filter, f)
          ? "bg-zinc-100 font-medium text-zinc-900 dark:bg-zinc-800 dark:text-white"
          : "text-zinc-600 hover:bg-zinc-50 dark:text-zinc-400 dark:hover:bg-zinc-800/50",
      )}
    >
      <Icon className={cx("size-4", tone === "warn" && count ? "text-amber-500" : "")} />
      <span className="flex-1 truncate text-left">{label}</span>
      <span className="text-xs tabular-nums text-zinc-400">{count || ""}</span>
    </button>
  );

  return (
    <div className="flex h-full">
      <aside className="flex w-60 shrink-0 flex-col border-r border-zinc-200 bg-white px-3 py-4 dark:border-zinc-800 dark:bg-zinc-900">
        <Logo className="px-2" />
        <div className="mt-5 flex items-center gap-1">
          <WorkspaceSwitcher
            workspaces={workspaces}
            value={wsId}
            onNew={() => setModal("newws")}
            onChange={(id) => {
              setWsId(id);
              setSelected(null);
              setEditing(null);
            }}
          />
          <Button variant="ghost" size="sm" className="w-9 px-0" onClick={() => setModal("wssettings")} aria-label="Workspace settings" title="Workspace settings">
            <Settings2 className="size-4" />
          </Button>
        </div>
        <nav className="mt-2 space-y-0.5 overflow-y-auto">
          {navBtn({ kind: "all" }, "All items", Layers, counts.all)}
          {navBtn({ kind: "favorites" }, "Favorites", Star, counts.favorites)}
          {navBtn({ kind: "expiring" }, "Expiring soon", AlarmClock, counts.expiring, "warn")}
          {navBtn({ kind: "health" }, "Health", issuesFor.size ? ShieldAlert : ShieldCheck, issuesFor.size, "warn")}
          {counts.archived > 0 && navBtn({ kind: "archived" }, "Archive", Archive, counts.archived)}
          {navBtn({ kind: "trash" }, "Trash", Trash2, counts.trash)}
          {usedTypes.length > 0 && <div className="px-2 pb-1 pt-4 text-xs font-medium uppercase tracking-wider text-zinc-400">Types</div>}
          {usedTypes.map((t) => navBtn({ kind: "type", type: t.type }, t.plural, iconFor(t.type), counts.byType[t.type]))}
          {counts.tags.length > 0 && <div className="px-2 pb-1 pt-4 text-xs font-medium uppercase tracking-wider text-zinc-400">Tags</div>}
          {counts.tags.map(([tag, n]) => navBtn({ kind: "tag", tag }, tag, Tag, n))}
        </nav>
        <div className="mt-auto space-y-0.5 border-t border-zinc-200 pt-3 dark:border-zinc-800">
          <div className="truncate px-2 pb-2 text-xs text-zinc-500">{session.account.email}</div>
          <Button variant="ghost" size="sm" className="w-full justify-start" onClick={() => setModal("import")}>
            <FileUp className="size-4" /> Import passwords
          </Button>
          <Button variant="ghost" size="sm" className={cx("w-full justify-start", page === "security" && "bg-zinc-100 dark:bg-zinc-800")} onClick={() => setPage(page === "security" ? "vault" : "security")}>
            <ShieldCheck className="size-4" /> Security
          </Button>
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

      {page === "security" ? <SecurityPage session={session} onBack={() => setPage("vault")} /> : <>
      <section className="flex w-80 shrink-0 flex-col border-r border-zinc-200 dark:border-zinc-800">
        <div className="flex gap-2 p-3">
          <div className="relative flex-1">
            <Search className="pointer-events-none absolute left-3 top-1/2 size-4 -translate-y-1/2 text-zinc-400" />
            <Input value={query} onChange={(e) => setQuery(e.target.value)} placeholder="Search vault" className="pl-9" />
          </div>
          {canWrite && (
            <Button className="w-10 px-0" onClick={() => setModal("new")} aria-label="New item" title="New item">
              <Plus className="size-4" />
            </Button>
          )}
        </div>
        <div className="flex items-center justify-between px-4 pb-1 text-xs text-zinc-500">
          <span className="tabular-nums">{rows ? `${visible.length} item${visible.length === 1 ? "" : "s"}` : ""}</span>
          <label className="inline-flex items-center gap-1.5">
            <ArrowDownUp className="size-3.5" />
            <span className="sr-only">Sort by</span>
            <select value={sort} onChange={(e) => setSort(e.target.value as Sort)} aria-label="Sort by"
              className="cursor-pointer rounded bg-transparent py-0.5 pr-1 text-xs text-zinc-600 outline-none hover:text-zinc-900 dark:text-zinc-400 dark:hover:text-zinc-100">
              {SORTS.map((s) => <option key={s.id} value={s.id}>{s.label}</option>)}
            </select>
          </label>
        </div>
        <div className="flex-1 overflow-y-auto px-2 pb-3">
          {!rows && <Spinner label="Decrypting…" />}
          {rows && visible.length === 0 && (
            <p className="px-3 py-10 text-center text-sm text-zinc-500">
              {filter.kind === "trash" ? "Trash is empty. Items here are deleted for good after 30 days." : filter.kind === "archived" ? "Nothing archived." : query ? "No matches." : "Nothing here yet."}
            </p>
          )}
          {visible.map((r) => {
            const t = r.plain ? templateFor(r.plain.type) : null;
            const sub = r.plain && t?.subtitle ? r.plain.fields?.[t.subtitle] : r.plain?.notes?.split("\n")[0];
            return (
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
                    {filter.kind === "health" ? (issuesFor.get(r.rec.id) ?? []).filter((i) => !filter.sub || i.kind === filter.sub).map((i) => HEALTH_LABEL[i.kind].title).join(" · ") : sub || t?.label}
                  </div>
                </div>
                {r.plain && expiryState(r.plain) && <AlarmClock className="size-3.5 text-amber-500" />}
                {r.plain?.favorite && <Star className="size-3.5 fill-amber-400 text-amber-400" />}
              </button>
            );
          })}
        </div>
      </section>

      <main className="min-w-0 flex-1 overflow-y-auto">
        <ErrorText error={error} />
        {editing ? (
          <ItemEditor key={editing.id ?? "new"} allTags={counts.tags.map(([t]) => t)} initial={editing.draft} isNew={!editing.id} onCancel={() => setEditing(null)} onSave={(d) => saveItem(editing.id, d)} />
        ) : current ? (
          <>
          <ItemHealth key={"h" + current.rec.id} issues={issuesFor.get(current.rec.id) ?? []} canWrite={canWrite && !current.rec.deleted_at} onDismiss={async (key) => {
            if (current.plain) await saveItem(current.rec.id, { ...current.plain, health_ignore: [...(current.plain.health_ignore ?? []), key] });
          }} />
          <CopiedContext.Provider value={() => {
            const id = current.rec.id;
            api.touchItem(id).catch(() => {});
            setRows((rs) => rs?.map((x) => (x.rec.id === id ? { ...x, rec: { ...x.rec, last_used_at: new Date().toISOString() } } : x)) ?? rs);
          }}>
          <ItemView
            key={current.rec.id}
            row={current}
            canWrite={canWrite}
            reprompt={askReprompt}
            onEdit={() => current.plain && setEditing({ id: current.rec.id, draft: structuredClone(current.plain) })}
            onDelete={async () => {
              upsert(await api.deleteItem(current.rec.id));
              setSelected(null);
            }}
            onRestore={async () => upsert(await api.restoreItem(current.rec.id))}
            onPurge={async () => {
              await api.purgeItem(current.rec.id);
              setRows((rs) => (rs ?? []).filter((x) => x.rec.id !== current.rec.id));
              setSelected(null);
            }}
            onFavorite={async () => {
              if (current.plain) await saveItem(current.rec.id, { ...current.plain, favorite: !current.plain.favorite });
            }}
            onArchive={async () => {
              if (current.plain) await saveItem(current.rec.id, { ...current.plain, archived: !current.plain.archived || undefined });
            }}
            onHistory={() => setModal("history")}
            onMove={workspaces.length > 1 ? () => setModal("move") : undefined}
            onAttach={attach}
            onDownload={download}
            onRemoveAttachment={removeAttachment}
          />
          </CopiedContext.Provider>
          </>
        ) : filter.kind === "health" ? (
          <HealthSummary issues={issues} breachChecked={breachAt}
            onPick={(sub) => setFilter({ kind: "health", sub })}
            onCheck={async () => {
              const found = await checkBreaches((rows ?? []).filter((r) => !r.rec.deleted_at), () => {});
              setBreaches(found);
              setBreachAt(new Date());
            }} />
        ) : (
          <EmptyState expiring={live.filter((r) => r.plain && expiryState(r.plain))} onOpen={setSelected} />
        )}
      </main>
      </>}

      {modal === "new" && (
        <TypePicker
          onClose={() => setModal(null)}
          onPick={(type) => {
            setModal(null);
            setSelected(null);
            setEditing({ id: null, draft: { v: 2, type, name: "", fields: {} } });
          }}
        />
      )}
      {modal === "history" && current && (
        <HistoryModal ws={ws} rec={current.rec} canWrite={canWrite} onClose={() => setModal(null)} onRestore={(p) => saveItem(current.rec.id, { ...p, attachments: current.plain?.attachments })} />
      )}
      {modal === "newws" && <NewWorkspaceModal account={session.account} onClose={() => setModal(null)} onCreated={(id) => refreshAccount(id)} />}
      {modal === "wssettings" && (
        <WorkspaceSettings
          key={ws.id + ws.keyVersion}
          account={session.account}
          ws={ws}
          onClose={() => setModal(null)}
          onChanged={async () => {
            await refreshAccount(ws.id);
            const res = await api.sync();
            setRows(res.items.map(decrypt));
          }}
          onDeleted={async () => {
            setRows((rs) => (rs ?? []).filter((r) => r.rec.workspace_id !== ws.id));
            await refreshAccount(session.account.workspaces.find((w) => w.meta.kind === "personal")?.id);
          }}
        />
      )}
      {modal === "move" && current?.plain && (
        <MoveModal
          workspaces={workspaces}
          current={ws.id}
          onClose={() => setModal(null)}
          onMove={async (target) => {
            const enc = encryptItem(target, current.rec.id, current.plain!);
            upsert(await api.moveItem(current.rec.id, { workspace_id: target.id, revision: current.rec.revision, ...enc }));
            setSelected(null);
          }}
        />
      )}
      {modal === "seal" && <SealModal session={session} onClose={() => setModal(null)} onSealed={onSealed} />}
      {modal === "import" && (
        <ImportModal workspaces={workspaces} defaultWs={wsId} rows={rows ?? []} onImported={upsert} onClose={() => setModal(null)} />
      )}
      {modal === "password" && <PasswordModal session={session} onClose={() => setModal(null)} />}
      {reprompt && (
        <RepromptModal
          session={session}
          onDone={(ok) => {
            reprompt(ok);
            setReprompt(null);
          }}
        />
      )}
    </div>
  );
}

function EmptyState({ expiring, onOpen }: { expiring: Row[]; onOpen: (id: string) => void }) {
  if (expiring.length === 0)
    return (
      <div className="flex h-full flex-col items-center justify-center gap-2 text-sm text-zinc-500">
        <KeyRound className="size-8 text-zinc-300 dark:text-zinc-700" />
        Select an item, or create one with +.
      </div>
    );
  return (
    <div className="mx-auto max-w-2xl p-8">
      <h2 className="flex items-center gap-2 text-lg font-semibold tracking-tight">
        <AlarmClock className="size-5 text-amber-500" /> Needs attention
      </h2>
      <p className="mt-1 text-sm text-zinc-500">These keys, certificates, cards or documents expire within 30 days.</p>
      <ul className="mt-4 space-y-2">
        {expiring.map((r) => (
          <li key={r.rec.id}>
            <button onClick={() => onOpen(r.rec.id)} className="flex w-full items-center gap-3 rounded-xl border border-zinc-200 bg-white px-4 py-3 text-left hover:border-zinc-300 dark:border-zinc-800 dark:bg-zinc-900">
              <ItemIcon type={r.plain!.type} />
              <span className="flex-1 truncate text-sm font-medium">{r.plain!.name}</span>
              <ExpiryBadge item={r.plain!} />
            </button>
          </li>
        ))}
      </ul>
    </div>
  );
}
