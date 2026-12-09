// SPDX-License-Identifier: AGPL-3.0-only
import { useCallback, useEffect, useRef, useState } from "react";
import { BadgeCheck, Check, ChevronsUpDown, Plus, ShieldAlert, Trash2, User, UserMinus, UserPlus, Users } from "lucide-react";
import {
  createWorkspace, encryptWorkspaceMeta, fingerprint, newGrant, rotateWorkspace, verifyMembers, verifyPublicKeys, wrapWorkspaceKeyFor,
  type GrantStatus, type MemberInfo, type PublicKeys, type Role, type UnlockedAccount, type UnlockedWorkspace,
} from "@xvault/crypto";
import { api } from "../lib/api";
import { Modal } from "./Modal";
import { Badge, Button, ErrorText, Field, Input, Select, Spinner, cx, errMsg } from "./ui";

/** Themed workspace picker (replaces a native select, whose popup ignores the app's theme). */
export function WorkspaceSwitcher({ workspaces, value, onChange, onNew }: {
  workspaces: UnlockedWorkspace[];
  value: string;
  onChange: (id: string) => void;
  onNew?: () => void;
}) {
  const [open, setOpen] = useState(false);
  const [active, setActive] = useState(0);
  const root = useRef<HTMLDivElement>(null);
  const items = useRef<(HTMLButtonElement | null)[]>([]);
  const current = workspaces.find((w) => w.id === value) ?? workspaces[0]!;
  const count = workspaces.length + (onNew ? 1 : 0); // + "New workspace"

  useEffect(() => {
    if (!open) return;
    const close = (e: MouseEvent) => !root.current?.contains(e.target as Node) && setOpen(false);
    document.addEventListener("mousedown", close);
    return () => document.removeEventListener("mousedown", close);
  }, [open]);
  useEffect(() => {
    if (open) items.current[active]?.focus();
  }, [open, active]);

  const pick = (i: number) => {
    setOpen(false);
    if (i === workspaces.length) onNew?.();
    else onChange(workspaces[i]!.id);
  };
  const Icon = (w: UnlockedWorkspace) => (w.meta.kind === "personal" ? User : Users);

  return (
    <div ref={root} className="relative min-w-0 flex-1">
      <button
        type="button"
        aria-haspopup="listbox"
        aria-expanded={open}
        aria-label={`Workspace: ${current.meta.name}`}
        onClick={() => {
          setActive(Math.max(0, workspaces.indexOf(current)));
          setOpen((o) => !o);
        }}
        onKeyDown={(e) => {
          if (e.key === "ArrowDown" || e.key === "ArrowUp") {
            e.preventDefault();
            setActive(Math.max(0, workspaces.indexOf(current)));
            setOpen(true);
          }
        }}
        className={cx(
          "flex h-9 w-full items-center gap-2 rounded-lg border px-2 text-left text-sm font-medium outline-none transition",
          "border-zinc-200 hover:bg-zinc-50 focus-visible:ring-2 focus-visible:ring-emerald-500/50 dark:border-zinc-800 dark:hover:bg-zinc-800/60",
          open && "bg-zinc-50 dark:bg-zinc-800/60",
        )}
      >
        {(() => { const I = Icon(current); return <I className="size-4 shrink-0 text-zinc-400" />; })()}
        <span className="min-w-0 flex-1 truncate">{current.meta.name}</span>
        <ChevronsUpDown className="size-3.5 shrink-0 text-zinc-400" />
      </button>
      {open && (
        <div
          role="listbox"
          aria-label="Workspaces"
          onKeyDown={(e) => {
            if (e.key === "Escape") { e.preventDefault(); setOpen(false); (root.current?.firstChild as HTMLElement | null)?.focus(); }
            else if (e.key === "ArrowDown") { e.preventDefault(); setActive((a) => (a + 1) % count); }
            else if (e.key === "ArrowUp") { e.preventDefault(); setActive((a) => (a - 1 + count) % count); }
            else if (e.key === "Home") { e.preventDefault(); setActive(0); }
            else if (e.key === "End") { e.preventDefault(); setActive(count - 1); }
            else if (e.key === "Tab") setOpen(false);
          }}
          className="absolute inset-x-0 top-full z-30 mt-1 overflow-hidden rounded-xl border border-zinc-200 bg-white p-1 shadow-lg shadow-zinc-900/10 dark:border-zinc-800 dark:bg-zinc-900 dark:shadow-black/40"
        >
          <div className="max-h-72 overflow-y-auto">
            {workspaces.map((w, i) => {
              const I = Icon(w);
              const selected = w.id === current.id;
              return (
                <button
                  key={w.id}
                  ref={(el) => { items.current[i] = el; }}
                  type="button"
                  role="option"
                  aria-selected={selected}
                  tabIndex={i === active ? 0 : -1}
                  onMouseEnter={() => setActive(i)}
                  onClick={() => pick(i)}
                  className={cx(
                    "flex w-full items-center gap-2 rounded-lg px-2 py-1.5 text-left text-sm outline-none",
                    i === active ? "bg-zinc-100 dark:bg-zinc-800" : "",
                    selected ? "font-medium text-zinc-900 dark:text-zinc-100" : "text-zinc-600 dark:text-zinc-300",
                  )}
                >
                  <I className="size-4 shrink-0 text-zinc-400" />
                  <span className="min-w-0 flex-1 truncate">{w.meta.name}</span>
                  {w.meta.kind === "shared" && w.role !== "owner" && <span className="text-[11px] capitalize text-zinc-400">{w.role}</span>}
                  {selected && <Check className="size-3.5 shrink-0 text-emerald-500" />}
                </button>
              );
            })}
          </div>
          {onNew && <div className="my-1 border-t border-zinc-100 dark:border-zinc-800" />}
          {onNew && <button
            ref={(el) => { items.current[workspaces.length] = el; }}
            type="button"
            tabIndex={active === workspaces.length ? 0 : -1}
            onMouseEnter={() => setActive(workspaces.length)}
            onClick={() => pick(workspaces.length)}
            className={cx(
              "flex w-full items-center gap-2 rounded-lg px-2 py-1.5 text-left text-sm text-zinc-600 outline-none dark:text-zinc-300",
              active === workspaces.length && "bg-zinc-100 dark:bg-zinc-800",
            )}
          >
            <Plus className="size-4 shrink-0 text-zinc-400" /> New workspace
          </button>}
        </div>
      )}
    </div>
  );
}

export function NewWorkspaceModal({ account, onCreated, onClose }: { account: UnlockedAccount; onCreated: (id: string) => Promise<void>; onClose: () => void }) {
  const [name, setName] = useState("");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  return (
    <Modal title="New workspace" onClose={onClose}>
      <form
        className="space-y-4"
        onSubmit={async (e) => {
          e.preventDefault();
          setBusy(true);
          setError(null);
          try {
            const { request } = createWorkspace(account, name.trim());
            await api.createWorkspace(request);
            await onCreated(request.id);
            onClose();
          } catch (err) {
            setError(errMsg(err));
          } finally {
            setBusy(false);
          }
        }}
      >
        <p className="text-sm text-zinc-500">A workspace has its own key. Share it with other accounts on this server and choose what each can do.</p>
        <Field label="Name">
          <Input value={name} onChange={(e) => setName(e.target.value)} placeholder="Work, Family, Servers…" required autoFocus maxLength={64} />
        </Field>
        <ErrorText error={error} />
        <Button type="submit" className="w-full" loading={busy}>
          Create workspace
        </Button>
      </form>
    </Modal>
  );
}

const ROLES: Role[] = ["admin", "editor", "viewer"];
const ROLE_HELP: Record<Role, string> = {
  owner: "Everything, including deleting the workspace",
  admin: "Manage members and items",
  editor: "Create, edit and delete items",
  viewer: "Read and copy items",
};

export function WorkspaceSettings({
  account, ws, onChanged, onDeleted, onClose,
}: { account: UnlockedAccount; ws: UnlockedWorkspace; onChanged: () => Promise<void>; onDeleted: () => Promise<void>; onClose: () => void }) {
  const [members, setMembers] = useState<MemberInfo[] | null>(null);
  const [kind, setKind] = useState("shared");
  const [status, setStatus] = useState<Record<string, GrantStatus>>({});
  const [name, setName] = useState(ws.meta.name);
  const [error, setError] = useState<string | null>(null);
  const [busy, setBusy] = useState<string | null>(null);
  const [invite, setInvite] = useState<{ email: string; found?: { user_id: string; email: string; public_keys: PublicKeys }; role: Role }>({ email: "", role: "editor" });
  const manage = ws.role === "owner" || ws.role === "admin";

  const load = useCallback(async () => {
    const r = await api.members(ws.id);
    setKind(r.kind);
    setMembers(r.members);
    setStatus(verifyMembers(ws.id, r.members, account.userId));
  }, [ws.id, account.userId]);

  useEffect(() => {
    load().catch((e) => setError(errMsg(e)));
  }, [load]);

  const run = (key: string, fn: () => Promise<void>) => async () => {
    setBusy(key);
    setError(null);
    try {
      await fn();
    } catch (e) {
      setError(errMsg(e));
    } finally {
      setBusy(null);
    }
  };

  const remove = (m: MemberInfo) =>
    run(`rm${m.user_id}`, async () => {
      if (!confirm(`Remove ${m.email}? The workspace key is rotated so they cannot read anything added later. Items they already saw should be treated as exposed.`)) return;
      const { items } = await api.sync();
      const wsItems = items.filter((i) => i.workspace_id === ws.id);
      const remaining = members!.filter((x) => x.user_id !== m.user_id);
      const { request } = rotateWorkspace(account, ws, remaining, [m.user_id], wsItems);
      await api.rotate(ws.id, request);
      await onChanged();
      await load();
    });

  return (
    <Modal title="Workspace settings" onClose={onClose}>
      <div className="max-h-[70vh] space-y-6 overflow-y-auto pr-1">
        {manage && (
          <form
            className="flex items-end gap-2"
            onSubmit={(e) => {
              e.preventDefault();
              run("rename", async () => {
                await api.renameWorkspace(ws.id, encryptWorkspaceMeta(ws, { ...ws.meta, name: name.trim() }));
                await onChanged();
              })();
            }}
          >
            <div className="flex-1">
              <Field label="Name">
                <Input value={name} onChange={(e) => setName(e.target.value)} required maxLength={64} />
              </Field>
            </div>
            <Button type="submit" variant="secondary" loading={busy === "rename"} disabled={name.trim() === ws.meta.name}>
              Rename
            </Button>
          </form>
        )}

        <section>
          <h3 className="mb-2 text-xs font-medium uppercase tracking-wider text-zinc-400">Members</h3>
          {!members ? (
            <div className="h-16"><Spinner /></div>
          ) : (
            <ul className="space-y-2">
              {members.map((m) => (
                <li key={m.user_id} className="rounded-lg border border-zinc-200 px-3 py-2 dark:border-zinc-800">
                  <div className="flex items-center gap-2">
                    {status[m.user_id] === "unverified" ? (
                      <ShieldAlert className="size-4 shrink-0 text-red-500" aria-label="Grant could not be verified" />
                    ) : (
                      <BadgeCheck className="size-4 shrink-0 text-emerald-500" aria-label="Signed grant verified" />
                    )}
                    <span className="min-w-0 flex-1 truncate text-sm">
                      {m.email}
                      {m.user_id === account.userId && <span className="text-zinc-400"> (you)</span>}
                    </span>
                    {manage && m.role !== "owner" && m.user_id !== account.userId ? (
                      <>
                        <Select
                          value={m.role}
                          options={ROLES}
                          className="h-8 w-28"
                          onChange={(role) =>
                            role &&
                            run(`role${m.user_id}`, async () => {
                              await api.changeRole(ws.id, m.user_id, { role: role as Role, ...newGrant(account, ws.id, m.user_id, role as Role, ws.keyVersion) });
                              await load();
                            })()
                          }
                        />
                        <Button variant="ghost" size="sm" onClick={remove(m)} loading={busy === `rm${m.user_id}`} aria-label="Remove member">
                          <UserMinus className="size-4" />
                        </Button>
                      </>
                    ) : (
                      <Badge>{m.role}</Badge>
                    )}
                  </div>
                  <div className="mt-1 pl-6 font-mono text-[11px] text-zinc-500" title="Compare this safety number with the person, in person or by phone">
                    {fingerprint(m.public_keys)}
                  </div>
                  {status[m.user_id] === "unverified" && (
                    <p className="mt-1 pl-6 text-xs text-red-600">This membership is not signed by an owner or admin. The server may have added it.</p>
                  )}
                </li>
              ))}
            </ul>
          )}
        </section>

        {manage && kind === "shared" && (
          <section>
            <h3 className="mb-2 text-xs font-medium uppercase tracking-wider text-zinc-400">Invite</h3>
            {!invite.found ? (
              <form
                className="flex gap-2"
                onSubmit={(e) => {
                  e.preventDefault();
                  run("lookup", async () => {
                    const u = await api.lookupUser(invite.email);
                    if (!verifyPublicKeys(u.user_id, u.public_keys)) throw new Error("That account's public keys failed their signature check.");
                    setInvite({ ...invite, found: u });
                  })();
                }}
              >
                <Input type="email" value={invite.email} onChange={(e) => setInvite({ ...invite, email: e.target.value })} placeholder="Email of an account on this server" required />
                <Button type="submit" variant="secondary" loading={busy === "lookup"}>
                  Find
                </Button>
              </form>
            ) : (
              <div className="space-y-3 rounded-lg border border-zinc-200 p-3 dark:border-zinc-800">
                <div className="text-sm">{invite.found.email}</div>
                <div className="rounded-md bg-amber-50 p-2 text-xs text-amber-800 dark:bg-amber-950/40 dark:text-amber-200">
                  Before sharing, ask them to read you their safety number and check it matches:
                  <div className="mt-1 font-mono text-sm">{fingerprint(invite.found.public_keys)}</div>
                </div>
                <Select value={invite.role} onChange={(r) => setInvite({ ...invite, role: (r || "editor") as Role })} options={ROLES} />
                <p className="text-xs text-zinc-500">{ROLE_HELP[invite.role]}</p>
                <div className="flex gap-2">
                  <Button variant="secondary" className="flex-1" onClick={() => setInvite({ email: "", role: "editor" })}>
                    Cancel
                  </Button>
                  <Button
                    className="flex-1"
                    loading={busy === "invite"}
                    onClick={run("invite", async () => {
                      const f = invite.found!;
                      await api.addMember(ws.id, {
                        user_id: f.user_id,
                        role: invite.role,
                        key_version: ws.keyVersion,
                        wrapped_key: wrapWorkspaceKeyFor(f.public_keys, ws.id, f.user_id, ws.keyVersion, ws.key),
                        ...newGrant(account, ws.id, f.user_id, invite.role, ws.keyVersion),
                      });
                      setInvite({ email: "", role: "editor" });
                      await load();
                    })}
                  >
                    <UserPlus className="size-4" /> Add member
                  </Button>
                </div>
              </div>
            )}
          </section>
        )}

        <p className="text-xs text-zinc-500">
          Your safety number: <span className="font-mono">{fingerprint(account.publicKeys)}</span>
        </p>

        <ErrorText error={error} />

        {ws.role === "owner" && kind === "shared" && (
          <Button
            variant="ghost"
            className="w-full text-red-600"
            loading={busy === "delete"}
            onClick={run("delete", async () => {
              if (!confirm(`Delete "${ws.meta.name}" and every item in it for all members? This cannot be undone.`)) return;
              await api.deleteWorkspace(ws.id);
              await onDeleted();
              onClose();
            })}
          >
            <Trash2 className="size-4" /> Delete workspace
          </Button>
        )}
      </div>
    </Modal>
  );
}

export function MoveModal({
  workspaces, current, onMove, onClose,
}: { workspaces: UnlockedWorkspace[]; current: string; onMove: (ws: UnlockedWorkspace) => Promise<void>; onClose: () => void }) {
  const targets = workspaces.filter((w) => w.id !== current && w.role !== "viewer");
  const [busy, setBusy] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);
  return (
    <Modal title="Move to workspace" onClose={onClose}>
      {targets.length === 0 && <p className="text-sm text-zinc-500">Create another workspace first.</p>}
      <ul className="space-y-2">
        {targets.map((w) => (
          <li key={w.id}>
            <Button
              variant="secondary"
              className="w-full justify-start"
              loading={busy === w.id}
              onClick={async () => {
                setBusy(w.id);
                setError(null);
                try {
                  await onMove(w);
                  onClose();
                } catch (e) {
                  setError(errMsg(e));
                } finally {
                  setBusy(null);
                }
              }}
            >
              {w.meta.name}
            </Button>
          </li>
        ))}
      </ul>
      <p className="mt-3 text-xs text-zinc-500">The item is re-encrypted with the target workspace's key. Its version history stays behind.</p>
      <ErrorText error={error} />
    </Modal>
  );
}
