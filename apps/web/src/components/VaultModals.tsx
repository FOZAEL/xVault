// SPDX-License-Identifier: AGPL-3.0-only
import { useEffect, useState } from "react";
import { LogOut, RotateCcw } from "lucide-react";
import {
  DEFAULT_KDF, TEMPLATES, decryptItem, rewrapForNewPassword, type Item, type ItemRecord, type UnlockedWorkspace,
} from "@xvault/crypto";
import { api, setToken } from "../lib/api";
import { estimateBits } from "../lib/strength";
import { authKeyFor, checkMasterPassword } from "../lib/verify";
import type { Session } from "../lib/session";
import { iconFor } from "../lib/icons";
import { Modal } from "./Modal";
import { Button, ErrorText, Field, PasswordInput, Spinner, errMsg } from "./ui";

export function TypePicker({ onPick, onClose }: { onPick: (type: string) => void; onClose: () => void }) {
  return (
    <Modal title="New item" onClose={onClose}>
      <div className="grid grid-cols-2 gap-2">
        {TEMPLATES.map((t) => {
          const Icon = iconFor(t.type);
          return (
            <button
              key={t.type}
              onClick={() => onPick(t.type)}
              className="flex items-center gap-3 rounded-lg border border-zinc-200 px-3 py-2.5 text-left text-sm hover:border-zinc-300 hover:bg-zinc-50 dark:border-zinc-800 dark:hover:border-zinc-700 dark:hover:bg-zinc-800/60"
            >
              <Icon className="size-4 text-zinc-500" /> {t.label}
            </button>
          );
        })}
      </div>
    </Modal>
  );
}

export function RepromptModal({ session, onDone }: { session: Session; onDone: (ok: boolean) => void }) {
  const [pw, setPw] = useState("");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  return (
    <Modal title="Confirm it's you" onClose={() => onDone(false)}>
      <form
        className="space-y-4"
        onSubmit={async (e) => {
          e.preventDefault();
          setBusy(true);
          setError(null);
          try {
            if (await checkMasterPassword(session, pw)) onDone(true);
            else setError("Master password is wrong.");
          } catch (err) {
            setError(errMsg(err));
          } finally {
            setBusy(false);
          }
        }}
      >
        <p className="text-sm text-zinc-500">This field asks for your master password before it is shown.</p>
        <Field label="Master password">
          <PasswordInput value={pw} onChange={(e) => setPw(e.target.value)} autoFocus required autoComplete="current-password" />
        </Field>
        <ErrorText error={error} />
        <Button type="submit" className="w-full" loading={busy}>
          Show
        </Button>
      </form>
    </Modal>
  );
}

export function HistoryModal({
  ws, rec, canWrite, onRestore, onClose,
}: { ws: UnlockedWorkspace; rec: ItemRecord; canWrite: boolean; onRestore: (p: Item) => Promise<void>; onClose: () => void }) {
  const [versions, setVersions] = useState<{ revision: number; created_at: string; plain: Item | null }[] | null>(null);
  const [error, setError] = useState<string | null>(null);
  useEffect(() => {
    api
      .versions(rec.id)
      .then((r) =>
        setVersions(
          r.versions.map((v) => {
            let plain: Item | null = null;
            try {
              plain = decryptItem(ws, { ...rec, ...v });
            } catch {
              /* older key version not available */
            }
            return { revision: v.revision, created_at: v.created_at, plain };
          }),
        ),
      )
      .catch((e) => setError(errMsg(e)));
  }, [rec, ws]);
  return (
    <Modal title="History" onClose={onClose}>
      <ErrorText error={error} />
      {!versions && !error && <div className="h-24"><Spinner /></div>}
      {versions && versions.length === 0 && <p className="text-sm text-zinc-500">No earlier versions. Each save keeps the previous one (up to 50).</p>}
      <ul className="max-h-96 space-y-2 overflow-y-auto">
        {versions?.map((v) => (
          <li key={v.revision} className="flex items-center gap-3 rounded-lg border border-zinc-200 px-3 py-2 dark:border-zinc-800">
            <div className="min-w-0 flex-1">
              <div className="truncate text-sm font-medium">{v.plain?.name ?? "Unreadable version"}</div>
              <div className="text-xs text-zinc-500">
                Revision {v.revision} · {new Date(v.created_at).toLocaleString()}
              </div>
            </div>
            {canWrite && v.plain && (
              <Button variant="secondary" size="sm" onClick={async () => { await onRestore(v.plain!); onClose(); }}>
                <RotateCcw className="size-4" /> Restore
              </Button>
            )}
          </li>
        ))}
      </ul>
    </Modal>
  );
}

export function SealModal({ session, onClose, onSealed }: { session: Session; onClose: () => void; onSealed: () => void }) {
  const [pw, setPw] = useState("");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  return (
    <Modal title="Seal the server" onClose={onClose}>
      <p className="text-sm text-zinc-500">
        Sealing wipes the server's keys from memory and signs everyone out. Nobody can use the vault until enough unseal shares are entered again. Use this if you think
        the server is compromised.
      </p>
      <form
        className="mt-4 space-y-4"
        onSubmit={async (e) => {
          e.preventDefault();
          setBusy(true);
          setError(null);
          try {
            await api.seal(await authKeyFor(session.account.email, pw));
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

export function PasswordModal({ session, onClose }: { session: Session; onClose: () => void }) {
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
              const current_auth_key = await authKeyFor(session.account.email, cur);
              const np = await rewrapForNewPassword(session.account, pw, DEFAULT_KDF);
              const res = await api.changePassword({ current_auth_key, ...np });
              setToken(res.token);
              session.token = res.token;
              session.wrappedAccountKey = res.account.wrapped_account_key;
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
