// SPDX-License-Identifier: AGPL-3.0-only
import { useState } from "react";
import { AlarmClock, KeyRound, Repeat, ShieldAlert, ShieldCheck, Terminal, TimerReset, Siren } from "lucide-react";
import { breachIssue, pwnedCount, pwnedRange, type HealthIssue, type HealthKind } from "@xvault/crypto";
import { api } from "../lib/api";
import type { Row } from "./ItemView";
import { Button, ErrorText, cx, errMsg } from "./ui";

export const HEALTH_LABEL: Record<HealthKind, { title: string; icon: typeof KeyRound; hint: string }> = {
  breached: { title: "Breached", icon: Siren, hint: "Seen in public data breaches. Change these first." },
  reused: { title: "Reused", icon: Repeat, hint: "One leak opens every account that shares the password." },
  weak: { title: "Weak", icon: KeyRound, hint: "Short, common or simple. Generate a new one." },
  ssh: { title: "SSH keys", icon: Terminal, hint: "Old algorithms, short RSA keys or no passphrase." },
  expiring: { title: "Expiring", icon: AlarmClock, hint: "Cards, documents, certificates and secrets near their date." },
  old: { title: "Old", icon: TimerReset, hint: "Login passwords not changed for a year." },
};
export const HEALTH_ORDER: HealthKind[] = ["breached", "reused", "weak", "ssh", "expiring", "old"];

/** Checks every password in the rows against Have I Been Pwned; returns breach issues. */
export async function checkBreaches(rows: Row[], onProgress: (done: number, total: number) => void): Promise<HealthIssue[]> {
  const byPrefix = new Map<string, { suffix: string; itemId: string; pw: string }[]>();
  for (const r of rows) {
    const pw = r.plain?.fields?.password;
    if (!pw) continue;
    const { prefix, suffix } = pwnedRange(pw);
    byPrefix.set(prefix, [...(byPrefix.get(prefix) ?? []), { suffix, itemId: r.rec.id, pw }]);
  }
  const prefixes = [...byPrefix.keys()];
  const out: HealthIssue[] = [];
  let done = 0;
  onProgress(0, prefixes.length);
  const worker = async () => {
    for (let p = prefixes.shift(); p; p = prefixes.shift()) {
      const body = await api.pwnedRange(p);
      for (const x of byPrefix.get(p)!) {
        const n = pwnedCount(body, x.suffix);
        if (n > 0) out.push(breachIssue(x.itemId, x.pw, n));
      }
      onProgress(++done, byPrefix.size);
    }
  };
  await Promise.all([worker(), worker(), worker(), worker()]);
  return out;
}

/** The overview shown when Health is picked and no item is open. */
export function HealthSummary({ issues, breachChecked, onCheck, onPick }: {
  issues: HealthIssue[];
  breachChecked: Date | null;
  onCheck: () => Promise<void>;
  onPick: (kind: HealthKind) => void;
}) {
  const [busy, setBusy] = useState(false);
  const [err, setErr] = useState<string | null>(null);
  const items = new Set(issues.map((i) => i.itemId)).size;
  const danger = issues.some((i) => i.level === "danger");
  return (
    <div className="mx-auto max-w-2xl space-y-6 p-8">
      <div className="flex items-start gap-4">
        <div className={cx("grid size-11 place-items-center rounded-xl", items === 0 ? "bg-emerald-100 text-emerald-700 dark:bg-emerald-950/60 dark:text-emerald-300" : danger ? "bg-red-100 text-red-700 dark:bg-red-950/60 dark:text-red-300" : "bg-amber-100 text-amber-800 dark:bg-amber-950/60 dark:text-amber-300")}>
          {items === 0 ? <ShieldCheck className="size-5" /> : <ShieldAlert className="size-5" />}
        </div>
        <div>
          <h2 className="text-xl font-semibold tracking-tight">Vault health</h2>
          <p className="mt-1 text-sm text-zinc-500">
            {items === 0 ? "Nothing to fix in this workspace." : `${items} item${items === 1 ? "" : "s"} need${items === 1 ? "s" : ""} attention.`} Checks run on this device; your passwords never leave it.
          </p>
        </div>
      </div>

      <div className="grid grid-cols-2 gap-2 sm:grid-cols-3">
        {HEALTH_ORDER.map((k) => {
          const n = issues.filter((i) => i.kind === k).length;
          const L = HEALTH_LABEL[k];
          return (
            <button key={k} type="button" disabled={!n} onClick={() => onPick(k)}
              className="rounded-xl border border-zinc-200 p-3 text-left enabled:hover:bg-zinc-50 disabled:opacity-60 dark:border-zinc-800 dark:enabled:hover:bg-zinc-900">
              <div className="flex items-center gap-2 text-sm text-zinc-500"><L.icon className="size-4" /> {L.title}</div>
              <div className={cx("mt-1 text-2xl font-semibold tabular-nums", n && (k === "breached" || k === "reused") ? "text-red-600 dark:text-red-400" : n ? "text-amber-600 dark:text-amber-400" : "")}>
                {k === "breached" && !breachChecked ? "?" : n}
              </div>
            </button>
          );
        })}
      </div>

      <div className="rounded-xl border border-zinc-200 p-4 dark:border-zinc-800">
        <div className="flex items-center gap-3">
          <Siren className="size-5 text-zinc-400" />
          <div className="flex-1 text-sm">
            <div className="font-medium">Breached passwords</div>
            <div className="text-zinc-500">
              {breachChecked ? `Checked ${breachChecked.toLocaleTimeString()}.` : "Not checked yet."} Your server asks Have I Been Pwned for hashes that start with the same 5 characters as each password's SHA-1 hash, and this device compares the rest. The password itself is never sent.
            </div>
          </div>
          <Button variant="secondary" size="sm" loading={busy} onClick={async () => {
            setBusy(true);
            setErr(null);
            try {
              await onCheck();
            } catch (e) {
              setErr(errMsg(e));
            } finally {
              setBusy(false);
            }
          }}>{breachChecked ? "Check again" : "Check now"}</Button>
        </div>
        <ErrorText error={err} />
      </div>

      <p className="text-xs text-zinc-500">Open an item to see why it was flagged. You can dismiss a warning you have decided to accept; it comes back if the password or key changes.</p>
    </div>
  );
}

/** The warnings for one open item, with Dismiss. */
export function ItemHealth({ issues, canWrite, onDismiss }: { issues: HealthIssue[]; canWrite: boolean; onDismiss: (key: string) => Promise<void> }) {
  const [busy, setBusy] = useState<string | null>(null);
  if (!issues.length) return null;
  return (
    <div className="mx-auto max-w-2xl px-8 pt-6">
      <div className="space-y-1.5 rounded-xl border border-amber-200 bg-amber-50/60 p-3 dark:border-amber-900/50 dark:bg-amber-950/20">
        {issues.map((i) => {
          const L = HEALTH_LABEL[i.kind];
          return (
            <div key={i.key} className="flex items-start gap-2.5 text-sm">
              <L.icon className={cx("mt-0.5 size-4 shrink-0", i.level === "danger" ? "text-red-600 dark:text-red-400" : "text-amber-600 dark:text-amber-400")} />
              <div className="min-w-0 flex-1"><span className="font-medium">{L.title}.</span> <span className="text-zinc-600 dark:text-zinc-300">{i.reason}</span></div>
              {canWrite && (
                <Button variant="ghost" size="sm" className="h-7 px-2 text-xs" loading={busy === i.key} onClick={async () => {
                  setBusy(i.key);
                  try {
                    await onDismiss(i.key);
                  } finally {
                    setBusy(null);
                  }
                }}>Dismiss</Button>
              )}
            </div>
          );
        })}
      </div>
    </div>
  );
}
