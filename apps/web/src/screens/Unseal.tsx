// SPDX-License-Identifier: AGPL-3.0-only
import { useState } from "react";
import { Lock } from "lucide-react";
import { wrapUnsealShare } from "@xvault/crypto";
import { api, ApiError, type SealStatus } from "../lib/api";
import { AuthCard, Button, ErrorText, Field, PasswordInput, cx, errMsg } from "../components/ui";

export function UnsealScreen({ status, onChange }: { status: SealStatus; onChange: (s: SealStatus) => void }) {
  const [share, setShare] = useState("");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const threshold = status.threshold ?? 0;

  const submit = async (e: React.FormEvent) => {
    e.preventDefault();
    setBusy(true);
    setError(null);
    try {
      // Always fetch a fresh one-time key: each share is encrypted to its own X-Wing key.
      const fresh = await api.sealStatus();
      if (!fresh.sealed || !fresh.unseal_key) return onChange(fresh);
      const env = wrapUnsealShare(fresh.unseal_key.public_key, fresh.unseal_key.id, share);
      const st = await api.unseal(fresh.unseal_key.id, env);
      setShare("");
      onChange(st);
    } catch (err) {
      if (err instanceof ApiError && err.body && typeof err.body === "object" && "status" in err.body) {
        onChange((err.body as { status: SealStatus }).status);
      }
      setError(errMsg(err));
    } finally {
      setBusy(false);
    }
  };

  return (
    <AuthCard
      title="Server is sealed"
      subtitle="Enter unseal shares one at a time. Each share is encrypted to a one-time post-quantum key before it leaves this page."
    >
      <div className="mb-6 flex items-center gap-3">
        <div className="flex size-10 items-center justify-center rounded-full bg-zinc-100 dark:bg-zinc-800">
          <Lock className="size-5" />
        </div>
        <div className="flex-1">
          <div className="flex gap-1.5">
            {Array.from({ length: threshold }, (_, i) => (
              <div key={i} className={cx("h-1.5 flex-1 rounded-full", i < status.progress ? "bg-emerald-500" : "bg-zinc-200 dark:bg-zinc-800")} />
            ))}
          </div>
          <p className="mt-1.5 text-xs text-zinc-500">
            {status.progress} of {threshold} shares entered
          </p>
        </div>
      </div>
      <form className="space-y-4" onSubmit={submit}>
        <Field label="Unseal share">
          <PasswordInput value={share} onChange={(e) => setShare(e.target.value)} placeholder="xvs1_…" autoComplete="off" spellCheck={false} required autoFocus />
        </Field>
        <ErrorText error={error} />
        <Button type="submit" className="w-full" loading={busy}>
          Submit share
        </Button>
        {status.progress > 0 && (
          <Button type="button" variant="ghost" className="w-full" onClick={async () => onChange(await api.resetUnseal())}>
            Start over
          </Button>
        )}
      </form>
    </AuthCard>
  );
}
