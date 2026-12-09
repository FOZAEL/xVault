// SPDX-License-Identifier: AGPL-3.0-only
import { useEffect, useMemo, useState } from "react";
import { parseTotp, totpNow } from "@xvault/crypto";
import { CopyButton } from "./ui";

export function TotpCode({ secret }: { secret: string }) {
  const params = useMemo(() => {
    try {
      return parseTotp(secret);
    } catch {
      return null;
    }
  }, [secret]);
  const [now, setNow] = useState(Date.now());
  useEffect(() => {
    const t = setInterval(() => setNow(Date.now()), 1000);
    return () => clearInterval(t);
  }, []);
  if (!params) return <span className="text-sm text-red-600">Authenticator key is not valid</span>;
  const { code, remaining } = totpNow(params, now);
  const frac = remaining / params.period;
  const r = 9;
  const c = 2 * Math.PI * r;
  return (
    <div className="flex items-center gap-3">
      <span className="font-mono text-lg tracking-[0.2em] tabular-nums">
        {code.slice(0, Math.ceil(code.length / 2))} {code.slice(Math.ceil(code.length / 2))}
      </span>
      <svg viewBox="0 0 24 24" className="size-5 -rotate-90">
        <circle cx="12" cy="12" r={r} className="fill-none stroke-zinc-200 dark:stroke-zinc-800" strokeWidth="3" />
        <circle
          cx="12"
          cy="12"
          r={r}
          className={remaining <= 5 ? "fill-none stroke-red-500" : "fill-none stroke-emerald-500"}
          strokeWidth="3"
          strokeDasharray={c}
          strokeDashoffset={c * (1 - frac)}
          strokeLinecap="round"
        />
      </svg>
      <span className="w-6 text-xs tabular-nums text-zinc-500">{remaining}s</span>
      <CopyButton value={code} label="Copy code" />
    </div>
  );
}
