// SPDX-License-Identifier: AGPL-3.0-only
import { useState } from "react";
import { Download, ShieldCheck } from "lucide-react";
import { api } from "../lib/api";
import { AuthCard, Button, CopyButton, ErrorText, Field, Input, errMsg } from "../components/ui";

export function SetupScreen({ onDone }: { onDone: () => void }) {
  const [token, setToken] = useState("");
  const [shares, setShares] = useState(3);
  const [threshold, setThreshold] = useState(2);
  const [result, setResult] = useState<string[] | null>(null);
  const [saved, setSaved] = useState(false);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);

  if (result) {
    const download = () => {
      const text =
        `xVault unseal shares\nCreated: ${new Date().toISOString()}\nAny ${threshold} of these ${result.length} shares unseal the server.\n` +
        `Store each share in a different place. Anyone holding ${threshold} shares can unseal the server.\n\n` +
        result.map((s, i) => `Share ${i + 1}: ${s}`).join("\n") +
        "\n";
      const url = URL.createObjectURL(new Blob([text], { type: "text/plain" }));
      const a = document.createElement("a");
      a.href = url;
      a.download = "xvault-unseal-shares.txt";
      a.click();
      URL.revokeObjectURL(url);
    };
    return (
      <AuthCard
        title="Save your unseal shares"
        subtitle={`The server is sealed after every restart. Any ${threshold} of these ${result.length} shares unseal it. They are shown only once.`}
      >
        <ol className="space-y-2">
          {result.map((s, i) => (
            <li key={s} className="flex items-center gap-2 rounded-lg border border-zinc-200 bg-zinc-50 py-1 pl-3 pr-1 dark:border-zinc-800 dark:bg-zinc-950">
              <span className="w-14 shrink-0 text-xs font-medium text-zinc-500">Share {i + 1}</span>
              <code className="min-w-0 flex-1 truncate font-mono text-xs">{s}</code>
              <CopyButton value={s} label={`Copy share ${i + 1}`} />
            </li>
          ))}
        </ol>
        <div className="mt-4 rounded-lg bg-amber-50 p-3 text-sm text-amber-800 dark:bg-amber-950/40 dark:text-amber-200">
          Keep each share in a different place (password-protected USB, printed paper, a trusted person). Do not store them on this server.
        </div>
        <Button variant="secondary" className="mt-4 w-full" onClick={download}>
          <Download className="size-4" /> Download as text file
        </Button>
        <label className="mt-5 flex items-start gap-2.5 text-sm">
          <input type="checkbox" className="mt-0.5 size-4 accent-zinc-900" checked={saved} onChange={(e) => setSaved(e.target.checked)} />
          I saved the shares somewhere safe. Next I will unseal the server with {threshold} of them to prove it.
        </label>
        <Button className="mt-5 w-full" disabled={!saved} onClick={onDone}>
          Continue to unseal
        </Button>
      </AuthCard>
    );
  }

  return (
    <AuthCard
      title="Set up this server"
      subtitle="Create the server's root key. It is split into unseal shares, and the server stays sealed until enough shares are entered."
    >
      <form
        className="space-y-4"
        onSubmit={async (e) => {
          e.preventDefault();
          setBusy(true);
          setError(null);
          try {
            const r = await api.init(token.trim(), shares, threshold);
            setResult(r.shares);
          } catch (err) {
            setError(errMsg(err));
          } finally {
            setBusy(false);
          }
        }}
      >
        <Field label="Setup token" hint={<>Printed in the server log at start-up: <code>docker logs &lt;api container&gt;</code></>}>
          <Input value={token} onChange={(e) => setToken(e.target.value)} autoComplete="off" spellCheck={false} required className="font-mono" />
        </Field>
        <div className="grid grid-cols-2 gap-3">
          <Field label="Shares">
            <Input type="number" min={2} max={16} value={shares} onChange={(e) => setShares(Number(e.target.value))} />
          </Field>
          <Field label="Needed to unseal">
            <Input type="number" min={2} max={shares} value={threshold} onChange={(e) => setThreshold(Number(e.target.value))} />
          </Field>
        </div>
        <p className="flex gap-2 text-xs text-zinc-500">
          <ShieldCheck className="size-4 shrink-0" /> 2 of 3 suits a single owner; 3 of 5 suits a group.
        </p>
        <ErrorText error={error} />
        <Button type="submit" className="w-full" loading={busy}>
          Initialize server
        </Button>
      </form>
    </AuthCard>
  );
}
