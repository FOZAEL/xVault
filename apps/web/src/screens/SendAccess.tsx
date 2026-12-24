// SPDX-License-Identifier: AGPL-3.0-only
// The page a send link opens. It needs no account and never touches the vault:
// it reads the key from the part of the address after "#", which the browser
// does not send to the server.
import { useEffect, useRef, useState, type ReactNode } from "react";
import { Check, Copy, Download, Eye, EyeOff, Paperclip } from "lucide-react";
import { decryptAttachment, deriveSendKeys, fromB64url, openSend, parseSendHash, wipe, type SendContent, type SendKeys } from "@xvault/crypto";
import { ApiError, api } from "../lib/api";
import { formatSize } from "../lib/format";
import { AuthCard, Button, ErrorText, Field, PasswordInput, Spinner, errMsg } from "../components/ui";

type State =
  | { kind: "loading" }
  | { kind: "message"; title: string; text: string; retry?: boolean }
  | { kind: "ready"; send: "text" | "file"; password: boolean }
  | { kind: "open"; content: SendContent; viewsLeft: number | null; expiresAt: string };

const GONE: State = { kind: "message", title: "This link is no longer available", text: "It was deleted, it expired, or it was already opened as many times as the sender allowed. Ask the sender for a new one." };

function failure(e: unknown): State | null {
  if (!(e instanceof ApiError)) return null;
  if (e.status === 404) return GONE;
  if (e.status === 503) return { kind: "message", title: "The vault is offline for now", text: "The server that holds this link was restarted and its owner has to unlock it first. Try again later.", retry: true };
  return null;
}

export function SendAccessScreen({ hash }: { hash: string }) {
  const [state, setState] = useState<State>({ kind: "loading" });
  const [password, setPassword] = useState("");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [saved, setSaved] = useState(false);
  const keys = useRef<SendKeys | null>(null);
  const link = parseSendHash(hash);

  const load = () => {
    if (!link) return setState({ kind: "message", title: "This link is not complete", text: "Part of it is missing. Copy the whole link from the message you got and open it again." });
    setState({ kind: "loading" });
    api.sendInfo(link.id)
      .then((i) => setState({ kind: "ready", send: i.kind, password: i.has_password }))
      .catch((e) => setState(failure(e) ?? { kind: "message", title: "Cannot reach the server", text: errMsg(e), retry: true }));
  };
  useEffect(() => {
    load();
    return () => wipe(keys.current?.contentKey);
  }, []);

  const run = async (fn: () => Promise<void>) => {
    setBusy(true);
    setError(null);
    try {
      await fn();
    } catch (e) {
      const f = failure(e);
      if (f) setState(f);
      else setError(errMsg(e));
    } finally {
      setBusy(false);
    }
  };

  const open = () =>
    run(async () => {
      const k = await deriveSendKeys(link!.secret, password || undefined);
      const res = await api.openSend(link!.id, k.accessKey);
      keys.current = k;
      setState({ kind: "open", content: openSend(k.contentKey, link!.id, res.data), viewsLeft: res.views_left, expiresAt: res.expires_at });
      setPassword("");
    });

  const download = (file: NonNullable<SendContent["file"]>) =>
    run(async () => {
      const blob = await api.downloadSendFile(link!.id, keys.current!.accessKey);
      const key = fromB64url(file.key);
      const plain = decryptAttachment(key, link!.id, blob);
      wipe(key);
      const url = URL.createObjectURL(new Blob([plain as BlobPart], { type: "application/octet-stream" }));
      const a = document.createElement("a");
      a.href = url;
      a.download = file.name;
      a.click();
      setTimeout(() => URL.revokeObjectURL(url), 10_000);
      setSaved(true);
      setState((s) => (s.kind === "open" && s.viewsLeft !== null ? { ...s, viewsLeft: s.viewsLeft - 1 } : s));
    });

  if (state.kind === "loading") return <Spinner label="Opening…" />;
  if (state.kind === "message")
    return (
      <AuthCard title={state.title} subtitle={state.text}>
        {state.retry ? <Button className="w-full" onClick={load}>Try again</Button> : <About />}
      </AuthCard>
    );
  if (state.kind === "ready")
    return (
      <AuthCard title={state.send === "file" ? "Someone sent you a file" : "Someone sent you a message"} subtitle="It is encrypted, and only this link can open it.">
        <form
          className="space-y-4"
          onSubmit={(e) => {
            e.preventDefault();
            open();
          }}
        >
          {state.password && (
            <Field label="Password" hint="The sender protected this with a password. Ask them for it.">
              <PasswordInput autoFocus required autoComplete="off" value={password} onChange={(e) => setPassword(e.target.value)} />
            </Field>
          )}
          <ErrorText error={error} />
          <Button type="submit" className="w-full" loading={busy}>Open</Button>
          <About />
        </form>
      </AuthCard>
    );

  const { content, viewsLeft, expiresAt } = state;
  return (
    <AuthCard title={content.name || (content.file ? "A file for you" : "A message for you")} subtitle={content.from ? `Sent by someone who gave the address ${content.from}` : undefined}>
      <div className="space-y-4">
        {content.file ? (
          <>
            <div className="flex items-center gap-3 rounded-xl border border-zinc-200 px-4 py-3 dark:border-zinc-800">
              <Paperclip className="size-4 shrink-0 text-zinc-400" />
              <span className="min-w-0 flex-1 truncate text-sm font-medium">{content.file.name}</span>
              <span className="text-xs text-zinc-500">{formatSize(content.file.size)}</span>
            </div>
            <ErrorText error={error} />
            {viewsLeft === 0 ? (
              saved && <Note>Downloaded. That was the last download this link allowed.</Note>
            ) : (
              <Button className="w-full" loading={busy} onClick={() => download(content.file!)}><Download className="size-4" /> {saved ? "Download again" : "Download"}</Button>
            )}
            {viewsLeft === 1 && !saved && <Note>This link allows one download, so keep the file.</Note>}
          </>
        ) : (
          <>
            <SendText text={content.text ?? ""} covered={!!content.hidden} />
            {viewsLeft === 0 && <Note>This was the last time this link could be opened. Save the text before you close the page.</Note>}
          </>
        )}
        {viewsLeft !== 0 && <p className="text-xs text-zinc-500">The link works until {new Date(expiresAt).toLocaleString()}.</p>}
        <About />
      </div>
    </AuthCard>
  );
}

function Note({ children }: { children: ReactNode }) {
  return <p className="rounded-lg bg-amber-50 px-3 py-2 text-sm text-amber-800 dark:bg-amber-950/40 dark:text-amber-300">{children}</p>;
}

function SendText({ text, covered }: { text: string; covered: boolean }) {
  const [show, setShow] = useState(!covered);
  const [copied, setCopied] = useState(false);
  return (
    <div className="space-y-3">
      <div className="max-h-80 overflow-auto whitespace-pre-wrap break-words rounded-xl border border-zinc-200 bg-zinc-50 px-4 py-3 font-mono text-sm dark:border-zinc-800 dark:bg-zinc-950" data-testid="send-text">
        {show ? text : "••••••••••••"}
      </div>
      <div className="flex gap-2">
        {covered && (
          <Button variant="secondary" size="sm" onClick={() => setShow((s) => !s)}>
            {show ? <EyeOff className="size-4" /> : <Eye className="size-4" />} {show ? "Hide" : "Show"}
          </Button>
        )}
        <Button
          variant="secondary"
          size="sm"
          onClick={async () => {
            await navigator.clipboard.writeText(text);
            setCopied(true);
            setTimeout(() => setCopied(false), 1500);
          }}
        >
          {copied ? <Check className="size-4 text-emerald-500" /> : <Copy className="size-4" />} {copied ? "Copied" : "Copy"}
        </Button>
      </div>
    </div>
  );
}

function About() {
  return <p className="border-t border-zinc-200 pt-4 text-xs text-zinc-500 dark:border-zinc-800">Sent with xVault, a self-hosted password manager. Only open links from people you know.</p>;
}
