// SPDX-License-Identifier: AGPL-3.0-only
import { useMemo, useState } from "react";
import { Fingerprint, KeyRound } from "lucide-react";
import {
  DEFAULT_KDF, createAccount, deriveLogin, unlockWithWrapKey, recoveryAuthKey, unlockWithRecovery,
  rewrapForNewPassword, wipe, normalizeWords, randomBytes, type KdfParams,
} from "@xvault/crypto";
import { api, setToken } from "../lib/api";
import { passkeysSupported, signInWithPasskey } from "../lib/passkey";
import { estimateBits } from "../lib/strength";
import { lastEmail, rememberEmail, type Session } from "../lib/session";
import { AuthCard, Button, ErrorText, Field, Input, PasswordInput, cx, errMsg } from "../components/ui";

function Strength({ pw }: { pw: string }) {
  const bits = estimateBits(pw);
  const level = bits >= 80 ? 3 : bits >= 60 ? 2 : bits >= 40 ? 1 : 0;
  const labels = ["Too weak", "Weak", "Good", "Strong"];
  const colors = ["bg-red-500", "bg-amber-500", "bg-emerald-500", "bg-emerald-600"];
  return (
    <div className="flex items-center gap-2">
      <div className="flex flex-1 gap-1">
        {[0, 1, 2, 3].map((i) => (
          <div key={i} className={cx("h-1 flex-1 rounded-full", pw && i <= level ? colors[level] : "bg-zinc-200 dark:bg-zinc-800")} />
        ))}
      </div>
      <span className="w-16 text-right text-xs text-zinc-500">{pw ? labels[level] : ""}</span>
    </div>
  );
}

function RecoveryWords({ words, onConfirmed }: { words: string[]; onConfirmed: () => void }) {
  const [step, setStep] = useState<"show" | "confirm">("show");
  const picks = useMemo(() => {
    const r = randomBytes(2);
    const a = r[0]! % 12;
    const b = 12 + (r[1]! % 12);
    return [a, b];
  }, []);
  const [answers, setAnswers] = useState(["", ""]);
  const [error, setError] = useState<string | null>(null);

  if (step === "show") {
    return (
      <AuthCard
        title="Your recovery key"
        subtitle="If you forget your master password, these 24 words are the only way back in. Nobody, including the server owner, can reset it."
      >
        <ol className="grid grid-cols-3 gap-2 rounded-xl border border-zinc-200 bg-zinc-50 p-4 dark:border-zinc-800 dark:bg-zinc-950">
          {words.map((w, i) => (
            <li key={i} className="flex gap-1.5 font-mono text-sm">
              <span className="w-5 text-right text-zinc-400">{i + 1}</span>
              <span>{w}</span>
            </li>
          ))}
        </ol>
        <p className="mt-4 text-sm text-zinc-500">Write them on paper and keep it somewhere safe. Do not save a photo or a cloud note.</p>
        <Button className="mt-5 w-full" onClick={() => setStep("confirm")}>
          I wrote them down
        </Button>
      </AuthCard>
    );
  }
  return (
    <AuthCard title="Confirm your recovery key" subtitle="Type two of the words to make sure you saved them.">
      <form
        className="space-y-4"
        onSubmit={(e) => {
          e.preventDefault();
          if (picks.every((p, i) => answers[i]!.trim().toLowerCase() === words[p])) onConfirmed();
          else setError("Those words do not match. Check your copy.");
        }}
      >
        {picks.map((p, i) => (
          <Field key={p} label={`Word ${p + 1}`}>
            <Input
              value={answers[i]}
              onChange={(e) => setAnswers((a) => a.map((x, j) => (j === i ? e.target.value : x)))}
              autoComplete="off"
              spellCheck={false}
              className="font-mono"
              required
            />
          </Field>
        ))}
        <ErrorText error={error} />
        <div className="flex gap-2">
          <Button type="button" variant="secondary" className="flex-1" onClick={() => setStep("show")}>
            Show again
          </Button>
          <Button type="submit" className="flex-1">
            Open my vault
          </Button>
        </div>
      </form>
    </AuthCard>
  );
}

export function CreateAccountScreen({ owner, onSession, onLogin }: { owner: boolean; onSession: (s: Session) => void; onLogin: () => void }) {
  const [email, setEmail] = useState("");
  const [pw, setPw] = useState("");
  const [pw2, setPw2] = useState("");
  const [token, setTokenText] = useState("");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [pending, setPending] = useState<{ words: string[]; session: Session } | null>(null);

  if (pending) return <RecoveryWords words={pending.words} onConfirmed={() => onSession(pending.session)} />;

  return (
    <AuthCard
      title={owner ? "Create the owner account" : "Create an account"}
      subtitle="Your master password never leaves this device. It derives the keys that encrypt your vault."
    >
      <form
        className="space-y-4"
        onSubmit={async (e) => {
          e.preventDefault();
          setError(null);
          if (pw !== pw2) return setError("Passwords do not match.");
          if (estimateBits(pw) < 50) return setError("Choose a longer master password, for example four or five random words.");
          setBusy(true);
          try {
            const n = await createAccount(email, pw, DEFAULT_KDF);
            const res = await api.register({ ...n.request, ...(owner ? { setup_token: token.trim() } : {}) });
            setToken(res.token);
            rememberEmail(n.request.email);
            setPending({ words: n.recoveryWords, session: { token: res.token, isOwner: res.account.is_owner, account: n.account, wrappedAccountKey: res.account.wrapped_account_key } });
          } catch (err) {
            setError(errMsg(err));
          } finally {
            setBusy(false);
          }
        }}
      >
        {owner && (
          <Field label="Setup token" hint="The same token from the server log.">
            <Input value={token} onChange={(e) => setTokenText(e.target.value)} autoComplete="off" spellCheck={false} required className="font-mono" />
          </Field>
        )}
        <Field label="Email">
          <Input type="email" value={email} onChange={(e) => setEmail(e.target.value)} autoComplete="username" required />
        </Field>
        <Field label="Master password">
          <PasswordInput value={pw} onChange={(e) => setPw(e.target.value)} autoComplete="new-password" required />
        </Field>
        <Strength pw={pw} />
        <Field label="Confirm master password">
          <PasswordInput value={pw2} onChange={(e) => setPw2(e.target.value)} autoComplete="new-password" required />
        </Field>
        <ErrorText error={error} />
        <Button type="submit" className="w-full" loading={busy}>
          {busy ? "Deriving keys…" : "Create account"}
        </Button>
        {!owner && (
          <Button type="button" variant="ghost" className="w-full" onClick={onLogin}>
            I already have an account
          </Button>
        )}
      </form>
    </AuthCard>
  );
}

export function LoginScreen({ onSession, onRecover, onSignup }: { onSession: (s: Session) => void; onRecover: () => void; onSignup?: () => void }) {
  const [email, setEmail] = useState(lastEmail());
  const [pw, setPw] = useState("");
  const [busy, setBusy] = useState(false);
  const [pkBusy, setPkBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);

  return (
    <AuthCard title="Unlock your vault" subtitle="Enter your master password. It is stretched with Argon2id on this device.">
      <form
        className="space-y-4"
        onSubmit={async (e) => {
          e.preventDefault();
          setBusy(true);
          setError(null);
          try {
            const pre = await api.prelogin(email);
            const { authKey, wrapKey } = await deriveLogin(pw, pre.salt, pre.kdf as KdfParams);
            const res = await api.login(email, authKey);
            const account = unlockWithWrapKey(res.account, wrapKey);
            wipe(wrapKey);
            setToken(res.token);
            rememberEmail(res.account.email);
            onSession({ token: res.token, isOwner: res.account.is_owner, account, wrappedAccountKey: res.account.wrapped_account_key });
          } catch (err) {
            setError(errMsg(err));
          } finally {
            setBusy(false);
          }
        }}
      >
        <Field label="Email">
          <Input type="email" value={email} onChange={(e) => setEmail(e.target.value)} autoComplete="username" required autoFocus={!email} />
        </Field>
        <Field label="Master password">
          <PasswordInput value={pw} onChange={(e) => setPw(e.target.value)} autoComplete="current-password" required autoFocus={!!email} />
        </Field>
        <ErrorText error={error} />
        <Button type="submit" className="w-full" loading={busy}>
          {busy ? "Unlocking…" : "Unlock"}
        </Button>
        {passkeysSupported() && (
          <Button type="button" variant="secondary" className="w-full" loading={pkBusy} onClick={async () => {
            setPkBusy(true);
            setError(null);
            try {
              const { res, account } = await signInWithPasskey();
              setToken(res.token);
              rememberEmail(res.account.email);
              onSession({ token: res.token, isOwner: res.account.is_owner, account, wrappedAccountKey: res.account.wrapped_account_key });
            } catch (err) {
              setError(err instanceof DOMException && err.name === "NotAllowedError" ? "The passkey prompt was closed or timed out." : errMsg(err));
            } finally {
              setPkBusy(false);
            }
          }}>
            <Fingerprint className="size-4" /> Unlock with a passkey
          </Button>
        )}
        <div className="flex justify-between">
          <Button type="button" variant="ghost" size="sm" onClick={onRecover}>
            <KeyRound className="size-4" /> Use recovery key
          </Button>
          {onSignup && (
            <Button type="button" variant="ghost" size="sm" onClick={onSignup}>
              Create account
            </Button>
          )}
        </div>
      </form>
    </AuthCard>
  );
}

export function RecoverScreen({ onSession, onBack }: { onSession: (s: Session) => void; onBack: () => void }) {
  const [email, setEmail] = useState(lastEmail());
  const [words, setWords] = useState("");
  const [pw, setPw] = useState("");
  const [pw2, setPw2] = useState("");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);

  return (
    <AuthCard title="Recover your account" subtitle="Use your 24-word recovery key to set a new master password. Your vault stays as it is.">
      <form
        className="space-y-4"
        onSubmit={async (e) => {
          e.preventDefault();
          setError(null);
          if (pw !== pw2) return setError("Passwords do not match.");
          if (estimateBits(pw) < 50) return setError("Choose a longer master password.");
          setBusy(true);
          try {
            const w = normalizeWords(words);
            const rec = await api.recover(email, recoveryAuthKey(w));
            const account = unlockWithRecovery(rec.account, rec.recovery_wrapped_account_key, w);
            const np = await rewrapForNewPassword(account, pw, DEFAULT_KDF);
            setToken(rec.token);
            const res = await api.changePassword(np);
            setToken(res.token);
            onSession({ token: res.token, isOwner: res.account.is_owner, account, wrappedAccountKey: res.account.wrapped_account_key });
          } catch (err) {
            setError(errMsg(err));
          } finally {
            setBusy(false);
          }
        }}
      >
        <Field label="Email">
          <Input type="email" value={email} onChange={(e) => setEmail(e.target.value)} autoComplete="username" required />
        </Field>
        <Field label="Recovery key (24 words)">
          <textarea
            value={words}
            onChange={(e) => setWords(e.target.value)}
            rows={3}
            spellCheck={false}
            autoComplete="off"
            required
            className="w-full rounded-lg border border-zinc-200 bg-white px-3 py-2 font-mono text-sm outline-none focus:border-zinc-400 dark:border-zinc-800 dark:bg-zinc-900"
          />
        </Field>
        <Field label="New master password">
          <PasswordInput value={pw} onChange={(e) => setPw(e.target.value)} autoComplete="new-password" required />
        </Field>
        <Strength pw={pw} />
        <Field label="Confirm new master password">
          <PasswordInput value={pw2} onChange={(e) => setPw2(e.target.value)} autoComplete="new-password" required />
        </Field>
        <ErrorText error={error} />
        <Button type="submit" className="w-full" loading={busy}>
          Recover and set password
        </Button>
        <Button type="button" variant="ghost" className="w-full" onClick={onBack}>
          Back to sign in
        </Button>
      </form>
    </AuthCard>
  );
}
