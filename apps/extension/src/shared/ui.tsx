// SPDX-License-Identifier: AGPL-3.0-only
import { createContext, forwardRef, useContext, useId, useState, type ButtonHTMLAttributes, type InputHTMLAttributes, type ReactNode } from "react";
import { Check, Copy, Eye, EyeOff, Loader2 } from "lucide-react";

export function cx(...c: (string | false | null | undefined)[]) {
  return c.filter(Boolean).join(" ");
}

type Variant = "primary" | "secondary" | "ghost";

export const Button = forwardRef<HTMLButtonElement, ButtonHTMLAttributes<HTMLButtonElement> & { variant?: Variant; loading?: boolean; size?: "sm" | "md" }>(
  function Button({ variant = "primary", loading, size = "md", className, children, disabled, ...rest }, ref) {
    const styles: Record<Variant, string> = {
      primary: "bg-zinc-900 text-white hover:bg-zinc-800 dark:bg-white dark:text-zinc-900 dark:hover:bg-zinc-200",
      secondary: "border border-zinc-200 bg-white hover:bg-zinc-50 dark:border-zinc-800 dark:bg-zinc-900 dark:hover:bg-zinc-800",
      ghost: "text-zinc-600 hover:bg-zinc-100 hover:text-zinc-900 dark:text-zinc-400 dark:hover:bg-zinc-800 dark:hover:text-zinc-100",
    };
    return (
      <button
        ref={ref}
        disabled={disabled || loading}
        className={cx(
          "inline-flex items-center justify-center gap-2 rounded-lg font-medium transition-colors focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-emerald-500 disabled:cursor-not-allowed disabled:opacity-50",
          size === "sm" ? "h-8 px-2.5 text-xs" : "h-9 px-3.5 text-sm",
          styles[variant],
          className,
        )}
        {...rest}
      >
        {loading && <Loader2 className="size-4 animate-spin" />}
        {children}
      </button>
    );
  },
);

export const Input = forwardRef<HTMLInputElement, InputHTMLAttributes<HTMLInputElement>>(function Input({ className, ...rest }, ref) {
  return (
    <input
      ref={ref}
      className={cx(
        "h-9 w-full rounded-lg border border-zinc-200 bg-white px-3 text-sm outline-none transition placeholder:text-zinc-400 focus:border-zinc-400 focus:ring-4 focus:ring-zinc-900/5 dark:border-zinc-800 dark:bg-zinc-900 dark:focus:border-zinc-600 dark:focus:ring-white/5",
        className,
      )}
      {...rest}
    />
  );
});

export function PasswordInput(props: InputHTMLAttributes<HTMLInputElement>) {
  const [show, setShow] = useState(false);
  return (
    <div className="relative">
      <Input {...props} type={show ? "text" : "password"} className={cx("pr-9 font-mono", props.className)} />
      <button type="button" tabIndex={-1} onClick={() => setShow((s) => !s)} aria-label={show ? "Hide" : "Show"}
        className="absolute inset-y-0 right-0 flex w-9 items-center justify-center text-zinc-400 hover:text-zinc-700 dark:hover:text-zinc-200">
        {show ? <EyeOff className="size-4" /> : <Eye className="size-4" />}
      </button>
    </div>
  );
}

export function Field({ label, children }: { label: string; children: ReactNode }) {
  return (
    <label className="block space-y-1">
      <span className="text-xs font-medium text-zinc-600 dark:text-zinc-400">{label}</span>
      {children}
    </label>
  );
}

export function ErrorText({ children }: { children: ReactNode }) {
  if (!children) return null;
  return <p className="rounded-lg bg-red-50 px-3 py-2 text-xs text-red-700 dark:bg-red-950/50 dark:text-red-300">{children}</p>;
}

/** The xVault mark (an X around an emerald core), from assets/chrome-web-store/icon.svg. */
export function Mark({ className }: { className?: string }) {
  const id = useId().replace(/:/g, "");
  return (
    <svg viewBox="16 16 96 96" className={className} aria-hidden="true">
      <defs>
        <linearGradient id={`bg${id}`} x1="64" y1="16" x2="64" y2="112" gradientUnits="userSpaceOnUse">
          <stop offset="0%" stopColor="#1c1c22" />
          <stop offset="100%" stopColor="#0d0d11" />
        </linearGradient>
        <linearGradient id={`core${id}`} x1="0.5" y1="0" x2="0.5" y2="1">
          <stop offset="0%" stopColor="#34d399" />
          <stop offset="100%" stopColor="#059669" />
        </linearGradient>
      </defs>
      <rect x="16" y="16" width="96" height="96" rx="22" fill={`url(#bg${id})`} />
      <rect x="16.75" y="16.75" width="94.5" height="94.5" rx="21.25" stroke="#2e2e38" strokeWidth="1.5" fill="none" />
      <polygon points="37,34 51,34 60.7,48.5 52.9,57.8" fill="#fafafa" />
      <polygon points="91,34 77,34 67.3,48.5 75.1,57.8" fill="#fafafa" />
      <polygon points="37,94 51,94 60.7,79.5 52.9,70.2" fill="#fafafa" />
      <polygon points="91,94 77,94 67.3,79.5 75.1,70.2" fill="#fafafa" />
      <polygon points="64,51.5 74.5,64 64,76.5 53.5,64" fill={`url(#core${id})`} />
    </svg>
  );
}

export function Logo({ className }: { className?: string }) {
  return (
    <span className={cx("inline-flex items-center gap-2 font-semibold tracking-tight", className)}>
      <Mark className="size-6" />
      xVault
    </span>
  );
}

/** Copy a value; the background clears the clipboard after 30 s, even after the popup has closed. */
export async function copySecret(value: string, itemId?: string) {
  await navigator.clipboard.writeText(value);
  chrome.runtime.sendMessage({ type: "scheduleClipboardClear", id: itemId }).catch(() => {});
  window.setTimeout(async () => {
    try {
      if ((await navigator.clipboard.readText()) === value) await navigator.clipboard.writeText("");
    } catch {
      /* best effort */
    }
  }, 30_000);
}

/** The item whose values a view copies, so copying records "last used". */
export const ItemIdContext = createContext<string | undefined>(undefined);

export function CopyButton({ value, label = "Copy" }: { value: string; label?: string }) {
  const [done, setDone] = useState(false);
  const itemId = useContext(ItemIdContext);
  return (
    <button type="button" title={label} aria-label={label}
      onClick={async (e) => {
        e.stopPropagation();
        await copySecret(value, itemId);
        setDone(true);
        setTimeout(() => setDone(false), 1200);
      }}
      className="grid size-7 shrink-0 place-items-center rounded-md text-zinc-400 hover:bg-zinc-100 hover:text-zinc-900 dark:hover:bg-zinc-800 dark:hover:text-zinc-100">
      {done ? <Check className="size-3.5 text-emerald-500" /> : <Copy className="size-3.5" />}
    </button>
  );
}

export function Favicon({ name }: { name: string }) {
  const letter = (name.trim()[0] ?? "?").toUpperCase();
  let h = 0;
  for (const c of name) h = (h * 31 + c.charCodeAt(0)) % 360;
  return (
    <span className="grid size-8 shrink-0 place-items-center rounded-lg text-sm font-semibold text-white" style={{ background: `hsl(${h} 45% 42%)` }}>
      {letter}
    </span>
  );
}

/** An on/off switch. It is a real checkbox underneath, so labels, forms, Space and screen readers all work. */
export function Switch({ className, ...rest }: Omit<InputHTMLAttributes<HTMLInputElement>, "type" | "role">) {
  return (
    <input
      type="checkbox"
      role="switch"
      className={cx(
        "relative inline-block h-5 w-9 shrink-0 cursor-pointer appearance-none rounded-full bg-zinc-400 transition-colors duration-200 dark:bg-zinc-600",
        "before:absolute before:left-0.5 before:top-0.5 before:size-4 before:rounded-full before:bg-white before:shadow-sm before:transition-transform before:duration-200 before:content-['']",
        "checked:bg-emerald-600 checked:before:translate-x-4 dark:checked:bg-emerald-600",
        "focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-emerald-500",
        "disabled:cursor-not-allowed disabled:opacity-50 motion-reduce:transition-none motion-reduce:before:transition-none",
        className,
      )}
      {...rest}
    />
  );
}

/** A setting with its switch on the right; the whole row toggles it. */
export function SwitchRow({ label, hint, checked, onChange, className }: { label: ReactNode; hint?: ReactNode; checked: boolean; onChange: (v: boolean) => void; className?: string }) {
  return (
    <label className={cx("flex cursor-pointer items-center justify-between gap-4 text-sm", className)}>
      <span className="min-w-0">
        <span className="block font-medium text-zinc-700 dark:text-zinc-300">{label}</span>
        {hint && <span className="mt-0.5 block text-xs text-zinc-500">{hint}</span>}
      </span>
      <Switch checked={checked} onChange={(e) => onChange(e.target.checked)} />
    </label>
  );
}
