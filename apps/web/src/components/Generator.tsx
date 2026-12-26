// SPDX-License-Identifier: AGPL-3.0-only
import { useEffect, useRef, useState } from "react";
import { RefreshCw, Wand2 } from "lucide-react";
import { generatePassphrase, generatePassword } from "@xvault/crypto";
import { Button, Switch, cx } from "./ui";

/** A small popover that generates a password or passphrase and hands it back. */
export function GeneratorButton({ mode = "password", onPick }: { mode?: "password" | "passphrase"; onPick: (v: string) => void }) {
  const [open, setOpen] = useState(false);
  const [kind, setKind] = useState<"password" | "passphrase">(mode);
  const [length, setLength] = useState(20);
  const [words, setWords] = useState(6);
  const [symbols, setSymbols] = useState(true);
  const [value, setValue] = useState("");
  const ref = useRef<HTMLDivElement>(null);

  const regen = () => setValue(kind === "password" ? generatePassword(length, { symbols }) : generatePassphrase(words));
  useEffect(regen, [kind, length, words, symbols]);
  useEffect(() => {
    if (!open) return;
    const h = (e: MouseEvent) => ref.current && !ref.current.contains(e.target as Node) && setOpen(false);
    document.addEventListener("mousedown", h);
    return () => document.removeEventListener("mousedown", h);
  }, [open]);

  return (
    <div className="relative" ref={ref}>
      <Button type="button" variant="secondary" className="w-10 px-0" onClick={() => setOpen((o) => !o)} title="Generate" aria-label="Generate">
        <Wand2 className="size-4" />
      </Button>
      {open && (
        <div className="absolute right-0 z-20 mt-1 w-80 rounded-xl border border-zinc-200 bg-white p-4 shadow-xl dark:border-zinc-800 dark:bg-zinc-900">
          <div className="mb-3 flex rounded-lg bg-zinc-100 p-0.5 text-sm dark:bg-zinc-800">
            {(["password", "passphrase"] as const).map((k) => (
              <button
                key={k}
                type="button"
                onClick={() => setKind(k)}
                className={cx("flex-1 rounded-md py-1 capitalize", kind === k && "bg-white shadow-sm dark:bg-zinc-950")}
              >
                {k}
              </button>
            ))}
          </div>
          <div className="flex items-center gap-2 rounded-lg bg-zinc-50 p-2 dark:bg-zinc-950">
            <code className="min-w-0 flex-1 break-all font-mono text-sm">{value}</code>
            <button type="button" onClick={regen} className="rounded-md p-1.5 text-zinc-400 hover:bg-zinc-200 dark:hover:bg-zinc-800" aria-label="Regenerate">
              <RefreshCw className="size-4" />
            </button>
          </div>
          {kind === "password" ? (
            <div className="mt-3 space-y-2 text-sm">
              <label className="flex items-center gap-3">
                <span className="w-16 text-zinc-500">Length</span>
                <input type="range" min={8} max={64} value={length} onChange={(e) => setLength(+e.target.value)} className="flex-1 accent-zinc-900 dark:accent-white" />
                <span className="w-6 text-right tabular-nums">{length}</span>
              </label>
              <label className="flex cursor-pointer items-center gap-3">
                <span className="w-16 text-zinc-500">Symbols</span>
                <Switch checked={symbols} onChange={(e) => setSymbols(e.target.checked)} />
              </label>
            </div>
          ) : (
            <label className="mt-3 flex items-center gap-3 text-sm">
              <span className="w-16 text-zinc-500">Words</span>
              <input type="range" min={4} max={12} value={words} onChange={(e) => setWords(+e.target.value)} className="flex-1 accent-zinc-900 dark:accent-white" />
              <span className="w-6 text-right tabular-nums">{words}</span>
            </label>
          )}
          <Button
            type="button"
            className="mt-4 w-full"
            onClick={() => {
              onPick(value);
              setOpen(false);
            }}
          >
            Use this {kind}
          </Button>
        </div>
      )}
    </div>
  );
}
