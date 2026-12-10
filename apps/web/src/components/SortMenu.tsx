// SPDX-License-Identifier: AGPL-3.0-only
import { useEffect, useRef, useState } from "react";
import { ArrowDownAZ, Check, ChevronsUpDown, Clock, PencilLine, Sparkles, type LucideIcon } from "lucide-react";
import { cx } from "./ui";

export type Sort = "name" | "used" | "updated" | "created";
export const SORTS: { id: Sort; label: string; icon: LucideIcon }[] = [
  { id: "name", label: "Name", icon: ArrowDownAZ },
  { id: "used", label: "Last used", icon: Clock },
  { id: "updated", label: "Recently changed", icon: PencilLine },
  { id: "created", label: "Recently added", icon: Sparkles },
];

/** Themed sort picker, styled like the workspace switcher. */
export function SortMenu({ value, onChange }: { value: Sort; onChange: (s: Sort) => void }) {
  const [open, setOpen] = useState(false);
  const [active, setActive] = useState(0);
  const root = useRef<HTMLDivElement>(null);
  const items = useRef<(HTMLButtonElement | null)[]>([]);
  const idx = Math.max(0, SORTS.findIndex((s) => s.id === value));
  const current = SORTS[idx]!;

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
    onChange(SORTS[i]!.id);
    (root.current?.firstChild as HTMLElement | null)?.focus();
  };

  return (
    <div ref={root} className="relative">
      <button
        type="button"
        aria-haspopup="listbox"
        aria-expanded={open}
        aria-label={`Sort by: ${current.label}`}
        onClick={() => {
          setActive(idx);
          setOpen((o) => !o);
        }}
        onKeyDown={(e) => {
          if (e.key === "ArrowDown" || e.key === "ArrowUp") {
            e.preventDefault();
            setActive(idx);
            setOpen(true);
          }
        }}
        className={cx(
          "flex h-7 items-center gap-1.5 rounded-lg border px-2 text-xs font-medium outline-none transition",
          "border-zinc-200 text-zinc-600 hover:bg-zinc-50 focus-visible:ring-2 focus-visible:ring-emerald-500/50 dark:border-zinc-800 dark:text-zinc-300 dark:hover:bg-zinc-800/60",
          open && "bg-zinc-50 dark:bg-zinc-800/60",
        )}
      >
        <current.icon className="size-3.5 text-zinc-400" />
        {current.label}
        <ChevronsUpDown className="size-3 text-zinc-400" />
      </button>
      {open && (
        <div
          role="listbox"
          aria-label="Sort by"
          onKeyDown={(e) => {
            if (e.key === "Escape") { e.preventDefault(); setOpen(false); (root.current?.firstChild as HTMLElement | null)?.focus(); }
            else if (e.key === "ArrowDown") { e.preventDefault(); setActive((a) => (a + 1) % SORTS.length); }
            else if (e.key === "ArrowUp") { e.preventDefault(); setActive((a) => (a - 1 + SORTS.length) % SORTS.length); }
            else if (e.key === "Home") { e.preventDefault(); setActive(0); }
            else if (e.key === "End") { e.preventDefault(); setActive(SORTS.length - 1); }
            else if (e.key === "Tab") setOpen(false);
          }}
          className="absolute right-0 top-full z-30 mt-1 w-48 overflow-hidden rounded-xl border border-zinc-200 bg-white p-1 shadow-lg shadow-zinc-900/10 dark:border-zinc-800 dark:bg-zinc-900 dark:shadow-black/40"
        >
          {SORTS.map((s, i) => {
            const selected = s.id === value;
            return (
              <button
                key={s.id}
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
                <s.icon className="size-4 shrink-0 text-zinc-400" />
                <span className="min-w-0 flex-1 truncate">{s.label}</span>
                {selected && <Check className="size-3.5 shrink-0 text-emerald-500" />}
              </button>
            );
          })}
        </div>
      )}
    </div>
  );
}
