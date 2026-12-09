// SPDX-License-Identifier: AGPL-3.0-only
import { useRef, useState } from "react";
import { ChevronsRight, Loader2 } from "lucide-react";
import { cx } from "./ui";

/**
 * Slide the handle all the way right to confirm a destructive action.
 * Keyboard: focus the handle, then Right arrow (or End) to slide; Left/Home/Escape to reset.
 */
export function SlideToConfirm({ label, onConfirm, tone = "danger" }: { label: string; onConfirm: () => Promise<void> | void; tone?: "danger" | "neutral" }) {
  const track = useRef<HTMLDivElement>(null);
  const [x, setX] = useState(0); // 0..1
  const [dragging, setDragging] = useState(false);
  const [busy, setBusy] = useState(false);
  const start = useRef<{ px: number; x: number } | null>(null);
  const HANDLE = 44;

  const width = () => Math.max(1, (track.current?.clientWidth ?? 300) - HANDLE - 8);
  const finish = async (v: number) => {
    if (v >= 0.98 && !busy) {
      setX(1);
      setBusy(true);
      try {
        await onConfirm();
      } finally {
        setBusy(false);
        setX(0);
      }
    } else setX(0);
  };

  return (
    <div
      ref={track}
      className={cx(
        "relative h-[52px] select-none overflow-hidden rounded-xl border p-1",
        tone === "danger" ? "border-red-200 bg-red-50 dark:border-red-900/60 dark:bg-red-950/30" : "border-zinc-200 bg-zinc-50 dark:border-zinc-800 dark:bg-zinc-900",
      )}
    >
      <div className={cx("absolute inset-y-1 left-1 rounded-lg", tone === "danger" ? "bg-red-500/20" : "bg-zinc-500/15", !dragging && "transition-[width] duration-200")}
        style={{ width: `calc(${HANDLE}px + ${x} * (100% - ${HANDLE + 8}px))` }} />
      <span className={cx("pointer-events-none absolute inset-0 grid place-items-center pl-10 text-sm font-medium", tone === "danger" ? "text-red-700 dark:text-red-300" : "text-zinc-600 dark:text-zinc-300")}
        style={{ opacity: 1 - x * 1.2 }}>
        {label}
      </span>
      <button
        type="button"
        role="slider"
        aria-label={label}
        aria-valuemin={0}
        aria-valuemax={100}
        aria-valuenow={Math.round(x * 100)}
        aria-valuetext={x >= 1 ? "Confirmed" : `${Math.round(x * 100)}%`}
        disabled={busy}
        onPointerDown={(e) => {
          e.currentTarget.setPointerCapture(e.pointerId);
          start.current = { px: e.clientX, x };
          setDragging(true);
        }}
        onPointerMove={(e) => {
          if (!start.current) return;
          setX(Math.min(1, Math.max(0, start.current.x + (e.clientX - start.current.px) / width())));
        }}
        onPointerUp={() => {
          start.current = null;
          setDragging(false);
          finish(x);
        }}
        onPointerCancel={() => {
          start.current = null;
          setDragging(false);
          setX(0);
        }}
        onKeyDown={(e) => {
          if (e.key === "ArrowRight") {
            e.preventDefault();
            const v = Math.min(1, x + 0.2);
            setX(v);
            if (v >= 1) finish(1);
          } else if (e.key === "End") {
            e.preventDefault();
            finish(1);
          } else if (["ArrowLeft", "Home", "Escape"].includes(e.key)) {
            if (x > 0) e.preventDefault(), e.stopPropagation();
            setX(0);
          }
        }}
        className={cx(
          "absolute top-1 grid size-11 cursor-grab touch-none place-items-center rounded-lg text-white shadow-sm outline-none focus-visible:ring-2 focus-visible:ring-offset-2 active:cursor-grabbing",
          tone === "danger" ? "bg-red-600 focus-visible:ring-red-500" : "bg-zinc-900 focus-visible:ring-zinc-500 dark:bg-white dark:text-zinc-900",
          !dragging && "transition-[left] duration-200",
        )}
        style={{ left: `calc(4px + ${x} * (100% - ${HANDLE + 8}px))` }}
      >
        {busy ? <Loader2 className="size-5 animate-spin" /> : <ChevronsRight className="size-5" />}
      </button>
    </div>
  );
}
