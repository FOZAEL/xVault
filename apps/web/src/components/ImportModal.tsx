// SPDX-License-Identifier: AGPL-3.0-only
import { useMemo, useRef, useState } from "react";
import { CheckCircle2, FileUp, ShieldCheck } from "lucide-react";
import {
  IMPORT_FORMATS, detectFormat, duplicateKey, encryptItem, importFile, templateFor, uuidv7,
  type ImportFormat, type ImportResult, type ItemRecord, type UnlockedWorkspace,
} from "@xvault/crypto";
import { api } from "../lib/api";
import { Modal } from "./Modal";
import { WorkspaceSwitcher } from "./Workspaces";
import type { Row } from "./ItemView";
import { Button, ErrorText, errMsg } from "./ui";

type Stage = { name: "pick" } | { name: "review"; text: string; fileName: string } | { name: "running"; done: number; total: number } | { name: "done"; added: number; skipped: number; failed: string[] };

export function ImportModal({ workspaces, defaultWs, rows, onImported, onClose }: {
  workspaces: UnlockedWorkspace[];
  defaultWs: string;
  rows: Row[];
  onImported: (rec: ItemRecord) => void;
  onClose: () => void;
}) {
  const writable = workspaces.filter((w) => w.role !== "viewer");
  const [stage, setStage] = useState<Stage>({ name: "pick" });
  const [format, setFormat] = useState<ImportFormat | "">("");
  const [wsId, setWsId] = useState(writable.some((w) => w.id === defaultWs) ? defaultWs : writable[0]?.id ?? "");
  const [skipDupes, setSkipDupes] = useState(true);
  const [error, setError] = useState<string | null>(null);
  const [dragging, setDragging] = useState(false);
  const input = useRef<HTMLInputElement>(null);

  const parsed = useMemo((): { result: ImportResult | null; error: string | null } => {
    if (stage.name !== "review" || !format) return { result: null, error: null };
    try {
      return { result: importFile(stage.text, format), error: null };
    } catch (e) {
      return { result: null, error: errMsg(e) };
    }
  }, [stage, format]);

  const plan = useMemo(() => {
    const items = parsed.result?.items ?? [];
    const seen = new Set(rows.filter((r) => r.rec.workspace_id === wsId && !r.rec.deleted_at && r.plain).map((r) => duplicateKey(r.plain!)).filter(Boolean));
    let dupes = 0;
    const keep = items.filter((p) => {
      const k = duplicateKey(p);
      if (k && seen.has(k)) {
        dupes++;
        return !skipDupes;
      }
      if (k) seen.add(k);
      return true;
    });
    const byType = new Map<string, number>();
    for (const p of keep) byType.set(p.type, (byType.get(p.type) ?? 0) + 1);
    return { keep, dupes, byType };
  }, [parsed, rows, wsId, skipDupes]);

  async function load(file: File) {
    setError(null);
    if (file.size > 20 * 1024 * 1024) return setError("That file is larger than 20 MB, which is too big for a password export.");
    const text = await file.text();
    const f = detectFormat(text);
    setFormat(f ?? "generic");
    if (!f) setError("xVault could not tell which app made this file. Pick the format below.");
    setStage({ name: "review", text, fileName: file.name });
  }

  async function run() {
    const ws = writable.find((w) => w.id === wsId);
    if (!ws) return;
    const items = plan.keep;
    let done = 0;
    let added = 0;
    const failed: string[] = [];
    setStage({ name: "running", done, total: items.length });
    let next = 0;
    const worker = async () => {
      while (next < items.length) {
        const p = items[next++]!;
        try {
          const id = uuidv7();
          onImported(await api.createItem({ id, workspace_id: ws.id, ...encryptItem(ws, id, p) }));
          added++;
        } catch (e) {
          failed.push(`${p.name}: ${errMsg(e)}`);
        }
        setStage({ name: "running", done: ++done, total: items.length });
      }
    };
    await Promise.all([worker(), worker(), worker(), worker()]);
    setStage({ name: "done", added, skipped: plan.dupes && skipDupes ? plan.dupes : 0, failed });
  }

  return (
    <Modal title="Import passwords" onClose={stage.name === "running" ? () => {} : onClose}>
      {stage.name === "pick" && (
        <div className="space-y-4">
          <button
            type="button"
            onClick={() => input.current?.click()}
            onDragOver={(e) => { e.preventDefault(); setDragging(true); }}
            onDragLeave={() => setDragging(false)}
            onDrop={(e) => {
              e.preventDefault();
              setDragging(false);
              const f = e.dataTransfer.files[0];
              if (f) load(f);
            }}
            className={`flex w-full flex-col items-center gap-2 rounded-xl border-2 border-dashed px-4 py-8 text-sm transition ${dragging ? "border-emerald-500 bg-emerald-500/5" : "border-zinc-200 hover:border-zinc-300 dark:border-zinc-800 dark:hover:border-zinc-700"}`}
          >
            <FileUp className="size-6 text-zinc-400" />
            <span className="font-medium">Choose an export file or drop it here</span>
            <span className="text-xs text-zinc-500">CSV from Chrome, Edge, Brave, Opera, Vivaldi, Firefox, Safari, 1Password, LastPass or Bitwarden, or Bitwarden JSON</span>
          </button>
          <input ref={input} type="file" accept=".csv,.json,text/csv,application/json" className="hidden" onChange={(e) => e.target.files?.[0] && load(e.target.files[0])} />
          <p className="flex items-start gap-2 text-xs text-zinc-500">
            <ShieldCheck className="mt-0.5 size-4 shrink-0 text-emerald-500" />
            The file is read and encrypted in this browser. It is never uploaded as it is.
          </p>
          <ErrorText error={error} />
        </div>
      )}

      {stage.name === "review" && (
        <div className="space-y-4">
          <div className="text-sm">
            <span className="text-zinc-500">File:</span> <span className="font-medium">{stage.fileName}</span>
          </div>
          <label className="block space-y-1.5">
            <span className="text-sm font-medium text-zinc-700 dark:text-zinc-300">Format</span>
            <select value={format} onChange={(e) => { setFormat(e.target.value as ImportFormat); setError(null); }}
              className="h-10 w-full rounded-lg border border-zinc-200 bg-white px-3 text-sm outline-none focus:border-zinc-400 dark:border-zinc-800 dark:bg-zinc-900">
              {(Object.keys(IMPORT_FORMATS) as ImportFormat[]).map((f) => <option key={f} value={f}>{IMPORT_FORMATS[f]}</option>)}
            </select>
          </label>
          <div className="space-y-1.5">
            <span className="text-sm font-medium text-zinc-700 dark:text-zinc-300">Import into</span>
            <div className="flex"><WorkspaceSwitcher workspaces={writable} value={wsId} onChange={setWsId} /></div>
          </div>
          <ErrorText error={parsed.error ?? error} />
          {parsed.result && (
            <div className="rounded-xl border border-zinc-200 p-3 text-sm dark:border-zinc-800">
              <p className="font-medium">{plan.keep.length} item{plan.keep.length === 1 ? "" : "s"} to import</p>
              <p className="text-zinc-500">
                {[...plan.byType].map(([t, n]) => `${n} ${n === 1 ? templateFor(t).label.toLowerCase() : templateFor(t).plural.toLowerCase()}`).join(", ") || "Nothing new"}
                {parsed.result.skipped > 0 && `. ${parsed.result.skipped} empty row${parsed.result.skipped === 1 ? "" : "s"} ignored`}
              </p>
              {plan.dupes > 0 && (
                <label className="mt-2 flex items-center gap-2">
                  <input type="checkbox" checked={skipDupes} onChange={(e) => setSkipDupes(e.target.checked)} className="accent-emerald-600" />
                  Skip {plan.dupes} duplicate{plan.dupes === 1 ? "" : "s"} (same site, username and password)
                </label>
              )}
              {parsed.result.warnings.map((w) => <p key={w} className="mt-1 text-xs text-amber-600">{w}</p>)}
            </div>
          )}
          <div className="flex justify-end gap-2">
            <Button variant="secondary" onClick={() => setStage({ name: "pick" })}>Back</Button>
            <Button disabled={!parsed.result || plan.keep.length === 0 || !wsId} onClick={run}>Import {plan.keep.length || ""}</Button>
          </div>
        </div>
      )}

      {stage.name === "running" && (
        <div className="space-y-3 py-4">
          <p className="text-sm">Encrypting and saving {stage.done} of {stage.total}…</p>
          <div className="h-2 overflow-hidden rounded-full bg-zinc-100 dark:bg-zinc-800">
            <div className="h-full rounded-full bg-emerald-500 transition-all" style={{ width: `${(stage.done / Math.max(1, stage.total)) * 100}%` }} />
          </div>
        </div>
      )}

      {stage.name === "done" && (
        <div className="space-y-4">
          <p className="flex items-center gap-2 font-medium">
            <CheckCircle2 className="size-5 text-emerald-500" /> Imported {stage.added} item{stage.added === 1 ? "" : "s"}
          </p>
          {stage.skipped > 0 && <p className="text-sm text-zinc-500">{stage.skipped} duplicate{stage.skipped === 1 ? " was" : "s were"} skipped.</p>}
          {stage.failed.length > 0 && (
            <ErrorText error={`${stage.failed.length} failed: ${stage.failed.slice(0, 3).join("; ")}${stage.failed.length > 3 ? "…" : ""}`} />
          )}
          <div className="rounded-xl bg-amber-50 p-3 text-sm text-amber-900 dark:bg-amber-950/40 dark:text-amber-200">
            <b>Delete the export file now</b> and empty your trash or recycle bin. It holds every password in plain text.
            Then turn off your browser's own password manager so it stops saving copies (see the guide in the extension's options).
          </div>
          <div className="flex justify-end"><Button onClick={onClose}>Done</Button></div>
        </div>
      )}
    </Modal>
  );
}
