// SPDX-License-Identifier: AGPL-3.0-only
import { useState } from "react";
import { Plus, X } from "lucide-react";
import { templateFor, type CustomField, type CustomFieldKind, type FieldDef, type Item } from "@xvault/crypto";
import { Button, ErrorText, Field, Input, PasswordInput, Select, Textarea, errMsg } from "./ui";
import { GeneratorButton } from "./Generator";
import { TagInput } from "./TagInput";

function FieldInput({ def, value, onChange }: { def: FieldDef; value: string; onChange: (v: string) => void }) {
  const common = { value, placeholder: def.placeholder, autoComplete: "off", spellCheck: false };
  switch (def.kind) {
    case "hidden":
      return (
        <div className="flex gap-2">
          <div className="flex-1">
            <PasswordInput {...common} onChange={(e) => onChange(e.target.value)} autoComplete="new-password" />
          </div>
          {def.generate && <GeneratorButton mode={def.generate} onPick={onChange} />}
        </div>
      );
    case "multiline":
    case "multiline-hidden":
      return <Textarea {...common} rows={def.key === "private_key" || def.key === "certificate" ? 6 : 3} className="font-mono text-xs" onChange={(e) => onChange(e.target.value)} />;
    case "select":
      return <Select value={value} onChange={onChange} options={def.options ?? []} />;
    case "date":
      return <Input type="date" value={value} onChange={(e) => onChange(e.target.value)} />;
    case "number":
      return <Input inputMode="numeric" {...common} onChange={(e) => onChange(e.target.value.replace(/[^0-9]/g, ""))} />;
    case "month":
      return <Input {...common} placeholder="MM/YY" maxLength={7} onChange={(e) => onChange(e.target.value)} />;
    case "email":
      return <Input type="email" {...common} onChange={(e) => onChange(e.target.value)} />;
    case "url":
      return <Input type="url" {...common} placeholder={def.placeholder ?? "https://"} onChange={(e) => onChange(e.target.value)} />;
    case "totp":
      return <Input {...common} className="font-mono" onChange={(e) => onChange(e.target.value)} />;
    default:
      return <Input {...common} onChange={(e) => onChange(e.target.value)} />;
  }
}

const CUSTOM_KINDS: CustomFieldKind[] = ["text", "hidden", "url", "date", "boolean"];

export function ItemEditor({ initial, isNew, onSave, onCancel, allTags = [] }: { initial: Item; isNew: boolean; onSave: (p: Item) => Promise<void>; onCancel: () => void; allTags?: string[] }) {
  const [d, setD] = useState<Item>(() => ({ ...initial, fields: { ...(initial.fields ?? {}) }, urls: initial.urls?.length ? [...initial.urls] : undefined, custom: initial.custom ? initial.custom.map((c) => ({ ...c })) : [] }));
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const t = templateFor(d.type);
  const setField = (k: string, v: string) => setD((x) => ({ ...x, fields: { ...x.fields, [k]: v } }));
  const urls = d.urls ?? (t.urls ? [""] : []);
  const setCustom = (i: number, patch: Partial<CustomField>) => setD((x) => ({ ...x, custom: x.custom!.map((c, j) => (j === i ? { ...c, ...patch } : c)) }));

  return (
    <form
      className="mx-auto max-w-2xl space-y-4 p-8"
      onSubmit={async (e) => {
        e.preventDefault();
        setBusy(true);
        setError(null);
        try {
          const fields = Object.fromEntries(Object.entries(d.fields ?? {}).filter(([, v]) => v.trim() !== ""));
          const clean: Item = {
            ...d,
            v: 2,
            fields,
            urls: t.urls ? urls.map((u) => u.trim()).filter(Boolean) : undefined,
            custom: (d.custom ?? []).filter((c) => c.name.trim() || c.value.trim()),
          };
          if (!clean.custom?.length) delete clean.custom;
          if (!clean.urls?.length) delete clean.urls;
          if (!clean.tags?.length) delete clean.tags;
          await onSave(clean);
        } catch (err) {
          setError(errMsg(err));
        } finally {
          setBusy(false);
        }
      }}
    >
      <h2 className="text-xl font-semibold tracking-tight">
        {isNew ? "New" : "Edit"} {t.label.toLowerCase()}
      </h2>
      <Field label="Name">
        <Input value={d.name} onChange={(e) => setD({ ...d, name: e.target.value })} required autoFocus />
      </Field>
      {t.fields.map((f) => (
        <Field key={f.key} label={f.label}>
          <FieldInput def={f} value={d.fields?.[f.key] ?? ""} onChange={(v) => setField(f.key, v)} />
        </Field>
      ))}
      {t.urls && (
        <div className="space-y-2">
          <span className="text-sm font-medium text-zinc-700 dark:text-zinc-300">Websites</span>
          {urls.map((u, i) => (
            <div key={i} className="flex gap-2">
              <Input value={u} placeholder="https://example.com" onChange={(e) => setD({ ...d, urls: urls.map((x, j) => (j === i ? e.target.value : x)) })} />
              {urls.length > 1 && (
                <Button type="button" variant="ghost" className="w-10 px-0" onClick={() => setD({ ...d, urls: urls.filter((_, j) => j !== i) })} aria-label="Remove website">
                  <X className="size-4" />
                </Button>
              )}
            </div>
          ))}
          <Button type="button" variant="ghost" size="sm" onClick={() => setD({ ...d, urls: [...urls, ""] })}>
            <Plus className="size-4" /> Add website
          </Button>
        </div>
      )}

      <div className="space-y-2">
        <span className="text-sm font-medium text-zinc-700 dark:text-zinc-300">Custom fields</span>
        {(d.custom ?? []).map((c, i) => (
          <div key={i} className="flex gap-2">
            <Input value={c.name} placeholder="Name" className="w-40" onChange={(e) => setCustom(i, { name: e.target.value })} />
            <div className="flex-1">
              {c.kind === "hidden" ? (
                <PasswordInput value={c.value} onChange={(e) => setCustom(i, { value: e.target.value })} autoComplete="off" />
              ) : c.kind === "boolean" ? (
                <Select value={c.value} onChange={(v) => setCustom(i, { value: v })} options={["true", "false"]} />
              ) : (
                <Input type={c.kind === "date" ? "date" : "text"} value={c.value} onChange={(e) => setCustom(i, { value: e.target.value })} />
              )}
            </div>
            <Select value={c.kind} onChange={(v) => setCustom(i, { kind: (v || "text") as CustomFieldKind })} options={CUSTOM_KINDS} className="w-28" placeholder="text" />
            <Button type="button" variant="ghost" className="w-10 px-0" onClick={() => setD({ ...d, custom: d.custom!.filter((_, j) => j !== i) })} aria-label="Remove field">
              <X className="size-4" />
            </Button>
          </div>
        ))}
        <Button type="button" variant="ghost" size="sm" onClick={() => setD({ ...d, custom: [...(d.custom ?? []), { name: "", value: "", kind: d.type === "secret" ? "hidden" : "text" }] })}>
          <Plus className="size-4" /> Add field
        </Button>
      </div>

      <Field label="Notes">
        <Textarea value={d.notes ?? ""} onChange={(e) => setD({ ...d, notes: e.target.value })} rows={d.type === "note" ? 12 : 4} />
      </Field>
      <Field label="Tags">
        <TagInput value={d.tags ?? []} onChange={(tags) => setD({ ...d, tags })} suggestions={allTags} />
      </Field>
      <label className="flex items-start gap-3 rounded-lg border border-zinc-200 p-3 text-sm dark:border-zinc-800">
        <input type="checkbox" className="mt-0.5 accent-emerald-600" checked={!!d.vault_only} onChange={(e) => setD({ ...d, vault_only: e.target.checked || undefined })} />
        <span>
          <span className="block font-medium">Vault only</span>
          <span className="block text-zinc-500">Hide this item from the browser extension. It never shows, fills or appears in suggestions there; open it here in the web vault.</span>
        </span>
      </label>
      <ErrorText error={error} />
      <div className="flex justify-end gap-2">
        <Button type="button" variant="secondary" onClick={onCancel}>
          Cancel
        </Button>
        <Button type="submit" loading={busy}>
          Save
        </Button>
      </div>
    </form>
  );
}
