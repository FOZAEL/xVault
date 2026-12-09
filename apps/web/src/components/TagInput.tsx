// SPDX-License-Identifier: AGPL-3.0-only
import { useId, useState } from "react";
import { X } from "lucide-react";

export function normTag(t: string) {
  return t.trim().replace(/\s+/g, " ").slice(0, 40);
}

/** Chips plus a text box: Enter or comma adds a tag, Backspace on an empty box removes the last one. */
export function TagInput({ value, onChange, suggestions }: { value: string[]; onChange: (v: string[]) => void; suggestions: string[] }) {
  const [text, setText] = useState("");
  const listId = useId();
  const add = (raw: string) => {
    const t = normTag(raw);
    if (t && !value.some((v) => v.toLowerCase() === t.toLowerCase())) onChange([...value, t]);
    setText("");
  };
  return (
    <div className="flex min-h-10 flex-wrap items-center gap-1.5 rounded-lg border border-zinc-200 bg-white px-2 py-1.5 focus-within:border-zinc-400 dark:border-zinc-800 dark:bg-zinc-900">
      {value.map((t) => (
        <span key={t} className="inline-flex items-center gap-1 rounded-md bg-zinc-100 px-2 py-0.5 text-xs font-medium text-zinc-700 dark:bg-zinc-800 dark:text-zinc-300">
          {t}
          <button type="button" onClick={() => onChange(value.filter((x) => x !== t))} aria-label={`Remove tag ${t}`} className="text-zinc-400 hover:text-zinc-700 dark:hover:text-zinc-200">
            <X className="size-3" />
          </button>
        </span>
      ))}
      <input
        value={text}
        list={listId}
        aria-label="Add tag"
        placeholder={value.length ? "" : "Add tags, e.g. work, finance"}
        onChange={(e) => {
          const v = e.target.value;
          if (v.endsWith(",")) add(v.slice(0, -1));
          else setText(v);
        }}
        onKeyDown={(e) => {
          if (e.key === "Enter") {
            e.preventDefault();
            if (text.trim()) add(text);
          } else if (e.key === "Backspace" && !text && value.length) onChange(value.slice(0, -1));
        }}
        onBlur={() => text.trim() && add(text)}
        className="min-w-24 flex-1 bg-transparent px-1 text-sm outline-none"
      />
      <datalist id={listId}>
        {suggestions.filter((s) => !value.includes(s)).map((s) => <option key={s} value={s} />)}
      </datalist>
    </div>
  );
}
