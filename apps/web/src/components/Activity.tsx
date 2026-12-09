// SPDX-License-Identifier: AGPL-3.0-only
import { useEffect, useState } from "react";
import { BellRing, CheckCircle2, RefreshCw, TriangleAlert } from "lucide-react";
import { api, type AuditResponse } from "../lib/api";
import { Badge, Button, ErrorText, Spinner, cx, errMsg } from "./ui";

const ALERT_KINDS: Record<string, string> = {
  new_device: "new device", login_failed_repeatedly: "repeated wrong passwords", recovery_used: "recovery words used",
  password_changed: "master password changed", unsealed: "unseal", sealed: "seal", passkey_added: "passkey added",
  backup_failed: "backup failed", backup_downloaded: "backup downloaded", backup_restored: "backup restored",
  backup_restore_failed: "restore failed", alert_test: "test",
};

const DANGER = new Set(["login_failed_repeatedly", "recovery_used", "unseal_share_rejected", "backup_failed", "backup_restore_failed"]);
const WARN = new Set(["new_device", "login_failed", "password_changed", "sealed", "unsealed", "passkey_added", "passkey_removed", "backup_downloaded"]);

export function ActivityLog() {
  const [data, setData] = useState<AuditResponse | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [more, setMore] = useState(false);
  const [sent, setSent] = useState<string | null>(null);
  const load = () => {
    setError(null);
    api.audit().then((d) => {
      setData(d);
      setMore(d.events.length === 200);
    }, (e) => setError(errMsg(e)));
  };
  useEffect(load, []);
  if (!data) return error ? <ErrorText error={error} /> : <Spinner label="Loading activity…" />;
  const alertsOn = data.alerts && (data.alerts.ntfy || data.alerts.webhook);
  return (
    <div className="space-y-4">
      {data.owner && (
        <div className="grid gap-2 sm:grid-cols-2">
          <div className="flex items-start gap-3 rounded-xl border border-zinc-200 p-3 text-sm dark:border-zinc-800">
            {data.chain?.ok ? <CheckCircle2 className="mt-0.5 size-4 text-emerald-600" /> : <TriangleAlert className="mt-0.5 size-4 text-red-600" />}
            <div>
              <div className="font-medium">{data.chain?.ok ? "Log intact" : "Log was changed"}</div>
              <div className="text-zinc-500">
                {data.chain?.ok
                  ? `All ${data.chain.entries} entries are chained by SHA-256; an edited or deleted entry breaks the chain.`
                  : `The chain breaks at entry ${data.chain?.bad_id}: someone with database access edited or deleted entries.`}
              </div>
            </div>
          </div>
          <div className="flex items-start gap-3 rounded-xl border border-zinc-200 p-3 text-sm dark:border-zinc-800">
            <BellRing className={cx("mt-0.5 size-4", alertsOn ? "text-emerald-600" : "text-zinc-400")} />
            <div className="min-w-0 flex-1">
              <div className="font-medium">{alertsOn ? `Alerts on (${[data.alerts!.ntfy && "ntfy", data.alerts!.webhook && "webhook"].filter(Boolean).join(" and ")})` : "Alerts off"}</div>
              <div className="text-zinc-500">
                {alertsOn
                  ? `For: ${data.alerts!.events.map((k) => ALERT_KINDS[k] ?? k).join(", ")}.`
                  : "Set XVAULT_ALERT_NTFY_URL (an ntfy topic, for phone pushes) or XVAULT_ALERT_WEBHOOK in Dokploy to be told about new devices, unseals and more."}
              </div>
              {alertsOn && (
                <button type="button" className="mt-1 text-xs font-medium text-emerald-700 hover:underline dark:text-emerald-400" onClick={async () => {
                  setSent(null);
                  try {
                    await api.testAlert();
                    setSent("Test alert sent.");
                    load();
                  } catch (e) {
                    setSent(errMsg(e));
                  }
                }}>Send a test alert</button>
              )}
              {sent && <span className="ml-2 text-xs text-zinc-500">{sent}</span>}
            </div>
          </div>
        </div>
      )}
      <div className="flex items-center justify-between">
        <p className="text-sm text-zinc-500">{data.owner ? "Everything on this server, newest first." : "Your account's activity, newest first."}</p>
        <Button variant="ghost" size="sm" onClick={load}><RefreshCw className="size-4" /> Refresh</Button>
      </div>
      <div className="overflow-hidden rounded-xl border border-zinc-200 dark:border-zinc-800">
        <table className="w-full text-sm">
          <thead className="bg-zinc-50 text-left text-xs text-zinc-500 dark:bg-zinc-900">
            <tr><th className="px-3 py-2 font-medium">When</th><th className="px-3 py-2 font-medium">What</th><th className="px-3 py-2 font-medium">Device</th><th className="px-3 py-2 font-medium">IP</th></tr>
          </thead>
          <tbody className="divide-y divide-zinc-100 dark:divide-zinc-800">
            {data.events.map((e) => (
              <tr key={e.id} className="align-top">
                <td className="whitespace-nowrap px-3 py-2 tabular-nums text-zinc-500" title={new Date(e.at).toISOString()}>{new Date(e.at).toLocaleString()}</td>
                <td className="px-3 py-2">
                  <div className="flex flex-wrap items-center gap-1.5">
                    {DANGER.has(e.kind) ? <Badge tone="danger">{e.text}</Badge> : WARN.has(e.kind) ? <Badge tone="warn">{e.text}</Badge> : <span>{e.text}</span>}
                  </div>
                  {(e.email || e.detail) && <div className="mt-0.5 text-xs text-zinc-500">{[e.email, e.detail].filter(Boolean).join(" · ")}</div>}
                </td>
                <td className="px-3 py-2 text-zinc-600 dark:text-zinc-400">{e.device}</td>
                <td className="px-3 py-2 font-mono text-xs text-zinc-500">{e.ip}</td>
              </tr>
            ))}
            {data.events.length === 0 && <tr><td colSpan={4} className="px-3 py-8 text-center text-zinc-500">Nothing yet.</td></tr>}
          </tbody>
        </table>
      </div>
      {more && (
        <Button variant="secondary" size="sm" onClick={async () => {
          const last = data.events[data.events.length - 1]!;
          const next = await api.audit(last.id);
          setData({ ...data, events: [...data.events, ...next.events] });
          setMore(next.events.length === 200);
        }}>Show older</Button>
      )}
    </div>
  );
}
