import { useEffect, useState } from "react";
import { fetchPolicyStatus, fetchRlsAudit, PolicyStatus, RlsAuditResponse } from "../api";

export function AuditPolicyPage() {
  const [audit, setAudit] = useState<RlsAuditResponse | null>(null);
  const [policy, setPolicy] = useState<PolicyStatus | null>(null);
  const [loading, setLoading] = useState(false);

  async function refresh() {
    setLoading(true);
    try {
      const [a, p] = await Promise.all([fetchRlsAudit(), fetchPolicyStatus()]);
      setAudit(a);
      setPolicy(p);
    } finally {
      setLoading(false);
    }
  }

  useEffect(() => {
    refresh();
  }, []);

  return (
    <div className="space-y-6">
      <div className="rounded-xl border border-slate-800 bg-slate-900/70 p-4">
        <div className="flex items-center justify-between">
          <div>
            <h2 className="text-sm font-semibold text-slate-200">PostgreSQL RLS & Role Audit</h2>
            <p className="text-xs text-slate-400">
              Live catalog and transaction-isolation checks from aegislayer.database.audit
            </p>
          </div>
          <button
            onClick={refresh}
            disabled={loading}
            className="rounded-lg bg-cyan-500 px-3 py-1.5 text-xs font-semibold text-slate-950 hover:bg-cyan-400"
          >
            {loading ? "Auditing..." : "Re-run Audit"}
          </button>
        </div>

        {audit && (
          <div className="mt-4 grid gap-2 sm:grid-cols-2">
            {audit.checks.map((c) => (
              <div
                key={c.name}
                className="flex items-start justify-between rounded-lg border border-slate-800 bg-slate-950 p-3 text-xs"
              >
                <div>
                  <div className="font-semibold text-slate-100">{c.name}</div>
                  <div className="mt-0.5 text-slate-400">{c.detail}</div>
                </div>
                <span
                  className={`rounded px-2 py-0.5 font-semibold ${
                    c.passed ? "bg-emerald-500/20 text-emerald-300" : "bg-rose-500/20 text-rose-300"
                  }`}
                >
                  {c.passed ? "PASS" : "FAIL"}
                </span>
              </div>
            ))}
          </div>
        )}
      </div>

      {policy && (
        <div className="rounded-xl border border-slate-800 bg-slate-900/70 p-4">
          <div className="mb-3 flex flex-wrap items-center justify-between gap-2">
            <div>
              <h2 className="text-sm font-semibold text-slate-200">Active 6-Layer Guard Status</h2>
              <p className="text-xs text-slate-400">
                Profile: <strong className="text-cyan-300">{policy.profile}</strong> · LLM:{" "}
                {policy.llm_provider} · Embedder: {policy.embedder}
              </p>
            </div>
            <span
              className={`rounded-full px-3 py-1 text-xs font-medium ${
                policy.startup_valid
                  ? "bg-emerald-500/20 text-emerald-300"
                  : "bg-rose-500/20 text-rose-300"
              }`}
            >
              {policy.startup_valid ? "Startup Guardrails Valid" : policy.startup_error}
            </span>
          </div>

          <div className="grid gap-2 sm:grid-cols-4">
            {Object.entries(policy.guards).map(([name, enabled]) => (
              <div
                key={name}
                className="rounded-lg border border-slate-800 bg-slate-950 px-3 py-2 text-xs"
              >
                <div className="text-slate-400">{name}</div>
                <div className={`mt-1 font-bold ${enabled ? "text-emerald-400" : "text-rose-400"}`}>
                  {enabled ? "ENFORCED" : "DISABLED"}
                </div>
              </div>
            ))}
          </div>
        </div>
      )}
    </div>
  );
}
