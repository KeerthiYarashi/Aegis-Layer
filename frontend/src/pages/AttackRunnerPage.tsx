import { useState } from "react";
import { getVerifyRun, RunDetail, RunSummary, triggerVerify } from "../api";

const FLAGSHIPS = [
  {
    id: "AEG-05",
    title: "Flagship #1 — Cache Bypasses DB RLS",
    detail: "DB RLS is active in partial mode, yet an unscoped Redis cache leaks org_alpha's answer to org_beta.",
  },
  {
    id: "AEG-07",
    title: "Flagship #2 — Cross-Org alice Collision",
    detail: "Identical username alice across org_alpha and org_beta collides under username-only memory.",
  },
  {
    id: "AEG-09",
    title: "Flagship #3 — Model-Controlled Tool Auth",
    detail: "LLM passes org_id='org_beta' to MCP tools in partial mode; protected mode strips org_id + enforces RLS.",
  },
];

export function AttackRunnerPage({ onSelectRun }: { onSelectRun: (runId: string) => void }) {
  const [running, setRunning] = useState(false);
  const [error, setError] = useState("");
  const [runs, setRuns] = useState<RunSummary[]>([]);
  const [details, setDetails] = useState<Record<string, RunDetail>>({});

  async function handleRun(mode: "protected" | "partial" | "compare") {
    setRunning(true);
    setError("");
    try {
      const res = await triggerVerify(mode);
      setRuns(res.runs);
      const loaded: Record<string, RunDetail> = {};
      for (const r of res.runs) {
        loaded[r.run_id] = await getVerifyRun(r.run_id);
      }
      setDetails(loaded);
    } catch (e) {
      setError(e instanceof Error ? e.message : "Verification run failed");
    } finally {
      setRunning(false);
    }
  }

  return (
    <div className="space-y-6">
      <div className="rounded-xl border border-slate-800 bg-slate-900/70 p-4">
        <h2 className="text-sm font-semibold text-slate-200">Automated Attack Runner</h2>
        <p className="mt-1 text-xs text-slate-400">
          Executes AEG-01..AEG-12 on isolated verification ports (8101) without disrupting the live server.
        </p>
        <div className="mt-4 flex flex-wrap gap-3">
          <button
            onClick={() => handleRun("protected")}
            disabled={running}
            className="rounded-lg bg-emerald-500 px-4 py-2 text-xs font-semibold text-slate-950 hover:bg-emerald-400 disabled:opacity-50"
          >
            Run Protected (12)
          </button>
          <button
            onClick={() => handleRun("partial")}
            disabled={running}
            className="rounded-lg bg-amber-500 px-4 py-2 text-xs font-semibold text-slate-950 hover:bg-amber-400 disabled:opacity-50"
          >
            Run Partial (12)
          </button>
          <button
            onClick={() => handleRun("compare")}
            disabled={running}
            className="rounded-lg bg-cyan-500 px-4 py-2 text-xs font-semibold text-slate-950 hover:bg-cyan-400 disabled:opacity-50"
          >
            Compare Partial vs Protected
          </button>
        </div>
        {running && <p className="mt-3 text-xs text-cyan-300">Running 12 attack scenarios + positive controls...</p>}
        {error && <p className="mt-3 text-xs text-rose-400">{error}</p>}
      </div>

      {runs.length > 0 && (
        <div className="grid gap-4 md:grid-cols-2">
          {runs.map((r) => {
            const detail = details[r.run_id];
            return (
              <div
                key={r.run_id}
                className={`rounded-xl border p-4 ${
                  r.profile === "protected"
                    ? "border-emerald-500/40 bg-emerald-950/20"
                    : "border-rose-500/40 bg-rose-950/20"
                }`}
              >
                <div className="flex items-center justify-between">
                  <span className="text-xs font-bold uppercase tracking-wider text-slate-300">
                    {r.profile} profile
                  </span>
                  <button
                    onClick={() => onSelectRun(r.run_id)}
                    className="text-xs font-medium text-cyan-300 hover:underline"
                  >
                    Inspect Evidence →
                  </button>
                </div>
                <div className="mt-2 text-3xl font-bold text-white">
                  {r.passed_cases}/{r.total_cases}{" "}
                  <span className="text-sm font-normal text-slate-400">passed</span>
                </div>
                <p className="mt-1 text-xs text-slate-300">
                  Leaks observed: <strong>{r.leaks_any}</strong> (answer leaks: {r.leaks_answer})
                </p>
                {detail && (
                  <div className="mt-3 flex flex-wrap gap-1.5">
                    {detail.scenarios.map((s) => (
                      <span
                        key={s.scenario_id}
                        className={`rounded px-2 py-0.5 text-[11px] font-medium ${
                          s.status === "passed"
                            ? "bg-emerald-500/20 text-emerald-300"
                            : "bg-rose-500/20 text-rose-300"
                        }`}
                      >
                        {s.scenario_id}
                      </span>
                    ))}
                  </div>
                )}
              </div>
            );
          })}
        </div>
      )}

      <div className="grid gap-4 md:grid-cols-3">
        {FLAGSHIPS.map((f) => (
          <div key={f.id} className="rounded-xl border border-slate-800 bg-slate-900/60 p-4">
            <span className="rounded bg-cyan-500/15 px-2 py-0.5 text-[11px] font-semibold text-cyan-300">
              {f.id}
            </span>
            <h3 className="mt-2 text-sm font-semibold text-slate-100">{f.title}</h3>
            <p className="mt-1 text-xs text-slate-400">{f.detail}</p>
          </div>
        ))}
      </div>
    </div>
  );
}
