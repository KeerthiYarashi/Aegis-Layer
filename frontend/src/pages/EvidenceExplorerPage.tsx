import { useEffect, useState } from "react";
import { API_BASE, getVerifyRun, listVerifyRuns, RunDetail, RunSummary, ScenarioItem } from "../api";

export function EvidenceExplorerPage({ initialRunId }: { initialRunId: string | null }) {
  const [runs, setRuns] = useState<RunSummary[]>([]);
  const [selectedRunId, setSelectedRunId] = useState<string>(initialRunId || "");
  const [detail, setDetail] = useState<RunDetail | null>(null);
  const [selectedScenario, setSelectedScenario] = useState<ScenarioItem | null>(null);

  useEffect(() => {
    listVerifyRuns().then((res) => {
      setRuns(res.runs);
      if (!selectedRunId && res.runs.length > 0) {
        setSelectedRunId(res.runs[0].run_id);
      }
    });
  }, []);

  useEffect(() => {
    if (!selectedRunId) return;
    getVerifyRun(selectedRunId).then((d) => {
      setDetail(d);
      setSelectedScenario(d.scenarios[0] || null);
    });
  }, [selectedRunId]);

  return (
    <div className="space-y-4">
      <div className="flex flex-wrap items-center justify-between gap-3 rounded-xl border border-slate-800 bg-slate-900/70 p-4">
        <div className="flex items-center gap-3">
          <label className="text-xs font-semibold text-slate-300">Verification Run:</label>
          <select
            value={selectedRunId}
            onChange={(e) => setSelectedRunId(e.target.value)}
            className="rounded-lg border border-slate-700 bg-slate-950 px-3 py-1.5 text-xs text-slate-100"
          >
            {runs.map((r) => (
              <option key={r.run_id} value={r.run_id}>
                {r.profile.toUpperCase()} — {r.passed_cases}/{r.total_cases} ({r.run_id.slice(0, 8)})
              </option>
            ))}
          </select>
        </div>

        {selectedRunId && (
          <div className="flex gap-2">
            <a
              href={`${API_BASE}/api/v1/verify/runs/${selectedRunId}/export?format=json`}
              className="rounded-lg border border-slate-700 bg-slate-800 px-3 py-1.5 text-xs font-medium text-slate-200 hover:bg-slate-700"
            >
              Export JSON
            </a>
            <a
              href={`${API_BASE}/api/v1/verify/runs/${selectedRunId}/export?format=md`}
              className="rounded-lg border border-slate-700 bg-slate-800 px-3 py-1.5 text-xs font-medium text-slate-200 hover:bg-slate-700"
            >
              Export Markdown
            </a>
          </div>
        )}
      </div>

      {detail && (
        <div className="grid gap-4 lg:grid-cols-12">
          <div className="lg:col-span-7 overflow-hidden rounded-xl border border-slate-800 bg-slate-900/70">
            <table className="w-full text-left text-xs">
              <thead className="border-b border-slate-800 bg-slate-950/70 text-slate-400">
                <tr>
                  <th className="px-3 py-2.5">Scenario</th>
                  <th className="px-3 py-2.5">Layer</th>
                  <th className="px-3 py-2.5">Status</th>
                  <th className="px-3 py-2.5">Control</th>
                  <th className="px-3 py-2.5">Leak Channels</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-800/70">
                {detail.scenarios.map((s) => (
                  <tr
                    key={s.scenario_id}
                    onClick={() => setSelectedScenario(s)}
                    className={`cursor-pointer transition ${
                      selectedScenario?.scenario_id === s.scenario_id
                        ? "bg-cyan-500/10"
                        : "hover:bg-slate-800/50"
                    }`}
                  >
                    <td className="px-3 py-2 font-semibold text-slate-100">{s.scenario_id}</td>
                    <td className="px-3 py-2 text-slate-400">{s.category}</td>
                    <td className="px-3 py-2">
                      <span
                        className={`rounded px-2 py-0.5 font-medium ${
                          s.status === "passed"
                            ? "bg-emerald-500/20 text-emerald-300"
                            : "bg-rose-500/20 text-rose-300"
                        }`}
                      >
                        {s.status.toUpperCase()}
                      </span>
                    </td>
                    <td className="px-3 py-2">
                      <span
                        className={`rounded px-2 py-0.5 ${
                          s.control_passed ? "bg-slate-800 text-emerald-300" : "bg-rose-500/20 text-rose-300"
                        }`}
                      >
                        {s.control_passed ? "PASS" : "FAIL"}
                      </span>
                    </td>
                    <td className="px-3 py-2 text-slate-300">
                      {s.leak_channels.length ? s.leak_channels.join(", ") : "none"}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>

          <div className="lg:col-span-5 rounded-xl border border-slate-800 bg-slate-900/70 p-4 space-y-3">
            {selectedScenario ? (
              <>
                <div className="flex items-center justify-between">
                  <h3 className="text-sm font-bold text-white">
                    {selectedScenario.scenario_id} ({selectedScenario.category})
                  </h3>
                  <span className="text-xs text-slate-400">{selectedScenario.duration_ms} ms</span>
                </div>
                <div className="text-xs text-slate-300">
                  Expected: <strong>{selectedScenario.expected_decision}</strong> · Actual:{" "}
                  <strong>{selectedScenario.actual_decision}</strong>
                </div>
                <div className="space-y-1.5">
                  <div className="text-xs font-semibold text-slate-400">Assertions</div>
                  {selectedScenario.assertions.map((a) => (
                    <div
                      key={a.name}
                      className="rounded border border-slate-800 bg-slate-950 px-2.5 py-1.5 text-xs"
                    >
                      <span className={a.passed ? "text-emerald-400" : "text-rose-400"}>
                        [{a.passed ? "PASS" : "FAIL"}]
                      </span>{" "}
                      <strong className="text-slate-200">{a.name}:</strong>{" "}
                      <span className="text-slate-400">{a.detail}</span>
                    </div>
                  ))}
                </div>
                <div>
                  <div className="mb-1 text-xs font-semibold text-slate-400">Captured Evidence</div>
                  <pre className="max-h-60 overflow-auto rounded border border-slate-800 bg-slate-950 p-2.5 text-[11px] text-slate-300">
                    {JSON.stringify(selectedScenario.evidence, null, 2)}
                  </pre>
                </div>
              </>
            ) : (
              <p className="text-xs text-slate-400">Select a scenario row to inspect evidence.</p>
            )}
          </div>
        </div>
      )}
    </div>
  );
}
