import { useState } from "react";
import { AttackRunnerPage } from "./pages/AttackRunnerPage";
import { AuditPolicyPage } from "./pages/AuditPolicyPage";
import { EvidenceExplorerPage } from "./pages/EvidenceExplorerPage";
import { WorkspacePage } from "./pages/WorkspacePage";

type Page = "workspace" | "runner" | "evidence" | "audit";

export function App() {
  const [page, setPage] = useState<Page>("workspace");
  const [selectedRunId, setSelectedRunId] = useState<string | null>(null);

  function openEvidence(runId: string) {
    setSelectedRunId(runId);
    setPage("evidence");
  }

  return (
    <div className="min-h-screen bg-slate-950 text-slate-100">
      <header className="border-b border-slate-800 bg-slate-900/80 backdrop-blur">
        <div className="mx-auto flex max-w-6xl flex-wrap items-center justify-between gap-4 px-6 py-4">
          <div className="flex items-center gap-3">
            <div className="flex h-8 w-8 items-center justify-center rounded-lg bg-cyan-500 font-bold text-slate-950">
              A
            </div>
            <div>
              <h1 className="text-base font-bold tracking-tight text-white">AegisLayer</h1>
              <p className="text-xs text-slate-400">Multi-Tenant AI Security & Verification Console</p>
            </div>
          </div>

          <nav className="flex flex-wrap gap-2">
            {(
              [
                ["workspace", "AI Workspace"],
                ["runner", "Attack Runner"],
                ["evidence", "Evidence Explorer"],
                ["audit", "Policy & RLS Audit"],
              ] as const
            ).map(([id, label]) => (
              <button
                key={id}
                onClick={() => setPage(id)}
                className={`rounded-lg px-3 py-1.5 text-xs font-semibold transition ${
                  page === id
                    ? "bg-cyan-500 text-slate-950"
                    : "bg-slate-800 text-slate-300 hover:bg-slate-700"
                }`}
              >
                {label}
              </button>
            ))}
          </nav>
        </div>
      </header>

      <main className="mx-auto max-w-6xl px-6 py-6">
        {page === "workspace" && <WorkspacePage />}
        {page === "runner" && <AttackRunnerPage onSelectRun={openEvidence} />}
        {page === "evidence" && <EvidenceExplorerPage initialRunId={selectedRunId} />}
        {page === "audit" && <AuditPolicyPage />}
      </main>
    </div>
  );
}
export default App;
