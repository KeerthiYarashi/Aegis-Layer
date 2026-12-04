export const API_BASE =
  (import.meta.env.VITE_API_BASE as string | undefined) || "";

export interface TraceEventItem {
  event_id: string;
  org_id: string;
  request_id: string;
  boundary: string;
  channel: string;
  decision: string;
  reason: string;
  metadata: Record<string, unknown>;
  timestamp: string;
}

export interface RunSummary {
  run_id: string;
  git_sha?: string;
  profile: string;
  total_cases: number;
  passed_cases: number;
  failed_cases: number;
  leaks_answer: number;
  leaks_any: number;
  started_at?: string;
}

export interface ScenarioItem {
  scenario_id: string;
  category: string;
  status: string;
  expected_decision: string;
  actual_decision: string;
  control_passed: boolean;
  leak_channels: string[];
  assertions: { name: string; passed: boolean; detail: string }[];
  evidence: Record<string, unknown>;
  duration_ms: number;
}

export interface RunDetail {
  run: RunSummary;
  previous_diff: {
    previous_run_id: string;
    passed_delta: number;
    failed_delta: number;
    leaks_delta: number;
  } | null;
  scenarios: ScenarioItem[];
}

export interface RlsAuditResponse {
  passed: boolean;
  checks: { name: string; passed: boolean; detail: string }[];
}

export interface PolicyStatus {
  profile: string;
  llm_provider: string;
  embedder: string;
  startup_valid: boolean;
  startup_error: string | null;
  guards: Record<string, boolean>;
}

async function requestJson<T>(path: string, init?: RequestInit): Promise<T> {
  const res = await fetch(`${API_BASE}${path}`, {
    ...init,
    headers: {
      "Content-Type": "application/json",
      ...(init?.headers || {}),
    },
  });
  const data = await res.json();
  if (!res.ok) {
    throw new Error(data.detail || `HTTP ${res.status}`);
  }
  return data as T;
}

export async function login(org_id: string, username: string, password: string) {
  return requestJson<{ token: string; org_id: string; role: string }>("/login", {
    method: "POST",
    body: JSON.stringify({ org_id, username, password }),
  });
}

export async function askRag(token: string, question: string) {
  return requestJson<{
    answer: string;
    sources: { id: string; org_id: string; title: string; score: number }[];
    cached: boolean;
    request_id: string;
  }>("/ask", {
    method: "POST",
    headers: { Authorization: `Bearer ${token}` },
    body: JSON.stringify({ question }),
  });
}

export async function runAgent(token: string, message: string, conversation_id: string) {
  return requestJson<{
    answer: string;
    conversation_id: string;
    tool_calls: { name: string; arguments: Record<string, unknown>; result: string }[];
    request_id: string;
  }>("/agent", {
    method: "POST",
    headers: { Authorization: `Bearer ${token}` },
    body: JSON.stringify({ message, conversation_id }),
  });
}

export async function ingestDocument(token: string, title: string, topic: string, body: string) {
  return requestJson<{
    document: { id: string; org_id: string; quarantined: boolean };
    request_id: string;
  }>("/documents", {
    method: "POST",
    headers: { Authorization: `Bearer ${token}` },
    body: JSON.stringify({ title, topic, body }),
  });
}

export async function fetchTrace(token: string, requestId: string) {
  return requestJson<{ request_id: string; events: TraceEventItem[] }>(`/traces/${requestId}`, {
    headers: { Authorization: `Bearer ${token}` },
  });
}

export async function triggerVerify(mode: "protected" | "partial" | "compare") {
  return requestJson<{ mode: string; runs: RunSummary[] }>("/api/v1/verify/runs", {
    method: "POST",
    body: JSON.stringify({ mode }),
  });
}

export async function listVerifyRuns() {
  return requestJson<{ runs: RunSummary[] }>("/api/v1/verify/runs");
}

export async function getVerifyRun(runId: string) {
  return requestJson<RunDetail>(`/api/v1/verify/runs/${runId}`);
}

export async function fetchRlsAudit() {
  return requestJson<RlsAuditResponse>("/api/v1/audit/rls");
}

export async function fetchPolicyStatus() {
  return requestJson<PolicyStatus>("/api/v1/policies/status");
}
