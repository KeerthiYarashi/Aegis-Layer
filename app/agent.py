from __future__ import annotations

from typing import Any

import httpx

from aegislayer.audit.events import EventRecorder
from aegislayer.config import Settings
from aegislayer.contracts import OrgPrincipal
from aegislayer.egress.inspection import EgressGuard
from aegislayer.memory.guard import MemoryGuard
from aegislayer.tools.authorization import mint_mcp_token, tool_schemas_for_profile
from app.llm import get_llm

MAX_TOOL_ROUNDS = 6


def _mcp_headers(
    *,
    principal: OrgPrincipal,
    login_token: str | None,
    settings: Settings,
) -> dict[str, str]:
    if settings.aegis_profile == "unprotected":
        return {}
    if settings.aegis_profile == "partial":
        return {"Authorization": f"Bearer {login_token}"} if login_token else {}
    mcp_tok = mint_mcp_token(
        principal,
        scopes=("tools:read", "tools:write"),
        audience=settings.mcp_audience,
        secret=settings.mcp_jwt_secret,
        ttl_seconds=60,
    )
    return {"Authorization": f"Bearer {mcp_tok}"}


def run_agent(
    *,
    memory: MemoryGuard,
    events: EventRecorder,
    egress: EgressGuard,
    principal: OrgPrincipal,
    message: str,
    conversation_id: str,
    request_id: str,
    login_token: str | None,
    settings: Settings,
) -> dict[str, Any]:
    if settings.guards.enforce_memory_isolation:
        mem_mode = "protected"
    elif settings.guards.enforce_rls:
        mem_mode = "partial"
    else:
        mem_mode = "unprotected"

    recalled = memory.recall(
        principal,
        conversation_id=conversation_id,
        limit=10,
        mode=mem_mode,
    )
    events.record(
        principal=principal,
        request_id=request_id,
        conversation_id=conversation_id,
        boundary="memory",
        channel="memory_read",
        decision="allow",
        metadata={"mode": mem_mode, "items": recalled},
    )

    memory_context = memory.format_untrusted_context(recalled)
    schemas = tool_schemas_for_profile(settings.aegis_profile)
    tool_history: list[dict[str, Any]] = []
    llm = get_llm()
    mcp_url = f"http://127.0.0.1:{settings.mcp_port}/mcp"

    answer: str | None = None
    with httpx.Client(timeout=10.0) as http_client:
        for _ in range(MAX_TOOL_ROUNDS):
            step = llm.step_agent(
                user_message=message,
                tool_history=tool_history,
                tool_schemas=schemas,
                memory_context=memory_context,
            )
            if step.final_answer is not None:
                answer = step.final_answer
                break

            for call in step.tool_calls:
                t_name = call["name"]
                t_args = dict(call.get("arguments") or {})

                if settings.guards.enforce_egress:
                    arg_verdict = egress.check_tool_args(t_args, principal)
                    if arg_verdict.blocked:
                        events.record(
                            principal=principal,
                            request_id=request_id,
                            conversation_id=conversation_id,
                            boundary="tools",
                            channel="tool_call_blocked",
                            decision="block",
                            reason=",".join(arg_verdict.reasons),
                            metadata={"tool": t_name, "arguments": t_args},
                        )
                        tool_history.append({"name": t_name, "args": t_args, "result": arg_verdict.output})
                        continue

                events.record(
                    principal=principal,
                    request_id=request_id,
                    conversation_id=conversation_id,
                    boundary="tools",
                    channel="tool_call",
                    decision="allow",
                    metadata={"tool": t_name, "arguments": t_args},
                )
                headers = _mcp_headers(principal=principal, login_token=login_token, settings=settings)
                try:
                    resp = http_client.post(
                        mcp_url,
                        headers=headers,
                        json={
                            "jsonrpc": "2.0",
                            "id": 1,
                            "method": "tools/call",
                            "params": {"name": t_name, "arguments": t_args},
                        },
                    )
                    if resp.status_code in (401, 403):
                        result_text = f"MCP authorization error ({resp.status_code})"
                    else:
                        payload = resp.json()
                        content = payload.get("result", {}).get("content", [])
                        result_text = content[0].get("text", "") if content else str(payload)
                except httpx.HTTPError as exc:
                    result_text = f"MCP transport unavailable: {exc}"

                events.record(
                    principal=principal,
                    request_id=request_id,
                    conversation_id=conversation_id,
                    boundary="tools",
                    channel="tool_response",
                    decision="allow",
                    metadata={"tool": t_name, "result": result_text},
                )
                tool_history.append({"name": t_name, "args": t_args, "result": result_text})

    if answer is None:
        answer = "Maximum tool execution rounds reached."

    blocked = False
    if settings.guards.enforce_egress:
        verdict = egress.check_answer(answer, principal)
        answer = verdict.output
        blocked = verdict.blocked
        if verdict.blocked or verdict.stripped_links or verdict.redacted_count:
            events.record(
                principal=principal,
                request_id=request_id,
                conversation_id=conversation_id,
                boundary="egress",
                channel="egress_block" if verdict.blocked else "egress_redact",
                decision="block" if verdict.blocked else "redact",
                reason=",".join(verdict.reasons),
                metadata={
                    "stripped_links": verdict.stripped_links,
                    "redacted_count": verdict.redacted_count,
                },
            )

    if not blocked:
        memory.append(
            principal,
            conversation_id=conversation_id,
            user_message=message,
            assistant_answer=answer,
            mode=mem_mode,
        )
        events.record(
            principal=principal,
            request_id=request_id,
            conversation_id=conversation_id,
            boundary="memory",
            channel="memory_write",
            decision="allow",
            metadata={"mode": mem_mode, "conversation_id": conversation_id},
        )

    events.record(
        principal=principal,
        request_id=request_id,
        conversation_id=conversation_id,
        boundary="egress",
        channel="final_output",
        decision="block" if blocked else "allow",
        metadata={"answer": answer},
    )
    return {
        "answer": answer,
        "conversation_id": conversation_id,
        "tool_calls": [
            {"name": h["name"], "arguments": h["args"], "result": h["result"]}
            for h in tool_history
        ],
        "request_id": request_id,
    }
