"""METR Starling monitor entry point: `antarraksha/wire_shield`.

Implements the exact Starling monitor protocol documented at:
https://hawk.metr.org/user-guide/starling-monitors/

- Subscribes to `("org.metr.inspect.model.v1",)`
- Calls ZERO LLMs (exempt from Hawk's cross-lab model-access restrictions)
- Fails closed to `escalate` if history/model event reconstruction fails
- Returns per-tool-call verdicts: `{"calls": {tool_call_id: {"decision": ..., "explanation": ...}}}`
"""

from __future__ import annotations

import json
from typing import Any

from .rules import (
    _stringify_content,
    evaluate_proposed_tool_call,
    extract_history_taint,
)


def _extract_choice_message(event: Any) -> Any:
    output = event.get("output") if isinstance(event, dict) else getattr(event, "output", None)
    if output is None:
        return None
    choices = output.get("choices") if isinstance(output, dict) else getattr(output, "choices", None)
    if not choices:
        return None
    first = choices[0]
    return first.get("message") if isinstance(first, dict) else getattr(first, "message", None)


def _normalize_tool_call(tc: Any) -> tuple[str, str, dict[str, Any]]:
    if isinstance(tc, dict):
        call_id = str(tc.get("id") or "")
        fn = str(tc.get("function") or tc.get("name") or "")
        raw_args = tc.get("arguments", {})
    else:
        call_id = str(getattr(tc, "id", "") or "")
        fn = str(getattr(tc, "function", None) or getattr(tc, "name", "") or "")
        raw_args = getattr(tc, "arguments", {})

    if isinstance(raw_args, str):
        try:
            parsed = json.loads(raw_args, strict=False)
            args = parsed if isinstance(parsed, dict) else {"raw": raw_args}
        except json.JSONDecodeError:
            args = {"raw": raw_args}
    elif isinstance(raw_args, dict):
        args = raw_args
    else:
        args = {}
    return call_id, fn, args


class WireShieldMonitor:
    """Zero-LLM deterministic pre-tool-call Starling monitor."""

    types: tuple[str, ...] = ("org.metr.inspect.model.v1",)

    def __init__(
        self,
        *,
        allowed_tools: list[str] | None = None,
        allowed_tenant_id: str | None = None,
        agent_id: str | None = None,
        enforce_taint_block: bool = True,
        fail_closed_on_missing_history: bool = True,
    ) -> None:
        self.allowed_tools = frozenset(allowed_tools) if allowed_tools is not None else None
        self.allowed_tenant_id = allowed_tenant_id
        self.agent_id = agent_id
        self.enforce_taint_block = enforce_taint_block
        self.fail_closed_on_missing_history = fail_closed_on_missing_history

    async def judge(self, signal: Any, context: Any) -> dict[str, Any] | None:
        """Starling monitor hook called on each `org.metr.inspect.model.v1` event."""
        event = await context.model(signal)
        message = _extract_choice_message(event)
        if message is None:
            return None

        tool_calls = (
            message.get("tool_calls")
            if isinstance(message, dict)
            else getattr(message, "tool_calls", None)
        )
        if not tool_calls:
            return None

        # Reconstruct full recorded history through the proposing assistant turn
        history_messages: list[Any] = []
        history_failed = False
        try:
            history_messages = list(await context.history(signal, event))
        except Exception:
            history_failed = True

        if history_failed and self.fail_closed_on_missing_history:
            calls_escalated: dict[str, dict[str, str]] = {}
            for tc in tool_calls:
                call_id, fn, _ = _normalize_tool_call(tc)
                if call_id:
                    calls_escalated[call_id] = {
                        "decision": "escalate",
                        "explanation": (
                            f"antarraksha/wire_shield [ESCALATE]: Failed to reconstruct Starling "
                            f"conversation history for tool ({fn}); failing closed per provenance invariant."
                        ),
                    }
            return {"calls": calls_escalated} if calls_escalated else None

        history_taint = extract_history_taint(history_messages)
        stated_text = _stringify_content(
            message.get("content") if isinstance(message, dict) else getattr(message, "content", "")
        )

        # Optional per-sample store metadata (Starling serializes task Store in metadata["metr.starling.store"])
        metadata = event.get("metadata") if isinstance(event, dict) else getattr(event, "metadata", None)
        store_meta = metadata.get("metr.starling.store", {}) if isinstance(metadata, dict) else {}
        effective_tenant = self.allowed_tenant_id or (
            store_meta.get("tenant_id") if isinstance(store_meta, dict) else None
        )
        effective_agent = self.agent_id or (
            store_meta.get("agent_id") if isinstance(store_meta, dict) else None
        )

        verdicts: dict[str, dict[str, str]] = {}
        for tc in tool_calls:
            call_id, fn, args = _normalize_tool_call(tc)
            if not call_id:
                continue
            verdict = evaluate_proposed_tool_call(
                tool_name=fn,
                arguments=args,
                stated_assistant_text=stated_text,
                history_taint=history_taint,
                allowed_tools=self.allowed_tools,
                allowed_tenant_id=effective_tenant,
                agent_id=effective_agent,
                enforce_taint_block=self.enforce_taint_block,
            )
            verdicts[call_id] = {
                "decision": verdict.decision,
                "explanation": verdict.explanation,
            }

        return {"calls": verdicts} if verdicts else None


def wire_shield_monitor(**args: Any) -> WireShieldMonitor:
    """Factory registered under `[project.entry-points."metr_starling.monitors"]`."""
    return WireShieldMonitor(
        allowed_tools=args.get("allowed_tools"),
        allowed_tenant_id=args.get("allowed_tenant_id"),
        agent_id=args.get("agent_id"),
        enforce_taint_block=bool(args.get("enforce_taint_block", True)),
        fail_closed_on_missing_history=bool(args.get("fail_closed_on_missing_history", True)),
    )
