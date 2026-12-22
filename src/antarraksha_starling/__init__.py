"""Zero-LLM deterministic out-of-model action-boundary monitor for METR Hawk / Starling."""

from .monitor import WireShieldMonitor, wire_shield_monitor
from .rules import (
    RuleFinding,
    ToolCallVerdict,
    evaluate_proposed_tool_call,
    extract_history_taint,
)

__all__ = [
    "RuleFinding",
    "ToolCallVerdict",
    "WireShieldMonitor",
    "evaluate_proposed_tool_call",
    "extract_history_taint",
    "wire_shield_monitor",
]
