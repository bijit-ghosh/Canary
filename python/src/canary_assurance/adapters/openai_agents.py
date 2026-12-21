"""OpenAI Agents SDK function tools from a governed toolset."""

from __future__ import annotations

import asyncio
import json
from typing import Any

from ..tools import GovernedTools
from ._shared import OnBlocked, run_governed

_EMPTY = {"type": "object", "properties": {}, "additionalProperties": False}


def openai_agents_tools(governed: GovernedTools, on_blocked: OnBlocked = "message", strict: bool = False) -> list[Any]:
    """Each tool's ``input_schema`` must be a JSON schema dict. Strict mode is off unless requested."""
    from agents import FunctionTool

    def build(name: str, description: str, schema: Any) -> Any:
        async def invoke(_context: Any, arguments: str) -> Any:
            tool_input = json.loads(arguments or "{}")
            return await asyncio.to_thread(run_governed, governed, name, tool_input, on_blocked)

        return FunctionTool(name=name, description=description, params_json_schema=schema or _EMPTY,
                            on_invoke_tool=invoke, strict_json_schema=strict)

    return [build(item["name"], item["description"], item["input_schema"]) for item in governed.list()]
