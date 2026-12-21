"""LangChain tools (usable in LangGraph's ToolNode and create_react_agent) from a governed toolset."""

from __future__ import annotations

from typing import Any

from ..tools import GovernedTools
from ._shared import OnBlocked, run_governed

_EMPTY = {"type": "object", "properties": {}}


def langchain_tools(governed: GovernedTools, on_blocked: OnBlocked = "message") -> list[Any]:
    from langchain_core.tools import StructuredTool

    def build(name: str, description: str, schema: Any) -> Any:
        return StructuredTool.from_function(
            func=lambda **kwargs: run_governed(governed, name, kwargs, on_blocked),
            name=name, description=description, args_schema=schema or _EMPTY, infer_schema=False)

    return [build(item["name"], item["description"], item["input_schema"]) for item in governed.list()]
