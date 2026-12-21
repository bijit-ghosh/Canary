"""CrewAI tools from a governed toolset. Each tool's ``input_schema`` must be a Pydantic model class."""

from __future__ import annotations

from typing import Any

from ..tools import GovernedTools
from ._shared import OnBlocked, run_governed


def crewai_tools(governed: GovernedTools, on_blocked: OnBlocked = "message") -> list[Any]:
    from crewai.tools import BaseTool
    from pydantic import BaseModel, PrivateAttr

    class CanaryCrewTool(BaseTool):  # type: ignore[misc, valid-type]
        _governed: Any = PrivateAttr()
        _on_blocked: Any = PrivateAttr()

        def _run(self, **kwargs: Any) -> Any:
            return run_governed(self._governed, self.name, kwargs, self._on_blocked)

    tools = []
    for item in governed.list():
        schema = item["input_schema"]
        if not (isinstance(schema, type) and issubclass(schema, BaseModel)):
            raise TypeError(f"CrewAI needs a Pydantic model as input_schema for {item['name']}.")
        crew_tool = CanaryCrewTool(name=item["name"], description=item["description"], args_schema=schema)
        crew_tool._governed = governed
        crew_tool._on_blocked = on_blocked
        tools.append(crew_tool)
    return tools
