from __future__ import annotations

from typing import Any, Callable, Literal, Union

from ..tools import CanaryBlockedError, GovernedTools, blocked_message

OnBlocked = Union[Literal["message", "raise"], Callable[[CanaryBlockedError], Any]]


def run_governed(governed: GovernedTools, name: str, tool_input: Any, on_blocked: OnBlocked) -> Any:
    """Return a blocked call to the model as text; let every other error propagate, because the tool may have run."""
    try:
        return governed.execute(name, tool_input)
    except CanaryBlockedError as error:
        if on_blocked == "raise":
            raise
        return on_blocked(error) if callable(on_blocked) else blocked_message(error)
