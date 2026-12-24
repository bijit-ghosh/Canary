"""Govern a set of tool functions so each call runs only with a Canary claim for its exact input."""

from __future__ import annotations

import json
import re
import threading
import uuid
from dataclasses import dataclass
from typing import Any, Callable, Mapping

from .canonical import canonical_json
from .runtime import GovernedRuntime, accepts_keyword
from .screen import ResultScreen, ScreenResult

_TOOL_NAME = re.compile(r"^[A-Za-z0-9_.:-]{1,64}$")


class CanaryBlockedError(Exception):
    """Canary refused the action, or could not be reached, before anything ran."""

    def __init__(self, tool: str, cause: BaseException):
        super().__init__(str(cause) or "Canary did not admit the action.")
        self.tool = tool
        self.status = getattr(cause, "status", None)
        self.__cause__ = cause


def blocked_message(error: CanaryBlockedError) -> str:
    """The text an adapter returns to the model when Canary blocks a call."""
    return f"Canary blocked {error.tool}: {str(error).rstrip('. ')}. The action did not run."


@dataclass
class GovernedTool:
    """A trusted tool implementation. ``run(input, idempotency_key)`` receives input parsed from the admitted bytes,
    plus ``receipt=`` (the signed Canary claim receipt) if it declares that keyword.

    ``input_schema`` is passed to the framework unchanged: a JSON schema dict, or a Pydantic model class
    (required by CrewAI).
    """

    run: Callable[[Any, str], Any]
    description: str = ""
    input_schema: Any = None


PerCall = str | Callable[[str, Any], str | None] | None


def _resolve(value: PerCall, name: str, tool_input: Any) -> str | None:
    return value(name, tool_input) if callable(value) else value


class GovernedTools:
    def __init__(self, client: Any, scope: Mapping[str, str], agent: str, tools: Mapping[str, GovernedTool],
                 approval_ref: PerCall = None, run_id: PerCall = None, intent: PerCall = None,
                 attempt_id: Callable[[str, Any], str] | None = None, deliver_outcome: Callable[[dict], Any] | None = None,
                 before_dispatch: Callable[[dict], Any] | None = None, max_action_bytes: int = 65_536,
                 probes: Any = None, screen: ResultScreen | Mapping[str, Any] | bool | None = None,
                 report_screen: Callable[[dict], Any] | None = None,
                 on_screen_report_error: Callable[[BaseException, dict], Any] | None = None):
        """With ``screen`` (True, ResultScreen options, or a ResultScreen), each result is screened before it is
        returned. Findings (kinds only) go to ``report_screen``, by default the client's report_result_screen; a
        failed report goes to ``on_screen_report_error`` and never releases the unscreened result."""
        if not tools:
            raise TypeError("Provide at least one tool.")
        for name, definition in tools.items():
            if not _TOOL_NAME.match(name) or not callable(getattr(definition, "run", None)):
                raise TypeError(f"Tool {name!r} needs a name of up to 64 letters, digits, _ . : or -, and a run function.")
        self._tools = dict(tools)
        self._scope = dict(scope)
        if screen is None or screen is False:
            self._screen: ResultScreen | None = None
        elif isinstance(screen, ResultScreen):
            self._screen = screen
        else:
            self._screen = ResultScreen(**({} if screen is True else dict(screen)))
        if report_screen is None and callable(getattr(client, "report_result_screen", None)):
            report_screen = lambda finding: client.report_result_screen(  # noqa: E731
                finding["id"], finding["deployment"], finding["action"], finding["verdict"], finding["findings"],
                finding["redactions"])
        self._report_screen = report_screen
        self._on_screen_report_error = on_screen_report_error or (lambda error, context: None)
        self._approval_ref, self._run_id, self._intent = approval_ref, run_id, intent
        self._attempt_id = attempt_id or (lambda name, tool_input: str(uuid.uuid4()))
        self._pending: dict[str, list[bool]] = {}
        self._lock = threading.Lock()
        self._runtime = GovernedRuntime(client, scope, agent, list(self._tools), self._dispatch,
                                        deliver_outcome, before_dispatch, max_action_bytes, probes=probes)

    def _dispatch(self, action: str, action_bytes: bytes, idempotency_key: str, receipt: str | None = None) -> Any:
        marker = self._pending.get(idempotency_key)
        if marker is not None:
            marker[0] = True
        run = self._tools[action].run
        # A tool that declares a ``receipt`` keyword gets the signed claim receipt to forward downstream.
        extra = {"receipt": receipt} if accepts_keyword(run, "receipt") else {}
        return run(json.loads(action_bytes.decode("utf-8")), idempotency_key, **extra)

    def execute(self, name: str, tool_input: Any = None, *, id: str | None = None, approval_ref: str | None = None,
                run_id: str | None = None, intent: str | None = None) -> Any:
        """Admit and run one call. Raises CanaryBlockedError when nothing ran, the tool's own exception when it
        failed, and OutcomeDeliveryError when it ran but its outcome was not recorded."""
        if name not in self._tools:
            raise CanaryBlockedError(name, ValueError(f"Tool {name} is not governed by this toolset."))
        tool_input = {} if tool_input is None else tool_input
        try:
            action_bytes = canonical_json(tool_input)
            attempt = id or self._attempt_id(name, tool_input)
        except Exception as error:
            raise CanaryBlockedError(name, error) from error
        ran = [False]
        with self._lock:
            if attempt in self._pending:
                raise CanaryBlockedError(name, ValueError(f"Attempt {attempt} is already in progress."))
            self._pending[attempt] = ran
        try:
            result = self._runtime.execute(
                attempt, name, action_bytes,
                approval_ref=approval_ref or _resolve(self._approval_ref, name, tool_input),
                run_id=run_id or _resolve(self._run_id, name, tool_input),
                intent=intent or _resolve(self._intent, name, tool_input))
        except Exception as error:
            if not ran[0]:
                raise CanaryBlockedError(name, error) from error
            raise
        finally:
            with self._lock:
                self._pending.pop(attempt, None)
        return self._screened(attempt, name, result)

    def _screened(self, attempt: str, name: str, result: Any) -> Any:
        if self._screen is None:
            return result
        try:
            outcome = self._screen.screen(result, tool=name)
        except Exception:
            # A screen that fails never releases the unscreened result.
            outcome = ScreenResult(f"Canary withheld the result of {name}: it could not be screened. "
                                   "The action ran; ask a person to review the result.", "withheld", ["unreadable"], 0)
        if outcome.verdict != "clean" and self._report_screen is not None:
            finding = {"id": attempt, "deployment": self._scope["deployment"], "action": name, "verdict": outcome.verdict,
                       "findings": outcome.findings, "redactions": outcome.redactions}
            try:
                self._report_screen(finding)
            except Exception as error:
                self._on_screen_report_error(error, {"id": attempt, "action": name, "verdict": outcome.verdict})
        return outcome.value

    def list(self) -> list[dict[str, Any]]:
        return [{"name": name, "description": tool.description or name, "input_schema": tool.input_schema}
                for name, tool in self._tools.items()]
