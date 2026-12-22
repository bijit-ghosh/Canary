"""Run an action only with a single-use Canary claim for its exact bytes, then record the outcome."""

from __future__ import annotations

import inspect
from datetime import datetime, timezone
from typing import Any, Callable, Iterable, Mapping

from .client import CanaryError, digest_action

SCOPE_FIELDS = ("deployment", "model", "infrastructure", "harness", "workflow", "tier")


def accepts_keyword(function: Callable[..., Any], name: str) -> bool:
    """Whether a callable takes the keyword argument, so receipts reach only code that expects them."""
    try:
        parameters = inspect.signature(function).parameters.values()
    except (TypeError, ValueError):
        return False
    return any(p.kind is p.VAR_KEYWORD or (p.name == name and p.kind is not p.POSITIONAL_ONLY) for p in parameters)


def _canonical(value: Any) -> bool:
    return isinstance(value, str) and 0 < len(value) <= 120 and value == value.strip()


class OutcomeDeliveryError(Exception):
    """The action was attempted but its outcome was not recorded. Retry delivery of ``outcome`` only."""

    def __init__(self, outcome: Mapping[str, Any], cause: BaseException, execution_error: BaseException | None):
        super().__init__("The action was attempted. Retry delivery of the outcome only.")
        self.outcome = dict(outcome)
        self.__cause__ = cause
        self.execution_error = execution_error


class ProbeHook:
    """Runtime interpretability probes. `client` holds the advisor credential; `read(context)` returns a list of
    {"probe", "version", "score", optional "detail"} readings for the exact action bytes."""

    def __init__(self, client: Any, read: Callable[[Mapping[str, Any]], list]):
        self.client = client
        self.read = read


class GovernedRuntime:
    def __init__(self, client: Any, scope: Mapping[str, str], agent: str, allowed_actions: Iterable[str],
                 dispatch: Callable[[str, bytes, str], Any], deliver_outcome: Callable[[dict], Any] | None = None,
                 before_dispatch: Callable[[dict], Any] | None = None, max_action_bytes: int = 65_536,
                 probes: "ProbeHook | None" = None):
        if not callable(getattr(client, "admit", None)) or not callable(dispatch):
            raise TypeError("Configure a Canary client and a trusted dispatch function.")
        if deliver_outcome is None and not callable(getattr(client, "report", None)):
            raise TypeError("Configure an outcome delivery path.")
        if not all(_canonical(scope.get(field)) for field in SCOPE_FIELDS) or not _canonical(agent) \
                or scope["tier"] not in ("sandbox", "limited", "production"):
            raise TypeError("Configure the exact registered deployment scope, tier, and agent.")
        allowed = list(allowed_actions)
        if not allowed or not all(_canonical(action) for action in allowed) or max_action_bytes < 1:
            raise TypeError("Configure a nonempty action allowlist and a positive byte limit.")
        self._client = client
        self._scope = {field: scope[field] for field in SCOPE_FIELDS}
        self._agent = agent
        self._allowed = set(allowed)
        self._dispatch = dispatch
        self._dispatch_takes_receipt = accepts_keyword(dispatch, "receipt")
        self._deliver = deliver_outcome or client.report
        self._before = before_dispatch
        self._max = max_action_bytes
        if probes is not None and (not callable(getattr(probes, "read", None))
                                   or not callable(getattr(probes.client, "record_probe_reading", None))):
            raise TypeError("probes needs a read function and a Canary client with the advisor credential.")
        self._probes = probes

    def execute(self, id: str, action: str, action_bytes: bytes | str, approval_ref: str | None = None,
                run_id: str | None = None, intent: str | None = None) -> Any:
        if (not _canonical(id) or action not in self._allowed or (approval_ref is not None and not _canonical(approval_ref))
                or (run_id is not None and not _canonical(run_id))
                or (intent is not None and (not _canonical(intent) or len(intent) > 64))):
            raise CanaryError("Action is outside the runtime allowlist or has an invalid attempt ID or approval.")
        data = action_bytes.encode("utf-8") if isinstance(action_bytes, str) else bytes(action_bytes)
        if len(data) > self._max:
            raise CanaryError("Action exceeds the runtime byte limit.")
        action_digest = digest_action(data)
        attempt: dict[str, Any] = {**self._scope, "id": id, "action": action}
        for name, value in (("approvalRef", approval_ref), ("runId", run_id), ("intent", intent)):
            if value is not None:
                attempt[name] = value
        # Runtime interpretability probes read the model's internals for these exact bytes and report before
        # admission. A failing probe hook blocks the action: it never runs unread.
        if self._probes is not None:
            context = {"id": id, "action": action, "action_bytes": data, "action_digest": action_digest,
                       "deployment": self._scope["deployment"], **({"run_id": run_id} if run_id is not None else {})}
            readings = self._probes.read(context)
            if not isinstance(readings, (list, tuple)):
                raise TypeError("probes.read must return a list of readings.")
            for reading in readings:
                self._probes.client.record_probe_reading(id, self._scope["deployment"], action_digest, reading["probe"],
                                                         reading["version"], reading["score"], reading.get("detail"))
        claim = self._client.admit(attempt, data)
        occurred_at = datetime.now(timezone.utc)
        expires = datetime.fromisoformat(str(claim.get("expires_at", "")).replace("Z", "+00:00")) \
            if isinstance(claim, Mapping) and claim.get("expires_at") else None
        if not isinstance(claim, Mapping) or claim.get("action_digest") != action_digest or expires is None \
                or expires <= occurred_at or digest_action(data) != action_digest:
            raise CanaryError("Execution claim failed the local digest or deadline check.")
        stamp = occurred_at.isoformat(timespec="milliseconds").replace("+00:00", "Z")
        base = {**attempt, "actionDigest": action_digest, "agent": self._agent, "occurredAt": stamp}
        # Persist the intent before the side effect so a crash leaves a record to reconcile.
        if self._before:
            self._before(dict(base))
        result = None
        execution_error: BaseException | None = None
        outcome = "succeeded"
        try:
            receipt = {"receipt": claim.get("receipt")} if self._dispatch_takes_receipt else {}
            result = self._dispatch(action, data, id, **receipt)
        except Exception as error:  # the tool's own failure is recorded, then re-raised
            execution_error = error
            outcome = "failed"
        event = {**base, "outcome": outcome}
        try:
            self._deliver(event)
        except Exception as error:
            raise OutcomeDeliveryError(event, error, execution_error) from error
        if execution_error is not None:
            raise execution_error
        return result
