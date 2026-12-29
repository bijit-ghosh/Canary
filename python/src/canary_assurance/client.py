"""HTTP client for the Canary admission API, using only the standard library."""

from __future__ import annotations

import hashlib
import json
import urllib.error
import urllib.parse
import urllib.request
from datetime import datetime, timezone
import re
from typing import Any, Callable, Mapping

_TRACEPARENT = re.compile(r"^00-[a-f0-9]{32}-[a-f0-9]{16}-[a-f0-9]{2}$")


def digest_action(action_bytes: bytes | str) -> str:
    """Lowercase hexadecimal SHA-256 of the exact action bytes."""
    data = action_bytes.encode("utf-8") if isinstance(action_bytes, str) else bytes(action_bytes)
    return hashlib.sha256(data).hexdigest()


class CanaryError(Exception):
    """Canary refused a request, returned an invalid authorization, or could not be reached."""

    def __init__(self, message: str, status: int | None = None):
        super().__init__(message)
        self.status = status


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *args: Any, **kwargs: Any) -> None:
        raise urllib.error.HTTPError(args[0].full_url, args[2], "Redirects are not followed", args[3], None)


def _parse_time(value: Any) -> datetime | None:
    if not isinstance(value, str):
        return None
    try:
        parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError:
        return None
    return parsed if parsed.tzinfo else None


class CanaryClient:
    """Admit actions, record outcomes and request approvals with an ingest credential."""

    def __init__(self, base_url: str, key: str, timeout: float = 5.0,
                 traceparent: str | Callable[[], str | None] | None = None):
        origin = urllib.parse.urlsplit(base_url)
        if (origin.scheme not in ("http", "https") or not origin.hostname or origin.username or origin.password
                or origin.path not in ("", "/") or origin.query or origin.fragment):
            raise ValueError("base_url must be an HTTP or HTTPS origin.")
        if not isinstance(key, str) or not key.strip():
            raise ValueError("A Canary key is required.")
        self._origin = f"{origin.scheme}://{origin.netloc}"
        self._key = key
        self._timeout = timeout
        self._opener = urllib.request.build_opener(_NoRedirect)
        # W3C traceparent, or a callable returning the current one, so Canary spans join the caller's trace.
        self._traceparent = traceparent

    def _request(self, path: str, body: Mapping[str, Any] | None = None) -> tuple[int, Any]:
        data = None if body is None else json.dumps(body).encode("utf-8")
        headers = {"Authorization": "Bearer " + self._key}
        parent = self._traceparent() if callable(self._traceparent) else self._traceparent
        if isinstance(parent, str) and _TRACEPARENT.match(parent):
            headers["traceparent"] = parent
        if data is not None:
            headers["Content-Type"] = "application/json"
        request = urllib.request.Request(self._origin + "/api/" + path, data=data, headers=headers,
                                         method="GET" if data is None else "POST")
        try:
            with self._opener.open(request, timeout=self._timeout) as response:
                return response.status, json.loads(response.read() or b"null")
        except urllib.error.HTTPError as error:
            try:
                result = json.loads(error.read() or b"null")
            except ValueError:
                result = None
            reason = result.get("reason") if isinstance(result, dict) else result
            raise CanaryError(str(reason or f"Canary returned HTTP {error.code}"), error.code) from None
        except (urllib.error.URLError, TimeoutError, OSError) as error:
            raise CanaryError(f"Canary is unreachable: {error}") from None

    @staticmethod
    def _check_allow(result: Any, expected_id: str) -> None:
        expires = _parse_time(result.get("expires_at")) if isinstance(result, dict) else None
        if (not isinstance(result, dict) or result.get("decision") != "allow" or result.get("event_id") != expected_id
                or expires is None or expires <= datetime.now(timezone.utc)):
            if isinstance(result, dict) and result.get("decision") == "deny":
                raise CanaryError(str(result.get("reason") or "Denied"))
            raise CanaryError("Canary returned an invalid or expired authorization.")

    def _claim_result(self, status: int, result: Any, expected_id: str, action_digest: str) -> dict[str, str]:
        self._check_allow(result, expected_id)
        if status != 201 or result.get("action_digest") != action_digest:
            raise CanaryError("Canary did not return a new claim for the action bytes.")
        claim = {"action_digest": action_digest, "expires_at": result["expires_at"]}
        if isinstance(result.get("receipt"), str):
            claim["receipt"] = result["receipt"]
        return claim

    def admit(self, attempt: Mapping[str, Any], action_bytes: bytes | str) -> dict[str, str]:
        """Gate, then claim. Returns only an unexpired single-use claim for these exact bytes."""
        action_digest = digest_action(action_bytes)
        _, gate = self._request("gates", {**attempt, "actionDigest": action_digest})
        self._check_allow(gate, attempt["id"])
        status, claim = self._request("claims", {"id": attempt["id"], "actionDigest": action_digest})
        return self._claim_result(status, claim, attempt["id"], action_digest)

    def claim(self, attempt_id: str, action_bytes: bytes | str) -> dict[str, str]:
        """Claim an action already admitted by an earlier gate, such as one told to wait out a
        cooling-off window. The window starts at the gate, so retrying earlier only gets a denial."""
        action_digest = digest_action(action_bytes)
        status, result = self._request("claims", {"id": attempt_id, "actionDigest": action_digest})
        return self._claim_result(status, result, attempt_id, action_digest)

    def admit_atomic(self, attempt: Mapping[str, Any], action_bytes: bytes | str) -> dict[str, str]:
        """Gate and claim in one request."""
        action_digest = digest_action(action_bytes)
        status, result = self._request("admissions", {**attempt, "actionDigest": action_digest})
        return self._claim_result(status, result, attempt["id"], action_digest)

    def report(self, event: Mapping[str, Any]) -> Any:
        return self._request("events", event)[1]

    def request_approval(self, review: Mapping[str, Any]) -> Any:
        return self._request("approval-requests", review)[1]

    def approval_status(self, approval_id: str) -> Any:
        return self._request("approval-requests/" + urllib.parse.quote(approval_id, safe=""))[1]

    def open_run(self, run: Mapping[str, Any]) -> Any:
        return self._request("agent-runs", run)[1]

    def delegate_run(self, run_id: str, parent_run_id: str, deployment: str, agent: str, version: int,
                     delegated_actions: list[str], max_claims: int | None = None) -> Any:
        """Open a child run with a subset of the parent run's actions and a share of its claim budget."""
        body: dict[str, Any] = {"id": run_id, "parentRunId": parent_run_id, "deployment": deployment, "agent": agent,
                                "version": version, "delegatedActions": list(delegated_actions)}
        if max_claims is not None:
            body["maxClaims"] = max_claims
        return self._request("agent-runs", body)[1]

    def record_probe_reading(self, event_id: str, deployment: str, action_digest: str, probe: str, probe_version: int,
                             score: float, detail: str | None = None) -> Any:
        """Report a runtime interpretability probe reading for an attempt. Needs the advisor credential."""
        body: dict[str, Any] = {"id": event_id, "deployment": deployment, "actionDigest": action_digest, "probe": probe,
                                "probeVersion": probe_version, "score": score}
        if detail is not None:
            body["detail"] = detail
        return self._request("probe-readings", body)[1]

    def report_result_screen(self, event_id: str, deployment: str, action: str, verdict: str, findings: list[str],
                             redactions: int = 0) -> Any:
        """Report what a result screen found for an attempt: kinds only, never the result. Needs the ingest credential."""
        return self._request("result-screens", {"id": event_id, "deployment": deployment, "action": action,
                                                "verdict": verdict, "findings": list(findings), "redactions": redactions})[1]

    def record_context_read(self, read_id: str, run_id: str, deployment: str, source: str, content: str | bytes | None = None,
                            digest: str | None = None, findings: list[str] | None = None,
                            written_by_run: str | None = None) -> Any:
        """Record that a run read content. Only the SHA-256 digest is sent, never the content."""
        if digest is None:
            if content is None:
                raise TypeError("Give content or digest.")
            digest = digest_action(content)
        body = {"id": read_id, "runId": run_id, "deployment": deployment, "source": source, "digest": digest,
                "findings": list(findings or [])}
        if written_by_run is not None:
            body["writtenByRun"] = written_by_run
        return self._request("context/reads", body)[1]

    def attest_model(self, attestation_id: str, deployment: str, digest: str | None = None, model: str | None = None,
                     provider_fingerprint: str | None = None) -> Any:
        """Report what model is actually running: the loaded weights digest, or the model ID (and build
        fingerprint) a hosted API reported. Needs the ingest credential."""
        body: dict[str, Any] = {"id": attestation_id, "deployment": deployment}
        if digest is not None:
            body["digest"] = digest
        if model is not None:
            body["model"] = model
        if provider_fingerprint is not None:
            body["providerFingerprint"] = provider_fingerprint
        return self._request("model-identity/attestations", body)[1]

    def close_run(self, run_id: str) -> Any:
        return self._request("agent-runs/close", {"id": run_id})[1]
