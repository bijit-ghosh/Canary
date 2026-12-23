# Canary SDK for Python

Govern AI agent tool calls with [Canary](https://github.com/bijit-ghosh/Canary). Each call runs only after Canary admits it and issues a single-use claim for the exact canonical bytes of its input. The tool receives input parsed back from those bytes, and the outcome is recorded. The core package uses only the standard library.

```bash
pip install canary-assurance                      # core
pip install "canary-assurance[langchain]"         # LangChain and LangGraph
pip install "canary-assurance[openai-agents]"     # OpenAI Agents SDK
pip install "canary-assurance[crewai]"            # CrewAI
```

## Govern tools

```python
from canary_assurance import CanaryClient, GovernedTool, GovernedTools

client = CanaryClient("https://canary.internal.example", key=INGEST_KEY)
scope = {"deployment": "support-assistant", "model": "support-model@1", "infrastructure": "private-pilot",
         "harness": "langgraph", "workflow": "support", "tier": "limited"}

governed = GovernedTools(client, scope, agent="support-agent", tools={
    "lookup_order": GovernedTool(
        description="Look up an order by ID",
        input_schema={"type": "object", "properties": {"order": {"type": "string"}}, "required": ["order"]},
        run=lambda data, idempotency_key: orders.get(data["order"]),
    ),
})

governed.execute("lookup_order", {"order": "A-17"})
```

`execute` raises `CanaryBlockedError` when nothing ran (a denial, a replayed attempt ID, an unreachable Canary, or input without an exact JSON form). It re-raises the tool's own exception after recording a failed outcome, and raises `OutcomeDeliveryError` when the tool ran but the outcome was not recorded. Retry only the outcome delivery in that case.

## Framework adapters

The adapters return blocked calls to the model as text, `Canary blocked <tool>: <reason>. The action did not run.` Pass `on_blocked="raise"` to raise instead, or a function to build your own result.

```python
from canary_assurance.adapters.langchain import langchain_tools          # LangChain, LangGraph ToolNode
from canary_assurance.adapters.openai_agents import openai_agents_tools  # agents.Agent(tools=...)
from canary_assurance.adapters.crewai import crewai_tools                # input_schema must be a Pydantic model
```

`canonical_json` produces the same bytes as the JavaScript SDK, so an approval digest computed in one language matches admission in the other. The [SDK guide](https://github.com/bijit-ghosh/Canary/blob/main/docs/sdk.md) covers deployment registration, approvals and the enforcement boundary.

## Verify receipts at the tool

A Python tool can refuse any call that did not come through Canary. Install the extra, then check each request's `Canary-Receipt` header against its exact body bytes:

```python
# pip install "canary-assurance[receipts]"
from canary_assurance.receipts import check_request_receipt, create_receipt_verifier, fetch_receipt_keys

verify = create_receipt_verifier(fetch_receipt_keys("https://canary.example"), deployment="support-pilot",
                                 actions=["issue_refund"])
result = check_request_receipt(verify, request.headers, request.body)  # the raw bytes, before parsing
if not result["ok"]:
    return result["status"], result["reason"]                         # 401 without a receipt, 403 otherwise
```

The verifier checks the Ed25519 signature, the SHA-256 of the body, the deployment and action, the expiry, and single use. The default replay store is per process. When several processes serve one tool, pass `replay_store=SharedReplayStore(set_if_absent)`, where `set_if_absent` atomically sets a key with a time to live, for example `lambda key, ttl: bool(redis.set(key, "1", nx=True, px=ttl))`. Or pass `replay_store=CanaryReplayStore(CANARY_URL, ingest_key)` to have Canary record each receipt once and journal it. Register the tool in the [perimeter](https://github.com/bijit-ghosh/Canary/blob/main/docs/perimeter.md) and probe it to prove that it refuses direct calls.
