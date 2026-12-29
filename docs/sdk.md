# Agent SDKs and framework adapters

Canary ships integration SDKs for JavaScript and TypeScript ([`packages/sdk`](../packages/sdk/README.md), npm package `canary-assurance-sdk`) and Python ([`python/`](../python/README.md), PyPI package `canary-assurance`). Both wrap trusted tool functions so a call runs only with a single-use Canary claim for the exact bytes of its input. The SDKs are versioned with the service API they target.

| Framework | JavaScript | Python |
| --- | --- | --- |
| OpenAI Agents SDK | `openaiAgentsTools(governed, { tool })` | `openai_agents_tools(governed)` |
| LangChain and LangGraph | `langchainTools(governed, { tool })` | `langchain_tools(governed)` |
| Claude Agent SDK, custom tools | `claudeAgentTools(governed, { tool })` | — |
| Claude Agent SDK, built-in tools | `claudeAgentHooks({ client, scope, agent, actions })` | — |
| CrewAI | — | `crewai_tools(governed)` |
| Any MCP client | [Tool gateway](tool-gateway.md) and [MCP connectors](mcp-connectors.md) | Same |

The integration tests run each adapter inside the real framework package: an agent run driven by a scripted model for the OpenAI Agents SDK, a LangGraph graph with a `ToolNode`, and direct calls for CrewAI tools and the Claude Agent SDK's MCP handlers and hooks.

## How a governed call works

1. The adapter serializes the tool input as canonical JSON: keys sorted by code point, no whitespace, ECMAScript number form. Values JSON cannot represent exactly, such as non-finite numbers, integers beyond 2^53 − 1 and lone surrogates, are refused before admission. Both SDKs produce the same bytes, and `packages/sdk/test/canonical-vectors.json` holds the shared test vectors.
2. The governed runtime asks Canary to admit the attempt and claims it for those bytes. It checks the returned digest and deadline locally.
3. The tool function receives input parsed from the admitted bytes and the attempt ID as an idempotency key.
4. The outcome, `succeeded` or `failed`, is recorded under the same attempt ID.

| Result | Meaning | What to do |
| --- | --- | --- |
| Return value | The tool ran and the outcome was recorded. | Continue. |
| `CanaryBlockedError` | Nothing ran: a denial, a replayed attempt ID, an unreachable service or invalid input. Adapters return it to the model as text by default. | Correct the input, request approval, or stop. |
| The tool's own error | The tool ran and failed; a failed outcome was recorded. | Handle the tool failure. |
| `OutcomeDeliveryError` | The tool ran, but the outcome was not recorded. | Retry delivery of the attached outcome only. Never rerun the tool. |

## Before the first call

Each deployment needs the one-time setup shown in the [README](../README.md#integrate): an operator registers the policy scope and each action control, and an independent verifier records the validations the tier requires. Each tool name is a Canary action name. Until the action control exists, calls are blocked.

For approval-controlled actions, pass `approvalRef` per call, or as a function of the tool name and input. The operator approves the digest of the same canonical bytes, which `digestAction(canonicalJson(input))` and `digest_action(canonical_json(input))` compute.

## Attempt IDs

By default each call gets a random UUID. Pass `attemptId` (JavaScript) or `attempt_id` (Python), or an explicit `id` per call, when retries of the same logical action must reuse an ID. Canary refuses a second claim for an ID, so a retried call cannot run twice. The Claude Agent SDK hooks use the tool-use ID.

## Result screening

Pass `screen: true` (or options) to `createGovernedTools` to screen each result before the agent reads it: credentials are redacted and plain injected instructions are withheld. See [result screening](result-screening.md).

## Context reads

Call `recordContextRead` (`record_context_read` in Python) for each document, page, email or memory entry an agent reads, with its run ID and source. Only the SHA-256 digest is sent. With a context policy, a run that read untrusted content needs a person to approve its next risky action. See [context governance](context-governance.md).

## Model identity

`fingerprintWeights(directory)` (`fingerprint_weights` in Python) returns the digest of a directory of open weights. Both SDKs compute the same value. Report what is running with `attestModel` (`attest_model`): the loaded weights digest, or the model ID a hosted API reported. See [model identity](model-identity.md).

## Cooling-off windows

When an action's control has a [cooling-off window](cooling-off.md), admission is refused with the time it can be claimed. Wait, then call `claim(id, actionBytes)` (`claim(attempt_id, action_bytes)` in Python) with the same ID and bytes. Claiming early never shortens the wait.

## Interpretability probes

Pass `probes` with an advisor-credential client and a `read` function. Probe scores for the exact action bytes are then reported before each admission, and a failing read blocks the call. See [runtime probes](interpretability.md#runtime-probes).

## Tracing

Pass `traceparent` (a W3C value, or a function returning the current one) to `createCanaryClient` or `CanaryClient`. Canary's admission spans then join your agent's trace. See [observability](observability.md#join-the-callers-trace).

## Enforcement boundary

Each claim carries a signed receipt. Governed tools receive it, `context.receipt` in JavaScript or a `receipt=` keyword in Python, and can forward it to a tool that [verifies receipts](tool-boundary.md). Such a tool refuses calls that did not come through Canary, whatever path they took.

Governed tools are enforced only if the agent cannot reach the underlying capability another way. Keep downstream credentials in the trusted tool function or in the [credential-holding gateway](tool-gateway.md), not in the model's context or the agent's environment. `claudeAgentHooks` is an admission check for tools the Claude Agent SDK runs itself. The SDK process still holds those capabilities, so use it alongside the SDK's own permission settings, not in place of an exclusive boundary.

## Build and test

```bash
cd packages/sdk && npm install && npm test && npm run typecheck
cd python && pip install -e ".[langchain,openai-agents,crewai]" langgraph && python -m unittest discover -s tests
```

The service's own `npm test` also runs the SDK's core tests and skips the framework tests when the framework packages are not installed.
