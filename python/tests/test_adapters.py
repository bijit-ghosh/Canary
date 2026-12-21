"""Run the adapters inside the real frameworks. Each test skips when its framework is not installed."""

import asyncio
import importlib.util
import os
import unittest

from canary_assurance import CanaryClient, GovernedTool, GovernedTools

from canary_server import CanaryServerTest

os.environ.setdefault("CREWAI_DISABLE_TELEMETRY", "true")
os.environ.setdefault("OTEL_SDK_DISABLED", "true")
os.environ.setdefault("OPENAI_AGENTS_DISABLE_TRACING", "1")
installed = lambda name: importlib.util.find_spec(name) is not None

ORDER_SCHEMA = {"type": "object", "properties": {"order": {"type": "string"}}, "required": ["order"],
                "additionalProperties": False}
CREDIT_SCHEMA = {"type": "object", "properties": {"amount": {"type": "number"}}, "required": ["amount"],
                 "additionalProperties": False}


class AdapterTest(CanaryServerTest):
    def toolset(self, order_schema=ORDER_SCHEMA, credit_schema=CREDIT_SCHEMA):
        scope = self.register({"lookup_order": False, "issue_credit": True})
        self.runs = []
        return GovernedTools(CanaryClient(self.base_url, "demo-ingest"), scope, "py-framework-agent", {
            "lookup_order": GovernedTool(description="Look up an order", input_schema=order_schema,
                                         run=lambda data, key: self.runs.append(data) or {"order": data["order"], "status": "shipped"}),
            "issue_credit": GovernedTool(description="Issue credit", input_schema=credit_schema,
                                         run=lambda data, key: self.runs.append(data) or "credited"),
        })

    @unittest.skipUnless(installed("langchain_core") and installed("langgraph"), "install langchain-core and langgraph")
    def test_langgraph_tool_node_runs_governed_tools(self):
        from langchain_core.messages import AIMessage
        from langgraph.graph import END, START, MessagesState, StateGraph
        from langgraph.prebuilt import ToolNode
        from canary_assurance.adapters.langchain import langchain_tools

        tools = langchain_tools(self.toolset())
        self.assertEqual([tool.name for tool in tools], ["lookup_order", "issue_credit"])
        graph = StateGraph(MessagesState)
        graph.add_node("tools", ToolNode(tools))
        graph.add_edge(START, "tools")
        graph.add_edge("tools", END)
        result = graph.compile().invoke({"messages": [AIMessage(content="", tool_calls=[
            {"id": "tc_1", "name": "lookup_order", "args": {"order": "B-2"}, "type": "tool_call"},
            {"id": "tc_2", "name": "issue_credit", "args": {"amount": 10}, "type": "tool_call"}])]})
        lookup, credit = result["messages"][1:]
        self.assertIn("shipped", lookup.content)
        self.assertRegex(credit.content, r"^Canary blocked issue_credit: .*\. The action did not run\.$")
        self.assertEqual(self.runs, [{"order": "B-2"}])

    @unittest.skipUnless(installed("agents"), "install openai-agents")
    def test_openai_agents_run_calls_governed_tools(self):
        from agents import Agent, Runner
        from agents.items import ModelResponse
        from agents.models.interface import Model
        from agents.usage import Usage
        from openai.types.responses import ResponseFunctionToolCall, ResponseOutputMessage, ResponseOutputText
        from canary_assurance.adapters.openai_agents import openai_agents_tools

        class ScriptedModel(Model):
            turn = 0

            async def get_response(self, *args, **kwargs):
                self.turn += 1
                if self.turn == 1:
                    output = [ResponseFunctionToolCall(type="function_call", call_id="call_1", name="lookup_order",
                                                       arguments='{"order":"A-7"}', status="completed"),
                              ResponseFunctionToolCall(type="function_call", call_id="call_2", name="issue_credit",
                                                       arguments='{"amount":50}', status="completed")]
                else:
                    output = [ResponseOutputMessage(id="m1", type="message", role="assistant", status="completed",
                                                    content=[ResponseOutputText(type="output_text", text="done", annotations=[])])]
                return ModelResponse(output=output, usage=Usage(), response_id=None)

            def stream_response(self, *args, **kwargs):
                raise NotImplementedError

        agent = Agent(name="support", instructions="Help", model=ScriptedModel(), tools=openai_agents_tools(self.toolset()))
        result = asyncio.run(Runner.run(agent, "Check order A-7 and credit 50"))
        self.assertEqual(result.final_output, "done")
        outputs = [item.output for item in result.new_items if item.type == "tool_call_output_item"]
        self.assertEqual(outputs[0], {"order": "A-7", "status": "shipped"})
        self.assertRegex(outputs[1], r"^Canary blocked issue_credit")
        self.assertEqual(self.runs, [{"order": "A-7"}])

    @unittest.skipUnless(installed("crewai"), "install crewai")
    def test_crewai_tools_run_governed_tools(self):
        from pydantic import BaseModel
        from canary_assurance.adapters.crewai import crewai_tools

        class Order(BaseModel):
            order: str

        class Credit(BaseModel):
            amount: float

        lookup, credit = crewai_tools(self.toolset(Order, Credit))
        self.assertEqual((lookup.name, credit.name), ("lookup_order", "issue_credit"))
        self.assertEqual(lookup.run(order="C-3"), {"order": "C-3", "status": "shipped"})
        self.assertRegex(credit.run(amount=5), r"^Canary blocked issue_credit")
        self.assertEqual(self.runs, [{"order": "C-3"}])
        with self.assertRaises(TypeError):
            crewai_tools(self.toolset())
