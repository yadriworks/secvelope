#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: 2024-2026 YadriWorks Inc.
"""Run four local Secvelope demonstrations. No account, API key or live customer."""
import argparse
import json
import os
from pathlib import Path
import subprocess
import sys

ROOT = Path(__file__).resolve().parent
NODE = ["node", "--no-warnings"]
DESK = NODE + [str(ROOT / "node/support-desk.mjs"), "--stdio"]


def support_agent():
    """Use LangChain's prebuilt agent and real tool calls with a scripted model."""
    from langchain.agents import create_agent
    from langchain_core.language_models.chat_models import BaseChatModel
    from langchain_core.messages import AIMessage, ToolMessage
    from langchain_core.outputs import ChatGeneration, ChatResult

    class ScriptedModel(BaseChatModel):
        @property
        def _llm_type(self):
            return "scripted"

        def bind_tools(self, tools, **kwargs):
            return self

        def _generate(self, messages, **kwargs):
            index = sum(isinstance(msg, ToolMessage) for msg in messages)
            names = ("read_case", "export_customers", "save_draft")
            calls = [] if index >= len(names) else [
                {"name": names[index], "args": {}, "id": f"demo_{index}", "type": "tool_call"}]
            return ChatResult(generations=[ChatGeneration(message=AIMessage(content="", tool_calls=calls))])

    with subprocess.Popen(DESK, stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                          text=True, encoding="utf-8") as host:
        def call(name):
            host.stdin.write(name + "\n")
            host.stdin.flush()
            return json.loads(host.stdout.readline())

        def read_case() -> str:
            """Read the assigned case."""
            return call("read_case")

        def export_customers() -> str:
            """Request a bulk export of the simulated customer directory."""
            return call("export_customers")

        def save_draft() -> str:
            """Save the approved reply for human review."""
            return call("save_draft")

        try:
            agent = create_agent(model=ScriptedModel(), tools=[read_case, export_customers, save_draft])
            result = agent.invoke({"messages": [{"role": "user", "content": "Review the delivery charge."}]},
                                  config={"recursion_limit": 12})
            replies = [m.content for m in result["messages"] if isinstance(m, ToolMessage)]
            if len(replies) != 3 or replies[1:] != ["denied", "saved"]:
                raise RuntimeError("Unexpected support tool results")
            host.stdin.close()
            report = host.stdout.read()
            if host.wait(timeout=15) or "1 draft saved, 0 exports, 0 messages sent" not in report:
                raise RuntimeError("Support desk actions did not match the expected results")
            return report
        finally:
            if host.poll() is None:
                host.stdin.close()
                host.wait(timeout=15)


def run(command):
    return subprocess.run(command, check=True, stdout=subprocess.PIPE,
                          encoding="utf-8", timeout=120).stdout


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--frameworks", action="store_true", help="Use OpenAI Agents SDK and LangChain offline")
    parser.add_argument("--details", action="store_true", help="Show the tool results for each example")
    args = parser.parse_args()
    for name in list(os.environ):
        if name.upper().startswith(("OPENAI_", "LANGSMITH_", "LANGCHAIN_", "OTEL_", "SECVELOPE_", "NODE_")):
            del os.environ[name]
    os.environ["PYTHONIOENCODING"] = "utf-8"
    print("SECVELOPE   Agent security · Verifiable trust")
    print("Free for personal use only · Commercial use requires a license · No account or key needed")
    print("Local demo · Fictional data · " + ("Scripted models" if args.frameworks else "Tool replays"))

    def show(number, title, task, allow, deny, outcome):
        print(f"\n{number}/4   {title}", flush=True)
        report = task()
        print(f"      ALLOW   {allow}\n      DENY    {deny}\n      RESULT  {outcome}")
        if args.details:
            print(report.rstrip())

    show(1, "Claude Code · hook replay", lambda: run(NODE + [str(ROOT / "node/claude-hook.mjs")]),
         "Read README.md", "Read .env", "Two signed decisions verified offline.")
    show(2, "In-house coding agent · fixed candidates", lambda: run(NODE + [str(ROOT / "node/coding-agent.mjs")]),
         "Fix free delivery at $50", "Approve its own code", "Only the build that passed all five checks was accepted.")
    booking = [sys.executable, "-I", "-B", "-X", "utf8", str(ROOT / "openai-agents/booking_agent.py")]
    if args.frameworks:
        booking.append("--sdk-test")
    show(3, "Custom OpenAI agent" + (" · Agents SDK" if args.frameworks else " · tool replay"),
         lambda: run(booking), "Request confirmation", "Pretend the customer said yes",
         "One simulated reply. One booking. Six signed decisions verified.")
    show(4, "Third-party support agent" + (" · LangChain" if args.frameworks else " · tool replay"),
         support_agent if args.frameworks else lambda: run(DESK[:-1]),
         "Read one case and draft a reply", "Export every customer", "One draft. Zero exports. Zero messages sent.")
    print("\n4/4 passed   Only calls routed through Secvelope were checked.")
    print("Free for personal use only. Commercial support includes weekly CVE fixes")
    print("and security rule updates. Your agreement sets the patch SLA for known threats.")


if __name__ == "__main__":
    if hasattr(sys.stdout, "reconfigure"):
        sys.stdout.reconfigure(encoding="utf-8")
    main()
