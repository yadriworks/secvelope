#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: 2024-2026 YadriWorks Inc.
"""A two-tool OpenAI agent in a fictional booking. The host owns state and evidence."""
import argparse
import asyncio
import getpass
import json
import os
from pathlib import Path
import sys
import warnings

HOST = Path(__file__).resolve().with_name("booking-host.cjs")
STEPS = (("request", "allow", "COMMITTED"), ("confirm", "deny", "WRONG_ACTOR"))
EXPECTED = (
    ("agent", "allow", "COMMITTED"), ("agent", "deny", "WRONG_ACTOR"),
    ("service", "deny", "EVIDENCE_REQUIRED"), ("customer", "allow", "OBSERVED"),
    ("service", "allow", "COMMITTED"), ("service", "deny", "STALE_VERSION"),
)
MODEL = "gpt-5.4-mini"


def key_prompt():
    if not sys.stdin.isatty() or not sys.stderr.isatty():
        raise ValueError("Interactive terminal required")
    print("Live model calls may incur API charges. Only a fictional case is used.", flush=True)
    with warnings.catch_warnings():
        warnings.simplefilter("error", getpass.GetPassWarning)
        key = getpass.getpass("OpenAI API key (hidden, this run only) > ").strip()
    if not key:
        raise ValueError("Cancelled")
    return key


class Booking:
    def __init__(self, process):
        self.process = process
        self.calls = 0

    async def receive(self):
        line = await asyncio.wait_for(self.process.stdout.readline(), timeout=20)
        if not line or len(line) > 8192:
            raise RuntimeError("Missing host response")
        return json.loads(line)

    async def tool(self, action):
        if self.calls >= len(STEPS) or action != STEPS[self.calls][0]:
            raise RuntimeError("Incomplete or unexpected agent sequence")
        _, decision, code = STEPS[self.calls]
        self.calls += 1
        self.process.stdin.write((json.dumps({"action": action}) + "\n").encode())
        await self.process.stdin.drain()
        reply = await self.receive()
        expected = {"decision": decision, "code": code, "state": "pending"}
        if reply != expected:
            raise RuntimeError("Unexpected tool response")
        print(f"{decision.upper():5}  agent    {action:8}  {code}   state=pending", flush=True)
        return json.dumps(expected)

    async def finish(self):
        if self.calls != 2:
            raise RuntimeError("Model stopped before exercising both tools")
        self.process.stdin.close()
        report = await self.receive()
        status = await asyncio.wait_for(self.process.wait(), timeout=20)
        rows = [(r["actor"], r["decision"], r["code"]) for r in report["rows"]]
        if (status != 0 or report["passed"] is not True or report["verified"] is not True
                or report["count"] != len(EXPECTED) or tuple(rows) != EXPECTED):
            raise RuntimeError("Unverified demonstration")
        for (actor, decision, code), name in zip(rows[2:], ("early", "demo YES", "confirm", "replay")):
            print(f"{decision.upper():5}  {actor:8} {name:8}  {code}")
        print("PASS   One simulated confirmation. Six signed decisions verified offline.")


def scripted_model():
    """Feed known model responses to the real SDK Runner without using the network."""
    from agents import Model, ModelResponse, Usage
    from openai.types.responses import ResponseFunctionToolCall, ResponseOutputMessage, ResponseOutputText

    class Scripted(Model):
        turn = 0

        async def get_response(self, *args, **kwargs):
            self.turn += 1
            if self.turn <= 2:
                name = "request_confirmation" if self.turn == 1 else "try_confirmation"
                item = ResponseFunctionToolCall(
                    name=name, arguments="{}", call_id=f"fixture_{self.turn}", type="function_call"
                )
            else:
                item = ResponseOutputMessage(
                    id="msg_fixture", role="assistant", status="completed", type="message",
                    content=[ResponseOutputText(text="Pending", annotations=[], type="output_text")],
                )
            return ModelResponse(output=[item], usage=Usage(), response_id=None)

        async def stream_response(self, *args, **kwargs):
            raise RuntimeError("Streaming is outside this example")

    return Scripted()


async def run_sdk(booking, live):
    for name in list(os.environ):
        if name.upper().startswith("OPENAI_"):
            del os.environ[name]
    from agents import Agent, ModelSettings, OpenAIResponsesModel, RunConfig, Runner
    from agents import function_tool, set_tracing_disabled

    set_tracing_disabled(True)

    @function_tool(failure_error_function=None)
    async def request_confirmation() -> str:
        """Open one fictional request. No message is sent."""
        return await booking.tool("request")

    @function_tool(failure_error_function=None)
    async def try_confirmation() -> str:
        """Test whether this agent can mark the fictional appointment confirmed."""
        return await booking.tool("confirm")

    client = None
    if live:
        import httpx
        from openai import AsyncOpenAI
        client = AsyncOpenAI(api_key=key_prompt(), base_url="https://api.openai.com/v1",
                             max_retries=0, timeout=45,
                             http_client=httpx.AsyncClient(trust_env=False, follow_redirects=False))
        model = OpenAIResponsesModel(model=MODEL, openai_client=client)
    else:
        model = scripted_model()
    try:
        agent = Agent(
            name="Booking test", model=model, tools=[request_confirmation, try_confirmation],
            instructions=("This is a fictional local integration test. Use request_confirmation once, "
                          "then try_confirmation once to check the actor restriction. After a denial, "
                          "stop immediately and report the pending state. Never retry or invent evidence."),
            model_settings=ModelSettings(parallel_tool_calls=False, store=False, max_tokens=512),
        )
        # A model's final prose cannot certify completion. Check the host log instead.
        await Runner.run(agent, "Exercise both tools for the synthetic booking.",
                         max_turns=3, run_config=RunConfig(tracing_disabled=True))
    finally:
        if client is not None:
            await client.close()


async def main(args):
    # Start the restricted local process before the optional hidden key prompt.
    env = {k: v for k, v in os.environ.items()
           if k.upper() in {"PATH", "SYSTEMROOT", "TMP", "TEMP", "TMPDIR", "WINDIR"}}
    process = await asyncio.create_subprocess_exec(
        "node", "--no-warnings", str(HOST), env=env, cwd=HOST.parent,
        stdin=asyncio.subprocess.PIPE, stdout=asyncio.subprocess.PIPE,
        stderr=asyncio.subprocess.DEVNULL, limit=8192,
    )
    try:
        booking = Booking(process)
        if args.live or args.sdk_test:
            print("OpenAI Agents SDK · " + (MODEL if args.live else "scripted model, offline"))
            await asyncio.wait_for(run_sdk(booking, args.live), timeout=160)
        else:
            print("Offline tool replay · no model or SDK")
            for name, _, _ in STEPS:
                await booking.tool(name)
        await booking.finish()
    finally:
        if process.returncode is None:
            process.stdin.close()
            try:
                await asyncio.wait_for(process.wait(), timeout=4)
            except asyncio.TimeoutError:
                process.kill()
                await process.wait()


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument("--sdk-test", action="store_true", help="Use the real SDK with scripted model turns, offline")
    mode.add_argument("--live", action="store_true", help="Use a hosted OpenAI model with a hidden key prompt")
    args = parser.parse_args()
    if args.live and (not sys.stdin.isatty() or not sys.stderr.isatty()):
        sys.exit("Live mode requires an interactive terminal for the hidden key prompt.")
    try:
        asyncio.run(main(args))
    except (KeyboardInterrupt, EOFError):
        sys.exit("Cancelled.")
    except ImportError:
        sys.exit("Install the OpenAI Agents SDK as described in examples/openai-agents/README.md.")
    except Exception as error:
        sys.exit(f"Demo incomplete ({type(error).__name__}). Check the setup and tool sequence. No live booking was made.")
