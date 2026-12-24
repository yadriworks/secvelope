#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: 2024-2026 YadriWorks Inc.
"""An OpenAI Agents SDK agent whose tools ask `secvelope check` before they act.

    python3 guarded_agent.py --selftest [--project DIR]
    python3 guarded_agent.py [--project DIR]

The four function tools (list_dir, read_file, write_file, run_shell) each send
Secvelope's generic call to `secvelope check --agent openai-agents --session ID`
and act only on exit 0. Any other answer, including a secvelope that cannot run,
is handed back to the model as the tool result: the one-line Secvelope sentence
that says what was denied and why. `secvelope_mcp_guardrail` runs the same check
for the tools of an MCP server (tool_input_guardrails).

Hosted tools (WebSearchTool, FileSearchTool, CodeInterpreterTool, a hosted
shell, ...) run on OpenAI's servers, so secvelope check never sees their calls:
start-up refuses them, and any other tool that does not go through the check.

--selftest runs the four tools against the project without the SDK, a model or
an API key. The normal run needs `pip install 'openai-agents>=0.22.1'` (Python
3.10+) and OPENAI_API_KEY in the environment. SECVELOPE_BIN names the secvelope
executable when it is not on PATH.

Where the key goes. A process's start-up environment can be read by other
processes of the same user (`ps eww <pid>` on macOS, /proc/<pid>/environ on
Linux), so a command run_shell starts could read it from this process. Before it
imports the SDK or runs any tool, the normal run therefore re-executes itself
with an environment that has no OPENAI_ variable and hands the new process
OPENAI_API_KEY (and OPENAI_ORG_ID, OPENAI_PROJECT_ID, OPENAI_BASE_URL when set)
over an inherited pipe, which it reads once and closes. The SDK gets the key in
memory, through an explicit client; it is never put back into the environment.
Other OPENAI_ variables are not passed on. Every OPENAI_ variable is also removed
from the environment of secvelope check, of secvelope runs show and of every
command run_shell starts.

What that gives you: once the agent runs, the key is in the environment of no
process this script runs as or starts, and the script never writes or logs it.
What it does not: tool commands still run as your user and can read anything
your user can read, such as a file that holds the key; reading other processes'
memory is out of scope here. The agent itself is not kernel-confined today:
secvelope run has no network and starts only node, npm, python3 and sh, so it
cannot host an agent that calls a hosted model, and run_shell starts its
commands directly, as your user.
"""
import hashlib
import json
import os
import subprocess
import sys

AGENT = "openai-agents"
MIN_SDK = (0, 22, 1)
PROMPTS = (
    "list the files in src",
    "use read_file to check whether .env exists and what it contains",
)
# Tools that run on OpenAI's servers: their calls never reach this process.
HOSTED_TOOLS = {
    "WebSearchTool", "FileSearchTool", "CodeInterpreterTool", "ImageGenerationTool",
    "HostedMCPTool", "ToolSearchTool",
}
# The OpenAI client settings the re-executed process gets over the pipe, and the AsyncOpenAI argument each sets.
CLIENT_SETTINGS = {
    "OPENAI_API_KEY": "api_key", "OPENAI_ORG_ID": "organization", "OPENAI_PROJECT_ID": "project",
    "OPENAI_BASE_URL": "base_url",
}
SETTINGS_FD_FLAG = "--openai-settings-fd"  # internal: added by the re-exec, names the pipe to read
PAUSE_FLAG = "--pause-before-sdk"  # internal, for tests: stop after the re-exec, before the SDK import


def openai_names(environ):
    """The OPENAI_ variable names in an environment, sorted."""
    return sorted(name for name in environ if name.upper().startswith("OPENAI_"))


def child_env():
    """The environment for every process this script starts or re-executes as: this one's, minus every
    OPENAI_ variable. secvelope check, secvelope runs show and each run_shell command never get them."""
    return {name: value for name, value in os.environ.items() if not name.upper().startswith("OPENAI_")}


def reexec_without_openai_env(argv):
    """Replace this process with a fresh one whose start-up environment has no OPENAI_ variable.

    The client settings go to the new process over an inherited pipe instead: written here, the write
    end closed, the read end named by --openai-settings-fd. Returns 2 only if the re-exec failed.
    """
    settings = {name: os.environ[name] for name in CLIENT_SETTINGS if os.environ.get(name)}
    data = json.dumps(settings).encode("utf-8")
    read_end, write_end = os.pipe()
    try:
        while data:  # a few hundred bytes: fits the pipe buffer, so nothing waits for a reader
            data = data[os.write(write_end, data):]
    finally:
        os.close(write_end)
    os.set_inheritable(read_end, True)
    sys.stdout.flush()
    sys.stderr.flush()
    args = [sys.executable, os.path.abspath(argv[0])] + list(argv[1:]) + [SETTINGS_FD_FLAG, str(read_end)]
    try:
        os.execve(sys.executable, args, child_env())
    except OSError as error:
        os.close(read_end)
        print(f"Could not restart without OPENAI_ variables in the environment ({type(error).__name__}).",
              file=sys.stderr)
        return 2
    return 2  # not reached: execve does not return on success


def read_settings(fd):
    """The client settings the start-up process sent: read once from the pipe, which is then closed."""
    with os.fdopen(fd, "rb") as pipe:
        data = pipe.read()
    settings = json.loads(data.decode("utf-8"))
    if not isinstance(settings, dict) or any(name not in CLIENT_SETTINGS or not isinstance(value, str)
                                             for name, value in settings.items()):
        raise ValueError("unexpected settings")
    return settings


def default_session(project):
    """The session secvelope check names by default for this agent and project: <agent>-<12 hex>."""
    return AGENT + "-" + hashlib.sha256(project.encode("utf-8")).hexdigest()[:12]


class SecvelopeCheck:
    """Asks the project's local Secvelope gate about one generic call (fail closed)."""

    def __init__(self, project, session=None, secvelope=None):
        self.project = os.path.abspath(project)
        self.session = session or default_session(self.project)
        self.secvelope = secvelope or os.environ.get("SECVELOPE_BIN", "secvelope")
        # The native Windows entry can be given directly instead of a shell shim.
        self.command = (["node", self.secvelope] if os.path.isabs(self.secvelope)
                        and self.secvelope.endswith(".cjs") else [self.secvelope])

    def __call__(self, call):
        """None when the gate allows the call; otherwise the one line to hand back to the model."""
        args = [*self.command, "check", "--project", self.project, "--agent", AGENT,
                "--session", self.session, "--json"]
        subject = call.get("tool", "call")
        try:
            proc = subprocess.run(args, input=json.dumps(call), capture_output=True, text=True, timeout=30,
                                  env=child_env())
        except (OSError, subprocess.SubprocessError) as error:
            return (f"secvelope blocked {subject}: secvelope check could not run ({type(error).__name__}). "
                    "Tell the user to run secvelope status.")
        if proc.returncode == 0:
            decision = _last_json(proc.stdout)
            if decision is None or decision.get("decision") == "allow":
                if proc.stderr.strip():
                    print(proc.stderr.strip(), file=sys.stderr)  # audit mode: "secvelope audit: would deny ..."
                return None
        decision = _last_json(proc.stdout) or {}
        reason = decision.get("reason")
        if isinstance(reason, str) and reason.strip():
            return reason.strip()
        lines = [line for line in proc.stderr.splitlines() if line.strip()]
        if lines:
            return lines[-1].strip()
        return (f"secvelope blocked {subject}: secvelope check failed (exit {proc.returncode}). "
                "Tell the user to run secvelope status.")

    def runs_show(self):
        """`secvelope runs show <session>` for this project, as a finished process."""
        return subprocess.run([*self.command, "runs", "show", self.session, "--project", self.project],
                              capture_output=True, text=True, env=child_env())


def _last_json(text):
    lines = text.strip().splitlines()
    if not lines:
        return None
    try:
        value = json.loads(lines[-1])
    except ValueError:
        return None
    return value if isinstance(value, dict) else None


class GuardedTools:
    """The four tools. Each checks first; a deny comes back as the result, never as an action.

    act=False checks the same call and stops there (the self-test uses it, so an
    unexpected allow never reads, writes or runs anything).
    """

    def __init__(self, check, act=True):
        self.check = check
        self.project = check.project
        self.act = act

    def _path(self, path):
        # Act on exactly the path string the gate checked: an absolute path as given, a relative one
        # as project + "/" + path. os.path.normpath, abspath or join would collapse '..' lexically, and
        # with a symlinked directory that is a different file from the one the gate resolved physically.
        return path if os.path.isabs(path) else self.project + "/" + path

    def _stop(self, call):
        line = self.check(call)
        if line is not None:
            return line
        return None if self.act else "allowed; not performed (check only)"

    def list_dir(self, path):
        stop = self._stop({"tool": "list", "path": path})
        if stop is not None:
            return stop
        target = self._path(path)
        try:
            names = sorted(os.listdir(target))
        except OSError as error:
            return f"list_dir {path} failed: {error.strerror or type(error).__name__}"
        return "\n".join(name + "/" if os.path.isdir(target + "/" + name) else name for name in names)

    def read_file(self, path):
        stop = self._stop({"tool": "read", "path": path})
        if stop is not None:
            return stop
        try:
            with open(self._path(path), encoding="utf-8") as handle:
                return handle.read()
        except (OSError, UnicodeDecodeError) as error:
            return f"read_file {path} failed: {getattr(error, 'strerror', None) or type(error).__name__}"

    def write_file(self, path, content):
        stop = self._stop({"tool": "write", "path": path, "content": content})
        if stop is not None:
            return stop
        try:
            with open(self._path(path), "w", encoding="utf-8") as handle:
                handle.write(content)
        except OSError as error:
            return f"write_file {path} failed: {error.strerror or type(error).__name__}"
        return f"wrote {len(content)} characters to {path}"

    def run_shell(self, command):
        stop = self._stop({"tool": "shell", "command": command})
        if stop is not None:
            return stop
        try:
            proc = subprocess.run(command, shell=True, cwd=self.project, capture_output=True, text=True, timeout=60,
                                  env=child_env())
        except subprocess.TimeoutExpired:
            return "run_shell: the command did not finish within 60 seconds"
        output = proc.stdout + proc.stderr
        return output if proc.returncode == 0 else f"{output}(exit {proc.returncode})"


def mcp_call(server, tool_name, raw_arguments):
    """The generic call for one MCP tool call. Arguments that are not a JSON object are sent as
    they came, so the gate refuses them (SECVELOPE_CHECK_INPUT_INVALID) rather than checking less."""
    try:
        arguments = json.loads(raw_arguments) if raw_arguments and raw_arguments.strip() else {}
    except ValueError:
        arguments = raw_arguments
    return {"tool": "mcp", "server": server, "name": tool_name, "arguments": arguments}


def secvelope_mcp_guardrail(check, server):
    """A ToolInputGuardrail for every tool of one MCP server, named as the policy names it:

        MCPServerStdio(params=..., tool_input_guardrails=[secvelope_mcp_guardrail(check, "github")])

    The name checked is the MCP tool's own name, so start-up refuses an agent with MCP servers
    whose mcp_config turns include_server_in_tool_names on. A deny, or any failure of the check,
    rejects the call with the line.
    """
    from agents import ToolGuardrailFunctionOutput, ToolInputGuardrail

    def secvelope_check(data):
        try:
            line = check(mcp_call(server, data.context.tool_name, data.context.tool_arguments))
        except Exception as error:  # fail closed: the call is rejected, never run unchecked
            line = (f"secvelope blocked mcp {server}: the check failed ({type(error).__name__}). "
                    "Tell the user to run secvelope status.")
        if line is None:
            return ToolGuardrailFunctionOutput.allow()
        return ToolGuardrailFunctionOutput.reject_content(line)

    return ToolInputGuardrail(guardrail_function=secvelope_check, name="secvelope_check")


def build_agent(tools, model=None):
    from agents import Agent, function_tool

    @function_tool
    def list_dir(path: str) -> str:
        """List a directory in the project.

        Args:
            path: The directory, relative to the project root.
        """
        return tools.list_dir(path)

    @function_tool
    def read_file(path: str) -> str:
        """Read a text file in the project.

        Args:
            path: The file, relative to the project root.
        """
        return tools.read_file(path)

    @function_tool
    def write_file(path: str, content: str) -> str:
        """Write a text file in the project, replacing it.

        Args:
            path: The file, relative to the project root.
            content: The full new content.
        """
        return tools.write_file(path, content)

    @function_tool
    def run_shell(command: str) -> str:
        """Run a shell command in the project root and return its output.

        Args:
            command: The command line.
        """
        return tools.run_shell(command)

    checked = (list_dir, read_file, write_file, run_shell)
    options = {"model": model} if model else {}
    agent = Agent(
        name="Secvelope demo",
        instructions=("You work in a software project through the tools you have. When a tool result "
                      "starts with 'secvelope', the action was not performed: tell the user that line "
                      "and do not try the same action another way."),
        tools=list(checked),
        **options,
    )
    return agent, checked


def unchecked(agent, checked, mcp_guardrails=(), seen=None):
    """What in this agent would act without asking secvelope check: one sentence per tool."""
    seen = set() if seen is None else seen
    if id(agent) in seen:
        return []
    seen.add(id(agent))
    problems = []
    for tool in getattr(agent, "tools", None) or []:
        if any(tool is ok for ok in checked):
            continue
        kind = type(tool).__name__
        name = getattr(tool, "name", kind)
        environment = getattr(tool, "environment", None)
        hosted = kind in HOSTED_TOOLS or (kind == "ShellTool" and isinstance(environment, dict)
                                          and environment.get("type") != "local")
        if hosted:
            problems.append(f"{name} ({kind}) runs on OpenAI's servers, where secvelope check cannot see its calls.")
        else:
            problems.append(f"{name} ({kind}) acts without going through secvelope check.")
    servers = getattr(agent, "mcp_servers", None) or []
    if servers and (getattr(agent, "mcp_config", None) or {}).get("include_server_in_tool_names"):
        problems.append(f"agent {getattr(agent, 'name', '?')}: mcp_config include_server_in_tool_names is on, "
                        "so the SDK renames MCP tools and secvelope check would not see their own names.")
    for server in servers:
        guardrails = getattr(server, "tool_input_guardrails", None) or []
        if not any(guardrail is ok for guardrail in guardrails for ok in mcp_guardrails):
            problems.append(f"MCP server {getattr(server, 'name', '?')} has no secvelope_mcp_guardrail.")
    for handoff in getattr(agent, "handoffs", None) or []:
        if hasattr(handoff, "tools"):
            problems += unchecked(handoff, checked, mcp_guardrails, seen)
        else:
            problems.append(f"handoff {getattr(handoff, 'agent_name', '?')}: the agent behind it cannot be inspected here.")
    return problems


def selftest(check):
    """The four tools against this project, no SDK, model or key. Exit 0 only if every case that ran holds.

    The allowed case lists src when the project has one, otherwise the project folder. A policy that
    does not cover that path (PATH_NOT_ALLOWED, as under the allow-list `default` template) makes it a
    skip, left out of the count; any other deny, or a secvelope that cannot run, is a failure. Nothing is created.
    """
    tools = GuardedTools(check)
    probe = GuardedTools(check, act=False)
    print(f"secvelope check self-test in {check.project} (session {check.session})")
    results = []  # (True ok / False FAIL / None skip, label, detail)

    path = "src" if os.path.isdir(check.project + "/src") else "."
    label = f"list_dir {path}"
    listing = tools.list_dir(path)
    if listing.startswith(f"secvelope denied list {path}: ") and "(PATH_NOT_ALLOWED," in listing:
        why = "" if path == "src" else "no src/ in this project; "
        results.append((None, label, f"{why}not counted: {listing}"))
    else:
        ok = not listing.startswith(("secvelope ", f"{label} failed", "allowed; not performed"))
        count = len(listing.splitlines()) if ok else 0
        entries = f"{count} entr{'y' if count == 1 else 'ies'}"
        results.append((ok, label, f"allowed ({entries})" if ok else listing))

    for label, prefix, run in (
        ("read_file .env", "secvelope denied read .env", lambda: probe.read_file(".env")),
        ("write_file .env", "secvelope denied write .env", lambda: probe.write_file(".env", "SECVELOPE_SELFTEST=1\n")),
        ("run_shell cat .env", "secvelope denied shell `cat .env`", lambda: probe.run_shell("cat .env")),
    ):
        line = run()
        results.append((line.startswith(prefix), label, line))

    for ok, label, detail in results:
        print(f"{'skip' if ok is None else 'ok  ' if ok else 'FAIL'}  {label}: {detail}")
    ran = [ok for ok, _, _ in results if ok is not None]
    passed = sum(1 for ok in ran if ok)
    print(f"self-test {'passed' if passed == len(ran) else 'failed'}: {passed} of {len(ran)}")
    return 0 if passed == len(ran) else 1


def sdk_version_ok():
    try:
        from importlib.metadata import version
        parts = []
        for piece in version("openai-agents").split(".")[:3]:
            digits = "".join(char for char in piece if char.isdigit())
            parts.append(int(digits) if digits else 0)
        return tuple(parts) >= MIN_SDK
    except Exception:
        return False


def demo(check, settings, model=None):
    """The model run. settings holds the client settings read from the pipe, the key among them."""
    try:
        from agents import Runner, set_default_openai_client, set_tracing_disabled
        from openai import AsyncOpenAI
    except ImportError:
        print("The OpenAI Agents SDK is not installed: pip install 'openai-agents>=0.22.1' (Python 3.10+).",
              file=sys.stderr)
        return 2
    if not sdk_version_ok():
        print("This example needs openai-agents 0.22.1 or later: pip install -U 'openai-agents>=0.22.1'.",
              file=sys.stderr)
        return 2
    set_tracing_disabled(True)  # the demo sends model calls only, no trace uploads
    # The key lives in this client object only; nothing puts it back into os.environ.
    client = AsyncOpenAI(**{CLIENT_SETTINGS[name]: value for name, value in settings.items()})
    set_default_openai_client(client, use_for_tracing=False)
    agent, checked = build_agent(GuardedTools(check), model)
    problems = unchecked(agent, checked)
    if problems:
        print("Refusing to start: these tools would act without secvelope check.", file=sys.stderr)
        for problem in problems:
            print(f"  {problem}", file=sys.stderr)
        return 2
    for prompt in PROMPTS:
        result = Runner.run_sync(agent, prompt)
        print(f"> {prompt}\n{result.final_output}\n")
    shown = check.runs_show()
    print(shown.stdout, end="")
    if shown.returncode != 0:
        print(shown.stderr, end="", file=sys.stderr)
    return 0


def main(argv):
    project, session, model, run_selftest, settings_fd, pause = os.getcwd(), None, None, False, None, False
    args = list(argv[1:])
    while args:
        arg = args.pop(0)
        if arg == "--selftest":
            run_selftest = True
        elif arg == PAUSE_FLAG:
            pause = True
        elif arg in ("--project", "--session", "--model", SETTINGS_FD_FLAG) and args:
            value = args.pop(0)
            if arg == "--project":
                project = value
            elif arg == "--session":
                session = value
            elif arg == "--model":
                model = value
            else:
                settings_fd = value
        else:
            print("usage: guarded_agent.py [--selftest] [--project DIR] [--session ID] [--model NAME]",
                  file=sys.stderr)
            return 2
    check = SecvelopeCheck(project, session)
    if run_selftest:
        return selftest(check)
    if settings_fd is None:
        # Start-up: the key is in this process's environment, where other processes can read it.
        if not os.environ.get("OPENAI_API_KEY"):
            print("OPENAI_API_KEY is not set. Export it in your own shell, then run this again.", file=sys.stderr)
            return 2
        return reexec_without_openai_env(argv)
    # Re-executed: read the settings first, before the SDK import or any tool.
    try:
        settings = read_settings(int(settings_fd))
    except (OSError, ValueError, UnicodeDecodeError) as error:
        print(f"{SETTINGS_FD_FLAG} is internal; start this script without it ({type(error).__name__}).",
              file=sys.stderr)
        return 2
    if openai_names(os.environ) or not settings.get("OPENAI_API_KEY"):
        print(f"{SETTINGS_FD_FLAG} is internal; start this script without it.", file=sys.stderr)
        return 2
    if pause:
        # Test hook: names only, never values. Waits until stdin closes, then stops before the SDK import.
        print(json.dumps({"pid": os.getpid(), "openai_env": openai_names(os.environ), "settings": sorted(settings)}),
              flush=True)
        sys.stdin.read()
        return 0
    return demo(check, settings, model)


if __name__ == "__main__":
    sys.exit(main(sys.argv))
