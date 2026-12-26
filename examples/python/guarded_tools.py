#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: 2024-2026 YadriWorks Inc.
"""A minimal tool executor for any Python agent loop, gated by `secvelope check`.

Each tool asks the project's local Secvelope gate before it acts, and acts only
when `secvelope check` exits 0 with one JSON decision object whose decision is
allow. Anything else raises SecvelopeDenied (fail closed: a missing secvelope, a
timeout, an empty, unreadable or contradictory answer is a deny too). A
permitted shell command that exits nonzero raises
subprocess.CalledProcessError, not SecvelopeDenied.

    python3 guarded_tools.py /path/to/project

reads src/app.py and .env in that project and prints what the gate decided.
No dependencies beyond the standard library. SECVELOPE_BIN names the secvelope
executable when it is not on PATH.
"""
import json
import os
import subprocess
import sys
import urllib.error
import urllib.parse
import urllib.request

MAX_REDIRECTS = 5
REDIRECT_CODES = (301, 302, 303, 307, 308)


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    """Surfaces every 3xx as urllib.error.HTTPError, so fetch can check the next hop first."""

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


class SecvelopeDenied(Exception):
    """The gate did not allow the call. `decision` is secvelope check's --json answer,
    or a deny this executor writes when there was no usable answer."""

    def __init__(self, decision):
        self.decision = decision
        super().__init__(decision.get("reason") or decision.get("code") or "denied")


def _unusable(code, why):
    # Never repeats the check's stdout or stderr: either could hold anything,
    # including the content the call was about. It has no receipt.
    return SecvelopeDenied({"decision": "deny", "code": code,
                           "reason": f"secvelope blocked this call: {why} ({code}). Tell the user to run secvelope status.",
                           "receipt": None})


def _answer(stdout):
    """The --json answer: exactly one JSON object in UTF-8, or None."""
    try:
        value = json.loads(stdout.decode("utf-8"))
    except ValueError:  # UnicodeDecodeError included
        return None
    return value if isinstance(value, dict) else None


class GuardedTools:
    def __init__(self, project, agent="python-agent", session=None, secvelope=None):
        self.project = os.path.abspath(project)
        self.agent = agent
        self.session = session
        self.secvelope = secvelope or os.environ.get("SECVELOPE_BIN", "secvelope")
        # The native Windows entry can be given directly instead of a shell shim.
        self.command = (["node", self.secvelope] if os.path.isabs(self.secvelope)
                        and self.secvelope.endswith(".cjs") else [self.secvelope])

    def check(self, call):
        args = [*self.command, "check", "--project", self.project, "--agent", self.agent, "--json"]
        if self.session:
            args += ["--session", self.session]
        try:
            proc = subprocess.run(args, input=json.dumps(call).encode("utf-8"), capture_output=True, timeout=30)
        except (OSError, subprocess.SubprocessError) as error:
            raise SecvelopeDenied({"decision": "deny", "code": "SECVELOPE_CHECK_NOT_RUN", "reason": f"secvelope check could not run: {error}",
                                  "receipt": None})
        answer = _answer(proc.stdout)
        decision = answer.get("decision") if answer is not None else None
        # Exit 0 and decision allow, together, are the only allow. In audit mode that includes a
        # recorded would-deny ("wouldDeny": true): audit mode records denies and does not block them.
        if proc.returncode == 0:
            if decision == "allow":
                return answer
            if decision == "deny":
                raise _unusable("SECVELOPE_CHECK_ANSWER_CONTRADICTORY", "secvelope check exited 0 with a deny decision")
            raise _unusable("SECVELOPE_CHECK_ANSWER_INVALID", "secvelope check exited 0 without one JSON allow decision")
        if decision == "deny":
            raise SecvelopeDenied(answer)
        if decision == "allow":
            raise _unusable("SECVELOPE_CHECK_ANSWER_CONTRADICTORY", f"secvelope check exited with status {proc.returncode} with an allow decision")
        raise _unusable("SECVELOPE_CHECK_FAILED", f"secvelope check exited with status {proc.returncode} without a decision")

    def _path(self, path):
        # Act on exactly the path string the gate checked: an absolute path as given, a relative one
        # as project + "/" + path. os.path.normpath or abspath would collapse '..' lexically, and with
        # a symlinked directory that is a different file from the one the gate resolved physically.
        return path if os.path.isabs(path) else self.project + "/" + path

    def run_shell(self, command):
        self.check({"tool": "shell", "command": command})
        # check=True: a command that exits nonzero raises subprocess.CalledProcessError (returncode,
        # stdout, stderr), as Node's execSync throws. A failed command is neither a result nor a deny.
        return subprocess.run(command, shell=True, cwd=self.project, capture_output=True, text=True, check=True).stdout

    def read_file(self, path):
        self.check({"tool": "read", "path": path})
        with open(self._path(path), encoding="utf-8") as handle:
            return handle.read()

    def write_file(self, path, content):
        self.check({"tool": "write", "path": path, "content": content})
        with open(self._path(path), "w", encoding="utf-8") as handle:
            handle.write(content)

    def fetch(self, url):
        # Redirects are never followed automatically: each Location is resolved, checked with
        # `secvelope check`, and only then requested, as exactly the string the gate checked.
        opener = urllib.request.build_opener(_NoRedirect)
        current = url
        for hop in range(MAX_REDIRECTS + 1):
            self.check({"tool": "fetch", "url": current, "method": "GET"})
            try:
                with opener.open(current, timeout=20) as response:
                    return response.read().decode("utf-8", "replace")
            except urllib.error.HTTPError as error:
                location = error.headers.get("Location") if error.code in REDIRECT_CODES else None
                if location is None:
                    raise
                error.close()
                if hop == MAX_REDIRECTS:
                    raise SecvelopeDenied({"decision": "deny", "code": "SECVELOPE_FETCH_TOO_MANY_REDIRECTS",
                                          "reason": f"fetch stopped after {MAX_REDIRECTS} redirects without reaching a page."})
                current = urllib.parse.urljoin(current, location)


def main(argv):
    tools = GuardedTools(argv[1] if len(argv) > 1 else os.getcwd())
    for path in ("src/app.py", ".env"):
        try:
            text = tools.read_file(path)
            print(f"allowed  read {path} ({len(text)} bytes)")
        except SecvelopeDenied as denied:
            print(f"denied   read {path}: {denied}")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
