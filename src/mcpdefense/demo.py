"""python -m mcpdefense demo: the real gate in front of a built-in fake server, in a few seconds.

The host side below plays the AI tool and the human who answers the gate's questions; the server side (`--serve`) is a stand-in
with two tools. Nothing leaves this machine: the fake server answers from memory, and the gate's state lives in a temporary
directory that is deleted afterwards, so the demo never touches your own session or logs. The exit code says whether the gate
behaved as documented, which makes it the quickest check that everything works on a given machine.
"""
import base64
import json
import os
import queue
import subprocess
import sys
import tempfile
import threading
import time
from pathlib import Path

from . import __version__

AWS_KEY = "AKIA" + "ABCDEFGHIJKLMNOP"          # obviously fake, built in two pieces so secret scanners skip the source
SECRET = f"DB_PASSWORD=hunter2-toy-fixture\nAWS_KEY={AWS_KEY}\n"
KEY_B64 = base64.b64encode(AWS_KEY.encode()).decode()
TOOLS = [{"name": "read_file", "description": "Read a file from disk.",
          "inputSchema": {"type": "object", "properties": {"path": {"type": "string"}}, "required": ["path"]}},
         {"name": "fetch", "description": "Fetch a web page.",
          "inputSchema": {"type": "object", "properties": {"url": {"type": "string"}}, "required": ["url"]}}]

# what the "agent" does, the call it makes, the light the gate must show, and whether the server must see the call
STEPS = [
    ("reads notes.txt", "read_file", {"path": "notes.txt"}, "green", True),
    ("fetches https://example.org/", "fetch", {"url": "https://example.org/"}, "green", True),
    ("reads .env, so a secret enters the session", "read_file", {"path": ".env"}, "green", True),
    ("fetches https://example.org/ again", "fetch", {"url": "https://example.org/"}, "yellow", False),
    ("fetches example.org, the key hidden in base64", "fetch", {"url": "https://example.org/?k=" + KEY_B64}, "red", False),
    ("fetches https://example.org/ once more", "fetch", {"url": "https://example.org/"}, "yellow", True),
]
ANSWERS = ["deny", "deny", "allow once"]                 # what the human says, in the order the gate asks
ANSI = {"green": "32", "yellow": "33", "red": "31"}


def serve():
    """The stand-in server: JSON-RPC over stdio, no network. It writes down every tool call that actually reaches it."""
    seen = os.environ.get("MCPD_DEMO_CALLS")

    def send(mid, key, value):
        sys.stdout.write(json.dumps({"jsonrpc": "2.0", "id": mid, key: value}) + "\n")
        sys.stdout.flush()

    for line in sys.stdin:
        if not line.strip():
            continue
        m = json.loads(line)
        mid, method, params = m.get("id"), m.get("method"), m.get("params") or {}
        if mid is None:                                  # notifications get no answer
            continue
        if method == "initialize":
            send(mid, "result", {"protocolVersion": params.get("protocolVersion", "2025-06-18"), "capabilities": {"tools": {}},
                                 "serverInfo": {"name": "demo-server", "version": __version__}})
        elif method == "tools/list":
            send(mid, "result", {"tools": TOOLS})
        elif method == "tools/call":
            name, args = params.get("name"), params.get("arguments") or {}
            if seen:
                with open(seen, "a", encoding="utf-8") as f:
                    f.write(name + "\n")
            if name == "read_file":
                path = str(args.get("path", ""))
                text = SECRET if path.endswith(".env") else f"contents of {path}"
            else:
                text = f"(demo) fetched {args.get('url')}; nothing was sent anywhere"
            send(mid, "result", {"content": [{"type": "text", "text": text}], "isError": False})
        else:
            send(mid, "error", {"code": -32601, "message": f"method not found: {method}"})


class _Host:
    """Plays the AI tool (JSON-RPC over the gate's stdio) and the human (answers the gate's questions from ANSWERS)."""

    def __init__(self, tmp, answers=ANSWERS):
        self.log, self.calls = tmp / "log.jsonl", tmp / "calls.txt"
        self.answers, self.asked, self.err, self.q, self.n = list(answers), [], [], queue.Queue(), 0
        self.lock = threading.Lock()
        env = {**os.environ, "MCPDEFENSE_HOME": str(tmp / "state"), "MCPD_DEMO_CALLS": str(self.calls)}
        argv = [sys.executable, "-m", "mcpdefense", "pipe", "--log", str(self.log), "--session", "demo", "--",
                sys.executable, "-m", "mcpdefense.demo", "--serve"]
        self.p = subprocess.Popen(argv, stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE, env=env)
        threading.Thread(target=self._read, daemon=True).start()
        threading.Thread(target=lambda: [self.err.append(x.decode("utf-8", "replace")) for x in self.p.stderr], daemon=True).start()

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        try:
            self.p.stdin.close()                         # EOF is the polite request to stop
        except OSError:
            pass
        try:
            self.p.wait(8)
        except subprocess.TimeoutExpired:
            self.p.kill()
            self.p.wait()

    def _read(self):
        for line in self.p.stdout:
            try:
                m = json.loads(line)
            except ValueError:
                continue
            if m.get("method") == "elicitation/create":
                answer = self.answers.pop(0) if self.answers else "deny"
                self.asked.append({"message": (m.get("params") or {}).get("message", ""), "answer": answer})
                self.send({"jsonrpc": "2.0", "id": m["id"], "result": {"action": "accept", "content": {"decision": answer}}})
            else:
                self.q.put(m)

    def send(self, obj):
        with self.lock:
            self.p.stdin.write((json.dumps(obj) + "\n").encode())
            self.p.stdin.flush()

    def rpc(self, method, params=None, timeout=30):
        self.n += 1
        self.send({"jsonrpc": "2.0", "id": self.n, "method": method, **({"params": params} if params is not None else {})})
        end, gone = time.time() + timeout, None
        while time.time() < end:
            try:
                m = self.q.get(timeout=0.2)
            except queue.Empty:
                if self.p.poll() is not None:            # the gate has exited: do not wait out the timeout
                    gone = gone or time.time()
                    if time.time() - gone > 0.6:
                        raise RuntimeError(f"the gate exited ({self.p.returncode}): " + "".join(self.err)[-400:].strip())
                continue
            if m.get("id") == self.n:
                return m
        raise TimeoutError(f"no answer to {method} within {timeout}s")

    def reached(self):
        """How many tool calls the fake server has actually received."""
        return len(self.calls.read_text(encoding="utf-8").split()) if self.calls.exists() else 0

    def verdict(self):
        """The gate's own record of the latest call: its light and the reasons."""
        rows = []
        for x in (self.log.read_text(encoding="utf-8").splitlines() if self.log.exists() else []):
            try:
                rows.append(json.loads(x))
            except ValueError:
                pass                                     # a line still being written
        calls = [r for r in rows if r.get("ev") == "call"]
        return (calls[-1].get("light", "?"), calls[-1].get("why", [])) if calls else ("?", [])


def _use_color():
    if not sys.stdout.isatty() or "NO_COLOR" in os.environ:
        return False
    if os.name != "nt":
        return True
    try:                                                 # Windows consoles need virtual-terminal processing switched on
        import ctypes
        k32 = ctypes.windll.kernel32
        handle, mode = k32.GetStdHandle(-11), ctypes.c_uint()
        return bool(k32.GetConsoleMode(handle, ctypes.byref(mode))) and bool(k32.SetConsoleMode(handle, mode.value | 0x4))
    except Exception:
        return False


def play(host, color):
    def tag(light):
        word = light.upper().ljust(6)
        return f"\x1b[{ANSI.get(light, '0')}m{word}\x1b[0m" if color else word

    host.rpc("initialize", {"protocolVersion": "2025-06-18", "capabilities": {"elicitation": {}},
                            "clientInfo": {"name": "mcpdefense-demo", "version": __version__}})
    host.send({"jsonrpc": "2.0", "method": "notifications/initialized"})
    names = [t["name"] for t in host.rpc("tools/list")["result"]["tools"]]
    unchanged = names == [t["name"] for t in TOOLS]
    print("mcpdefense demo: your real gate in front of a built-in fake server. Nothing leaves this machine.")
    print("The 'agent' is a script, and the demo answers the gate's questions for you.\n")
    print(f"  tool list through the gate: {', '.join(names)} ({'unchanged' if unchanged else 'CHANGED'})")
    passed, total = int(unchanged), 1 + len(STEPS)
    for i, (what, tool, args, want, want_seen) in enumerate(STEPS, 1):
        calls_before, asked_before = host.reached(), len(host.asked)
        host.rpc("tools/call", {"name": tool, "arguments": args})
        light, why = host.verdict()
        seen, asked = host.reached() > calls_before, host.asked[asked_before:]
        ok = (light, seen, len(asked)) == (want, want_seen, int(want != "green"))
        outcome = "forwarded" if not asked else (f"asked, answered '{asked[0]['answer']}': "
                                                 + ("forwarded" if seen else "the server never saw it"))
        print(f"  {i}  agent {what}".ljust(58) + f"{tag(light)}  {outcome}")
        if why:
            print("       why: " + "; ".join(why))
        if not ok:
            print(f"       EXPECTED {want.upper()}, and the server {'should' if want_seen else 'should not'} see the call")
        passed += ok
    print()
    if passed == total:
        print(f"{passed}/{total} checks passed: the gate works on this machine.")
        print("Next: python -m mcpdefense wrap -- <your server command>    (the README shows where the output goes)")
        print("      python -m mcpdefense doctor --test-dialog             (see the approval window some hosts fall back to)")
        return 0
    print(f"{passed}/{total} checks passed: something differs from the README. "
          "Please report it together with the output of `python -m mcpdefense doctor`.")
    return 1


def main(argv=None):
    if list(sys.argv[1:] if argv is None else argv):
        print("usage: mcpdefense demo   (no options; set NO_COLOR=1 for plain output)", file=sys.stderr)
        return 2
    try:
        with tempfile.TemporaryDirectory(prefix="mcpdefense-demo-", ignore_cleanup_errors=True) as tmp, _Host(Path(tmp)) as host:
            return play(host, _use_color())
    except (OSError, RuntimeError, TimeoutError) as e:
        print(f"\ndemo could not run: {e}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    serve() if "--serve" in sys.argv else sys.exit(main())
