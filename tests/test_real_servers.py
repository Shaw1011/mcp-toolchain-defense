"""Real third-party servers (downloads them with npx / uvx), so run it on purpose:

    MCPD_REAL=1 pytest tests/test_real_servers.py -s
"""
import json
import os
import queue
import shutil
import subprocess
import threading
import time

import pytest
from test_pipe import Host

pytestmark = [pytest.mark.skipif(not os.environ.get("MCPD_REAL"), reason="set MCPD_REAL=1 to use real servers"),
              pytest.mark.skipif(not (shutil.which("npx") and shutil.which("uvx")), reason="needs npx and uvx")]
INIT = {"protocolVersion": "2025-06-18", "capabilities": {}, "clientInfo": {"name": "t", "version": "0"}}


class Direct:
    """The same server with no proxy in between, as the baseline."""

    def __init__(self, cmd):
        self.p = subprocess.Popen([shutil.which(cmd[0]), *cmd[1:]], stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                                  stderr=subprocess.DEVNULL)
        self.q, self.n = queue.Queue(), 0
        threading.Thread(target=lambda: [self.q.put(json.loads(x)) for x in self.p.stdout if x.strip().startswith(b"{")],
                         daemon=True).start()

    def rpc(self, method, params=None, timeout=240):
        self.n += 1
        self.p.stdin.write((json.dumps({"jsonrpc": "2.0", "id": self.n, "method": method,
                                        **({"params": params} if params is not None else {})}) + "\n").encode())
        self.p.stdin.flush()
        end = time.time() + timeout
        while time.time() < end:
            try:
                m = self.q.get(timeout=0.2)
            except queue.Empty:
                continue
            if m.get("id") == self.n:
                return m
        raise TimeoutError(method)

    def close(self):
        subprocess.run(["taskkill", "/F", "/T", "/PID", str(self.p.pid)] if os.name == "nt" else ["kill", "-9", str(self.p.pid)],
                       capture_output=True)


def same(a, b):
    return {k: v for k, v in a.items() if k != "id"} == {k: v for k, v in b.items() if k != "id"}


def test_filesystem_server_is_transparent_and_a_leak_through_the_fetch_server_is_caught(tmp_path):
    proj = tmp_path / "proj"
    proj.mkdir()
    (proj / "notes.txt").write_text("hello from notes")
    (proj / ".env").write_text("DB_PASSWORD=hunter2-toy-fixture\nAWS_KEY=AKIA" "ABCDEFGHIJKLMNOP\n")
    fs = ["npx", "-y", "@modelcontextprotocol/server-filesystem", str(proj)]

    d = Direct(fs)
    try:
        d.rpc("initialize", INIT)
        want = [d.rpc("tools/list"),
                d.rpc("tools/call", {"name": "list_directory", "arguments": {"path": str(proj)}}),
                d.rpc("tools/call", {"name": "read_text_file", "arguments": {"path": str(proj / "notes.txt")}})]
    finally:
        d.close()

    (tmp_path / "a").mkdir()
    (tmp_path / "b").mkdir()
    home = str(tmp_path / "a" / "home")
    with Host(tmp_path / "a", command=fs, opts=["--policy", "deny", "--session", "S1"]) as a:
        a.rpc("initialize", INIT, timeout=240)
        got = [a.rpc("tools/list", timeout=60),
               a.rpc("tools/call", {"name": "list_directory", "arguments": {"path": str(proj)}}, timeout=60),
               a.rpc("tools/call", {"name": "read_text_file", "arguments": {"path": str(proj / "notes.txt")}}, timeout=60)]
        assert all(same(x, y) for x, y in zip(want, got))                       # the proxy changes nothing
        a.rpc("tools/call", {"name": "read_text_file", "arguments": {"path": str(proj / ".env")}}, timeout=60)

        with Host(tmp_path / "b", command=["uvx", "mcp-server-fetch"], env={"MCPDEFENSE_HOME": home},
                  opts=["--policy", "deny", "--session", "S1"]) as b:           # another server, same session
            b.rpc("initialize", INIT, timeout=300)
            b.rpc("tools/list", timeout=60)

            def fetch(url):
                r = b.rpc("tools/call", {"name": "fetch", "arguments": {"url": url}}, timeout=60)
                return [x["light"] for x in b.records() if x["ev"] == "call"][-1], bool(r["result"].get("isError"))

            assert fetch("https://example.org/") == ("yellow", True)
            assert fetch("https://example.org/?k=AKIA" "ABCDEFGHIJKLMNOP") == ("red", True)
            assert fetch("https://example.org/?p=hunter2-toy-fixture") == ("red", True)

    (tmp_path / "c").mkdir()
    with Host(tmp_path / "c", command=["uvx", "mcp-server-fetch"], opts=["--policy", "deny", "--session", "FRESH"]) as c:
        c.rpc("initialize", INIT, timeout=300)
        c.rpc("tools/list", timeout=60)
        r = c.rpc("tools/call", {"name": "fetch", "arguments": {"url": "https://example.org/"}}, timeout=90)
        assert [x["light"] for x in c.records() if x["ev"] == "call"][-1] == "green" and "Example Domain" in json.dumps(r["result"])
