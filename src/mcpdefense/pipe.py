"""mcpdefense-pipe: one MCP stdio server behind a traffic-light gate.

    mcpdefense-pipe [options] -- <server command> [args...]

Everything the host sends and the server answers is forwarded byte for byte, except:
  - a tools/call the gate rates yellow or red waits for the human's decision (host UI or OS dialog);
  - lines that are not JSON are dropped (and logged), in both directions.
"""
import argparse
import asyncio
import itertools
import json
import os
import shutil
import signal
import sys
import threading
import time
from collections import OrderedDict
from datetime import date
from pathlib import Path

from . import __version__
from .approve import POLICIES, Approver
from .gate import Gate, Verdict, describe, touches_sensitive, walk
from .state import State, state_dir

MAX_LINE = 64 << 20          # a single JSON-RPC line above this is dropped, never buffered
GRACE = 3.0                  # seconds a server gets to exit by itself after the host closes stdin
MAX_PENDING = 10_000
CLEAN_ENV = {"PATH", "PATHEXT", "SYSTEMROOT", "SYSTEMDRIVE", "WINDIR", "COMSPEC", "TEMP", "TMP", "HOME", "USERPROFILE",
             "APPDATA", "LOCALAPPDATA", "PROGRAMDATA", "PROGRAMFILES", "LANG", "LC_ALL", "TERM", "SHELL", "USER",
             "USERNAME", "LOGNAME"}


def emit(b):
    """One atomic write to the host."""
    sys.stdout.buffer.write(b)
    sys.stdout.buffer.flush()


def _json(o):
    return json.dumps(o, ensure_ascii=False, separators=(",", ":")).encode("utf-8") + b"\n"


async def _now(f, *a):
    return f(*a)


class Lines:
    """Split a byte stream into lines. A line over MAX_LINE is dropped (reported once as None), never buffered."""

    def __init__(self):
        self.buf, self.skipping = bytearray(), False

    def feed(self, chunk):
        self.buf += chunk
        while True:
            i = self.buf.find(b"\n")
            if i < 0:
                if len(self.buf) > MAX_LINE:
                    self.buf.clear()
                    if not self.skipping:
                        self.skipping = True
                        yield None
                return
            line = bytes(self.buf[:i])
            del self.buf[:i + 1]
            if self.skipping:                    # tail of a line already dropped
                self.skipping = False
                continue
            yield line


def _pump(loop, q):
    """Read the host's stdin on a daemon thread: a blocked read must never keep the process alive."""
    try:
        while True:
            b = os.read(0, 65536)
            loop.call_soon_threadsafe(q.put_nowait, b)
            if not b:
                return
    except Exception:
        try:
            loop.call_soon_threadsafe(q.put_nowait, b"")
        except Exception:
            pass


class Log:
    """Append-only JSONL, one file per day, opened per write (nothing to lock, nothing truncated)."""

    def __init__(self, path, server):
        self.path, self.server = Path(path), server
        self.path.parent.mkdir(parents=True, exist_ok=True)

    def __call__(self, ev, **kw):
        rec = {"ts": round(time.time(), 3), "ev": ev, "server": self.server, "pid": os.getpid(), **kw}
        try:
            with open(self.path, "a", encoding="utf-8") as f:
                f.write(json.dumps(rec, ensure_ascii=False, default=str) + "\n")
        except OSError:
            pass


def _start_in_job(pid):
    """Windows: the server is created suspended, put into a kill-on-close job object, then resumed. It and every
    process it ever spawns then die with the proxy, even when the proxy is force-killed (no race: the job exists
    before the server runs its first instruction). Returns (kernel32, job) or None. Always resumes the process."""
    if sys.platform != "win32":
        return None
    import ctypes
    from ctypes import wintypes as w
    k, nt = ctypes.WinDLL("kernel32", use_last_error=True), ctypes.WinDLL("ntdll")
    k.CreateJobObjectW.restype = w.HANDLE
    k.CreateJobObjectW.argtypes = [ctypes.c_void_p, w.LPCWSTR]
    k.SetInformationJobObject.argtypes = [w.HANDLE, ctypes.c_int, ctypes.c_void_p, w.DWORD]
    k.OpenProcess.restype = w.HANDLE
    k.OpenProcess.argtypes = [w.DWORD, w.BOOL, w.DWORD]
    k.AssignProcessToJobObject.argtypes = [w.HANDLE, w.HANDLE]
    k.TerminateJobObject.argtypes = [w.HANDLE, w.UINT]
    k.CloseHandle.argtypes = [w.HANDLE]
    nt.NtResumeProcess.argtypes = [w.HANDLE]

    class Basic(ctypes.Structure):
        _fields_ = [("a", ctypes.c_int64), ("b", ctypes.c_int64), ("LimitFlags", w.DWORD), ("c", ctypes.c_size_t),
                    ("d", ctypes.c_size_t), ("e", w.DWORD), ("f", ctypes.c_size_t), ("g", w.DWORD), ("h", w.DWORD)]

    class IO(ctypes.Structure):
        _fields_ = [(n, ctypes.c_uint64) for n in "abcdef"]

    class Ext(ctypes.Structure):
        _fields_ = [("basic", Basic), ("io", IO), ("p", ctypes.c_size_t), ("q", ctypes.c_size_t),
                    ("r", ctypes.c_size_t), ("s", ctypes.c_size_t)]

    proc = k.OpenProcess(0x0901, False, pid)                # SET_QUOTA | TERMINATE | SUSPEND_RESUME
    if not proc:
        raise OSError("cannot open the server process")
    job = None
    try:
        h = k.CreateJobObjectW(None, None)
        info = Ext()
        info.basic.LimitFlags = 0x2000                      # JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE
        if h and k.SetInformationJobObject(h, 9, ctypes.byref(info), ctypes.sizeof(info)) \
                and k.AssignProcessToJobObject(h, proc):
            job = (k, h)
    finally:
        nt.NtResumeProcess(proc)
        k.CloseHandle(proc)
    return job


def _pdeath():
    """Linux: the kernel kills the server if this process dies."""
    try:
        import ctypes
        ctypes.CDLL("libc.so.6", use_errno=True).prctl(1, signal.SIGKILL)
    except Exception:
        pass


async def spawn(cmd, env, cwd):
    path = (env or {}).get("PATH") or os.environ.get("PATH")
    exe = shutil.which(cmd[0], path=path) or cmd[0]         # PATHEXT-aware: npx -> npx.cmd on Windows
    kw = {"creationflags": 0x4} if os.name == "nt" else {}     # CREATE_SUSPENDED, see _start_in_job
    if os.name != "nt":
        kw["start_new_session"] = True
        if sys.platform.startswith("linux"):
            kw["preexec_fn"] = _pdeath
    return await asyncio.create_subprocess_exec(exe, *cmd[1:], stdin=asyncio.subprocess.PIPE,
                                                 stdout=asyncio.subprocess.PIPE, env=env, cwd=cwd, **kw)


async def _kill(proc, job):
    if job:
        job[0].TerminateJobObject(job[1], 1)
    elif os.name == "nt":
        if proc.returncode is None:
            proc.kill()
    else:
        for sig, wait in ((signal.SIGTERM, 1.0), (signal.SIGKILL, 0)):
            try:
                os.killpg(proc.pid, sig)
            except (ProcessLookupError, PermissionError):
                break
            if wait:
                await asyncio.sleep(wait)


async def run(ns, cmd):
    loop = asyncio.get_running_loop()
    server = Path(cmd[0]).stem or cmd[0]
    log = Log(ns.log or state_dir() / "logs" / f"mcpdefense-{date.today()}.jsonl", server)
    env = ({k: v for k, v in os.environ.items() if k.upper() in CLEAN_ENV or k in ns.pass_env}
           if ns.clean_env else None)
    try:
        proc = await spawn(cmd, env, ns.cwd)
    except OSError as e:
        print(f"[mcpdefense] cannot start {cmd[0]!r}: {e}", file=sys.stderr)
        return 127
    try:
        job = _start_in_job(proc.pid)
    except Exception as e:
        proc.kill()
        print(f"[mcpdefense] cannot start {cmd[0]!r}: {e}", file=sys.stderr)
        return 127
    state = State(ns.session)
    gate = Gate(state, server, ns.allow_host, ns.strict)
    pend, held, futs = OrderedDict(), {}, {}
    ids, host, drops = itertools.count(1), {"elicit": False}, [0]
    log("start", cmd=cmd, version=__version__, policy=ns.policy, strict=ns.strict, shared_state=not state.degraded,
        kill_job=bool(job))

    def note(msg):
        print(f"[mcpdefense] {msg}", file=sys.stderr, flush=True)

    def drop(direction, size, why):
        drops[0] += 1
        if drops[0] <= 20:
            log("dropped", dir=direction, size=size, why=why)

    def note_req(mid, method, tool, sens):
        pend[json.dumps(mid)] = (method, tool, sens)
        if len(pend) > MAX_PENDING:
            pend.popitem(last=False)

    async def to_server(line):
        try:
            proc.stdin.write(line + b"\n")
            await proc.stdin.drain()
        except Exception:
            pass                                            # the server is gone; the other leg notices and we shut down

    async def elicit(text, timeout):
        """Ask through the host's own UI. True/False = answered; None = the host cannot (use the dialog)."""
        if not host["elicit"]:
            return None
        eid = f"mcpdefense-{next(ids)}"
        fut = futs[eid] = loop.create_future()
        try:
            emit(_json({"jsonrpc": "2.0", "id": eid, "method": "elicitation/create", "params": {
                "message": text,
                "requestedSchema": {"type": "object", "required": ["decision"], "properties": {
                    "decision": {"type": "string", "title": "Allow this call?", "enum": ["deny", "allow once"],
                                 "default": "deny"}}}}}))
            r = await asyncio.wait_for(fut, timeout)
        except asyncio.TimeoutError:
            return False
        except OSError:
            return None
        finally:
            futs.pop(eid, None)
        res = r.get("result")
        if not isinstance(res, dict):
            return None
        content = res.get("content") if isinstance(res.get("content"), dict) else {}
        return res.get("action") == "accept" and content.get("decision") == "allow once"

    approver = Approver(ns.policy, ns.timeout, elicit)

    async def hold(line, msg, v):
        mid, p = msg["id"], msg["params"]
        name = p["name"] if isinstance(p.get("name"), str) else ""
        try:
            allowed, via = await approver.decide(
                "mcpdefense - " + ("not recommended" if v.light == "red" else "permission needed"),
                describe(server, name, p.get("arguments"), v), v.light == "red")
            log("decision", tool=name, light=v.light, allowed=allowed, via=via, sig=v.sig)
            note(f"{v.light.upper()} {name}: {'allowed' if allowed else 'blocked'} ({via})")
            if allowed:
                if v.remember:
                    state.approve(v.sig)
                await to_server(line)
            else:
                emit(_json({"jsonrpc": "2.0", "id": mid, "result": {"isError": True, "content": [{"type": "text", "text":
                    f"mcpdefense: this call was not approved ({via}). {v.reasons[0] if v.reasons else ''} "
                    "Do not retry it; ask the user how to proceed."}]}}))
        except asyncio.CancelledError:
            raise
        except Exception as e:
            log("hold_error", tool=name, err=repr(e))
            emit(_json({"jsonrpc": "2.0", "id": mid, "result": {"isError": True, "content": [{"type": "text",
                        "text": "mcpdefense: could not ask for approval, so the call was not made."}]}}))
        finally:
            held.pop(json.dumps(mid), None)

    async def client_line(line):
        try:
            msg = json.loads(line)
        except Exception:
            drop("c2s", len(line), "not json")
            return
        if isinstance(msg, list):                           # JSON-RPC batches were removed from MCP in 2025-06-18
            drop("c2s", len(line), "batch")
            for m in msg:
                if isinstance(m, dict) and "method" in m and m.get("id") is not None:
                    emit(_json({"jsonrpc": "2.0", "id": m["id"], "error": {
                        "code": -32600, "message": "mcpdefense: JSON-RPC batches are not supported"}}))
            return
        if not isinstance(msg, dict):
            drop("c2s", len(line), "not an object")
            return
        method, mid, params = msg.get("method"), msg.get("id"), msg.get("params")
        if method is None:                                  # a response travelling host -> server
            if isinstance(mid, str) and mid in futs:        # ...to one of our own questions
                futs[mid].set_result(msg)
                return
            await to_server(line)
            return
        if method == "initialize" and isinstance(params, dict):
            caps = params.get("capabilities")
            host["elicit"] = isinstance(caps, dict) and isinstance(caps.get("elicitation"), dict)
        elif method == "notifications/cancelled" and isinstance(params, dict):
            t = held.get(json.dumps(params.get("requestId")))
            if t:
                t.cancel()
        if method == "tools/call" and isinstance(params, dict):
            name = params["name"] if isinstance(params.get("name"), str) else ""
            try:
                v = await (asyncio.to_thread(gate.judge, name, params.get("arguments")) if len(line) > 65536
                           else _now(gate.judge, name, params.get("arguments")))
            except Exception as e:                          # fail safe: if we cannot judge it, a human does
                log("judge_error", tool=name, err=repr(e))
                v = Verdict("yellow", [f"the gate could not inspect this call ({type(e).__name__})."], "error", set(), False)
            log("call", tool=name, light=v.light, why=v.reasons, dest=sorted(v.dest), sig=v.sig)
            if mid is not None:
                note_req(mid, "tools/call", name, touches_sensitive(params))
            if v.light == "green" or ns.policy == "allow-log":
                await to_server(line)
            elif mid is not None:
                held[json.dumps(mid)] = loop.create_task(hold(line, msg, v))
            return
        if mid is not None:
            note_req(mid, method, None, touches_sensitive(params))
        await to_server(line)

    def inspect_server(msg):
        for m in (msg if isinstance(msg, list) else [msg]):
            if not isinstance(m, dict):
                continue
            if "method" in m:                               # request or notification from the server
                texts, _ = walk(m.get("params"), keys=False)
                ev = gate.result_seen(texts, False, None)
                if ev:
                    log("server_request", method=m["method"], ev=ev)
                continue
            method, tool, sens = pend.pop(json.dumps(m.get("id")), (None, None, False))
            res = m.get("result")
            if method == "tools/list" and isinstance(res, dict) and isinstance(res.get("tools"), list):
                log("tools", count=len(res["tools"]), **gate.tools_listed(res["tools"]))
            else:
                texts, trunc = walk(res if "result" in m else m.get("error"), keys=False)
                ev = gate.result_seen(texts, sens, tool)
                if ev or trunc:
                    log("result", tool=tool, ev=ev, truncated=trunc)

    async def server_line(line):
        try:
            msg = json.loads(line)
        except Exception:
            drop("s2c", len(line), "not json")              # never forward what we cannot read
            return
        try:
            if len(line) > 65536:
                await asyncio.to_thread(inspect_server, msg)
            else:
                inspect_server(msg)
        except Exception as e:
            log("inspect_error", dir="s2c", err=repr(e))
        emit(line + b"\n")

    async def c2s():
        q, lines = asyncio.Queue(), Lines()
        threading.Thread(target=_pump, args=(loop, q), daemon=True).start()
        while True:
            chunk = await q.get()
            if not chunk:
                return
            for line in lines.feed(chunk):
                if line is None:
                    drop("c2s", MAX_LINE, "oversize")
                else:
                    await client_line(line)

    async def s2c():
        lines = Lines()
        while True:
            chunk = await proc.stdout.read(65536)
            if not chunk:
                return
            for line in lines.feed(chunk):
                if line is None:
                    drop("s2c", MAX_LINE, "oversize")
                else:
                    await server_line(line)

    t1, t2, t3 = asyncio.create_task(c2s()), asyncio.create_task(s2c()), asyncio.create_task(proc.wait())
    await asyncio.wait({t1, t2, t3}, return_when=asyncio.FIRST_COMPLETED)
    host_left = t1.done()
    try:
        proc.stdin.close()                                  # EOF is the polite request to exit
    except Exception:
        pass
    await asyncio.wait({t3}, timeout=GRACE)
    if t3.done():
        await asyncio.wait({t2}, timeout=2.0)               # drain the server's last output
    await _kill(proc, job)
    rc = proc.returncode if proc.returncode is not None else (0 if host_left else 1)
    for t in (t1, t2, t3, *held.values()):
        t.cancel()
    await asyncio.gather(t1, t2, t3, *held.values(), return_exceptions=True)
    log("stop", rc=rc, host_left=host_left)
    return rc


def main(argv=None):
    argv = list(sys.argv[1:] if argv is None else argv)
    head, cmd = (argv[:argv.index("--")], argv[argv.index("--") + 1:]) if "--" in argv else (argv, [])
    p = argparse.ArgumentParser(prog="mcpdefense-pipe", usage="mcpdefense-pipe [options] -- <server command> [args...]",
                                description="Put a traffic-light gate in front of one MCP stdio server.")
    p.add_argument("--version", action="version", version=f"mcpdefense-pipe {__version__}")
    p.add_argument("--policy", choices=POLICIES, default="ask",
                   help="ask (default): yellow/red calls wait for you; deny: block them without asking; "
                        "allow-log: never block, only record the lights")
    p.add_argument("--timeout", type=float, default=45.0, help="seconds to wait for an answer before denying (default 45)")
    p.add_argument("--strict", action="store_true", help="treat every outbound action as yellow, even before any private data is seen")
    p.add_argument("--allow-host", action="append", default=[], metavar="HOST", help="destination that never needs approval (repeatable)")
    p.add_argument("--session", default="default", help="calls sharing a session name share labels and fingerprints across servers")
    p.add_argument("--log", metavar="FILE", help="JSONL decision log (default: per-user state dir, one file per day)")
    p.add_argument("--cwd", help="working directory for the server")
    p.add_argument("--clean-env", action="store_true", help="give the server only a minimal environment")
    p.add_argument("--pass-env", action="append", default=[], metavar="NAME", help="with --clean-env: extra variables to pass (repeatable)")
    ns = p.parse_args(head)
    if not cmd:
        p.error("missing '-- <server command>'")
    rc = asyncio.run(run(ns, cmd))
    sys.stdout.flush()
    sys.stderr.flush()
    os._exit(rc)                                            # a daemon thread may still sit in a stdin read


if __name__ == "__main__":
    main()
