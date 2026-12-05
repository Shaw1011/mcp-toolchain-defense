"""python -m mcpdefense {pipe | wrap | doctor | demo}"""
import json
import shutil
import subprocess
import sys

from . import __version__

USAGE = """mcpdefense %s
  mcpdefense pipe [options] -- <server command...>    run one MCP server behind the gate (same as mcpdefense-pipe)
  mcpdefense wrap [options] -- <server command...>    print the host-config entry that does the same
  mcpdefense doctor [--test-dialog]                   check this machine
  mcpdefense demo                                     watch the gate work on a built-in fake server (5 seconds, no host needed)"""


def wrap(a):
    if "--" not in a:
        print("usage: mcpdefense wrap [options] -- <server command...>", file=sys.stderr)
        return 2
    i = a.index("--")
    print(json.dumps({"command": sys.executable, "args": ["-m", "mcpdefense", "pipe", *a[:i], "--", *a[i + 1:]]}, indent=2))
    return 0


def doctor(a):
    bad = 0

    def row(ok, what, fix=""):
        nonlocal bad
        print(("  ok    " if ok else "  WARN  ") + what + ("" if ok or not fix else "   -> " + fix))
        bad += not ok

    row(sys.version_info >= (3, 10), f"Python {sys.version.split()[0]}", "needs 3.10 or newer")
    from .state import State, state_dir
    row(not State("doctor").degraded, f"shared state: {state_dir()}", "unusable; cross-server tracking falls back to one process")
    if sys.platform == "win32":
        from .pipe import _start_in_job
        p = subprocess.Popen([sys.executable, "-c", "import time; time.sleep(2)"], creationflags=0x4)
        try:
            row(_start_in_job(p.pid), "Windows job object (kills server trees together with the proxy)",
                "servers may outlive a force-killed proxy")
        finally:
            p.kill()
    for t in ("npx", "uvx", "node", "python", "docker"):
        p = shutil.which(t)
        print(f"  {'ok  ' if p else 'info'}    {t}: {p or 'not found (only matters if you wrap servers started with it)'}")
    if "--test-dialog" in a:
        from .approve import dialog
        r = dialog("mcpdefense test", "This is a test of the approval prompt.\n\nClick Yes to confirm you can see it.", False, 30)
        row(r is True, "approval dialog",
            "no dialog possible here (headless?): use a host with MCP elicitation, or --policy deny" if r is None
            else "you clicked No, or it timed out")
    else:
        print("  info    run `python -m mcpdefense doctor --test-dialog` to see the approval prompt once")
    print("  info    run `python -m mcpdefense demo` to watch the gate work (5 seconds, no host needed)")
    return 1 if bad else 0


def main(argv=None):
    a = list(sys.argv[1:] if argv is None else argv)
    if a[:1] == ["--version"]:
        print(f"mcp-toolchain-defense {__version__}")
        return 0
    cmd, rest = (a[0], a[1:]) if a else ("", [])
    if cmd == "pipe":
        from .pipe import main as pipe_main
        return pipe_main(rest)
    if cmd == "wrap":
        return wrap(rest)
    if cmd == "doctor":
        return doctor(rest)
    if cmd == "demo":
        from .demo import main as demo_main
        return demo_main(rest)
    print(USAGE % __version__, file=sys.stderr)
    return 2


if __name__ == "__main__":
    sys.exit(main())
