"""Ask the human. Order: the host's own UI (MCP elicitation) -> an OS dialog -> nobody (deny).
The question never passes through the model, so injected text cannot approve its own action."""
import asyncio
import os
import shutil
import subprocess
import sys

POLICIES = ("ask", "allow-log", "deny")


class Approver:
    def __init__(self, policy="ask", timeout=45.0, elicit=None):
        self.policy, self.timeout, self.elicit = policy, timeout, elicit

    async def decide(self, title, body, red):
        """-> (allowed, channel). Nobody to ask means no."""
        if self.policy == "allow-log":
            return True, "policy"
        if self.policy == "deny":
            return False, "policy"
        if self.elicit:
            r = await self.elicit(f"{title}\n\n{body}", self.timeout)
            if r is not None:
                return r, "elicitation"
        r = await asyncio.to_thread(dialog, title, body, red, self.timeout)
        return (bool(r), "dialog") if r is not None else (False, "no-channel")


def dialog(title, body, red, timeout):
    """Blocking yes/no box, default answer Deny. True / False, or None if this machine cannot show one."""
    try:
        if sys.platform == "win32":
            import ctypes
            user32 = ctypes.windll.user32
            flags = 0x4 | (0x10 if red else 0x30) | 0x100 | 0x40000 | 0x10000   # YESNO, icon, default=No, topmost, foreground
            fn = getattr(user32, "MessageBoxTimeoutW", None)
            r = fn(0, body, title, flags, 0, int(timeout * 1000)) if fn else user32.MessageBoxW(0, body, title, flags)
            return (r == 6) if r in (6, 7, 32000) else None
        if sys.platform == "darwin" and shutil.which("osascript"):
            text = body.replace("\\", "/").replace('"', "'")
            r = subprocess.run(["osascript", "-e",
                                f'display dialog "{text}" with title "{title}" buttons {{"Deny","Allow"}} '
                                f'default button "Deny" with icon caution giving up after {int(timeout)}'],
                               capture_output=True, text=True, timeout=timeout + 10)
            return "button returned:Allow" in r.stdout
        if os.environ.get("DISPLAY") or os.environ.get("WAYLAND_DISPLAY"):
            if shutil.which("zenity"):
                return subprocess.run(["zenity", "--question", "--title", title, "--text", body, "--ok-label=Allow",
                                       "--cancel-label=Deny", f"--timeout={int(timeout)}", "--width=520"],
                                      timeout=timeout + 10).returncode == 0
            if shutil.which("kdialog"):
                return subprocess.run(["kdialog", "--title", title, "--yesno", body], timeout=timeout + 10).returncode == 0
    except Exception:
        return None
    return None
