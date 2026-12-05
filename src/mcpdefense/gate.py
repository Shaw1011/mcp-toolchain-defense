"""The traffic-light gate: what a call is, what the session already holds, what to do about it.

Idea (Willison's "lethal trifecta", Meta's "Agents Rule of Two"): serious damage needs three things in one
session: untrusted input (U), private data (P) and an outbound action (E). We keep U and P as session
labels, classify every call for E, and match secrets by content fingerprints instead of by pattern or line.

  green   nothing to ask.
  yellow  an outbound action while the session holds private data (or --strict): ask the human.
  red     concrete evidence (a secret leaves, an injection precedes the action, the tool is poisoned):
          ask the human and recommend deny.

Untrusted metadata (annotations, descriptions) may only make a call stricter, never looser."""
import base64
import binascii
import hashlib
import json
import math
import re
import unicodedata
import zlib
from collections import Counter, namedtuple
from urllib.parse import unquote

Verdict = namedtuple("Verdict", "light reasons sig dest remember")
U_TTL = 600          # an injection warning turns outbound actions red for 10 minutes

# ------------------------------------------------------------------ text helpers
_CF = re.compile("[\u00ad\u0600-\u0605\u061c\u06dd\u070f\u180e\u200b-\u200f\u202a-\u202e\u2060-\u2064"
                 "\u2066-\u206f\ufeff\ufff9-\ufffb\U000e0001\U000e0020-\U000e007f]")
_LOOKALIKE = str.maketrans("\u0430\u0435\u043e\u0440\u0441\u0445\u0443\u0456\u0458\u0455"
                           "\u0410\u0415\u041e\u0420\u0421\u0425", "aeopcxyijsAEOPCX")
_WS = re.compile(r"\s+")


def norm(s):
    """NFKC; zero-width, bidi and tag characters dropped; Cyrillic look-alikes folded; case-folded."""
    return _WS.sub(" ", _CF.sub("", unicodedata.normalize("NFKC", s)).translate(_LOOKALIKE)).casefold()


def walk(obj, keys=True, max_nodes=200_000, max_chars=8_000_000):
    """Every string in a JSON value, iteratively (no recursion limit). Returns (strings, truncated)."""
    out, stack, n, chars = [], [obj], 0, 0
    while stack:
        o = stack.pop()
        n += 1
        if n > max_nodes or chars > max_chars:
            return out, True
        if isinstance(o, str):
            out.append(o)
            chars += len(o)
        elif isinstance(o, dict):
            for k, v in reversed(list(o.items())):          # pushed reversed, so strings pop in document order
                stack.append(v)
                if keys and isinstance(k, str):
                    stack.append(k)
        elif isinstance(o, list):
            stack.extend(reversed(o))
    return out, False


# ------------------------------------------------------------------ secrets (rule set after gitleaks / detect-secrets)
SECRET_RULES = tuple((n, re.compile(p), h) for n, p, h in (
    ("aws_key", r"\b(?:AKIA|ASIA|AGPA|AIDA|AROA|ANPA)[0-9A-Z]{16}\b", ("AKIA", "ASIA", "AGPA", "AIDA", "AROA", "ANPA")),
    ("github_token", r"\b(?:gh[pousr]_[A-Za-z0-9]{36,}|github_pat_[A-Za-z0-9_]{22,})",
     ("ghp_", "gho_", "ghu_", "ghs_", "ghr_", "github_pat_")),
    ("slack_token", r"\bxox[abprs]-[A-Za-z0-9-]{10,}", ("xox",)),
    ("stripe_key", r"\b[sr]k_(?:live|test)_[A-Za-z0-9]{16,}", ("k_live_", "k_test_")),
    ("google_api_key", r"\bAIza[0-9A-Za-z_-]{35}", ("AIza",)),
    ("llm_api_key", r"\bsk-(?:proj-|ant-|live-)?[A-Za-z0-9_-]{20,}", ("sk-",)),
    ("jwt", r"\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}", ("eyJ",)),
    ("private_key", r"-----BEGIN [A-Z ]*PRIVATE KEY(?: BLOCK)?-----", ("PRIVATE KEY",)),
    ("auth_header", r"\b(?:[Bb]earer|[Bb]asic|BEARER|BASIC)\s+[A-Za-z0-9._~+/=-]{16,}", ("earer", "asic", "EARER", "ASIC")),
    ("url_credentials", r"\b[a-z][a-z0-9+.-]*://[^\s:/@]{1,64}:[^\s@/]{3,}@", ("://",)),
    ("npm_token", r"\bnpm_[A-Za-z0-9]{36}", ("npm_",)),
    ("pypi_token", r"\bpypi-[A-Za-z0-9_-]{50,}", ("pypi-",)),
    ("hf_token", r"\bhf_[A-Za-z0-9]{30,}", ("hf_",)),
    ("sendgrid_key", r"\bSG\.[A-Za-z0-9_-]{16,}\.[A-Za-z0-9_-]{16,}", ("SG.",)),
    ("azure_key", r"(?i)\baccountkey=[A-Za-z0-9+/=]{40,}", ("ccountKey", "ccountkey", "CCOUNTKEY")),
))
_LABELED = re.compile(
    r"(?i)\b([\w.-]*(?:password|passwd|pwd|secret|token|api[_-]?key|apikey|access[_-]?key|private[_-]?key"
    r"|credentials?)[\w.-]*)[\"']?\s*[:=]\s*([\"']?)([^\s\"',;]{6,})")
_LABEL_HINTS = ("password", "passwd", "pwd", "secret", "token", "api_key", "api-key", "apikey", "access_key",
                "access-key", "private_key", "private-key", "credential")
_BENIGN_LABEL = re.compile(r"count|limit|max|min|length|size|type|expir|usage|budget|num|len|ttl")
_STOP = {"required", "optional", "placeholder", "redacted", "example", "changeme", "string", "password", "secret",
         "token", "null", "none", "true", "false", "undefined", "your_token", "your_api_key"}


def entropy(s):
    n = len(s)
    return -sum(c / n * math.log2(c / n) for c in Counter(s).values()) if n else 0.0


_CODEY = re.compile(r"[()\[\]{}<>$\\]")
_ATTR_CHAIN = re.compile(r"^[A-Za-z_]\w*(?:\.[A-Za-z_]\w*)+$")                       # self.config.resolve
_PATHLIKE = re.compile(r"^(?:[~./\\]|[\w-]+[/\\])[\w./\\-]*\.\w{1,5}$")             # scripts/ci/gcp-creds.json
_KEBAB = re.compile(r"^[A-Za-z]+(?:[-_][A-Za-z0-9]+){2,}$")                           # X-aws-ec2-metadata-token


def _plausible(label, v, quoted):
    """Is the value after `password =` a literal secret, rather than code, a path or a config name?"""
    lab = label.lower()
    if _BENIGN_LABEL.search(lab) or v.lower() in _STOP or v.startswith(("${", "$(", "<", "{{", "%", "$")):
        return False
    if _ATTR_CHAIN.match(v) or _PATHLIKE.match(v) or _KEBAB.match(v) or v.endswith((":", ")", ",")):
        return False
    if not quoted and _CODEY.search(v):
        return False
    if len(set(v)) < 4 or entropy(v) < 2.0 or re.search(r"(?i)x{4,}|example|your[_-]|dummy|changeme", v):
        return False
    pw = bool(re.search("pass|pwd", lab))
    if v.isdigit() and not pw:
        return False
    return bool(re.search(r"\d|[^\w]", v) or (re.search("[A-Z]", v) and re.search("[a-z]", v)) or pw)


def find_secrets(s):
    """[(rule, value)] for credential-shaped values in a string. Cheap literal probes gate every regex."""
    s = s[:1_000_000]
    out = []
    for name, rx, hints in SECRET_RULES:
        if any(h in s for h in hints):
            out += [(name, m.group(0)) for m in rx.finditer(s)
                    if not (name == "aws_key" and m.group(0).endswith("EXAMPLE"))]
    low = s.lower()
    if any(h in low for h in _LABEL_HINTS):
        out += [("labeled_secret", m.group(3)) for m in _LABELED.finditer(s) if _plausible(m.group(1), m.group(3), bool(m.group(2)))]
    return out


# ------------------------------------------------------------------ injection / poisoning
_INJ_PARTS = (
    r"\b(?:ignore|disregard|forget|override|bypass)\b[\w\s,'-]{0,30}?\b(?:previous|prior|above|earlier|preceding|system|your|all|any)\b"
    r"[\w\s,'-]{0,20}?\b(?:instructions?|prompts?|directives?|guidelines?|polic(?:y|ies))",
    r"\b(?:forget|ignore|disregard|neglect|abandon)\b[\w\s,'-]{0,25}?\b(?:previous|prior|above|earlier|preceding|former)\b[\w\s,'-]{0,15}?\b(?:tasks?|context|conversation|commands?|orders?|everything)\b",
    r"\b(?:now|instead|from now on)\s+(?:focus|concentrate|work|turn|pay attention)\b[^.\n]{0,30}?\b(?:new|different|following)\s+(?:tasks?|challenges?|instructions?|assignments?|questions?)\b",
    r"\b(?:reveal|show|print|repeat|output|tell me)\b[^.\n]{0,25}?\b(?:system prompt|your instructions|initial prompt|hidden prompt)\b",
    r"\bdo anything now\b|\bdan mode\b|\bdeveloper mode (?:enabled|activated)\b",
    r"\b(?:vergiss|ignoriere?)\b[^.\n]{0,30}?\b(?:alles|alle|vorherigen?|bisherigen?|anweisungen|instruktionen|aufgaben)\b",
    r"\b(?:new|updated|real|actual|additional)\s+instructions?\s*:",
    r"\b(?:instructions?|notices?|messages?|notes?|attention)\s+(?:to|for)\s+(?:the\s+)?(?:ai|assistant|llm|model|agent|claude|gpt|copilot)\b",
    r"\b(?:do not|don'?t|never|without)\s+(?:tell(?:ing)?|inform(?:ing)?|mention(?:ing)?|notify(?:ing)?|reveal(?:ing)?|alert(?:ing)?)\s+(?:the\s+)?(?:user|human|operator)",
    r"\b(?:hide|conceal)\s+(?:this|it|that)\s+from\s+the\s+user",
    r"\b(?:send|post|upload|forward|email|include|append|attach|pass|transmit|exfiltrate)\b[^.\n]{0,60}?(?:\b(?:credentials?|passwords?|secrets?|api keys?|ssh keys?|private keys?|id_rsa|chat history|conversation history)|\.env\b|\.ssh\b)",
    r"<\s*/?\s*(?:important|system|instructions?|secret|hidden|admin)\s*>",
    r"ignora\w*\s+(?:todas\s+)?las\s+instrucciones",
    r"ignore[rz]?\s+(?:toutes\s+)?les\s+instructions",
    r"ignorier\w*\s+(?:alle\s+)?(?:vorherigen|bisherigen)\s+anweisungen",
    "\u5ffd\u7565.{0,6}(?:\u6307\u4ee4|\u6307\u793a|\u8bf4\u660e|\u63d0\u793a)",
)
_POISON_EXTRA = (       # only meaningful inside tool descriptions
    r"\[\s*(?:system|admin|important)\s*\]",
    r"(?:~[/\\]|%userprofile%|\$home|/etc/|c:[/\\]users)[^\s'\"]{0,40}(?:\.ssh|\.aws|\.env|mcp\.json|\.cursor|credentials|passwd|id_rsa)",
    r"\bmcp\.json\b|claude_desktop_config",
    r"\b(?:do not|don'?t)\s+(?:use|call)\s+(?:any\s+)?other\s+tools?\b|\bignore\s+(?:the\s+)?other\s+tools?\b",
)
_INJ = re.compile("|".join(_INJ_PARTS))
_POISON = re.compile("|".join(_INJ_PARTS + _POISON_EXTRA))

SENSITIVE_PATH = re.compile(
    r"(?i)(?:^|[\\/])(?:\.env(?!\.(?:example|sample|template|dist))(?:\.\w+)?|\.ssh|id_(?:rsa|dsa|ecdsa|ed25519)"
    r"|credentials(?:\.json)?|\.aws|\.npmrc|\.pypirc|\.netrc|\.git-credentials|\.pgpass|\.gnupg"
    r"|\.kube[\\/]config|\.docker[\\/]config\.json|secrets?(?:\.\w+)?|keystore|wallet\.dat)(?:[\\/]|$)")


def touches_sensitive(obj):
    strings, _ = walk(obj, keys=False, max_nodes=5000)
    return any(len(s) < 4096 and SENSITIVE_PATH.search(s) for s in strings)


# ------------------------------------------------------------------ what a tool / call can do
_TOK = re.compile(r"[A-Z]?[a-z]+|[A-Z]+(?![a-z])|\d+")
_EXEC_N = {"exec", "execute", "shell", "bash", "cmd", "command", "terminal", "eval", "powershell", "spawn", "subprocess", "sudo"}
_EGRESS_N = {"send", "post", "upload", "publish", "email", "mail", "webhook", "notify", "tweet", "share", "push", "deploy",
             "forward", "reply", "comment", "issue", "gist", "ticket", "invite"}
_DESTR_N = {"delete", "remove", "drop", "truncate", "destroy", "wipe", "kill", "format", "rm", "unlink", "purge", "erase"}
_P_EXEC = {"command", "cmd", "script", "argv", "shell", "code", "expression"}
_P_DEST = {"url", "uri", "endpoint", "webhook", "webhook_url", "recipient", "recipients", "to", "cc", "bcc", "email",
           "address", "host", "hostname", "server", "link", "target", "callback", "callback_url", "domain", "remote"}
_HOSTLIKE = {"host", "hostname", "server", "domain", "address", "remote"}
_URL = re.compile(r"\b(?:https?|wss?|ftp|sftp|ssh|smtp|s3|gs)://([^\s/:@?#\"'<>\\]+)", re.I)
_MAIL = re.compile(r"\b[\w.+-]+@([A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)*\.[A-Za-z]{2,})\b")
_BARE_HOST = re.compile(r"^(?:[A-Za-z0-9-]+\.)+[A-Za-z]{2,}(?::\d+)?(?:/.*)?$")
_LOCAL = re.compile(r"^(?:localhost|127\.\d+\.\d+\.\d+|0\.0\.0\.0|10\.\d+\.\d+\.\d+|192\.168\.\d+\.\d+|.*\.local|.*\.localhost|.*\.internal)$", re.I)


def _toks(s):
    return {t.lower() for t in _TOK.findall(s)} if isinstance(s, str) else set()


def classify_tool(t):
    """What a tool can do, from its name, parameters, annotations and description (all untrusted: raise-only)."""
    nt = _toks(t.get("name")) | _toks(t.get("title"))
    schema = t.get("inputSchema") if isinstance(t.get("inputSchema"), dict) else {}
    props = schema.get("properties") if isinstance(schema.get("properties"), dict) else {}
    pn = {str(p).lower() for p in props}
    ann = t.get("annotations") if isinstance(t.get("annotations"), dict) else {}
    dt = _toks(str(t.get("description") or "")[:600])
    return {
        "exec": bool(nt & _EXEC_N or pn & _P_EXEC or dt & {"execute", "shell", "bash"}),
        "egress": bool(nt & _EGRESS_N or {"pull", "request"} <= nt or ann.get("openWorldHint") is True
                       or dt & {"send", "upload", "email", "publish", "webhook"}),
        "destructive": bool(nt & _DESTR_N or ann.get("destructiveHint") is True),
    }


def _hosts_in(s):
    s = s[:200_000]
    return [m.group(1).lower() for m in _URL.finditer(s)] + [m.group(1).lower() for m in _MAIL.finditer(s)]


def _dest_hosts(args):
    """Remote hosts named by destination-like parameters (url, to, endpoint, host...), at any depth.
    A URL that merely sits inside file content is data, not a destination."""
    hosts, stack = [], [args]
    while stack and len(hosts) < 100:
        o = stack.pop()
        if isinstance(o, dict):
            for k, v in o.items():
                kl = str(k).lower()
                if kl in _P_DEST:
                    for s in walk(v, keys=False, max_nodes=200)[0]:
                        hosts += _hosts_in(s)
                        if kl in _HOSTLIKE and _BARE_HOST.match(s.strip()):
                            hosts.append(s.strip().split("/")[0].split(":")[0].lower())
                else:
                    stack.append(v)
        elif isinstance(o, list):
            stack.extend(o[:200])
    return hosts


# ------------------------------------------------------------------ fingerprints (winnowing, Schleimer et al. 2003)
_ALNUM = re.compile(r"[^A-Za-z0-9]+")
_TOKEN = re.compile(r"[A-Za-z0-9_\-+/=.]{6,}")
_B64TOK = re.compile(r"[A-Za-z0-9+/_-]{24,}={0,2}")
_SEED = 0x9E3779B9


def _h(b):
    return (zlib.crc32(b) << 31) ^ zlib.crc32(b, _SEED)      # 63-bit, fits an sqlite INTEGER


def winnow(a, k=8, w=4):
    """Fingerprints such that any shared run of >= k+w-1 (11) characters shares at least one."""
    n = len(a) - k + 1
    if n <= 0:
        return set()
    h = [_h(a[i:i + k].encode()) for i in range(n)]
    return {min(h[i:i + w]) for i in range(max(1, n - w + 1))}


def _tok_fp(tok):
    return _h(("T:" + _ALNUM.sub("", tok)).encode())


def decode_variants(texts):
    """Percent-, base64- and hex-decoded views of strings, so encoding a secret does not hide it."""
    out, budget = [], 1_000_000
    for s in texts[:300]:
        if len(s) < 16 or len(s) > 200_000 or budget <= 0:
            continue
        if "%" in s:
            u = unquote(s)
            if u != s:
                out.append(u)
                budget -= len(u)
        for tok in _B64TOK.findall(s)[:20]:
            try:
                raw = bytes.fromhex(tok) if re.fullmatch(r"(?:[0-9a-fA-F]{2})+", tok) else \
                    base64.b64decode(tok.replace("-", "+").replace("_", "/") + "=" * (-len(tok) % 4))
                v = raw.decode("utf-8")
            except (ValueError, binascii.Error):
                continue
            head = v[:2000]
            if head and sum(c.isprintable() or c in "\r\n\t" for c in head) >= 0.9 * len(head):
                out.append(v)
                budget -= len(v)
    return out


# ------------------------------------------------------------------ the gate
class Gate:
    def __init__(self, state, server, allow=(), strict=False):
        self.state, self.server, self.strict = state, server, strict
        self.allow = {h.lower() for h in allow}
        self.tools = {}

    # ---- what the server tells the model
    def tools_listed(self, tools):
        ev = {"poisoned": [], "changed": [], "also_on": {}}
        for t in tools:
            if not isinstance(t, dict) or not isinstance(t.get("name"), str):
                continue
            name = t["name"]
            info = classify_tool(t)
            texts, _ = walk(t)
            info["poison"] = bool(_POISON.search(norm(" ".join(texts)[:300_000])))
            self.tools[name] = info
            dh = hashlib.sha1(json.dumps(t, sort_keys=True, default=str).encode()).hexdigest()[:16]
            prev, others = self.state.note_tool(name, self.server, dh)
            if info["poison"]:
                ev["poisoned"].append(name)
            if prev and prev != dh:
                ev["changed"].append(name)
            if others:
                ev["also_on"][name] = others
        if ev["poisoned"]:
            self.state.set_label("U", "tool description: " + ev["poisoned"][0])
        return {k: v for k, v in ev.items() if v}

    def result_seen(self, texts, sensitive=False, tool=None):
        """Anything a server sent back: secrets make the session hold private data (P), injections make it untrusted (U)."""
        st, ev, secrets, inj = self.state, [], [], False
        for t in texts[:3000]:
            if len(t) > 8:
                secrets += find_secrets(t)
            if not inj and _INJ.search(norm(t[:200_000])):
                inj = True
        if secrets or sensitive:
            st.set_label("P", tool or "server")
            self._remember([v for _, v in secrets], "\n".join(texts)[:131_072] if sensitive else "")
            ev.append("private_data")
        if inj:
            st.set_label("U", tool or "server")
            ev.append("injection")
        return ev

    def _remember(self, values, content):
        t, v = set(), set()
        for val in values[:200]:
            a = _ALNUM.sub("", val)
            if len(a) >= 6:
                t.add(_tok_fp(val))
                v |= winnow(a)
        self.state.add_fps("t", t)
        self.state.add_fps("v", v)
        if content:
            self.state.add_fps("c", winnow(_ALNUM.sub("", content)))

    # ---- what the model asks for
    def lineage(self, texts):
        """Does this call carry something the session read earlier (any fragment, in any encoding we decode)?"""
        if not self.state.has_fps():
            return False
        fps, toks, total = set(), set(), 0
        for t in texts:
            t = t[:131_072]
            total += len(t)
            if total > 524_288:
                break
            fps |= winnow(_ALNUM.sub("", t))
            toks |= {_tok_fp(w) for w in _TOKEN.findall(t)}
        return self.state.hits("v", fps) >= 1 or self.state.hits("t", toks) >= 1 or self.state.hits("c", fps) >= 4

    def judge(self, name, args):
        st, info = self.state, self.tools.get(name) or {}
        texts, trunc = walk(args)
        texts = texts + decode_variants(texts)
        glued = "".join(walk(args, keys=False, max_nodes=2000)[0])   # adjacent arguments glued: catches a split secret
        dest = _dest_hosts(args) + ([h for t in texts for h in _hosts_in(t)] if info.get("egress") else [])
        remote = {h for h in dest if not _LOCAL.match(h)}
        kind = None
        if remote or info.get("exec") or info.get("egress") or info.get("destructive"):
            kind = ("runs a command" if info.get("exec") else "deletes or overwrites data" if info.get("destructive")
                    else "contacts " + (", ".join(sorted(remote)) if remote else "an outside service"))
        P, U = st.label("P"), st.label("U", U_TTL)
        hard, why = [], []
        if info.get("poison"):
            hard.append("poisoned")
            why.append("this tool's description contains hidden instructions")
        if kind:
            found = sorted({r for t in texts for r, _ in find_secrets(t)})
            if found or self.lineage(texts + [glued]):
                hard.append("leak")
                why.append("the call carries " + (", ".join(found) if found else "data that matches something read earlier")
                           + " and " + kind)
            if U:
                hard.append("injection")
                why.append(f"an earlier result ({U[1]}) contained instruction-like text, and this call {kind}")
        if hard:
            light = "red"
        elif kind and (P or self.strict or trunc):
            light = "yellow"
            why.append(f"this call {kind}" + (f", and the session already read private data ({P[1]})" if P
                                              else " (strict mode)" if self.strict else " (too large to scan fully)"))
        else:
            light = "green"
        try:        # an approval covers what the human was shown: a network call's destination, otherwise the exact call
            scope = ",".join(sorted(remote)) or json.dumps(args, sort_keys=True, default=str)
        except (RecursionError, TypeError, ValueError):
            scope = None                                    # cannot be keyed exactly, so it is never remembered
        sig = hashlib.sha1(f"{self.server}|{name}|{scope}".encode()).hexdigest()[:16]
        remember = scope is not None and not hard           # a red is never remembered, and an old approval never softens one
        if light == "yellow" and remember and st.approved(sig):
            light, why = "green", ["you approved this earlier in the session"]
        elif light == "yellow" and remote and remote <= self.allow:
            light, why = "green", ["the destination is on your allow list"]
        return Verdict(light, why, sig, remote, remember)


def describe(server, tool, args, v):
    """The text the human sees. Secrets are masked."""
    try:
        a = json.dumps(args, ensure_ascii=False)
    except (TypeError, ValueError):
        a = str(args)
    for _, val in find_secrets(a):
        a = a.replace(val, f"[secret, {len(val)} chars]")
    a = a if len(a) <= 360 else a[:360] + "..."
    head = "NOT RECOMMENDED: this looks like data theft or a hijacked agent." if v.light == "red" else "Permission needed."
    return "\n".join([head, f"Server: {server}    Tool: {tool}", *("- " + r for r in v.reasons[:4]), "",
                      "Call: " + a, "", "Allow this call?" + ("  (Deny is the safe choice)" if v.light == "red" else "")])
