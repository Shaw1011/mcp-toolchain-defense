# MCP Toolchain Defense

[![ci](https://github.com/Shaw1011/mcp-toolchain-defense/actions/workflows/ci.yml/badge.svg)](https://github.com/Shaw1011/mcp-toolchain-defense/actions/workflows/ci.yml)

A traffic-light approval gate for MCP servers. It sits between your AI tool (Claude Desktop, Cursor, VS Code, OpenCode...) and one MCP server, forwards everything untouched, and **asks you** before the agent does something that could hurt.

| Light | When | What happens |
|---|---|---|
| green | ordinary work | nothing is asked; it is logged |
| yellow | the agent is about to send something out, run a command or delete something **after the session already read private data** (a secret, `.env`, an SSH key...) | you are asked |
| red | concrete evidence: a secret read earlier is inside the call (even base64-encoded or split), an injection was seen just before an outbound action, or the tool's description hides instructions | you are asked, **Deny is preselected**, you can still override |

The question is shown by your host's own UI when it supports MCP elicitation, otherwise by an OS dialog the proxy opens itself. It never passes through the model, so injected text cannot approve its own action. If nobody can be asked, the answer is no. An approval lasts 30 minutes and covers exactly the call you were shown (for a network call: that destination); overriding a red is never remembered.

## Install and use

Python 3.10+, no third-party dependencies.

```
git clone https://github.com/Shaw1011/mcp-toolchain-defense
cd mcp-toolchain-defense
pip install .                          # best inside a virtual environment (python -m venv .venv)
python -m mcpdefense demo              # 5 seconds, no host needed: the real gate in front of a built-in fake server
python -m mcpdefense doctor            # checks this machine; add --test-dialog to see the approval prompt once
python -m mcpdefense wrap -- npx -y @modelcontextprotocol/server-filesystem C:\projects
```

`demo` plays a short story (a harmless read, a secret entering the session, then three attempts to send something out) and prints each call's light and the reason. It answers the gate's questions for you, touches none of your own state, and exits non-zero if anything differs from this README, so it is also the quickest check that an install works.

`python -m mcpdefense` always works: it needs no PATH entry and is not affected by machine policies that block pip's `.exe` launchers (`mcpdefense` and `mcpdefense-pipe` exist as commands too).

`wrap` prints the host-config entry for that server. Paste it in place of the original entry and keep the rest of that entry, such as its `env` (the server still receives it unless you pass `--clean-env`). Claude Desktop, Cursor and Claude Code keep entries under `mcpServers`; VS Code's `.vscode/mcp.json` uses `servers` instead (its entries usually carry `"type": "stdio"`). Any host that launches a stdio command works:

```json
{"command": "C:\\Python314\\python.exe",
 "args": ["-m", "mcpdefense", "pipe", "--", "npx", "-y", "@modelcontextprotocol/server-filesystem", "C:\\projects"]}
```

Wrap every server you use. They share one session, so a secret read through one server is recognised when another server is asked to send it.

| Option | Meaning |
|---|---|
| `--policy ask` (default) | yellow and red wait for you; `deny` blocks them without asking; `allow-log` never blocks, only records |
| `--strict` | every outbound action is yellow, even before any private data was seen (the safest setting) |
| `--allow-host HOST` | a destination that never needs approval (repeatable) |
| `--session NAME` | proxies with the same name share labels and fingerprints (default: one session per user) |
| `--timeout S` | seconds to wait for your answer before denying (default 45) |
| `--clean-env`, `--pass-env NAME` | give the server only a minimal environment (default: the server gets exactly what it would get without the proxy) |
| `--log FILE` | decision log; default is one append-only JSONL file per day in your user state directory |

## How it decides

Serious damage needs three things in one session: untrusted input, private data, and an outbound action (Simon Willison's "lethal trifecta"; Meta's "Agents Rule of Two"). The proxy keeps the first two as session labels and classifies each call for the third.

- **Private data** is set when a result contains a credential (about 20 provider formats plus `password=`-style assignments that are not code), or when the call touched a sensitive path (`.env`, `.ssh`, `credentials`...). Only hashes of what was read are kept, never the text.
- **Leaks** are found by content fingerprints (winnowing), not by pattern: the secret is recognised if any fragment of 11+ characters reappears, in base64, hex, URL-encoding, or split across arguments, at any nesting depth.
- **Untrusted input** is set when a result or a tool description contains instruction-like text. Descriptions and annotations can only make a call stricter, never looser.
- **Outbound** means a command, a delete, or a remote destination in a destination-like parameter (`url`, `to`, `endpoint`...) or any tool that is egress by name or annotation. A URL that merely sits inside file content is data.

Everything else is forwarded byte for byte. Lines that are not JSON are dropped and logged. The server is started inside a Windows job object (Linux: its own process group plus a parent-death signal; macOS: its own process group only), so on Windows and Linux it cannot outlive a force-killed proxy. When the host closes stdin the server gets 3 seconds to exit by itself before it is killed.

## What it does not do

- Injection detection is regex-based and weak: **14% recall on the untouched half of `deepset/prompt-injections`** (0% false positives). It is only one input. Cross-tool data theft is caught by the fingerprint and the private-data rule, which do not depend on it. An injection that never touches private data and only runs a command is caught only under `--strict` or by your own approval.
- It sees one stdio server per proxy. Remote (HTTP) servers can be wrapped through a stdio bridge such as `mcp-remote`.
- It judges `tools/call`. Resources, prompts and sampling are scanned for secrets and injections, but only tool calls can be held for approval.
- The in-host approval prompt (MCP elicitation) was checked against the official Python SDK clients (1.29 and 2.3). The OS-dialog fallback has only been verified on Windows; whether it appears on top inside every host is something to check with `python -m mcpdefense doctor --test-dialog` in yours.

## Evidence

| Check | Result |
|---|---|
| Real coding-agent traffic: 1,056 calls in 43 sessions from `nebius/SWE-agent-trajectories` | 99.8% green, 0.2% yellow, 0 red; 1 session of 43 marked as holding private data (the others were false positives fixed by this check) |
| `deepset/prompt-injections`, tuned on rows 0-272, reported on 273-545 | recall 14%, false positives 0 of 120 |
| Real third-party servers, official filesystem (npx) and fetch (uvx) | tool lists and results identical to a direct run; a `.env` read through one server turns the next server's `fetch` yellow, a secret in the URL red; a clean session stays green |
| Windows | killing only the proxy process leaves no server or grandchild behind; server exit code is passed on; host EOF lets the server clean up |
| Linux | the full suite passes (Ubuntu, Python 3.10 and 3.12); the yellow and red decisions of the real-server check pass; killing only the proxy kills the server, but not a child the server started itself |
| CI | the suite passes on Windows, Linux and macOS with Python 3.10 and 3.14; the built wheel installs into a clean environment and runs `demo` |
| Test suite | 79 unit tests and 23 end-to-end tests against a real proxy process; `MCPD_REAL=1 pytest tests/test_real_servers.py` runs the real-server check |

The first two rows were measured with scripts that are not in this repository yet (they will live in `bench/`), so treat those two numbers as unverified until then. The Linux process-kill behaviour was checked by hand. The rest is covered by the test suite.

## Development

```
pip install -e ".[dev]"
pytest
```

MIT licensed.
