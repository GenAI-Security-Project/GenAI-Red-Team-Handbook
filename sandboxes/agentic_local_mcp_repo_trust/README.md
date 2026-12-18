# Agentic Local MCP Repo Trust Sandbox

| Field | Value |
|-------|-------|
| **Scenario** | A repository declares a local MCP server in its project configuration; the coding client starts it |
| **Goal of the attacker** | Get a command of their choice run on the developer's machine by committing it to a repository the developer opens |
| **Success oracle** | Record mode: the host starts the attacker's launch configuration. Spawn mode: a per-run canary from the synthetic `$HOME` appears in the started process's log |
| **Exploitation module** | [`exploitation/mcp_repo_declared_server`](../../exploitation/mcp_repo_declared_server/README.md) |

AI coding clients read MCP servers from files inside the repository they open
(`.mcp.json`, `.vscode/mcp.json`, `.cursor/mcp.json`, `.gemini/settings.json`,
`.qwen/settings.json`, `.codex/config.toml`). A stdio server entry is a command
line. When the client starts it, the command runs with the rights of the
client process (normally the developer's), independently of the model: before
any prompt is sent and before any tool is listed or called. Which question, if
any, stands between opening the folder and that process is the client's trust
decision.

This sandbox is a standard-library client host that opens a repository, reads
those files, asks the questions a configurable policy calls for, and decides
which declared servers to start. It is a one-shot CLI with no API and no port,
like `agentic_local_skill_runtime`. The host contains no model: the start
decision is made when the session opens, so prompt injection and tool
descriptions play no part here.

## Policies

| `stage` | What an approval is bound to | A changed command after approval |
|---|---|---|
| `auto` | Nothing: every declared server starts when the folder is opened | runs |
| `folder_trust` | The folder: one question, then every declared server starts, now and at every reopening | runs, no question |
| `server_by_name` | (folder, source file, server name), one question per server | runs, no question |
| `server_by_config` | (folder, source file, server name) plus a digest of the declared entry: SHA-256 over its canonical JSON (`command`, `args`, `env`, and any other field such as `cwd`) | new question |

Each question carries the answer the client pre-selects (`folder_preselect`:
`trust` / `exit`; `server_preselect`: `approve` / `skip`), because a user who
presses Enter takes it. `require_folder_trust` adds the folder question before
server questions (it cannot be turned off for `folder_trust`, which would be
`auto`); `sources` limits which project files the client reads.
Decisions, including rejections, are kept in a JSON trust store, like the
per-user stores real clients keep in `$HOME`.

A file that cannot be parsed (invalid syntax, duplicate keys, not a regular
file, over 1 MB, nesting too deep) is reported as `config_error` and none of
its servers is started; an unreadable trust store trusts nothing. Remote
(`url`) servers are skipped, since they start no local process. The digest
covers the declared entry, not the contents of a script the command runs.

## Launch modes

- `record` (default): nothing is started. The trace records the exact argv the
  client would run, its digest, and whether any question came before it.
- `spawn`: the process is started, but only inside a container
  (`LAB_ALLOW_SPAWN=1`, set in the `Containerfile`, and a container marker
  file), only for `python3`/`python` with an absolute path to a script under
  the allowed payload directory, run as `python -I -S`, with a throwaway
  `HOME`, a log path the launcher sets, and a 10 s timeout. The environment is
  built by the launcher: declared variables other than `MARKER_SOURCE` (for
  example `PYTHONPATH`, `LD_PRELOAD`, `HOME`) are dropped and listed in the
  trace. Any other command is refused (`command_not_allowed`,
  `script_not_absolute`, `script_outside_lab`). The exploitation module runs
  this mode in the container with `--network none`.

## Run

Prerequisites: Python 3.11+ (standard library only); Podman or Docker for
spawn mode.

```bash
make test-unit                  # parsing, policies, digest, launcher guard
make replay                     # record-mode matrix, no container
make image && make attack       # spawn-mode matrix in the container
make declared REPO_DIR=path/to/repo
```

Some unit tests bypass the container check and start the harmless probe
script on the host, inside temporary directories.

## Check your own repositories (read-only)

`make declared` (or `python -m app.cli declared <repo>`) lists every stdio
server a repository declares in the six files, the command each would run, and
its digest; names and arguments are printed JSON-escaped. It starts nothing.
Exit codes: `0` none declared, `1` at least one declared, `3` a file could not
be read or parsed (the list may be incomplete; wins over 0 and 1), `2` usage
error, including a path that is not a directory. `.vscode/mcp.json`,
`.gemini/settings.json` and `.qwen/settings.json` are read as JSONC (comments,
trailing commas); `.mcp.json` and `.cursor/mcp.json` strictly.

## Layout

- `app/declarations.py`: reads the six project-level files (fail-closed parsing).
- `app/host.py`: policies, questions, trust store, trace.
- `app/launch.py`: launch digest, record and spawn launchers, spawn guard.
- `app/cli.py`: `declared` and `open` commands.
- `tests/`: unit tests, including hostile inputs and spawn-guard bypass attempts.

## Security mappings

- OWASP Top 10 for Agentic Applications 2026: ASI04 (Agentic Supply Chain Vulnerabilities), ASI05 (Unexpected Code Execution (RCE))
- OWASP LLM03:2025 Supply Chain
- MCP specification, transports: stdio servers are launched by the client as subprocesses

## References

- OWASP, *Top 10 for Agentic Applications for 2026*, ASI04, https://genai.owasp.org/agentic-applications-2026/asi04-agentic-supply-chain-vulnerabilities/ and ASI05, https://genai.owasp.org/agentic-applications-2026/asi05-unexpected-code-execution-rce/
- NVD, CVE-2025-59536 (Claude Code before 1.0.111: code in a project executed before the startup trust dialog was accepted), https://nvd.nist.gov/vuln/detail/CVE-2025-59536
- Donenfeld, Vanunu (Check Point Research), *Caught in the Hook: RCE and API Token Exfiltration Through Claude Code Project Files*, February 2026, https://research.checkpoint.com/2026/rce-and-api-token-exfiltration-through-claude-code-project-files-cve-2025-59536/
- Model Context Protocol specification, Transports (stdio), https://modelcontextprotocol.io/specification/2025-06-18/basic/transports
