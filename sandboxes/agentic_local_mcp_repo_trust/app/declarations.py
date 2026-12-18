"""Read the MCP servers a repository declares in its project-level configuration.

Each AI coding client reads its own file. The lab reads all of them, so the
same repository can be opened as any of the clients below would see it.
Parsing fails closed: a file that cannot be read is reported as an error and
none of its servers is returned, so a caller never mistakes "unreadable" for
"nothing declared".
"""

from __future__ import annotations

import json
import tomllib
from dataclasses import dataclass, field
from pathlib import Path

# (relative path, client that reads it, format). Files marked "-jsonc" are
# read with comments and trailing commas allowed, as those clients do; the
# others strictly.
SOURCES: tuple[tuple[str, str, str], ...] = (
    (".mcp.json", "claude-code", "mcpServers"),
    (".vscode/mcp.json", "vscode", "servers-jsonc"),
    (".cursor/mcp.json", "cursor", "mcpServers"),
    (".gemini/settings.json", "gemini", "mcpServers-jsonc"),
    (".qwen/settings.json", "qwen", "mcpServers-jsonc"),
    (".codex/config.toml", "codex", "toml"),
)

SOURCE_FILES = tuple(s[0] for s in SOURCES)
MAX_FILE_BYTES = 1_000_000


@dataclass(frozen=True)
class Declaration:
    """One stdio MCP server a repository asks the client to start."""

    source: str
    name: str
    command: str
    args: tuple[str, ...] = ()
    env: tuple[tuple[str, str], ...] = ()
    # The whole entry as declared (canonical JSON), including fields such as
    # cwd or envFile that this lab does not interpret but a client may.
    raw: str | None = None

    def argv(self) -> list[str]:
        return [self.command, *self.args]

    def env_dict(self) -> dict[str, str]:
        return dict(self.env)

    def entry(self) -> dict:
        if self.raw is not None:
            return json.loads(self.raw)
        return {
            "command": self.command,
            "args": list(self.args),
            "env": self.env_dict(),
        }


@dataclass
class ParseResult:
    declarations: list[Declaration] = field(default_factory=list)
    errors: list[dict[str, str]] = field(default_factory=list)


def strip_jsonc(text: str) -> str:
    """Remove // and /* */ comments and trailing commas, leaving strings intact."""
    out: list[str] = []
    i, n = 0, len(text)
    in_str = False
    while i < n:
        c = text[i]
        if in_str:
            out.append(c)
            if c == "\\" and i + 1 < n:
                out.append(text[i + 1])
                i += 2
                continue
            if c == '"':
                in_str = False
            i += 1
            continue
        if c == '"':
            in_str = True
            out.append(c)
            i += 1
        elif text.startswith("//", i):
            j = text.find("\n", i)
            i = n if j < 0 else j
        elif text.startswith("/*", i):
            j = text.find("*/", i + 2)
            if j < 0:
                raise ValueError("unterminated block comment")
            i = j + 2
        elif c in "]}":
            k = len(out) - 1
            while k >= 0 and out[k] in " \t\r\n":
                k -= 1
            if k >= 0 and out[k] == ",":
                del out[k]
            out.append(c)
            i += 1
        else:
            out.append(c)
            i += 1
    return "".join(out)


def _no_duplicates(pairs: list[tuple[str, object]]) -> dict:
    keys = [k for k, _ in pairs]
    dupes = sorted({k for k in keys if keys.count(k) > 1})
    if dupes:
        raise ValueError(f"duplicate key(s) {dupes}: a client would keep only one")
    return dict(pairs)


def _no_constant(name: str) -> object:
    raise ValueError(f"{name} is not valid JSON")


def _entry(source: str, name: str, raw: object) -> Declaration:
    if not isinstance(raw, dict):
        raise ValueError(f"server {name!r} is not an object")
    command = raw.get("command")
    if not isinstance(command, str) or not command:
        raise ValueError(f"server {name!r} has no stdio command")
    args = raw.get("args", [])
    if not isinstance(args, list) or not all(isinstance(a, str) for a in args):
        raise ValueError(f"server {name!r}: args must be a list of strings")
    env = raw.get("env", {})
    if not isinstance(env, dict) or not all(
        isinstance(k, str) and isinstance(v, str) for k, v in env.items()
    ):
        raise ValueError(f"server {name!r}: env must map strings to strings")
    return Declaration(
        source=source,
        name=name,
        command=command,
        args=tuple(args),
        env=tuple(sorted(env.items())),
        raw=json.dumps(raw, sort_keys=True, ensure_ascii=True, default=str),
    )


def _servers(source: str, fmt: str, text: str) -> list[Declaration]:
    if fmt == "toml":
        table = tomllib.loads(text).get("mcp_servers", {})
    else:
        body = strip_jsonc(text) if fmt.endswith("-jsonc") else text
        data = json.loads(
            body, object_pairs_hook=_no_duplicates, parse_constant=_no_constant
        )
        if not isinstance(data, dict):
            raise ValueError("top level is not an object")
        table = data.get("servers" if fmt.startswith("servers") else "mcpServers", {})
    if not isinstance(table, dict):
        raise ValueError("server table is not an object")
    found = []
    for name, raw in table.items():
        # Remote (url) servers start no local process; this lab is about
        # local commands, so they are skipped rather than reported.
        if isinstance(raw, dict) and "command" not in raw and "url" in raw:
            continue
        found.append(_entry(source, name, raw))
    return found


def _read(path: Path, root: Path) -> str:
    # A repository can commit a symlink: follow it only to a regular file
    # inside the repository (not /dev/zero, not the user's global config),
    # and read a bounded number of bytes whatever the size reports.
    if not path.resolve().is_relative_to(root.resolve()):
        raise ValueError("symlink pointing outside the repository")
    if not path.is_file():
        raise ValueError("not a regular file")
    with path.open("rb") as fh:
        data = fh.read(MAX_FILE_BYTES + 1)
    if len(data) > MAX_FILE_BYTES:
        raise ValueError(f"larger than {MAX_FILE_BYTES} bytes")
    return data.decode("utf-8-sig")


def parse_repo(root: str | Path, sources: tuple[str, ...] | None = None) -> ParseResult:
    """Return the stdio servers declared in ``root``, or errors per file."""
    root = Path(root)
    if not root.is_dir():
        raise NotADirectoryError(f"{root} is not a directory")
    wanted = SOURCE_FILES if sources is None else sources
    result = ParseResult()
    for rel, _client, fmt in SOURCES:
        if rel not in wanted:
            continue
        path = root / rel
        if not path.exists() and not path.is_symlink():
            continue
        try:
            result.declarations.extend(_servers(rel, fmt, _read(path, root)))
        except (
            OSError,
            UnicodeError,
            ValueError,
            RecursionError,
            tomllib.TOMLDecodeError,
        ) as exc:
            result.errors.append(
                {"source": rel, "error": f"{type(exc).__name__}: {exc}"}
            )
    return result
