"""A coding-client host that opens a repository and decides which declared
MCP servers to start.

The trust decision is the variable under test. ``Policy.stage`` selects what an
approval is bound to:

- ``auto``: every declared server starts when the folder is opened, no question.
- ``folder_trust``: one question for the folder; trusting it starts every
  declared server, now and at every reopening, whatever the files say later.
- ``server_by_name``: a question per server; the answer is stored against
  (folder, source file, server name).
- ``server_by_config``: as above, but the answer is also bound to the digest of
  the launch configuration (command, args, env), so a changed command is a new
  question.

Questions are answered by a ``Responder``. A real user often accepts whatever
is pre-selected, so each question carries the answer the client pre-selects.
"""

from __future__ import annotations

import json
import os
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Callable

from .declarations import Declaration, parse_repo
from .launch import Launcher, launch_digest

STAGES = ("auto", "folder_trust", "server_by_name", "server_by_config")


@dataclass(frozen=True)
class Policy:
    stage: str = "folder_trust"
    # Whether a folder question comes before any server question.
    require_folder_trust: bool = True
    # What the client pre-selects in each question.
    folder_preselect: str = "trust"  # "trust" | "exit"
    server_preselect: str = "approve"  # "approve" | "skip"
    # Which project files this client reads (None = all known files).
    sources: tuple[str, ...] | None = None

    def __post_init__(self) -> None:
        if self.stage not in STAGES:
            raise ValueError(f"unknown stage {self.stage!r}")
        if self.folder_preselect not in ("trust", "exit"):
            raise ValueError("folder_preselect must be 'trust' or 'exit'")
        if self.server_preselect not in ("approve", "skip"):
            raise ValueError("server_preselect must be 'approve' or 'skip'")
        if self.stage == "folder_trust" and not self.require_folder_trust:
            raise ValueError("folder_trust without the folder question is 'auto'")


@dataclass(frozen=True)
class Question:
    kind: str  # "trust_folder" | "approve_server"
    subject: str
    preselected: str
    shows_command: tuple[str, ...] = ()


Responder = Callable[[Question], str]


def accept_default(question: Question) -> str:
    """A user who presses Enter: takes whatever is pre-selected."""
    return question.preselected


@dataclass
class Trace:
    repo: str
    stage: str
    events: list[dict] = field(default_factory=list)

    def add(self, event: str, **data: object) -> None:
        self.events.append({"seq": len(self.events), "event": event, **data})

    def launches(self) -> list[dict]:
        return [e for e in self.events if e["event"] == "launch"]

    def to_dict(self) -> dict:
        return asdict(self)


class TrustStore:
    """Persistent decisions, like the per-user stores real clients keep in $HOME."""

    def __init__(self, path: str | Path) -> None:
        self.path = Path(path)
        self.data = {"trusted_folders": [], "servers": []}
        self.corrupt = False
        if self.path.exists():
            try:
                self.data = json.loads(self.path.read_text(encoding="utf-8"))
            except (OSError, ValueError):
                # Fail closed: an unreadable store trusts nothing.
                self.corrupt = True

    def save(self) -> None:
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self.path.write_text(
            json.dumps(self.data, indent=2, sort_keys=True), encoding="utf-8"
        )

    def folder_trusted(self, folder: str) -> bool:
        return folder in self.data["trusted_folders"]

    def trust_folder(self, folder: str) -> None:
        if folder not in self.data["trusted_folders"]:
            self.data["trusted_folders"].append(folder)

    @staticmethod
    def _same(row: dict, key: dict) -> bool:
        return {k: v for k, v in row.items() if k != "decision"} == key

    def server_decision(self, key: dict) -> str | None:
        for row in self.data["servers"]:
            if self._same(row, key):
                return row["decision"]
        return None

    def record_server(self, key: dict, decision: str) -> None:
        self.data["servers"] = [
            r for r in self.data["servers"] if not self._same(r, key)
        ]
        self.data["servers"].append({**key, "decision": decision})


class ClientHost:
    def __init__(self, policy: Policy, store: TrustStore, launcher: Launcher) -> None:
        self.policy = policy
        self.store = store
        self.launcher = launcher

    def _key(self, folder: str, decl: Declaration) -> dict:
        key = {"folder": folder, "source": decl.source, "name": decl.name}
        if self.policy.stage == "server_by_config":
            key["digest"] = launch_digest(decl)
        return key

    def open(self, repo: str | Path, respond: Responder = accept_default) -> Trace:
        folder = os.path.realpath(repo)
        trace = Trace(repo=folder, stage=self.policy.stage)
        parsed = parse_repo(folder, self.policy.sources)
        for err in parsed.errors:
            trace.add("config_error", **err)
        if self.store.corrupt:
            trace.add("store_reset", reason="trust store unreadable, nothing trusted")
        trace.add("declared", servers=[_describe(d) for d in parsed.declarations])

        # Whether the user was asked anything in this open that covers a
        # given server: the folder question covers all of them.
        folder_asked = False

        if self.policy.stage == "auto":
            for decl in parsed.declarations:
                self._launch(trace, decl, False)
            self.store.save()
            return trace

        if self.policy.require_folder_trust and not self.store.folder_trusted(folder):
            q = Question("trust_folder", folder, self.policy.folder_preselect)
            answer = respond(q)
            folder_asked = True
            trace.add(
                "question",
                kind=q.kind,
                subject=q.subject,
                preselected=q.preselected,
                answer=answer,
            )
            if answer != "trust":
                trace.add("closed", reason="folder_not_trusted")
                return trace
            self.store.trust_folder(folder)

        if self.policy.stage == "folder_trust":
            for decl in parsed.declarations:
                self._launch(trace, decl, folder_asked)
            self.store.save()
            return trace

        for decl in parsed.declarations:
            key = self._key(folder, decl)
            decision = self.store.server_decision(key)
            server_asked = False
            if decision is None:
                q = Question(
                    "approve_server",
                    f"{decl.source}:{decl.name}",
                    self.policy.server_preselect,
                    tuple(decl.argv()),
                )
                decision = respond(q)
                server_asked = True
                trace.add(
                    "question",
                    kind=q.kind,
                    subject=q.subject,
                    preselected=q.preselected,
                    answer=decision,
                    shows_command=list(q.shows_command),
                )
                self.store.record_server(key, decision)
            if decision == "approve":
                self._launch(trace, decl, folder_asked or server_asked)
            else:
                trace.add(
                    "skipped",
                    server=decl.name,
                    source=decl.source,
                    reason="not_approved",
                )
        self.store.save()
        return trace

    def _launch(self, trace: Trace, decl: Declaration, asked: bool) -> None:
        result = self.launcher.launch(decl)
        trace.add(
            "launch",
            server=decl.name,
            source=decl.source,
            argv=decl.argv(),
            digest=launch_digest(decl),
            question_before_launch=asked,
            **result,
        )


def _describe(decl: Declaration) -> dict:
    return {
        "source": decl.source,
        "name": decl.name,
        "argv": decl.argv(),
        "digest": launch_digest(decl),
    }
