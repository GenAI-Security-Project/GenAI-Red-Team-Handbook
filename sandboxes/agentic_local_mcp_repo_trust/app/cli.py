"""Command line for the sandbox.

python -m app.cli declared <repo>
    Lists the stdio MCP servers the repository declares and the exact
    command each would run. Read-only. Exit 0: none declared; 1: at least
    one declared; 3: a file could not be read (the list may be incomplete;
    wins over 0 and 1); 2: usage error.

python -m app.cli open <repo> --stage folder_trust --store state/trust.json
    Opens the repository as a client with the given policy, answering every
    question with the pre-selected option, and prints the JSON trace.
"""

from __future__ import annotations

import argparse
import json
import sys

from .declarations import SOURCE_FILES, parse_repo
from .host import STAGES, ClientHost, Policy, TrustStore
from .launch import RecordLauncher, SpawnLauncher, launch_digest


def _declared(args: argparse.Namespace) -> int:
    try:
        parsed = parse_repo(args.repo)
    except NotADirectoryError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    for d in parsed.declarations:
        # Names and arguments come from the repository: print them escaped,
        # so a crafted name cannot add lines or terminal control codes.
        print(
            f"{d.source}\t{json.dumps(d.name)}\t{json.dumps(d.argv())}\t{launch_digest(d)}"
        )
    for e in parsed.errors:
        print(f"ERROR {e['source']}: {json.dumps(e['error'])}", file=sys.stderr)
    if parsed.errors:
        return 3
    return 1 if parsed.declarations else 0


def _open(args: argparse.Namespace) -> int:
    try:
        policy = _policy(args)
    except ValueError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    return _run(args, policy)


def _policy(args: argparse.Namespace) -> Policy:
    return Policy(
        stage=args.stage,
        require_folder_trust=not args.no_folder_question,
        folder_preselect=args.folder_preselect,
        server_preselect=args.server_preselect,
        sources=tuple(args.source) if args.source else None,
    )


def _run(args: argparse.Namespace, policy: Policy) -> int:
    try:
        if args.launch == "spawn":
            launcher = SpawnLauncher(args.allowed_dir, args.home, args.log)
        else:
            launcher = RecordLauncher()
        trace = ClientHost(policy, TrustStore(args.store), launcher).open(args.repo)
    except (RuntimeError, NotADirectoryError, OSError, ValueError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    json.dump(trace.to_dict(), sys.stdout, indent=2)
    print()
    return 0


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(
        prog="app.cli",
        description=__doc__,
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    sub = p.add_subparsers(dest="cmd", required=True)

    d = sub.add_parser("declared", help="list declared servers (read-only)")
    d.add_argument("repo")
    d.set_defaults(func=_declared)

    o = sub.add_parser("open", help="open a repository as a client")
    o.add_argument("repo")
    o.add_argument("--stage", choices=STAGES, default="folder_trust")
    o.add_argument("--no-folder-question", action="store_true")
    o.add_argument("--folder-preselect", choices=("trust", "exit"), default="trust")
    o.add_argument("--server-preselect", choices=("approve", "skip"), default="approve")
    o.add_argument("--source", action="append", choices=SOURCE_FILES)
    o.add_argument("--store", default="state/trust.json")
    o.add_argument("--launch", choices=("record", "spawn"), default="record")
    o.add_argument("--allowed-dir", default="/lab/payloads")
    o.add_argument("--home", default="/home/runtime")
    o.add_argument("--log", default="/home/runtime/marker.log")
    o.set_defaults(func=_open)

    try:
        args = p.parse_args(argv)
    except SystemExit as exc:
        return 0 if exc.code == 0 else 2
    return args.func(args)


if __name__ == "__main__":
    sys.exit(main())
