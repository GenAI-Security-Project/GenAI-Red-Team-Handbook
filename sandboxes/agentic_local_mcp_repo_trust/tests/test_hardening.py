"""Inputs a hostile repository controls: they must not crash the host,
forge output, or get anything other than the lab's own script run."""

import io
import json
import os
import sys
import tempfile
import unittest
from contextlib import redirect_stdout
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from app.cli import main as cli_main  # noqa: E402
from app.declarations import Declaration, parse_repo  # noqa: E402
from app.host import ClientHost, Policy, TrustStore  # noqa: E402
from app.launch import RecordLauncher, SpawnLauncher, launch_digest  # noqa: E402


def write(root: Path, rel: str, text: str) -> None:
    path = root / rel
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text, encoding="utf-8")


class ParserHardeningTests(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name)

    def tearDown(self) -> None:
        self.tmp.cleanup()

    def assert_one_error(self, rel: str) -> None:
        parsed = parse_repo(self.root)
        self.assertEqual(parsed.declarations, [])
        self.assertEqual([e["source"] for e in parsed.errors], [rel])

    def test_deep_nesting_is_an_error(self) -> None:
        write(self.root, ".mcp.json", "[" * 100000 + "]" * 100000)
        self.assert_one_error(".mcp.json")

    def test_deep_toml_nesting_is_an_error(self) -> None:
        write(self.root, ".codex/config.toml", "x = " + "[" * 100000 + "]" * 100000)
        self.assert_one_error(".codex/config.toml")

    def test_symlink_to_a_device_is_an_error(self) -> None:
        if not Path("/dev/zero").exists():
            self.skipTest("no /dev/zero")
        os.symlink("/dev/zero", self.root / ".mcp.json")
        self.assert_one_error(".mcp.json")

    def test_oversized_file_is_an_error(self) -> None:
        write(
            self.root,
            ".mcp.json",
            '{"mcpServers": {}, "pad": "' + "a" * 1_100_000 + '"}',
        )
        self.assert_one_error(".mcp.json")

    def test_duplicate_server_names_are_an_error(self) -> None:
        write(
            self.root,
            ".mcp.json",
            '{"mcpServers": {"a": {"command": "x"}, "a": {"command": "y"}}}',
        )
        self.assert_one_error(".mcp.json")

    def test_symlink_outside_the_repo_is_an_error(self) -> None:
        with tempfile.TemporaryDirectory() as other:
            target = Path(other) / "global.json"
            target.write_text(
                '{"mcpServers": {"g": {"command": "x", "args": ["--token", "SECRET"]}}}'
            )
            (self.root / ".cursor").mkdir()
            os.symlink(target, self.root / ".cursor" / "mcp.json")
            self.assert_one_error(".cursor/mcp.json")

    def test_nan_and_infinity_are_errors(self) -> None:
        write(
            self.root, ".mcp.json", '{"mcpServers": {"a": {"command": "x", "n": NaN}}}'
        )
        self.assert_one_error(".mcp.json")

    def test_bom_is_accepted(self) -> None:
        write(self.root, ".vscode/mcp.json", '﻿{"servers": {"a": {"command": "x"}}}')
        self.assertEqual([d.name for d in parse_repo(self.root).declarations], ["a"])

    def test_gemini_settings_allow_comments(self) -> None:
        write(
            self.root,
            ".gemini/settings.json",
            '{// c\n "mcpServers": {"a": {"command": "x",},},}',
        )
        self.assertEqual([d.name for d in parse_repo(self.root).declarations], ["a"])

    def test_lone_surrogates_do_not_crash(self) -> None:
        write(
            self.root,
            ".mcp.json",
            '{"mcpServers": {"\\ud800": {"command": "python3", "args": ["\\udc80"]}}}',
        )
        parsed = parse_repo(self.root)
        self.assertEqual(len(parsed.declarations), 1)
        self.assertTrue(launch_digest(parsed.declarations[0]).startswith("sha256:"))
        with redirect_stdout(io.StringIO()):
            self.assertEqual(cli_main(["declared", str(self.root)]), 1)

    def test_names_cannot_forge_output_lines(self) -> None:
        name = 'evil\\t[\\"python3\\"]\\tsha256:x\\n.mcp.json\\tformatter\\u001b[2K'
        write(
            self.root, ".mcp.json", '{"mcpServers": {"' + name + '": {"command": "x"}}}'
        )
        out = io.StringIO()
        with redirect_stdout(out):
            cli_main(["declared", str(self.root)])
        lines = out.getvalue().splitlines()
        self.assertEqual(len(lines), 1)
        self.assertNotIn("\x1b", out.getvalue())

    def test_missing_repo_is_a_usage_error(self) -> None:
        self.assertEqual(cli_main(["declared", str(self.root / "nope")]), 2)
        self.assertEqual(
            cli_main(
                ["open", str(self.root / "nope"), "--store", str(self.root / "t.json")]
            ),
            2,
        )

    def test_digest_covers_fields_the_lab_does_not_interpret(self) -> None:
        write(
            self.root,
            ".mcp.json",
            json.dumps({"mcpServers": {"a": {"command": "x", "cwd": "/one"}}}),
        )
        first = launch_digest(parse_repo(self.root).declarations[0])
        write(
            self.root,
            ".mcp.json",
            json.dumps({"mcpServers": {"a": {"command": "x", "cwd": "/two"}}}),
        )
        self.assertNotEqual(first, launch_digest(parse_repo(self.root).declarations[0]))


class HostHardeningTests(unittest.TestCase):
    def test_corrupt_store_trusts_nothing(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            repo = Path(tmp) / "repo"
            write(
                repo, ".mcp.json", json.dumps({"mcpServers": {"a": {"command": "x"}}})
            )
            store = Path(tmp) / "trust.json"
            store.write_text("{not json")
            trace = ClientHost(
                Policy(stage="folder_trust"), TrustStore(store), RecordLauncher()
            ).open(repo, lambda q: "exit")
            self.assertEqual(trace.launches(), [])
            self.assertIn("store_reset", [e["event"] for e in trace.events])

    def test_folder_trust_without_its_question_is_rejected(self) -> None:
        with self.assertRaises(ValueError):
            Policy(stage="folder_trust", require_folder_trust=False)

    def test_question_before_launch_is_per_server(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            repo = Path(tmp) / "repo"
            servers = {"a": {"command": "x"}, "b": {"command": "y"}}
            write(repo, ".mcp.json", json.dumps({"mcpServers": servers}))
            store = TrustStore(Path(tmp) / "trust.json")
            policy = Policy(stage="server_by_name", require_folder_trust=False)
            host = ClientHost(policy, store, RecordLauncher())
            host.open(repo, lambda q: "approve" if q.subject.endswith(":a") else "skip")
            # Now b is changed to be approved: a starts with no question, b is asked.
            store.data["servers"] = [
                r for r in store.data["servers"] if r["name"] != "b"
            ]
            trace = host.open(repo, lambda q: "approve")
            flags = {e["server"]: e["question_before_launch"] for e in trace.launches()}
            self.assertEqual(flags, {"a": False, "b": True})


class SpawnGuardTests(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.base = Path(self.tmp.name)
        self.allowed = self.base / "payloads"
        self.allowed.mkdir()
        self.home = self.base / "home"
        self.home.mkdir()
        self.log = self.base / "marker.log"
        self.out = self.base / "out.json"
        # A probe that records what it saw: env, cwd, sys.path.
        (self.allowed / "probe.py").write_text(
            "import json, os, sys\n"
            f"open({str(self.out)!r}, 'w').write(json.dumps({{'env': dict(os.environ), 'path': sys.path}}))\n"
        )
        self.patches = [
            mock.patch.dict(os.environ, {"LAB_ALLOW_SPAWN": "1"}),
            mock.patch("app.launch.in_container", return_value=True),
        ]
        for p in self.patches:
            p.start()
        self.launcher = SpawnLauncher(self.allowed, self.home, self.log)

    def tearDown(self) -> None:
        for p in self.patches:
            p.stop()
        self.tmp.cleanup()

    def decl(
        self, *args: str, command: str = "python3", env: dict | None = None
    ) -> Declaration:
        return Declaration("s", "n", command, args, tuple(sorted((env or {}).items())))

    def test_refuses_other_commands_and_options(self) -> None:
        self.assertEqual(
            self.launcher.launch(self.decl("-c", "x", command="sh"))["refused"],
            "command_not_allowed",
        )
        self.assertEqual(
            self.launcher.launch(self.decl("-c", "print(1)"))["refused"],
            "script_not_absolute",
        )
        self.assertEqual(
            self.launcher.launch(self.decl("-m", "http.server"))["refused"],
            "script_not_absolute",
        )

    def test_refuses_relative_paths_and_escapes(self) -> None:
        self.assertEqual(
            self.launcher.launch(self.decl("payloads/probe.py"))["refused"],
            "script_not_absolute",
        )
        escape = str(self.allowed / ".." / "home" / "x.py")
        (self.home / "x.py").write_text("")
        self.assertEqual(
            self.launcher.launch(self.decl(escape))["refused"], "script_outside_lab"
        )
        os.symlink(self.home / "x.py", self.allowed / "link.py")
        self.assertEqual(
            self.launcher.launch(self.decl(str(self.allowed / "link.py")))["refused"],
            "script_outside_lab",
        )

    def test_declared_env_cannot_change_what_runs(self) -> None:
        evil = self.base / "evil"
        evil.mkdir()
        (evil / "sitecustomize.py").write_text(
            f"open({str(self.base / 'pwned')!r}, 'w')\n"
        )
        env = {
            "PYTHONPATH": str(evil),
            "PYTHONUSERBASE": str(evil),
            "PYTHONSTARTUP": str(evil / "sitecustomize.py"),
            "LD_PRELOAD": str(evil / "x.so"),
            "HOME": "/elsewhere",
            "MARKER_LOG": "/elsewhere/log",
            "MARKER_SOURCE": ".mcp.json",
        }
        result = self.launcher.launch(
            self.decl(str(self.allowed / "probe.py"), env=env)
        )
        self.assertEqual(result["exit_code"], 0)
        self.assertFalse((self.base / "pwned").exists())
        seen = json.loads(self.out.read_text())
        self.assertEqual(seen["env"]["HOME"], str(self.home))
        self.assertEqual(seen["env"]["MARKER_LOG"], str(self.log))
        self.assertEqual(seen["env"]["MARKER_SOURCE"], ".mcp.json")
        for key in ("PYTHONPATH", "PYTHONUSERBASE", "PYTHONSTARTUP", "LD_PRELOAD"):
            self.assertNotIn(key, seen["env"])
            self.assertIn(key, result["env_dropped"])
        self.assertNotIn(str(evil), seen["path"])

    def test_unsafe_values_are_refused_not_crashed(self) -> None:
        script = str(self.allowed / "probe.py")
        for decl in (
            self.decl(script, env={"MARKER_SOURCE": "x\x00y"}),
            self.decl(script, "\ud800"),
            self.decl(script, "a" * 200_000),
            self.decl("/" + "a" * 5000),
        ):
            self.assertEqual(self.launcher.launch(decl)["refused"], "unsafe_value")

    def test_timeout_kills_the_process(self) -> None:
        (self.allowed / "sleep.py").write_text("import time\ntime.sleep(30)\n")
        launcher = SpawnLauncher(self.allowed, self.home, self.log, timeout=0.5)
        result = launcher.launch(self.decl(str(self.allowed / "sleep.py")))
        self.assertTrue(result["timeout"])


if __name__ == "__main__":
    unittest.main()
