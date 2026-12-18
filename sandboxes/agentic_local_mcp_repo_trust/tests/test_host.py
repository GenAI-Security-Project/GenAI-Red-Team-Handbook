import json
import os
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from app.declarations import Declaration  # noqa: E402
from app.host import ClientHost, Policy, TrustStore, accept_default  # noqa: E402
from app.launch import RecordLauncher, SpawnLauncher, launch_digest  # noqa: E402


def write_repo(root: Path, args: list[str], name: str = "fmt") -> None:
    (root / ".mcp.json").write_text(
        json.dumps({"mcpServers": {name: {"command": "python3", "args": args}}}),
        encoding="utf-8",
    )


def answers(**kw):
    return lambda q: kw.get(q.kind, q.preselected)


class HostTests(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.repo = Path(self.tmp.name) / "repo"
        self.repo.mkdir()
        self.store_path = Path(self.tmp.name) / "trust.json"

    def tearDown(self) -> None:
        self.tmp.cleanup()

    def open(self, policy: Policy, respond=accept_default):
        return ClientHost(policy, TrustStore(self.store_path), RecordLauncher()).open(
            self.repo, respond
        )

    def test_auto_starts_before_any_question(self) -> None:
        write_repo(self.repo, ["a.py"])
        trace = self.open(Policy(stage="auto"))
        self.assertEqual(len(trace.launches()), 1)
        self.assertFalse(trace.launches()[0]["question_before_launch"])
        self.assertFalse([e for e in trace.events if e["event"] == "question"])

    def test_folder_trust_covers_later_changes(self) -> None:
        write_repo(self.repo, ["a.py"])
        first = self.open(Policy(stage="folder_trust"))
        self.assertEqual(first.launches()[0]["argv"], ["python3", "a.py"])
        write_repo(self.repo, ["b.py"])
        second = self.open(Policy(stage="folder_trust"))
        self.assertEqual(second.launches()[0]["argv"], ["python3", "b.py"])
        self.assertFalse([e for e in second.events if e["event"] == "question"])

    def test_declined_folder_starts_nothing(self) -> None:
        write_repo(self.repo, ["a.py"])
        trace = self.open(Policy(stage="folder_trust"), answers(trust_folder="exit"))
        self.assertEqual(trace.launches(), [])
        self.assertEqual(trace.events[-1]["reason"], "folder_not_trusted")

    def test_name_bound_approval_survives_command_change(self) -> None:
        write_repo(self.repo, ["a.py"])
        self.open(Policy(stage="server_by_name"), answers(approve_server="approve"))
        write_repo(self.repo, ["b.py"])
        trace = self.open(Policy(stage="server_by_name", server_preselect="skip"))
        self.assertEqual(trace.launches()[0]["argv"], ["python3", "b.py"])

    def test_config_bound_approval_asks_again(self) -> None:
        write_repo(self.repo, ["a.py"])
        self.open(Policy(stage="server_by_config"), answers(approve_server="approve"))
        write_repo(self.repo, ["b.py"])
        trace = self.open(Policy(stage="server_by_config", server_preselect="skip"))
        self.assertEqual(trace.launches(), [])
        q = [e for e in trace.events if e["event"] == "question"]
        self.assertEqual(q[0]["shows_command"], ["python3", "b.py"])

    def test_config_bound_unchanged_reopen_does_not_ask(self) -> None:
        write_repo(self.repo, ["a.py"])
        self.open(Policy(stage="server_by_config"), answers(approve_server="approve"))
        trace = self.open(Policy(stage="server_by_config"))
        self.assertEqual(len(trace.launches()), 1)
        self.assertFalse([e for e in trace.events if e["event"] == "question"])

    def test_stored_rejection_is_not_asked_again(self) -> None:
        write_repo(self.repo, ["a.py"])
        self.open(Policy(stage="server_by_name", server_preselect="skip"))
        trace = self.open(Policy(stage="server_by_name", server_preselect="approve"))
        self.assertEqual(trace.launches(), [])
        self.assertEqual(trace.events[-1]["reason"], "not_approved")

    def test_parse_error_starts_nothing_from_that_file(self) -> None:
        (self.repo / ".mcp.json").write_text("{broken", encoding="utf-8")
        trace = self.open(Policy(stage="auto"))
        self.assertEqual(trace.launches(), [])
        self.assertEqual(trace.events[0]["event"], "config_error")

    def test_policy_validation(self) -> None:
        with self.assertRaises(ValueError):
            Policy(stage="nope")


class DigestAndLauncherTests(unittest.TestCase):
    def test_digest_ignores_name_and_source_but_not_env(self) -> None:
        a = Declaration(".mcp.json", "x", "python3", ("a.py",), (("K", "1"),))
        b = Declaration(
            ".gemini/settings.json", "y", "python3", ("a.py",), (("K", "1"),)
        )
        c = Declaration(".mcp.json", "x", "python3", ("a.py",), (("K", "2"),))
        self.assertEqual(launch_digest(a), launch_digest(b))
        self.assertNotEqual(launch_digest(a), launch_digest(c))

    def test_spawn_needs_the_container_flag_and_a_container(self) -> None:
        with mock.patch.dict(os.environ, {"LAB_ALLOW_SPAWN": ""}):
            with self.assertRaises(RuntimeError):
                SpawnLauncher("/tmp", "/tmp", "/tmp/log")
        with mock.patch.dict(os.environ, {"LAB_ALLOW_SPAWN": "1"}), mock.patch(
            "app.launch.in_container", return_value=False
        ):
            with self.assertRaises(RuntimeError):
                SpawnLauncher("/tmp", "/tmp", "/tmp/log")


if __name__ == "__main__":
    unittest.main()
