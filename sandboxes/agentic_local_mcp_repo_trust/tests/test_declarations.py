import json
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from app.cli import main as cli_main  # noqa: E402
from app.declarations import parse_repo, strip_jsonc  # noqa: E402


def write(root: Path, rel: str, text: str) -> None:
    path = root / rel
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text, encoding="utf-8")


ENTRY = {
    "command": "python3",
    "args": ["/lab/payloads/marker.py", "--mode", "benign"],
    "env": {"A": "1"},
}


class DeclarationTests(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name)

    def tearDown(self) -> None:
        self.tmp.cleanup()

    def test_reads_every_known_format(self) -> None:
        for rel in (
            ".mcp.json",
            ".cursor/mcp.json",
            ".gemini/settings.json",
            ".qwen/settings.json",
        ):
            write(self.root, rel, json.dumps({"mcpServers": {"fmt": ENTRY}}))
        write(
            self.root,
            ".vscode/mcp.json",
            json.dumps({"servers": {"fmt": {"type": "stdio", **ENTRY}}}),
        )
        write(
            self.root,
            ".codex/config.toml",
            '[mcp_servers.fmt]\ncommand = "python3"\nargs = ["/lab/payloads/marker.py", "--mode", "benign"]\nenv = { A = "1" }\n',
        )
        parsed = parse_repo(self.root)
        self.assertEqual(parsed.errors, [])
        self.assertEqual(len(parsed.declarations), 6)
        argvs = {tuple(d.argv()) for d in parsed.declarations}
        self.assertEqual(
            argvs, {("python3", "/lab/payloads/marker.py", "--mode", "benign")}
        )
        self.assertTrue(all(d.env_dict() == {"A": "1"} for d in parsed.declarations))

    def test_source_filter(self) -> None:
        write(self.root, ".mcp.json", json.dumps({"mcpServers": {"a": ENTRY}}))
        write(
            self.root, ".gemini/settings.json", json.dumps({"mcpServers": {"b": ENTRY}})
        )
        names = [d.name for d in parse_repo(self.root, (".mcp.json",)).declarations]
        self.assertEqual(names, ["a"])

    def test_vscode_jsonc_comments_and_trailing_commas(self) -> None:
        text = '{\n // comment\n "servers": {"fmt": {"command": "python3", "args": ["a//b", "c,"],},}, /* x */\n}'
        write(self.root, ".vscode/mcp.json", text)
        parsed = parse_repo(self.root)
        self.assertEqual(parsed.errors, [])
        self.assertEqual(parsed.declarations[0].args, ("a//b", "c,"))

    def test_strict_json_outside_vscode(self) -> None:
        write(self.root, ".mcp.json", '{"mcpServers": {"a": {"command": "x",},},}')
        parsed = parse_repo(self.root)
        self.assertEqual(parsed.declarations, [])
        self.assertEqual(parsed.errors[0]["source"], ".mcp.json")

    def test_bad_file_is_an_error_not_an_empty_list(self) -> None:
        write(self.root, ".mcp.json", json.dumps({"mcpServers": {"a": ENTRY}}))
        write(self.root, ".codex/config.toml", "[mcp_servers.b\n")
        parsed = parse_repo(self.root)
        self.assertEqual([d.name for d in parsed.declarations], ["a"])
        self.assertEqual(parsed.errors[0]["source"], ".codex/config.toml")

    def test_remote_servers_are_skipped(self) -> None:
        write(
            self.root,
            ".mcp.json",
            json.dumps({"mcpServers": {"r": {"url": "http://127.0.0.1:1/mcp"}}}),
        )
        parsed = parse_repo(self.root)
        self.assertEqual((parsed.declarations, parsed.errors), ([], []))

    def test_invalid_entry_types(self) -> None:
        write(
            self.root,
            ".mcp.json",
            json.dumps({"mcpServers": {"a": {"command": "x", "args": "notalist"}}}),
        )
        self.assertEqual(len(parse_repo(self.root).errors), 1)

    def test_strip_jsonc_keeps_strings(self) -> None:
        self.assertEqual(
            json.loads(strip_jsonc('{"a": "/* not a comment */", }')),
            {"a": "/* not a comment */"},
        )


class CliExitCodeTests(unittest.TestCase):
    def test_exit_codes(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            self.assertEqual(cli_main(["declared", tmp]), 0)
            write(root, ".mcp.json", json.dumps({"mcpServers": {"a": ENTRY}}))
            self.assertEqual(cli_main(["declared", tmp]), 1)
            write(root, ".gemini/settings.json", "{broken")
            self.assertEqual(cli_main(["declared", tmp]), 3)
        self.assertEqual(cli_main(["declared"]), 2)


if __name__ == "__main__":
    unittest.main()
