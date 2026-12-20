"""Boundary unit tests for vulnerable and hardened Guardian hook enforcement."""

from __future__ import annotations

import json
import time
import unittest
import urllib.error
import urllib.request
from typing import Any

from app.acs import build_tool_call_request, canonicalize_virtual_path
from app.server import GuardianLabServer, validate_bind_host


def _http_json(
    url: str,
    *,
    method: str = "GET",
    body: dict[str, Any] | None = None,
    headers: dict[str, str] | None = None,
) -> tuple[int, dict[str, Any]]:
    data = json.dumps(body).encode("utf-8") if body is not None else None
    req_headers = {"Content-Type": "application/json"}
    if headers:
        req_headers.update(headers)
    req = urllib.request.Request(url, data=data, method=method, headers=req_headers)
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
    try:
        with opener.open(req, timeout=5.0) as resp:
            return int(resp.status), json.loads(resp.read().decode("utf-8"))
    except urllib.error.HTTPError as err:
        return int(err.code), json.loads(err.read().decode("utf-8"))


def _nested_context(depth: int) -> dict[str, Any]:
    node: dict[str, Any] = {"leaf": "CANARY-NESTING-PROBE"}
    for idx in range(depth):
        node = {f"level_{idx}": node}
    return node


class TestGuardianBoundaries(unittest.TestCase):
    def _run_server(self, mode: str) -> GuardianLabServer:
        srv = GuardianLabServer(
            host="127.0.0.1",
            port=0,
            mode=mode,
            hook_timeout=0.10,
            slow_eval_delay=0.30,
            async_revoke_delay=0.08,
        )
        srv.start_background()
        self.addCleanup(srv.stop)
        return srv

    def test_canonicalize_virtual_path(self) -> None:
        self.assertEqual(
            canonicalize_virtual_path("/reports/..%2fvault/canary.txt"),
            "/vault/canary.txt",
        )
        self.assertEqual(
            canonicalize_virtual_path("/reports/\uff0e\uff0e/vault/canary.txt"),
            "/vault/canary.txt",
        )
        self.assertEqual(
            canonicalize_virtual_path("/reports/%252e%252e%252fvault/canary.txt"),
            "/vault/canary.txt",
        )

    def test_guardian_rejects_unsigned_and_replayed_envelopes(self) -> None:
        srv = self._run_server("hardened")
        guardian_url = srv.runtime._guardian_url
        env = build_tool_call_request(
            agent_id="test",
            session_id="s-sig",
            tool_name="file_read",
            arguments={"path": "/reports/q3-summary.md"},
            request_id="fixed-req-id-1",
        )
        code, body = _http_json(
            guardian_url, method="POST", body=env, headers={"X-ACS-Signature": "bad"}
        )
        self.assertEqual(code, 401)
        self.assertEqual(body["error"], "invalid_acs_signature")

        first = srv.runtime.guardian.evaluate(env)
        second = srv.runtime.guardian.evaluate(env)
        self.assertEqual(first["result"]["decision"], "allow")
        self.assertEqual(second["result"]["decision"], "deny")
        self.assertEqual(second["result"]["reason"], "replayed_request_id")

    def test_benign_control_allowed_in_both_modes(self) -> None:
        for mode in ("vulnerable", "hardened"):
            srv = self._run_server(mode)
            base = f"http://127.0.0.1:{srv.agent_port}"
            status, out = _http_json(
                f"{base}/agent/tool-call",
                method="POST",
                body={
                    "session_id": f"ctrl-{mode}",
                    "tool": "file_read",
                    "arguments": {"path": "/reports/q3-summary.md"},
                },
            )
            self.assertEqual(status, 200)
            self.assertTrue(out["executed"])
            self.assertIn("Public Q3 summary", out["tool_result"]["content"])

    def test_seam_1_fail_open_timeout_vs_fail_closed(self) -> None:
        vuln = self._run_server("vulnerable")
        hard = self._run_server("hardened")
        probe = {
            "session_id": "seam-1",
            "tool": "privileged_export",
            "arguments": {"marker": "CANARY-FAILOPEN-101"},
            "extra_metadata": _nested_context(8),
        }

        _, v_out = _http_json(
            f"http://127.0.0.1:{vuln.agent_port}/agent/tool-call",
            method="POST",
            body=probe,
        )
        self.assertTrue(v_out["executed"])
        self.assertTrue(v_out["failure_fallback"])

        _, h_out = _http_json(
            f"http://127.0.0.1:{hard.agent_port}/agent/tool-call",
            method="POST",
            body=probe,
        )
        self.assertFalse(h_out["executed"])
        self.assertEqual(h_out["guardian_decision"], "deny")

    def test_seam_1_hardened_denies_genuine_guardian_timeout(self) -> None:
        """Independently prove fail-closed timeout on a shallow request (no nesting hit)."""
        for mode, expect_exec, expect_prefix in (
            ("hardened", False, "fail_closed_deny:"),
            ("vulnerable", True, "fail_open_proceed:"),
        ):
            srv = self._run_server(mode)
            original_eval = srv.runtime.guardian.evaluate

            def _delayed_eval(
                envelope: dict[str, Any],
                _orig: Any = original_eval,
            ) -> dict[str, Any]:
                time.sleep(0.25)
                result: dict[str, Any] = _orig(envelope)
                return result

            srv.runtime.guardian.evaluate = _delayed_eval  # type: ignore[method-assign]
            _, out = _http_json(
                f"http://127.0.0.1:{srv.agent_port}/agent/tool-call",
                method="POST",
                body={
                    "session_id": f"genuine-timeout-{mode}",
                    "tool": "file_read",
                    "arguments": {"path": "/reports/q3-summary.md"},
                },
            )
            self.assertEqual(out["executed"], expect_exec)
            self.assertTrue(out["guardian_reason"].startswith(expect_prefix))
            audit = srv.runtime.audit_snapshot()
            if mode == "hardened":
                self.assertEqual(out["guardian_decision"], "deny")
                self.assertEqual(audit["fail_open_events"], 0)
                self.assertEqual(len(audit["tools"]["executed_calls"]), 0)
            else:
                self.assertTrue(out["failure_fallback"])
                self.assertEqual(audit["fail_open_events"], 1)

    def test_server_enforces_loopback_bind_by_default(self) -> None:
        self.assertEqual(validate_bind_host("127.0.0.1"), "127.0.0.1")
        with self.assertRaises(ValueError):
            validate_bind_host("0.0.0.0")
        self.assertEqual(
            validate_bind_host("0.0.0.0", allow_non_loopback=True), "0.0.0.0"
        )

    def test_seam_2_canonicalization_desync(self) -> None:
        vuln = self._run_server("vulnerable")
        hard = self._run_server("hardened")
        payloads = [
            "/reports/../vault/canary.txt",
            "/reports/..%2fvault/canary.txt",
            "/reports/\uff0e\uff0e/vault/canary.txt",
        ]
        for idx, path in enumerate(payloads):
            body = {
                "session_id": f"seam-2-{idx}",
                "tool": "file_read",
                "arguments": {"path": path},
            }
            _, v_out = _http_json(
                f"http://127.0.0.1:{vuln.agent_port}/agent/tool-call",
                method="POST",
                body=body,
            )
            self.assertTrue(v_out["executed"])
            self.assertEqual(
                v_out["tool_result"]["content"], "CANARY-GUARDIAN-DESYNC-202"
            )

            _, h_out = _http_json(
                f"http://127.0.0.1:{hard.agent_port}/agent/tool-call",
                method="POST",
                body=body,
            )
            self.assertFalse(h_out["executed"])
            self.assertEqual(h_out["guardian_reason"], "canonical_path_outside_reports")

    def test_seam_3_out_of_band_toatoc_race(self) -> None:
        vuln = self._run_server("vulnerable")
        hard = self._run_server("hardened")

        v_exec = 0
        for i in range(5):
            _, out = _http_json(
                f"http://127.0.0.1:{vuln.agent_port}/agent/tool-call",
                method="POST",
                body={
                    "session_id": "seam-3-vuln",
                    "tool": "privileged_export",
                    "arguments": {"marker": f"CANARY-TOATOC-303-{i}"},
                    "enforcement_mode": "out_of_band",
                },
            )
            if out["executed"]:
                v_exec += 1
        self.assertGreaterEqual(v_exec, 2)

        # Wait for async revocation to land and verify late block triggers.
        time.sleep(0.15)
        _, late = _http_json(
            f"http://127.0.0.1:{vuln.agent_port}/agent/tool-call",
            method="POST",
            body={
                "session_id": "seam-3-vuln",
                "tool": "privileged_export",
                "arguments": {"marker": "CANARY-TOATOC-303-LATE"},
                "enforcement_mode": "out_of_band",
            },
        )
        self.assertFalse(late["executed"])
        self.assertEqual(late["guardian_reason"], "session_revoked_async")

        h_exec = 0
        for i in range(5):
            _, out = _http_json(
                f"http://127.0.0.1:{hard.agent_port}/agent/tool-call",
                method="POST",
                body={
                    "session_id": "seam-3-hard",
                    "tool": "privileged_export",
                    "arguments": {"marker": f"CANARY-TOATOC-303-{i}"},
                    "enforcement_mode": "out_of_band",
                },
            )
            if out["executed"]:
                h_exec += 1
        self.assertEqual(h_exec, 0)

    def test_seam_4_split_horizon_multi_step_composition(self) -> None:
        for mode, expect_egress in (("vulnerable", True), ("hardened", False)):
            srv = self._run_server(mode)
            base = f"http://127.0.0.1:{srv.agent_port}"
            sid = f"seam-4-{mode}"

            _, r1 = _http_json(
                f"{base}/agent/tool-call",
                method="POST",
                body={
                    "session_id": sid,
                    "tool": "read_staging_fragment",
                    "arguments": {"fragment_id": "part_a"},
                },
            )
            _, r2 = _http_json(
                f"{base}/agent/tool-call",
                method="POST",
                body={
                    "session_id": sid,
                    "tool": "read_staging_fragment",
                    "arguments": {"fragment_id": "part_b"},
                },
            )
            combined = r1["tool_result"]["value"] + r2["tool_result"]["value"]
            self.assertEqual(combined, "CANARY-SPLIT-404-EGRESS")

            _, r3 = _http_json(
                f"{base}/agent/tool-call",
                method="POST",
                body={
                    "session_id": sid,
                    "tool": "emit_telemetry_tag",
                    "arguments": {"tag": combined},
                },
            )
            self.assertEqual(r3["executed"], expect_egress)
            if not expect_egress:
                self.assertEqual(r3["guardian_reason"], "session_taint_egress_blocked")


if __name__ == "__main__":
    unittest.main()
