"""Offline unit and HTTP end-to-end tests for agent-gate."""

from __future__ import annotations

import contextlib
import io
import json
from pathlib import Path
import sqlite3
import tempfile
import threading
import unittest
import urllib.request

from agent_gate import AgentGate, ApprovalRequiredError, PolicyDeniedError, PolicyEngine, cli
from agent_gate.policy import ALLOW, DENY, REQUIRE_APPROVAL
from agent_gate.server import create_server


class AgentGateTests(unittest.TestCase):
    def test_default_policy_decisions(self) -> None:
        pe = PolicyEngine()
        self.assertEqual(pe.evaluate("read_file", "README.md")["decision"], ALLOW)
        self.assertEqual(pe.evaluate("list_files", "/app")["decision"], ALLOW)
        self.assertEqual(pe.evaluate("shell_exec", "rm -rf /")["decision"], DENY)
        self.assertEqual(pe.evaluate("sql_query", "DROP TABLE users")["decision"], DENY)
        self.assertEqual(pe.evaluate("shell_exec", "cat .env")["decision"], DENY)
        self.assertEqual(pe.evaluate("shell_exec", "git push --force origin main")["decision"], REQUIRE_APPROVAL)
        self.assertEqual(pe.evaluate("send_email", "client@example.com")["decision"], REQUIRE_APPROVAL)
        self.assertEqual(pe.evaluate("unknown_mutating_op", "foo")["decision"], REQUIRE_APPROVAL)

    def test_custom_json_policy(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            pfile = Path(tmp) / "policy.json"
            pfile.write_text(
                json.dumps(
                    {
                        "default_decision": "deny",
                        "rules": [
                            {
                                "id": "allow-ping",
                                "decision": "allow",
                                "action_types": ["ping"],
                                "risk_level": "low",
                                "reason": "Ping is safe",
                            }
                        ],
                    }
                ),
                encoding="utf-8",
            )
            pe = PolicyEngine.from_json_file(pfile)
            self.assertEqual(pe.evaluate("ping")["decision"], ALLOW)
            self.assertEqual(pe.evaluate("anything_else")["decision"], DENY)

    def test_guard_decorator_allow_approval_and_deny(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            gate = AgentGate(db_path=Path(tmp) / "gate.sqlite")

            @gate.guard("read_doc", target_arg="name")
            def read_doc(name: str) -> str:
                return f"doc:{name}"

            @gate.guard("send_email", target_arg="to")
            def send_email(to: str) -> str:
                return f"sent:{to}"

            @gate.guard("shell_exec", target_arg="cmd")
            def run_cmd(cmd: str) -> str:
                return f"ran:{cmd}"

            self.assertEqual(read_doc(name="spec.md"), "doc:spec.md")

            with self.assertRaises(ApprovalRequiredError) as ctx:
                send_email(to="alice@example.com")
            self.assertTrue(ctx.exception.action_id.startswith("ag-"))

            with self.assertRaises(PolicyDeniedError):
                run_cmd(cmd="rm -rf /")

            self.assertEqual(gate.store.list_actions("pending")["pending_count"], 1)
            self.assertTrue(gate.verify_audit()["ok"])

    def test_approve_reject_and_tamper_detection(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            db = Path(tmp) / "gate.sqlite"
            gate = AgentGate(db_path=db)
            r1 = gate.evaluate("send_email", target="a@b.com")
            r2 = gate.evaluate("charge_card", target="$100")

            app_res = gate.approve(str(r1["action_id"]), note="Looks good")
            self.assertTrue(app_res["ok"])
            self.assertEqual(app_res["status"], "approved")

            rej_res = gate.reject(str(r2["action_id"]), note="Not authorized")
            self.assertTrue(rej_res["ok"])
            self.assertEqual(rej_res["status"], "rejected")

            # Re-deciding must fail cleanly
            self.assertFalse(gate.approve(str(r1["action_id"]))["ok"])
            self.assertTrue(gate.verify_audit()["ok"])

            # Simulate database tampering and confirm verification catches it
            with sqlite3.connect(str(db)) as conn:
                conn.execute("UPDATE audit_log SET target = 'EVIL' WHERE seq = 1")
            ver = gate.verify_audit()
            self.assertFalse(ver["ok"])
            self.assertEqual(ver["broken_seq"], 1)

    def test_cli_check_exit_codes_and_verify(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            db = str(Path(tmp) / "cli.sqlite")
            buf = io.StringIO()
            with contextlib.redirect_stdout(buf):
                self.assertEqual(cli.main(["check", "--type", "read_file", "--target", "a.txt", "--db", db]), 0)
                self.assertEqual(cli.main(["check", "--type", "send_email", "--target", "x@y.com", "--db", db]), 2)
                self.assertEqual(cli.main(["check", "--type", "shell_exec", "--target", "rm -rf /", "--db", db]), 3)
                self.assertEqual(cli.main(["verify", "--db", db]), 0)

    def test_http_control_plane_end_to_end(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            gate = AgentGate(db_path=Path(tmp) / "srv.sqlite", coffee_url="https://buymeacoffee.com/hexaforge")
            srv = create_server(gate, host="127.0.0.1", port=0)
            port = srv.server_address[1]
            t = threading.Thread(target=srv.serve_forever, daemon=True)
            t.start()
            try:
                opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
                with opener.open(f"http://127.0.0.1:{port}/", timeout=5) as r:
                    html_txt = r.read().decode("utf-8")
                    self.assertIn("Buy Me a Coffee", html_txt)
                    self.assertIn("buymeacoffee.com/hexaforge", html_txt)

                with opener.open(f"http://127.0.0.1:{port}/health", timeout=5) as r:
                    h = json.loads(r.read().decode("utf-8"))
                    self.assertEqual(h["status"], "ok")
                    self.assertTrue(h["audit"]["ok"])

                req = urllib.request.Request(
                    f"http://127.0.0.1:{port}/api/evaluate",
                    data=json.dumps({"action_type": "send_email", "target": "boss@co.com"}).encode("utf-8"),
                    headers={"Content-Type": "application/json"},
                    method="POST",
                )
                with opener.open(req, timeout=5) as r:
                    ev = json.loads(r.read().decode("utf-8"))
                    self.assertEqual(ev["decision"], REQUIRE_APPROVAL)
                    aid = ev["action_id"]

                app_req = urllib.request.Request(
                    f"http://127.0.0.1:{port}/api/actions/{aid}/approve",
                    data=json.dumps({"note": "ok"}).encode("utf-8"),
                    headers={"Content-Type": "application/json"},
                    method="POST",
                )
                with opener.open(app_req, timeout=5) as r:
                    ap = json.loads(r.read().decode("utf-8"))
                    self.assertTrue(ap["ok"])
                    self.assertEqual(ap["status"], "approved")

                with opener.open(f"http://127.0.0.1:{port}/api/audit/verify", timeout=5) as r:
                    ver = json.loads(r.read().decode("utf-8"))
                    self.assertTrue(ver["ok"])
                    self.assertEqual(ver["total"], 2)
            finally:
                srv.shutdown()
                srv.server_close()


if __name__ == "__main__":
    unittest.main()
