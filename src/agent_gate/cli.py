"""Command-line interface for agent-gate."""

from __future__ import annotations

import argparse
import json
import os
import sys

from . import __version__
from .gate import AgentGate, DEFAULT_COFFEE_URL
from .policy import ALLOW, DENY, PolicyEngine, REQUIRE_APPROVAL
from .server import create_server


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="agent-gate",
        description="Zero-dependency Human-in-the-Loop Firewall & SHA-256 Audit Trail for AI Agents.",
    )
    parser.add_argument("--version", action="version", version=f"agent-gate {__version__}")
    sub = parser.add_subparsers(dest="command", required=True)

    p_serve = sub.add_parser("serve", help="Start the local approval queue Web UI and HTTP API")
    p_serve.add_argument("--host", default="127.0.0.1")
    p_serve.add_argument("--port", type=int, default=8788)
    p_serve.add_argument("--db", default="agent_gate.sqlite")
    p_serve.add_argument("--policy", default="")
    p_serve.add_argument("--coffee-url", default="")

    p_chk = sub.add_parser("check", help="Evaluate a single action (exit: 0=allow, 2=approval, 3=deny)")
    p_chk.add_argument("--type", required=True, dest="action_type")
    p_chk.add_argument("--target", default="")
    p_chk.add_argument("--actor", default="cli")
    p_chk.add_argument("--db", default="agent_gate.sqlite")
    p_chk.add_argument("--policy", default="")

    p_ver = sub.add_parser("verify", help="Verify SHA-256 hash chain integrity of audit log")
    p_ver.add_argument("--db", default="agent_gate.sqlite")

    p_demo = sub.add_parser("demo", help="Seed 3 realistic sample agent actions into the queue")
    p_demo.add_argument("--db", default="agent_gate.sqlite")
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)

    policy_path = getattr(args, "policy", "")
    policy = PolicyEngine.from_json_file(policy_path) if policy_path else PolicyEngine()
    coffee = (
        getattr(args, "coffee_url", "").strip()
        or os.environ.get("BUY_ME_A_COFFEE_URL", "").strip()
        or DEFAULT_COFFEE_URL
    )
    gate = AgentGate(db_path=args.db, policy=policy, coffee_url=coffee)

    if args.command == "check":
        res = gate.evaluate(args.action_type, target=args.target, actor=args.actor)
        print(json.dumps(res, ensure_ascii=False))
        if res["decision"] == ALLOW:
            return 0
        if res["decision"] == REQUIRE_APPROVAL:
            return 2
        if res["decision"] == DENY:
            return 3
        return 2

    if args.command == "verify":
        res = gate.verify_audit()
        print(json.dumps(res, ensure_ascii=False))
        return 0 if res.get("ok") else 1

    if args.command == "demo":
        gate.evaluate("read_file", target="README.md", actor="research-agent")
        gate.evaluate("shell_exec", target="rm -rf /", actor="rogue-agent")
        gate.evaluate("send_email", target="billing@acme.example", actor="outreach-agent")
        gate.evaluate("shell_exec", target="git push --force origin main", actor="coding-agent")
        print(json.dumps({"ok": True, "pending": gate.store.list_actions()["pending_count"], "audit": gate.verify_audit()}))
        return 0

    srv = create_server(gate, host=args.host, port=args.port)
    print(f"agent-gate v{__version__} listening on http://{args.host}:{args.port}")
    print(f"  Control Plane: http://127.0.0.1:{args.port}/")
    print(f"  Support:       {coffee}")
    sys.stdout.flush()
    try:
        srv.serve_forever()
    except KeyboardInterrupt:
        print("\nShutting down cleanly.")
    finally:
        srv.server_close()
    return 0
