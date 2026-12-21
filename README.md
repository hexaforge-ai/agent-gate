# agent-gate

**Zero-dependency Human-in-the-Loop Firewall, Approval Queue & SHA-256 Tamper-Evident Audit Trail for AI Agents and MCP Tools.**

<p align="left">
  <a href="https://github.com/hexaforge-ai/agent-gate/actions"><img src="https://img.shields.io/github/actions/workflow/status/hexaforge-ai/agent-gate/ci.yml?branch=main&label=CI" alt="CI"></a>
  <a href="LICENSE"><img src="https://img.shields.io/badge/license-MIT-blue.svg" alt="MIT License"></a>
  <img src="https://img.shields.io/badge/python-3.10%2B-3776ab.svg" alt="Python 3.10+">
  <img src="https://img.shields.io/badge/dependencies-0-brightgreen.svg" alt="Zero Dependencies">
  <a href="https://buymeacoffee.com/hexaforge"><img src="https://img.shields.io/badge/Buy%20Me%20a%20Coffee-support-FFDD00?logo=buymeacoffee&logoColor=black" alt="Buy Me a Coffee"></a>
</p>

## The Global Problem

AI agents now have access to production shells, databases, Git repos, email accounts, and payment APIs. Over 40% of enterprise agent pilots stall before production because **one hallucinated tool call** (`rm -rf /`, `DROP TABLE`, `git push --force`, accidental mass email) can cause irreversible damage with no audit trail.

**`agent-gate` solves this in 10 lines of pure Python** — zero pip dependencies, zero cloud lock-in, works with any agent framework or MCP server.

---

## Features

- **Deterministic Policy Engine:** Hard-`deny` destructive shell/SQL/secret exfiltration, `require_approval` for external comms/force-push/payments/deploys, `allow` read-only ops, fail-safe default for unknown actions.
- **1-Line Python Decorator (`@gate.guard`):** Drop it onto any Python function or MCP tool handler.
- **SHA-256 Hash-Chained Audit Trail:** Every decision (`allow`, `require_approval`, `deny`, `approved`, `rejected`) is chained in SQLite WAL. Editing or deleting any row breaks `verify`.
- **Dark Web Control Plane (`127.0.0.1:8788`):** Approve/Reject queue, live Policy Simulator, and real-time chain verification badge.
- **CI / Shell Hook Ready CLI:** Exit codes `0` (`allow`), `2` (`require_approval`), `3` (`deny`).
- **Custom JSON Policies:** Override rules with `--policy my_policy.json`.

---

## 30-Second Quickstart

```bash
git clone https://github.com/hexaforge-ai/agent-gate.git
cd agent-gate

# Seed sample actions and launch the Control Plane Web UI
PYTHONPATH=src python3 -m agent_gate demo
PYTHONPATH=src python3 -m agent_gate serve
```

Open **http://127.0.0.1:8788/** to approve/reject queued AI actions and test rules live.

### Wrap Any Python / MCP Tool
```python
from agent_gate import AgentGate, ApprovalRequiredError, PolicyDeniedError

gate = AgentGate("agent_gate.sqlite")

@gate.guard("send_email", actor="outreach-bot", target_arg="to")
def send_email(to: str, body: str) -> str:
    return f"Sent to {to}"

try:
    send_email(to="client@example.com", body="Invoice reminder")
except ApprovalRequiredError as exc:
    print(f"Queued for human review: {exc.action_id}")
except PolicyDeniedError as exc:
    print(f"Blocked by firewall: {exc.reason}")
```

### Shell Hook / CI Usage
```bash
PYTHONPATH=src python3 -m agent_gate check --type read_file --target README.md   # exit 0
PYTHONPATH=src python3 -m agent_gate check --type send_email --target a@b.com  # exit 2
PYTHONPATH=src python3 -m agent_gate check --type shell_exec --target "rm -rf /"  # exit 3
PYTHONPATH=src python3 -m agent_gate verify                                    # exit 0 if intact
```

### Optional Docker
```bash
docker compose up -d
```

---

## Support the Project

`agent-gate` is **100% free and MIT open-source forever**. If it saved your repo, inbox, or production DB from a runaway AI agent:

<a href="https://buymeacoffee.com/hexaforge" target="_blank"><img src="https://cdn.buymeacoffee.com/buttons/v2/default-yellow.png" alt="Buy Me A Coffee" height="45"></a>

---

## More Open-Source Tools by HexaForge

- [**free-llm-router**](https://github.com/hexaforge-ai/free-llm-router) — 100% free OpenAI-compatible router (zero API keys needed to start, auto `429` failover).
- [**invoice-chaser**](https://github.com/hexaforge-ai/invoice-chaser) — Offline PDF invoice renamer, SQLite/CSV ledger & EN/TR overdue follow-up drafter.
- [**yt-retention-audit**](https://github.com/hexaforge-ai/yt-retention-audit) — Zero-VRAM `ffmpeg`/`ffprobe` YouTube pre-publish retention & color compliance auditor.

Licensed under the [MIT License](LICENSE) © 2026 HexaForge.
