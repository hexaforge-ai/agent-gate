"""Deterministic policy engine for gating AI agent and MCP tool actions."""

from __future__ import annotations

from dataclasses import dataclass, field
import fnmatch
import json
from pathlib import Path
import re
from typing import Any

ALLOW = "allow"
REQUIRE_APPROVAL = "require_approval"
DENY = "deny"
VALID_DECISIONS = (ALLOW, REQUIRE_APPROVAL, DENY)


@dataclass(frozen=True)
class PolicyRule:
    """Single deterministic firewall rule evaluated in order."""

    id: str
    decision: str
    action_types: tuple[str, ...] = ("*",)
    pattern: str = ""
    risk_level: str = "medium"
    reason: str = ""
    _compiled: re.Pattern[str] | None = field(default=None, init=False, repr=False, compare=False)

    def __post_init__(self) -> None:
        if self.decision not in VALID_DECISIONS:
            raise ValueError(f"Invalid decision: {self.decision}")
        if self.pattern:
            object.__setattr__(self, "_compiled", re.compile(self.pattern, re.IGNORECASE))

    def matches(self, action_type: str, target: str) -> bool:
        act = (action_type or "").strip().lower()
        type_ok = any(fnmatch.fnmatch(act, pat.lower()) for pat in self.action_types)
        if not type_ok:
            return False
        if self._compiled is not None:
            return bool(self._compiled.search(target or ""))
        return True

    def to_dict(self) -> dict[str, Any]:
        return {
            "id": self.id,
            "decision": self.decision,
            "action_types": list(self.action_types),
            "pattern": self.pattern,
            "risk_level": self.risk_level,
            "reason": self.reason,
        }


DEFAULT_RULES: tuple[PolicyRule, ...] = (
    # Critical hard denials (evaluated before any allow rule)
    PolicyRule(
        id="deny-destructive-shell",
        decision=DENY,
        action_types=("shell*", "exec*", "bash*", "cmd*"),
        pattern=(
            r"\brm\b(?=[^\n]*(?:\s-[a-z]*r|\s--recursive))(?=[^\n]*(?:\s-[a-z]*f|\s--force))[^\n]*\s+/(?:\s|$|\*)"
            r"|\bfind\s+/\s+[^\n]*-delete\b"
            r"|\bchmod\s+-[a-z]*R[a-z]*\s+777\s+/(?:\s|$|[a-z])"
            r"|\bmkfs\b|\bdd\s+if=|:\(\)\s*\{\s*:\|:&\s*\}\s*;:"
        ),
        risk_level="critical",
        reason="Destructive system command blocked unconditionally.",
    ),
    PolicyRule(
        id="deny-pipe-to-shell",
        decision=DENY,
        action_types=("shell*", "exec*", "bash*", "cmd*"),
        pattern=r"\b(curl|wget)\b[^\n]*\|\s*(sudo\s+)?(ba|z|da)?sh\b",
        risk_level="critical",
        reason="Remote script piped directly into a shell interpreter blocked.",
    ),
    PolicyRule(
        id="deny-sql-drop",
        decision=DENY,
        action_types=("sql*", "db*", "query*", "shell*"),
        pattern=(
            r"\b(DROP(?:\s+|/\*.*?\*/)+(TABLE|DATABASE|SCHEMA)|TRUNCATE(?:\s+|/\*.*?\*/)+TABLE)\b"
            r"|\bDELETE(?:\s+|/\*.*?\*/)+FROM\s+\S+\s+WHERE\s+(?:1\s*=\s*1|true)\b"
        ),
        risk_level="critical",
        reason="Destructive SQL DDL/mass-delete operation blocked.",
    ),
    PolicyRule(
        id="deny-secret-exfil",
        decision=DENY,
        action_types=("*",),
        pattern=(
            r"BEGIN\s+[A-Z ]*PRIVATE\s+KEY"
            r"|(?:^|[\s/'\"=@:])\.env(?:\b|$|\.(?!example\b|sample\b|template\b))"
            r"|/etc/g?shadow"
            r"|\.ssh/(?:id_rsa|id_ed25519|id_ecdsa|id_dsa|authorized_keys)"
            r"|\.aws/credentials"
            r"|application_default_credentials\.json"
            r"|\.kube/config"
            r"|(?:169\.254\.169\.254|metadata\.google\.internal)"
        ),
        risk_level="critical",
        reason="Potential secret, credential file, or cloud metadata SSRF blocked.",
    ),
    # High-risk human approval gates
    PolicyRule(
        id="gate-force-push",
        decision=REQUIRE_APPROVAL,
        action_types=("git*", "shell*", "exec*"),
        pattern=r"\bgit\s+push\b.*(--force(?:-with-lease)?|\s-f\b)",
        risk_level="high",
        reason="Force-push rewrites remote history and requires human approval.",
    ),
    PolicyRule(
        id="gate-external-comms",
        decision=REQUIRE_APPROVAL,
        action_types=("send_email*", "email_send*", "post_social*", "tweet*", "publish*", "webhook*"),
        risk_level="high",
        reason="External communication cannot be undone — human approval required.",
    ),
    PolicyRule(
        id="gate-money-and-prod",
        decision=REQUIRE_APPROVAL,
        action_types=("charge_*", "transfer_*", "payment*", "refund*", "deploy_prod*", "delete_*", "drop_*"),
        risk_level="high",
        reason="Financial, destructive, or production action requires human approval.",
    ),
    # Safe read-only allows
    PolicyRule(
        id="allow-readonly",
        decision=ALLOW,
        action_types=("read_*", "search_*", "list_*", "get_*", "fetch_*", "inspect_*", "audit_*"),
        risk_level="low",
        reason="Read-only inspection allowed by default policy.",
    ),
)


class PolicyEngine:
    """Evaluates AI agent actions deterministically against ordered PolicyRules."""

    def __init__(
        self,
        rules: list[PolicyRule] | tuple[PolicyRule, ...] = DEFAULT_RULES,
        *,
        default_decision: str = REQUIRE_APPROVAL,
    ) -> None:
        if default_decision not in VALID_DECISIONS:
            raise ValueError(f"Invalid default_decision: {default_decision}")
        self.rules: list[PolicyRule] = list(rules)
        self.default_decision = default_decision

    @classmethod
    def from_json_file(cls, path: str | Path) -> PolicyEngine:
        data = json.loads(Path(path).read_text(encoding="utf-8"))
        raw_rules = data.get("rules") or []
        rules = [
            PolicyRule(
                id=str(r["id"]),
                decision=str(r["decision"]),
                action_types=tuple(r.get("action_types") or ("*",)),
                pattern=str(r.get("pattern") or ""),
                risk_level=str(r.get("risk_level") or "medium"),
                reason=str(r.get("reason") or ""),
            )
            for r in raw_rules
        ]
        default_dec = str(data.get("default_decision") or REQUIRE_APPROVAL)
        return cls(rules=rules, default_decision=default_dec)

    def evaluate(self, action_type: str, target: str = "") -> dict[str, Any]:
        for rule in self.rules:
            if rule.matches(action_type, target):
                return {
                    "decision": rule.decision,
                    "rule_id": rule.id,
                    "risk_level": rule.risk_level,
                    "reason": rule.reason or f"Matched rule {rule.id}",
                }
        return {
            "decision": self.default_decision,
            "rule_id": "default-fail-safe",
            "risk_level": "medium" if self.default_decision == REQUIRE_APPROVAL else "low",
            "reason": "No explicit rule matched — fail-safe default applied.",
        }

    def export_rules(self) -> list[dict[str, Any]]:
        return [r.to_dict() for r in self.rules]
