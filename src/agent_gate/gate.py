"""High-level AgentGate firewall API and @gate.guard decorator."""

from __future__ import annotations

from functools import wraps
from pathlib import Path
from typing import Any, Callable, TypeVar

from .policy import ALLOW, DENY, REQUIRE_APPROVAL, PolicyEngine
from .store import GateStore

DEFAULT_COFFEE_URL = "https://buymeacoffee.com/hexaforge"
F = TypeVar("F", bound=Callable[..., Any])


class PolicyDeniedError(RuntimeError):
    """Raised when an AI agent action is hard-blocked by policy."""

    def __init__(self, reason: str, rule_id: str = "") -> None:
        super().__init__(reason)
        self.reason = reason
        self.rule_id = rule_id


class ApprovalRequiredError(RuntimeError):
    """Raised when an AI agent action is queued pending human approval."""

    def __init__(self, action_id: str, reason: str, rule_id: str = "") -> None:
        super().__init__(f"Approval required ({action_id}): {reason}")
        self.action_id = action_id
        self.reason = reason
        self.rule_id = rule_id


class AgentGate:
    """Human-in-the-loop firewall for Python AI agents, workflows, and MCP tools."""

    def __init__(
        self,
        db_path: str | Path = "agent_gate.sqlite",
        policy: PolicyEngine | None = None,
        *,
        coffee_url: str = DEFAULT_COFFEE_URL,
    ) -> None:
        self.store = GateStore(db_path=db_path)
        self.policy = policy or PolicyEngine()
        self.coffee_url = coffee_url

    def evaluate(
        self,
        action_type: str,
        target: str = "",
        *,
        payload: dict[str, Any] | None = None,
        actor: str = "agent",
    ) -> dict[str, Any]:
        """Evaluate an agent action, append to SHA-256 audit log, and enqueue if approval required."""
        verdict = self.policy.evaluate(action_type, target)
        decision = verdict["decision"]
        action_id = None

        if decision == REQUIRE_APPROVAL:
            queued = self.store.enqueue_action(
                actor=actor,
                action_type=action_type,
                target=target,
                payload=payload,
                rule_id=verdict["rule_id"],
                risk_level=verdict["risk_level"],
                reason=verdict["reason"],
            )
            action_id = queued["id"]

        audit = self.store.record_audit(
            actor=actor,
            action_type=action_type,
            decision=decision,
            rule_id=verdict["rule_id"],
            target=target,
            note=(f"queued={action_id} " if action_id else "") + verdict["reason"],
        )
        return {
            "ok": True,
            "decision": decision,
            "rule_id": verdict["rule_id"],
            "risk_level": verdict["risk_level"],
            "reason": verdict["reason"],
            "action_id": action_id,
            "audit_seq": audit["seq"],
        }

    def guard(
        self,
        action_type: str,
        *,
        actor: str = "agent",
        target_arg: str | None = None,
    ) -> Callable[[F], F]:
        """Decorator that enforces policy checks before executing any Python tool function."""

        def decorator(fn: F) -> F:
            @wraps(fn)
            def wrapper(*args: Any, **kwargs: Any) -> Any:
                target = ""
                if target_arg and target_arg in kwargs:
                    target = str(kwargs[target_arg])
                elif args:
                    target = str(args[0])

                res = self.evaluate(
                    action_type,
                    target=target,
                    payload={"function": fn.__name__, "args_count": len(args), "kwargs_keys": sorted(kwargs.keys())},
                    actor=actor,
                )
                if res["decision"] == DENY:
                    raise PolicyDeniedError(res["reason"], rule_id=res["rule_id"])
                if res["decision"] == REQUIRE_APPROVAL:
                    raise ApprovalRequiredError(str(res["action_id"]), res["reason"], rule_id=res["rule_id"])
                return fn(*args, **kwargs)

            return wrapper  # type: ignore[return-value]

        return decorator

    def approve(self, action_id: str, note: str = "") -> dict[str, Any]:
        return self.store.decide_action(action_id, approve=True, note=note)

    def reject(self, action_id: str, note: str = "") -> dict[str, Any]:
        return self.store.decide_action(action_id, approve=False, note=note)

    def verify_audit(self) -> dict[str, Any]:
        return self.store.verify_chain()
