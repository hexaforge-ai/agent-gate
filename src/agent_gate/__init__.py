"""agent-gate: Zero-dependency Human-in-the-Loop Firewall & Audit Trail for AI Agents."""

__version__ = "0.1.0"
__all__ = ["__version__", "AgentGate", "ApprovalRequiredError", "PolicyDeniedError", "PolicyEngine"]

from .gate import AgentGate, ApprovalRequiredError, PolicyDeniedError
from .policy import PolicyEngine
