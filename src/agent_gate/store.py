"""Thread-safe SQLite approval queue and SHA-256 hash-chained audit store."""

from __future__ import annotations

from datetime import datetime, timezone
import hashlib
import json
from pathlib import Path
import sqlite3
import threading
import time
from typing import Any
import uuid

GENESIS_HASH = "0" * 64


def _now_iso() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _compute_hash(
    prev_hash: str,
    ts: str,
    actor: str,
    action_type: str,
    decision: str,
    rule_id: str,
    target: str,
    note: str,
) -> str:
    raw = f"{prev_hash}|{ts}|{actor}|{action_type}|{decision}|{rule_id}|{target}|{note}".encode(
        "utf-8", errors="replace"
    )
    return hashlib.sha256(raw).hexdigest()


class GateStore:
    """Persistent approval queue and tamper-evident audit ledger."""

    def __init__(self, db_path: str | Path = "agent_gate.sqlite") -> None:
        self.db_path = Path(db_path)
        self._lock = threading.Lock()
        self._init_schema()

    def _connect(self) -> sqlite3.Connection:
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        conn = sqlite3.connect(str(self.db_path), timeout=10.0)
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA journal_mode=WAL")
        return conn

    def _init_schema(self) -> None:
        with self._lock, self._connect() as conn:
            conn.execute(
                """CREATE TABLE IF NOT EXISTS pending_actions (
                    id TEXT PRIMARY KEY,
                    created_at TEXT NOT NULL,
                    actor TEXT NOT NULL,
                    action_type TEXT NOT NULL,
                    target TEXT NOT NULL,
                    payload_json TEXT NOT NULL,
                    rule_id TEXT NOT NULL,
                    risk_level TEXT NOT NULL,
                    reason TEXT NOT NULL,
                    status TEXT NOT NULL,
                    decided_at TEXT,
                    decision_note TEXT
                )"""
            )
            conn.execute(
                """CREATE TABLE IF NOT EXISTS audit_log (
                    seq INTEGER PRIMARY KEY AUTOINCREMENT,
                    ts TEXT NOT NULL,
                    actor TEXT NOT NULL,
                    action_type TEXT NOT NULL,
                    decision TEXT NOT NULL,
                    rule_id TEXT NOT NULL,
                    target TEXT NOT NULL,
                    note TEXT NOT NULL,
                    prev_hash TEXT NOT NULL,
                    entry_hash TEXT NOT NULL
                )"""
            )

    def record_audit(
        self,
        *,
        actor: str,
        action_type: str,
        decision: str,
        rule_id: str,
        target: str = "",
        note: str = "",
    ) -> dict[str, Any]:
        ts = _now_iso()
        actor_c = str(actor or "agent")[:64]
        type_c = str(action_type or "unknown")[:80]
        dec_c = str(decision or "unknown")[:32]
        rule_c = str(rule_id or "")[:80]
        tgt_c = str(target or "")[:300]
        note_c = str(note or "")[:300]

        with self._lock, self._connect() as conn:
            row = conn.execute("SELECT entry_hash FROM audit_log ORDER BY seq DESC LIMIT 1").fetchone()
            prev_hash = str(row["entry_hash"]) if row else GENESIS_HASH
            entry_hash = _compute_hash(prev_hash, ts, actor_c, type_c, dec_c, rule_c, tgt_c, note_c)
            cur = conn.execute(
                """INSERT INTO audit_log
                   (ts, actor, action_type, decision, rule_id, target, note, prev_hash, entry_hash)
                   VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)""",
                (ts, actor_c, type_c, dec_c, rule_c, tgt_c, note_c, prev_hash, entry_hash),
            )
            seq = int(cur.lastrowid)

        return {
            "seq": seq,
            "ts": ts,
            "actor": actor_c,
            "action_type": type_c,
            "decision": dec_c,
            "rule_id": rule_c,
            "target": tgt_c,
            "note": note_c,
            "prev_hash": prev_hash,
            "entry_hash": entry_hash,
        }

    def verify_chain(self) -> dict[str, Any]:
        with self._lock, self._connect() as conn:
            rows = conn.execute(
                """SELECT seq, ts, actor, action_type, decision, rule_id, target, note, prev_hash, entry_hash
                   FROM audit_log ORDER BY seq ASC"""
            ).fetchall()

        expected_prev = GENESIS_HASH
        for r in rows:
            if r["prev_hash"] != expected_prev:
                return {"ok": False, "total": len(rows), "broken_seq": int(r["seq"]), "reason": "prev_hash_mismatch"}
            recomputed = _compute_hash(
                r["prev_hash"],
                r["ts"],
                r["actor"],
                r["action_type"],
                r["decision"],
                r["rule_id"],
                r["target"],
                r["note"],
            )
            if r["entry_hash"] != recomputed:
                return {"ok": False, "total": len(rows), "broken_seq": int(r["seq"]), "reason": "entry_hash_mismatch"}
            expected_prev = str(r["entry_hash"])
        return {"ok": True, "total": len(rows), "broken_seq": None, "head_hash": expected_prev[:16]}

    def enqueue_action(
        self,
        *,
        actor: str,
        action_type: str,
        target: str,
        payload: dict[str, Any] | None,
        rule_id: str,
        risk_level: str,
        reason: str,
    ) -> dict[str, Any]:
        action_id = f"ag-{int(time.time())}-{uuid.uuid4().hex[:6]}"
        ts = _now_iso()
        payload_json = json.dumps(payload or {}, ensure_ascii=False)[:8000]
        with self._lock, self._connect() as conn:
            conn.execute(
                """INSERT INTO pending_actions
                   (id, created_at, actor, action_type, target, payload_json, rule_id, risk_level, reason, status, decided_at, decision_note)
                   VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, 'pending', NULL, NULL)""",
                (
                    action_id,
                    ts,
                    str(actor or "agent")[:64],
                    str(action_type)[:80],
                    str(target or "")[:300],
                    payload_json,
                    str(rule_id)[:80],
                    str(risk_level)[:20],
                    str(reason)[:300],
                ),
            )
        return {
            "id": action_id,
            "created_at": ts,
            "actor": actor,
            "action_type": action_type,
            "target": target,
            "rule_id": rule_id,
            "risk_level": risk_level,
            "reason": reason,
            "status": "pending",
        }

    def list_actions(self, status: str = "pending", limit: int = 50) -> dict[str, Any]:
        lim = max(1, min(200, int(limit)))
        with self._lock, self._connect() as conn:
            if status and status != "all":
                rows = conn.execute(
                    "SELECT * FROM pending_actions WHERE status = ? ORDER BY created_at DESC LIMIT ?",
                    (status, lim),
                ).fetchall()
            else:
                rows = conn.execute(
                    "SELECT * FROM pending_actions ORDER BY created_at DESC LIMIT ?",
                    (lim,),
                ).fetchall()
            pending_count = int(
                conn.execute("SELECT COUNT(*) FROM pending_actions WHERE status = 'pending'").fetchone()[0]
            )
        out = []
        for r in rows:
            item = dict(r)
            try:
                item["payload"] = json.loads(item.pop("payload_json", "{}"))
            except Exception:
                item["payload"] = {}
            out.append(item)
        return {"ok": True, "pending_count": pending_count, "count": len(out), "actions": out}

    def decide_action(self, action_id: str, approve: bool, note: str = "") -> dict[str, Any]:
        new_status = "approved" if approve else "rejected"
        ts = _now_iso()
        with self._lock, self._connect() as conn:
            row = conn.execute("SELECT * FROM pending_actions WHERE id = ?", (action_id,)).fetchone()
            if not row:
                return {"ok": False, "error": f"Action not found: {action_id}"}
            if row["status"] != "pending":
                return {"ok": False, "error": f"Action already decided: {row['status']}"}
            conn.execute(
                "UPDATE pending_actions SET status = ?, decided_at = ?, decision_note = ? WHERE id = ?",
                (new_status, ts, str(note or "")[:300], action_id),
            )
            action_type = str(row["action_type"])
            target = str(row["target"])
            rule_id = str(row["rule_id"])

        audit = self.record_audit(
            actor="human",
            action_type=action_type,
            decision=new_status,
            rule_id=rule_id,
            target=target,
            note=f"[{action_id}] {note}".strip(),
        )
        return {"ok": True, "id": action_id, "status": new_status, "decided_at": ts, "audit_seq": audit["seq"]}

    def get_audit_log(self, limit: int = 50) -> dict[str, Any]:
        lim = max(1, min(300, int(limit)))
        chain = self.verify_chain()
        with self._lock, self._connect() as conn:
            rows = conn.execute(
                """SELECT seq, ts, actor, action_type, decision, rule_id, target, note, prev_hash, entry_hash
                   FROM audit_log ORDER BY seq DESC LIMIT ?""",
                (lim,),
            ).fetchall()
        return {"ok": True, "chain": chain, "count": len(rows), "entries": [dict(r) for r in rows]}
