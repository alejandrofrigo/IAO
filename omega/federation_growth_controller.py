"""Durable, bounded discovery feedback for federation admission growth.

A zero-growth cycle widens candidate observation on later cycles. It never
raises connection/handshake budgets, bypasses consent, or grants membership.
"""
from __future__ import annotations

import sqlite3
from pathlib import Path
from typing import Any

MAX_DISCOVERY_MULTIPLIER = 4
MAX_DISCOVERY_SCAN = 256


class FederationGrowthController:
    """Persist zero-growth feedback across independent runtime restarts."""

    def __init__(self, database: str | Path):
        self.path = Path(database)
        self.path.parent.mkdir(parents=True, exist_ok=True)
        with self._connect() as connection:
            connection.execute(
                """
                CREATE TABLE IF NOT EXISTS growth_controller (
                    singleton INTEGER PRIMARY KEY CHECK (singleton = 1),
                    zero_growth_streak INTEGER NOT NULL,
                    discovery_multiplier INTEGER NOT NULL,
                    cycles_completed INTEGER NOT NULL,
                    last_new_members INTEGER NOT NULL,
                    last_cycle_id TEXT
                )
                """
            )
            columns = {
                row["name"] for row in connection.execute(
                    "PRAGMA table_info(growth_controller)"
                ).fetchall()
            }
            if "discovery_cursor" not in columns:
                connection.execute(
                    "ALTER TABLE growth_controller ADD COLUMN "
                    "discovery_cursor INTEGER NOT NULL DEFAULT 0"
                )
            connection.execute(
                """
                INSERT OR IGNORE INTO growth_controller
                (singleton, zero_growth_streak, discovery_multiplier,
                 cycles_completed, last_new_members, last_cycle_id, discovery_cursor)
                VALUES (1, 0, 1, 0, 0, NULL, 0)
                """
            )

    def _connect(self) -> sqlite3.Connection:
        connection = sqlite3.connect(self.path, timeout=10)
        connection.row_factory = sqlite3.Row
        connection.execute("PRAGMA journal_mode=WAL")
        connection.execute("PRAGMA synchronous=FULL")
        return connection

    def status(self) -> dict[str, Any]:
        with self._connect() as connection:
            row = connection.execute(
                "SELECT * FROM growth_controller WHERE singleton = 1"
            ).fetchone()
        return {
            "zero_growth_streak": int(row["zero_growth_streak"]),
            "discovery_multiplier": int(row["discovery_multiplier"]),
            "cycles_completed": int(row["cycles_completed"]),
            "last_new_members": int(row["last_new_members"]),
            "last_cycle_id": row["last_cycle_id"],
            "discovery_cursor": int(row["discovery_cursor"]),
            "max_discovery_multiplier": MAX_DISCOVERY_MULTIPLIER,
            "max_discovery_scan": MAX_DISCOVERY_SCAN,
        }

    def plan(self, peer_capacity: int) -> dict[str, Any]:
        capacity = max(0, int(peer_capacity))
        state = self.status()
        multiplier = state["discovery_multiplier"]
        scan_limit = min(MAX_DISCOVERY_SCAN, capacity * multiplier)
        return {
            "policy": "DURABLE_ZERO_GROWTH_DISCOVERY_EXPANSION_V1",
            "zero_growth_streak": state["zero_growth_streak"],
            "discovery_multiplier": multiplier,
            "peer_capacity": capacity,
            "candidate_scan_limit": scan_limit,
            "max_candidate_scan_limit": MAX_DISCOVERY_SCAN,
            "connection_and_handshake_budget_unchanged": True,
            "membership_requires_bilateral_consent": True,
            "remote_code_execution": False,
        }

    def select_peer_ids(self, peer_ids: list[str], limit: int) -> dict[str, Any]:
        """Select a fair, restart-safe rotating slice of the current DHT table."""
        if isinstance(limit, bool):
            raise ValueError("DISCOVERY_SCAN_LIMIT_INVALID")
        bounded_limit = max(0, min(MAX_DISCOVERY_SCAN, int(limit)))
        candidates = list(dict.fromkeys(
            peer_id for peer_id in peer_ids
            if isinstance(peer_id, str) and peer_id
        ))
        with self._connect() as connection:
            connection.execute("BEGIN IMMEDIATE")
            row = connection.execute(
                "SELECT discovery_cursor FROM growth_controller WHERE singleton = 1"
            ).fetchone()
            cursor = int(row["discovery_cursor"])
            if not candidates or bounded_limit == 0:
                connection.commit()
                return {
                    "candidate_count_available": len(candidates),
                    "candidate_scan_limit": bounded_limit,
                    "cursor_before": cursor,
                    "cursor_after": cursor,
                    "peer_ids": [],
                    "selected": 0,
                }
            start = cursor % len(candidates)
            selected_count = min(bounded_limit, len(candidates))
            ordered = candidates[start:] + candidates[:start]
            selected = ordered[:selected_count]
            next_cursor = (start + selected_count) % len(candidates)
            connection.execute(
                "UPDATE growth_controller SET discovery_cursor = ? WHERE singleton = 1",
                (next_cursor,),
            )
            connection.commit()
        return {
            "candidate_count_available": len(candidates),
            "candidate_scan_limit": bounded_limit,
            "cursor_before": start,
            "cursor_after": next_cursor,
            "peer_ids": selected,
            "selected": len(selected),
        }

    def record_cycle(
        self, cycle_id: str, *, new_members_admitted: int, peer_capacity: int,
    ) -> dict[str, Any]:
        admitted = max(0, int(new_members_admitted))
        capacity = max(0, int(peer_capacity))
        with self._connect() as connection:
            connection.execute("BEGIN IMMEDIATE")
            row = connection.execute(
                "SELECT zero_growth_streak, discovery_multiplier, cycles_completed "
                "FROM growth_controller WHERE singleton = 1"
            ).fetchone()
            if admitted:
                streak = 0
                multiplier = 1
                outcome = "GROWTH_CONFIRMED_RESET_DISCOVERY_EXPANSION"
            else:
                streak = int(row["zero_growth_streak"]) + 1
                multiplier = min(
                    MAX_DISCOVERY_MULTIPLIER,
                    max(1, int(row["discovery_multiplier"]) + 1),
                )
                outcome = "NO_GROWTH_EXPAND_NEXT_CYCLE_DISCOVERY"
            cycles = int(row["cycles_completed"]) + 1
            connection.execute(
                """
                UPDATE growth_controller
                SET zero_growth_streak = ?, discovery_multiplier = ?,
                    cycles_completed = ?, last_new_members = ?, last_cycle_id = ?
                WHERE singleton = 1
                """,
                (streak, multiplier, cycles, admitted, str(cycle_id)),
            )
            connection.commit()
        return {
            "status": outcome,
            "cycle_id": str(cycle_id),
            "new_members_admitted": admitted,
            "zero_growth_streak": streak,
            "next_discovery_multiplier": multiplier,
            "next_candidate_scan_limit": min(
                MAX_DISCOVERY_SCAN, capacity * multiplier,
            ),
            "cycles_completed": cycles,
            "growth_guaranteed": False,
            "reason": (
                "External peers may reject, be unreachable, or lack the protocol; "
                "the controller only broadens bounded discovery."
            ),
        }
