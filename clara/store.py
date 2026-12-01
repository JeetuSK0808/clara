"""
State so CLARA is a *monitor*, not a one-shot.

Every (certificate, domain) CLARA has ever scored is remembered, so a re-run
only surfaces newly-issued look-alikes. That is what turns "search crt.sh" into
"watch for new impersonation as it appears".
"""
from __future__ import annotations

import json
import os
import sqlite3
from datetime import datetime, timezone


def _now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


class Store:
    def __init__(self, path: str):
        self.path = path
        os.makedirs(os.path.dirname(os.path.abspath(path)) or ".", exist_ok=True)
        self.db = sqlite3.connect(path)
        self.db.row_factory = sqlite3.Row
        self._init()

    def _init(self) -> None:
        self.db.executescript(
            """
            CREATE TABLE IF NOT EXISTS seen (
                cert_id   INTEGER NOT NULL,
                domain    TEXT    NOT NULL,
                brand     TEXT    NOT NULL,
                score     INTEGER NOT NULL,
                severity  TEXT    NOT NULL,
                reasons   TEXT    NOT NULL,
                issuer    TEXT,
                not_before TEXT,
                unicode_form TEXT,
                reported  INTEGER NOT NULL DEFAULT 1,
                first_seen TEXT NOT NULL,
                PRIMARY KEY (cert_id, domain)
            );
            CREATE TABLE IF NOT EXISTS runs (
                id        INTEGER PRIMARY KEY AUTOINCREMENT,
                ts        TEXT NOT NULL,
                brands    INTEGER NOT NULL,
                certs     INTEGER NOT NULL,
                new_alerts INTEGER NOT NULL,
                source    TEXT
            );
            CREATE INDEX IF NOT EXISTS ix_seen_sev ON seen(severity);
            CREATE INDEX IF NOT EXISTS ix_seen_first ON seen(first_seen);
            """
        )
        self.db.commit()

    def is_seen(self, cert_id: int, domain: str) -> bool:
        cur = self.db.execute(
            "SELECT 1 FROM seen WHERE cert_id=? AND domain=?", (cert_id, domain)
        )
        return cur.fetchone() is not None

    def record_alert(self, alert: dict) -> None:
        self.db.execute(
            """INSERT OR IGNORE INTO seen
               (cert_id, domain, brand, score, severity, reasons, issuer,
                not_before, unicode_form, reported, first_seen)
               VALUES (?,?,?,?,?,?,?,?,?,1,?)""",
            (
                alert["cert_id"], alert["domain"], alert["brand"], alert["score"],
                alert["severity"], json.dumps(alert["reasons"]), alert.get("issuer", ""),
                alert.get("not_before", ""), alert.get("unicode_form", ""), _now(),
            ),
        )
        self.db.commit()

    def mark_seen(self, cert_id: int, domain: str, brand: str, score: int,
                  severity: str, reasons: list[str], **extra) -> None:
        """Remember a scored candidate even if it was below the alert line."""
        self.db.execute(
            """INSERT OR IGNORE INTO seen
               (cert_id, domain, brand, score, severity, reasons, issuer,
                not_before, unicode_form, reported, first_seen)
               VALUES (?,?,?,?,?,?,?,?,?,0,?)""",
            (cert_id, domain, brand, score, severity, json.dumps(reasons),
             extra.get("issuer", ""), extra.get("not_before", ""),
             extra.get("unicode_form", ""), _now()),
        )
        self.db.commit()

    def record_run(self, brands: int, certs: int, new_alerts: int, source: str) -> int:
        cur = self.db.execute(
            "INSERT INTO runs (ts, brands, certs, new_alerts, source) VALUES (?,?,?,?,?)",
            (_now(), brands, certs, new_alerts, source),
        )
        self.db.commit()
        return cur.lastrowid

    def recent_alerts(self, limit: int = 100, min_severity: str = "medium") -> list[dict]:
        order = {"low": 0, "medium": 1, "high": 2}
        floor = order.get(min_severity, 1)
        rows = self.db.execute(
            "SELECT * FROM seen WHERE reported=1 ORDER BY first_seen DESC LIMIT ?",
            (limit * 4,),
        ).fetchall()
        out = []
        for r in rows:
            if order.get(r["severity"], 0) < floor:
                continue
            d = dict(r)
            d["reasons"] = json.loads(d["reasons"])
            out.append(d)
            if len(out) >= limit:
                break
        return out

    def close(self) -> None:
        self.db.close()
