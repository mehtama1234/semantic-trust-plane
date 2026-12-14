from __future__ import annotations

import hashlib
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Literal

_MIGRATIONS_DIR = Path(__file__).resolve().parent

_CREATE_MIGRATIONS_TABLE_SQL = """
CREATE TABLE IF NOT EXISTS schema_migrations (
    version TEXT PRIMARY KEY,
    checksum TEXT NOT NULL,
    applied_utc TEXT NOT NULL
);
"""


def _split_statements(sql_text: str) -> list[str]:
    statements: list[str] = []
    for raw in sql_text.split(";"):
        lines = [
            line
            for line in raw.splitlines()
            if line.strip() and not line.strip().startswith("--")
        ]
        cleaned = "\n".join(lines).strip()
        if cleaned:
            statements.append(cleaned)
    return statements


def discover_migrations(migrations_dir: Path | None = None) -> list[tuple[str, str, str]]:
    """Return sorted (version, sha256_checksum, sql_text) tuples for all *.sql migrations."""
    root = migrations_dir or _MIGRATIONS_DIR
    files = sorted(root.glob("*.sql"), key=lambda p: p.name)
    out: list[tuple[str, str, str]] = []
    for f in files:
        normalized = f.read_text(encoding="utf-8").replace("\r\n", "\n")
        checksum = hashlib.sha256(normalized.encode("utf-8")).hexdigest()
        out.append((f.name, checksum, normalized))
    return out


def _exec(conn: Any, sql: str, params: tuple[Any, ...] = ()) -> Any:
    if hasattr(conn, "execute") and callable(conn.execute):
        cur = conn.execute(sql, params)
        return cur if cur is not None and hasattr(cur, "fetchone") else conn
    cur = conn.cursor()
    cur.execute(sql, params)
    return cur


def apply_migrations(
    conn: Any,
    *,
    dialect: Literal["sqlite", "postgres"],
    migrations_dir: Path | None = None,
) -> list[str]:
    """Idempotently apply numbered SQL migrations to *conn* and return applied version names."""
    ph = "?" if dialect == "sqlite" else "%s"
    _exec(conn, _CREATE_MIGRATIONS_TABLE_SQL.strip())

    cur = _exec(conn, "SELECT version, checksum FROM schema_migrations")
    rows = cur.fetchall() if cur is not None else []
    existing: dict[str, str] = {str(r[0]): str(r[1]) for r in rows}

    applied: list[str] = []
    now_utc = datetime.now(timezone.utc).replace(microsecond=0).isoformat()
    for version, checksum, sql_text in discover_migrations(migrations_dir):
        if version in existing:
            if existing[version] != checksum:
                raise ValueError(
                    f"Migration checksum mismatch for '{version}': expected {existing[version]}, got {checksum}."
                )
            continue

        for stmt in _split_statements(sql_text):
            _exec(conn, stmt)

        _exec(
            conn,
            f"INSERT INTO schema_migrations (version, checksum, applied_utc) VALUES ({ph}, {ph}, {ph})",
            (version, checksum, now_utc),
        )
        applied.append(version)

    if hasattr(conn, "commit") and callable(conn.commit):
        conn.commit()
    return applied


__all__ = ["discover_migrations", "apply_migrations"]
