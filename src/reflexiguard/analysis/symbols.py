"""In-memory and optional SQLite-backed symbol index for extracted AST units."""

from __future__ import annotations

import sqlite3
import threading
from collections.abc import Sequence
from dataclasses import dataclass
from pathlib import Path
from types import TracebackType

from reflexiguard.core.models import ChangedUnit


@dataclass(frozen=True, slots=True)
class SymbolEntry:
    """Indexed structural symbol record for fingerprint stability and lookups."""

    file_path: str
    symbol_name: str
    symbol_kind: str
    language: str
    line_start: int
    line_end: int
    ast_sha256: str | None
    content_sha256: str


class SymbolIndex:
    """Thread-safe symbol index backed by memory and optionally an isolated SQLite DB."""

    def __init__(self, db_path: Path | None = None) -> None:
        self._lock = threading.RLock()
        self._by_file: dict[str, list[SymbolEntry]] = {}
        self._conn: sqlite3.Connection | None = None
        if db_path is not None:
            db_path.parent.mkdir(parents=True, exist_ok=True)
            self._conn = sqlite3.connect(str(db_path), check_same_thread=False)
            self._conn.row_factory = sqlite3.Row
            self._init_schema()

    def _init_schema(self) -> None:
        assert self._conn is not None
        with self._lock:
            self._conn.execute("PRAGMA journal_mode=WAL;")
            self._conn.execute(
                """
                CREATE TABLE IF NOT EXISTS symbol_index (
                    file_path TEXT NOT NULL,
                    symbol_name TEXT NOT NULL,
                    symbol_kind TEXT NOT NULL,
                    language TEXT NOT NULL,
                    line_start INTEGER NOT NULL,
                    line_end INTEGER NOT NULL,
                    ast_sha256 TEXT,
                    content_sha256 TEXT NOT NULL,
                    PRIMARY KEY (file_path, symbol_name, line_start)
                );
                """
            )
            self._conn.commit()

    def __enter__(self) -> SymbolIndex:
        return self

    def __exit__(
        self,
        exc_type: type[BaseException] | None,
        exc_val: BaseException | None,
        exc_tb: TracebackType | None,
    ) -> None:
        self.close()

    def close(self) -> None:
        """Close optional SQLite connection cleanly."""
        with self._lock:
            if self._conn is not None:
                self._conn.close()
                self._conn = None

    def upsert_units(self, file_path: str, units: Sequence[ChangedUnit]) -> int:
        """Replace indexed named symbols for `file_path` from extracted ChangedUnits."""
        entries = [
            SymbolEntry(
                file_path=file_path,
                symbol_name=unit.symbol_name,
                symbol_kind=unit.symbol_kind or "symbol",
                language=unit.language,
                line_start=unit.line_start,
                line_end=unit.line_end,
                ast_sha256=unit.ast_sha256,
                content_sha256=unit.content_sha256,
            )
            for unit in units
            if unit.symbol_name
        ]
        with self._lock:
            self._by_file[file_path] = entries
            if self._conn is not None:
                self._conn.execute("DELETE FROM symbol_index WHERE file_path = ?", (file_path,))
                self._conn.executemany(
                    """
                    INSERT OR REPLACE INTO symbol_index (
                        file_path, symbol_name, symbol_kind, language,
                        line_start, line_end, ast_sha256, content_sha256
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    [
                        (
                            e.file_path,
                            e.symbol_name,
                            e.symbol_kind,
                            e.language,
                            e.line_start,
                            e.line_end,
                            e.ast_sha256,
                            e.content_sha256,
                        )
                        for e in entries
                    ],
                )
                self._conn.commit()
        return len(entries)

    def find_by_file(self, file_path: str) -> list[SymbolEntry]:
        """Return indexed symbols for `file_path` ordered by start line."""
        with self._lock:
            if file_path in self._by_file:
                return list(self._by_file[file_path])
            if self._conn is not None:
                rows = self._conn.execute(
                    """
                    SELECT file_path, symbol_name, symbol_kind, language,
                           line_start, line_end, ast_sha256, content_sha256
                    FROM symbol_index
                    WHERE file_path = ?
                    ORDER BY line_start ASC
                    """,
                    (file_path,),
                ).fetchall()
                return [
                    SymbolEntry(
                        file_path=r["file_path"],
                        symbol_name=r["symbol_name"],
                        symbol_kind=r["symbol_kind"],
                        language=r["language"],
                        line_start=r["line_start"],
                        line_end=r["line_end"],
                        ast_sha256=r["ast_sha256"],
                        content_sha256=r["content_sha256"],
                    )
                    for r in rows
                ]
            return []

    def find_enclosing(self, file_path: str, line: int) -> SymbolEntry | None:
        """Return the innermost symbol enclosing `line` in `file_path`."""
        entries = self.find_by_file(file_path)
        candidates = [e for e in entries if e.line_start <= line <= e.line_end]
        if not candidates:
            return None
        return min(candidates, key=lambda e: (e.line_end - e.line_start, e.line_start))

    def search_symbol(self, name_substring: str) -> list[SymbolEntry]:
        """Find symbols whose qualified name contains `name_substring`."""
        needle = name_substring.lower()
        with self._lock:
            if self._conn is not None:
                rows = self._conn.execute(
                    """
                    SELECT file_path, symbol_name, symbol_kind, language,
                           line_start, line_end, ast_sha256, content_sha256
                    FROM symbol_index
                    WHERE lower(symbol_name) LIKE ?
                    ORDER BY file_path ASC, line_start ASC
                    """,
                    (f"%{needle}%",),
                ).fetchall()
                return [
                    SymbolEntry(
                        file_path=r["file_path"],
                        symbol_name=r["symbol_name"],
                        symbol_kind=r["symbol_kind"],
                        language=r["language"],
                        line_start=r["line_start"],
                        line_end=r["line_end"],
                        ast_sha256=r["ast_sha256"],
                        content_sha256=r["content_sha256"],
                    )
                    for r in rows
                ]
            matches: list[SymbolEntry] = []
            for file_entries in self._by_file.values():
                for entry in file_entries:
                    if needle in entry.symbol_name.lower():
                        matches.append(entry)
            return sorted(matches, key=lambda e: (e.file_path, e.line_start))
