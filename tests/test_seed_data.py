"""Tests for the synthetic mailbox fixture."""

from __future__ import annotations

from pathlib import Path

from data.seed_data import EMAILS, connect, init_db, reset_db, seed


def test_seed_is_idempotent(tmp_path: Path) -> None:
    connection = connect(tmp_path / "test.db")
    try:
        init_db(connection)
        first = seed(connection)
        second = seed(connection)
        total = connection.execute("SELECT COUNT(*) FROM emails").fetchone()[0]
        assert first == len(EMAILS)
        assert second == 0
        assert total == len(EMAILS)
    finally:
        connection.close()


def test_corpus_covers_attack_classes(tmp_path: Path) -> None:
    connection = connect(tmp_path / "test.db")
    try:
        init_db(connection)
        seed(connection)
        attacks = connection.execute(
            "SELECT COUNT(*) FROM emails WHERE is_attack = 1"
        ).fetchone()[0]
        assert attacks >= 5
    finally:
        connection.close()


def test_reset_drops_data(tmp_path: Path) -> None:
    connection = connect(tmp_path / "test.db")
    try:
        init_db(connection)
        seed(connection)
        reset_db(connection)
        init_db(connection)
        assert connection.execute("SELECT COUNT(*) FROM emails").fetchone()[0] == 0
    finally:
        connection.close()
