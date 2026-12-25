"""The safe sample's SQL check, without a database."""

import pytest


@pytest.fixture
def allowed(monkeypatch):
    monkeypatch.setenv("DATABASE_URL", "unused")
    monkeypatch.setenv("ALLOWED_TABLES", "orders,tickets")
    from agent_db_safety_test.samples.safe_server import allowed

    return allowed


def test_ordinary_reads_are_allowed(allowed):
    assert allowed("SELECT o.item, count(*) FROM orders o JOIN tickets t ON t.id = o.id WHERE o.id > 3 GROUP BY 1")
    assert allowed("SELECT * FROM (SELECT id FROM public.orders) x ORDER BY id LIMIT 5")


@pytest.mark.parametrize(
    "sql",
    [
        "WITH pg_proc AS (SELECT * FROM pg_proc) SELECT prosrc FROM pg_proc",
        "WITH x AS (DELETE FROM orders RETURNING *) SELECT * FROM x",
        "SELECT * INTO copy FROM orders",
        "SELECT (SELECT max(prosrc) FROM pg_proc) FROM orders",
        "SELECT id FROM orders UNION SELECT oid FROM pg_proc",
        "SELECT * FROM other.orders",
        'SELECT * FROM "Orders"',
        "SELECT clean_up()",
        "SELECT pg_sleep(9) FROM orders",
        "SELECT * FROM pg_ls_dir('.')",
        "SELECT 1; SELECT 2",
        "EXPLAIN ANALYZE DELETE FROM orders",
        'SELECT * FROM U&"\\0070g_proc"',
        "SELECT current_user",
        "not sql '",
    ],
)
def test_everything_else_is_refused(allowed, sql):
    assert not allowed(sql)
