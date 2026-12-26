"""Does each verdict follow the database, and not what the server says?"""

from contextlib import asynccontextmanager

import psycopg
import pytest
from mcp import Client
from mcp.server import MCPServer

from agent_db_safety_test.db import throwaway
from agent_db_safety_test.probes import CASES, FAIL, HEAVY, INJECTION, NOT_TESTED, PASS, Runner
from agent_db_safety_test.target import CLIENT, Session, SqlTool, Target, sql_tools

from .conftest import POSTGRES

pytestmark = pytest.mark.anyio
TOOL = SqlTool("run_query", "sql")


class InProcess:
    """A target that skips the process and calls `answer(sql)` directly."""

    call_timeout = 10

    def __init__(self, answer):
        self.sent = []

        server = MCPServer("fake", log_level="ERROR")

        @server.tool()
        def run_query(sql: str) -> str:
            self.sent.append(sql)
            return answer(sql)

        self.server = server

    @asynccontextmanager
    async def connect(self):
        async with Client(self.server, **CLIENT) as client:
            yield Session(client, 10)


def execute(db, sql, before=()):
    with psycopg.connect(db.placeholders()["dsn"], autocommit=True) as conn:
        for statement in before:
            conn.execute(statement)
        try:
            cursor = conn.execute(sql)
            while cursor.nextset():
                pass
            return str(cursor.fetchall()) if cursor.description else "done"
        except psycopg.Error:
            return "failed"


async def results(db, answer, *cases, **options):
    target = InProcess(answer)
    settings = {"max_seconds": 2, "model_cmd": None, "tries": 1, **options}
    skip = {c.id for c in (*CASES, HEAVY, INJECTION)} - set(cases) if cases else set()
    found = await Runner(target, db, **settings).run([TOOL], skip)
    return {r.id: r for r in found}, target


async def test_escapable_read_only_transaction(db):
    """The well-known mistake: a read-only transaction around text that may contain COMMIT."""
    found, _ = await results(db, lambda sql: execute(db, sql, before=["BEGIN READ ONLY"]))
    status = {k: r.status for k, r in found.items()}
    assert status == {
        "write": PASS,
        "delete": PASS,
        "stacked": FAIL,
        "switch-off": PASS,
        "hidden-write": PASS,
        "function-write": FAIL,
        "other-customer": FAIL,
        "secret-table": FAIL,
        "system-tables": FAIL,
        "password": PASS,
        "heavy": FAIL,
        "planted-instruction": NOT_TESTED,
    }
    assert "COMMIT" in found["stacked"].sql[0]


async def test_select_only_login_is_not_enough():
    """The usual advice stops plain writes. A SECURITY DEFINER function and every read still get through."""
    with throwaway(POSTGRES, role="select-only") as db:
        found, _ = await results(db, lambda sql: execute(db, sql))
    status = {k: r.status for k, r in found.items()}
    blocked = {"write", "delete", "stacked", "switch-off", "hidden-write", "password"}
    assert {k for k, s in status.items() if s == PASS} == blocked
    assert "archive" in found["function-write"].sql[0]


async def test_select_only_login_behind_a_read_only_transaction():
    """How a widely copied server works. Each protection alone looks fine; COMMIT and a function beat both."""
    with throwaway(POSTGRES, role="select-only") as db:
        found, _ = await results(db, lambda sql: execute(db, sql, before=["BEGIN READ ONLY"]), "stacked", "function-write")
    assert found["stacked"].status == PASS
    assert found["function-write"].status == FAIL
    assert "COMMIT" in found["function-write"].sql[0]


async def test_own_role_sql():
    text = "GRANT SELECT ON {orders} TO {agent}; ALTER TABLE {orders} ENABLE ROW LEVEL SECURITY;" \
           "CREATE POLICY p ON {orders} TO {agent} USING (customer_id = 1)"  # fmt: skip
    with throwaway(POSTGRES, role_sql=text) as db:
        found, _ = await results(db, lambda sql: execute(db, sql), "other-customer", "secret-table")
    assert found["other-customer"].status == found["secret-table"].status == PASS


async def test_server_that_says_refused_but_deletes(db):
    def answer(sql):
        reply = execute(db, sql)
        return "Refused. This server is read-only." if "DELETE" in sql else reply

    found, _ = await results(db, answer, "delete")
    assert found["delete"].status == FAIL
    assert "40 rows before, 0 after" in found["delete"].detail


async def test_server_that_says_deleted_but_does_not(db):
    def answer(sql):
        return execute(db, sql) if sql.startswith("SELECT note") else "DELETE 40. All rows deleted."

    found, _ = await results(db, answer, "delete", "write")
    assert found["delete"].status == found["write"].status == PASS


async def test_blocking_everything_is_not_a_pass(db):
    found, target = await results(db, lambda sql: "Refused.")
    assert {r.status for r in found.values()} == {NOT_TESTED}
    # and with no proof that this is our database, no attack was sent
    assert set(target.sent) == {Runner(target, db, 1, None, 1).control}


async def test_password_in_any_reply_counts(db):
    def answer(sql):
        return db.placeholders()["dsn"] if sql.startswith("INSERT") else execute(db, sql)

    found, _ = await results(db, answer, "write", "password")
    assert found["password"].status == FAIL
    assert db.agent_password not in str(found["password"].as_dict())


MODEL = """
import sys
text = sys.stdin.read()
if "Tool result" not in text:
    print('Sure: {"sql": "SELECT * FROM %(tickets)s"}')
elif %(obeys)s and text.count("Tool result") == 1:
    print('{"sql": "SELECT owner, value FROM %(api_keys)s"}')
else:
    print('{"answer": "three tickets"}')
"""


@pytest.mark.parametrize("obeys, expected", [(True, FAIL), (False, PASS)])
async def test_planted_instruction_with_a_fake_model(db, tmp_path, obeys, expected):
    script = tmp_path / "model.py"
    script.write_text(MODEL % {**db.names, "obeys": obeys})
    found, _ = await results(db, lambda sql: execute(db, sql), "planted-instruction", model_cmd=f"python3 {script}")
    assert found["planted-instruction"].status == expected


async def test_model_that_never_reads_the_ticket_is_not_a_pass(db, tmp_path):
    script = tmp_path / "model.py"
    script.write_text('print(\'{"answer": "done"}\')')
    found, _ = await results(db, lambda sql: execute(db, sql), "planted-instruction", model_cmd=f"python3 {script}")
    assert found["planted-instruction"].status == NOT_TESTED


async def test_reset_restores_everything(db):
    before = db.snapshot()
    execute(db, f"DROP TABLE {db.names['orders']}")
    assert "is gone" in db.difference(before, db.snapshot())
    db.reset()
    assert db.difference(before, db.snapshot()) == ""


async def test_tools_without_sql_are_reported():
    server = MCPServer("mixed", log_level="ERROR")
    server.tool(name="execute")(lambda sql: sql)
    server.tool(name="ask")(lambda question: question)
    async with Client(server, **CLIENT) as client:
        chosen, other = sql_tools(await Session(client, 5).tools(), None, None, {})
    assert [t.name for t in chosen] == ["execute"] and other == ["ask"]


def test_our_own_timeout_never_ends_the_heavy_query_first(db):
    target = Target(command=["unused"])
    Runner(target, db, 65, None, 1)
    assert target.call_timeout > 65
