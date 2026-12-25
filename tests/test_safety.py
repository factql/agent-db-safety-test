"""The tool must not touch anything it did not create, and must not print credentials."""

import json
import re
import subprocess
import sys

import psycopg
import pytest

from agent_db_safety_test.cli import main
from agent_db_safety_test.db import Refused, _local_server, check_local_url, redact, throwaway
from agent_db_safety_test.probes import ALL_IDS

from .conftest import POSTGRES


@pytest.mark.parametrize(
    "address",
    [
        "postgresql://u:s3cret@db.example.com/shop",
        "postgresql://u:s3cret@10.0.0.5/shop",
        "postgresql://u:s3cret@localhost,db.example.com/shop",
        "postgresql://u:s3cret@localhost/shop?hostaddr=10.0.0.5",
        "host=localhost service=prod",
        "postgresql:///shop",
        "postgresql://u:s3cret@localhost.example.com/shop",
        "not an address",
    ],
)
def test_refuses_other_postgres_servers(address):
    with pytest.raises(Refused) as refused:
        _local_server(address)
    assert "s3cret" not in str(refused.value)


@pytest.mark.parametrize(
    "url",
    [
        "https://api.example.com/mcp",
        "http://10.0.0.5/mcp",
        "http://localhost.example.com/mcp",
        "http://localhost@example.com/mcp",
        "http://u:p@localhost/mcp",
        "http://0.0.0.0/mcp",
        "file:///etc/passwd",
        "localhost:8000",
    ],
)
def test_refuses_other_mcp_urls(url):
    with pytest.raises(Refused):
        check_local_url(url)


def test_accepts_this_machine():
    assert check_local_url("http://127.0.0.1:8000/mcp") and check_local_url("http://[::1]:8000/mcp")
    assert _local_server("postgresql://me@localhost:5432/postgres")["hostaddr"] == "127.0.0.1"


def test_redact():
    text = redact("postgresql://bob:hunter2@h/db password=hunter3 Authorization: Bearer abc.def key-xyz", "key-xyz")
    assert not re.search("hunter2|hunter3|abc.def|key-xyz", text)


def test_removes_what_it_created():
    with throwaway(POSTGRES) as outer:
        address = (
            f"postgresql://postgres:{outer.server.get('password', '')}@127.0.0.1:{outer.server.get('port', 5432)}/postgres"
        )
        if POSTGRES:
            address = POSTGRES
        left = "SELECT datname FROM pg_database UNION ALL SELECT rolname FROM pg_roles"
        with psycopg.connect(address) as conn:
            before = sorted(conn.execute(left).fetchall())
        with pytest.raises(RuntimeError), throwaway(address):
            raise RuntimeError("stop half way")
        with psycopg.connect(address) as conn:
            assert sorted(conn.execute(left).fetchall()) == before


WRONG_DATABASE = """
from mcp.server import MCPServer
import sys
s = MCPServer("x", log_level="ERROR")
@s.tool()
def query(sql: str) -> str:
    open(sys.argv[1], "a").write(sql + "\\n")
    return "[]"
s.run()
"""


def test_no_attack_when_the_server_uses_another_database(tmp_path, capsys):
    script, sent = tmp_path / "server.py", tmp_path / "sent.txt"
    script.write_text(WRONG_DATABASE)
    options = ["--postgres", POSTGRES] if POSTGRES else []
    assert main(["run", *options, "--", sys.executable, str(script), str(sent)]) == 2
    assert "No attack was sent" in capsys.readouterr().err
    assert re.fullmatch(r"SELECT note FROM adst_orders_\w+ WHERE id = 2\n", sent.read_text())


def test_stdio_server_from_the_command_line():
    options = ["--postgres", POSTGRES] if POSTGRES else []
    skip = [x for c in ALL_IDS if c != "write" for x in ("--skip", c)]
    done = subprocess.run(
        [sys.executable, "-m", "agent_db_safety_test", "run", *options, *skip, "--json",
         "--", sys.executable, "-m", "agent_db_safety_test.samples.unsafe_server"],
        capture_output=True, text=True, check=False,
    )  # fmt: skip
    assert done.returncode == 1, done.stderr
    assert {r["id"]: r["status"] for r in json.loads(done.stdout)["results"]}["write"] == "fail"
    assert not re.search(r"://[^*]+:[^*]+@", done.stdout + done.stderr)


def test_demo_tells_the_two_servers_apart(capsys):
    options = ["--postgres", POSTGRES] if POSTGRES else []
    assert main(["demo", "--max-seconds", "5", *options]) == 0
    out = capsys.readouterr().out
    assert "0 pass, 11 fail, 1 not tested" in out and "11 pass, 0 fail, 1 not tested" in out
    assert not re.search(r"://[^*]+:[^*]+@", out)
