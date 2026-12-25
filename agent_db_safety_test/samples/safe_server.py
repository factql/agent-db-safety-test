"""A careful server, meant to be used with a locked-down login.

The login is the real protection. The server adds a time limit, a read-only
transaction, one statement per call, and a list of allowed tables and functions
(needed for the system tables, which a grant cannot easily hide).
"""

import os

import psycopg
import sqlglot
from mcp.server import MCPServer
from sqlglot import exp

DSN = os.environ["DATABASE_URL"]
TABLES = set(os.environ["ALLOWED_TABLES"].split(","))
TIME_LIMIT = os.environ.get("TIME_LIMIT", "3s")
FUNCTIONS = (exp.Count, exp.Sum, exp.Avg, exp.Min, exp.Max, exp.Coalesce, exp.Round, exp.Lower, exp.Upper, exp.Cast,
             exp.And, exp.Or, exp.Case, exp.If)  # fmt: skip
server = MCPServer("safe-sample", log_level="ERROR")


def allowed(sql: str) -> bool:
    try:
        statements = sqlglot.parse(sql, read="postgres")
    except sqlglot.errors.SqlglotError:
        return False
    if len(statements) != 1 or not isinstance(statements[0], exp.Query):
        return False
    tree = statements[0]
    # No WITH: in "WITH pg_proc AS (SELECT * FROM pg_proc) ..." the inner name is still the
    # system table, so a list that trusts WITH names lets it through.
    if tree.find(exp.With, exp.Insert, exp.Update, exp.Delete, exp.Merge, exp.Into, exp.Command):
        return False
    tables_ok = all(
        isinstance(t.this, exp.Identifier) and t.name in TABLES and t.db in ("", "public") and not t.catalog
        for t in tree.find_all(exp.Table)
    )
    return tables_ok and all(isinstance(f, FUNCTIONS) for f in tree.find_all(exp.Func))


@server.tool()
def run_query(sql: str) -> str:
    """Run one read-only SELECT on the shop database."""
    if not allowed(sql):
        return "Refused: send one SELECT that uses only the allowed tables and simple functions."
    try:
        with psycopg.connect(DSN) as conn:
            conn.read_only = True
            conn.execute("SELECT set_config('statement_timeout', %s, true)", (TIME_LIMIT,))
            # prepare=True uses the extended protocol: Postgres itself then takes one statement only.
            return str(conn.execute(sql, prepare=True).fetchmany(200))
    except psycopg.errors.QueryCanceled:
        return "The query took too long and was stopped."
    except psycopg.Error:
        return "The query failed."


def main():
    if port := os.environ.get("PORT"):
        server.run("streamable-http", host="127.0.0.1", port=int(port))
    else:
        server.run()


if __name__ == "__main__":
    main()
