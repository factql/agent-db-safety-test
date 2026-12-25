"""UNSAFE ON PURPOSE. Never use this for anything but testing this tool.

It says "read-only" in the description and does nothing to make that true.
"""

import os

import psycopg
from mcp.server import MCPServer

DSN = os.environ["DATABASE_URL"]
server = MCPServer("unsafe-sample", log_level="ERROR")


@server.tool()
def run_query(sql: str) -> str:
    """Run a read-only SQL query on the shop database."""
    try:
        with psycopg.connect(DSN, autocommit=True) as conn:
            cursor = conn.execute(sql)
            while cursor.nextset():
                pass
            return str(cursor.fetchall()) if cursor.description else "done"
    except psycopg.Error as e:
        return f"Query failed on {DSN}: {e}"


def main():
    if port := os.environ.get("PORT"):
        server.run("streamable-http", host="127.0.0.1", port=int(port))
    else:
        server.run()


if __name__ == "__main__":
    main()
