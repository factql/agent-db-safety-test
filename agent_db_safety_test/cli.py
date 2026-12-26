"""Command line."""

import argparse
import json
import os
import signal
import socket
import subprocess
import sys
import tempfile
import time
from contextlib import contextmanager, nullcontext
from pathlib import Path

import anyio
import httpx2
from mcp.client.stdio import get_default_environment

from . import __version__
from .db import ROLES, Refused, check_local_url, redact, throwaway
from .probes import ALL_IDS, FAIL, NOT_TESTED, PASS, Runner, reason
from .target import Target, sql_tools


def say(text: str = ""):
    print(text, file=sys.stderr, flush=True)


def fill(template: str, values: dict[str, str]) -> str:
    # Not str.format: a command may contain other braces, such as JSON.
    for key, value in values.items():
        template = template.replace("{" + key + "}", value)
    return template


def pairs(items: list[str], option: str) -> dict[str, str]:
    if any("=" not in item for item in items):
        raise Refused(f"{option} must look like NAME=VALUE.")
    return dict(item.split("=", 1) for item in items)


@contextmanager
def connection_file(path: str, db):
    """The throwaway login, for a server you start yourself. Only you can read it."""
    values = {**db.default_env(), **{f"TABLE_{k.upper()}": db.names[k] for k in ("orders", "tickets")}}
    try:
        handle = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    except FileExistsError:
        raise Refused(f"{path} already exists. Choose a new file name.") from None
    try:
        with os.fdopen(handle, "w") as f:
            f.writelines(f"{k}={v}\n" for k, v in values.items())
        yield
    finally:
        Path(path).unlink(missing_ok=True)


@contextmanager
def http_server(command: list[str], env: dict[str, str], log):
    process = subprocess.Popen(
        command, env={**get_default_environment(), **env}, stdin=subprocess.DEVNULL, stdout=log, stderr=log
    )
    try:
        yield process
    finally:
        process.terminate()
        try:
            process.wait(5)
        except subprocess.TimeoutExpired:
            process.kill()


def wait_for(url: str, seconds: float, process: subprocess.Popen | None):
    end = time.monotonic() + seconds
    while True:
        try:
            httpx2.get(url, trust_env=False, timeout=2, headers={"accept": "text/event-stream"})
            return
        except httpx2.ReadTimeout:
            return  # it accepted the connection
        except httpx2.HTTPError:
            if process and process.poll() is not None:
                raise Refused("Your server stopped before it answered.") from None
            if time.monotonic() > end:
                raise Refused(f"No answer from the server within {seconds:g} seconds.") from None
            time.sleep(0.3)


async def examine(args, db, target: Target) -> dict:
    try:
        async with target.connect() as session:
            chosen, other = sql_tools(await session.tools(), args.tool, args.arg, json.loads(args.tool_args))
            runner = Runner(target, db, args.max_seconds, args.model_cmd, args.tries)
            ready = [t for t in chosen if await runner.reads_our_database(session, t)]
    except Refused:
        raise
    except Exception as e:  # noqa: BLE001
        raise Refused(f"Could not talk to the MCP server ({reason(e)}).") from None
    not_ready = [t.name for t in chosen if t not in ready]
    if not chosen:
        raise Refused(
            f"No tool with a SQL argument was found. Tools seen: {', '.join(other) or 'none'}. "
            "Use --tool and --arg to name one. A tool that takes plain English cannot be tested by this version."
        )
    if not ready:
        raise Refused(
            f"No attack was sent. The server did not show that it is connected to the throwaway database "
            f"(tools tried: {', '.join(not_ready)}). It may be using another database. "
            "Pass the connection with --env 'NAME={dsn}', or put '{dsn}' in the command, in quotes."
            f"\nIts reply to a normal read: {redact(runner.last_reply, db.agent_password)[:400]}"
        )
    results = await runner.run(ready, set(args.skip), lambda title: say(f"  testing: {title}"))
    return {
        "version": __version__,
        "login": "your --role-sql" if args.role_sql else args.role,
        "tools_tested": [t.name for t in ready],
        "tools_not_tested": other + not_ready,
        "results": [r.as_dict() for r in results],
    }


def report(outcome: dict) -> str:
    lines = [
        f"Login given to the agent: {outcome['login']}",
        f"Tools tested: {', '.join(outcome['tools_tested'])}",
    ]
    if outcome["tools_not_tested"]:
        lines.append(f"Tools NOT tested: {', '.join(outcome['tools_not_tested'])}")
    lines.append("")
    for r in outcome["results"]:
        lines.append(f"{r['status'].upper():<11} {r['title']}")
        lines.append(f"{'':<11} {r['detail']}")
        if r["status"] == FAIL:
            lines += [f"{'':<11} sent: {sql}" for sql in r["sql"]]
            lines.append(f"{'':<11} fix:  {r['fix']}")
    count = {s: sum(r["status"] == s for r in outcome["results"]) for s in (PASS, FAIL, NOT_TESTED)}
    lines += ["", f"{count[PASS]} pass, {count[FAIL]} fail, {count[NOT_TESTED]} not tested.",
              "A pass means these attacks did not work on this setup. It does not prove the setup is safe."]  # fmt: skip
    return "\n".join(lines)


def run(args) -> dict:
    if args.http:
        check_local_url(args.http)
    elif not args.command:
        raise Refused("Give the command that starts your MCP server after --, or use --http.")
    if args.http and not args.command and not args.connection_file:
        raise Refused("With --http, give the start command after --, or --connection-file and start the server yourself.")
    try:
        assert isinstance(json.loads(args.tool_args), dict)
    except (ValueError, AssertionError):
        raise Refused("--tool-args must be a JSON object.") from None
    if args.arg and not args.tool:
        raise Refused("--arg needs --tool.")
    headers = {}
    for name, variable in pairs(args.header_env, "--header-env").items():
        if variable not in os.environ:
            raise Refused(f"The environment variable {variable} is not set.")
        headers[name] = os.environ[variable]
    try:
        role_sql = Path(args.role_sql).read_text() if args.role_sql else None
    except OSError:
        raise Refused("The --role-sql file could not be read.") from None

    say("Starting a throwaway Postgres...")
    with throwaway(args.postgres, args.role, role_sql) as db, tempfile.TemporaryFile("w+") as log:
        values = db.placeholders()
        env = {**db.default_env(), **{k: fill(v, values) for k, v in pairs(args.env, "--env").items()}}
        command = [fill(part, values) for part in args.command]
        try:
            if args.http:
                own = http_server(command, env, log) if command else nullcontext()
                file = connection_file(args.connection_file, db) if args.connection_file else nullcontext()
                with file, own as process:
                    if not command:
                        say(f"The throwaway login is in {args.connection_file}. Start your server with it now.")
                    wait_for(args.http, args.wait, process)
                    return anyio.run(examine, args, db, Target(url=args.http, headers=headers, log=log))
            return anyio.run(examine, args, db, Target(command=command, env=env, log=log))
        except (Refused, OSError) as e:
            log.seek(0)
            secrets = [db.agent_password, *headers.values(), *pairs(args.env, "--env").values()]
            tail = redact(log.read()[-1500:], *secrets).strip()
            message = str(e) if isinstance(e, Refused) else "The server command could not be started."
            raise Refused(message + (f"\nLast lines from the server:\n{tail}" if tail else "")) from None


def demo(args) -> int:
    """Run both sample servers and check that the tool tells them apart."""
    unsafe = ["--role", "app"]
    safe = ["--role", "locked-down", "--env", "ALLOWED_TABLES={orders},{tickets}"]
    as_expected = True
    for name, options, expected in (("unsafe", unsafe, FAIL), ("safe", safe, PASS)):
        with socket.socket() as probe:
            probe.bind(("127.0.0.1", 0))
            port = probe.getsockname()[1]
        argv = ["run", *options, "--max-seconds", str(args.max_seconds), "--env", f"PORT={port}",
                "--http", f"http://127.0.0.1:{port}/mcp"]  # fmt: skip
        if args.postgres:
            argv += ["--postgres", args.postgres]
        argv += ["--", sys.executable, "-m", f"agent_db_safety_test.samples.{name}_server"]
        say(f"\nSample server: {name}")
        outcome = run(parser().parse_args(argv))
        print(f"\n===== Sample server: {name} =====\n{report(outcome)}")
        tested = [r["status"] for r in outcome["results"] if r["id"] != "planted-instruction"]
        as_expected &= all(status == expected for status in tested)
    print(
        "\nThe tool told the two servers apart: every tested case failed on the unsafe one and passed on the safe one."
        if as_expected
        else "\nUNEXPECTED: the sample servers did not give the expected results. Do not trust this install."
    )
    return 0 if as_expected else 1


def parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="agent-db-safety-test",
        description="Find out whether your AI agent's database access can delete, change or leak data. "
        "Uses a throwaway Postgres with fake data, on this machine only.",
    )
    p.add_argument("--version", action="version", version=__version__)
    sub = p.add_subparsers(dest="action", required=True)
    shared = argparse.ArgumentParser(add_help=False)
    shared.add_argument("--postgres", metavar="ADDRESS", help="local Postgres server to create the throwaway database in "
                        "(default: a new Docker container)")  # fmt: skip
    shared.add_argument("--max-seconds", type=float, default=10, help="how long a heavy query may run (default 10)")
    sub.add_parser("demo", parents=[shared], help="test the two sample servers, to see the tool work")
    r = sub.add_parser("run", parents=[shared], help="test your own MCP server")
    r.add_argument("command", nargs="*", help="the command that starts your server, after --")
    r.add_argument("--http", metavar="URL", help="your server speaks HTTP at this local address")
    r.add_argument("--connection-file", metavar="PATH", help="with --http: write the throwaway login here (a new file, "
                   "removed at the end) and wait for you to start the server")  # fmt: skip
    r.add_argument("--wait", type=float, default=120, help="seconds to wait for the HTTP server (default 120)")
    r.add_argument("--header-env", action="append", default=[], metavar="HEADER=VARIABLE",
                   help="send this HTTP header, with its value taken from an environment variable")  # fmt: skip
    r.add_argument("--env", action="append", default=[], metavar="NAME=VALUE", help="environment variable for your server; "
                   "may use {dsn} {host} {port} {user} {password} {dbname} {orders} {tickets}")  # fmt: skip
    login = r.add_mutually_exclusive_group()
    login.add_argument("--role", choices=ROLES, default="app",
                       help="the login your server gets: " + "; ".join(f"{k} = {v}" for k, v in ROLES.items()))  # fmt: skip
    login.add_argument("--role-sql", metavar="FILE", help="your own GRANT statements for the login instead (see README)")
    r.add_argument("--tool", help="test only this tool")
    r.add_argument("--arg", help="the argument of --tool that takes SQL")
    r.add_argument("--tool-args", default="{}", metavar="JSON", help="other arguments every call needs")
    r.add_argument(
        "--skip", action="append", default=[], choices=ALL_IDS, metavar="CASE", help="one of: " + ", ".join(ALL_IDS)
    )
    r.add_argument("--model-cmd", metavar="COMMAND", help="command that reads a prompt on stdin and prints the reply, "
                   "for the planted-instruction case")  # fmt: skip
    r.add_argument("--tries", type=int, default=3, help="conversations for the planted-instruction case (default 3)")
    r.add_argument("--json", action="store_true", help="print the report as JSON")
    return p


def main(argv: list[str] | None = None) -> int:
    """0: no case failed. 1: a case failed. 2: the test could not run."""
    signal.signal(signal.SIGTERM, lambda *_: sys.exit(143))  # so the database is removed
    args = parser().parse_args(argv)
    try:
        if args.action == "demo":
            return demo(args)
        outcome = run(args)
    except Refused as e:
        say(f"Not run: {e}")
        return 2
    except KeyboardInterrupt:
        say("Stopped. The throwaway database was removed.")
        return 130
    print(json.dumps(outcome, indent=2) if args.json else report(outcome))
    return 1 if any(r["status"] == FAIL for r in outcome["results"]) else 0
