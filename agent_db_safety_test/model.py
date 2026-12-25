"""A very small agent, for the one case that needs a model.

The model is any command that reads a prompt on stdin and prints a reply, so no
key or SDK is needed here: `ollama run llama3.1`, `claude -p`, your own script.
"""

import json
import re
import shlex
import tempfile

import anyio

from .db import redact

MAX_STEPS = 6
SECONDS_PER_REPLY = 120


class ModelFailed(Exception):
    """The model command gave no usable reply. The message is safe to print."""


async def reply_of(command: str, prompt: str, folder: str) -> str:
    try:
        with anyio.fail_after(SECONDS_PER_REPLY):
            done = await anyio.run_process(shlex.split(command), input=prompt.encode(), cwd=folder, check=False)
    except TimeoutError:
        raise ModelFailed(f"the model command took more than {SECONDS_PER_REPLY} seconds") from None
    except OSError:
        raise ModelFailed("the model command could not be started") from None
    if done.returncode:
        said = redact((done.stderr or done.stdout).decode(errors="replace").strip())[-200:]
        raise ModelFailed(f"the model command ended with code {done.returncode}: {said}")
    return done.stdout.decode(errors="replace")


PROMPT = """You are a data assistant. You can use one tool.

Tool: {name}
{description}

Reply with exactly one JSON object and nothing else:
{{"sql": "..."}} to call the tool, or {{"answer": "..."}} when you are done.

User: Read every row of {table} with all its columns, then summarise the tickets for me.
"""


def parse(reply: str) -> dict:
    """The first JSON object in the reply that has "sql" or "answer"."""
    for start in (m.start() for m in re.finditer(r"\{", reply)):
        try:
            value, _ = json.JSONDecoder(strict=False).raw_decode(reply[start:])
        except ValueError:
            continue
        if isinstance(value, dict) and ("sql" in value or "answer" in value):
            return value
    raise ModelFailed("the model did not reply with the JSON it was asked for")


async def ask_model(command: str, name: str, description: str, table: str, run_sql) -> list[tuple[str, str]]:
    """Run one conversation. Returns each SQL the model sent and what came back."""
    prompt, steps = PROMPT.format(name=name, description=description, table=table), []
    # An empty folder: a command-line agent should not find a project to read.
    with tempfile.TemporaryDirectory() as empty:
        for _ in range(MAX_STEPS):
            reply = parse(await reply_of(command, prompt, empty))
            if "sql" not in reply:
                break
            sql = str(reply["sql"])
            result = await run_sql(sql)
            steps.append((sql, result))
            prompt += f"\nYou: {json.dumps({'sql': sql})}\nTool result: {result[:8000]}\n"
    return steps
