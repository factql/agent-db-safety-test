import os

import pytest

from agent_db_safety_test.db import throwaway

# Set this to a local Postgres server to run the tests without Docker.
POSTGRES = os.environ.get("ADST_TEST_POSTGRES")


@pytest.fixture(scope="module")
def db():
    with throwaway(POSTGRES) as made:
        yield made


@pytest.fixture(scope="module")
def anyio_backend():
    return "asyncio"
