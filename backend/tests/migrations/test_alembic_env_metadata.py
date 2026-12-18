# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 evoila Group

"""``alembic/env.py`` hands Alembic a metadata that holds every MEHO table.

Run in a fresh process, so no test import fills ``Base.metadata`` first.
Alembic itself starts ``env.py`` (offline, no database), and the check reads
the metadata Alembic got. The passkey tables live outside
:mod:`meho_backplane.db.models`, so they are there only when ``env.py``
imports them.
"""

from __future__ import annotations

import json
import os
import subprocess
import sys
from pathlib import Path

_BACKEND = Path(__file__).resolve().parents[2]

_PROBE = """
import json, sys
from alembic.config import Config
from alembic.runtime.environment import EnvironmentContext
from alembic.script import ScriptDirectory

cfg = Config("alembic.ini")
cfg.set_main_option("sqlalchemy.url", "postgresql://made-up-host/meho")
script = ScriptDirectory.from_config(cfg)
seen = []

def capture(rev, context):
    seen.extend(context.opts["target_metadata"].tables)
    return []

with EnvironmentContext(cfg, script, fn=capture, as_sql=True):
    script.run_env()
print("TABLES=" + json.dumps(sorted(seen)), file=sys.stderr)
"""


def test_env_metadata_holds_the_passkey_tables_in_a_fresh_process() -> None:
    env = {k: v for k, v in os.environ.items() if k != "DATABASE_URL"}
    done = subprocess.run(
        [sys.executable, "-c", _PROBE],
        cwd=_BACKEND,
        env=env,
        capture_output=True,
        text=True,
        timeout=120,
        check=False,
    )
    assert done.returncode == 0, done.stderr
    line = next(x for x in done.stderr.splitlines() if x.startswith("TABLES="))
    tables = set(json.loads(line.removeprefix("TABLES=")))
    assert {"webauthn_credentials", "webauthn_challenges", "audit_log"} <= tables
