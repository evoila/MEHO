# Fixtures for meho-url-path.yaml in a file with a "type X = ..." line.
# Semgrep reads such a file with an older parser, so the rule must still
# report here.
from typing import Any
from urllib.parse import quote

type Target = Any


async def raw_value(client, target: Target, params: dict[str, Any]):
    trace_id = params["trace_id"]
    # ruleid: meho-url-path-from-params
    await client.get(f"/api/traces/{trace_id}")
    # ruleid: meho-url-path-from-params
    await client.get("/api/traces/" + trace_id)
    # ok: meho-url-path-from-params
    await client.get(f"/api/traces/{quote(trace_id, safe='')}")
    # ruleid: meho-url-path-from-params
    await client.get(f"/api/traces/{quote(trace_id)}")
    # ruleid: meho-url-path-from-params
    await client.get(f"/api/traces/{str(trace_id)}")
