# Fixtures for meho-url-path.yaml. "ruleid" lines must be reported,
# "ok" lines must not.
from urllib.parse import quote

from meho_backplane.connectors._shared.vendor_path import vendor_path


async def unquoted(client, params, args, base):
    # ruleid: meho-url-path-param-unquoted
    await client.get(f"/api/v1/projects/{params['project']}")
    # ruleid: meho-url-path-param-unquoted
    await client.delete(f"/api/v1/items/{params.get('name')}/tags")
    # ruleid: meho-url-path-param-unquoted
    path = f"{base}/repos/{args['repo']}"
    return path


async def quoted(client, params, parts, base):
    # ok: meho-url-path-param-unquoted
    await client.get(vendor_path("/api/v1/projects/{project}", project=params["project"]))
    # ok: meho-url-path-param-unquoted
    await client.get(f"/api/v1/projects/{quote(params['project'], safe='')}")
    # ok: meho-url-path-param-unquoted
    message = f"project {params['project']} was not found"
    # ok: meho-url-path-param-unquoted
    machine_type = f"{parts[6]}/{parts[7]}"
    # ok: meho-url-path-param-unquoted
    await client.get(f"{base}/api/v1/health")
    return message, machine_type
