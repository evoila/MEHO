# Fixtures for meho-http-client.yaml. "ruleid" lines must be reported,
# "ok" lines must not.
import httpx

from meho_backplane.connectors._shared.http_client import build_http_client
from meho_backplane.connectors._shared.pinned_transport import build_pinned_async_transport


async def unpinned_clients(url):
    # ruleid: meho-httpx-client-unpinned
    async with httpx.AsyncClient(timeout=10) as client:
        await client.get(url)
    # ruleid: meho-httpx-client-unpinned
    client = httpx.AsyncClient()
    # ruleid: meho-httpx-client-unpinned
    httpx.Client(base_url=url, follow_redirects=True)


async def pinned_clients(url, resolver, verify):
    # ok: meho-httpx-client-unpinned
    client = build_http_client(base_url=url, timeout=10)
    # ok: meho-httpx-client-unpinned
    transport = build_pinned_async_transport(resolver, verify=verify)
    # ok: meho-httpx-client-unpinned
    async with httpx.AsyncClient(transport=transport, timeout=10) as http:
        await http.get(url)
    # ok: meho-httpx-client-unpinned
    httpx.Client(timeout=5, transport=httpx.MockTransport(lambda r: httpx.Response(200)))
    return client


def tls_checks(url, ca_file, session, client):
    # ruleid: meho-tls-verify-off
    client.get(url, verify=False)
    # ruleid: meho-tls-verify-off
    build_http_client(base_url=url, verify=False)
    # ruleid: meho-tls-verify-off
    session.get(url, ssl=False)
    # ok: meho-tls-verify-off
    httpx.get(url, verify=ca_file)
    # ok: meho-tls-verify-off
    httpx.get(url, verify=True)
    # ok: meho-tls-verify-off
    httpx.get(url)
