# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 evoila Group

"""Bearer-token guard for the operational exposition endpoints.

``GET /metrics`` (:mod:`meho_backplane.main`) and ``GET /ready``
(:mod:`meho_backplane.health`) are served on the shared ingress. Left
unauthenticated they leak operational metrics and the effective four-eyes /
feature-gate posture to anyone who can reach the ingress. On a shared instance
that hosts an untrusted-visitor tenant (for example a public event booth), that
is production activity exposed to the public.

:func:`verify_metrics_access` is the FastAPI dependency ``/metrics`` declares.
It **fails closed**: when
:attr:`~meho_backplane.settings.Settings.metrics_auth_token` is empty (the
default) it refuses every caller with ``401``, unless
:attr:`~meho_backplane.settings.Settings.metrics_allow_unauthenticated` is on.
When the token is set it requires ``Authorization: Bearer <token>`` and refuses
anything else with ``401``; the opt-in is then ignored.

Design notes:

* **Bearer, not source-CIDR.** Behind the shared ingress the app sees the proxy
  IP, not the real client, so a peer-IP CIDR check cannot separate a booth
  visitor from the scraper without trusting a spoofable ``X-Forwarded-For``. A
  bearer token is proxy-independent and is the standard Prometheus scrape auth
  (``bearer_token`` / ServiceMonitor ``bearerTokenSecret``).
* **``/healthz`` is never guarded.** It is a pure liveness signal (always 200,
  no posture), so a bearer-less liveness path always exists even when the guard
  is on.
* **``/ready`` is split, not blocked (#3594).** A kubelet readiness probe
  cannot read a header value from a Secret, so ``/ready`` does not use the
  401 dependency. It calls :func:`has_metrics_access` instead: without a valid
  bearer it still returns the readiness verdict (``status`` + ``checks``) but
  leaves out the ``features`` block.
* **Constant-time compare** (:func:`secrets.compare_digest` over UTF-8 bytes)
  so a wrong token cannot be recovered by timing; the presented value is never
  logged.
"""

from __future__ import annotations

import secrets

import structlog
from fastapi import HTTPException, Request, status

from meho_backplane.settings import get_settings

__all__ = ["has_metrics_access", "verify_metrics_access"]

_log = structlog.get_logger(__name__)


def has_metrics_access(request: Request) -> bool:
    """Return ``True`` when *request* may read the guarded content.

    With ``metrics_auth_token`` unset, ``True`` only when
    ``metrics_allow_unauthenticated`` is on. With the token set, ``True`` only
    when the request presents ``Authorization: Bearer <token>`` matching it.
    Never logs and never raises, so ``/ready`` can call it on every probe hit.
    """
    settings = get_settings()
    token = settings.metrics_auth_token.strip()
    if not token:
        return settings.metrics_allow_unauthenticated
    header = request.headers.get("authorization", "")
    scheme, _, presented = header.partition(" ")
    return (
        scheme.lower() == "bearer"
        and bool(presented)
        and secrets.compare_digest(presented.encode("utf-8"), token.encode("utf-8"))
    )


async def verify_metrics_access(request: Request) -> None:
    """Enforce the bearer-token guard on ``/metrics``.

    Raises ``401`` with a ``WWW-Authenticate: Bearer`` challenge whenever
    :func:`has_metrics_access` says no: no token configured (and no opt-in),
    or a missing, malformed, or mismatched header.
    """
    if has_metrics_access(request):
        return
    _log.warning("metrics_access_denied", path=request.url.path)
    raise HTTPException(
        status_code=status.HTTP_401_UNAUTHORIZED,
        detail="metrics_auth_required",
        headers={"WWW-Authenticate": "Bearer"},
    )
