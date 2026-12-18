# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 evoila Group

"""Runtime configuration sourced from environment variables.

The backplane is configured exclusively through env vars in v0.1 — there
is no on-disk config file, no config server, and no live reload. Every
field has a documented default where one is sensible; required fields
(``keycloak_issuer_url``, ``keycloak_audience``) raise at startup if the
operator forgot to set them, which is the correct fail-closed behaviour
for a security-critical surface.

Settings are accessed through :func:`get_settings`, which caches a single
:class:`Settings` instance for the process lifetime. This keeps the
constructor's env-var parsing cost to once-per-process and gives every
module (including FastAPI dependencies) a stable singleton without
shipping a global. Tests override config by monkey-patching env vars and
clearing the cache via ``get_settings.cache_clear()``.

Pydantic v2 is the model engine; the ``BaseModel`` validators run at
construction time so a missing or malformed env var fails the import
chain immediately rather than days later under load.

The fields live in seven domain classes under
:mod:`meho_backplane._settings`, one module per group: sign-in
(``identity``), secrets and keys (``credentials``), storage
(``storage``), limits (``limits``), approvals (``approvals``), the agent
runtime and background jobs (``runtime``), and what an AI agent sees
(``agent_surface``). Each module also holds the function that reads its
fields from the environment. :class:`Settings` joins the seven classes,
so every field is still read as ``get_settings().<field>``. Boolean env
vars are parsed by :func:`parse_bool_env`; anything other than the four
truthy spellings is off.
"""

from functools import lru_cache

from meho_backplane._settings._env import AGENT_FACING, parse_bool_env
from meho_backplane._settings.agent_surface import AgentSurfaceSettings, agent_surface_env
from meho_backplane._settings.approvals import (
    APPROVAL_PRESENCE_TOUCH_MODES,
    ApprovalSettings,
    approval_env,
)
from meho_backplane._settings.credentials import CredentialSettings, credential_env
from meho_backplane._settings.identity import IdentitySettings, identity_env
from meho_backplane._settings.limits import (
    RESULT_COMPLETE_RESPONSE_WIRE_MIN_BYTES,
    LimitSettings,
    limit_env,
)
from meho_backplane._settings.runtime import AGENT_MODEL_BACKENDS, RuntimeSettings, runtime_env
from meho_backplane._settings.storage import StorageSettings, storage_env

__all__ = [
    "AGENT_FACING",
    "AGENT_MODEL_BACKENDS",
    "APPROVAL_PRESENCE_TOUCH_MODES",
    "RESULT_COMPLETE_RESPONSE_WIRE_MIN_BYTES",
    "Settings",
    "get_settings",
    "parse_bool_env",
]


class Settings(
    IdentitySettings,
    CredentialSettings,
    StorageSettings,
    LimitSettings,
    ApprovalSettings,
    RuntimeSettings,
    AgentSurfaceSettings,
):
    """Process-wide configuration knobs.

    One flat model: every field of the seven domain classes is a field
    here, with its validators and properties. Each field is documented on
    its domain class (for example :class:`IdentitySettings` for
    ``keycloak_issuer_url``).
    """


@lru_cache(maxsize=1)
def get_settings() -> Settings:
    """Return the process-wide :class:`Settings` singleton.

    Reads env vars on first call; subsequent calls return the cached
    instance. Tests that need to swap config call
    ``get_settings.cache_clear()`` after mutating ``os.environ``.

    The function deliberately does **not** use ``pydantic-settings``: each
    domain reader lists its ``os.environ.get`` calls one per field, which
    keeps the env-var contract obvious in code review. A field read by two
    readers stops the start with a ``TypeError``.
    """
    return Settings(
        **identity_env(),
        **credential_env(),
        **storage_env(),
        **limit_env(),
        **approval_env(),
        **runtime_env(),
        **agent_surface_env(),
    )
