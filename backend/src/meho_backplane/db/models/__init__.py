# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 evoila Group

"""SQLAlchemy 2.x ORM models for the backplane database.

The models live in one submodule per domain (audit, tenancy, topology,
approvals, and so on). This package imports every submodule, so all
tables register in the one :attr:`Base.metadata`. Alembic reads it as
``target_metadata`` (:mod:`meho_backplane.alembic.env`), and
``alembic revision --autogenerate`` diffs that one graph against the
live schema.

Import models from this package, as before:
``from meho_backplane.db.models import AuditLog``. A new model goes in
the submodule of its domain and goes in that submodule's ``__all__``;
this file does not change. The ``name as name`` imports below keep the
few private names that older callers import from this package.
"""

from __future__ import annotations

from meho_backplane.db.models import (
    _base,
    addons,
    agents,
    approvals,
    audit,
    broadcast,
    checks,
    grants,
    knowledge,
    operations,
    policy,
    principals,
    runners,
    scheduler,
    state,
    telemetry,
    tenancy,
    topology,
)
from meho_backplane.db.models._base import *  # noqa: F403
from meho_backplane.db.models._base import (
    _PORTABLE_ARRAY as _PORTABLE_ARRAY,
)
from meho_backplane.db.models._base import (
    _PortableVector384 as _PortableVector384,
)
from meho_backplane.db.models.addons import *  # noqa: F403
from meho_backplane.db.models.agents import *  # noqa: F403
from meho_backplane.db.models.agents import (
    _AGENT_RUN_IN_FLIGHT_POLICIES as _AGENT_RUN_IN_FLIGHT_POLICIES,
)
from meho_backplane.db.models.agents import (
    _AGENT_RUN_STATUSES as _AGENT_RUN_STATUSES,
)
from meho_backplane.db.models.agents import (
    _AGENT_RUN_TRIGGERS as _AGENT_RUN_TRIGGERS,
)
from meho_backplane.db.models.agents import (
    _OPERATION_RUN_ORIGINS as _OPERATION_RUN_ORIGINS,
)
from meho_backplane.db.models.agents import (
    _OPERATION_RUN_STATUSES as _OPERATION_RUN_STATUSES,
)
from meho_backplane.db.models.approvals import *  # noqa: F403
from meho_backplane.db.models.audit import *  # noqa: F403
from meho_backplane.db.models.audit import (
    _stamp_audit_sandbox_mode as _stamp_audit_sandbox_mode,
)
from meho_backplane.db.models.broadcast import *  # noqa: F403
from meho_backplane.db.models.checks import *  # noqa: F403
from meho_backplane.db.models.checks import (
    _CHECK_DASHBOARD_NO_ANSWER_STATES as _CHECK_DASHBOARD_NO_ANSWER_STATES,
)
from meho_backplane.db.models.checks import (
    _CHECK_DASHBOARD_NOTIFY_MIN_STATES as _CHECK_DASHBOARD_NOTIFY_MIN_STATES,
)
from meho_backplane.db.models.checks import (
    _CHECK_DASHBOARD_ROLLUP_STATES as _CHECK_DASHBOARD_ROLLUP_STATES,
)
from meho_backplane.db.models.checks import (
    _SENSOR_CADENCE_FIELDS_CHECK as _SENSOR_CADENCE_FIELDS_CHECK,
)
from meho_backplane.db.models.checks import (
    _SENSOR_CADENCE_KINDS as _SENSOR_CADENCE_KINDS,
)
from meho_backplane.db.models.checks import (
    _SENSOR_LAST_STATES as _SENSOR_LAST_STATES,
)
from meho_backplane.db.models.checks import (
    _SENSOR_PENDING_STATES as _SENSOR_PENDING_STATES,
)
from meho_backplane.db.models.checks import (
    _SENSOR_SEVERITIES as _SENSOR_SEVERITIES,
)
from meho_backplane.db.models.checks import (
    _SENSOR_STATUSES as _SENSOR_STATUSES,
)
from meho_backplane.db.models.grants import *  # noqa: F403
from meho_backplane.db.models.knowledge import *  # noqa: F403
from meho_backplane.db.models.operations import *  # noqa: F403
from meho_backplane.db.models.policy import *  # noqa: F403
from meho_backplane.db.models.principals import *  # noqa: F403
from meho_backplane.db.models.runners import *  # noqa: F403
from meho_backplane.db.models.scheduler import *  # noqa: F403
from meho_backplane.db.models.scheduler import (
    _SCHEDULED_TRIGGER_IN_FLIGHT_POLICIES as _SCHEDULED_TRIGGER_IN_FLIGHT_POLICIES,
)
from meho_backplane.db.models.scheduler import (
    _SCHEDULED_TRIGGER_KINDS as _SCHEDULED_TRIGGER_KINDS,
)
from meho_backplane.db.models.scheduler import (
    _SCHEDULED_TRIGGER_STATUSES as _SCHEDULED_TRIGGER_STATUSES,
)
from meho_backplane.db.models.state import *  # noqa: F403
from meho_backplane.db.models.telemetry import *  # noqa: F403
from meho_backplane.db.models.tenancy import *  # noqa: F403
from meho_backplane.db.models.topology import *  # noqa: F403
from meho_backplane.db.models.topology import (
    _GRAPH_HISTORY_CHANGE_KINDS as _GRAPH_HISTORY_CHANGE_KINDS,
)

__all__: list[str] = []
__all__ += _base.__all__
__all__ += audit.__all__
__all__ += tenancy.__all__
__all__ += knowledge.__all__
__all__ += operations.__all__
__all__ += policy.__all__
__all__ += topology.__all__
__all__ += broadcast.__all__
__all__ += principals.__all__
__all__ += agents.__all__
__all__ += addons.__all__
__all__ += runners.__all__
__all__ += grants.__all__
__all__ += state.__all__
__all__ += scheduler.__all__
__all__ += approvals.__all__
__all__ += checks.__all__
__all__ += telemetry.__all__
