# Fixtures for meho-route-auth.yaml. "ruleid" lines must be reported,
# "ok" lines must not.
from typing import Annotated

from fastapi import APIRouter, Depends, Request

router = APIRouter()
_require_operator = Depends(require_role("operator"))
_require_session = Depends(require_ui_session)


# ruleid: meho-route-without-login
@router.get("/api/v1/targets")
async def list_targets(request: Request, session: AsyncSession = Depends(get_session)):
    return []


# ruleid: meho-route-without-login
@router.post("/api/v1/targets/{name}")
def delete_target(name: str, body: TargetBody):
    return None


# ruleid: meho-route-without-login
@router.get("/api/v1/targets/{name}/probe")
async def probe_target(name: str, verify_tls: bool = True, is_admin: bool = False):
    return None


# ruleid: meho-route-without-login
@router.get("/api/v1/require-nothing")
async def require_nothing(require_fresh: bool = False, admin_note: str = ""):
    return None


# ruleid: meho-route-without-login
@router.get("/api/v1/empty")
async def no_params():
    return {}


# ok: meho-route-without-login
@router.get("/api/v1/audit")
async def list_audit(operator: Operator = _require_operator):
    return []


# ok: meho-route-without-login
@router.get("/api/v1/sessions/retention")
async def get_retention(operator: Annotated[Operator, _retention_right]):
    return {}


# ok: meho-route-without-login
@router.get("/ui/approvals")
async def approvals(request: Request, session: UISessionContext = _require_session):
    return None


# ok: meho-route-without-login
@router.get("/api/v1/runner/jobs")
async def runner_jobs(runner=Depends(_require_runner)):
    return []


# ok: meho-route-without-login
@router.post("/api/v1/agents", dependencies=[Depends(verify_jwt_and_bind)])
async def create_agent(body: AgentBody):
    return None


# ok: meho-route-without-login
@router.get("/healthz")
async def healthz():
    return {"status": "ok"}


# ok: meho-route-without-login
def not_a_route(request: Request):
    return None


# ruleid: meho-route-without-login
@router.get("/api/v1/healthz-details")
async def healthz():
    return {"targets": []}


# ruleid: meho-route-without-login
@router.delete("/version")
async def drop_version(name: str):
    return None
