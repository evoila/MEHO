# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 evoila Group
# code-quality-allow: file-size — this module accreted the full K8s op-shim
# surface across G3.2 T1-T5 + G0.6 + G3.14; the G3.14-T2 exec op only adds a
# ws-client cache + thin handler shim. A split into per-responsibility modules
# is a behaviour-preserving refactor that belongs in its own Task.

"""KubernetesConnector -- fingerprint / probe / dispatcher-shim.

The G3.2-T1 (#321) skeleton wired ``fingerprint`` + ``probe`` + a stub
``execute`` that returned ``unknown_op`` for every op_id. The G0.6
refactor (#391) keeps the fingerprint + probe paths byte-for-byte
unchanged and refactors ``execute`` into a thin shim that delegates to
the G0.6 dispatcher substrate:

* :attr:`KubernetesConnector.version` /
  :attr:`KubernetesConnector.impl_id` advertise the registry v2 key
  ``("k8s", "1.x", "k8s")``. The single-impl ``impl_id == product``
  shape mirrors the Vault sibling and round-trips through
  :func:`~meho_backplane.operations._lookup.parse_connector_id` for
  the canonical ``connector_id="k8s-1.x"`` shape. The shipped v1 entry
  (``register_connector("k8s", ...)``) is retained for
  ``get_connector("k8s")`` callers (resolver tests, ``/api/v1/health``
  Vault federation probe shape). The chassis dispatch route that
  originally motivated it (``POST /api/v1/connectors/{product}/{op_id}``)
  was deprecated and removed by G0.6-T11 (#412); the canonical
  dispatch surface is now ``POST /api/v1/operations/call``.
* :meth:`register_operations` is a classmethod called from the
  application lifespan. It walks
  :data:`~meho_backplane.connectors.kubernetes.ops.KUBERNETES_OPS` and
  upserts each row into ``endpoint_descriptor`` via
  :func:`~meho_backplane.operations.typed_register.register_typed_operation`.
  Idempotent (the helper's body-hash skip-re-embed branch keeps pod
  restarts cheap).
* :meth:`about` is the canary op the refactor registers against the
  new substrate. The handler reuses the same
  ``kubernetes_asyncio.client.VersionApi.get_code`` call
  :meth:`fingerprint` already issues, returning a flat dict the
  dispatcher's reducer wraps into ``OperationResult.result``.
* :meth:`execute` shims into the dispatcher's lookup + handler-resolve
  + invoke path so unknown op_ids return the same
  ``OperationResult(status="error", error="unknown_op: ...")`` shape
  the dispatcher emits everywhere else. The operator-aware path is
  ``call_operation`` / ``/api/v1/operations/call`` via the G0.6
  meta-tools; :meth:`execute` remains the typed-connector entry the
  dispatcher invokes for ``source_kind == "typed"`` rows.

The skeleton's per-target :class:`kubernetes_asyncio.client.ApiClient`
cache, the asyncio-lock protecting it, and :meth:`aclose` are all
preserved verbatim.

Product flavour (``"rke2"`` / ``"k3s"`` / ``"eks"`` / ``"gke"`` /
``"aks"`` / ``"vanilla"``) is derived from the ``gitVersion`` suffix
returned by the API server -- sufficient for v0.2's version-tagged
doc/kb lookup and broadcast classifier without an extra round-trip.
"""

import asyncio
import ssl
import time
from datetime import UTC, datetime
from typing import Any

import aiohttp
import httpx
import structlog
from kubernetes_asyncio import client
from kubernetes_asyncio.stream.ws_client import WsApiClient

from meho_backplane.auth.operator import Operator
from meho_backplane.connectors._shared.cache_key import (
    target_entry_keys,
    target_secret_cache_key,
)
from meho_backplane.connectors._shared.dial_guard import screen_dial_addresses
from meho_backplane.connectors._shared.fingerprint import failure_reason, unreachable_fingerprint
from meho_backplane.connectors._shared.k8s_api_error import kubernetes_api_error_text
from meho_backplane.connectors._shared.pinned_transport import build_pinned_async_transport
from meho_backplane.connectors._shared.secret_readers import SecretReaders
from meho_backplane.connectors._shared.system_operator import (
    is_system_operator,
    synthesise_system_operator,
)
from meho_backplane.connectors.base import Connector
from meho_backplane.connectors.kubernetes._apply_hint import with_switched_apply_hint
from meho_backplane.connectors.kubernetes._dial_check import check_api_client_dials
from meho_backplane.connectors.kubernetes._node_resources import (
    NODE_LIST_OP_ID,
    add_node_resources,
    node_list_resources_on,
    with_node_resources,
)
from meho_backplane.connectors.kubernetes._wire_span import instrument_api_client
from meho_backplane.connectors.kubernetes.kubeconfig import (
    CredentialLoader,
    KubeconfigCredential,
    KubeconfigLoader,
    KubernetesCredential,
    KubernetesTargetLike,
    WcpSsoCredential,
    load_kubernetes_credential,
)
from meho_backplane.connectors.kubernetes.kubeconfig_schema import (
    load_passive_kubeconfig,
    new_passive_api_client,
)
from meho_backplane.connectors.kubernetes.ops import KUBERNETES_OPS
from meho_backplane.connectors.kubernetes.ops_core import (
    K8S_CLUSTER_KINDS,
    K8S_NAMESPACED_KIND_LISTERS,
    namespace_row,
    node_row,
)
from meho_backplane.connectors.kubernetes.wcp import (
    WcpLoginError,
    _wcp_tls,
    build_wcp_api_configuration,
)
from meho_backplane.connectors.schemas import (
    FingerprintResult,
    OperationResult,
    ProbeResult,
    TopologyHints,
)
from meho_backplane.connectors.target_form import CredentialField, CredentialWay
from meho_backplane.targets.ssrf_guard import TargetDestinationBlockedError

__all__ = ["KubernetesConnector", "product_from_git_version"]


_log = structlog.get_logger(__name__)

_DEFAULT_K8S_PORT = 6443
_PROBE_TIMEOUT_SECONDS = 5.0
_PROBE_OK_STATUSES = frozenset({200, 401})

#: Errors that end a fingerprint with ``reachable=False``: the address rule, the
#: network or TLS (aiohttp, ``OSError``), an error answer of the API server,
#: and a failed vSphere Supervisor login (:class:`WcpLoginError`).
_FINGERPRINT_FAILURES: tuple[type[Exception], ...] = (
    TargetDestinationBlockedError,
    aiohttp.ClientError,
    OSError,
    client.ApiException,
    WcpLoginError,
)


#: Curated agent-actionable group selectors. Surfaced verbatim by
#: ``list_operation_groups`` (G0.6-T8 #399) so the LLM client can pick
#: a group before drilling into ``search_operations``. The strings
#: differentiate groups from one another -- each entry explicitly
#: names the *kind of question* that routes here and the cross-group
#: pairing pattern with the rest of the K8s surface. T4b (#732)
#: curated; T4a (#731) is the structural sibling that makes the
#: ``when_to_use`` kwarg required on
#: :func:`~meho_backplane.operations.typed_register.register_typed_operation`.
_WHEN_TO_USE_BY_GROUP: dict[str, str] = {
    "cluster": (
        "Use for cluster-identity questions before any per-resource "
        "drill-in: 'which K8s flavour / distribution / version is this "
        "target running?' ``k8s.about`` returns the "
        "product slug (rke2 / k3s / eks / gke / aks / vanilla) plus "
        "git_version. ``k8s.meho.release.info`` shows what a MEHO "
        "install on the cluster runs: image tag and digest, chart "
        "version, Helm revisions, and the /version and /ready answers "
        "of a host you give. Call this first when the agent needs to pick a "
        "version-flavoured doc page from the knowledge base or to "
        "decide whether RKE2-specific vs vanilla-K8s behaviour applies "
        "to a downstream op."
    ),
    "inventory": (
        "Use for cluster-wide 'what is in this cluster?' questions -- "
        "namespace and node enumeration plus the namespace-scoped "
        "``k8s.ls`` walker. The right group when the agent doesn't yet "
        "know which namespace to target. Pair with the 'workload' "
        "group once a namespace is identified (``k8s.ls /<ns>`` "
        "returns kind -> count summaries; drill into per-pod / per-"
        "deployment detail via workload-group ops)."
    ),
    "workload": (
        "Use for per-namespace pod, deployment and Job drill-in: "
        "``k8s.pod.list`` / ``k8s.pod.info`` / ``k8s.deployment.list`` "
        "/ ``k8s.deployment.info`` / ``k8s.job.list`` / ``k8s.job.info`` "
        "(did a migration or batch Job finish, and did it work?), and "
        "``k8s.cronjob.run`` to start a CronJob's job now instead of "
        "waiting for its schedule. The right group once the operator "
        "knows the namespace (typically picked from the 'inventory' "
        "group first). Pair with the 'logs' group when investigating "
        "a CrashLoopBackOff pod, with 'events' when the failure is "
        "scheduler- or admission-controller-driven, and with 'network' "
        "to map a workload's Services and Ingresses."
    ),
    "network": (
        "Use for service-routing and ingress questions: "
        "``k8s.service.list`` (ClusterIP / NodePort / LoadBalancer "
        "with its assigned VIP) and ``k8s.ingress.list`` (hostname + "
        "path -> backend mappings). The right group for 'how is this "
        "workload exposed?' or 'which hostname routes to which "
        "service?'. Pair with the 'workload' group to map back to "
        "the pods behind each Service via label selectors."
    ),
    "config": (
        "Use for ConfigMap data inspection and for Secrets. ConfigMaps: "
        "``k8s.configmap.list`` (keys-only -- one row per ConfigMap with "
        "its data keys but no values) and ``k8s.configmap.info`` (full "
        "data payload for one named ConfigMap). The right group for "
        "'what config is this workload reading?' or 'which env var lives "
        "in which ConfigMap?'. The list / info split is deliberate -- the "
        "agent surveys keys cheaply via list, then fetches values only "
        "for the specific ConfigMap it needs. Secrets: "
        "``k8s.secret.list`` lists Secrets with their type and key names, "
        "and ``k8s.secret.info`` shows one Secret's keys, value sizes, "
        "labels, annotation names and owners; both are safe reads. "
        "``k8s.secret.create`` makes a new Secret, ``k8s.secret.update`` "
        "changes the values of an existing one (rotate a token or "
        "password), ``k8s.secret.delete`` removes one after a preview "
        "that lists the workloads using it, and ``k8s.secret.read_to_ref`` "
        "copies a Secret value into the credential store and returns only "
        "a reference; these four wait for approval. "
        "``k8s.secret.compare_to_ref`` checks that a Secret key holds the "
        "same value as its Vault copy and answers only same or different; "
        "it is a safe read. No Secret op ever shows a value."
    ),
    "events": (
        "Use for cluster-event observability and troubleshooting: "
        "``k8s.event.list`` returns the recent Event stream "
        "(scheduler decisions, admission-controller rejections, "
        "image-pull failures, OOMKilled signals, FailedMount, "
        "BackOff). The right group when a workload's status looks "
        "wrong and the agent needs the *why*. Pair with the 'workload' "
        "group to scope events to one pod / deployment, and with the "
        "'logs' group when the event points at a container-internal "
        "failure rather than a K8s-control-plane one."
    ),
    "logs": (
        "Use for container stdout / stderr inspection: ``k8s.logs`` "
        "fetches a non-streaming chunk (kubectl-style --tail / "
        "--container / --since / --previous knobs). The right group "
        "once the agent has identified a specific pod (typically from "
        "'workload' or 'events') and needs the application's own log "
        "output. Streaming follow-mode ('kubectl logs -f') is "
        "deliberately out of scope -- request bounded chunks."
    ),
    "exec": (
        "Use for running a short, bounded command inside a container "
        "and capturing its output: ``k8s.exec`` runs an explicit argv "
        "(NOT a shell string) and returns stdout / stderr + the exit "
        "code. DANGEROUS and approval-gated -- a command can mutate "
        "container state, so prefer the read-only groups ('logs', "
        "'workload', 'config') whenever they answer the question. The "
        "right group only when the operator needs to inspect or probe "
        "live in-container state that no read-only op exposes (e.g. "
        "'cat a file the app reads', 'list the running processes'). "
        "Interactive shells ('kubectl exec -it') are deliberately out "
        "of scope -- command-and-capture only."
    ),
    "storage": (
        "Use for storage sizing and capacity questions: "
        "``k8s.storageclass.list`` (which class is default, what "
        "provisioner backs it, can it expand), "
        "``k8s.persistentvolume.list`` (provisioned volumes -- phase / "
        "capacity / bound claim) and ``k8s.persistentvolumeclaim.list`` "
        "(what workloads have requested -- per-namespace or "
        "cluster-wide). The right group for pre-flight cluster sizing "
        "before provisioning new workloads. Pair with the 'workload' "
        "group to map a PVC back to the pod that mounts it."
    ),
    "custom_resources": (
        "Use to read custom resources generically -- the state that "
        "lives outside built-in kinds on GitOps clusters (MetalLB "
        "IPAddressPools, cert-manager Certificates, ExternalSecrets, "
        "Argo/Flux). ``k8s.crd.list`` discovers which CRDs exist plus "
        "the group/version/plural triple; ``k8s.cr.list`` / "
        "``k8s.cr.info`` read the objects (metadata + a bounded spec "
        "excerpt). The right group when the operator's question names a "
        "resource kind no built-in op covers ('which MetalLB pool "
        "ranges are allocated?'). Start with ``k8s.crd.list`` to learn "
        "the arguments the read ops need. For a built-in kind with no "
        "dedicated op, pass its group (``''`` for the core group, e.g. "
        "``namespaces``) to ``k8s.cr.list`` / ``k8s.cr.info``."
    ),
    "access": (
        "Use when a write was refused, changed, or did nothing and the "
        "question is 'was it allowed, and who looked at it?'. "
        "``k8s.auth.can_i`` asks the API server whether MEHO's identity on "
        "this cluster may do one action (``kubectl auth can-i``); "
        "``k8s.auth.rules`` lists everything that identity may do in one "
        "namespace; ``k8s.admission_webhook.list`` lists the validating and "
        "mutating admission webhooks with their rules, selectors and "
        "failure policy. All read-only. Pair with the 'events' group for "
        "the refusal message itself."
    ),
}


#: Plural kind labels (kubectl-style) -> singular op_id segment. Only
#: the irregulars need an entry; everything else (``pods``, ``services``,
#: ``configmaps``, ``nodes``) takes the strip-trailing-s default branch
#: in :func:`_normalise_kind_to_singular`.
_PLURAL_TO_SINGULAR_KIND: dict[str, str] = {
    "ingresses": "ingress",
    "persistentvolumeclaims": "persistentvolumeclaim",
    "persistentvolumes": "persistentvolume",
    "storageclasses": "storageclass",
}


#: Singular kinds that ``k8s.ls`` sends to ``k8s.workload.list`` (value: its ``kind`` param).
_APPS_WORKLOAD_KINDS: dict[str, str] = {
    "statefulset": "StatefulSet",
    "daemonset": "DaemonSet",
}

#: Kinds ``k8s.ls /<namespace>/<kind>`` can list, named in its error for any other kind.
_LS_LISTABLE_KINDS: tuple[str, ...] = (
    "configmaps",
    "cronjobs",
    "daemonsets",
    "deployments",
    "events",
    "ingresses",
    "jobs",
    "persistentvolumeclaims",
    "pods",
    "secrets",
    "services",
    "statefulsets",
)


def _normalise_kind_to_singular(kind: str) -> str:
    """Map a ``kubectl get <kind>``-style plural to the singular op-id segment.

    The path the operator types is plural-shaped (``/argocd/pods``,
    matching their ``kubectl`` muscle memory); the op_id namespace under
    #320 is singular-shaped (``k8s.pod.list``). The mapping is local to
    the connector because the rest of the substrate doesn't care --
    op_ids are opaque dotted strings to the dispatcher.

    Three branches, in order:

    1. Explicit plural in :data:`_PLURAL_TO_SINGULAR_KIND` -- the
       irregulars (``ingresses``, ``persistentvolumeclaims``) that
       don't strip a trailing ``s`` cleanly.
    2. An operator-typed singular that already matches one of the
       mapped singular forms (``ingress``, ``storageclass``,
       ``persistentvolume``, ``persistentvolumeclaim``). Return as-is
       to avoid the strip-trailing-s branch mangling ``ingress`` into
       ``ingres``.
    3. Default: strip a trailing ``s`` (``pods`` -> ``pod``,
       ``services`` -> ``service``).
    """
    if kind in _PLURAL_TO_SINGULAR_KIND:
        return _PLURAL_TO_SINGULAR_KIND[kind]
    if kind in _PLURAL_TO_SINGULAR_KIND.values():
        return kind
    if kind.endswith("s") and len(kind) > 1:
        return kind[:-1]
    return kind


def product_from_git_version(git_version: str) -> str:
    """Map a Kubernetes ``gitVersion`` string to a product slug.

    The k8s API server's ``/version`` endpoint returns ``gitVersion`` in
    the form ``v<major>.<minor>.<patch><suffix>``. The suffix encodes the
    distribution: ``+rke2r1`` for RKE2, ``+k3s1`` for K3s, ``-eks-…`` for
    EKS, ``-gke.…`` for GKE, ``-aks`` for AKS. Vanilla upstream has no
    suffix (or ``+0`` for some custom builds).
    """
    if "+rke2" in git_version:
        return "rke2"
    if "+k3s" in git_version:
        return "k3s"
    if "-eks-" in git_version:
        return "eks"
    if "-gke." in git_version:
        return "gke"
    if "-aks" in git_version:
        return "aks"
    return "vanilla"


def _adapt_kubeconfig_loader(loader: KubeconfigLoader) -> CredentialLoader:
    """Adapt a legacy kubeconfig-dict loader onto the credential-loader contract.

    Preserves the ``kubeconfig_loader=`` injection every existing test
    uses: the dict the loader returns is wrapped in a
    :class:`~meho_backplane.connectors.kubernetes.kubeconfig.KubeconfigCredential`,
    so the static path is byte-identical and only vSphere Supervisor
    (WCP) targets ever take the new SSO branch.
    """

    async def _wrapped(target: KubernetesTargetLike, operator: Operator) -> KubernetesCredential:
        return KubeconfigCredential(await loader(target, operator))

    return _wrapped


def _active_cluster_name(config_dict: dict[str, Any]) -> str | None:
    """Resolve the cluster the kubeconfig's ``current-context`` selects.

    The connector never passes an explicit ``context`` to the loader, so
    the active cluster is the one the ``current-context``'s context names.
    Returns ``None`` for any kubeconfig that does not resolve cleanly
    (missing / non-string ``current-context``, no matching context, no
    ``cluster`` on the context) so the caller falls back to the embedded
    server unchanged.
    """
    ctx_name = config_dict.get("current-context")
    if not isinstance(ctx_name, str):
        return None
    for ctx in config_dict.get("contexts", []) or []:
        if isinstance(ctx, dict) and ctx.get("name") == ctx_name:
            inner = ctx.get("context")
            if isinstance(inner, dict):
                cluster = inner.get("cluster")
                return cluster if isinstance(cluster, str) else None
    return None


def _kubeconfig_dialing_target(
    config_dict: dict[str, Any], target: KubernetesTargetLike
) -> dict[str, Any]:
    """Return a kubeconfig copy whose active cluster dials the reachable target.

    A static kubeconfig embeds the cluster's own ``server`` — for a guest
    cluster that is a workload-network VIP the backplane cannot route, so
    dialing it hangs / raises ``ClientConnectorError``. When the target
    carries a routable ``host``, rewrite the active context's cluster so
    the standard client factory
    (:func:`~kubernetes_asyncio.config.new_client_from_config_dict` /
    :func:`~kubernetes_asyncio.config.load_kube_config_from_dict`) dials
    ``https://{host}:{port}`` instead, threading the target's TLS knobs
    onto the same cluster fields ``kubectl`` uses so the resulting
    :class:`Configuration` matches what the WCP path
    (:func:`~meho_backplane.connectors.kubernetes.wcp.build_wcp_api_configuration`)
    produces for a Supervisor:

    * ``server`` -> ``https://{target.host}:{target.port}`` (port default
      :data:`_DEFAULT_K8S_PORT`) — the operator-reachable address (e.g. a
      NAT alias), never the embedded internal VIP.
    * ``tls-server-name`` -> ``target.tls_server_name`` when set — the name
      the presented cert is verified against, so an alias whose cert SANs
      the internal VIP still verifies with hostname checking on. Left
      untouched otherwise (verification falls back to the dial host).
    * ``insecure-skip-tls-verify`` -> ``not target.verify_tls`` — the
      target's ``verify_tls`` is authoritative, overriding whatever the
      embedded cluster set (mirrors the WCP path's ``verify_tls`` wins).

    The embedded ``certificate-authority-data`` / ``certificate-authority``
    is left in place (the kubeconfig already carries the trust anchor).

    When the target carries no ``host``, or the kubeconfig has no
    resolvable active cluster, the mapping is returned unchanged — an
    appliance cluster whose ``server`` is already reachable keeps working
    exactly as before. The input dict is never mutated: only the touched
    cluster entry is copied.
    """
    host = getattr(target, "host", None)
    if not host:
        return config_dict
    cluster_name = _active_cluster_name(config_dict)
    if cluster_name is None:
        return config_dict

    port = target.port if target.port is not None else _DEFAULT_K8S_PORT
    verify_tls = bool(getattr(target, "verify_tls", True))
    tls_server_name = getattr(target, "tls_server_name", None)

    rewritten_clusters: list[Any] = []
    found = False
    for entry in config_dict.get("clusters", []) or []:
        if isinstance(entry, dict) and entry.get("name") == cluster_name:
            inner = dict(entry.get("cluster") or {})
            inner["server"] = f"https://{host}:{port}"
            inner["insecure-skip-tls-verify"] = not verify_tls
            if tls_server_name:
                inner["tls-server-name"] = tls_server_name
            rewritten_clusters.append({**entry, "cluster": inner})
            found = True
        else:
            rewritten_clusters.append(entry)
    if not found:
        return config_dict
    return {**config_dict, "clusters": rewritten_clusters}


def _probe_tls(target: KubernetesTargetLike) -> tuple[ssl.SSLContext | bool, dict[str, Any]]:
    """The TLS check of :meth:`KubernetesConnector.probe`: ``(verify, request extensions)``.

    A target with a pinned CA (``tls_ca_pin``) gets the Supervisor login's
    rule (:func:`~meho_backplane.connectors.kubernetes.wcp._wcp_tls`): a TLS
    context that trusts the pinned CA, and the certificate name
    ``tls_server_name`` (else the host, an IPv6 address without its
    brackets) as SNI. A target without one gets ``False``, with no extensions.
    """
    ca_pem = getattr(target, "tls_ca_pin", None)
    if not ca_pem:
        return False, {}  # NOSONAR S4830 — no known CA before the kubeconfig; see probe()
    host = target.host
    if host.startswith("[") and host.endswith("]"):
        host = host[1:-1]
    tls = _wcp_tls(
        host=host,
        verify_tls=bool(getattr(target, "verify_tls", True)),
        ca_pem=ca_pem,
        tls_server_name=getattr(target, "tls_server_name", None),
    )
    return tls.verify, {"sni_hostname": tls.server_hostname}


class KubernetesConnector(Connector):
    """Kubernetes connector -- reads kubeconfig per target, caches the client."""

    # Registry v2 metadata. The single-impl ``impl_id == product``
    # shape mirrors the Vault sibling (decision #8 -- the library name
    # ``kubernetes_asyncio`` lives in the package layout +
    # ``pyproject.toml`` dependency, not the registry triple). The
    # triple ``("k8s", "1.x", "k8s")`` round-trips through
    # :func:`~meho_backplane.operations._lookup.parse_connector_id`
    # for the canonical ``connector_id="k8s-1.x"`` shape every
    # operator surface (CLI alias verbs / meta-tool dispatch) bakes.
    # A future EKS-specific transport lands as a sibling row under
    # ``("k8s", "1.x", "<impl-id>")`` and selects via
    # ``target.preferred_impl_id`` -- the multi-impl shape the
    # v2 registry already supports.
    product = "k8s"
    version = "1.x"
    impl_id = "k8s"
    # Kubernetes lines that are supported upstream (1.35 to 1.37) plus the
    # 1.32 line that CI tests today. Older targets get a clear fit warning.
    supported_version_range = ">=1.32,<1.38"
    credential_ways = (
        CredentialWay(
            key="kubeconfig",
            label="Kubeconfig",
            fields=(
                CredentialField(
                    name="kubeconfig",
                    label="Kubeconfig",
                    help="The kubeconfig file of a service account, as text.",
                    multiline=True,
                ),
            ),
        ),
    )
    test_operation = "k8s.namespace.list"

    def __init__(
        self,
        *,
        kubeconfig_loader: KubeconfigLoader | None = None,
        credential_loader: CredentialLoader | None = None,
    ) -> None:
        """Wire the credential seam.

        ``credential_loader`` (new) resolves a target to a discriminated
        :class:`~meho_backplane.connectors.kubernetes.kubeconfig.KubernetesCredential`
        — a static kubeconfig or a vSphere Supervisor (WCP) SSO pair —
        and defaults to
        :func:`~meho_backplane.connectors.kubernetes.kubeconfig.load_kubernetes_credential`.
        ``kubeconfig_loader`` is the legacy kubeconfig-dict seam kept for
        the existing test injections; its dict result is adapted onto the
        credential contract as a
        :class:`~meho_backplane.connectors.kubernetes.kubeconfig.KubeconfigCredential`,
        so the static path stays byte-identical and only WCP targets take
        the new branch. Passing both is a wiring error.
        """
        if kubeconfig_loader is not None and credential_loader is not None:
            raise ValueError("pass at most one of kubeconfig_loader / credential_loader")
        if credential_loader is not None:
            self._credential_loader: CredentialLoader = credential_loader
        elif kubeconfig_loader is not None:
            self._credential_loader = _adapt_kubeconfig_loader(kubeconfig_loader)
        else:
            self._credential_loader = load_kubernetes_credential
        self._api_clients: dict[tuple[str, str, str], client.ApiClient] = {}
        # Parallel cache of websocket-transport clients, keyed the same
        # way as ``_api_clients`` (the tenant-unique ``(tenant_id, id)``
        # tuple plus the secret reference, from :meth:`_cache_key`). Only ``k8s.exec``
        # populates it -- pod exec is an HTTP Upgrade to the
        # ``v4.channel.k8s.io`` sub-protocol, which the ordinary
        # ``ApiClient`` cannot speak. Built lazily from the same
        # operator-identity kubeconfig and closed in :meth:`aclose`.
        self._ws_api_clients: dict[tuple[str, str, str], WsApiClient] = {}
        # The callers whose own Vault read of a target's secret passed.
        self._readers = SecretReaders()
        self._lock = asyncio.Lock()

    async def fingerprint(
        self,
        target: KubernetesTargetLike,
        operator: Operator | None = None,
    ) -> FingerprintResult:
        """Canonical fingerprint built from ``VersionApi.get_code()``.

        ``operator`` is the request-scoped operator when the fingerprint
        runs from an authenticated probe route (the REST
        ``POST /api/v1/targets/{name}/probe`` route and the UI
        ``POST /ui/connectors/{name}/probe`` re-probe button both lift
        an :class:`~meho_backplane.auth.operator.Operator` from the
        chassis JWT chain and pass it here). Forwarding the operator
        means the underlying :class:`KubeconfigLoader` reads the
        per-target kubeconfig under the **same identity** the dispatch
        path uses — Vault's JWT/OIDC auth method gets a valid Keycloak
        token and serves the read instead of rejecting it as
        ``malformed jwt: must have three parts`` (the placeholder JWT
        the system operator carried).

        ``operator=None`` is reserved for background / system-initiated
        callers that have no real operator in scope (the readiness probe
        worker, the K8s topology refresh). In that case the connector
        synthesises a system operator whose placeholder JWT fails closed
        at the live Vault loader — preserving the architectural posture
        that *system-initiated calls cannot perform an operator-context
        Vault read* (the locked Option A decision in
        :doc:`docs/architecture/connector-auth.md`).

        G0.16-T4 (#1306) converged this path with the dispatch surface
        — both now flow the operator through the same
        :func:`~meho_backplane.connectors.kubernetes.kubeconfig.load_kubernetes_credential`
        helper. See :doc:`docs/codebase/connectors-kubernetes.md`.

        A failure to reach the API server (the address rule, the network,
        TLS, a refused login, a refused read, a failed vSphere Supervisor
        login or another answer of the API) returns
        ``reachable=False`` with a ``reason``, like the other connector
        kinds. A credential MEHO cannot read still raises.
        """
        eff_operator = operator if operator is not None else synthesise_system_operator()
        try:
            api_client = await self._get_api_client(target, eff_operator)
            version = await client.VersionApi(api_client).get_code()
        except _FINGERPRINT_FAILURES as exc:
            # The status of the answer: 401 refuses the login; 403 refuses
            # the read for an account that signed in. The Supervisor's login
            # endpoint refuses a login with either.
            status = getattr(exc, "status", None)
            if isinstance(exc, WcpLoginError):
                status = 401 if exc.status_code in (401, 403) else None
            result = unreachable_fingerprint(
                exc,
                vendor="kubernetes",
                product="kubernetes",
                probe_method="GET /version",
                reason=failure_reason(
                    exc,
                    login_refused=status == 401,
                    access_denied=isinstance(exc, client.ApiException) and status == 403,
                ),
                # v0.49.0 let every one of these out: its caller answered an error.
                released_as_error=True,
            )
            _log.warning(
                "kubernetes_fingerprint_unreachable",
                target=getattr(target, "name", None),
                error=result.extras["error"],
            )
            return result
        return FingerprintResult(
            vendor="kubernetes",
            product=product_from_git_version(version.git_version),
            version=version.git_version,
            build=version.build_date,
            edition=None,
            reachable=True,
            probed_at=datetime.now(UTC),
            probe_method="GET /version",
            extras={
                "major": version.major,
                "minor": version.minor,
                "platform": version.platform,
                "go_version": version.go_version,
                "git_commit": version.git_commit,
                "git_tree_state": version.git_tree_state,
            },
        )

    async def probe(self, target: KubernetesTargetLike) -> ProbeResult:
        """Kubeconfig-free reachability check against ``/readyz`` (or ``/healthz``).

        TLS: when the target pins a CA (``tls_ca_pin``), the probe checks
        the server's certificate against it, by the same rule as the
        Supervisor login (:func:`~meho_backplane.connectors.kubernetes.wcp._wcp_tls`):
        the pinned CA, with the host name check against ``tls_server_name``
        (else the dial host). A target without a pinned CA keeps the
        unchecked probe (NOSONAR S4830): the probe runs before any
        kubeconfig is loaded, so the cluster's own CA (often a private
        one) is not known yet. The probe sends no token and no client
        certificate. A 401 response is treated as success —
        it means the API server is up and speaking TLS; auth surfaces at
        :meth:`execute` time, where the kubeconfig's
        ``certificate-authority-data`` checks the certificate.

        Endpoint fallback: ``GET /readyz`` first; on HTTP 404 retry
        ``GET /healthz`` (legacy clusters that predate ``/readyz`` or
        have it disabled). The first response whose status is in
        :data:`_PROBE_OK_STATUSES` short-circuits the probe.
        """
        port = target.port if target.port is not None else _DEFAULT_K8S_PORT
        base_url = f"https://{target.host}:{port}"
        start = time.monotonic()
        probed_at = datetime.now(UTC)
        endpoint = "/readyz"
        verify, extensions = _probe_tls(target)
        # The pinned transport checks the address and dials only the checked IP.
        transport = build_pinned_async_transport(screen_dial_addresses, verify=verify)
        try:
            async with httpx.AsyncClient(
                transport=transport, timeout=_PROBE_TIMEOUT_SECONDS
            ) as http:
                resp = await http.get(f"{base_url}{endpoint}", extensions=extensions)
                if resp.status_code == 404:
                    endpoint = "/healthz"
                    resp = await http.get(f"{base_url}{endpoint}", extensions=extensions)
        except (httpx.HTTPError, OSError, TargetDestinationBlockedError) as exc:
            return ProbeResult(
                ok=False,
                reason=f"{type(exc).__name__}: {exc}",
                latency_ms=None,
                probed_at=probed_at,
            )
        latency_ms = (time.monotonic() - start) * 1000.0
        if resp.status_code in _PROBE_OK_STATUSES:
            return ProbeResult(ok=True, latency_ms=latency_ms, probed_at=probed_at)
        return ProbeResult(
            ok=False,
            reason=f"HTTP {resp.status_code} on {endpoint}",
            latency_ms=latency_ms,
            probed_at=probed_at,
        )

    async def about(
        self,
        operator: Operator,
        target: KubernetesTargetLike,
        params: dict[str, Any],
    ) -> dict[str, Any]:
        """Return product flavour + version snapshot for *target*.

        Op-id: ``k8s.about``. The dispatcher routes here after the JSON
        Schema validator has accepted ``params`` (declared empty in
        :data:`~meho_backplane.connectors.kubernetes.ops.KUBERNETES_OPS`)
        and the reducer wraps the returned dict into
        ``OperationResult.result``. The handler reuses the same
        :meth:`kubernetes_asyncio.client.VersionApi.get_code` call
        :meth:`fingerprint` issues so the cluster pays one round-trip per
        ``k8s.about`` dispatch regardless of how many other ops touch
        ``VersionApi``.

        ``operator`` is the dispatch op's operator; it is forwarded to
        :meth:`_get_api_client` so a cold-cache kubeconfig load happens
        under the operator's identity (the locked Option A decision —
        per-target Vault read under the operator's Identity entity).
        ``dispatch_typed`` passes ``operator`` here because the signature
        names it. The returned dict is intentionally flat -- no nested
        ``extras`` -- so the dispatcher's default
        :class:`meho_backplane.operations.jsonflux_reducer.JsonFluxReducer`
        passes this scalar (non-set-shaped) payload through verbatim
        into ``OperationResult.result`` with a ``None`` handle; only
        set-shaped responses above the threshold are materialized into a
        :class:`~meho_backplane.connectors.schemas.ResultHandle`.
        """
        del params  # declared in schema; the handler intentionally ignores them
        api_client = await self._get_api_client(target, operator)
        version_api = client.VersionApi(api_client)
        version = await version_api.get_code()
        return {
            "product": product_from_git_version(version.git_version),
            "git_version": version.git_version,
            "build_date": version.build_date,
            "major": version.major,
            "minor": version.minor,
            "platform": version.platform,
            "go_version": version.go_version,
            "git_commit": version.git_commit,
            "git_tree_state": version.git_tree_state,
        }

    async def discover_topology(
        self,
        target: KubernetesTargetLike,
        *,
        operator: Operator | None = None,
    ) -> TopologyHints:
        """Return cluster + namespaces + nodes as a :class:`TopologyHints`.

        Op-side: this is the G0.14-T12 (#1201) populator the refresh
        service (:func:`meho_backplane.topology.refresh.refresh_target_topology`)
        calls on demand and on the per-tenant scheduled tick. The
        returned snapshot is diffed against the existing ``graph_node`` +
        ``graph_edge`` rows for ``(operator.tenant_id, target.id)`` and
        applied as inserts / updates / soft-deletes.

        Scope (deliberately minimal for v0.7):

        * one ``target`` :class:`NodeHint` for the cluster — properties
          carry the K8s server version, the same ``VersionApi.get_code()``
          payload :meth:`about` already issues. ``cluster`` is not in the
          v0.2 :data:`NodeKind` enum (the enum is closed per
          ``connectors/schemas.py``) so the cluster manifests as
          ``kind="target"``.
        * one ``namespace`` :class:`NodeHint` per namespace — properties
          from :func:`namespace_row` (``status`` / ``age_seconds`` /
          ``labels``).
        * one ``node`` :class:`NodeHint` per cluster node — properties
          from :func:`node_row` (``roles`` / ``version`` /
          ``kernel``…).
        * one ``belongs-to`` :class:`EdgeHint` from each namespace and
          each cluster node to the target node.

        Pods / services / ingresses / deployments / volumes are
        **explicitly out of scope** — each would multiply the
        per-refresh API-call cost in proportion to the namespace count.
        Sibling Tasks land them when refresh-cost data justifies the
        spend.

        ``operator`` is keyword-only with a ``None`` default to keep the
        :class:`Connector` ABC signature unchanged while letting the
        refresh service forward the acting operator. The forwarded
        operator flows through :meth:`_get_api_client`, which reads the
        target's kubeconfig from Vault under the operator's own token.

        **The scheduled run cannot read a kubeconfig stored in Vault
        today (#4952).** The per-tenant system operator the scheduler
        synthesises
        (:func:`~meho_backplane.topology.scheduler._system_operator`)
        has no person's token (``raw_jwt=""``), and MEHO does not read a
        target's credentials from Vault without one. So the scheduled
        refresh fails for every Kubernetes target whose credentials live
        in Vault with an
        :class:`~meho_backplane.connectors._shared.vault_creds.OperatorTokenRequiredError`,
        which the scheduler reports as an expected outcome. Such targets
        are updated only when a logged-in operator runs
        ``meho topology refresh <target>``. A deployment whose credential
        store is GCP Secret Manager reads with its own service identity,
        so its scheduled refreshes work.

        The ``None`` fall-back synthesises the system operator the
        fingerprint/probe paths already use, so a direct caller (test,
        future on-demand surface that doesn't yet thread the operator)
        still works closed-loop.
        """
        from meho_backplane.connectors.kubernetes._topology import build_topology_hints

        eff_operator = operator if operator is not None else synthesise_system_operator()
        api_client = await self._get_api_client(target, eff_operator)
        version_api = client.VersionApi(api_client)
        core_v1 = client.CoreV1Api(api_client)
        version = await version_api.get_code()
        namespaces_resp = await core_v1.list_namespace()
        nodes_resp = await core_v1.list_node()
        return build_topology_hints(
            target_name=target.name,
            version=version,
            namespaces=list(namespaces_resp.items or []),
            nodes=list(nodes_resp.items or []),
        )

    async def k8s_namespace_list(
        self,
        operator: Operator,
        target: KubernetesTargetLike,
        params: dict[str, Any],
    ) -> dict[str, Any]:
        """List namespaces -- one row per namespace with phase / age / labels.

        Op-id: ``k8s.namespace.list``. Wraps ``CoreV1Api.list_namespace()``
        and projects each :class:`V1Namespace` through
        :func:`~meho_backplane.connectors.kubernetes.ops_core.namespace_row`
        so the wire shape is stable across the test seam (where
        ``namespace_row`` is unit-tested directly against synthetic
        :class:`V1Namespace` instances) and the live API path.

        ``operator`` is forwarded to :meth:`_get_api_client` so a
        cold-cache kubeconfig load runs under the operator's identity;
        see :meth:`about` for the threading rationale. ``params`` is
        declared empty in the op's
        :attr:`~meho_backplane.connectors.kubernetes.ops_core.K8S_NAMESPACE_LIST_PARAMETER_SCHEMA`;
        the dispatcher's :class:`Draft202012Validator` rejects any extra
        keys before this handler runs.
        """
        del params
        api_client = await self._get_api_client(target, operator)
        core_v1 = client.CoreV1Api(api_client)
        resp = await core_v1.list_namespace()
        rows = [namespace_row(ns) for ns in resp.items]
        return {"rows": rows, "total": len(rows)}

    async def k8s_node_list(
        self,
        operator: Operator,
        target: KubernetesTargetLike,
        params: dict[str, Any],
    ) -> dict[str, Any]:
        """List cluster nodes -- name / status / roles / version / kernel / IP / taints.

        Op-id: ``k8s.node.list``. Wraps ``CoreV1Api.list_node()`` and
        projects each :class:`V1Node` through
        :func:`~meho_backplane.connectors.kubernetes.ops_core.node_row`.
        With the switch ``K8S_NODE_LIST_RESOURCES`` on, it then adds each
        node's size and ``requested`` sum from the pod list
        (:func:`~meho_backplane.connectors.kubernetes._node_resources.add_node_resources`).
        The Ready-condition mapping ("Ready" / "NotReady" / "Unknown") and
        the role-label derivation are both helpers in :mod:`ops_core` so
        the unit tests pin those mappings against synthetic
        :class:`V1Node` instances without an event loop.

        ``operator`` is forwarded to :meth:`_get_api_client`; see
        :meth:`about` for the threading rationale.
        """
        del params
        api_client = await self._get_api_client(target, operator)
        core_v1 = client.CoreV1Api(api_client)
        resp = await core_v1.list_node()
        rows = [node_row(n) for n in resp.items]
        if node_list_resources_on():
            await add_node_resources(rows, resp.items, core_v1.list_pod_for_all_namespaces)
        return {"rows": rows, "total": len(rows)}

    async def k8s_service_list(
        self,
        operator: Operator,
        target: KubernetesTargetLike,
        params: dict[str, Any],
    ) -> dict[str, Any]:
        """List services per-namespace or cluster-wide.

        Op-id: ``k8s.service.list``. Branches on ``all_namespaces``
        between ``CoreV1Api.list_namespaced_service(namespace, ...)``
        and ``CoreV1Api.list_service_for_all_namespaces(...)``
        (G0.17-T1 #1330) and projects each :class:`V1Service` through
        :func:`~meho_backplane.connectors.kubernetes.ops_network.service_row`.
        The helper is pure so the unit suite pins the wire shape
        against synthetic fixtures without booting an event loop.
        Forwards ``label_selector`` verbatim to the API.

        ``operator`` is forwarded to :meth:`_get_api_client`; see
        :meth:`about` for the threading rationale.
        """
        from meho_backplane.connectors.kubernetes.ops_network import service_row

        namespace: str | None = params.get("namespace")
        all_namespaces = bool(params.get("all_namespaces", False))
        label_selector = params.get("label_selector")
        api_client = await self._get_api_client(target, operator)
        core_v1 = client.CoreV1Api(api_client)
        kwargs: dict[str, Any] = {}
        if label_selector:
            kwargs["label_selector"] = label_selector
        if all_namespaces:
            resp = await core_v1.list_service_for_all_namespaces(**kwargs)
        else:
            # Schema enforces XOR; ``or ""`` is defensive against a
            # future schema relaxation.
            resp = await core_v1.list_namespaced_service(namespace=namespace or "", **kwargs)
        rows = [service_row(s) for s in resp.items]
        return {"rows": rows, "total": len(rows)}

    async def k8s_ingress_list(
        self,
        operator: Operator,
        target: KubernetesTargetLike,
        params: dict[str, Any],
    ) -> dict[str, Any]:
        """List ingresses per-namespace or cluster-wide.

        Op-id: ``k8s.ingress.list``. Branches on ``all_namespaces``
        between
        ``NetworkingV1Api.list_namespaced_ingress(namespace, ...)``
        and ``NetworkingV1Api.list_ingress_for_all_namespaces(...)``
        (G0.17-T1 #1330) and projects each :class:`V1Ingress` through
        :func:`~meho_backplane.connectors.kubernetes.ops_network.ingress_row`.
        Forwards ``label_selector`` verbatim to the API.

        ``operator`` is forwarded to :meth:`_get_api_client`; see
        :meth:`about` for the threading rationale.
        """
        from meho_backplane.connectors.kubernetes.ops_network import ingress_row

        namespace: str | None = params.get("namespace")
        all_namespaces = bool(params.get("all_namespaces", False))
        label_selector = params.get("label_selector")
        api_client = await self._get_api_client(target, operator)
        networking_v1 = client.NetworkingV1Api(api_client)
        kwargs: dict[str, Any] = {}
        if label_selector:
            kwargs["label_selector"] = label_selector
        if all_namespaces:
            resp = await networking_v1.list_ingress_for_all_namespaces(**kwargs)
        else:
            resp = await networking_v1.list_namespaced_ingress(namespace=namespace or "", **kwargs)
        rows = [ingress_row(i) for i in resp.items]
        return {"rows": rows, "total": len(rows)}

    async def k8s_configmap_list(
        self,
        operator: Operator,
        target: KubernetesTargetLike,
        params: dict[str, Any],
    ) -> dict[str, Any]:
        """List configmaps per-namespace or cluster-wide -- **keys only, no values**.

        Op-id: ``k8s.configmap.list``. Branches on ``all_namespaces``
        between
        ``CoreV1Api.list_namespaced_config_map(namespace, ...)`` and
        ``CoreV1Api.list_config_map_for_all_namespaces(...)``
        (G0.17-T1 #1330) and projects each :class:`V1ConfigMap`
        through
        :func:`~meho_backplane.connectors.kubernetes.ops_config.configmap_list_row`,
        which deliberately omits ``data`` / ``binary_data`` values.
        The privacy contract holds identically across both paths.
        Operators wanting values call ``k8s.configmap.info`` per
        configmap so the audit row records the targeted read.
        Forwards ``label_selector`` verbatim to the API.

        ``operator`` is forwarded to :meth:`_get_api_client`; see
        :meth:`about` for the threading rationale.
        """
        from meho_backplane.connectors.kubernetes.ops_config import configmap_list_row

        namespace: str | None = params.get("namespace")
        all_namespaces = bool(params.get("all_namespaces", False))
        label_selector = params.get("label_selector")
        api_client = await self._get_api_client(target, operator)
        core_v1 = client.CoreV1Api(api_client)
        kwargs: dict[str, Any] = {}
        if label_selector:
            kwargs["label_selector"] = label_selector
        if all_namespaces:
            resp = await core_v1.list_config_map_for_all_namespaces(**kwargs)
        else:
            resp = await core_v1.list_namespaced_config_map(namespace=namespace or "", **kwargs)
        rows = [configmap_list_row(cm) for cm in resp.items]
        return {"rows": rows, "total": len(rows)}

    async def k8s_configmap_info(
        self,
        operator: Operator,
        target: KubernetesTargetLike,
        params: dict[str, Any],
    ) -> dict[str, Any]:
        """Read a single configmap with full data + binary_data.

        Op-id: ``k8s.configmap.info``. Wraps
        ``CoreV1Api.read_namespaced_config_map(name, namespace)`` and
        projects the result through
        :func:`~meho_backplane.connectors.kubernetes.ops_config.configmap_info`.
        Counterpart to ``k8s.configmap.list``; the targeted read records
        a per-configmap audit row.

        ``operator`` is forwarded to :meth:`_get_api_client`; see
        :meth:`about` for the threading rationale.
        """
        from meho_backplane.connectors.kubernetes.ops_config import configmap_info

        api_client = await self._get_api_client(target, operator)
        core_v1 = client.CoreV1Api(api_client)
        cm = await core_v1.read_namespaced_config_map(
            name=params["name"], namespace=params["namespace"]
        )
        return configmap_info(cm)

    async def k8s_event_list(
        self,
        operator: Operator,
        target: KubernetesTargetLike,
        params: dict[str, Any],
    ) -> dict[str, Any]:
        """List events most-recent-first, truncated to ``limit``; per-namespace or cluster-wide.

        Op-id: ``k8s.event.list``. Branches on ``all_namespaces``
        between ``CoreV1Api.list_namespaced_event(namespace, ...)``
        (default) and ``CoreV1Api.list_event_for_all_namespaces(...)``
        (G0.17-T1 #1330 -- the cluster-wide
        ``kubectl get events -A`` operator question) and projects each
        :class:`CoreV1Event` through
        :func:`~meho_backplane.connectors.kubernetes.ops_events.event_row`.
        Per-row ``namespace`` already flows through ``event_row`` so
        cross-namespace results stay distinguishable.

        The K8s API server returns events in resource-version order
        (creation order), **not** last-seen order, and offers no
        server-side ``orderBy`` knob -- see
        https://kubernetes.io/docs/reference/using-api/api-concepts/#resource-versions
        for the ordering contract. Passing the caller's ``limit``
        directly to the API would therefore truncate an arbitrary
        creation-ordered prefix before the client-side
        :func:`sort_event_rows_recent_first` ever runs, defeating the
        "N most-recent" acceptance criterion: an event created hours
        ago but firing every minute would drop out of a small
        ``--limit 10`` result while an old quiescent event near the
        top of the creation order kept its slot.

        Instead, the handler always asks the API for up to
        :data:`MAX_EVENT_LIMIT` rows -- a bounded superset -- then
        sorts the projection by ``last_seen_seconds`` and truncates
        client-side to the caller's ``limit``. The cap is set in
        :mod:`ops_events` (currently 500) at the same operator-ergonomic
        ceiling the schema's ``maximum`` enforces; above that the
        operator is better served by a ``field_selector`` /
        ``label_selector`` than by a bigger result set (the K8s API
        itself paginates above ~1k items per response in most
        deployments).
        """
        from meho_backplane.connectors.kubernetes.ops_events import (
            DEFAULT_EVENT_LIMIT,
            MAX_EVENT_LIMIT,
            event_row,
            sort_event_rows_recent_first,
        )

        namespace: str | None = params.get("namespace")
        all_namespaces = bool(params.get("all_namespaces", False))
        limit = int(params.get("limit", DEFAULT_EVENT_LIMIT))
        # Defence in depth: the schema's ``maximum`` already enforces
        # the cap. Keep the explicit clamp so a future schema relaxation
        # cannot exceed the ceiling silently -- same discipline as
        # ``k8s.logs``'s tail clamp.
        if limit > MAX_EVENT_LIMIT:
            limit = MAX_EVENT_LIMIT
        field_selector = params.get("field_selector")
        label_selector = params.get("label_selector")

        api_client = await self._get_api_client(target, operator)
        core_v1 = client.CoreV1Api(api_client)
        # Always pull up to MAX_EVENT_LIMIT rows so the client-side
        # sort sees the full recency-relevant superset; the caller's
        # ``limit`` truncates after the sort. See the docstring above
        # for the ordering rationale.
        kwargs: dict[str, Any] = {"limit": MAX_EVENT_LIMIT}
        if field_selector:
            kwargs["field_selector"] = field_selector
        if label_selector:
            kwargs["label_selector"] = label_selector
        if all_namespaces:
            resp = await core_v1.list_event_for_all_namespaces(**kwargs)
        else:
            # Schema enforces exactly-one-of (namespace, all_namespaces);
            # the ``or ""`` cast is defensive against a future schema
            # relaxation that would otherwise crash with a TypeError
            # from kubernetes_asyncio.
            resp = await core_v1.list_namespaced_event(namespace=namespace or "", **kwargs)
        rows = [event_row(e) for e in resp.items]
        sorted_rows = sort_event_rows_recent_first(rows)
        truncated = sorted_rows[:limit]
        return {"rows": truncated, "total": len(truncated)}

    async def k8s_storageclass_list(
        self,
        operator: Operator,
        target: KubernetesTargetLike,
        params: dict[str, Any],
    ) -> dict[str, Any]:
        """List StorageClasses -- name / provisioner / default / expansion.

        Op-id: ``k8s.storageclass.list``. Wraps
        ``StorageV1Api.list_storage_class()`` and projects each
        :class:`V1StorageClass` through
        :func:`~meho_backplane.connectors.kubernetes.ops_storage.storageclass_row`.
        Cluster-scoped (no parameters, mirrors ``k8s.node.list``).

        ``operator`` is forwarded to :meth:`_get_api_client`; see
        :meth:`about` for the threading rationale.
        """
        from meho_backplane.connectors.kubernetes.ops_storage import storageclass_row

        del params
        api_client = await self._get_api_client(target, operator)
        storage_v1 = client.StorageV1Api(api_client)
        resp = await storage_v1.list_storage_class()
        rows = [storageclass_row(sc) for sc in resp.items]
        return {"rows": rows, "total": len(rows)}

    async def k8s_persistentvolume_list(
        self,
        operator: Operator,
        target: KubernetesTargetLike,
        params: dict[str, Any],
    ) -> dict[str, Any]:
        """List PersistentVolumes -- phase / capacity / storage class / claim.

        Op-id: ``k8s.persistentvolume.list``. Wraps
        ``CoreV1Api.list_persistent_volume()`` and projects each
        :class:`V1PersistentVolume` through
        :func:`~meho_backplane.connectors.kubernetes.ops_storage.persistentvolume_row`.
        Cluster-scoped (no parameters, mirrors ``k8s.node.list``).

        ``operator`` is forwarded to :meth:`_get_api_client`; see
        :meth:`about` for the threading rationale.
        """
        from meho_backplane.connectors.kubernetes.ops_storage import persistentvolume_row

        del params
        api_client = await self._get_api_client(target, operator)
        core_v1 = client.CoreV1Api(api_client)
        resp = await core_v1.list_persistent_volume()
        rows = [persistentvolume_row(pv) for pv in resp.items]
        return {"rows": rows, "total": len(rows)}

    async def k8s_persistentvolumeclaim_list(
        self,
        operator: Operator,
        target: KubernetesTargetLike,
        params: dict[str, Any],
    ) -> dict[str, Any]:
        """List PersistentVolumeClaims per-namespace or cluster-wide.

        Op-id: ``k8s.persistentvolumeclaim.list``. Branches on
        ``all_namespaces`` between
        ``CoreV1Api.list_namespaced_persistent_volume_claim(namespace, ...)``
        and
        ``CoreV1Api.list_persistent_volume_claim_for_all_namespaces(...)``
        (the shared XOR selector, G0.17-T1 #1330) and projects each
        :class:`V1PersistentVolumeClaim` through
        :func:`~meho_backplane.connectors.kubernetes.ops_storage.persistentvolumeclaim_row`.

        ``operator`` is forwarded to :meth:`_get_api_client`; see
        :meth:`about` for the threading rationale.
        """
        from meho_backplane.connectors.kubernetes.ops_storage import persistentvolumeclaim_row

        namespace: str | None = params.get("namespace")
        all_namespaces = bool(params.get("all_namespaces", False))
        api_client = await self._get_api_client(target, operator)
        core_v1 = client.CoreV1Api(api_client)
        if all_namespaces:
            resp = await core_v1.list_persistent_volume_claim_for_all_namespaces()
        else:
            # Schema enforces XOR; ``or ""`` is defensive against a
            # future schema relaxation.
            resp = await core_v1.list_namespaced_persistent_volume_claim(namespace=namespace or "")
        rows = [persistentvolumeclaim_row(pvc) for pvc in resp.items]
        return {"rows": rows, "total": len(rows)}

    async def k8s_crd_list(
        self,
        operator: Operator,
        target: KubernetesTargetLike,
        params: dict[str, Any],
    ) -> dict[str, Any]:
        """List CustomResourceDefinitions -- group / kind / plural / scope / versions.

        Op-id: ``k8s.crd.list``. Wraps
        ``ApiextensionsV1Api.list_custom_resource_definition()`` and
        projects each :class:`V1CustomResourceDefinition` through
        :func:`~meho_backplane.connectors.kubernetes.ops_customresource.crd_row`.
        The discovery op for the generic ``k8s.cr.*`` reads.

        ``operator`` is forwarded to :meth:`_get_api_client`; see
        :meth:`about` for the threading rationale.
        """
        from meho_backplane.connectors.kubernetes.ops_customresource import crd_row

        del params
        api_client = await self._get_api_client(target, operator)
        ext_v1 = client.ApiextensionsV1Api(api_client)
        resp = await ext_v1.list_custom_resource_definition()
        rows = [crd_row(crd) for crd in resp.items]
        return {"rows": rows, "total": len(rows)}

    async def k8s_cr_list(
        self,
        operator: Operator,
        target: KubernetesTargetLike,
        params: dict[str, Any],
    ) -> dict[str, Any]:
        """List custom-resource objects by group/version/plural.

        Op-id: ``k8s.cr.list``. Branches on whether a ``namespace`` is
        supplied between
        ``CustomObjectsApi.list_namespaced_custom_object(...)`` and
        ``CustomObjectsApi.list_cluster_custom_object(...)`` -- the
        cluster form lists a namespaced CRD across every namespace, or a
        cluster-scoped CRD's objects. ``group=""`` (the core group) goes
        to ``/api/{version}`` instead (#3840). CustomObjectsApi returns a plain
        dict (CRs have no typed model), so the ``items`` list is read
        with ``.get`` and each object projects through
        :func:`~meho_backplane.connectors.kubernetes.ops_customresource.custom_resource_row`
        (metadata + bounded spec excerpt).

        ``operator`` is forwarded to :meth:`_get_api_client`; see
        :meth:`about` for the threading rationale.
        """
        from meho_backplane.connectors.kubernetes.ops_core_objects import (
            list_core_objects,
            list_items,
        )
        from meho_backplane.connectors.kubernetes.ops_customresource import custom_resource_rows

        group: str = params["group"]
        version: str = params["version"]
        plural: str = params["plural"]
        namespace: str | None = params.get("namespace")
        api_client = await self._get_api_client(target, operator)
        custom = client.CustomObjectsApi(api_client)
        if group == "":
            resp = await list_core_objects(
                api_client, version=version, plural=plural, namespace=namespace
            )
        elif namespace:
            resp = await custom.list_namespaced_custom_object(
                group=group, version=version, namespace=namespace, plural=plural
            )
        else:
            resp = await custom.list_cluster_custom_object(
                group=group, version=version, plural=plural
            )
        items = list_items(resp, group=group, plural=plural)
        fields: list[str] | None = params.get("fields")
        # Building a row reads every text value of the object, so it runs in a
        # worker thread and the event loop stays free for other calls.
        rows = await asyncio.to_thread(custom_resource_rows, items, fields)
        return {"rows": rows, "total": len(rows)}

    async def k8s_cr_info(
        self,
        operator: Operator,
        target: KubernetesTargetLike,
        params: dict[str, Any],
    ) -> dict[str, Any]:
        """Read one named custom-resource object.

        Op-id: ``k8s.cr.info``. Branches on whether a ``namespace`` is
        supplied between
        ``CustomObjectsApi.get_namespaced_custom_object(...)`` and
        ``CustomObjectsApi.get_cluster_custom_object(...)`` (or the
        ``/api/{version}`` core root when ``group=""``, #3840) and returns
        the single-object projection from
        :func:`~meho_backplane.connectors.kubernetes.ops_customresource.custom_resource_row`
        (a flat dict, not a rows/total envelope -- the counterpart to
        ``k8s.configmap.info``).

        ``operator`` is forwarded to :meth:`_get_api_client`; see
        :meth:`about` for the threading rationale.
        """
        from meho_backplane.connectors.kubernetes.ops_customresource import custom_resource_row

        group: str = params["group"]
        version: str = params["version"]
        plural: str = params["plural"]
        name: str = params["name"]
        namespace: str | None = params.get("namespace")
        api_client = await self._get_api_client(target, operator)
        custom = client.CustomObjectsApi(api_client)
        if group == "":
            from meho_backplane.connectors.kubernetes.ops_core_objects import get_core_object

            obj = await get_core_object(
                api_client, version=version, plural=plural, name=name, namespace=namespace
            )
        elif namespace:
            obj = await custom.get_namespaced_custom_object(
                group=group, version=version, namespace=namespace, plural=plural, name=name
            )
        else:
            obj = await custom.get_cluster_custom_object(
                group=group, version=version, plural=plural, name=name
            )
        return await asyncio.to_thread(custom_resource_row, obj, params.get("fields"))

    async def k8s_ls(
        self,
        operator: Operator,
        target: KubernetesTargetLike,
        params: dict[str, Any],
    ) -> dict[str, Any]:
        """Synthetic walker -- list inventory at a logical path.

        Op-id: ``k8s.ls``. Three shapes by *path*:

        * ``/`` (or omitted) -- ``{namespaces: [...], cluster_kinds: [...]}``.
          ``namespaces`` is the sorted namespace names; ``cluster_kinds`` is
          the fixed list from
          :data:`~meho_backplane.connectors.kubernetes.ops_core.K8S_CLUSTER_KINDS`.
        * ``/<namespace>`` -- ``{namespace: <ns>, kinds: [{kind, count}],
          cluster_kinds_omitted: true}``. The handler probes each kind in
          :data:`~meho_backplane.connectors.kubernetes.ops_core.K8S_NAMESPACED_KIND_LISTERS`
          with ``limit=1`` and reads the response's
          ``metadata.remaining_item_count`` to derive the count without
          pulling every row -- the operator-facing "how many pods are in
          argocd?" question costs one round-trip per kind, not one per
          row.
        * ``/<namespace>/<kind>`` -- forwards to ``k8s.<kind>.list`` via
          :meth:`execute` (the dispatcher shim). ``statefulsets`` and
          ``daemonsets`` go to ``k8s.workload.list``. A kind with no list
          op, or a sub-op that fails, raises, so the outer answer is an
          error (not ``ok`` with an error inside). The message names the
          kinds ``k8s.ls`` can list.

        Forwarding-through-execute (rather than calling
        ``CoreV1Api.list_namespaced_<kind>`` directly here) means the
        kind-specific ops' own dispatcher path -- parameter validation,
        the default
        :class:`meho_backplane.operations.jsonflux_reducer.JsonFluxReducer`
        handle creation, audit row, broadcast -- runs verbatim. The
        forwarding handler is structural plumbing, not a semantic
        shortcut.

        ``operator`` is forwarded to :meth:`_get_api_client` (and to the
        sub-op forwarder); see :meth:`about` for the threading rationale.
        """
        raw_path = params.get("path", "/")
        # Normalise the path: empty string and "/" both map to the root;
        # leading slash is stripped before splitting so "/argocd" parses
        # to ["argocd"], not ["", "argocd"].
        if not isinstance(raw_path, str):
            # Defensive: the JSON Schema's ``type: string`` should catch
            # non-string inputs before the handler runs, but the schema's
            # ``default`` clause means an absent param arrives as the
            # schema default ("/"). A wrong-type override surfaces here.
            raise TypeError(f"k8s.ls path must be a string, got {type(raw_path).__name__}")
        segments = [s for s in raw_path.split("/") if s]

        if not segments:
            return await self._k8s_ls_root(target, operator)
        if len(segments) == 1:
            return await self._k8s_ls_namespace(target, operator, segments[0])
        if len(segments) == 2:
            return await self._k8s_ls_namespace_kind(target, operator, segments[0], segments[1])
        # Deeper paths aren't a documented v0.2 shape; collapse to the
        # namespace/kind forwarder against the first two segments. The
        # operator gets a useful result rather than an opaque error.
        return await self._k8s_ls_namespace_kind(target, operator, segments[0], segments[1])

    async def _k8s_ls_root(
        self,
        target: KubernetesTargetLike,
        operator: Operator,
    ) -> dict[str, Any]:
        """Cluster-root view: list namespace names + the fixed cluster-kind list."""
        api_client = await self._get_api_client(target, operator)
        core_v1 = client.CoreV1Api(api_client)
        resp = await core_v1.list_namespace()
        names = sorted(
            ns.metadata.name
            for ns in resp.items
            if ns.metadata is not None and ns.metadata.name is not None
        )
        return {
            "path": "/",
            "namespaces": names,
            "cluster_kinds": list(K8S_CLUSTER_KINDS),
        }

    async def _k8s_ls_namespace(
        self,
        target: KubernetesTargetLike,
        operator: Operator,
        namespace: str,
    ) -> dict[str, Any]:
        """Per-namespace kind summary -- one round-trip per probed kind.

        Each probed kind is fetched with ``limit=1`` so the server can
        emit the row count via :class:`V1ListMeta.remaining_item_count`
        without streaming every row back. The total count is
        ``len(items) + (remaining_item_count or 0)`` because the server
        treats the first ``limit`` rows as inline and the remainder as
        the "still to fetch" tail.

        The server may leave ``remaining_item_count`` out while it still
        sends a continue token (it does for some list calls). The count is
        then not known: it lands as ``count=None`` with an ``error``, never
        as the one row read.

        A per-kind probe that raises (RBAC-shaped 403, deprecated kind on
        an older cluster, transient API server blip) lands as
        ``count=None`` with the exception class on ``error`` so the
        operator sees which kinds aren't enumerable rather than a single
        500-shaped failure for the whole ls. The error names the class
        and, for an API error, the API's own message; never the text of
        another exception, which can carry a URL or a token.
        """
        api_client = await self._get_api_client(target, operator)
        core_v1 = client.CoreV1Api(api_client)
        kinds: list[dict[str, Any]] = []
        for kind_label, method_name in K8S_NAMESPACED_KIND_LISTERS:
            method = getattr(core_v1, method_name, None)
            if method is None:
                # Defensive: a typo in the table would otherwise surface as
                # an opaque AttributeError mid-walk. Record it as the
                # error shape so the rest of the kinds still report.
                kinds.append(
                    {
                        "kind": kind_label,
                        "count": None,
                        "error": f"AttributeError: CoreV1Api has no {method_name!r}",
                    }
                )
                continue
            try:
                resp = await method(namespace=namespace, limit=1)
                inline = len(resp.items) if resp.items is not None else 0
                remaining = resp.metadata.remaining_item_count if resp.metadata else None
                more = bool(resp.metadata and resp.metadata._continue)
                if type(remaining) is int and remaining >= 0:
                    kinds.append({"kind": kind_label, "count": inline + remaining})
                elif remaining is not None or more:
                    kinds.append(
                        {
                            "kind": kind_label,
                            "count": None,
                            "error": "the API server did not say how many there are",
                        }
                    )
                else:
                    kinds.append({"kind": kind_label, "count": inline})
            except Exception as exc:
                kinds.append(
                    {
                        "kind": kind_label,
                        "count": None,
                        "error": (
                            f"{type(exc).__name__}: {kubernetes_api_error_text(exc)}"
                            if isinstance(exc, client.ApiException)
                            else type(exc).__name__
                        ),
                    }
                )
        return {
            "path": f"/{namespace}",
            "namespace": namespace,
            "kinds": kinds,
            "cluster_kinds_omitted": True,
        }

    async def _k8s_ls_namespace_kind(
        self,
        target: KubernetesTargetLike,
        operator: Operator,
        namespace: str,
        kind: str,
    ) -> dict[str, Any]:
        """Forward to ``k8s.<kind>.list`` via the connector's dispatcher shim.

        The shim resolves the kind-specific op's descriptor. A kind with
        no ``list`` op (``unknown_op``) or any other failed sub-op makes
        this method raise, so the caller sees an error at the top level.
        The ``unknown_op`` message names the kinds that can be listed.

        The caller's ``operator`` goes with the forwarded call. The sub-op
        then reads the target's credentials under the caller's identity,
        as a direct call of that sub-op would. A system operator could not:
        the client cache refuses it and Vault rejects its placeholder token.

        ``kind`` is normalised before dispatch: operators type the
        plural form (``pods``, matching ``kubectl get pods``), but the
        op-id namespace follows the singular convention from #320's op
        listing (``k8s.pod.list``, not ``k8s.pods.list``). The
        :data:`_PLURAL_TO_SINGULAR_KIND` map handles the common irregulars
        that don't strip a trailing ``s`` cleanly (``ingresses`` ->
        ``ingress``, ``persistentvolumeclaims`` ->
        ``persistentvolumeclaim``); everything else (``pods`` ->
        ``pod``, ``services`` -> ``service``) takes the strip-trailing-s
        branch. Operators who pass a singular form directly
        (``/argocd/pod``) get a no-op normalisation.
        """
        op_kind = _normalise_kind_to_singular(kind)
        sub_op_id = f"k8s.{op_kind}.list"
        sub_params: dict[str, Any] = {"namespace": namespace}
        if op_kind in _APPS_WORKLOAD_KINDS:
            # StatefulSets and DaemonSets share one list op with Deployments.
            sub_op_id = "k8s.workload.list"
            sub_params["kind"] = _APPS_WORKLOAD_KINDS[op_kind]
        sub_result = await self.execute(target, sub_op_id, sub_params, operator=operator)
        if sub_result.status != "ok":
            # Raising makes the outer answer an error too. A caller that reads
            # only the outer status must not see "ok" with no rows.
            if (sub_result.extras or {}).get("error_code") == "unknown_op":
                raise ValueError(
                    f"k8s.ls cannot list the kind {kind!r}. "
                    f"Kinds it can list: {', '.join(_LS_LISTABLE_KINDS)}."
                )
            raise RuntimeError(f"k8s.ls {sub_op_id} failed: {sub_result.error}")
        # OperationResult is a Pydantic model; ``.model_dump()`` gives
        # the dict shape future dispatch-recording machinery (audit row,
        # broadcast event) can serialise without an extra round-trip.
        return {
            "path": f"/{namespace}/{kind}",
            "forwarded_to": sub_op_id,
            "result": sub_result.model_dump(mode="json"),
        }

    async def logs(
        self,
        operator: Operator,
        target: KubernetesTargetLike,
        params: dict[str, Any],
    ) -> dict[str, Any]:
        """Bound-method shim for the ``k8s.logs`` op.

        Op-id: ``k8s.logs``. Delegates to
        :func:`~meho_backplane.connectors.kubernetes.ops_logs.k8s_logs`
        with ``self`` injected as the ``connector`` argument so the
        handler can reach the cached :class:`ApiClient` via
        :meth:`_get_api_client` without an extra registry lookup. The
        module-level function carries the real logic so a future
        per-op-handler-file split (one ``ops_<verb>.py`` per op,
        without a class) keeps the API stable.

        ``operator`` is forwarded to the module-level handler so it can
        reach the cached :class:`ApiClient` (cold-cache load happens
        under the operator's identity). Schema validation runs in the
        dispatcher before this method is called; the function-level
        handler re-reads only validated values.
        """
        from meho_backplane.connectors.kubernetes.ops_logs import k8s_logs

        return await k8s_logs(self, target, operator, params)

    async def logs_read(
        self,
        operator: Operator,
        target: KubernetesTargetLike,
        params: dict[str, Any],
    ) -> dict[str, Any]:
        """Bound-method shim for the ``k8s.logs.read`` op (shared log read shape)."""
        from meho_backplane.connectors.kubernetes.ops_logs_read import k8s_logs_read

        return await k8s_logs_read(self, target, operator, params)

    async def exec_command(
        self,
        operator: Operator,
        target: KubernetesTargetLike,
        params: dict[str, Any],
    ) -> dict[str, Any]:
        """Bound-method shim for the ``k8s.exec`` op (G3.14-T2 #1404).

        Op-id: ``k8s.exec``. Delegates to
        :func:`~meho_backplane.connectors.kubernetes.ops_exec.k8s_exec`
        with ``self`` injected so the handler can reach both the cached
        read :class:`ApiClient` (for pod/container resolution) and the
        parallel websocket-transport :class:`WsApiClient` (for the exec
        itself) via :meth:`_get_api_client` / :meth:`_get_ws_api_client`.

        Dangerous + approval-gated (``requires_approval=True``):
        command-and-capture only, no interactive PTY. ``operator`` is
        forwarded so a cold-cache kubeconfig load runs under the
        operator's identity; see :meth:`about` for the threading
        rationale.
        """
        from meho_backplane.connectors.kubernetes.ops_exec import k8s_exec

        return await k8s_exec(self, target, operator, params)

    async def k8s_pod_list(
        self,
        operator: Operator,
        target: KubernetesTargetLike,
        params: dict[str, Any],
    ) -> dict[str, Any]:
        """Bound-method shim for the ``k8s.pod.list`` op (G3.2-T3 #323).

        Delegates to
        :func:`~meho_backplane.connectors.kubernetes.ops_workload.k8s_pod_list`.
        Same module-level-function shape :meth:`logs` uses so a future
        per-op-handler-file split keeps the registration API stable.

        ``operator`` is forwarded to the module-level handler; see
        :meth:`about` for the threading rationale.
        """
        from meho_backplane.connectors.kubernetes.ops_workload import (
            k8s_pod_list as _k8s_pod_list,
        )

        return await _k8s_pod_list(self, target, operator, params)

    async def k8s_pod_info(
        self,
        operator: Operator,
        target: KubernetesTargetLike,
        params: dict[str, Any],
    ) -> dict[str, Any]:
        """Bound-method shim for the ``k8s.pod.info`` op (G3.2-T3 #323).

        ``operator`` is forwarded to the module-level handler; see
        :meth:`about` for the threading rationale.
        """
        from meho_backplane.connectors.kubernetes.ops_workload import (
            k8s_pod_info as _k8s_pod_info,
        )

        return await _k8s_pod_info(self, target, operator, params)

    async def k8s_deployment_list(
        self,
        operator: Operator,
        target: KubernetesTargetLike,
        params: dict[str, Any],
    ) -> dict[str, Any]:
        """Bound-method shim for the ``k8s.deployment.list`` op (G3.2-T3 #323).

        ``operator`` is forwarded to the module-level handler; see
        :meth:`about` for the threading rationale.
        """
        from meho_backplane.connectors.kubernetes.ops_workload import (
            k8s_deployment_list as _k8s_deployment_list,
        )

        return await _k8s_deployment_list(self, target, operator, params)

    async def k8s_deployment_info(
        self,
        operator: Operator,
        target: KubernetesTargetLike,
        params: dict[str, Any],
    ) -> dict[str, Any]:
        """Bound-method shim for the ``k8s.deployment.info`` op (G3.2-T3 #323).

        ``operator`` is forwarded to the module-level handler; see
        :meth:`about` for the threading rationale.
        """
        from meho_backplane.connectors.kubernetes.ops_workload import (
            k8s_deployment_info as _k8s_deployment_info,
        )

        return await _k8s_deployment_info(self, target, operator, params)

    async def k8s_workload_list(
        self,
        operator: Operator,
        target: KubernetesTargetLike,
        params: dict[str, Any],
    ) -> dict[str, Any]:
        """Bound-method shim for the ``k8s.workload.list`` op."""
        from meho_backplane.connectors.kubernetes.ops_workload_set import k8s_workload_list as _h

        return await _h(self, target, operator, params)

    async def k8s_job_list(
        self,
        operator: Operator,
        target: KubernetesTargetLike,
        params: dict[str, Any],
    ) -> dict[str, Any]:
        """Bound-method shim for the ``k8s.job.list`` op.

        ``operator`` is forwarded to the module-level handler; see
        :meth:`about` for the threading rationale.
        """
        from meho_backplane.connectors.kubernetes.ops_job import k8s_job_list as _k8s_job_list

        return await _k8s_job_list(self, target, operator, params)

    async def k8s_job_info(
        self,
        operator: Operator,
        target: KubernetesTargetLike,
        params: dict[str, Any],
    ) -> dict[str, Any]:
        """Bound-method shim for the ``k8s.job.info`` op.

        ``operator`` is forwarded to the module-level handler; see
        :meth:`about` for the threading rationale.
        """
        from meho_backplane.connectors.kubernetes.ops_job import k8s_job_info as _k8s_job_info

        return await _k8s_job_info(self, target, operator, params)

    async def k8s_scale(
        self,
        operator: Operator,
        target: KubernetesTargetLike,
        params: dict[str, Any],
    ) -> dict[str, Any]:
        """Bound-method shim for ``k8s.scale`` (G3.14-T1 #1403)."""
        from meho_backplane.connectors.kubernetes.ops_write import k8s_scale

        return await k8s_scale(self, target, operator, params)

    async def k8s_rollout_restart(
        self,
        operator: Operator,
        target: KubernetesTargetLike,
        params: dict[str, Any],
    ) -> dict[str, Any]:
        """Bound-method shim for ``k8s.rollout.restart`` (G3.14-T1 #1403)."""
        from meho_backplane.connectors.kubernetes.ops_write import k8s_rollout_restart

        return await k8s_rollout_restart(self, target, operator, params)

    async def k8s_namespace_create(
        self,
        operator: Operator,
        target: KubernetesTargetLike,
        params: dict[str, Any],
    ) -> dict[str, Any]:
        """Bound-method shim for ``k8s.namespace.create`` (G3.14-T1 #1403)."""
        from meho_backplane.connectors.kubernetes.ops_write import k8s_namespace_create

        return await k8s_namespace_create(self, target, operator, params)

    async def k8s_annotate(
        self,
        operator: Operator,
        target: KubernetesTargetLike,
        params: dict[str, Any],
    ) -> dict[str, Any]:
        """Bound-method shim for ``k8s.annotate`` (G3.14-T1 #1403)."""
        from meho_backplane.connectors.kubernetes.ops_write import k8s_annotate

        return await k8s_annotate(self, target, operator, params)

    async def k8s_label(
        self,
        operator: Operator,
        target: KubernetesTargetLike,
        params: dict[str, Any],
    ) -> dict[str, Any]:
        """Bound-method shim for ``k8s.label`` (G3.14-T1 #1403)."""
        from meho_backplane.connectors.kubernetes.ops_write import k8s_label

        return await k8s_label(self, target, operator, params)

    async def k8s_cordon(
        self,
        operator: Operator,
        target: KubernetesTargetLike,
        params: dict[str, Any],
    ) -> dict[str, Any]:
        """Bound-method shim for ``k8s.cordon`` (G3.14-T1 #1403)."""
        from meho_backplane.connectors.kubernetes.ops_write import k8s_cordon

        return await k8s_cordon(self, target, operator, params)

    async def k8s_apply(
        self,
        operator: Operator,
        target: KubernetesTargetLike,
        params: dict[str, Any],
    ) -> dict[str, Any]:
        """Bound-method shim for ``k8s.apply`` (G3.14-T1 #1403)."""
        from meho_backplane.connectors.kubernetes.ops_write_dangerous import k8s_apply

        return await k8s_apply(self, target, operator, params)

    async def k8s_delete(
        self,
        operator: Operator,
        target: KubernetesTargetLike,
        params: dict[str, Any],
    ) -> dict[str, Any]:
        """Bound-method shim for ``k8s.delete`` (G3.14-T1 #1403)."""
        from meho_backplane.connectors.kubernetes.ops_write_dangerous import k8s_delete

        return await k8s_delete(self, target, operator, params)

    async def k8s_secret_create(
        self,
        operator: Operator,
        target: KubernetesTargetLike,
        params: dict[str, Any],
    ) -> dict[str, Any]:
        """Bound-method shim for ``k8s.secret.create`` (G3.14-T1 #1403)."""
        from meho_backplane.connectors.kubernetes.ops_write_dangerous import (
            k8s_secret_create,
        )

        return await k8s_secret_create(self, target, operator, params)

    async def k8s_job_create(
        self,
        operator: Operator,
        target: KubernetesTargetLike,
        params: dict[str, Any],
    ) -> dict[str, Any]:
        """Bound-method shim for ``k8s.job.create`` (G3.14-T1 #1403)."""
        from meho_backplane.connectors.kubernetes.ops_write_dangerous import (
            k8s_job_create,
        )

        return await k8s_job_create(self, target, operator, params)

    async def k8s_cronjob_run(
        self,
        operator: Operator,
        target: KubernetesTargetLike,
        params: dict[str, Any],
    ) -> dict[str, Any]:
        """Bound-method shim for ``k8s.cronjob.run``."""
        from meho_backplane.connectors.kubernetes.ops_cronjob import k8s_cronjob_run

        return await k8s_cronjob_run(self, target, operator, params)

    async def k8s_cronjob_list(
        self,
        operator: Operator,
        target: KubernetesTargetLike,
        params: dict[str, Any],
    ) -> dict[str, Any]:
        """Bound-method shim for ``k8s.cronjob.list``."""
        from meho_backplane.connectors.kubernetes.ops_cronjob_list import k8s_cronjob_list

        return await k8s_cronjob_list(self, target, operator, params)

    async def k8s_meho_release_info(
        self,
        operator: Operator,
        target: KubernetesTargetLike,
        params: dict[str, Any],
    ) -> dict[str, Any]:
        """Bound-method shim for ``k8s.meho.release.info``."""
        from meho_backplane.connectors.kubernetes.ops_meho_release import k8s_meho_release_info

        return await k8s_meho_release_info(self, target, operator, params)

    async def k8s_node_disk(
        self,
        operator: Operator,
        target: KubernetesTargetLike,
        params: dict[str, Any],
    ) -> dict[str, Any]:
        """Bound-method shim for ``k8s.node.disk``."""
        from meho_backplane.connectors.kubernetes.ops_node_disk import k8s_node_disk

        return await k8s_node_disk(self, target, operator, params)

    async def k8s_node_images(
        self,
        operator: Operator,
        target: KubernetesTargetLike,
        params: dict[str, Any],
    ) -> dict[str, Any]:
        """Bound-method shim for ``k8s.node.images``."""
        from meho_backplane.connectors.kubernetes.ops_node_disk import k8s_node_images

        return await k8s_node_images(self, target, operator, params)

    async def k8s_secret_read_to_ref(
        self,
        operator: Operator,
        target: KubernetesTargetLike,
        params: dict[str, Any],
    ) -> dict[str, Any]:
        """Bound-method shim for ``k8s.secret.read_to_ref`` (#3496)."""
        from meho_backplane.connectors.kubernetes.ops_secret_read import (
            k8s_secret_read_to_ref,
        )

        return await k8s_secret_read_to_ref(self, target, operator, params)

    async def k8s_secret_list(
        self,
        operator: Operator,
        target: KubernetesTargetLike,
        params: dict[str, Any],
    ) -> dict[str, Any]:
        """Bound-method shim for ``k8s.secret.list`` (key names only, never a value)."""
        from meho_backplane.connectors.kubernetes.ops_secret_list import k8s_secret_list

        return await k8s_secret_list(self, target, operator, params)

    async def k8s_secret_info(
        self,
        operator: Operator,
        target: KubernetesTargetLike,
        params: dict[str, Any],
    ) -> dict[str, Any]:
        """Bound-method shim for ``k8s.secret.info`` (key names and sizes, never a value)."""
        from meho_backplane.connectors.kubernetes.ops_secret_list import k8s_secret_info

        return await k8s_secret_info(self, target, operator, params)

    async def k8s_secret_compare_to_ref(
        self,
        operator: Operator,
        target: KubernetesTargetLike,
        params: dict[str, Any],
    ) -> dict[str, Any]:
        """Bound-method shim for ``k8s.secret.compare_to_ref``."""
        from meho_backplane.connectors.kubernetes.ops_secret_compare import (
            k8s_secret_compare_to_ref,
        )

        return await k8s_secret_compare_to_ref(self, target, operator, params)

    async def k8s_secret_update(
        self,
        operator: Operator,
        target: KubernetesTargetLike,
        params: dict[str, Any],
    ) -> dict[str, Any]:
        """Bound-method shim for ``k8s.secret.update``."""
        from meho_backplane.connectors.kubernetes.ops_secret_write import k8s_secret_update

        return await k8s_secret_update(self, target, operator, params)

    async def k8s_secret_delete(
        self,
        operator: Operator,
        target: KubernetesTargetLike,
        params: dict[str, Any],
    ) -> dict[str, Any]:
        """Bound-method shim for ``k8s.secret.delete``."""
        from meho_backplane.connectors.kubernetes.ops_secret_write import k8s_secret_delete

        return await k8s_secret_delete(self, target, operator, params)

    async def k8s_finalizer_remove(
        self,
        operator: Operator,
        target: KubernetesTargetLike,
        params: dict[str, Any],
    ) -> dict[str, Any]:
        """Bound-method shim for ``k8s.finalizer.remove``."""
        from meho_backplane.connectors.kubernetes.ops_finalizer import k8s_finalizer_remove

        return await k8s_finalizer_remove(self, target, operator, params)

    async def k8s_auth_can_i(
        self,
        operator: Operator,
        target: KubernetesTargetLike,
        params: dict[str, Any],
    ) -> dict[str, Any]:
        """Bound-method shim for ``k8s.auth.can_i`` (#3840)."""
        from meho_backplane.connectors.kubernetes.ops_access import k8s_auth_can_i

        return await k8s_auth_can_i(self, target, operator, params)

    async def k8s_auth_rules(
        self,
        operator: Operator,
        target: KubernetesTargetLike,
        params: dict[str, Any],
    ) -> dict[str, Any]:
        """Bound-method shim for ``k8s.auth.rules`` (#3840)."""
        from meho_backplane.connectors.kubernetes.ops_access import k8s_auth_rules

        return await k8s_auth_rules(self, target, operator, params)

    async def k8s_admission_webhook_list(
        self,
        operator: Operator,
        target: KubernetesTargetLike,
        params: dict[str, Any],
    ) -> dict[str, Any]:
        """Bound-method shim for ``k8s.admission_webhook.list`` (#3840)."""
        from meho_backplane.connectors.kubernetes.ops_admission import (
            k8s_admission_webhook_list,
        )

        return await k8s_admission_webhook_list(self, target, operator, params)

    @classmethod
    async def register_operations(cls) -> None:
        """Upsert every op in :data:`KUBERNETES_OPS` into ``endpoint_descriptor``.

        Called from the application lifespan after the registry has
        eager-imported every connector module. Walks
        :data:`~meho_backplane.connectors.kubernetes.ops.KUBERNETES_OPS`
        and routes each row through
        :func:`~meho_backplane.operations.typed_register.register_typed_operation`,
        which:

        * Derives ``handler_ref`` from the bound method's
          ``__module__`` + ``__qualname__`` (e.g.
          ``"meho_backplane.connectors.kubernetes.connector.KubernetesConnector.about"``).
        * Inserts a new row on first call; skips the embedding compute
          on re-call with unchanged summary / description / tags
          (body-hash skip-re-embed branch).
        * Always advances ``updated_at`` so operators can grep the
          last-registration timestamp.

        Idempotent across pod restarts. Errors propagate to the
        lifespan; the fail-fast deployment shape the rest of the
        chassis tasks established is what the operator wants here
        (a missing migration or a partial DB state is a deploy bug,
        not a runtime degradation).
        """
        # Imported lazily so a test that imports the connector module
        # without the operations package available (e.g. an isolated
        # unit test of ``product_from_git_version``) still works -- the
        # operations package transitively imports the embedding service,
        # which pulls in ONNX runtime and a 100 MB+ model on first
        # touch.
        from meho_backplane.operations.typed_register import register_typed_operation

        # Bind handler attrs once into a list of (op, bound-method)
        # tuples so the error message names the op_id when a typo in
        # KUBERNETES_OPS' handler_attr would otherwise surface as a
        # confusing ``AttributeError`` deep inside the helper.
        bindings: list[tuple[Any, Any]] = []
        for op in KUBERNETES_OPS:
            handler = getattr(cls, op.handler_attr, None)
            if handler is None:
                raise AttributeError(
                    f"KubernetesConnector op {op.op_id!r} declares "
                    f"handler_attr={op.handler_attr!r} but the class has no such attribute"
                )
            bindings.append((op, handler))

        resources_on = node_list_resources_on()
        for op, handler in bindings:
            if resources_on and op.op_id == NODE_LIST_OP_ID:
                op = with_node_resources(op)
            op = with_switched_apply_hint(op)
            when_to_use: str | None
            if op.group_key is None:
                when_to_use = None
            else:
                when_to_use = _WHEN_TO_USE_BY_GROUP.get(op.group_key)
                if when_to_use is None:
                    raise ValueError(
                        f"KubernetesConnector op {op.op_id!r} declares "
                        f"group_key={op.group_key!r} but no curated "
                        f"when_to_use exists for that key. Add an entry "
                        f"to _WHEN_TO_USE_BY_GROUP in "
                        f"meho_backplane.connectors.kubernetes.connector "
                        f"so list_operation_groups surfaces a real "
                        f"selection signal instead of the auto-derive "
                        f"template."
                    )
            await register_typed_operation(
                product=cls.product,
                version=cls.version,
                impl_id=cls.impl_id,
                op_id=op.op_id,
                handler=handler,
                summary=op.summary,
                description=op.description,
                parameter_schema=op.parameter_schema,
                response_schema=op.response_schema,
                group_key=op.group_key,
                when_to_use=when_to_use,
                tags=list(op.tags),
                safety_level=op.safety_level,
                requires_approval=op.requires_approval,
                effect=op.effect,
                deletes=op.deletes,
                cannot_be_undone=op.cannot_be_undone,
                runs_caller_code=op.runs_caller_code,
                turns_off_safeguard=op.turns_off_safeguard,
                interrupts_service=op.interrupts_service,
                credential=op.credential,
                caller_address=op.caller_address,
                hard_to_undo=op.hard_to_undo,
                changes_rights=op.changes_rights,
                llm_instructions=op.llm_instructions,
            )
        _log.info(
            "kubernetes_operations_registered",
            count=len(bindings),
            product=cls.product,
            version=cls.version,
            impl_id=cls.impl_id,
        )

    # code-quality-allow: pre-existing G3.2-T1 #321 skeleton; T11 #412
    # only edits the docstring (function is shorter post-edit). Refactor
    # into helpers is deferred to a separate Task.
    async def execute(
        self,
        target: KubernetesTargetLike,
        op_id: str,
        params: dict[str, Any],
        *,
        operator: Operator | None = None,
    ) -> OperationResult:
        """Dispatcher shim -- delegates to G0.6's ``dispatch``-shaped lookup.

        Routes for *op_id* by:

        1. Looking up the descriptor for
           ``(product=cls.product, version=cls.version, impl_id=cls.impl_id, op_id)``
           against the global / built-in row set
           (``tenant_id IS NULL`` -- typed registrations are always
           global by construction).
        2. Unknown op_id -> the structured ``unknown_op``
           :class:`OperationResult` the dispatcher itself produces, via
           :func:`~meho_backplane.operations._errors.result_unknown_op`.
        3. Known op_id -> resolves ``descriptor.handler_ref`` via
           :func:`~meho_backplane.operations._handler_resolve.import_handler`,
           binds it against this instance when the resolved symbol is
           an unbound method (the bound-method case is the typed-
           connector convention), and invokes it with
           ``(target, params)``.

        The shim does not run the full dispatcher path (policy gate,
        audit, broadcast). A caller that has an
        :class:`~meho_backplane.auth.operator.Operator` passes it as
        ``operator``; the handler then runs under that identity, and the
        sub-op's credential read works as it does for a direct call of
        the sub-op. The ``k8s.ls /<ns>/<kind>`` forwarder is such a
        caller. Without ``operator`` the shim synthesises a system
        :class:`Operator` with a placeholder ``raw_jwt`` (the shape the
        fingerprint / probe paths use,
        :func:`~meho_backplane.connectors._shared.system_operator.synthesise_system_operator`).
        That operator is refused by the client cache and fails closed at
        the Vault read rather than silently authenticating as a backplane
        identity — the system-call carve-out from
        :doc:`docs/architecture/connector-auth.md`. The operator-aware surface is
        ``POST /api/v1/operations/call`` via the G0.6 meta-tools; the
        pre-G0.6 chassis route was removed by G0.6-T11 (#412). The
        shim's contract is:

        * Same ``unknown_op`` shape the dispatcher emits.
        * Same ``connector_error`` shape on handler exceptions.
        * Same ``invalid_params`` shape on schema-validation failures.

        Result envelope mirrors :class:`OperationResult` so the
        FastAPI route's ``unknown_op``-extraction logic continues to
        work unchanged.
        """
        # Lazy imports for the same rationale documented on
        # ``register_operations`` -- pure-python tests that exercise
        # ``fingerprint``/``probe`` shouldn't pay the operations
        # package's import cost.
        import inspect

        from sqlalchemy import select

        from meho_backplane.db.engine import get_sessionmaker
        from meho_backplane.db.models import EndpointDescriptor
        from meho_backplane.operations._errors import (
            result_connector_error,
            result_if_left_out,
            result_invalid_params,
            result_unknown_op,
        )
        from meho_backplane.operations._handler_resolve import (
            import_handler,
            is_unbound_method,
        )
        from meho_backplane.operations._left_out import left_out_row_clause
        from meho_backplane.operations._lookup import count_known_ops
        from meho_backplane.operations._validate import validate_params

        start = time.monotonic()

        def _elapsed() -> float:
            return (time.monotonic() - start) * 1000.0

        # Global-only descriptor lookup. The dispatcher's
        # ``lookup_descriptor`` takes an operator tenant_id for the
        # tenant-scoped-first fallback; the chassis path lacks one, so
        # we hit only the global row set. Typed registrations are
        # always global (``tenant_id IS NULL``) by construction.
        sessionmaker = get_sessionmaker()
        async with sessionmaker() as session:
            result = await session.execute(
                select(EndpointDescriptor).where(
                    EndpointDescriptor.tenant_id.is_(None),
                    EndpointDescriptor.product == self.product,
                    EndpointDescriptor.version == self.version,
                    EndpointDescriptor.impl_id == self.impl_id,
                    EndpointDescriptor.op_id == op_id,
                    EndpointDescriptor.is_enabled.is_(True),
                    left_out_row_clause(),
                )
            )
            descriptor = result.scalar_one_or_none()

        if descriptor is None:
            left_out = result_if_left_out(
                product=self.product,
                version=self.version,
                impl_id=self.impl_id,
                op_id=op_id,
                duration_ms=_elapsed(),
            )
            if left_out is not None:
                return left_out
            known_op_count = await count_known_ops(
                tenant_id=None,  # operator-less chassis path: global rows only
                product=self.product,
                version=self.version,
                impl_id=self.impl_id,
            )
            return result_unknown_op(op_id, known_op_count, _elapsed())

        # Parameter validation. The dispatcher runs this before the
        # policy gate; the shim runs it before invocation for the
        # same reason (cheap rejection of malformed inputs).
        validation_errors = validate_params(descriptor.parameter_schema, params)
        if validation_errors:
            return result_invalid_params(op_id, validation_errors, _elapsed())

        # Handler resolution + bound-method binding. ``import_handler``
        # walks the dotted path via importlib + getattr; the bound-
        # method shape (``module.ClassName.method``) returns the
        # unbound function, which we rebind against ``self``.
        handler = import_handler(descriptor.handler_ref or "")
        if is_unbound_method(handler, type(self)):
            handler = handler.__get__(self, type(self))

        # Signature introspection mirroring ``dispatch_typed``: the
        # operator-aware handlers (every k8s op after #948) name
        # ``operator`` in their signature so the dispatcher knows to
        # forward it. The caller's operator is forwarded when given;
        # otherwise a system operator stands in, and the kubeconfig
        # loader's fail-closed guard surfaces a clear error if the cache
        # misses. The ``raw``/no-``operator``-named branch stays in place
        # so the same shim works against an older handler that hasn't
        # been re-shaped.
        param_names = list(inspect.signature(handler).parameters.keys())
        acting_operator = operator if operator is not None else synthesise_system_operator()
        try:
            if "operator" in param_names:
                raw = await handler(operator=acting_operator, target=target, params=params)
            else:
                raw = await handler(target=target, params=params)
        except Exception as exc:
            return result_connector_error(op_id, exc, _elapsed())

        return OperationResult(
            status="ok",
            op_id=op_id,
            result=raw if isinstance(raw, (dict, list)) else {"value": raw},
            duration_ms=_elapsed(),
        )

    async def aclose(self) -> None:
        """Close every cached client (REST + websocket). Idempotent."""
        async with self._lock:
            for api_client in self._api_clients.values():
                await api_client.close()
            self._api_clients.clear()
            # The websocket-transport clients (``k8s.exec``) hold their
            # own aiohttp connector pool; close them too so no socket is
            # leaked on connector teardown.
            for ws_client in self._ws_api_clients.values():
                await ws_client.close()
            self._ws_api_clients.clear()
            self._readers.clear()

    @staticmethod
    def _cache_key(target: KubernetesTargetLike) -> tuple[str, str, str]:
        """Tenant-unique ``(tenant_id, id, secret_ref)`` cache key for *target*.

        Delegates to the shared
        :func:`~meho_backplane.connectors._shared.cache_key.target_secret_cache_key`
        so both client caches derive the identical key and no
        two-cache-keying-skew can creep in. ``id`` is the targets-table
        primary key and ``(tenant_id, name)`` is its only uniqueness
        constraint, so ``(tenant_id, id)`` uniquely identifies one target
        row across all tenants.

        This replaces the former ``secret_ref``-only key (security F04,
        evoila/meho#266): keying on the Vault path alone collapsed two
        targets in different tenants that happen to share a ``secret_ref``
        onto one entry, so the second tenant was served the first
        tenant's authenticated client without ever passing its own
        credential-store authorization. ``(tenant_id, id)`` is the row's
        stable identity. The secret reference is part of the key too, so a
        call uses only a client built from the secret its own target holds:
        a call that started before the reference changed never takes a
        client built from the new secret. Rotating the credential or
        revoking the target is handled by :meth:`invalidate_credentials`,
        which drops the clients of every secret reference of the target.
        """
        return target_secret_cache_key(target)

    async def _get_api_client(
        self,
        target: KubernetesTargetLike,
        operator: Operator,
    ) -> client.ApiClient:
        """Resolve (and cache) the :class:`ApiClient` for *target*.

        The single lock serialises concurrent first-use for any target;
        in practice the second caller hits the cache fast-path. The slow
        credential read + client build happens under the lock so two
        concurrent callers for the same target don't both pay the cost.

        ``operator`` is forwarded to the injected
        :class:`~meho_backplane.connectors.kubernetes.kubeconfig.CredentialLoader`
        so the default
        :func:`~meho_backplane.connectors.kubernetes.kubeconfig.load_kubernetes_credential`
        reads the per-target secret under the operator's identity
        (``vault_client_for_operator(operator)``) and discriminates a
        static kubeconfig from a vSphere Supervisor (WCP) SSO pair. An
        injected test loader receives the same ``(target, operator)``
        pair so the wiring is exercised by both the default and the
        injected path.

        Cache-hit fast path: when the :class:`ApiClient` is already
        cached for this target's :meth:`_cache_key`, a *real* operator
        reuses it — the credential is tied to the target's shared service
        account rather than the acting operator, so the client is
        shareable across real operators. For a WCP target the cached
        client's short-lived Supervisor token refreshes transparently via
        the :class:`Configuration`'s ``refresh_api_key_hook`` — the client
        object stays cached, only its bearer rotates. A future
        per-operator auth model (impersonation) would re-key the cache on
        operator identity.

        The fast path is **closed to the synthesised system operator**
        (:func:`~meho_backplane.connectors._shared.system_operator.is_system_operator`),
        as every peer connector's cache is (#1008): a system/operator-less
        caller — reachable through :meth:`execute` without an ``operator`` —
        always falls through to the fail-closed credential loader and can
        never be served a warm client a real operator primed but it could
        not resolve itself. In production the loader then fails closed at
        the operator-context Vault read (the placeholder JWT is rejected),
        so the cache write below is never reached for the system operator.
        """
        key = self._cache_key(target)
        async with self._lock:
            cached = self._api_clients.get(key)
            if cached is not None and not is_system_operator(operator):
                # The caller's own Vault read, once per caller and target.
                await self._readers.ensure_read(
                    target, operator, lambda: self._credential_loader(target, operator)
                )
                return cached
            credential = await self._credential_loader(target, operator)
            self._readers.record(target, operator)
            if isinstance(credential, WcpSsoCredential):
                api_client = client.ApiClient(
                    configuration=await self._wcp_configuration(target, credential)
                )
            else:
                api_client = await new_passive_api_client(
                    _kubeconfig_dialing_target(credential.config, target)
                )
            try:
                await check_api_client_dials(api_client)
            except BaseException:
                await api_client.close()
                raise
            instrument_api_client(api_client)
            self._api_clients[key] = api_client
            _log.info(
                "kubernetes_api_client_built",
                target=target.name,
                host=target.host,
            )
            return api_client

    async def _wcp_configuration(
        self,
        target: KubernetesTargetLike,
        credential: WcpSsoCredential,
    ) -> client.Configuration:
        """Build a self-refreshing :class:`Configuration` for a WCP Supervisor.

        Delegates to
        :func:`~meho_backplane.connectors.kubernetes.wcp.build_wcp_api_configuration`,
        which performs the ``/wcp/login`` SSO exchange, takes the
        Supervisor CA from the response, dials the operator-reachable
        ``target.host`` (never the internal-VIP ``server`` the login
        returns), and installs the token-refresh hook. The TLS knobs are
        read defensively (``verify_tls`` defaults on, ``tls_ca_pin`` and
        ``tls_server_name`` are optional) so the narrow
        :class:`KubernetesTargetLike` Protocol stays unchanged while the
        concrete ``Target`` model's fields are honoured;
        ``tls_server_name`` names the cert's SAN when the Supervisor is
        dialed through a NAT alias and is threaded onto both the login and
        API legs.
        """
        port = target.port if target.port is not None else _DEFAULT_K8S_PORT
        return await build_wcp_api_configuration(
            host=target.host,
            api_port=port,
            username=credential.username,
            password=credential.password,
            verify_tls=bool(getattr(target, "verify_tls", True)),
            ca_pem=getattr(target, "tls_ca_pin", None),
            tls_server_name=getattr(target, "tls_server_name", None),
        )

    async def _get_ws_api_client(
        self,
        target: KubernetesTargetLike,
        operator: Operator,
    ) -> WsApiClient:
        """Resolve (and cache) the websocket-transport client for *target*.

        Mirrors :meth:`_get_api_client` exactly -- same lock, same
        tenant-unique :meth:`_cache_key`, same operator-identity
        credential load, same system-operator fast-path closure
        (:func:`~meho_backplane.connectors._shared.system_operator.is_system_operator`,
        #1008) -- but builds a
        :class:`~kubernetes_asyncio.stream.WsApiClient` instead of an
        ordinary :class:`~kubernetes_asyncio.client.ApiClient`. The ws
        client is the only transport that can speak the
        ``v4.channel.k8s.io`` pod-exec sub-protocol; it is built lazily
        (only ``k8s.exec`` touches it) so read-only targets never pay
        for a second client.

        For a static-kubeconfig target the kubeconfig is loaded the same
        way :func:`~kubernetes_asyncio.config.new_client_from_config_dict`
        does -- a fresh :class:`~kubernetes_asyncio.client.Configuration`
        populated by
        :func:`~kubernetes_asyncio.config.load_kube_config_from_dict` --
        then handed to the ``WsApiClient`` constructor. A vSphere
        Supervisor (WCP) target instead gets the self-refreshing
        :class:`Configuration` from :meth:`_wcp_configuration`, so exec
        over a Supervisor rides the same token-refresh hook the read path
        uses. Separate ``Configuration`` instances keep the REST and ws
        clients from sharing mutable auth state.
        """
        # Local import: pulled only on the exec path so the read-only
        # ops don't drag the stream sub-package into every import.
        from kubernetes_asyncio.client.configuration import Configuration

        key = self._cache_key(target)
        async with self._lock:
            cached = self._ws_api_clients.get(key)
            if cached is not None and not is_system_operator(operator):
                # The caller's own Vault read, once per caller and target.
                await self._readers.ensure_read(
                    target, operator, lambda: self._credential_loader(target, operator)
                )
                return cached
            credential = await self._credential_loader(target, operator)
            self._readers.record(target, operator)
            if isinstance(credential, WcpSsoCredential):
                ws_config = await self._wcp_configuration(target, credential)
            else:
                ws_config = type.__call__(Configuration)
                await load_passive_kubeconfig(
                    _kubeconfig_dialing_target(credential.config, target), ws_config
                )
            ws_client = WsApiClient(configuration=ws_config)
            try:
                await check_api_client_dials(ws_client)
            except BaseException:
                await ws_client.close()
                raise
            self._ws_api_clients[key] = ws_client
            _log.info(
                "kubernetes_ws_api_client_built",
                target=target.name,
                host=target.host,
            )
            return ws_client

    async def invalidate_credentials(self, target: KubernetesTargetLike) -> None:
        """Evict both cached clients for *target* so the next call re-reads Vault.

        Duck-typed credential-eviction hook (#2396): the dispatcher's
        establish-auth-failure arm probes for ``invalidate_credentials``
        via ``getattr`` and calls it so an operator's out-of-band
        credential restage converges on the next dispatch without a
        backplane restart. It is also the seam that satisfies the F04
        (evoila/meho#266) requirement that credential rotation, target
        mutation and revocation invalidate both cache types: dropping the
        cached :class:`ApiClient` (REST) *and* :class:`WsApiClient`
        (exec/websocket) of the target, for every secret reference of its
        :meth:`_cache_key`, forces the next :meth:`_get_api_client` /
        :meth:`_get_ws_api_client` to re-read the (possibly rotated or
        re-pointed) credential and rebuild.

        The evicted clients are closed so their aiohttp/httpx connector
        pools are not leaked, under the same lock the build path holds so
        the pop is serialised against an in-flight build. A WCP target's
        normal mid-session token expiry does **not** route here — that is
        handled in place by the cached :class:`Configuration`'s
        refresh hook (out of scope for this eviction); only a genuine
        rotation / mutation / revocation drops the whole client.
        """
        async with self._lock:
            api_clients = [
                self._api_clients.pop(key) for key in target_entry_keys(self._api_clients, target)
            ]
            for api_client in api_clients:
                await api_client.close()
            ws_clients = [
                self._ws_api_clients.pop(key)
                for key in target_entry_keys(self._ws_api_clients, target)
            ]
            for ws_client in ws_clients:
                await ws_client.close()
            self._readers.forget(target)
            if api_clients or ws_clients:
                _log.info(
                    "kubernetes_client_cache_invalidated",
                    target=target.name,
                    host=target.host,
                )
