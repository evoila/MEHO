# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 evoila Group

"""Agent surface settings: what an AI agent sees -- knowledge, search, the
docs corpus, MCP tool texts, and connector hints.

Part of :class:`meho_backplane.settings.Settings`.
"""

import os
from typing import Any
from uuid import UUID

from pydantic import BaseModel, Field, field_validator

from meho_backplane._settings._env import (
    AGENT_FACING,
    env_kwargs,
    parse_bool_env,
)
from meho_backplane.mcp_profile_config import ConnectorProfile, parse_connector_profiles


class AgentSurfaceSettings(BaseModel):
    """Agent surface settings.

    Attributes
    ----------
    mcp_client_per_tool_kind:
        List one login client per AI tool kind in ``GET /api/v1/auth-config``
        (``mcp_clients``): ``meho-mcp-code`` for Claude Code and
        ``meho-mcp-desktop`` for Claude Desktop. The Claude Code plugin and
        the Claude Desktop extension then sign in with their own client and
        keep separate saved logins. Default ``False``: the field is empty and
        both tools keep the shared ``meho-mcp`` client. Turn it on only when
        the realm has the two clients. Env var ``MCP_CLIENT_PER_TOOL_KIND``.
    agent_operation_tools_from_mcp:
        Off by default. When on, a hosted agent run gets
        ``list_operation_groups``, ``search_operations`` and
        ``call_operation`` with the input schema and text of the MCP tools
        of the same name (:mod:`meho_backplane.agent.toolset_operations`):
        exact-op mode on ``search_operations``, and ``preview_hash`` and
        ``idempotency_key`` on ``call_operation``. When off, hosted runs
        keep the older hand-written copies. It stays off until model tests
        show it helps. Env ``AGENT_OPERATION_TOOLS_FROM_MCP``.
    operation_contract_guidance:
        Off by default (#4757). When on, the exact-op contract of
        ``search_operations`` (a call with ``op_id``) also carries a
        ``guidance`` block: the written advice from the operation's
        ``llm_instructions`` (``when_to_call`` / ``when_to_use``,
        ``preconditions``, ``parameter_hints``, ``output_shape``,
        ``next_step``), with a size limit
        (:mod:`meho_backplane.operations._contract_guidance`). Ranked hits
        do not change. It stays off until model tests show it helps.
        Env ``OPERATION_CONTRACT_GUIDANCE``.
    mcp_topology_off_default_list:
        Whether ``query_topology`` leaves the default MCP tool list.
        Default ``False``: every session lists it, as before. Set
        ``MCP_TOPOLOGY_OFF_DEFAULT_LIST=true`` to move it to the tools a
        session gets only when it asks for the ``mcp:admin`` scope. A
        session without the scope does not list it, and a call answers
        with the same message as for the other admin tools. This saves
        its text in every session that has no use for the tool.
    agent_topology_off_with_connector_list:
        Off by default. When on, a hosted agent whose definition has a
        ``connectors`` list does not get ``query_topology`` (disabled
        reason ``outside_connector_list``): the topology links objects of
        every connector. When off, such an agent gets ``query_topology``
        when its definition asks for it. Env
        ``AGENT_TOPOLOGY_OFF_WITH_CONNECTOR_LIST``.
    topology_estate_graph:
        Off by default. When on, turns on the estate-graph features:
        identity indexing and cross-target auto-stitching during topology
        refresh, the Proxmox and Keycloak topology populators,
        ``meho_topology_refresh``, the ``query_topology`` ``search`` /
        ``inspect`` / ``impact`` facets, passive read-operation harvesting
        (for safe, non-credential, non-revealed reads only), sensor
        topology-node binding inputs and MCP ``graph_node_id`` output,
        ``topology_impact`` notes on ``preview_operation``, and the
        target-scoped affected-systems note in the approval review window.
        Env ``TOPOLOGY_ESTATE_GRAPH``.
    team_knowledge_recall:
        Off by default. When on, MEHO shows what the team knows without a
        search (:mod:`meho_backplane.recall`): ``preview_operation`` and
        ``call_operation`` add a ``team_knowledge`` block for a known
        target, and the MCP start text and the prompt of a hosted run carry
        the caller's newest Memory notes. When off, none of this is shown.
        It stays off until model tests show it helps. Env
        ``TEAM_KNOWLEDGE_RECALL``.
    kb_wiki_filtered_search:
        On by default. When on, a knowledge search whose only filters are
        ``product`` and/or ``version`` still searches the tenant's wiki
        (:func:`meho_backplane.kb.wiki_search.wiki_exact_filters`), and
        sends them to its index as exact filters. It does so only when the
        wiki's collection has ``scope_filters`` on; else the wiki is still
        not searched and the answer says ``filtered``. Any other filter, a
        time window or scope ``shared`` skips the wiki as before. When off,
        every filter skips the wiki. Env ``KB_WIKI_FILTERED_SEARCH``.
    kb_wiki_interleave:
        On by default. When on, ``search_knowledge`` lists the store hits
        and the knowledge repo hits in turns (store 1, knowledge repo 1,
        store 2, ...), so the knowledge repo's hits are not always last
        and cut first when the answer is too large. When off, the store
        hits come first. Env ``KB_WIKI_INTERLEAVE``.
    mcp_short_tool_texts:
        Off by default. When on, the biggest tools on the default MCP tool
        list send a short description and short input texts
        (:mod:`meho_backplane.mcp.short_texts`), and no tool sends an
        output schema. The inputs a tool accepts stay the same. A small
        model keeps more of its context window for the job. It stays off
        until model tests show it helps. Env
        ``MCP_SHORT_TOOL_TEXTS``.
    mcp_call_flow_guide:
        Off by default. When on, the MCP session-start text starts with a
        short guide that explains, in order, how to find and call an
        operation (:mod:`meho_backplane.mcp.call_flow_guide`). It names
        only tools the session can see. It stays off until model tests
        show it helps. Env ``MCP_CALL_FLOW_GUIDE``.
    mcp_profile_connector_lists:
        Off by default. When on, the profiles of ``mcp_connector_profiles``
        count: a session that names one at ``/mcp?profile=<name>`` may use
        only the connectors of that profile
        (:mod:`meho_backplane.mcp.profiles`). When off, MEHO does not know
        these profile names. It stays off until model tests show it helps.
        Env ``MCP_PROFILE_CONNECTOR_LISTS``.
    mcp_connector_profiles:
        The extra MCP tool profiles, each with a connector list, as one JSON
        object (:mod:`meho_backplane.mcp_profile_config`). Empty by default.
        A bad value stops the start. Read only when
        ``mcp_profile_connector_lists`` is on. Env ``MCP_CONNECTOR_PROFILES``.
    audit_session_links:
        Off by default. When on, an upload of an agent session links its
        MCP calls and ``meho`` commands to their audit rows. Then
        ``GET /api/v1/audit/show/{id}``, ``meho audit show`` and the
        console's audit drawer name the stored session of a row, the session
        read lists its MCP sessions, and the upload audit row counts the new
        links. When off, MEHO stores no new link and these answers are the
        same as before. It stays off until model tests show it helps. Env
        ``AUDIT_SESSION_LINKS``.
    """

    # Tenants whose knowledge entries marked ``shared`` every tenant on this
    # instance can read. Comma-separated tenant ids, whitespace ignored.
    # Empty (the default) means no tenant may share and no entry is shared.
    # Only the owner tenant can write them. Read through
    # :attr:`kb_shared_tenant_set`. Set via ``KB_SHARED_TENANT_IDS``.
    kb_shared_tenant_ids: str = Field(default="")
    # Lowest cosine score (0 to 1) at which an existing knowledge entry
    # counts as similar to a new one. A create of a new slug that finds
    # such an entry writes nothing and lists it (kb/similar.py). With the
    # default embedding model a reworded copy scores about 0.9 and a
    # different note on the same product about 0.8. Set via
    # ``KB_SIMILAR_MIN_SCORE``.
    kb_similar_min_score: float = Field(default=0.85, ge=0.0, le=1.0)
    # Off by default. When on, a create of a new knowledge slug first looks
    # for similar entries and writes nothing when it finds some
    # (kb/similar.py). When off, MEHO does not search: the create is
    # written as before, and a dry run lists no entries. It stays off until
    # model tests show it helps. Set via ``KB_SIMILAR_CHECK``.
    kb_similar_check: bool = Field(default=False, json_schema_extra=AGENT_FACING)
    # On by default. When on, `search_knowledge` tells the agent to search
    # with a few key words, and its answer has `word_match` (some / none).
    # Set via ``KB_SEARCH_WORD_HINT``.
    kb_search_word_hint: bool = Field(default=True, json_schema_extra=AGENT_FACING)
    # Off by default; with it off auth-config lists no per-tool login client.
    mcp_client_per_tool_kind: bool = False
    # #4754 — hosted operation tools from the MCP tools; see the docstring.
    agent_operation_tools_from_mcp: bool = Field(default=False, json_schema_extra=AGENT_FACING)
    operation_contract_guidance: bool = Field(default=False, json_schema_extra=AGENT_FACING)
    mcp_topology_off_default_list: bool = Field(default=False, json_schema_extra=AGENT_FACING)
    agent_topology_off_with_connector_list: bool = Field(
        default=False, json_schema_extra=AGENT_FACING
    )
    topology_estate_graph: bool = Field(default=False, json_schema_extra=AGENT_FACING)
    team_knowledge_recall: bool = Field(default=False, json_schema_extra=AGENT_FACING)
    kb_wiki_filtered_search: bool = Field(default=True, json_schema_extra=AGENT_FACING)
    kb_wiki_interleave: bool = Field(default=True, json_schema_extra=AGENT_FACING)
    mcp_short_tool_texts: bool = Field(default=False, json_schema_extra=AGENT_FACING)
    mcp_call_flow_guide: bool = Field(default=False, json_schema_extra=AGENT_FACING)
    mcp_profile_connector_lists: bool = Field(default=False, json_schema_extra=AGENT_FACING)
    mcp_connector_profiles: dict[str, ConnectorProfile] = Field(default_factory=dict)
    audit_session_links: bool = Field(default=False, json_schema_extra=AGENT_FACING)
    #: Absolute URL of the external vendor-document corpus search
    #: endpoint the ``search_docs`` add-on (G4.5 #1518) federates to via a
    #: forwarded operator JWT. Empty ("") means the add-on is not
    #: configured; the federation client
    #: (:func:`~meho_backplane.auth.corpus.search_corpus`) fails closed
    #: with :class:`~meho_backplane.auth.corpus.CorpusUnavailable` (→ 503
    #: at the T3 route) rather than returning a silent empty result.
    corpus_url: str = ""
    #: Optional RFC 8707 resource indicator (``aud``) the corpus binds
    #: the downstream token to. Empty ("") forwards no audience.
    corpus_audience: str = ""
    #: Deployment-configured bearer credential the corpus federation
    #: client (:func:`~meho_backplane.auth.corpus.search_corpus`) presents
    #: to the corpus. This is a dedicated, corpus-scoped service credential
    #: owned by the deployment — NOT the caller's inbound operator JWT.
    #: Replaying the operator's raw bearer to a tenant-configurable corpus
    #: URL leaked a Vault-capable credential to an attacker-controlled sink
    #:, so the operator JWT is never
    #: forwarded. Empty ("") sends no ``Authorization`` header — a corpus
    #: that requires auth then fails closed (401 → ``CorpusUnavailable`` →
    #: 503) rather than receiving the operator bearer. ``repr=False`` keeps
    #: the secret out of ``Settings`` reprs / structured logs.
    corpus_service_token: str = Field(default="", repr=False)
    #: Hosts of the docs services this deployment uses, as a comma-separated
    #: list of host names or IP addresses (no scheme, port or path). MEHO
    #: dials a docs-service endpoint, and sends ``corpus_service_token``,
    #: only when the endpoint's host is on this list or is the host of
    #: ``corpus_url``. A tenant's doc collection can therefore only point at
    #: a docs service the deployment named. Matching is exact and ignores
    #: case and a trailing dot; a host that only resolves to a listed
    #: address does not count. Empty ("") allows the host of ``corpus_url``
    #: alone. Read via :func:`~meho_backplane.auth.corpus.corpus_allowed_hosts`.
    corpus_allowed_hosts: str = ""
    #: Bound on the corpus HTTP request (connect / read / write), in
    #: seconds. A slow corpus raises ``CorpusUnavailable`` rather than
    #: blocking the event loop.
    corpus_timeout_seconds: float = Field(default=10.0, gt=0)
    #: Bound on the corpus **answer** request (connect / read / write), in
    #: seconds (#3911). Separate from ``corpus_timeout_seconds`` because a
    #: grounded answer runs retrieval plus one or more model calls on the
    #: backend: a collection that opts in to the backend's answer endpoint
    #: (``backend.ref["answer"] == "upstream"``) would time out at the 10 s
    #: search bound. Keep it below any proxy read timeout in front of the
    #: corpus, so the backplane gives up first and maps it to a typed 503.
    corpus_answer_timeout_seconds: float = Field(default=60.0, gt=0)
    #: Whether the ``search_docs`` route (T3, #1521) must reject a query
    #: that carries no product/version filter (REQUIRE_FILTERS). Default
    #: ``True`` — fail-closed scope discipline. Consumed by T3, not by the
    #: transport in this Task.
    corpus_require_filters: bool = True
    #: Opt-in debug logging of docs query text (#3915). Off by default: the
    #: docs surfaces log chunk ids and counts, never the question (the audit
    #: row stores its SHA-256). When true, the query strings a docs call ran
    #: (the ``ask_docs`` expansion variants, the operator's question first)
    #: are written as one debug-severity ``docs_query_text`` record, even
    #: under the INFO log floor
    #: (:func:`~meho_backplane.docs_search.call_log.log_query_text`). Set via
    #: ``DOCS_DEBUG_LOG_QUERY_TEXT``.
    docs_debug_log_query_text: bool = False
    #: Whether the agent reads an admin's ``custom_description`` (#4753).
    #: ``False`` (default): ``search_operations`` hits, the exact-op contract
    #: and the keyword half of search use the original ``description``, as
    #: before. ``True``: when an admin set a non-empty ``custom_description``
    #: with ``meho_connector_edit_op``, it takes the place of ``description``
    #: in all three. The keyword half then uses the index of migration
    #: ``0148`` (``endpoint_descriptor_bm25_custom_idx``). Set via
    #: ``AGENT_READS_CUSTOM_DESCRIPTION``.
    agent_reads_custom_description: bool = Field(default=False, json_schema_extra=AGENT_FACING)
    #: How ``search_operations`` treats a plain sentence (#5490). ``False``
    #: (default): as before. ``True``: the keyword half matches an operation
    #: that holds any word of the query, not only every word, and a search
    #: with a ``group`` filter that leaves exactly one operation answers
    #: ``matched``. Hit order can change, so it stays off until the routing
    #: evaluation and the model tests show it helps. Set via
    #: ``SEARCH_PLAIN_SENTENCES``.
    search_plain_sentences: bool = Field(default=False, json_schema_extra=AGENT_FACING)
    #: Word half of the knowledge search (#6784). ``False``: a passage
    #: needs every word of the question. ``True`` (default): only
    #: when that finds no passage, a second word search keeps passages that
    #: hold one of the first 32 different words of the question
    #: (``ANY_WORD_MAX_WORDS`` in ``retrieval/retriever.py``). The choice
    #: is made once for the whole knowledge search:
    #: if a passage of any searched tenant (own and shared) holds every word,
    #: no tenant uses the any-word search. Only ``source="kb"``; memory and
    #: operations search do not change. Set via ``KB_SEARCH_PLAIN_SENTENCES``.
    kb_search_plain_sentences: bool = Field(default=True, json_schema_extra=AGENT_FACING)
    #: Stricter ``matched`` outcome of ``search_operations`` (#6014), behind
    #: a switch that is off by default. When on, a search answers
    #: ``ambiguous`` if another hit is closer in meaning than the top hit.
    #: Only the outcome changes, never the hits or their order. Set via
    #: ``SEARCH_CLEAR_LEAD``.
    search_clear_lead: bool = Field(default=False, json_schema_extra=AGENT_FACING)
    #: Why a probe failed, in the answer of ``targets.probe``. ``False``
    #: (default): the answer, its response schema and the operation's text
    #: for the agent are those of v0.49.0. ``True``: the answer holds
    #: ``reason``, and the operation's text says what to do for each reason.
    #: The stored probe result and the "Test connection" card hold the
    #: reason in both cases. Set via ``TARGETS_PROBE_REASON``.
    targets_probe_reason: bool = Field(default=False, json_schema_extra=AGENT_FACING)
    #: Typed and multi-step operations first in ``search_operations`` and
    #: ``list_operation_groups`` (#4712), behind a switch that is off by
    #: default. When on, both show only ``source_kind`` ``typed`` and
    #: ``composite`` operations, unless the caller sets ``include_raw`` or
    #: the connector has no such operation. Off: both are as before. Set via
    #: ``SEARCH_TYPED_FIRST``.
    search_typed_first: bool = Field(default=False, json_schema_extra=AGENT_FACING)
    #: Each group's typed and multi-step operations in
    #: ``list_operation_groups`` (#4713), behind a switch that is off by
    #: default. When on, each group lists them with ``op_id``, a one-line
    #: summary, the risk level and the approval flag, and an answer is paged
    #: so that it stays under a size limit
    #: (:mod:`meho_backplane.operations._group_listing_operations`). Off: the
    #: listing is as before. Set via ``GROUP_LISTING_OPERATIONS``.
    group_listing_operations: bool = Field(default=False, json_schema_extra=AGENT_FACING)
    #: Node size and reserved room in ``k8s.node.list`` (#4652), behind a
    #: switch that is off by default. When on, each node row also has
    #: ``capacity``, ``allocatable``, ``requested`` and ``requests_error``,
    #: and the op's description, ``llm_instructions`` and response schema
    #: name them (:mod:`meho_backplane.connectors.kubernetes._node_resources`).
    #: The node list then also reads the pods of all namespaces. Off: the op
    #: is as before. Set via ``K8S_NODE_LIST_RESOURCES``.
    k8s_node_list_resources: bool = Field(default=False, json_schema_extra=AGENT_FACING)
    #: The agent texts of ``k8s.apply``, behind a switch that is on by
    #: default. When on, the summary line "Server-side apply one or more
    #: manifests in order, in one call; one approval covers the whole call."
    #: shows in every ``search_operations`` answer. The ``when_to_use`` text
    #: and the ``dry_run`` hint reach the agent only in the ``guidance`` block
    #: of an exact-op ``search_operations`` call, while
    #: ``OPERATION_CONTRACT_GUIDANCE`` is on too (off by default). They say to
    #: send all manifests of one deploy in one call, and that
    #: ``preview_operation`` asks nobody for approval. With
    #: ``K8S_APPLY_PREVIEW_DRY_RUN`` off, they say that the preview does not
    #: contact the cluster and shows the manifest text that was sent. With it
    #: on, they say that the preview sends a dry run to the cluster and shows
    #: for each document whether the apply creates it, changes it or is
    #: refused, and that a document with no decision of the cluster is
    #: ``not_checked``
    #: (:mod:`meho_backplane.connectors.kubernetes._apply_hint`). Off:
    #: ``k8s.apply`` keeps the texts written in ``ops_write_meta.py``. Set via
    #: ``K8S_APPLY_ONE_APPROVAL_HINT``.
    k8s_apply_one_approval_hint: bool = Field(default=True, json_schema_extra=AGENT_FACING)
    #: The realm in every Keycloak answer, behind a switch that is off by
    #: default. When on, each dict answer of a Keycloak operation starts with
    #: ``managed_realm``: the realm the call acted on
    #: (:mod:`meho_backplane.connectors.keycloak.answer_realm`). Off: no
    #: answer has the ``managed_realm`` field. Set via ``KEYCLOAK_ANSWER_REALM``.
    keycloak_answer_realm: bool = Field(default=False, json_schema_extra=AGENT_FACING)
    #: The high risk mark of a target in what an agent reads, behind a switch
    #: that is off by default. When on, each row of ``list_targets`` and each
    #: near-miss row of a ``no_target`` / ``ambiguous_target`` answer has
    #: ``high_risk`` and ``high_risk_source``
    #: (:mod:`meho_backplane.targets.high_risk`). Off: these answers are as
    #: before. Set via ``AGENT_TARGET_HIGH_RISK``.
    agent_target_high_risk: bool = Field(default=False, json_schema_extra=AGENT_FACING)
    #: A dry run on the cluster in ``preview_operation`` for ``k8s.apply``,
    #: behind a switch that is on by default. When on, the preview sends a
    #: server-side apply with ``dryRun=All`` for every document of the
    #: manifest, with the target's own cluster account, and shows for each
    #: one whether the apply creates it, changes it or is refused
    #: (:mod:`meho_backplane.connectors.kubernetes.ops_write_apply_dry_run`).
    #: Every request that can change something carries ``dryRun=All``; the
    #: other requests read the cluster's API list. Only a caller with the
    #: role Operator or higher, whom the policy does not refuse the apply,
    #: gets the dry run, and MEHO records it in one audit row of the class
    #: read. Off: the preview never contacts the cluster. Set via
    #: ``K8S_APPLY_PREVIEW_DRY_RUN``.
    k8s_apply_preview_dry_run: bool = Field(default=True, json_schema_extra=AGENT_FACING)
    #: Wider ``preview_operation`` for typed writes (#5074), behind a switch
    #: that is off by default. When on, a typed write previews also when it
    #: does not carry ``requires_approval``, and a credential write with its
    #: own preview builder shows that plan (never a copy of the params).
    #: Off: the same answers, hashes and tool texts as before. Set via
    #: ``PREVIEW_TYPED_WRITES``.
    preview_typed_writes: bool = Field(default=False, json_schema_extra=AGENT_FACING)
    #: What ``preview_operation`` gives back for Keycloak changes of
    #: rights. The approval request a person reads always shows their cards:
    #: for ``keycloak.client.update`` and ``keycloak.realm.update`` the values
    #: now of each field the request sends next to the new values, for
    #: ``keycloak.protocol_mapper.create`` the client's mappers now and the
    #: new one (:mod:`meho_backplane.connectors.keycloak.ops_write_rights_card`).
    #: More changes of rights show the object as it is now, such as the roles a
    #: user has now (:mod:`meho_backplane.connectors.keycloak.ops_write_current_state`).
    #: On, ``preview_operation`` shows the same cards. Off (the default), it
    #: gives back the same answers as before. Set via
    #: ``KEYCLOAK_RIGHTS_CHANGE_CARDS``.
    keycloak_rights_change_cards: bool = Field(default=False, json_schema_extra=AGENT_FACING)
    #: What a caller reads about a ``linux:`` side of ``secret.move``. The
    #: approval request a person reads always shows the name as typed
    #: (``target``), the Linux target it points to (``target_id``,
    #: ``target_name``), its ``host`` and its SSH ``port``. On,
    #: ``preview_operation`` adds ``target`` to a ``linux:`` side, and
    #: ``meho_approvals_get`` / ``meho_approvals_list`` show all five. Off
    #: (the default), they give back the same answers as before. Set via
    #: ``SECRET_MOVE_LINUX_TARGET_CARD``.
    secret_move_linux_target_card: bool = Field(default=False, json_schema_extra=AGENT_FACING)
    #: Other product names in the ``product`` filter of
    #: ``meho_connector_list`` (#6560), behind a switch that is off by
    #: default. When on, the filter ignores case, also matches the names a
    #: connector declares in ``product_aliases``, and the answer has a
    #: ``product_filter`` block: which name matched, or the products that
    #: exist when nothing matched. Off: the same answer as before. Set via
    #: ``CONNECTOR_LIST_PRODUCT_ALIASES``.
    connector_list_product_aliases: bool = Field(default=False, json_schema_extra=AGENT_FACING)
    #: Call hints on each ``search_operations`` hit (#4331), behind a switch
    #: that is off by default. When on, each ranked hit also has
    #: ``required_params`` (the names in the top-level ``required`` list of
    #: the op's ``parameter_schema``) and ``target_required`` (the
    #: dispatcher's own target rule), and the tool's output schema names
    #: them. Off: the same answers and tool texts as before. Set via
    #: ``SEARCH_HIT_CALL_HINTS``.
    search_hit_call_hints: bool = Field(default=False, json_schema_extra=AGENT_FACING)
    #: File parameters on operations, behind a switch that is off by default.
    #: A parameter whose schema has ``x-meho-switch: "file_ref_params"`` is
    #: left out of every place that shows the schema, and a call that gives
    #: it is refused like any unknown parameter, until this is on. See
    #: ``operations/switch_params.py``. Set via ``FILE_REF_PARAMS``.
    file_ref_params: bool = Field(default=False, json_schema_extra=AGENT_FACING)

    @property
    def kb_shared_tenant_set(self) -> frozenset[UUID]:
        """The tenant ids in :attr:`kb_shared_tenant_ids`, as a set.

        Raises :class:`ValueError` for an entry that is not a UUID, so a
        typo does not quietly turn sharing off.
        """
        return frozenset(
            UUID(entry.strip()) for entry in self.kb_shared_tenant_ids.split(",") if entry.strip()
        )

    @field_validator("mcp_connector_profiles", mode="before")
    @classmethod
    def _mcp_connector_profiles_must_parse(cls, value: object) -> dict[str, ConnectorProfile]:
        """Read ``MCP_CONNECTOR_PROFILES``; a bad value stops the start (#6099)."""
        return parse_connector_profiles(value)


def agent_surface_env() -> dict[str, Any]:
    """Read the fields of :class:`AgentSurfaceSettings` from the environment."""
    return env_kwargs(
        kb_shared_tenant_ids=os.environ.get("KB_SHARED_TENANT_IDS", "").strip(),
        kb_similar_min_score=float(os.environ.get("KB_SIMILAR_MIN_SCORE", "0.85")),
        kb_similar_check=parse_bool_env(os.environ.get("KB_SIMILAR_CHECK")),
        kb_search_word_hint=parse_bool_env(os.environ.get("KB_SEARCH_WORD_HINT", "true")),
        mcp_client_per_tool_kind=parse_bool_env(
            os.environ.get("MCP_CLIENT_PER_TOOL_KIND", "false"),
        ),
        agent_operation_tools_from_mcp=parse_bool_env(
            os.environ.get("AGENT_OPERATION_TOOLS_FROM_MCP", "false"),
        ),
        operation_contract_guidance=parse_bool_env(
            os.environ.get("OPERATION_CONTRACT_GUIDANCE", "false"),
        ),
        mcp_topology_off_default_list=parse_bool_env(
            os.environ.get("MCP_TOPOLOGY_OFF_DEFAULT_LIST"),
        ),
        agent_topology_off_with_connector_list=parse_bool_env(
            os.environ.get("AGENT_TOPOLOGY_OFF_WITH_CONNECTOR_LIST"),
        ),
        topology_estate_graph=parse_bool_env(
            os.environ.get("TOPOLOGY_ESTATE_GRAPH"),
        ),
        team_knowledge_recall=parse_bool_env(
            os.environ.get("TEAM_KNOWLEDGE_RECALL"),
        ),
        kb_wiki_filtered_search=parse_bool_env(
            os.environ.get("KB_WIKI_FILTERED_SEARCH", "true"),
        ),
        kb_wiki_interleave=parse_bool_env(
            os.environ.get("KB_WIKI_INTERLEAVE", "true"),
        ),
        mcp_short_tool_texts=parse_bool_env(
            os.environ.get("MCP_SHORT_TOOL_TEXTS"),
        ),
        mcp_call_flow_guide=parse_bool_env(
            os.environ.get("MCP_CALL_FLOW_GUIDE"),
        ),
        mcp_profile_connector_lists=parse_bool_env(
            os.environ.get("MCP_PROFILE_CONNECTOR_LISTS"),
        ),
        mcp_connector_profiles=parse_connector_profiles(
            os.environ.get("MCP_CONNECTOR_PROFILES", ""),
        ),
        audit_session_links=parse_bool_env(
            os.environ.get("AUDIT_SESSION_LINKS"),
        ),
        corpus_url=os.environ.get("CORPUS_URL", "").strip(),
        corpus_audience=os.environ.get("CORPUS_AUDIENCE", "").strip(),
        corpus_service_token=os.environ.get("CORPUS_SERVICE_TOKEN", "").strip(),
        corpus_allowed_hosts=os.environ.get("CORPUS_ALLOWED_HOSTS", "").strip(),
        corpus_timeout_seconds=float(
            os.environ.get("CORPUS_TIMEOUT_SECONDS", "10.0"),
        ),
        corpus_answer_timeout_seconds=float(
            os.environ.get("CORPUS_ANSWER_TIMEOUT_SECONDS", "60.0"),
        ),
        corpus_require_filters=parse_bool_env(
            os.environ.get("CORPUS_REQUIRE_FILTERS", "true"),
        ),
        docs_debug_log_query_text=parse_bool_env(
            os.environ.get("DOCS_DEBUG_LOG_QUERY_TEXT"),
        ),
        agent_reads_custom_description=parse_bool_env(
            os.environ.get("AGENT_READS_CUSTOM_DESCRIPTION"),
        ),
        search_plain_sentences=parse_bool_env(
            os.environ.get("SEARCH_PLAIN_SENTENCES"),
        ),
        kb_search_plain_sentences=parse_bool_env(
            os.environ.get("KB_SEARCH_PLAIN_SENTENCES", "true"),
        ),
        search_clear_lead=parse_bool_env(
            os.environ.get("SEARCH_CLEAR_LEAD"),
        ),
        targets_probe_reason=parse_bool_env(
            os.environ.get("TARGETS_PROBE_REASON"),
        ),
        search_typed_first=parse_bool_env(
            os.environ.get("SEARCH_TYPED_FIRST"),
        ),
        group_listing_operations=parse_bool_env(
            os.environ.get("GROUP_LISTING_OPERATIONS"),
        ),
        k8s_node_list_resources=parse_bool_env(
            os.environ.get("K8S_NODE_LIST_RESOURCES"),
        ),
        k8s_apply_one_approval_hint=parse_bool_env(
            os.environ.get("K8S_APPLY_ONE_APPROVAL_HINT", "true"),
        ),
        keycloak_answer_realm=parse_bool_env(
            os.environ.get("KEYCLOAK_ANSWER_REALM"),
        ),
        agent_target_high_risk=parse_bool_env(
            os.environ.get("AGENT_TARGET_HIGH_RISK"),
        ),
        k8s_apply_preview_dry_run=parse_bool_env(
            os.environ.get("K8S_APPLY_PREVIEW_DRY_RUN", "true"),
        ),
        preview_typed_writes=parse_bool_env(
            os.environ.get("PREVIEW_TYPED_WRITES"),
        ),
        keycloak_rights_change_cards=parse_bool_env(
            os.environ.get("KEYCLOAK_RIGHTS_CHANGE_CARDS"),
        ),
        secret_move_linux_target_card=parse_bool_env(
            os.environ.get("SECRET_MOVE_LINUX_TARGET_CARD"),
        ),
        connector_list_product_aliases=parse_bool_env(
            os.environ.get("CONNECTOR_LIST_PRODUCT_ALIASES"),
        ),
        search_hit_call_hints=parse_bool_env(
            os.environ.get("SEARCH_HIT_CALL_HINTS"),
        ),
        file_ref_params=parse_bool_env(os.environ.get("FILE_REF_PARAMS")),
    )
