# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 evoila Group

"""Render tests for the operator-console UI chassis (G10.0-T2, #863).

These tests do not exercise FastAPI routes (T5 #866 lands those). They
assert the Jinja2 ``Environment`` constructed by
:func:`meho_backplane.ui.templating.get_jinja_env` can load
``base.html`` and produce HTML that contains the chassis-required
shape:

* The shared MEHO top bar (meho-ui's ``top_bar``) over the
  DaisyUI ``drawer`` chrome, with the approvals bell in its notification
  slot.
* Sidebar links to every one of the five G10.x surfaces.
* Alpine.js ``x-data`` wiring for the sidebar collapse.
* A ``{% block content %}`` slot the surface templates can override.
* A footer rendering the deployed-build label (``app_version`` global,
  bound from the same ``CHART_VERSION`` / ``GIT_SHA`` env metadata
  ``GET /version`` reads — #1698) and the readiness pill. The static
  package ``__version__`` (``0.1.0-dev`` by design) must never leak
  into the rendered HTML.
* :class:`jinja2.StrictUndefined` propagates so a typo in a template
  variable fails the render rather than producing an empty string.
"""

from __future__ import annotations

import re
from collections.abc import Iterator
from datetime import UTC, date, datetime
from types import SimpleNamespace

import pytest
from jinja2 import Environment, UndefinedError

from meho_backplane import __version__
from meho_backplane.ui.paths import static_src_dir, templates_dir
from meho_backplane.ui.templating import get_jinja_env, reset_templating_for_testing

# The five surface routes the chassis sidebar links to. Sourced from
# Initiative #337 work-item 5 + Goal #336 done-when (broadcast / kb /
# topology / connectors / memory). Surface-Initiative tasks rename
# their target URL if needed; the chassis owns the canonical list.
_EXPECTED_SURFACE_HREFS = (
    "/ui/broadcast",
    "/ui/kb",
    "/ui/topology",
    "/ui/connectors",
    "/ui/memory",
    # Agents console (G10.8-T1 #1825) -- a top-level sidebar surface.
    "/ui/agents",
)


def _ui_env_factory() -> Iterator[Environment]:
    """Yield a fresh-ish Jinja env across tests.

    The module-level singleton in ``templating`` is intentionally
    cached across requests, so the test fixture grabs the cached
    instance once and reuses it. No teardown is needed -- the
    environment holds no resources beyond an in-memory template
    cache that lives for the process lifetime.
    """
    yield get_jinja_env()


@pytest.fixture(name="ui_env", scope="module")
def fixture_ui_env() -> Iterator[Environment]:
    yield from _ui_env_factory()


def test_templates_dir_exists_under_ui_package() -> None:
    """The chassis ships the Jinja2 templates inside the UI package.

    Regression guard: a refactor that moves templates outside
    ``meho_backplane/ui/templates/`` breaks the FastAPI deploy
    (T5 #866) because the static-mount + template-loader paths
    derive from the package's ``__file__``.
    """
    tdir = templates_dir()
    assert tdir.is_dir(), f"templates dir missing: {tdir}"
    assert (tdir / "base.html").is_file()


def test_static_src_carries_vendored_assets() -> None:
    """Every browser-bound vendor asset ships under ``static/src/vendor/``.

    Pinned SHA256s live in ``static/src/vendor/VENDOR.md``; this test
    only asserts the files are present. A SHA-mismatch check is
    intentionally out of scope here (Dockerfile/CI verify step
    covers that).
    """
    vendor = static_src_dir() / "vendor"
    assert (vendor / "htmx.min.js").is_file()
    # The SSE extension HTMX 2 split out of core; the dashboard
    # recent-activity snippet (G10.0) + the broadcast live feed (G10.1)
    # both need it, so it's a required vendored asset.
    assert (vendor / "sse.min.js").is_file()
    assert (vendor / "alpine.min.js").is_file()
    assert (vendor / "cytoscape.min.js").is_file()
    # Cytoscape layout-plugin chain shipped by G10.5-T2 (#881). Load
    # order is layout-base -> cose-base -> cose-bilkent / dagre; the
    # topology graph view depends on all four.
    assert (vendor / "layout-base.js").is_file()
    assert (vendor / "cose-base.js").is_file()
    assert (vendor / "cytoscape-cose-bilkent.js").is_file()
    assert (vendor / "cytoscape-dagre.js").is_file()
    assert (vendor / "daisyui.js").is_file()
    assert (vendor / "VENDOR.md").is_file()


@pytest.fixture(name="fresh_templating_singleton")
def fixture_fresh_templating_singleton() -> Iterator[None]:
    """Rebuild the templating singleton around a test that patches env vars.

    The ``app_version`` global is read from ``CHART_VERSION`` /
    ``GIT_SHA`` once, at environment construction (the values are
    process-immutable in deployment, so once-per-process is the correct
    cadence). Tests that monkeypatch those vars must drop the cached
    env before *and* after, so they see their own values and don't
    leak a patched label into later modules on the same xdist worker.
    """
    reset_templating_for_testing()
    yield
    reset_templating_for_testing()


def test_base_template_renders_chart_version_label(
    fresh_templating_singleton: None, monkeypatch: pytest.MonkeyPatch
) -> None:
    """``base.html`` shows the deployed release, not the package version.

    #1698 — the footer used to render ``meho_backplane.__version__``
    (``0.1.0-dev`` by design, never tracking the deployed image). The
    ``app_version`` global now binds the deployed-build label from the
    same ``CHART_VERSION`` / ``GIT_SHA`` env vars ``GET /version``
    reads. On a tagged image the label is the ``v``-prefixed release,
    so the template no longer hardcodes a ``v`` of its own. A chart from
    a git checkout (``0.2.0`` placeholder) does not change it (#8359).
    """
    monkeypatch.setenv("MEHO_VERSION", "v0.14.0")
    monkeypatch.setenv("CHART_VERSION", "0.2.0")
    monkeypatch.setenv("GIT_SHA", "2bbea9ad00112233445566778899aabbccddeeff")
    html = get_jinja_env().get_template("base.html").render(ready=True)
    assert "v0.14.0" in html
    assert "vv0.14.0" not in html
    assert "v0.2.0" not in html
    assert __version__ not in html


def test_base_template_version_label_degrades_to_unknown(
    fresh_templating_singleton: None, monkeypatch: pytest.MonkeyPatch
) -> None:
    """No build metadata (local dev) → ``unknown``, still never ``0.1.0-dev``.

    The global resolves without any route passing ``app_version``
    explicitly, so a bare-env render (this test) and every surface
    route get the same label for free.
    """
    monkeypatch.delenv("MEHO_VERSION", raising=False)
    monkeypatch.delenv("CHART_VERSION", raising=False)
    monkeypatch.delenv("GIT_SHA", raising=False)
    html = get_jinja_env().get_template("base.html").render(ready=True)
    assert "unknown" in html
    assert __version__ not in html


def test_base_template_renders_top_bar_and_drawer(ui_env: Environment) -> None:
    """One shared top bar, then the DaisyUI drawer.

    Asserting the markers directly is brittler than a
    visual-regression test but cheaper than spinning up a headless
    browser; the trade is acceptable for a chassis-shape test.
    """
    html = ui_env.get_template("base.html").render(ready=True)
    # Exactly one bar, and the old phone-only navbar is gone: no page
    # has two top bars.
    assert html.count("data-meho-topbar") == 1
    assert 'class="navbar' not in html
    assert html.index("data-meho-topbar") < html.index("drawer-toggle")
    assert "drawer-toggle" in html
    assert "drawer-content" in html
    assert "drawer-side" in html


def test_base_template_links_every_surface(ui_env: Environment) -> None:
    """Sidebar enumerates all five G10.x surface routes."""
    html = ui_env.get_template("base.html").render(ready=True)
    for href in _EXPECTED_SURFACE_HREFS:
        assert f'href="{href}"' in html, f"missing surface link: {href}"


def test_base_template_wires_alpine_directives(ui_env: Environment) -> None:
    """Alpine.js sidebar-collapse state is wired in markup.

    Alpine reads its directives from HTML attributes at parse time; if
    these attribute names get renamed in a refactor the interactive
    bits go dead silently. The assertions below catch that. The user
    menu needs no Alpine any more: it is the top bar's native popover.
    """
    html = ui_env.get_template("base.html").render(ready=True)
    assert "x-data=" in html
    assert "sidebarOpen" in html
    assert "userMenuOpen" not in html
    assert 'popovertarget="meho-topbar-user"' in html


def test_base_template_exposes_content_block(ui_env: Environment) -> None:
    """A child template can override ``{% block content %}``.

    The chassis is useless to G10.1-G10.5 without an extension point;
    this test exercises the override end-to-end against the
    FileSystemLoader the chassis uses in production.
    """
    template_source = (templates_dir() / "base.html").read_text(encoding="utf-8")
    # The block declaration is what the child relies on; a
    # case-insensitive search is fine because Jinja2 block names are
    # case-sensitive and our source uses lowercase.
    assert "{% block content %}" in template_source
    assert "{% endblock %}" in template_source


def test_base_template_orders_component_scripts_before_alpine() -> None:
    """``component_scripts`` renders before the Alpine-loading include.

    The vendored Alpine CDN bundle auto-starts via
    ``queueMicrotask(() => Alpine.start())`` at the end of its own
    script task, and the microtask queue drains before the next
    deferred script executes -- so an ``alpine:init`` listener
    registered by a script that renders AFTER ``alpine.min.js`` in
    document order never sees the event, and its ``Alpine.data()``
    component silently never registers (#1692). Deferred scripts
    execute in document order, so the chassis must place the
    ``component_scripts`` block (where surfaces inject their
    controller-registration scripts) before the ``_head_assets.html``
    include that loads ``alpine.min.js``.
    """
    template_source = (templates_dir() / "base.html").read_text(encoding="utf-8")
    block_pos = template_source.index("{% block component_scripts %}")
    include_pos = template_source.index('{% include "_head_assets.html" %}')
    assert block_pos < include_pos


def test_base_template_footer_shows_readiness_pill(ui_env: Environment) -> None:
    """Footer flips between 'ready' and 'starting' on the ``ready`` flag."""
    ready_html = ui_env.get_template("base.html").render(ready=True)
    starting_html = ui_env.get_template("base.html").render(ready=False)
    assert "ready" in ready_html
    assert "bg-success" in ready_html
    assert "starting" in starting_html
    assert "bg-warning" in starting_html


def test_strict_undefined_raises_on_missing_global(ui_env: Environment) -> None:
    """A typo in a template variable raises rather than renders blank.

    The base template references ``ready`` (passed by the renderer)
    and ``app_version`` (the env global). Rendering without ``ready``
    must raise :class:`jinja2.UndefinedError`; that's the load-bearing
    behaviour of :class:`jinja2.StrictUndefined`.
    """
    template = ui_env.get_template("base.html")
    with pytest.raises(UndefinedError):
        template.render()  # ``ready`` is missing


def test_base_template_uses_compiled_tailwind_css(ui_env: Environment) -> None:
    """The link tag points at the Dockerfile-compiled output.

    ``static/dist/tailwind.css`` is the canonical output of the
    Tailwind 4 CLI build step; T5 #866's StaticFiles mount lands it
    at ``/ui/static/dist/tailwind.css``. A drift here would silently
    break styling in prod while looking fine in dev (where
    ``--watch`` writes to the same path).
    """
    html = ui_env.get_template("base.html").render(ready=True)
    assert re.search(r'href="/ui/static/dist/tailwind\.css"', html) is not None


def test_styles_declares_explicit_tailwind_sources() -> None:
    """styles.css pins its class-scan inputs with ``@source`` directives.

    The Tailwind 4 CLI compiles the console bundle against the
    *installed* package tree in the runtime venv, whose ``.venv`` path is
    a dot-directory that Tailwind's automatic content detection skips;
    that detection is also rooted at the CLI's cwd (the image WORKDIR),
    not at this stylesheet. Relying on it shipped a utilities-less bundle
    the moment the image stopped copying the source tree to the build cwd
    (evoila/meho#3627) -- a non-empty preflight+theme file that passed
    the Dockerfile ``test -s`` yet rendered the console as unstyled HTML.
    Explicit ``@source`` paths, resolved relative to styles.css, make the
    scan deterministic in both the image build and the local ``--watch``
    loop. This guards that they are not dropped again.
    """
    styles = (static_src_dir() / "styles.css").read_text(encoding="utf-8")
    assert '@source "../../templates"' in styles, (
        "styles.css must declare the templates dir as an explicit Tailwind "
        "@source; automatic content detection does not reach it in the image build"
    )
    assert '@source "./app"' in styles, (
        "styles.css must declare the app/ controllers as an explicit Tailwind "
        "@source (they inject classes like badge-error/btn-sm at runtime)"
    )
    # The declared paths, resolved relative to styles.css, must point at
    # directories that actually carry console classes -- a guard against a
    # rename silently un-scoping the scan.
    assert templates_dir().is_dir()
    assert (static_src_dir() / "app").is_dir()


# ---------------------------------------------------------------------------
# Operator-console modal dismissal (G0.26-T3 #1803)
#
# Every operator modal is an HTMX-injected native ``<dialog class="modal">``
# whose close controls (button, ESC, backdrop ``form[method="dialog"]``) route
# through ``HTMLDialogElement.close()``. ``.close()`` clears ``[open]`` but NOT
# CSS classes, so a dialog shown via DaisyUI's ``modal-open`` modifier stayed
# visible after every close path and the operator had to reload the page. The
# fix opens the injected dialogs via ``showModal()`` after the swap (a shared
# ``app/modal-dialogs.js`` controller) and drops the static ``modal-open`` so
# ``.close()`` fully dismisses; the same controller strips any lingering
# ``modal-open`` on the native ``close`` event as a belt-and-suspenders.
#
# The console has no browser test harness (Playwright is not wired here), so
# these server-side assertions pin the load-bearing invariants: (a) no
# HTMX-injected ``<dialog>`` ships a static ``modal-open`` that ``.close()``
# cannot clear, and (b) the shared open/close controller is present and wired
# into every page via ``base.html``.
# ---------------------------------------------------------------------------

#: Every fragment that injects a native ``<dialog class="modal">`` via an HTMX
#: swap. The close path on each routes through ``.close()`` (button / ESC /
#: backdrop), so none may ship a static ``modal-open`` (#1803). The KB editor
#: (``kb/_editor_modal.html``) and the memory delete-confirm dialog
#: (``memory/detail.html``) already use ``class="modal"`` + ``showModal()`` and
#: are the reference pattern; the runbooks confirm dialogs are Alpine ``<div>``
#: modals (``x-show`` toggles ``modal-open`` dynamically), not native
#: ``<dialog>``, so they are intentionally excluded.
_INJECTED_DIALOG_TEMPLATES = (
    "approvals/_panel.html",
    "approvals/_modal.html",
    "approvals/_decided.html",
    "memory/_create_modal.html",
    "memory/_promote_modal.html",
    "connectors/_create_modal.html",
    "connectors/_edit_modal.html",
    "connectors/_delete_modal.html",
    "agents/_create_modal.html",
    "agents/_edit_modal.html",
    "agents/_delete_modal.html",
    "agents/grants/_create_modal.html",
    "agents/grants/_elevate_modal.html",
    "agents/grants/_revoke_modal.html",
)

#: Re-find every opening ``<dialog ...>`` tag in a template source. Matches the
#: tag up to the first ``>`` so the assertion inspects the element's own
#: attributes, not the dialog's inner markup.
_DIALOG_OPEN_TAG_RE = re.compile(r"<dialog\b[^>]*>", re.IGNORECASE)

#: Jinja comment blocks (``{# ... #}`` and ``{#- ... -#}``). Stripped before
#: scanning for ``<dialog>`` tags so prose like "the inserted ``<dialog>``" in a
#: template docstring is not mistaken for a real element.
_JINJA_COMMENT_RE = re.compile(r"\{#.*?#\}", re.DOTALL)


@pytest.mark.parametrize("template_name", _INJECTED_DIALOG_TEMPLATES)
def test_injected_dialog_has_no_static_modal_open(template_name: str) -> None:
    """No HTMX-injected ``<dialog>`` ships a static ``modal-open`` (#1803).

    A native ``.close()`` clears ``[open]`` but not the ``modal-open`` class,
    so a statically-classed dialog never dismisses. Asserting on the raw
    template source (Jinja comments stripped) keeps the guard independent of
    the per-modal render context.
    """
    source = _JINJA_COMMENT_RE.sub(
        "", (templates_dir() / template_name).read_text(encoding="utf-8")
    )
    open_tags = _DIALOG_OPEN_TAG_RE.findall(source)
    assert open_tags, f"{template_name} renders no <dialog> element"
    for tag in open_tags:
        assert "modal-open" not in tag, (
            f"{template_name} ships a static modal-open on {tag!r}; "
            "native .close() cannot clear it, so the modal never dismisses"
        )
        # Sanity: it is still a DaisyUI modal dialog (just opened via JS now).
        assert "modal" in tag, f"{template_name} dialog dropped the modal class"


def test_modal_controller_script_strips_modal_open_on_close() -> None:
    """The shared modal controller removes ``modal-open`` on the close event.

    The native ``close`` event fires on every close path (button ``.close()``,
    ESC, ``form[method="dialog"]`` submit) but does NOT bubble, so the listener
    must be registered in the capture phase. This is the mechanism that makes
    every operator modal dismiss (#1803).
    """
    script = (static_src_dir() / "app" / "modal-dialogs.js").read_text(encoding="utf-8")
    # A delegated ``close`` listener in the capture phase (3rd arg truthy).
    assert re.search(r'addEventListener\(\s*"close"', script), (
        "modal controller must listen for the native dialog close event"
    )
    assert re.search(r'addEventListener\(\s*"close"[\s\S]*?,\s*true\s*,?\s*\)', script), (
        "the close listener must use the capture phase (close does not bubble)"
    )
    assert 'classList.remove("modal-open")' in script, (
        "the close handler must strip the modal-open class so .close() dismisses"
    )


def test_modal_controller_script_opens_injected_dialog_on_swap() -> None:
    """The shared controller opens swapped-in dialogs via ``showModal()`` (#1803).

    Dropping the static ``modal-open`` means the open path now relies on
    ``showModal()`` (sets ``[open]`` and enables native ESC), driven off the
    ``htmx:afterSwap`` event the modal fragments arrive on.
    """
    script = (static_src_dir() / "app" / "modal-dialogs.js").read_text(encoding="utf-8")
    assert "htmx:afterSwap" in script, (
        "the controller must open injected dialogs on the htmx swap event"
    )
    assert "showModal()" in script, (
        "the controller must open injected dialogs via the native showModal()"
    )


def test_modal_controller_script_guards_detached_swap_target() -> None:
    """The controller skips a detached scan root (htmx 2.0.9 pre-swap target).

    ``htmx:afterSwap`` fires with ``detail.target`` still pointing at the
    PRE-swap element. An ``outerHTML`` swap (the runbook run driver's
    abort / reassign / advance forms target ``#runbook-run-step`` with
    ``hx-swap="outerHTML"``) has already detached that element, so scanning its
    stale subtree and calling ``showModal()`` on a now-disconnected dialog
    throws ``InvalidStateError``. An ``isConnected`` guard on the scan root
    suppresses that while leaving the connected-container auto-open path
    untouched (#2242).
    """
    script = (static_src_dir() / "app" / "modal-dialogs.js").read_text(encoding="utf-8")
    assert "isConnected" in script, (
        "the controller must skip a detached scan root so an outerHTML swap "
        "cannot showModal() a disconnected dialog (InvalidStateError)"
    )
    # The guard belongs on the afterSwap scan-root early return, in the same
    # condition as the existing querySelectorAll capability check.
    assert re.search(r"querySelectorAll[^)]*isConnected", script), (
        "isConnected must gate the htmx:afterSwap scan-root early return, "
        "alongside the querySelectorAll check"
    )


def test_base_template_loads_modal_controller_outside_component_scripts() -> None:
    """``base.html`` ships the modal controller on every page (#1803).

    The script must load OUTSIDE the overridable ``component_scripts`` block so
    a surface that overrides that block cannot accidentally drop modal
    dismissal -- the same posture the app-shell approvals-bell script uses.
    """
    source = (templates_dir() / "base.html").read_text(encoding="utf-8")
    assert '<script src="/ui/static/src/app/modal-dialogs.js" defer></script>' in source, (
        "base.html must load the shared modal controller"
    )
    script_pos = source.index("/ui/static/src/app/modal-dialogs.js")
    block_pos = source.index("{% block component_scripts %}")
    assert script_pos < block_pos, (
        "the modal controller must load before (outside) the overridable "
        "component_scripts block so every page ships it"
    )


def test_base_template_modal_controller_renders_in_html(ui_env: Environment) -> None:
    """The controller ``<script>`` survives a real render of ``base.html``."""
    html = ui_env.get_template("base.html").render(ready=True)
    assert '<script src="/ui/static/src/app/modal-dialogs.js" defer></script>' in html


# ---------------------------------------------------------------------------
# Session-expiry safety net (#122)
#
# htmx 2.0.9 classifies a 401 as ``{swap: false, error: true}`` by default,
# so a session-expiry on an ``hx-*`` request is a silent no-op -- a dead
# control with no operator signal. The app-shell ``session-expiry.js`` handler
# is the client-side recovery path: a single global ``htmx:beforeOnLoad``
# listener that, on a 401 only, ``preventDefault()``s the dead swap and
# surfaces a banner with a login link carrying ``return_to=<current path>``.
# No JS test runner ships in this repo (no ``package.json`` under the UI
# package); these tests assert the wiring (the deferred script tag, loaded
# after ``htmx.min.js``) and the served handler's load-bearing contract by
# inspecting its source -- mirroring how ``test_ui_broadcast_feed.py`` pins
# the served ``broadcast-feed.js`` content.
# ---------------------------------------------------------------------------


def test_base_template_loads_session_expiry_handler_after_htmx() -> None:
    """``_head_assets.html`` loads the 401 handler deferred, after ``htmx.min.js``.

    AC #4: the handler is registered once globally and loads via the shared
    head-asset block after the htmx bundle, so its ``htmx:beforeOnLoad``
    listener is attached before the first htmx request can resolve. ``defer``
    also guarantees ``document.body`` exists when the listener registers.
    """
    source = (templates_dir() / "_head_assets.html").read_text(encoding="utf-8")
    assert '<script src="/ui/static/src/app/session-expiry.js" defer></script>' in source, (
        "_head_assets.html must load the session-expiry handler (deferred)"
    )
    htmx_pos = source.index("/ui/static/src/vendor/htmx.min.js")
    handler_pos = source.index("/ui/static/src/app/session-expiry.js")
    assert htmx_pos < handler_pos, (
        "the session-expiry handler must load AFTER htmx.min.js so the "
        "htmx:beforeOnLoad listener attaches before the first request resolves"
    )


def test_session_expiry_handler_renders_once_in_base_html(ui_env: Environment) -> None:
    """The handler ``<script>`` survives a real render and is included exactly once.

    AC #4: registered once globally, not duplicated per template. ``base.html``
    includes ``_head_assets.html`` exactly once, so the tag appears once.
    """
    html = ui_env.get_template("base.html").render(ready=True)
    assert html.count("/ui/static/src/app/session-expiry.js") == 1


def test_session_expiry_handler_source_carries_401_contract() -> None:
    """The served handler embeds the load-bearing 401-only safety-net logic.

    Asserts the grep-able contract issue #122 AC #3 pins, plus the behavioural
    seams a JS unit test would otherwise drive:

    * AC #1 -- on a 401 it surfaces a recovery path: ``preventDefault()`` the
      dead swap + show a banner + a login link with ``return_to=<path>``.
    * AC #2 -- it acts ONLY on 401: a guard returns early for every other
      status, so a 422 form-validation re-render (and any non-auth response)
      is never intercepted.
    * AC #4 -- registered once on ``htmx:beforeOnLoad`` (the seam htmx fires
      for every response before any swap; ``preventDefault()`` there aborts
      htmx's whole response processing).
    """
    handler = static_src_dir() / "app" / "session-expiry.js"
    assert handler.is_file(), f"session-expiry handler missing: {handler}"
    source = handler.read_text(encoding="utf-8")

    # AC #4 -- the global seam, registered on <body>.
    assert "htmx:beforeOnLoad" in source
    assert 'addEventListener("htmx:beforeOnLoad"' in source

    # AC #2 -- status-scoped: the handler branches on the xhr status, so a
    # 422 (or any other status) flows through untouched. Asserting the status
    # read plus the explicit 401 branch pins the "don't hijack 422" contract.
    assert "event.detail.xhr" in source
    assert "xhr.status === 401" in source

    # AC #1 -- the recovery path: cancel the dead swap, show the banner, and
    # link to the login route with the current path as ``return_to``.
    assert "event.preventDefault()" in source
    assert "/ui/auth/login?return_to=" in source
    assert "encodeURIComponent" in source
    assert "Your session expired" in source


def test_session_expiry_handler_source_carries_csrf_rejection_contract() -> None:
    """The served handler surfaces the CSRF-rejection 403 (#2112).

    A state-changing ``/ui/*`` POST whose ``meho_csrf`` double-submit cookie
    was dropped/aged-out gets a bare ``{"detail":"csrf_token_invalid"}`` 403
    that htmx 2.0.9 does NOT swap. The same global ``htmx:beforeOnLoad`` seam
    surfaces a refresh banner -- but ONLY for a CSRF rejection, keyed on the
    ``x-csrf-rejection-reason`` response header the middleware stamps, so a
    bare RBAC 403 (``require_ui_admin``, no such header) flows through
    untouched.
    """
    handler = static_src_dir() / "app" / "session-expiry.js"
    assert handler.is_file(), f"session-expiry handler missing: {handler}"
    source = handler.read_text(encoding="utf-8")

    # Keyed on the CSRF-specific header, not the bare 403 status -- this is
    # what keeps the net off a genuine RBAC denial.
    assert "x-csrf-rejection-reason" in source
    assert "xhr.status === 403" in source
    assert "getResponseHeader" in source

    # The recovery path: cancel the dead swap + a refresh banner (a fresh
    # render re-mints the meho_csrf cookie so the retry clears the check).
    assert "event.preventDefault()" in source
    assert "refresh the page and retry" in source


def test_session_expiry_handler_served_as_static_asset() -> None:
    """The handler is reachable under the ``/ui/static/src/app/`` mount path.

    The file lives where the ``StaticFiles`` mount serves
    ``/ui/static/src/app/session-expiry.js`` from, so the deferred script tag
    in ``_head_assets.html`` resolves at runtime (same posture as the other
    app-shell scripts).
    """
    handler = static_src_dir() / "app" / "session-expiry.js"
    assert handler.is_file()
    # SPDX header posture matches the sibling app-shell scripts.
    source = handler.read_text(encoding="utf-8")
    assert "SPDX-License-Identifier: Apache-2.0" in source


def test_csrf_token_hook_overrides_header_from_live_cookie() -> None:
    """The CSRF hook re-reads the live cookie and sets ``X-CSRF-Token`` (#2345).

    A single global ``htmx:configRequest`` listener reads the ``meho_csrf``
    cookie at request time and overrides the outgoing header echo, so a
    modal's baked-in token can never drift out of sync with the cookie.
    """
    script = (static_src_dir() / "app" / "csrf-token.js").read_text(encoding="utf-8")
    assert "SPDX-License-Identifier: Apache-2.0" in script
    assert re.search(r'addEventListener\(\s*"htmx:configRequest"', script), (
        "the hook must attach on the htmx:configRequest event so it runs "
        "before every htmx request is sent"
    )
    assert "document.cookie" in script, (
        "the hook must read the LIVE cookie at request time (not a baked-in render-time snapshot)"
    )
    assert '"meho_csrf"' in script, "the hook must read the meho_csrf double-submit cookie"
    assert re.search(r'headers\[\s*CSRF_HEADER_NAME\s*\]|headers\["X-CSRF-Token"\]', script), (
        "the hook must set the X-CSRF-Token header on the outgoing request"
    )


def test_head_assets_loads_csrf_token_hook_after_htmx() -> None:
    """``_head_assets.html`` ships the CSRF hook, deferred, after htmx (#2345).

    The listener must be registered before the first htmx request can
    resolve, so the script loads after ``htmx.min.js`` -- both ``defer``red,
    which preserves document order.
    """
    source = (templates_dir() / "_head_assets.html").read_text(encoding="utf-8")
    assert '<script src="/ui/static/src/app/csrf-token.js" defer></script>' in source, (
        "_head_assets.html must load the CSRF double-submit header hook"
    )
    htmx_pos = source.index("/ui/static/src/vendor/htmx.min.js")
    hook_pos = source.index("/ui/static/src/app/csrf-token.js")
    assert htmx_pos < hook_pos, "the CSRF hook must load after htmx.min.js"


# ---------------------------------------------------------------------------
# hx-disabled-elt find-selector inheritance discipline (#2340)
#
# ``hx-disabled-elt`` is an *inherited* htmx attribute. A form that binds
# ``hx-disabled-elt="find button[type=submit]"`` (to disable its own submit
# while a request is in flight) works for the form's own submit -- ``find``
# resolves against the form's descendants and matches the submit button. But
# every descendant that issues its OWN htmx request (a debounced preview POST,
# a live cron-validate POST, an in-form Cancel ``hx-get``, ...) inherits that
# value and resolves ``find button[type=submit]`` against ITS subtree -- which
# has no submit button -- logging
# ``The selector "find button[type=submit]" on hx-disabled-elt returned no
# matches!`` once per descendant request, and the intended disable-submit
# affordance never fires for those triggers.
#
# The fix (established by #2117-D1 / #2174 on ``runbooks/editor.html``) is to
# add ``hx-disinherit="hx-disabled-elt"`` to the form: the value stays on the
# form's own submit and stops leaking into the descendant triggers. This guard
# enforces the discipline generically so a new modal cannot reintroduce the
# leak -- the console-warning class the console has no browser harness to catch.
# ---------------------------------------------------------------------------

#: Re-find every opening ``<form ...>`` tag plus its body up to the first
#: closing tag. Forms cannot nest in valid HTML, so a non-greedy ``</form>``
#: correctly bounds each form (the DaisyUI ``form[method="dialog"]`` backdrop
#: is a separate, attribute-free match that carries no ``hx-disabled-elt``).
_FORM_BLOCK_RE = re.compile(r"<form\b([^>]*)>(.*?)</form>", re.IGNORECASE | re.DOTALL)

#: A descendant htmx request trigger (any verb) inside a form body -- the
#: element that would inherit the form's ``hx-disabled-elt`` and mis-resolve a
#: ``find`` selector against its own (submit-button-less) subtree.
_HX_REQUEST_ATTR_RE = re.compile(r"\bhx-(get|post|put|patch|delete)\s*=", re.IGNORECASE)

#: An inheritance-sensitive ``find`` selector on ``hx-disabled-elt``. ``find``
#: resolves relative to the issuing element, so it breaks under inheritance;
#: ``this`` / document-wide id selectors do not, and are intentionally ignored.
_DISABLED_ELT_FIND_RE = re.compile(r'hx-disabled-elt\s*=\s*"find\b', re.IGNORECASE)


def _ui_template_sources() -> Iterator[tuple[str, str]]:
    """Yield ``(relative_name, jinja-comment-stripped source)`` for every UI template."""
    root = templates_dir()
    for path in sorted(root.rglob("*.html")):
        source = _JINJA_COMMENT_RE.sub("", path.read_text(encoding="utf-8"))
        yield str(path.relative_to(root)), source


def test_forms_with_find_disabled_elt_disinherit_it() -> None:
    """Every form leaking a ``find`` ``hx-disabled-elt`` into a descendant disinherits it (#2340).

    A form that carries ``hx-disabled-elt="find ..."`` AND contains a
    descendant htmx request trigger must also carry
    ``hx-disinherit="hx-disabled-elt"`` (or ``hx-disinherit="*"``); otherwise
    the descendant inherits the ``find`` selector, resolves it against its own
    subtree, and htmx logs ``... returned no matches!`` on every such request.
    Scans the raw template sources so the guard is render-context independent
    and catches the whole class, not just the modals fixed in #2340.
    """
    offenders: list[str] = []
    for name, source in _ui_template_sources():
        for open_tag, body in _FORM_BLOCK_RE.findall(source):
            if not _DISABLED_ELT_FIND_RE.search(open_tag):
                continue
            if not _HX_REQUEST_ATTR_RE.search(body):
                # No descendant request trigger -> the form's own submit is the
                # only consumer of hx-disabled-elt; nothing to leak into.
                continue
            if "hx-disinherit" not in open_tag:
                offenders.append(name)

    assert not offenders, (
        'these templates have a form with hx-disabled-elt="find ..." plus a '
        'descendant htmx request, but no hx-disinherit="hx-disabled-elt" -- '
        "the find selector leaks into the descendant request and htmx logs "
        f"'... returned no matches!': {sorted(set(offenders))}"
    )


# ---------------------------------------------------------------------------
# The shared MEHO top bar
#
# meho renders meho-ui's ``top_bar`` on every page that extends
# ``base.html``. The approvals count moved from the side menu's account row
# and the phone-only navbar into the bar's notification slot. The part that
# regresses quietly is the live wiring: a badge that paints once and then
# never updates looks exactly like "no new approvals". These tests pin the
# badge's three triggers inside the slot, and that the old chrome is gone.
# (The #2445 account-row overflow tests went with the account row.)
# ---------------------------------------------------------------------------

_LIVE_BADGE_TRIGGER = (
    'hx-trigger="load, meho:approval-badge-poll from:body, meho:approval-bump from:body"'
)


def _topbar(html: str) -> str:
    m = re.search(r"<header\b[^>]*data-meho-topbar[^>]*>.*?</header>", html, re.S)
    assert m is not None, "shared top bar not rendered"
    return m.group(0)


def _topbar_slot(html: str, slot: str) -> str:
    """The inner HTML of the bar's ``meho-topbar__<slot>`` div.

    meho fills both slots with markup that has no ``<div>`` of its own, so
    the first ``</div>`` closes the slot.
    """
    m = re.search(rf'<div class="meho-topbar__{slot}">(.*?)</div>', _topbar(html), re.S)
    assert m is not None, f"top bar {slot} slot not rendered"
    return m.group(1)


def test_top_bar_notification_slot_carries_the_live_approvals_count(
    ui_env: Environment,
) -> None:
    """The one approvals badge sits in the bar's slot with all three triggers.

    ``load`` paints the server's count, ``meho:approval-badge-poll`` (the
    five-second timer of ``approvals-bell.js``) and ``meho:approval-bump``
    (after a decision) refresh it. Dropping either event leaves a count
    that never changes.
    """
    html = ui_env.get_template("base.html").render(ready=True)
    slot = _topbar_slot(html, "slot")
    assert 'id="topbar-approvals-badge"' in slot
    assert 'hx-get="/ui/approvals/badge"' in slot
    assert _LIVE_BADGE_TRIGGER in slot
    assert 'aria-label="Open approvals"' in slot
    # One bell on the page: the old mobile-navbar and side-menu bells are gone.
    assert html.count("-approvals-badge") == 1
    assert html.count(_LIVE_BADGE_TRIGGER) == 1
    # The badge id keeps the ending approvals-bell.js matches on.
    script = (static_src_dir() / "app" / "approvals-bell.js").read_text(encoding="utf-8")
    assert 'endsWith("-approvals-badge")' in script
    assert '"meho:approval-badge-poll"' in script
    assert '"meho:approval-bump"' in script


def test_top_bar_poll_timer_root_still_renders(ui_env: Environment) -> None:
    """The ``approvalsBell`` root that runs the five-second timer is on the page.

    Without it nothing dispatches ``meho:approval-badge-poll`` and the badge
    in the bar would paint once and stop.
    """
    html = ui_env.get_template("base.html").render(ready=True)
    assert html.count('x-data="approvalsBell()"') == 1
    assert 'src="/ui/static/src/app/approvals-bell.js"' in html
    assert 'id="meho-approvals-modal-container"' in html


def test_top_bar_start_slot_holds_the_phone_menu_button(ui_env: Environment) -> None:
    """The hamburger that opens the side menu is in the bar, below lg only."""
    html = ui_env.get_template("base.html").render(ready=True)
    start = _topbar_slot(html, "start")
    assert 'for="meho-drawer-toggle"' in start
    assert "lg:hidden" in start
    assert 'aria-label="Toggle navigation sidebar"' in start


def test_top_bar_user_menu_links(ui_env: Environment) -> None:
    """The bar's user menu carries meho's Account and Sign-out links."""
    bar = _topbar(ui_env.get_template("base.html").render(ready=True))
    assert 'href="/ui/account"' in bar
    assert 'href="/ui/auth/logout"' in bar
    assert 'href="/ui/"' in bar  # the logo goes home
    assert "Operator Console" in bar
    # No app list is passed yet, so no app switcher.
    assert "meho-topbar__switcher" not in bar


def test_top_bar_user_menu_has_the_theme_switch(ui_env: Environment) -> None:
    """Light, Dark and Same as my computer, in the bar's user menu.

    The buttons only work with ``meho-theme.js`` on the page, so the same
    render must load it -- a switch without its script is three radio
    buttons that do nothing.
    """
    html = ui_env.get_template("base.html").render(ready=True)
    bar = _topbar(html)
    assert "<legend" in bar and ">Theme</legend>" in bar
    choices = re.findall(r'value="([a-z]+)" data-meho-theme-choice', bar)
    assert choices == ["light", "dark", "system"]
    for label in ("Light", "Dark", "Same as my computer"):
        assert f">{label}</span>" in bar
    assert 'src="/ui/static/shell/js/meho-theme.js"' in html


def test_side_menu_keeps_nav_tenant_and_version_but_not_the_bar_duplicates(
    ui_env: Environment,
) -> None:
    """The side menu keeps its own content; the bar's controls are not repeated."""
    html = ui_env.get_template("base.html").render(ready=True)
    side = html[html.index('class="drawer-side') :]
    assert "Surfaces" in side
    assert "Tenant" in side
    assert "ready" in side
    assert "/ui/auth/logout" not in side
    assert "approvals-badge" not in side
    assert 'aria-haspopup="menu"' not in html


def test_pages_with_the_top_bar_keep_room_for_it_when_scrolling() -> None:
    """``scrollIntoView`` and ``#anchor`` links must not hide content under the bar.

    The bar stays at the top of the window, so a page with the bar keeps
    ``--meho-topbar-height`` free at the top when something scrolls into
    view (the topology node drawer does).
    """
    css = (static_src_dir() / "styles.css").read_text(encoding="utf-8")
    m = re.search(r"html:has\(\.meho-console-topbar\)\s*\{([^}]*)\}", css)
    assert m is not None, "no scroll room rule for pages with the top bar"
    assert "scroll-padding-top: var(--meho-topbar-height)" in m.group(1)


def test_base_template_links_the_top_bar_stylesheet_after_the_tokens(
    ui_env: Environment,
) -> None:
    """``meho-topbar.css`` reads the ``--evoila-*`` tokens, so it loads after them."""
    html = ui_env.get_template("base.html").render(ready=True)
    assert '<link rel="stylesheet" href="/ui/static/shell/meho-topbar.css" />' in html
    assert html.index("/ui/static/brand/evoila-tokens.css") < html.index(
        "/ui/static/shell/meho-topbar.css"
    )


def test_kb_detail_code_block_is_theme_scoped(ui_env: Environment) -> None:
    """The ``/ui/kb/<slug>`` detail page themes code blocks for DaisyUI 5 (#2452).

    Regression guard for the dead-variable bug: the code-block ``<style>``
    block must (a) carry a light ``.kb-code`` pygments rule set AND a dark
    set scoped to ``evoila-dark`` / dark ``evoila-system`` so token colours
    follow the active theme, (b) pin the surface background to the
    live ``var(--color-base-200)`` token, and (c) contain none of the dead
    DaisyUI 4 ``--b2`` / ``--wa`` variables that forced a light background
    (and dropped the query-term highlight) in both themes.
    """
    import datetime
    import re
    import types

    from meho_backplane.ui.routes.kb.render import pygments_css, render_markdown

    entry = types.SimpleNamespace(
        slug="theme-demo",
        metadata={},
        updated_at=datetime.datetime(2026, 7, 19, 12, 0, 0),
    )
    body = "```python\nx = 1\n```\n\nunlabeled fence:\n\n```\nplain text\n```\n"
    html = ui_env.get_template("kb/detail.html").render(
        ready=True,
        entry=entry,
        rendered_body=render_markdown(body),
        code_css=pygments_css(),
        source_path=None,
        body_hash=None,
        header_rows=[],
    )

    match = re.search(r"<style>.*?</style>", html, re.S)
    assert match is not None, "kb/detail.html rendered no inline <style> block"
    style_block = match.group(0)

    # (a) a light token set on .kb-code, and a dark one scoped like the
    #     brand's dark values (evoila-dark, and evoila-system inside the
    #     dark media query). With only the light set, function names were
    #     deep blue on the dark block. Colours: tests/test_ui_code_theme.py.
    assert re.search(r"(?m)^\.kb-code \.\w", style_block), ".kb-code pygments rule set missing"
    assert '[data-theme="evoila-dark"] .kb-code .nf' in style_block
    assert '[data-theme="evoila-system"] .kb-code .nf' in style_block
    assert "@media (prefers-color-scheme: dark)" in style_block

    # (b) surface background follows the active theme via a live token.
    assert "background: var(--color-base-200)" in style_block

    # (c) no dead DaisyUI 4 variables survive.
    assert "var(--b2" not in style_block
    assert "var(--wa" not in style_block


def test_alert_ghost_outline_badges_have_readable_contrast() -> None:
    """styles.css pins readable contrast for badge-ghost+badge-outline in alerts (#2460).

    DaisyUI 5 emits ``.badge-outline { color: var(--badge-color) }`` after
    ``.badge-ghost { color: var(--color-base-content) }`` in the same cascade
    layer, so on the combined class the outline ``color`` wins by emission
    order. With no ``badge-<color>`` modifier ``--badge-color`` is unset, the
    declaration is invalid at computed-value time, and ``color`` falls back to
    inheritance. Inside a coloured ``.alert`` that inherited value is the
    alert's ``*-content`` token (near-black on badge-ghost's base-200 in
    meho-dark, near-white on base-200 in meho-light) -> unreadable. An
    unlayered author rule must pin an explicit themed foreground + surface
    pair that beats the layered DaisyUI declarations in both themes.
    """
    source = (static_src_dir() / "styles.css").read_text(encoding="utf-8")
    # Collapse whitespace so the assertion is insensitive to formatting.
    normalized = re.sub(r"\s+", " ", source)

    rule_match = re.search(r"\.alert \.badge-ghost\.badge-outline \{([^}]*)\}", normalized)
    assert rule_match is not None, (
        "missing the unlayered .alert .badge-ghost.badge-outline contrast rule"
    )
    body = rule_match.group(1)
    # Explicit themed foreground + surface so the badge stops inheriting the
    # alert's *-content colour; base-content on base-200 contrasts in both themes.
    assert "color: var(--color-base-content)" in body
    assert "background-color: var(--color-base-200)" in body


def _usage_report_stub() -> SimpleNamespace:
    """The shape ``retrieval/_usage_results.html`` reads off ``report``.

    ``buckets`` is non-empty so the per-day table renders, which is where the
    ghost+outline badge lives.
    """
    return SimpleNamespace(
        total_searches=7,
        rest_excluded=True,
        counted_surfaces=("mcp:search_knowledge",),
        since=datetime(2026, 11, 1, tzinfo=UTC),
        until=datetime(2026, 11, 23, tzinfo=UTC),
        buckets=(
            SimpleNamespace(
                date=date(2026, 11, 23),
                surface="mcp:ask",
                search_count=2,
                distinct_operators=1,
                action_conversion_pct=50.0,
            ),
        ),
    )


@pytest.mark.parametrize(
    "partial",
    ["_usage_results.html"],
)
def test_retrieval_usage_partial_still_emits_the_ghost_outline_combo(partial: str) -> None:
    """The usage partial still renders ``badge-ghost`` and ``badge-outline`` together.

    That pair is what the unlayered ``.alert .badge-ghost.badge-outline`` rule
    checked above targets, so the markup has to keep producing it. It comes
    from the shared ``badge(variant="quiet-outline")`` macro now, so this is
    checked on the *rendered* partial: the literal class string is no longer in
    the template source, while the classes it emits are unchanged.

    **This no longer claims the combo sits inside the alert, because here it
    does not.** The badges inside the ``.alert.alert-info`` banner are
    ``badge-neutral`` deliberately -- the template says why (#169): a ghost
    badge inherits the alert's surface colour and reads as near-invisible on
    the teal banner. The ghost+outline pair lives in the per-day bucket table
    below it, and the two hardly ever co-render: the banner is gated on
    ``report.total_searches == 0`` and the table on a non-empty
    ``report.buckets``.

    The earlier version compared ``str.find`` offsets in the template source,
    so "appears later in the file" stood in for "nested inside" and the claim
    never had to hold. Whether the #2460 rule still has a target inside an
    alert somewhere is a separate question from whether this partial emits the
    pair, and belongs to the owners of that rule.
    """
    env = get_jinja_env()
    rendered = env.get_template(f"retrieval/{partial}").render(report=_usage_report_stub())
    combo = re.search(r'class="[^"]*\bbadge-ghost\b[^"]*\bbadge-outline\b[^"]*"', rendered)
    assert combo is not None, (
        f"{partial}: nothing renders badge-ghost and badge-outline together, so the "
        f".alert .badge-ghost.badge-outline rule in styles.css has no target"
    )
