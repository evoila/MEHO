# `ui/` — conventions for developers and coding agents

> The rules for working on the operator console. Short on purpose:
> [`ui.md`](./ui.md) is the reference for how the chassis works, this is
> the list of things not to get wrong. Read this first; reach for `ui.md`
> when you need the mechanism.

The console is the server-rendered surface under
`backend/src/meho_backplane/ui/` — Jinja templates, HTMX and Alpine,
styled with Tailwind 4 and DaisyUI 5. **Pages are built on the server.
There is no single-page app here and we are not adding one** — if you
find a decision record that still says otherwise, it is out of date.

## Four rules

**1. Use the shared pieces; do not write new raw markup.** A button, a
badge, an alert or a dialog should come from a template macro. If you are
typing `class="btn btn-sm btn-ghost"` from memory, look for the macro
first.

`_icons.html` is the example that worked: **61 templates import its
`icon()` macro, and the only `<svg>` anywhere in the template tree is the
one inside that macro.** No template hand-rolls an icon.
The rest of the set is being assembled in a shared UI package that the
three MEHO web interfaces will install. Until a piece exists there, copy
the closest existing template
rather than inventing a new shape — and prefer extending a macro over
adding a seventh spelling of the same thing.

Measured on `main`, 2026-11-02: `btn` appears 1219 times across 156
templates in 15 variants, `badge` 900 times in 15 variants. Four of those
variants (`btn-accent`, `btn-secondary`, `btn-active`, `btn-circle`)
appear once or twice each. That is what drift looks like.

**2. No JavaScript inside a template.** No `onclick="..."`, no `<script>`
block carrying logic. Put it in a file under `static/src/app/` and load
it.

This is not style. The console is moving to a Content Security Policy
that blocks scripts written inline, and anything written that way will
stop working when it lands.

**3. evoila colours only.** Do not introduce a colour by writing a hex
value into a template. Use the theme. If the colour you need does not
exist, that is a decision for the team, not something to route around in
one page.

**4. The two evoila themes, light and dark, from meho-ui, and a switch.**
Every page is rendered with `data-theme="evoila-system"`: `base.html`
sets it through the shared page frame's `theme` block, and the pages with
their own `<html>` tag (session ended, the two tenant pages, the broadcast
wall, the web error page and the offline page) set it too. That theme
follows the computer's light or dark setting with CSS alone (an
`@media (prefers-color-scheme: dark)` rule in meho-ui).

A person can pick Light, Dark or Same as my computer in the top bar's
user menu (`top_bar(..., theme_switch=True)` in `base.html`). meho-ui's
`meho-theme.js` saves the choice in the browser and sets
`data-theme="evoila"` or `"evoila-dark"` on `<html>` before the page
draws. The console serves it from the installed package at
`/ui/static/shell/js/` and loads it as the first line of
`_head_assets.html`, ahead of every stylesheet, and the offline page loads
it itself.

- Define no theme here. The DaisyUI colours come from meho-ui.
- Do not defer the theme script and do not move it below a stylesheet: a
  person who picked Dark would see a white flash on every page load. A
  new standalone page includes `_head_assets.html` and so gets it.
  `tests/test_ui_brand_theme.py` checks both.
- Never render `evoila` or `evoila-dark` from the server. The rendered
  theme is always `evoila-system`; only the script applies a person's
  choice.
- Anything drawn by a script (the topology graph's canvas) must redraw
  when the theme changes: on the computer's setting changing, and on
  `data-theme` changing on `<html>` when someone uses the switch.
- A CodeMirror editor takes the console's look from
  `static/src/app/editor-theme.js`: load it after the CodeMirror bundle,
  add `window.mehoEditorTheme(CM).extensions` to the editor and call
  `.follow(view)`. Without it CodeMirror keeps its light caret, gutter,
  selection and search panel on a dark page, and its Markdown colours
  fall to 1.2–2.5:1 there. `tests/test_ui_editor_theme_js.py` checks
  that every page with the bundle does this.
- Never write a colour that works in only one of the two themes. Use the
  theme variables (`bg-base-100`, `text-base-content`, …), which have both.
- The console's own colours (the topology graph, `--meho-graph-*` in
  `styles.css`) have a value for each theme: `:root` for light,
  `[data-theme="evoila-dark"]` and the dark `@media` rule for dark.
  `topology-graph.js` reads them, because the graph draws on a canvas.
- Code blocks get their highlighting colours from `ui/code_theme.py`, a
  light and a dark set. Do not embed a pygments style of your own.
- Check text and lines in both themes before a change goes in.
- **Muted text is a solid colour, never faded.** Use `text-muted`
  (descriptions, nav, table cells) or `text-subtle` (metadata, hashes,
  labels), not `opacity-*` or `text-base-content/<n>`: faded text falls
  below 4.5:1 on the light theme. Leave icons as they are. Inside a solid
  alert, badge, button or `bg-<colour>` fill both classes inherit that
  surface's own text colour. `tests/test_ui_text_contrast.py` enforces
  this.

The same view in both themes, from #6823. The topology page is the real
template, `topology-graph.js` and the built CSS, with 15 sample nodes and
one selected. The second pair shows highlighted code in a knowledge and a
memory entry, and the text of a solid error and warning alert.

| Light | Dark |
|---|---|
| ![Topology graph, light theme](ui-screenshots/topology-light.png) | ![Topology graph, dark theme](ui-screenshots/topology-dark.png) |
| ![Code blocks and alerts, light theme](ui-screenshots/code-light.png) | ![Code blocks and alerts, dark theme](ui-screenshots/code-dark.png) |

The topology graph before and after the theme switch of
[#7588](https://github.com/evoila/meho/pull/7588), in Light and Dark at
two widths. Each link opens that one image; [this
comment](https://github.com/evoila/meho/pull/7588#issuecomment-7314177785)
shows each pair side by side.

| | Light | Dark |
|---|---|---|
| Desktop (1440 px) | [before](https://github.com/user-attachments/assets/e347b713-8f8f-423d-8d2b-1a72a2a5cdcb) · [after](https://github.com/user-attachments/assets/c11edba0-08bd-41f8-8f68-7cf3979ff443) | [before](https://github.com/user-attachments/assets/b324f101-6404-4955-9079-0426c15be23f) · [after](https://github.com/user-attachments/assets/f1eca396-6e9a-486a-9891-99c97f7492c3) |
| Phone (390 px) | [before](https://github.com/user-attachments/assets/a1d16383-c26c-42c5-a263-9b7f78d5af8a) · [after](https://github.com/user-attachments/assets/545dfb89-54d3-45bf-bd5d-8dc8b26b5aaa) | [before](https://github.com/user-attachments/assets/ba868ea6-67eb-45ed-a56f-16e97dbfe7f1) · [after](https://github.com/user-attachments/assets/22f598a1-ab9e-4669-9db0-4954ad9eca54) |

## Two things that cost an afternoon

### The dev server can serve new templates against old Python

**If you started it without `--reload`.** The documented commands in
`dev/devserver.py` and [`ui.md`](./ui.md) do pass it, and with it this
does not happen — but reload thrashes when new files appear under
`dev/`, so it does get turned off.

Without it: Jinja re-reads a template from disk on every render, while
Python modules are imported once, at startup. Switch branches while the
server is running and you get the new templates against the old Python.

What it looks like: a 500 naming a variable the template expects, on a
branch that reads correctly — because the branch *is* correct. Restart
the server. **A 500 naming a template variable right after a branch
change is almost always a stale process, not broken code.**

A second, related failure: the dev database (`backend/dev/meho-dev.db`)
drifting behind `main`. The symptom is an `OperationalError` naming a
column that exists in the models and not in the database.
`backend/dev/run.sh` migrates the database on every start, so restart it
after you pull; see
[Run the web console](../../backend/README.md#after-you-pull-or-switch-branches).
If you start the server by hand instead, run `uv run alembic upgrade head`
in `backend/` first.

### Six DaisyUI classes compile to nothing

DaisyUI 5 removed these. They produce **zero CSS rules** — verified
against the built `static/dist/tailwind.css`, where each yields no rule
at all while a live class such as `btn-ghost` yields four:

| Class | Uses on `main` (2026-11-02) |
|---|---|
| `input-bordered` | 138 across 56 templates |
| `form-control` | 96 across 39 |
| `label-text` | 98 across 39 |
| `select-bordered` | 47 across 32 |
| `textarea-bordered` | 34 across 28 |
| `label-text-alt` | 14 across 4 |
| **Total** | **427 across 65 distinct templates** |

Count `label-text` and `label-text-alt` separately — a naive
`grep label-text` matches both and overstates the first by the second.

They spread by copying an existing template, which is why they are listed
here rather than left to be discovered.

The three `-bordered` classes are straight deletions — DaisyUI 5 draws
those borders by default. For the other three, the shape settled by the
earlier migration rounds is:

```html
<label class="flex flex-col gap-1">
  <span class="text-sm font-medium">Name</span>
  <input name="name" class="input input-sm w-full" />
  <span class="text-xs opacity-60">Help text.</span>
  <span class="text-xs text-error">Error text.</span>
</label>
```

Two details that are easy to get wrong:

- Put `w-full` on the control. Every form migrated so far does — see
  `agents/_agent_form_fields.html`, `agents/grants/_grant_form_fields.html`
  and `connectors/_target_form_fields.html` — and a field without it does
  not fill its column.
- A checkbox row stays inline. `.label` is **still live** in v5 — it sets
  `display:inline-flex` and puts the box beside its text — so do not wrap
  one in the column layout above.

One trap for whoever clears the remainder:
`tests/test_ui_corpus_collections_table.py:619-620` asserts the dead
classes are *present*. That test changes in the same pull request, or CI
fails.

## Before opening a pull request

- A visible change carries before/after screenshots.
- A pull request that only moves code must not change how a page looks.
  One that does change the look says so in its title.
- A bug fix ships with a test that fails before and passes after.
- A time read from the database goes through `as_utc` from
  `meho_backplane.db.timestamps` before date arithmetic or a printed
  "UTC". SQLite returns it without a time zone. Do not write another
  helper, and do not import one from another page's module.
- Accessibility is not a follow-up: real `<button>` and `<a>`, a label on
  every field, a title on every dialog, visible focus, and keyboard
  access to everything the mouse can reach.

## Where the rest lives

| | |
|---|---|
| [`ui.md`](./ui.md) | How the chassis works — module layout, build pipeline, session storage, login flow, CSRF |
| [`ui-agent-run-console.md`](./ui-agent-run-console.md) | The agent-run surface |
| [`ui-keycloak-console.md`](./ui-keycloak-console.md) | The Keycloak surface |
