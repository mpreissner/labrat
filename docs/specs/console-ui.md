# Console UI: resource tree, workspace, task pane

## Goal

Replace the page-per-screen UI with a single console layout like a hypervisor
management UI:

```
┌──────────────────────────────────────────────────────────────────────┐
│ labrat   [search…]                           ⚙ Settings   Sign out  │  header
├──────────────┬┬──────────────────────────────────────────────────────┤
│ ▾ Datacenter ││  web01 (qemu 104 on node1)        [Scan] [Review]    │
│   ▾ node1    ││  Summary  Updates 12  Vulns 3  Containers  Snapshots │  tabs
│     ● web01 ⁴││  ───────────────────────────────────────────────────  │
│     ● db01   ││                                                      │
│     ▸ docker1││   workspace: the selected object's data              │
│   ▸ node2    ││                                                      │
│              ││                                                      │
├──────────────┴┴──────────────────────────────────────────────────────┤  drag to resize
│ Tasks   Start      End        Host      Kind          Status    Took │
│         00:26:28   00:27:07   zpa-edge1 apply (sec…)  ok         39s │  task pane
│         00:26:28   —          syslogs   scan          running        │
└──────────────────────────────────────────────────────────────────────┘
```

- **Tree (left):** Datacenter → PVE nodes → guests (VMs and LXCs) → Docker
  containers inside a guest. Each row shows state and counts at a glance.
- **Workspace (right):** what the selected tree item has, split into tabs.
- **Task pane (bottom):** recent and running jobs, live. Double-clicking a row
  opens a modal that follows that job's log.

## Non-goals

- A JS framework or build step. This stays server-rendered Go templates with
  htmx and a small hand-written `app.js`. No new dependencies.
- Changes to the REST API (`/api/v1`). The mobile app will use it, not this UI.
- New features behind the screens: no new actions, scans or data. Everything
  shown comes from what labrat already stores. The exceptions are the two small
  additions in §7.
- Copying any vendor's look: no Proxmox logos, icons, colours or fonts. We borrow
  the layout idea only.
- Cancelling jobs from the task pane. There is no cancel action today, and
  adding one is a separate change.

## Design

### 1. Shell and navigation

One layout, `console.html`, replaces `layout.html` for signed-in pages. The
login and API token pages keep a plain standalone layout.

The shell is a CSS grid: header / (tree | splitter | workspace) / splitter /
task pane. It fills the viewport, and each pane scrolls on its own.

**Every URL renders the whole shell server-side**, with the workspace filled
in. Deep links, refresh and back/forward therefore work without JS, and the
page works (plain links and full reloads) if htmx fails to load.

With htmx, the tree links and workspace links/forms are boosted:

```html
<main id="workspace" hx-boost="true" hx-target="#workspace"
      hx-select="#workspace" hx-swap="outerHTML" hx-push-url="true">
```

So a click fetches the URL and swaps only `#workspace`. The tree, scroll
position and task pane stay put. To save work on boosted requests
(`HX-Request: true` and `HX-Target: workspace`), the server skips building the
tree and task-pane data and renders only the workspace block. The response is
the same element either way, so `hx-select` still works.

Forms (scan, apply, rollback, scope, settings) keep their existing POST →
303 → GET flow. Boosted, htmx follows the redirect and swaps the workspace,
with the flash message rendered inside it.

**Confirmations.** htmx boosts forms through its own submit handler, so the
current capture-phase `data-confirm` listener can't block a boosted submit
reliably. Forms switch to `hx-confirm` with the same text. `app.js` handles
`htmx:confirm` with `window.confirm`, and keeps the existing listener for
non-boosted submits.

### 2. URLs

| URL | Tree selection | Workspace |
|---|---|---|
| `/` | Datacenter | Datacenter, Summary tab |
| `/?tab=hosts` etc. | Datacenter | Datacenter, that tab |
| `/hosts/node/{name}` | that node | Node (it is a host of kind `node`) |
| `/hosts/{qemu\|lxc}/{name}` | that guest | Guest |
| `/hosts/{kind}/{name}/containers/{id}` | that container | Container |
| `/jobs`, `/jobs/{id}` | Datacenter | Datacenter, Tasks tab (and `/jobs/{id}` opens that job's modal on load) |
| `/settings` | none | Settings |

All existing URLs keep working: `/`, `/hosts/...`, `/jobs`, `/jobs/{id}` and
`/settings` stay, as do the POST endpoints. `?tab=` picks the tab; an unknown
tab falls back to the first. The tab bar is a set of boosted links, so a tab is
linkable and the back button moves between tabs.

### 3. Tree

Rendered by a `tree` template from the host list the dashboard already loads,
grouped by `host.Node`, plus the containers of each guest's latest scan.

```
▾ Datacenter                     badge: hosts with security updates
  ▾ node1                        the node's own host row (kind node)
      ● web01            ⁴ ⚠    guest: state dot, update count, flags
      ○ old-vm                   stopped: hollow dot, muted
    ▾ ● docker1          ¹²
        ▣ authentik-server  ⬆    container: image-update / CVE flags
        ▣ postgres
  ▸ node2
  ▸ Out of scope (3)             collapsed by default; same rows, muted
```

- **Row content:**
  - An icon by kind: node, VM, LXC or container. Inline SVGs in a sprite in
    `static/icons.svg`, drawn by us.
  - A state dot: running, stopped, or unknown.
  - The name.
  - A compact pending-update count.
  - One flag, highest first: KEV present (red), failed services or a failed
    last scan (amber), reboot pending (grey), not scanned (hollow).
  - A spinner if the host has a queued or running job.
  - The `title` attribute holds the full text ("12 updates, 2 KEV, reboot
    pending").
- **Nodes** link to the node's host page when a host row exists for the node.
  Otherwise (the node was never synced as a host) the row is a plain group
  label.
- **Sorting:** guests by VMID, then name, the same order as today. Containers
  by name.
- **Expand/collapse** uses `<details>`/`<summary>`, so it works without JS.
  `app.js` saves the open set in `localStorage` by `data-key` (the host ID or
  `node:<name>`). Everything defaults to open except containers and
  Out of scope.
- **Selection:** the server marks the selected row with `aria-current="page"`
  on full renders. After a boosted swap, `app.js` moves the mark to the row
  whose link matches the new `location.pathname`, and opens its ancestors.
- **Filter box** at the top of the tree (and the header search, which is the
  same input on narrow screens): client-side. It hides rows whose name doesn't
  match, keeps the ancestors of matches, and Esc clears it.
- **Refresh:** the tree polls `GET /fragments/tree` every 15 s and whenever a
  job in the task pane changes state (see §5), swapping `outerHTML`. After a
  swap, `app.js` re-applies the open set, the selection and the filter.
- **Keyboard:** rows are links, so Tab and Enter work. ↑/↓ move between visible
  rows, and ←/→ collapse/expand, when focus is in the tree.

### 4. Workspace views

Each view has a title bar (name, kind, where it lives, primary actions) and
tabs. Tabs with nothing to show are hidden (e.g. Containers on a host without
Docker). Counts appear in the tab label.

**Datacenter** (`/`):
- **Summary:** today's tiles, the "Running now" card, and the three Apply
  Patches buttons (opening the existing patch modal).
- **Hosts:** today's hosts table plus a node column, with the Out-of-scope
  list below it.
- **Vulnerabilities:** every open or fixable vuln across in-scope hosts, one
  row per vuln with the affected hosts (§7).
- **Tasks:** the full job history (today's `/jobs`), with status and kind
  filter chips.
- Actions: Sync inventory, Scan all.

**Node** (`/hosts/node/{name}`):
- **Summary:** the node's facts, plus a roll-up of its guests (count, updates,
  KEV, reboot pending).
- **Guests:** the hosts table filtered to this node.
- **Updates**, **Vulnerabilities:** the node's own packages, exactly as the
  host page shows them today.
- **Tasks:** jobs for the node and its guests.
- Actions: Scan (the node itself), and the per-node Apply Patches buttons
  (§7). The node's own Apply form stays in its Updates tab with the
  type-the-name confirmation.

**Guest** (`/hosts/{kind}/{name}`):
- **Summary:** facts, warnings, failed services, the last scan error, and the
  LLM review card.
- **Updates:** the apply form, then the pending updates table.
- **Vulnerabilities**, **Containers**, **Snapshots** (the rollback form).
- **Tasks:** this host's jobs.
- **Options:** the scope include/exclude/forget controls.
- Actions: Scan, LLM review. Their busy, reviewing and confirm behaviour is
  unchanged.

**Container** (`/hosts/{kind}/{name}/containers/{id}`):
- **Summary:** image ref, image OS, state, compose project/service, image
  update status.
- **Vulnerabilities:** that image's findings, today's `<details>` table,
  expanded.
- No actions (container updates are the next phase).

**Settings** (`/settings`): the current cards unchanged, in the workspace.

All of these reuse the existing template blocks. The work is mostly moving
markup from `host.html`/`dashboard.html` into named blocks (`ws-updates`,
`ws-vulns`, …) and routing `?tab=` to one block. The handlers keep loading the
same data. A guest handler only loads what the selected tab needs, so Snapshots
stops calling PVE when you look at Updates. The tab counts come from the scan
summary, which is already loaded.

### 5. Task pane

- **Fragment:** `GET /fragments/tasks`, the last 50 jobs newest first, plus
  every queued/running job even if older. It polls every 3 s while any job is
  queued or running and every 15 s otherwise, using `hx-trigger` with a
  server-chosen interval in a `data-` attribute.
- **Columns:** Start (or Created, for queued jobs), End, Host, Kind (with the
  options summary), Status, Took.
  - Running rows show a spinner.
  - Queued rows waiting on a node slot show "waiting for node1".
  - Failed and degraded rows get a coloured status and the error as a tooltip.
- **Interaction:**
  - Click selects a row.
  - **Double-click or Enter opens the job modal.** Rows are focusable
    (`tabindex=0`, `role=row`), so the keyboard works.
  - On touch screens, a single tap opens it, since double-tap zooms.
  - The host cell is a link that selects that host in the tree.
- **Resize/collapse:** the splitter above the pane drags its height, and
  double-clicking the splitter collapses it to a one-line bar ("Tasks · 2
  running"). The height and collapsed state persist in `localStorage`. The
  tree/workspace splitter works the same way for the tree width.
- **Tree refresh:** when a poll shows that a job has left queued/running,
  `app.js` triggers a tree refresh (`htmx.trigger('#tree','refresh')`). It also
  reloads the workspace if the finished job's host is the one selected, and
  shows a small "updated" toast rather than jumping the scroll.

### 6. Job modal

`<dialog id="jobdialog">` lives in the shell.
- Opening it loads `GET /jobs/{id}/log` (the existing fragment, with the modal
  head added) through htmx into the dialog and calls `showModal()`.
- The fragment already polls every 2 s until the job is done. Follow-scroll
  uses the existing `stickLog`, which stops following once you scroll up
  (`data-free`) and resumes when you scroll back to the bottom.
- The head shows: kind, options summary, host (a link that closes the modal
  and selects the host), status, the times, the snapshot, and a "open as page"
  link to `/jobs/{id}`.
- Esc or the close button closes it. Closing removes the polling element, so
  no requests leak.
- Loading `/jobs/{id}` directly renders the shell with the modal open on load
  (a `data-open-job` attribute that `app.js` acts on), so links to jobs
  elsewhere (flash messages, review notices) keep working.

### 7. Two small additions the layout needs

1. **Per-node patch buttons.** `GET/POST /patch/{set}?node=<name>` limits the
   plan to hosts on that node, and the node view uses it. It is a filter in
   `plan()` before grouping. Validation, the per-node limit and the API are
   unchanged, and the API gets the same optional `node` query parameter.
2. **Datacenter vulnerabilities roll-up.** One query over `update_vulns` +
   `vulns` for the latest scan of each in-scope host, grouped by vuln ID:
   score, KEV, EPSS, fixed/open, affected host names. Sorted KEV first, then
   CVSS. It is read-only and capped at 500 rows, with a note when it's cut.

### 8. Look and feel

- **Density:** 13.5px base font, 28px tree rows, compact table padding. This is
  a console, not a document.
- **Theme:** neutral greys, one accent colour, the existing status colours.
  Dark mode follows `prefers-color-scheme` as today, and a header toggle
  overrides it (saved to `localStorage`).
- **Icons:** one hand-drawn SVG sprite (`static/icons.svg`, about 12 symbols)
  referenced with `<use>`. No icon font, no third-party set.
- **Tables:** sticky headers inside scrolling panes, and a right-aligned
  numeric column.
- **Narrow screens (<900px):**
  - The tree becomes an off-canvas drawer (header ☰ button, closes on
    selection).
  - The task pane collapses to its one-line bar by default and opens as a
    bottom sheet.
  - Tables use the existing stacked-card CSS.
- **CSP:** unchanged. No inline scripts or `style=` attributes. Splitter sizes
  are applied through CSS custom properties set by `app.js`
  (`element.style.setProperty`), which CSP allows.

### 9. Code layout

- `templates/console.html`: the shell (header, tree slot, workspace,
  task pane, dialogs).
- `templates/tree.html`, `templates/tasks.html`: the fragments.
- `templates/ws_datacenter.html`, `ws_host.html` (guest and node, switching on
  kind), `ws_container.html`, plus `settings.html`; each defines `workspace`.
- `partials.html` gains the shared tables (`updatestable`, `vulnstable`,
  `hoststable`, `jobstable`).
- `internal/web/console.go`:
  - `shell(r, data)` adds tree and task data unless the request is a
    workspace-boosted htmx request.
  - `treeData(ctx)` builds nodes → guests → containers, with job flags from
    active jobs, in one pass over hosts and one containers query.
  - The tab routing helpers.
- `handlers.go`: `dashboard`, `hostPage`, `jobsPage`, `jobPage` and
  `settingsPage` render through the shell. The data loading is unchanged
  except for per-tab loading.
- `static/app.js`: tree state, filter, keyboard, splitters, task pane
  double-click, modal, the confirm bridge, the theme toggle, and the
  post-swap selection sync. It stays a few hundred lines of plain JS with no
  dependencies.
- `static/app.css`: rewritten around the grid, reusing the badge and status
  classes.
- `dashboard.html`, `host.html`, `jobs.html`, `job.html` and `layout.html` are
  removed once their blocks move.

### 10. Tests

`web_test.go`:
- Each URL in §2 returns 200 with the shell, the right selected tree row and
  the right active tab.
- Boosted requests (`HX-Request`, `HX-Target: workspace`) return the workspace
  without the tree or tasks.
- `/fragments/tree`: nodes group guests, containers nest under their guest,
  out-of-scope hosts are under their own group, and flags appear (KEV, reboot,
  running job).
- `/fragments/tasks`: it caps at 50 but always includes active jobs, shows a
  waiting label, and its poll interval depends on activity.
- `/jobs/{id}` has `data-open-job`, and `/jobs/{id}/log` includes the modal
  head.
- `/patch/security?node=node1` plans only node1's hosts. The API accepts
  `node`.
- The vulnerability roll-up groups by vuln and sorts KEV first.
- Existing flows still work through the new pages: scan/apply/rollback POSTs,
  confirms (`hx-confirm` present), settings save, the patch modal, and the
  review supersede prompt. The existing tests' string checks move to the new
  markup.

A manual check in a browser (I'll drive it) before the PR covers: drag the
splitters, tree state surviving polls, double-click → modal follow, back and
forward, the narrow layout, and dark mode.

## Open questions (my recommendation first)

1. **Tabs: horizontal across the top of the workspace** (recommended: works on
   phones, fits htmx links) **or vertical down the left of the workspace**,
   the way Proxmox does it. Vertical costs about 160px of width next to the
   tree.
2. **Settings: a header gear opening Settings in the workspace** (recommended)
   **or an Options tab on the Datacenter** item. The gear is easier to find,
   and the Datacenter tab would duplicate it.
3. **Task pane: 50 recent jobs** (recommended) **or only the last 24 h**. The
   full history stays on the Datacenter Tasks tab either way.

## Implementation notes

- `token.html` renders inside the console, so the boosted settings POST that issues an API token shows it in the workspace. The password form stays unboosted because it can redirect to the login page.
- The version moved from the fixed footer to the brand tooltip and the Settings heading, so it no longer overlaps the task pane.
- A host's Updates tab shows the apply form only when the last scan found updates.
- Loading a page expands the tree to the selected row and scrolls it into view.
