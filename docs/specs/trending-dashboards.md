# Trending, honest scoring and an enterprise-ready console

Status: draft 2027-01-01, awaiting approval. Target: 0.2.0.

The owner's verdict on 0.1.1: the UI "still needs a fair bit of work". It
should look enterprise-ready, with relevant dashboards and links that work.
After patching sipaqwen, "the needle didn't really move", and nothing in
labrat showed the improvement. This spec covers three parts that depend on
each other:

1. **Trending.** History that survives scan pruning, so every score can show
   where it was and which way it is heading.
2. **Honest scoring.** Fix the two gaps that made sipaqwen's numbers
   misleading, so the trends measure something real.
3. **Console overhaul.** A real dashboard with clickable KPIs and trend
   charts, filtered views behind every number, no dead navigation, and a
   consistent visual system.

Already fixed in PR #28, not part of this spec: the Tasks view tabs and the
settings select for labrat's host.

## Non-goals

- A JS framework, chart library or build step. Charts are SVG rendered on the
  server by Go templates; `app.js` gets at most a few lines (hover tooltips).
- New data collection on the guests. Everything comes from existing scans.
- Reports, exports, RBAC or multi-user features. They are possible follow-ups.
- Updating containers started with `docker run`. That is
  `docker-run-adoption.md`, which still needs approval.

## Part 1: trending

### Why a new table

`store.go` keeps the last 10 scans per host. At the 6h interval that is 2.5
days of history: too short for a 30-day trend, and pruning deletes the very
scans a chart would need.

### Schema

```sql
CREATE TABLE IF NOT EXISTS host_daily (
  host_id   TEXT    NOT NULL,
  day       TEXT    NOT NULL,      -- YYYY-MM-DD, server local time
  scan_id   INTEGER NOT NULL,      -- the scan that wrote the row (may be pruned later)
  score     REAL    NOT NULL,      -- exposure: likely exploitable
  band      TEXT    NOT NULL,
  os_fixable INTEGER NOT NULL, os_open INTEGER NOT NULL,
  ctr_fixable INTEGER NOT NULL, ctr_open INTEGER NOT NULL,
  kev       INTEGER NOT NULL,
  updates   INTEGER NOT NULL,      -- pending updates
  security  INTEGER NOT NULL,      -- pending security updates
  reboot    INTEGER NOT NULL,      -- 0/1
  failed    INTEGER NOT NULL,      -- failed services
  PRIMARY KEY (host_id, day)
);
```

- **Writes:** every successful scan upserts its host's row for today, so the
  last scan of the day wins. An apply or container-update job triggers a
  rescan already, so a patch shows up the same day.
- **Datacenter:** computed when needed as the sum over in-scope hosts for
  each day. Hosts that were not scanned that day carry their latest earlier
  row forward, so a missed scan does not look like an improvement. No
  separate table.
- **Retention:** 400 days (a year plus a margin for year-on-year), pruned
  daily. About 30 hosts × 400 rows is roughly 12k rows: negligible.
- **Backfill:** at migration, one row per host per day from the scans that
  still exist. That gives about 2 days of history right away.
- **Exclusions:** rows stay when a host is excluded or tagged
  `labrat-ignore`. Rollups use only hosts in scope today, so ignoring a host
  removes it from the history too, in line with "labrat-ignore should extend
  to anything installed on an ignored host".

### Display

- **Sparkline** (the last 30 days) next to every exposure band: the host
  header, the dashboard KPIs, and the "Most exposed" list.
- **Delta** next to each KPI value: "▼ 27.6 vs 7 days ago", green when it
  improves and red when it worsens. Direction is per metric: fewer is always
  better here.
- **Trend chart** on the dashboard and on the host Summary tab: likely
  exploitable over 30 or 90 days, stacked by source (OS packages,
  containers, later off-manager software). The band thresholds (0.5, 2, 5)
  are dashed reference lines. Markers show apply and container-update jobs,
  so "I patched here" is visible on the chart.
- **Recorded changes:** when the band changes, the host's activity list gets
  a line such as "critical → high after job 590".

### API

`GET /api/v1/hosts/{id}/history?days=90` and `GET /api/v1/history?days=90`
return the rows as JSON, for the mobile app.

## Part 2: honest scoring

What sipaqwen showed (prod DB, 2026-12-31):

| Gap | Effect on sipaqwen |
|---|---|
| OSV is queried only for packages with a pending update | The host scan went from 21 fixable / 578 open to 0 / 0 once `linux-libc-dev` was updated. It looked clean because nothing was pending, not because nothing was vulnerable. |
| Kernel headers count like running code | `linux-libc-dev` accounts for 1,035 of the 1,721 CVEs in the new open-webui image. It holds headers only: no code from it runs. On an LXC, kernel packages never boot either, because the node's kernel runs. |
| One KEV forces critical | The one remaining KEV (CVE-2026-111497, Brotli in pyarrow 20.0.0) keeps the host critical. The page does not say that this single finding is the reason. |

### 2a. Evaluate every installed package

- The scan already collects every installed package (`cr.Packages`).
  `EvaluateHost` queries OSV for all of them, not only the ones with pending
  updates. It uses `querybatch` with up to 1000 queries per call, plus a
  cache keyed by (ecosystem, name, version) with a 24h TTL. Most hosts share
  a distro release, so the cache absorbs most of the load: a fleet of 30
  Debian 13 hosts is mostly one query set.
- A finding whose package has a pending update that fixes it is **fixable**.
  A finding with no fixed version in the distro is **open**. A fixed version
  exists but is not offered to this host (for example a backport is needed
  or the host is held back): **fixable, not offered**, shown with the reason.
- The host Vulnerabilities tab says which packages were evaluated, for
  example "1,143 packages evaluated".
- **Risk:** the first scan after upgrading shows many more open findings on
  every host. The release notes and a one-time banner on the dashboard say
  that the jump comes from better coverage, and the trend chart marks the
  day of the change.

### 2b. Inert packages

A package is **inert** if nothing in it runs where it is installed:

- `linux-libc-dev`, `linux-headers-*` and `linux-kbuild-*` anywhere.
- `linux-image-*`, `linux-modules-*`, `linux-firmware` and `*-firmware`
  inside an LXC or a container image.

Inert findings still appear in the lists, marked "inert: headers only" or
"inert: kernel not booted in a container". They are left out of likely
exploitable and out of the KPI counts. A chip on the Vulnerabilities tab
shows or hides them; they are hidden by default. The list lives in one
Go table with a reason per entry, so adding one is a one-line change.

With the May and December images, this would have shown sipaqwen going from
≈37 to roughly 4 likely exploitable, which is the move the owner expected to
see. (This is an estimate; the build reports the measured figure.)

### 2c. Say why a band is what it is

KEV still forces critical: CISA lists these findings as exploited in the
wild, and labrat should not second-guess that. The band badge gets a reason
line instead, for example "critical: 1 known exploited (CVE-2026-111497 in
pyarrow 20.0.0, fix 26.0.1)". The same reason text appears on the dashboard
"Most exposed" rows and in the host header.

## Part 3: console overhaul

### 3a. Navigation: one place per thing

Today the header has two links, Datacenter and Tasks. Both land on the same
workspace, which also has a tab strip with Summary, Hosts, Vulnerabilities
and Tasks, and there is a bottom Tasks pane too. That is three ways to reach
the same list, and one of them was broken.

- **Remove the header nav.** The header keeps the brand, search, settings
  and sign-out. The tree's Datacenter node is the entry point.
- **The datacenter tabs become the sections:** Dashboard, Hosts,
  Vulnerabilities, Containers (new: every container on every host, with its
  update status), and Tasks.
- **Routes:** `/jobs` redirects to `/?tab=tasks`. `/jobs/{id}` still opens
  the job modal over the Tasks tab, so job links in logs and notifications
  keep working.
- **The bottom task pane stays.** It shows live activity and is collapsible.
  Its "all tasks" link goes to the Tasks tab.

### 3b. Dashboard (replaces Summary)

```
┌─ Datacenter ───────────────────────────── [Sync] [Scan all] [Patch ▾] ─┐
│ Dashboard  Hosts 28  Vulnerabilities  Containers 41  Tasks             │
├────────────────────────────────────────────────────────────────────────┤
│ ┌Exposure────┐┌Known exploited┐┌Fixable vulns─┐┌Pending updates┐      │
│ │ HIGH  ≈4.1 ││ 1             ││ 212          ││ 37 (9 sec)    │      │
│ │ ▼ 33 / 7d ╱╲││ ▼ 5 / 7d  ___ ││ ▼ 6.9k  ╲__  ││ ▲ 12  _╱      │      │
│ └────────────┘└───────────────┘└──────────────┘└───────────────┘      │
│ ┌Need reboot─┐┌Failed services┐┌Stale scans───┐┌Patch compliance┐     │
│ │ 3          ││ 1             ││ 2 (>24h)     ││ 86% hosts clean│     │
│ └────────────┘└───────────────┘└──────────────┘└────────────────┘     │
│ ┌Exposure trend ── 30d | 90d ──────────┐┌Most exposed ──────────────┐ │
│ │ ▓▓▓▓▓▓▓▓▒▒▒▒░░░░__ critical          ││ sipaqwen  HIGH ≈2.9 ▼ ╲_  │ │
│ │ ───────────── 5 ──── high            ││   1 KEV: pyarrow 20.0.0   │ │
│ │ ───────────── 2 ──── medium          ││ vm100     MED  ≈1.2 ─     │ │
│ │  ▲apply 590                          ││ …                         │ │
│ └──────────────────────────────────────┘└───────────────────────────┘ │
│ ┌Exposure by source───────────────────┐┌Recent activity─────────────┐ │
│ │ OS packages   ▇▇▇▇ 1.3              ││ ✓ apply sipaqwen   2h ago  │ │
│ │ Containers    ▇▇▇▇▇▇ 2.8            ││ ✗ scan speedy      3h ago  │ │
│ └─────────────────────────────────────┘└────────────────────────────┘ │
└────────────────────────────────────────────────────────────────────────┘
```

- **Every KPI card is a link** to the filtered view that explains it:

  | Card | Goes to |
  |---|---|
  | Exposure | `/?tab=vulns&sort=exposure` |
  | Known exploited | `/?tab=vulns&kev=1` |
  | Fixable vulns | `/?tab=vulns&fix=fixable` |
  | Pending updates | `/?tab=hosts&f=updates` |
  | Need reboot | `/?tab=hosts&f=reboot` |
  | Failed services | `/?tab=hosts&f=failed` |
  | Stale scans | `/?tab=hosts&f=stale` |
  | Patch compliance | `/?tab=hosts&f=security` |

  Each card has the value, a 7-day delta and a 30-day sparkline. A card
  turns amber or red only when its value calls for action. High patch risk
  moves to a filter on the Hosts tab.
- **Patch compliance:** the share of in-scope hosts with no pending
  security update. The card also shows the age of the oldest unpatched
  security update, taken from `host_daily` (the first day its security count
  was above zero).
- **The patch buttons** (security, feature, all) move into a "Patch ▾" menu
  in the title bar. They no longer sit in the page body.
- **The Running now card** merges into Recent activity. Running jobs sit on
  top and update live.

### 3c. Filtered lists

- **Hosts tab:** filter chips (`f=updates|security|reboot|failed|stale|risk|kev`),
  a text filter, and sortable columns (name, band, exposure, updates, last
  scan). Sorting uses a `sort=` query value, so every view has a URL.
  Numbers are right-aligned with tabular figures.
- **Vulnerabilities tab:** adds `kev=1`, `fix=fixable|open`,
  `sev=critical|high|…` and `inert=1` to the existing `src=`. Chips combine,
  as on the Tasks tab today.
- **Containers tab (new):** every container in scope with host, image,
  update status, findings and band. Filters: `status=outdated`,
  `class=off-the-shelf|custom`, `managed=compose|run|podman`. Containers with
  `managed=run` link to adoption once that spec is approved. speedtest's
  `ost` will show up there.
- **Host workspace:** its Summary tab gets the same KPI cards scoped to the
  host (each links to the host's own tab with the filter) and the trend
  chart.

### 3d. Visual system

`app.css` already has colour tokens and a dark theme. It adds:

- **Scales:** spacing (4/8/12/16/24/32), type (12/13/14/16/20/24) and
  radius. Numbers in tables and cards use `font-variant-numeric:
  tabular-nums`.
- **Cards:** a header row with title, optional control (30d | 90d) and
  optional link ("View all →"). Borders are subtle, with no heavy shadows.
- **Severity and band colours:** one palette for badges, charts and cards,
  checked for contrast in both themes. Colour is never the only signal:
  bands also carry their word and the deltas carry an arrow.
- **Tables:** sticky header, row hover, row height set by the density
  setting (`comfortable` or `compact`, stored per browser).
- **Empty states** say what to do next ("No hosts scanned yet: Scan all").
  There are no bare dashes.
- **Charts** come from a Go helper `svgSpark` and a small `svgArea` in
  `internal/web/charts.go`. They have fixed viewBoxes, scale fluidly, carry
  `<title>` tooltips and an `aria-label` summary such as "exposure 37 →
  4.1 over 30 days".

### 3e. No dead links

A new test, `TestLinks`, logs in, crawls every internal `href` from the
pages the tree and tabs reach (to a depth of 2, skipping POST-only and
`/static`), and checks that:

1. Each one answers 200.
2. The tab marked `aria-selected` matches the `tab=` in the URL, or the
   route's default tab. This catches bugs like the Tasks-tab one.
3. Every KPI card on the dashboard is an `<a>`.

## Rollout

The parts ship as three PRs against `dev`, in this order:

1. **Trending plus scoring** (Parts 1 and 2): schema, backfill, the OSV
   change, inert packages, band reasons, and the history API. The UI only
   adds the sparkline and delta on the existing tiles, so the scoring change
   can be checked on dev against prod data before the redesign lands.
2. **Navigation and lists** (3a, 3c, 3e): the route changes, filters, the
   Containers tab and the link test.
3. **Dashboard and visual system** (3b, 3d).

Before 1 merges, dev gets a copy of the prod DB and the build reports
sipaqwen's before and after numbers.

## Open questions for the owner

1. **The OSV load from 2a.** Is a first scan that queries every package on
   every host acceptable? It is about 30 batch calls per fleet, then mostly
   cache hits. The alternative keeps a setting to stay on pending-only.
   Recommendation: all packages, no setting.
2. **Inert findings hidden by default** on the Vulnerabilities tab?
   Recommendation: yes, with a count in the chip ("1,035 inert hidden").
3. **Before building, a clickable mockup** of the new dashboard and host
   Summary, published as a private artifact? Recommendation: yes. It is
   cheaper to change the layout there than in templates.
