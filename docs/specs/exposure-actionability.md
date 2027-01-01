# Exposure vs. action: objective scores, honest calls to action

Status: approved 2027-01-01; built on `fix/exposure-actionability`. Target: 0.2.1.

## Why

After converting and upgrading `ost` (the OpenSpeedTest container on
speedtest, lxc/107), the host shows exposure ≈4.1, band high, with an amber
or red "call to action". That host has nothing anyone can apply:

- no pending OS update fixes anything on it;
- the new `ost` image carries Alpine packages that are fixed upstream, but
  the image's maintainer has not published an image that contains the
  fixes.

Owner's ruling (2027-01-01):

- **The exposure number stays objective.** It does not care whether a host is
  internal, a lab or a test box. The `labrat-internal` discount that was
  floated is rejected.
- **Telling the owner to "Act now" on a host with no patches and no container
  updates available is not appropriate.**

What the dev DB showed for speedtest (scan 459, the pre-upgrade image):

| Part | Adds |
|---|---|
| CVE-2025-15467 (OpenSSL, libcrypto3/libssl3) | 0.75 |
| CVE-2025-6965 (sqlite-libs) | 0.60 |
| 78 other CVEs, each below 0.1 EPSS | 0.59 |
| Sum (one finding per CVE per image) | 1.94 |
| × 1.5 escape-prone, only because of `net-host` | **2.90** |

Three defects follow from that:

1. **The flag comes from the band.** `bandLevel` turns a high band amber
   ("Needs attention") and a critical band red ("Act now"), however much of
   the band anyone can act on.
2. **"Fixable" means "a fixed package exists somewhere".** For an image
   finding it is set when `fixed != ""`. For an off-the-shelf image, that fix
   cannot be applied until the image is republished.
3. **`network_mode: host` counts as an escape.** It removes network
   isolation, but it does not give a path to root on the host, unlike
   `privileged`, `pid: host`, a mounted Docker socket or `CAP_SYS_ADMIN`.

## Non-goals

- Discounts for network reachability (internal, external, lab or
  production), or any tag that scales exposure.
- Reachability analysis: whether vulnerable code is loaded or called.
- Combining EPSS as probabilities. Exposure stays an expected count.
- Changing band thresholds, the KEV-is-critical rule, or the roll-up
  (container → host → node → datacenter).
- Hiding findings. Every finding still counts toward exposure and appears in
  every list. This spec changes what is flagged, and what is labelled
  fixable.

## 1. Fixable now vs. awaiting a fix

Every non-inert finding gets one of two states. This replaces the
`Fixable bool` meaning "a fixed version exists".

| State | OS package | Image package |
|---|---|---|
| **Fixable now** | A pending update on this host installs the fixed version. | The container can get the fix with an action labrat offers (see the image table). |
| **Awaiting fix** | No fixed version; or a fixed version exists but is not offered to this host ("fixable, not offered": backport needed, held, …). | Everything else. |

An image finding also needs `fixed != ""`. If the fixed package is not in any
image, no image action fixes it. Given that, the container decides:

| Container | Fixable now when | Otherwise, the reason shown |
|---|---|---|
| `off-the-shelf` | `update_status = outdated` (the tag has moved to a new digest), or a version bump exists (`tag_patch` or `tag_next`) | "awaiting a new image from the maintainer" |
| `custom` | always: a rebuild with an upgraded base or packages picks the fix up | — |
| `pinned` | never: the owner pinned the digest | "pinned by digest" |
| `unknown`, local-only | never | "image source unknown" |
| opted out (`labrat.update=false`) | never | "updates disabled for this container" |

Notes:

- A moved tag or a newer version does not prove the new image contains the
  fix. It is the one action available, so it counts as fixable now. After
  the update, the next scan shows what the new image really fixed. If the
  tag is now current and the finding is still there, it becomes awaiting.
- One image can back several containers, so fixability is decided per
  container, not per image. `imageFindings` stays per image, and
  `ContainerInput` gains `Fixable bool` plus a reason. `ContainerValue` uses
  them to split its value.
- The existing OS "fixable, not offered" state maps to awaiting. It keeps its
  reason text.

## 2. Two values per exposure

`risk.Counts` and `risk.Exposure` keep `Expected` (the total, unchanged in
meaning) and gain a **fixable-now value**: the same leaf values and the same
multipliers (escape, stopped, privileged LXC), summed over fixable-now
findings only, plus their KEV count.

```go
type Counts struct {
    // existing: Fixable, Unfixed, Inert, KEV, Expected …
    Awaiting   int     // findings with a fix somewhere but none applicable here
    FixExp     float64 // fixable-now share of Expected
    FixKEV     int     // KEV findings that are fixable now
}
func (e Exposure) Fixable() Value // Σ FixExp, Σ FixKEV across OS, containers, software
```

- The `Fixable` count now means fixable now. A finding with a fix somewhere
  that cannot be applied here moves to `Awaiting`. `Unfixed` stays "no fixed
  version anywhere".
- Roll-up: node and datacenter sum `Fixable()` exactly as they sum
  `Value()`.
- The `why` reason line names the top fixable-now finding when there is one.
  Otherwise it adds "nothing applicable yet: awaiting a new `ost` image" (or
  the OS reason).

## 3. Action levels follow the fixable-now value

The band still comes from the total and is shown as it is today: pill
colour, band text, sorting. The **flag**, meaning the card's amber or red
border and the "Act now" / "Needs attention" / "Mitigate" label, comes from
this table:

| Condition (first match wins) | Level | Label |
|---|---|---|
| `FixKEV > 0` | bad | **Act now**: a known-exploited finding has a fix |
| Fixable-now value ≥ 5 (critical band) | bad | **Act now** |
| `KEV > FixKEV`, meaning some KEV finding has no applicable fix | warn | **Mitigate**: known exploited, no fix yet; isolate, stop or replace |
| Fixable-now value ≥ 2 (high band) | warn | **Needs attention** |
| otherwise | none | — |

The KPI card sub-line always tells both parts:

- `≈4.1 · high · 0.0 fixable now · awaiting upstream fix`
- `≈6.3 · critical · 5.8 fixable now`

"Awaiting upstream fix" appears when the total is medium or higher and the
fixable-now value is below 0.5.

Where it applies:

| Place | Change |
|---|---|
| Exposure card (dashboard, host, node) | Level from the table above, not from `bandLevel(band)`. |
| Known exploited card | bad only when `FixKEV > 0`; warn "Mitigate" when every KEV finding is unfixed. |
| Fixable vulns card | Counts fixable-now findings. Sub-line: "a pending update or image update fixes them". |
| Hosts tab | New filter `f=actionable` (fixable-now value ≥ 0.5 or any KEV). The Exposure column shows `4.1 · 0 now`. |
| Vulnerabilities tab | `fix=fixable` means fixable now. New `fix=awaiting` with the reason per row. `fix=open` stays "no fix anywhere". |
| Most exposed (dashboard) | Sorted by total as today, with a "fixable now" column; a row with 0 fixable now shows "awaiting". |
| Containers tab | An `awaiting` chip with the reason next to the update status. |
| Risk reviews (LLM and fallback) | The prompt context gets fixable-now vs. awaiting per source and container. The instructions say not to recommend patching or updating when nothing is applicable; recommend monitoring, or mitigation for KEV. The fallback summary follows the same rule. |

## 4. `net-host` is not an escape

- The escape-prone set that multiplies a container ×1.5 becomes
  `privileged`, `pid-host`, `docker-sock` and `cap-sys-admin`.
- `net-host` stays recorded and shown as a flag, labelled "shares the host
  network". It no longer scales the value.
- `inventory-risk-container-updates.md` §1's roll-up table gets a revision
  note pointing here.

## Storage

- `host_daily` gains `fix_score REAL NOT NULL DEFAULT 0` and
  `fix_kev INTEGER NOT NULL DEFAULT 0`. These are added columns, with the
  same migration pattern as the other columns in `store.go`.
- The Exposure JSON on scans gains `fix_exp`, `fix_kev` and `awaiting` per
  source. `ParseExposure` reads old JSON with them as 0.
- On first start of 0.2.1, the existing exposure refresh (which already
  re-scores every stored scan on a version change) recomputes both values.
  It also rewrites today's `host_daily` row. Past days are not rewritten.

## Trend and migration notes

- The `net-host` change lowers affected hosts on the upgrade day. The trend
  chart marks the release day, as it did for 2a in
  `trending-dashboards.md`.
- The trend chart adds a dashed "fixable now" line over the stacked area. It
  has data only from the upgrade day on.

## Expected result on speedtest

- Exposure about 4.1 ÷ 1.5 ≈ 2.7, band high: an objective number.
- Fixable now 0, no KEV, so there is **no flag**.
- The sub-line reads "awaiting upstream fix".
- The vulns tab lists every finding, marked "awaiting a new image from the
  maintainer".
- Once the `ost` maintainer publishes a new image, `update_status` turns
  `outdated`, the findings become fixable now, and the flag appears if that
  value reaches high.

## Tests

- `risk`:
  - `ContainerValue` splits the value by `Fixable`, and the multipliers apply
    to both parts;
  - `net-host` alone gives ×1.0, while `privileged + net-host` gives ×1.5;
  - the flag table covers every row, including "Mitigate" and its priority
    below a fixable KEV.
- `patch`: per-container fixability across the class and status matrix; one
  image shared by an outdated container and a pinned one gives different
  fixability.
- `store`: the migration adds `fix_score` and `fix_kev`; old Exposure JSON
  parses.
- `web`:
  - the exposure card has no `k-warn`/`k-bad` for a high-band host with 0
    fixable now, and it shows "awaiting upstream fix";
  - a host with a fixable KEV shows "Act now";
  - an unfixed KEV shows "Mitigate";
  - `f=actionable` and `fix=awaiting` filter correctly.
- `llm`: the fallback review for an awaiting-only host recommends no patch
  action.

## Later

- Show which awaiting findings a newer upstream version of the image would
  fix: scan the candidate image before updating. This needs a pull, so it
  belongs with the trivy or registry work.
- Reachability hints, such as a package that no running process loads.

## Implementation notes

- Self-guarded containers (labrat's own) are **not** held. labrat will not
  update itself, but a newer labrat image is still a fix you can apply now
  (pull the release and restart the quadlet), so its fixable findings stay
  fixable now. The hold is also computed from the stored container alone,
  and the self-guard is runtime configuration.
- `host_daily.fix_score` defaults to -1 for rows written before this change.
  History sums a day to -1 while any host on it has such a row, and the
  trend chart draws its dashed "fixable now" line only from the first day
  that has a value.
- `network` = host is labelled "shares the host network" in update risk
  reasons and review prompts, and is no longer listed as escape-prone.
