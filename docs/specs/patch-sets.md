# Patch sets and per-node limits

## Goal

You can patch part of the pending updates across many hosts in one action,
without overloading any Proxmox node:

- **Apply Security Patches**: only updates that fix a known vulnerability.
- **Apply Feature Patches**: only the other pending updates (bug fixes and features).
- **Apply All Patches**: everything pending, as a single-host apply does today.

Each button opens a modal listing, per host, the packages that will be
installed. You untick the hosts you don't want, choose snapshot and reboot
options, and confirm. labrat queues one apply job per host. No PVE node runs
more guest applies at once than the per-node limit allows.

## Non-goals

- Resolving dependencies in labrat. Selected packages are passed to the
  package manager by name, and it pulls in whatever they need. The job log
  shows what was actually installed. There is no dry-run preview step.
- Excluding high-risk updates automatically. The risk score stays visible in
  the modal, but nothing is filtered on it.
- Picking packages one at a time. The unit of choice is the set and the host.
- Fleet patching of the PVE nodes themselves. Nodes keep their single-host
  apply with the name confirmation.
- Container updates (the next phase of container work).
- Scheduled or unattended patching.

## Design

### 1. Classifying updates

Each pending update in a host's latest completed scan is **security** if any
of these is true:

- `updates.category = 'security'`. The collector sets this for apt packages
  from a `-security` pocket, dnf packages with a security advisory, and
  Windows updates with an MSRC severity or a security category.
- `updates.severity` is not empty (vendor advisory severity).
- `update_vulns` has a row with `status = 'fixed'` for this scan and package.
  This catches CVE fixes that ship through `-updates` or a point release.

Every other pending update is **feature**. **All** is the union.

Updates with `action = 'remove'` (apt dist-upgrade removals) are never part of
the Security or Feature sets. Only **All** can remove packages, as today.

A new function, `store.PatchSet(ctx, scanID, set) ([]Update, error)`, returns
the classified list. It runs one query with an `EXISTS` subquery on
`update_vulns`, so no query runs while another has rows open. The host page,
the modal and the apply job all use it, so they agree on what counts as
security.

**Alpine** records no security metadata per package, so Alpine hosts offer
**All** only. In the Security and Feature modals they appear as "All only"
and are unticked.

### 2. Installing a subset (collector)

`apply.sh` and `apply.ps1` keep their current behaviour when no package list
is given. For Security and Feature jobs, labrat sends the names, one per line,
after a new `#@@PACKAGES@@` marker. It splices them in the same way
`#@@FAILED@@` is spliced into `scan.sh`. Names are checked against
`^[A-Za-z0-9][A-Za-z0-9+._:~-]*$` (Linux) or `^KB[0-9]+$` (Windows) before
splicing, and any that don't match are rejected, so nothing can be injected
into the script.

| Family  | All (unchanged)       | Subset                                                        |
|---------|-----------------------|---------------------------------------------------------------|
| Debian  | `apt-get dist-upgrade` | `apt-get install --only-upgrade -y <names>` (same dpkg options) |
| RHEL    | `dnf -y upgrade`      | `dnf -y upgrade <names>` (`yum -y update <names>` without dnf) |
| Alpine  | `apk upgrade`         | not offered                                                   |
| Windows | all found by WUA      | only WUA results whose KB is in the list                      |

Packages are named without versions. If the repository has moved on since the
scan, the newer candidate is installed. Pinning to exact versions fails
whenever a mirror has dropped the old build, which Ubuntu pockets do.

The script prints `labrat: subset N packages` before installing. The existing
package-list diff between preflight and the health scan records what changed,
dependencies included.

### 3. Apply job changes

`patch.Options` gains:

```go
Set      string   `json:"set,omitempty"`      // "" or all | security | feature
Packages []string `json:"packages,omitempty"` // frozen at enqueue for security/feature
```

The list is frozen when the job is queued, so the job does exactly what the
modal showed. During preflight (after the baseline collect), the job:

1. Intersects `Packages` with what the fresh baseline still shows as pending.
2. Logs anything no longer pending ("already up to date: x, y").
3. Finishes `ok` with "nothing left to install" if the intersection is empty,
   without taking a snapshot.

Preflight, snapshot, reboot, settle, health check and rollback hints work as
they do today. The job page and the jobs list show the set ("security, 12
packages").

### 4. Per-node limit

New setting **`patch_per_node`**: the most guest apply or rollback jobs that
run at once on the same PVE node. Default 1, range 1–16, under
**Settings → Patching**. The limit counts from the job's claim to its finish,
so the snapshot, package install, reboot, settle and health check all count
against the node. Scans and reviews don't count.

Applying to a **PVE node** takes that node exclusively. It waits until the
node's guest applies have finished, and no guest apply starts on the node
while it runs.

The limit applies to every apply and rollback, including single-host ones from
the host page or the API, not just the fleet buttons.

**Implementation.** A waiting job must not hold a worker, or four applies
queued on one node would stall every scan. The runner gets a node scheduler,
guarded by the runner mutex:

```go
type nodeSlots struct {
	running map[string]int     // node -> guest applies/rollbacks running
	locked  map[string]bool    // node -> node apply running
	waiting map[string][]int64 // node -> job IDs, FIFO
}
```

- `run()` loads the job. For apply and rollback, it calls
  `acquire(node, id, isNode)` before `ClaimJob`:
  - If a slot is free, the job takes it and runs.
  - Otherwise the job ID is added to `waiting[node]`. The job logs
    "waiting for node pve1 (1 of 1 busy)" once, and the worker returns at
    once to take the next job from the queue.
- When a job finishes, `release(node)` frees its slot. It then moves the
  first waiting job that now fits back onto `r.queue`. A node apply at the
  head of the queue blocks the guest applies behind it, so it is not starved.
- A waiting job stays `queued` in the database, so the existing cancel and
  review-supersede paths work unchanged. A cancelled waiting job is skipped
  when it comes off the queue, because `ClaimJob` fails.
- The dashboard's active-jobs fragment shows waiting jobs as
  "queued · waiting for pve1".

On restart, `FailStaleJobs` fails waiting jobs as "interrupted by restart",
the same as any queued job today. Nothing is requeued automatically.

With at most N applies per node and W workers (`LABRAT_WORKERS`), scans keep
running as long as the number of nodes × N is below W. The settings page warns
when the limit would let applies use every worker.

### 5. Web UI

**Dashboard.** Three buttons above the host table: *Apply Security Patches*,
*Apply Feature Patches* and *Apply All Patches*. Each does
`GET /patch/{set}` and loads the modal into a `<dialog>` through htmx.

**Modal.**

- **Hosts.** One section per eligible host, grouped by PVE node, with the
  node's limit shown ("pve1 · 1 at a time, 6 hosts queued"). Each host has:
  - a checkbox, ticked by default;
  - its name, the package count, and the highest risk band and score;
  - the scan's age ("scanned 3h ago"), with a warning when it is older than
    the scan interval;
  - a collapsible package list: name, installed → candidate, CVEs fixed,
    risk band;
  - a note if an LLM review is running: "LLM review #N will be cancelled".
- **Eligible hosts** are in scope, not PVE nodes, present in the inventory,
  with no active job other than a review, and at least one update in the set.
  Ineligible hosts are listed collapsed at the bottom with the reason
  (busy, Alpine for Security/Feature, not scanned, out of scope).
- **Options.** *Take a snapshot first* (ticked) and *Reboot*
  (never / if required / always, default if required), matching single apply.
- **Confirm.** The button is labelled *Queue N jobs* and uses
  `data-confirm` with the host count.

`POST /patch/{set}` takes `host` (repeated), `no_snapshot` and `reboot`. It
recomputes each host's package list from its latest scan, rejecting the host
if that scan changed since the modal was rendered (the modal includes each
host's `scan_id`). It then calls `Enqueue` with `CancelReview: true`, because
the modal showed the cancellation. It redirects to `/jobs` with a flash:
"Queued 9 jobs; 3 skipped (busy: x, y; scan changed: z)".

**Host page.** The *Apply updates* card gets a set selector (All / Security
/ Feature) showing each set's count. Alpine shows All only. It posts to the
existing apply action with `set`. The update table marks security rows.

**API.**

- `GET /api/v1/patch/{set}` returns the modal's data as JSON.
- `POST /api/v1/patch/{set}` takes `{"hosts": [...], "no_snapshot": false,
  "reboot": "if-required"}` and returns the queued job IDs and the skipped
  hosts with reasons.
- The host apply action accepts `set`.

### 6. Settings

**Settings → Patching** (new card, with the existing snapshot-retention
setting moved into it):

- *Guests patched at once per node* (`patch_per_node`, default 1).

## Testing

- `store.PatchSet`: apt security pocket, dnf advisory, Windows severity, a
  CVE fix via `update_vulns` from `-updates`, a feature update, a removal
  excluded from subsets.
- Name validation rejects shell metacharacters and non-KB Windows names.
- Script splicing: a subset renders the right command per family; an empty
  list renders today's full upgrade.
- Preflight intersection: an already-upgraded package is dropped; an empty
  intersection finishes `ok` without a snapshot (fake PVE).
- Node scheduler with a fake runner: with limit 1, three applies on pve1 and
  one on pve2 give at most one running per node; pve2 isn't delayed; a scan
  runs while pve1 applies wait; a node apply waits for guests and blocks
  later guests; cancelling a waiting job frees nothing and doesn't wedge the
  queue.
- Handler: a stale `scan_id` skips the host; busy hosts are skipped and
  reported; a review is cancelled.

## Rollout

- No schema change. `Options` is JSON, and `patch_per_node` defaults to 1
  when unset.
- A default of 1 changes current behaviour: two single-host applies on the
  same node used to run in parallel and now run one after the other. Say so
  in the README and the PR.
