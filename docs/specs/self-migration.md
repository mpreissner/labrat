# Self-migration: move labrat off a node before patching it

Status: draft 2027-01-02, awaiting approval. Target: 0.3.0.

## Why

labrat runs as a podman container in CT 129, and CT 129 sits on node1. If
labrat patches node1, it patches the node it runs on. Upgrades of
`pve-container`, `lxc-pve` or the kernel can stop or restart guests, which
kills labrat in the middle of its own apply. As it stands the owner cannot
use labrat to update node1.

CT 129 is an LXC, so it cannot live-migrate. A **restart migration** works:
Proxmox stops the CT, moves it and starts it on the target node. That costs
downtime. ZFS replication shortens the downtime, because the migration then
sends only the changes made since the last replication run.

Owner's ask (2027-01-02): a way to trigger the migration, after which the
update runs by itself once labrat is back up.

## Scope

In scope:

- labrat **in an LXC** on a PVE node (today's deployment).
- A standalone **Move labrat** action.
- **Apply to labrat's node**, which moves labrat first and then applies.
- Replication status and a downtime estimate.
- Self node last in a multi-host patch run.

Out of scope, and the reason for each:

- **labrat in a VM.** A VM can live-migrate with `online=1` at near-zero
  downtime. This is a follow-up that reuses the same job. Until it exists,
  applying to the node of a VM-hosted labrat stays allowed, as it is today,
  with a warning.
- **labrat running directly on a node**, not in a guest. It cannot move, so
  the apply is refused with a reason.
- **Node reboots.** labrat still never reboots nodes. Once labrat can move
  off a node, a node reboot becomes a natural follow-up spec.
- **HA-managed CT.** A CT under HA has to move through `ha-manager`
  (relocate). v1 refuses with a reason; support can be added if it is wanted.
- **Moving labrat back afterwards.** It stays on the target. A "Move labrat"
  back is one click.

## How it works

### The jobs

There is a new job kind, `migrate`, whose host is labrat's own host
(`lxc/129`). Its options are:

```go
Migrate *MigrateOptions `json:"migrate,omitempty"`

type MigrateOptions struct {
	Source string `json:"source"`          // node the CT is on at enqueue
	Target string `json:"target"`          // node to move to
	UPID   string `json:"upid,omitempty"`  // the PVE migrate task, once started
	Then   int64  `json:"then,omitempty"`  // held apply job to release afterwards
}
```

"Apply to labrat's node" creates two jobs in one transaction:

1. the `migrate` job, status `queued`;
2. the node `apply` job, with every usual option frozen at enqueue (set,
   packages, scan ID, confirm name) and `Options.After = <migrate id>`, in a
   new status, **`held`**.

The job list and the modal show the held apply as "held: waits for labrat to
move to node2". The migrate job's log ends with a link to the apply job.

### Run order

1. **Drain.** While a migrate job is queued or running, the runner enters
   *moving* mode:
   - new enqueues (manual, scheduled scans, reviews) are refused with
     `ErrMoving` ("labrat is moving to node2; try again once it is back");
   - the scheduler skips its tick;
   - the migrate job waits until running jobs finish, with the usual per-job
     timeouts. After 30 minutes it gives up and fails with "other jobs did
     not finish".
   Queued jobs would be failed by the restart anyway, so the drain cancels
   them first, each with the error "cancelled: labrat moved".
2. **Preconditions** are re-checked at run time (see below). A failure ends
   the job as failed with the reason, and the held apply fails with
   "labrat did not move: <reason>".
3. **Replicate now.** If a replication job exists from the source to the
   target for this CT, call
   `POST /nodes/{source}/replication/{id}/schedule_now` and wait for it to
   finish (at most 10 min). That leaves only seconds of changes for the
   migration to send.
4. **Record, then move.** The job is written as status `migrating`. The
   migration UPID goes into `Options.Migrate.UPID` right after the call
   returns:
   ```
   POST /nodes/{source}/lxc/{vmid}/migrate
        target={target} restart=1 timeout=120
   ```
   The job log says "labrat is stopping now; this job resumes on {target}".
   PVE then shuts the CT down and labrat gets SIGTERM.
5. **Shutdown.** Graceful shutdown must not fail the job. The migrate worker
   sees `ctx` cancelled while the job is `migrating` and returns without
   writing anything.

### Resume after restart

`FailStaleJobs` now leaves `migrating` and `held` jobs alone.

A new `Runner.ResumeMigrations(ctx)` runs after `LoadSelf` and before
`Start`, in a goroutine so it never blocks the web server. For each
`migrating` job:

1. If the job has no UPID, labrat died before PVE accepted the call. Fail it
   ("migration did not start") and fail its held apply.
2. Otherwise run `WaitTask(source, upid)`, bounded at 30 min. The task log
   lives on the source node. If the task failed, fail both jobs and log
   PVE's exit status.
3. Run `SyncInventory`, then check that the self host's `Node` is now the
   target. If it is not, fail both jobs with "labrat is still on {source}".
4. Log "labrat is back on {target} after {downtime}". The downtime runs from
   the migrate call to startup; a file-backed timestamp works because the
   DB moves with the CT. Mark the job done.
5. Release the held apply: `held` becomes `queued` and the apply is
   enqueued. The node guard passes because labrat is no longer on that node.
   The apply then runs exactly as any node apply does today, including the
   live log streaming from PR #36.

Leave moving mode.

If a `migrating` job is older than 2 h at startup, it fails as stale; no
resume is attempted.

### If the migration fails

This is an open question to verify on a throwaway CT before building. In
PVE's LXC migrate, if a restart migration fails after the shutdown, the
cleanup phase is expected to start the CT again on the source. If that
holds, labrat comes back on node1, resumes, sees the failed task and fails
both jobs. Nothing is lost except the downtime.

If PVE leaves the CT stopped, labrat is down until someone runs
`pct start 129` on whichever node holds it. The spec documents this in the
migrate job's warning text and in the README. labrat cannot fix it, because
it is not running.

### Self guard today

- `IsSelfHost` keeps refusing rollback and reboot of CT 129 itself.
- New: `IsSelfNode(node)`, true when the self host's `Node` equals the node.
  A node apply on the self node without a migrate job is refused with
  "labrat runs on node1: use Apply, which moves labrat first". This check
  closes the gap that exists today, where that apply is simply allowed.

## Preconditions

These are checked in the apply/move modal, so refusals show before
anything is queued, and checked again at run time. Each failure has a
human-readable reason.

| Check | Source | Refusal |
|---|---|---|
| Self host detected, kind `lxc` | `Self()` | "labrat's host is unknown" / "labrat runs on a node" |
| At least one other online node | `Nodes` | "no other online node" |
| Not HA-managed | `GET /cluster/ha/resources` | "CT 129 is HA-managed" |
| No bind mounts without `shared=1` (`mpN` with a host path) | `GET /nodes/{n}/lxc/{vmid}/config` | "mp0 is a bind mount of /srv/x on node1" |
| No `devN` passthrough, no raw `lxc.*` keys | same | "dev0 passes through /dev/x" |
| Every volume's storage exists and is enabled on the target | config + `GET /nodes/{target}/storage` | "storage local-zfs is not on node3" |
| The target has the CT's bridges | `GET /nodes/{target}/network` | "vmbr1 is not on node3" |
| Token can migrate | `GET /access/permissions?path=/vms/{vmid}` has `VM.Migrate` | "the API token lacks VM.Migrate on /vms/129" |
| The PVE API is not served only by the node being patched | `LABRAT_PVE_URL` host vs. node IPs | warning only (see Risks) |

### Choosing the target

The default target is a node that holds a replication target for this CT,
newest last sync first. Otherwise it is the online node with the most free
memory. The modal offers every eligible node in a select.

## Downtime estimate

Shown in the modal next to the target:

- **Replicated to the target:** "about 30–60 s: replication is set up, last
  sync 4 min ago". The figure is stop + final delta + start; the delta is
  small after "replicate now".
- **Not replicated:** "labrat is down while 12.4 GiB copies. At 1 Gbit/s
  that is about 2 min". The size is the sum of the CT's volume sizes from
  config.
- The last real downtime is saved (setting `self_last_move`) and shown once
  known: "last move took 41 s".

## Replication (optional, owner to confirm)

If no replication job exists and both nodes have the CT's ZFS storage, the
modal offers **Set up replication to node2 (every 15 min)**. It calls
`POST /cluster/replication` with `id={vmid}-N`, `target`, `schedule=*/15`.
The token then needs replication privileges, which still have to be
verified on PVE 8/9. If the token lacks them, the modal shows the one-line
`pvesr create-local-job` command to run instead.

This can be dropped from v1 if the owner prefers to set up replication by
hand; the status and estimate still show.

PVE flips the replication direction on migration by itself, so after a move
the job replicates node2 → node1.

## UI

- **Node page** (the node labrat is on): a banner reads "labrat runs here
  (CT 129). Applying moves it to another node first", with a **Move
  labrat…** button.
- **Apply modal** for that node: a "labrat moves first" section with the
  target select, the downtime estimate, the replication status and any
  refusals. The confirm field is unchanged; the submit button reads "Move
  labrat and apply".
- **Settings → labrat's host:** a **Move labrat to…** action, the standalone
  migrate job, with the same preconditions and estimate.
- **Multi-host patch modal** (`/patch/{set}`): if the self node is in the
  batch, its apply is enqueued through the migrate path, last. The migrate
  job waits for the other applies through the drain. Its target must not be
  a node in the same batch that is still queued. If every other node is in
  the batch, the migration goes to the node whose apply finished first.
- **Job modal across the restart:** the log poll (`/jobs/{id}/log` every
  2 s) now keeps retrying on network errors instead of stopping. It shows
  "labrat is moving to node2. This page reconnects by itself", and resumes
  once labrat answers. Sessions live in SQLite and move with the CT, so the
  owner stays logged in.
- **Dashboard / tree:** while moving, the top bar shows "moving to node2".

## Risks

- **The PVE API endpoint.** If `LABRAT_PVE_URL` points at node1 and node1's
  pve-manager upgrades, API calls during the apply can fail for a moment.
  The apply itself runs over SSH, so only `WaitTask` and sync are affected,
  and they retry. The modal warns, and the README recommends pointing
  labrat at a node other than the one it patches, or at a VIP.
- **The SSH known_hosts and node addresses** move with the CT. No change is
  needed.
- **The apply on node1 restarts guests on node1.** That is the owner's
  business, as today. labrat is no longer one of those guests.
- **Two labrat instances** (the dev container plus prod): each has its own
  self. Only the instance that runs in CT 129 moves CT 129.

## Testing

- **Unit:**
  - the precondition parser over sample CT configs (bind mount, `shared=1`,
    dev, raw lxc, storages);
  - target choice;
  - the downtime estimate;
  - `FailStaleJobs` skipping `migrating` and `held`;
  - `ResumeMigrations` against a fake PVE (task OK, task failed, no UPID,
    stale, still on source), with the held apply released or failed;
  - drain refusing enqueues;
  - the node guard on the self node.
- **Fake PVE:** extend the test client with `Migrate`, `ReplicationJobs`,
  `ScheduleReplicationNow`, `LXCConfig` and `Permissions`.
- **Manual, before release:**
  1. On a throwaway CT, verify what PVE does when a restart migration fails
     after shutdown (the open question above).
  2. Run the dev container on a test CT end to end: move, resume, held
     apply runs.
  3. Only then on prod: move CT 129 node1 → node2 standalone, then apply to
     node1.

## Build order

1. PVE client calls: LXC config, migrate, replication list/schedule_now,
   permissions, node network/storage.
2. Store: the `held` and `migrating` statuses, `FailStaleJobs`, a
   transaction that creates the migrate + held pair.
3. Runner: `migrate` kind, drain and moving mode, `ResumeMigrations`, the
   `IsSelfNode` guard.
4. Web: the node banner, the apply modal section, the settings action, the
   log poll retry, the multi-host ordering.
5. Optional replication setup.
