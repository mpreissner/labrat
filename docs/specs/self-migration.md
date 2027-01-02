# Self-migration: move labrat off a node before patching it

Status: **approved 2027-01-02**, revision 2 with the owner's clarifications.
Target: 0.3.0.

## Why

labrat runs as a podman container in CT 129, and CT 129 sits on node1. If
labrat patches node1, it patches the node it runs on. Upgrades of
`pve-container`, `lxc-pve` or the kernel can stop guests, and that kills
labrat in the middle of its own apply. As things stand, the owner cannot use
labrat to update node1.

CT 129 is an LXC, so it cannot live-migrate. A **restart migration** works:
Proxmox stops the CT, moves it and starts it on the target. That costs
downtime. ZFS replication cuts the downtime, because only the changes made
since the last replication run have to move.

Owner's asks (2027-01-02):

1. **Move, then apply.** Trigger the migration; the update then runs by
   itself once labrat is back up.
2. **Understand PVE's event sequence.** The strategy has to match what PVE
   actually does (below).
3. **Detect the deployment.** Is labrat on this cluster at all? If it is,
   does it run in an LXC, a VM or directly on a node?
4. **Recommend an HA strategy for labrat in Settings.** That includes setting
   up ZFS replication for the owner.
5. **Least privilege.** If the PVE API supports an operation, labrat uses the
   API, with a scoped token. It uses SSH only for operations the API does
   not offer.

## PVE's restart-migration sequence

Source: `pve-container` `src/PVE/LXC/Migrate.pm` (HEAD, read 2027-01-02).
The phases run in this order: `prepare` → `phase1` → (`phase1_cleanup` on
error | `phase3`) → `final_cleanup`.

| # | Phase | What happens | CT state |
|---|---|---|---|
| 1 | prepare | Checks the lock and the mount points. **Stops the CT**: `vm_stop($vmid, 0, $timeout)`, where the timeout is the API's `timeout` and defaults to 180 s | running → **stopped** |
| 2 | phase1 | Sets `lock: migrate`. Re-checks mount points. **Final replication run** (`run_replication`): only the delta since the last replication snapshot | stopped |
| 3 | phase1 | **Full copy** (`storage_migrate`) of every local volume that is not replicated. Volumes on shared storage are skipped | stopped |
| 4 | phase1 | Transfers the replication state, **moves the config** to the target (`move_config_to_node`), and **flips the replication job** so it now runs target → source | stopped, now owned by the target |
| 5 | phase3 | Frees the source copies of the volumes that were copied in step 3 | stopped |
| 6 | final_cleanup | `pct unlock` then **`pct start`** on the target, over PVE's own SSH | **running on the target** |

The owner's understanding is right. The CT is stopped **before** the final
delta is sent, so the downtime is:

> shutdown (≤ timeout) + final delta (or full copy) + config move + start

That shapes labrat's strategy:

- **Replicate now, then migrate.** Just before the migrate call, labrat runs
  the replication job (`schedule_now`) while the CT is still up. That
  shrinks step 2's delta to the few seconds since, and most of the copying
  happens outside the downtime. Without replication, step 3 copies the whole
  disk with labrat down. The modal says so and offers to set up
  replication.
- **Fast graceful shutdown.** labrat has to stop well inside the migrate
  `timeout`. labrat passes `timeout=120`. On SIGTERM it stops taking work,
  closes the DB and exits, within 30 s.
- **Failure depends on *when* it fails.**
  - **Before step 4** (shutdown, replication or copy): `final_cleanup` runs
    `vm_start` on the **source** ("in restart mode, we start the container
    on the source node on migration error"). labrat comes back on node1,
    sees the failed task and fails both jobs. Nothing is lost except the
    downtime.
  - **After step 4** (the start on the target fails): *tested 2027-01-02.*
    The task ends with exit status `migration problems` (not `OK`), the CT
    now belongs to the target and stays **stopped**, and the replication job
    has already been flipped to target → source. PVE does not fall back to the source.
    labrat cannot help, because it is not running. Someone has to run
    `pct start 129` on the target, **unless the CT is under PVE HA**, whose
    manager restarts it. This is one reason the HA section below recommends
    HA.
  - **Shutdown itself fails** (timeout): *tested 2027-01-02 on CT 138.*
    `lxc-stop --nokill --timeout N` fails and the task ends `migration
    aborted: container did not stop`. PVE does **not** restart or kill the
    CT. It reads `running`, but systemd inside is in `stopping` and every
    service has already stopped, so labrat is dead. When the hung stop
    finishes, the CT powers off and stays off on the source. Recovery needs
    HA or a person (`pct stop 129 && pct start 129`). A `timeout=20` took
    47 s in total, so the wall clock is about `timeout` + 25 s.
    Consequences: the quadlet's stop timeout (podman `StopTimeout`, systemd
    `TimeoutStopSec`) must stay well under the migrate timeout, and the
    Resilience check flags a CT with units that have `TimeoutStopSec=infinity`
    only as a hint, since labrat cannot see inside its own CT's other units.

PVE's own refusals, so labrat can show them before queuing:

- a bind or device mount point (`mpN` with a host path, or `devN`) without
  `shared=1` ("cannot migrate local … mount point");
- local snapshots on storage other than `zfspool` or `btrfs`
  ("non-migratable snapshot exists");
- local storage of an unsupported type (anything other than dir, zfspool,
  lvmthin, lvm or btrfs);
- linked clones and aliased volumes;
- an existing lock on the CT.

PVE does not check raw `lxc.*` keys. labrat warns about them, because they
often point at host paths or devices that don't exist on the target.

## Deployment detection

Today `DetectSelf` matches labrat's hostname (a container's short ID) to a
container in some host's latest scan. That finds the host but never says
what kind of deployment it is. The new field is `Self.Deployment`:

| Value | Meaning | How labrat knows |
|---|---|---|
| `lxc` | in a container in an LXC guest | the matched host has `Kind == "lxc"` |
| `vm` | in a container in a QEMU guest | the matched host has `Kind == "qemu"` |
| `node` | in a container directly on a PVE node | the matched host has `Kind == "node"` |
| `off-cluster` | not on this cluster | the hostname is a container ID, **every** in-scope, reachable host has a scan with a container listing from the last 24 h, and none of them runs it |
| `unknown` | cannot tell yet | not in a container, some hosts unscanned or unreachable, or more than one match |

- The override (`self_override`) still wins, and its deployment is derived
  from the chosen host, or `off-cluster` if the owner picks "not on this
  cluster" (a new option in the select).
- `off-cluster` is reported only with the evidence behind it: "checked 14
  hosts; none runs container 3f9a…". The owner can overrule it.
- `Self.Node` is the PVE node under labrat, for the `lxc`, `vm` and `node`
  cases.

What each deployment means for node applies:

- `off-cluster`: every node is safe to patch. No move is needed.
- `lxc`: applying to `Self.Node` goes through move, then apply (this
  spec).
- `vm`: the same job, but a VM can **live-migrate** (`online=1`) at near
  zero downtime. Built as phase 2 of this spec. Until then, applying to
  `Self.Node` is refused with "labrat's VM is on node1: migrate it first",
  plus a Move button that does an online migration.
- `node`: applying to `Self.Node` is refused. labrat cannot move off its own
  node. Settings recommends moving labrat into a guest.
- `unknown`: node applies are allowed as today, with a warning: "labrat
  could not tell where it runs; if it runs on node1, this apply may stop
  it".

## Least privilege: API first, SSH only where the API has no call

Every cluster operation this spec adds uses the PVE API with labrat's token.
SSH, which is root on the node, stays for what the API cannot do: package
applies and scans inside nodes and LXCs, as today. If the token lacks a
privilege, labrat does **not** fall back to SSH. It shows the missing
privilege and the exact `pveum` command that grants it.

| Operation | API call | Privilege |
|---|---|---|
| Read CT config, storages, network | `GET /nodes/{n}/lxc/{vmid}/config`, `GET /nodes/{n}/storage`, `GET /nodes/{n}/network` | `VM.Audit`, `Datastore.Audit`, `Sys.Audit` |
| Check own privileges | `GET /access/permissions` | none beyond the token |
| Migrate | `POST /nodes/{n}/lxc/{vmid}/migrate` `target, restart=1, timeout=120` | `VM.Migrate` on `/vms/{vmid}`, and `Datastore.AllocateSpace` on target storages |
| List replication jobs and status | `GET /cluster/replication`, `GET /nodes/{n}/replication` | `VM.Audit` |
| Create replication job | `POST /cluster/replication` | `VM.Replicate` on `/vms/{vmid}` (source-verified) |
| Replicate now | `POST /nodes/{n}/replication/{id}/schedule_now` | `VM.Replicate` on `/vms/{vmid}` (source-verified) |
| Task status | `GET /nodes/{n}/tasks/{upid}/status` | the token's own task |
| HA status | `GET /cluster/ha/resources`, `GET /cluster/ha/status/current` | `Sys.Audit` on `/` (source-verified) |
| Reboot node | `POST /nodes/{n}/status` `command=reboot` | `Sys.PowerMgmt` on `/nodes/{n}` |
| Cluster quorum | `GET /cluster/status` | `Sys.Audit` |
| Add CT to HA | `POST /cluster/ha/resources` | `Sys.Console` on `/` (source-verified) |
| HA relocate | `POST /cluster/ha/resources/{sid}/relocate` `node` | `Sys.Console` on `/` (source-verified) |

All privileges above were read from `/usr/share/perl5/PVE/API2` on PVE
9.2.41 (2027-01-02): `VM.Migrate` on `/vms/{vmid}` for migrate,
`Sys.PowerMgmt` on `/nodes/{n}` for reboot, `Sys.Audit` on `/` for cluster
and HA status. `Sys.Console` on `/` is broad, so the HA actions are optional
and their buttons explain the privilege. labrat's
recommended role (`LabratOperator`) gains `VM.Migrate` and `VM.Replicate`.
The README and Settings show the exact `pveum role modify` line. A token
without them still works for everything else; only the move and replication
buttons explain what is missing.

## How it works

### The jobs

There is a new job kind, `migrate`, on labrat's own host (`lxc/129`):

```go
Migrate *MigrateOptions `json:"migrate,omitempty"`

type MigrateOptions struct {
	Source string `json:"source"`          // node the CT is on at enqueue
	Target string `json:"target"`          // node to move to
	Online bool   `json:"online,omitempty"` // phase 2: VM live migration
	UPID   string `json:"upid,omitempty"`  // the PVE migrate task, once started
	Then   int64  `json:"then,omitempty"`  // held apply job to release afterwards
}
```

"Apply to labrat's node" creates two jobs in one transaction:

1. the `migrate` job, status `queued`;
2. the node `apply` job, with every option frozen at enqueue (set, packages,
   scan ID, confirm name), `Options.After = <migrate id>`, and a new status,
   **`held`**.

The job list shows the second one as "held: waits for labrat to move to
node2". The migrate job's log ends with a link to the apply job.

### Run order

1. **Drain.** While a migrate job is queued or running, the runner is in
   *moving* mode:
   - new enqueues are refused with `ErrMoving` ("labrat is moving to node2;
     try again once it is back");
   - the scheduler skips its ticks;
   - queued jobs are cancelled ("cancelled: labrat is moving"), because the
     restart would fail them anyway;
   - the migrate job waits for running jobs to finish. After 30 min it fails
     with "other jobs did not finish".
2. **Preconditions** are re-checked (see below). A failure fails the job
   and fails the held apply with "labrat did not move: <reason>".
3. **Replicate now**, if a replication job exists from the source to the
   target: run `schedule_now`, then poll the node's replication status until
   `last_sync` moves past the call time. `schedule_now` only flags the job:
   pvescheduler picks it up on its next minute tick, so the first poll
   usually shows no `pid` and the old `last_sync` (seen 2027-01-02). Never
   treat "no pid" as done. The limit is 10 min; on timeout labrat moves on
   and logs it, because the migrate itself runs the job as its first step
   (the delta is then sent during downtime instead of before it).
4. **Record, then move.** Write the job as status `migrating`, with a start
   timestamp. Call migrate and store the UPID the moment it returns. Log
   "labrat stops now; this job resumes on node2". PVE then stops the CT and
   labrat gets SIGTERM.
5. **Shutdown.** Graceful shutdown leaves `migrating` jobs untouched and
   exits quickly (see the sequence section).

### Resume after restart

`FailStaleJobs` now leaves `migrating` and `held` jobs alone.

`Runner.ResumeMigrations(ctx)` runs after `LoadSelf` and before `Start`, in
a goroutine so the web server is up at once. For each `migrating` job:

1. **No UPID:** labrat died before PVE accepted the call. Fail the job with
   "migration did not start" and fail its held apply.
2. **Wait for the task:** `WaitTask(source, upid)`, at most 30 min. The task
   ends only after step 6 of the PVE sequence, so labrat may wait a few
   seconds after its own start. If the task failed, fail both jobs and log
   PVE's exit status. Before the config move, PVE has restarted labrat on
   the source, which is why labrat is able to report this.
3. **Check the location:** run `SyncInventory`, then confirm `Self.Node` is
   the target. If it is not, fail both jobs with "labrat is still on
   node1".
4. **Done:** log "labrat is back on node2 after 41 s", with the downtime
   measured from the migrate call to this process's start. Save it as
   `self_last_move`. Mark the job done.
5. **Release the held apply:** `held` becomes `queued`, and the apply is
   enqueued. The self-node guard passes because labrat is no longer on that
   node. The apply runs and streams its log like any node apply.

Then leave moving mode. A `migrating` job older than 2 h at startup fails
as stale; no resume is attempted.

### Self-node guard

- `IsSelfHost` still refuses rollback and reboot of CT 129 itself.
- New: `IsSelfNode(node)`. A node apply on labrat's node that does not come
  through a migrate job is refused, as the deployment table describes. This
  closes today's gap, where such an apply is simply allowed.

## Preconditions

These run in the modal (so refusals show before anything is queued) and
again at run time.

| Check | Refusal |
|---|---|
| Deployment is `lxc` (or `vm` in phase 2) | "labrat runs on node1 itself and cannot move" |
| Another online node exists | "no other online node" |
| Not HA-managed, **or** HA-managed and moved through HA (see HA) | — |
| No `mpN`/`devN` with a host path and no `shared=1` | "mp0 is a bind mount of /srv/x: mark it shared=1 if the path exists on every node" |
| No local snapshots unless the storage is zfspool or btrfs | "snapshot pre-upgrade is on local-lvm" |
| Local storages are of migratable types and exist on the target | "storage local-zfs is not on node3" |
| The target has the CT's bridges | "vmbr1 is not on node3" |
| The CT is not locked | "CT 129 is locked (backup)" |
| The token has `VM.Migrate` (and `Datastore.AllocateSpace` on the target storages) | "the token lacks VM.Migrate on /vms/129: run `pveum …`" |
| Raw `lxc.*` keys | warning only |
| `LABRAT_PVE_URL` is served by the node being patched | warning only (see Risks) |

### Choosing the target

The default target is a node that already holds a replica of the CT, newest
last sync first. Otherwise it is the online node with the most free memory.
The select lists every eligible node.

## Downtime estimate

Built from the sequence:

Measured 2027-01-02 (CT 138, 2 GiB rootfs, 642 MB used, migration network
10.100.254.0/24):

| Move | Task duration | Parts |
|---|---|---|
| Not replicated, 642 MB full send | 8 s | shutdown 1 s, copy 2 s, start 2 s |
| Replicated, 51.5 MB delta | 7 s | shutdown 1 s, delta 1 s, start 2 s |
| Prod CT 129, not replicated, 3.82 GB | 20–21 s | shutdown 1 s, rest is the copy |
| HA relocate (replicated) | 28 s until HA shows `started` | adds HA manager polling |

So the fixed cost is about 6 s plus labrat's own shutdown and start; the
variable cost is the bytes sent.

- **Replicated to the target:** "about 15–30 s": fixed cost plus labrat's
  start, plus the delta since the last sync at link speed.
- **Not replicated:** "labrat is down while 3.8 GiB copies, about 20 s". The
  size is the used size of the CT's local volumes (`zfs get used` is not
  available over the API, so use the volume `used` from
  `GET /nodes/{n}/storage/{s}/content`), divided by the datacenter
  `bwlimit.migration` from `GET /cluster/options` when set (300 MiB/s
  here), else 110 MB/s for a 1 Gbit/s guess.
- Note: the replication run inside a migration uses the replication job's
  own `rate` (none here), not the migration bwlimit.
- **Once measured:** "last move took 41 s" (`self_last_move`).

## HA strategy (Settings → labrat's host)

A new Settings section, **Resilience**, shows the detected deployment with
its evidence, then recommendations for that deployment. Each recommendation
has a status: done, missing or not possible. Where the API allows it, there
is a one-click action.

### For `lxc` (today's case)

1. **ZFS replication to at least one other node**, every 15 min.
   - Status: the replication jobs for the CT, last sync, duration, failures.
   - Action: **Set up replication to node2**. It calls
     `POST /cluster/replication` (`id={vmid}-{n}`, `target`,
     `schedule=*/15`), then runs it once with `schedule_now` and reports the
     first full sync.
   - Not possible when a CT volume is on non-ZFS local storage, or the
     target node lacks the same ZFS storage. The reason is shown.
2. **Point labrat at a PVE API address that survives any single node
   patch**: a second node or a VIP.
   - Status: whether `LABRAT_PVE_URL` resolves to `Self.Node` or to the node
     being patched.
   - Action: none. It is an env change, and the exact line is shown.
3. **PVE HA for the CT** (optional; recommended with 3 or more nodes):
   - With HA, a start that fails on the target after a migration is retried
     by the HA manager. A dead node also restarts labrat elsewhere from its
     last replica.
   - Status: quorum and node count, whether `ct:129` is an HA resource, and
     its group.
   - Action: **Add labrat to HA**, via `POST /cluster/ha/resources`
     `sid=ct:129, state=started`, once replication is in place. It is
     disabled with a reason on a 2-node cluster without a QDevice.
   - If HA manages the CT, the move goes through HA instead of a plain
     migrate: `POST /cluster/ha/resources/ct:129/relocate` with the target.
     HA's relocate is a restart migration, so the same sequence applies. The
     resume step then waits for the HA state to be `started` on the target
     instead of for a UPID. *Tested 2027-01-02:* the relocate call returns
     no UPID, only `{requested-node, sid}`. The HA manager then runs three
     separate tasks: `vzshutdown` on the source, an offline `vzmigrate`, and
     `vzstart` on the target. It settled in 28 s. labrat therefore stores no
     UPID for an HA move; `ResumeMigrations` polls
     `GET /cluster/ha/status/current` until `ct:129` is `started` on a node,
     and reads the `vzmigrate` task for the downtime log.
4. **Keep the moves cheap:** the "last move took 41 s" figure, and a
   reminder that replicate-now runs before each move.

### For `vm` (phase 2)

Replication as above, plus live migration. Whether PVE supports **live**
migration of a QEMU VM with replicated volumes on this PVE version must be
checked before phase 2 is built. HA as above.

### For `node`

A single recommendation: "labrat runs directly on node1 and cannot move
when node1 is patched. Run it in an LXC (see README) so labrat can move
itself." No action.

### For `off-cluster`

"labrat runs outside the cluster: every node can be patched without
stopping labrat." No action.

### For `unknown`

"labrat could not tell where it runs", the evidence behind that, and the
host select to set it by hand.

## UI summary

- **Node page** (labrat's node): a banner reads "labrat runs here (CT 129).
  Applying moves it to node2 first", with a **Move labrat…** button.
- **Apply modal** for that node: a "labrat moves first" section with the
  target, the estimate, the replication status and any refusals. The submit
  button reads "Move labrat and apply".
- **Settings → labrat's host:** the deployment, the Resilience
  recommendations, and **Move labrat to…**
- **Multi-host patch modal** (`/patch/{set}`): the self node's apply goes
  through the migrate path and runs last. The drain makes the migrate job
  wait for the other applies. The target is a node from the batch whose
  apply has already finished, or a node outside the batch.
- **Job modal across the restart:** the 2 s log poll retries on network
  errors, showing "labrat is moving to node2. This page reconnects by
  itself", and picks up once labrat answers. Sessions live in SQLite and
  move with the CT.

## Node reboot (added 2027-01-02)

The owner wants a **Reboot** button on a PVE node's Summary page, so the
reboot after an update can be triggered from labrat.

### The job

There is a new job kind, `reboot`, on a `node/*` host. It goes through the
API only: `POST /nodes/{node}/status` with `command=reboot`, which needs
`Sys.PowerMgmt` on `/nodes/{node}`. labrat's recommended role gains that
privilege. Without it the button is disabled, with the usual `pveum` hint.

The job's steps:

1. Re-check the preconditions (below).
2. Issue the reboot.
3. Wait for `GET /nodes` to show the node offline, then online. Going
   offline has a 5 min limit; the whole job has a 20 min limit.
4. Wait for SSH to answer.
5. Queue a scan of the node, which clears "reboot required".

The log streams each step: "node2 went offline 12:04:10", "back online
12:06:55 (2 min 45 s)", "scan queued". The job takes the node's slot
exclusively, as a node apply does. **Only one node reboot runs at a time
across the cluster**, and none starts while any node is offline.

### Preconditions and warnings (shown in the modal)

**Refused**

- **Reboot would cost quorum.** `GET /cluster/status`: the remaining
  votes would fall below quorum. On a 2-node cluster without a QDevice
  this is a warning instead, because the surviving node keeps its guests
  running but `/etc/pve` turns read-only until the node returns. The
  owner confirms it explicitly.
- **Another node is offline**, or another node reboot or node apply is
  running.
- **labrat's own node:**
  - `lxc` deployment: the button becomes **Move labrat and reboot**,
    which creates a migrate job plus a `held` reboot job, the same pattern
    as move-then-apply.
  - `node` deployment: refused ("labrat would stop and could not see the
    node come back").
  - `unknown`: a warning.

**Warned, with the owner confirming by typing the node name**

- **Running guests on the node**, each with what happens to it:
  - PVE's shutdown ordering stops it and `onboot` starts it again; or
  - it stays off after the reboot because `onboot=0`; or
  - it is HA-managed and follows the cluster's HA `shutdown_policy`.
  The modal suggests migrating guests first. Evacuating guests is not part
  of this spec: PVE's maintenance mode has no API call and would need SSH,
  so it would come up for a separate decision.
- **Reboot required?** The modal shows the last scan's flag and the
  reason (running kernel vs. installed kernel). Rebooting a node that
  doesn't need it is allowed, with a note.

### Chained after an apply

The node apply modal's reboot policy, fixed at "never" for nodes today,
gains `if-required` and `always` for nodes. When the apply finishes and
the policy calls for it, labrat queues the `reboot` job, with the same
preconditions checked at that moment. If they fail, the apply still
succeeds and the log says why the reboot did not run. The old line "reboot
node %s manually after migrating guests" becomes a Reboot link.

### UI

- **Node Summary:** a **Reboot** button, next to the apply actions, with a
  "reboot required" badge when the last scan says so.
- **Modal:** the guest table, the quorum line, any refusals, and the
  confirm field.

### Testing

- **Unit:**
  - quorum maths: 2 nodes, 2 nodes with a QDevice, 3 nodes, a node already
    offline;
  - guest outcomes (onboot, HA);
  - the wait loop against a fake PVE (offline then online, never offline,
    never back);
  - the chain after an apply;
  - the self-node cases.
- **Manual:** reboot a node that has no labrat on it, then node1 through
  "Move labrat and reboot".

## Out of scope

- **Moving labrat back afterwards.** It stays on the target; moving back is
  one click.

## Risks

- **The API endpoint.** If `LABRAT_PVE_URL` points at the node being
  patched and its pve-manager upgrades, API calls can fail briefly. The
  apply runs over SSH; `WaitTask` and sync retry. This is covered by
  Resilience item 2.
- **A start failure after the config move** leaves labrat stopped on the
  target (sequence step 6). Only HA or a person can recover from that. The
  migrate modal says so, and Resilience recommends HA.
- **Two labrat instances** (dev and prod): each detects its own self, so
  only the instance running in CT 129 moves CT 129.

## Testing

- **Unit:**
  - precondition checks over sample CT configs (bind mounts, `shared=1`,
    dev, raw lxc, snapshots per storage type, storage types);
  - deployment detection, all five values, including `off-cluster` needing
    fresh scans of every host;
  - target choice;
  - the estimate;
  - `FailStaleJobs` skipping `migrating` and `held`;
  - `ResumeMigrations` (task OK, failed before the move, failed after, no
    UPID, stale, still on the source) with the held apply released or
    failed;
  - the drain;
  - the self-node guard;
  - the privilege check and its `pveum` hint.
- **Fake PVE:** add migrate, the replication endpoints, LXC config, storage,
  network, permissions, and HA resources and status.
- **Manual, on a throwaway CT — done 2027-01-02 on CT 138 (since destroyed):**
  1. Privileges: read from the PVE 9.2.41 API source (see the API table).
     HA relocate: no UPID, three HA-driven tasks, 28 s.
  2. Shutdown timeout: migration aborted, CT left half shut down on the
     source, then off. No restart.
  3. Start failure on the target (a raw `lxc.hook.pre-start` that failed on
     node2 only): exit status `migration problems`, CT stopped on the
     target, replication job flipped.
  4. Timing: see Downtime estimate.
  5. Incidental: a migrate of an already stopped CT does an offline move
     and leaves it stopped, even with `restart=1`. If the CT is not running
     when the move starts, labrat is not running either, so this only
     matters for the fake PVE.
- **Then:** run the dev container on a test CT end to end (move, resume,
  held apply runs). Only after that on prod: move CT 129 node1 → node2 on
  its own, then apply to node1.

## Build order

1. PVE client: LXC config, migrate, the replication endpoints, permissions,
   node storage and network, HA resources and status.
2. Deployment detection (`Self.Deployment`, `Self.Node`, evidence) and the
   Settings Resilience section, read-only at first.
3. Replication setup action, then the HA add action.
4. Store: the `held` and `migrating` statuses, `FailStaleJobs`, the
   migrate + held pair.
5. Runner: the `migrate` kind, the drain, `ResumeMigrations`, the
   `IsSelfNode` guard.
6. Web: node banner, apply modal section, move action, log poll retry,
   multi-host ordering.
7. Node reboot: job, modal, chain after apply, move-then-reboot.
8. Phase 2: VM live migration.
