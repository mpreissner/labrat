# Read-only podman inventory and the self guard

Status: draft 2027-01-01, awaiting approval. Target: 0.1.1.

Prod labrat runs on LXC 129 (node1) as a rootful podman quadlet. labrat
scans and patches that LXC like any other host. Two gaps follow from that:

1. **labrat cannot see podman containers.** `scan.sh` prints
   `@@ERR podman is not supported yet`, so CT 129 shows no containers. Its
   own image's vulnerabilities go unreported, and so do those of any other
   podman host.
2. **labrat could break itself.** It treats its own host like every other
   host. Some job steps on that host stop labrat partway through, and one of
   them also destroys its history.

Part 1 adds podman to the inventory and vulnerability matching. It does not
update podman containers; that work comes later, and it will share
`container-update` with Docker. Part 2 makes labrat recognise its own host
and its own container, then refuses or limits the steps that would hurt it.

## What breaks today on labrat's own host

The owner's point holds: podman has no daemon. A running container lives
under conmon, so an apt upgrade of podman, conmon or crun leaves labrat
running on the old binaries until the container restarts. Package patching
of the host is safe in itself. These steps are not:

| Step | What happens on labrat's host |
|---|---|
| Reboot after apply (`always`, or `if-required` when the guest sets the flag) | `pct reboot` stops labrat. The job never records its result, and at startup it is marked interrupted. |
| needrestart during apply | `apply.sh` exports `NEEDRESTART_MODE=a`. `labrat.service`'s main process is conmon, so after a conmon or libc upgrade needrestart restarts the service, which kills the job. needrestart is not installed on CT 129 today; a later install would make this happen silently. |
| Proxmox rollback | It stops the CT and restores its disk. labrat's database sits in the podman volume inside that disk, so the rollback also winds the database back to the snapshot. Every job, scan and acknowledgement since then is lost, including the rollback job itself. |
| Container update, bump, remove or adopt on labrat's own container | It stops or replaces labrat partway through. podman auto-update (`AutoUpdate=registry`) already owns this container's updates. |

## Part 1: read-only podman inventory

### Collector

In `scan.sh`, the podman branch runs the same two commands as the Docker
branch with `podman` in place of `docker`. A sample on CT 129 (podman 5.4.2)
showed the Docker templates work unchanged, apart from three differences the
parser has to absorb:

| Field | Docker | podman |
|---|---|---|
| Name | `/name` | `name` (no slash) |
| Missing label | `<no value>` | empty |
| Image `Created` | RFC 3339 | `2027-01-01 18:35:51.345774319 +0000 UTC` |

- The section opens with `@@RUNTIME podman` (Docker prints `@@RUNTIME docker`).
  The parser stores it on the container and the image.
- A host with both runtimes reports both: two `containers` blocks, one per
  runtime. This is rare, but it must not lose either set.
- Rootful only. On a host that runs root's podman, `podman ps` as root sees
  root's containers. Rootless containers belong to other users; they are
  listed under Later.
- Quadlet containers carry `PODMAN_SYSTEMD_UNIT`. The collector records it
  (field 16) so the UI can show "managed by `labrat.service`". podman-compose
  sets the `com.docker.compose.*` labels, so project and service come through
  unchanged.

### SBOM

The Docker path runs trivy against `/var/run/docker.sock`. podman serves
the same Docker-compatible API on `/run/podman/podman.sock` through
`podman.socket`. The podman package ships that unit (Debian 13: installed,
disabled; sampled on CT 129). It is socket-activated: `podman.service`
starts only when a client connects and exits after a few idle seconds, so
enabling it leaves nothing running all the time. The podman SBOM script:

1. **Socket present** (`/run/podman/podman.sock` is a socket): uses it.
2. **Unit present but inactive:** runs `systemctl enable --now podman.socket`
   and prints `@@SECTION host_change` / `enabled podman.socket`. labrat logs
   this on the job and in the host's event history, once. This is the only
   host change an SBOM job makes, and the owner approved it.
3. Then runs the existing trivy command with the podman socket mounted as the
   Docker socket:
   `podman run --rm -v /run/podman/podman.sock:/var/run/docker.sock:ro <trivy> image --image-src docker …`.
   It keeps the Java-DB retry and `--skip-java-db-update` unchanged.
4. **No unit** (no systemd, as on OpenRC, or a podman build without it):
   falls back to an archive. It checks that `/var/tmp` has free space for
   the image size plus 10%. Then it runs
   `podman image save --format docker-archive`, runs trivy with
   `--network none -v $tmp:/in:ro … image --input /in/img.tar`, and deletes
   the temp dir through a trap.

The output format (`note`, `encoding`, `sbom`, `end`, plus the optional
`host_change`) is the same as today, so `ParseSBOMOutput` and everything
after it (trivy matching, risk roll-up) is unchanged.

### Updates stay off

- `Eligibility` returns `Manual: true, Reason: "podman: updates not supported yet"`
  for every podman container.
- `Enqueue` refuses every container job on a podman container with the same
  reason. This is a backstop; the UI does not offer one.
- The registry check for "outdated" still runs, so the container page shows
  when a newer image exists. For a container with
  `io.containers.autoupdate=registry`, the page says "podman auto-update
  handles this".

## Part 2: the self guard

### Finding itself

labrat has to work out which host it runs on. It needs no setting in the
usual case:

1. **In a container** (podman or Docker): the container's hostname is the
   first 12 characters of its own ID, unless `--hostname` overrode it. At
   startup labrat reads `os.Hostname()`. If the result is 12 lowercase hex
   characters, that becomes the self-ID candidate.
2. After every scan, the host whose inventory has a container whose ID
   starts with that candidate is **the self host**, and that container is
   **the self container**. It is kept in memory and in
   `settings.self_host` / `settings.self_container`, so a restart knows the
   answer before the first scan.
3. **Override:** a Setting, "labrat runs on", is a host picker with "detect"
   as the default. It covers bare metal (the release binary in an LXC), a
   custom `--hostname`, and a Docker host labrat doesn't scan.
4. Until a self host is known, the UI shows a notice on the Settings page:
   "labrat has not found its own host yet". Nothing is blocked.

A short ID can in theory collide with another container's ID. The match only
counts when the matching container's image has the
`org.opencontainers.image.title=labrat` label, or its repo ends in
`/labrat`. If two hosts still match, no self host is set, the notice says
why, and the override decides.

### What changes on the self host

| Action | On the self host |
|---|---|
| Scan, vulnerability matching, risk roll-up, reviews | Unchanged. |
| Package apply | Allowed. The snapshot is still taken. The reboot policy is forced to `never`; when a reboot was wanted, the job logs "reboot required: reboot labrat's host (CT 129) manually" and ends `ok`, the same way nodes work today. `apply.sh` gets `NEEDRESTART_SUSPEND=1`, which stops needrestart from restarting services, and the job logs which services needrestart would have restarted. |
| Reboot or power actions | Refused: "this would stop labrat". |
| Proxmox rollback | Refused: "rolling back labrat's host would also roll back labrat's own database; restore it from the Proxmox UI after stopping labrat". The rollback button is hidden and the hint that follows a failed apply leaves it out. |
| Container jobs on the self container | Refused: "labrat's own container; podman auto-update (or your compose) updates it". |
| Container jobs on other containers on the self host | Follow the normal rules. For podman they are refused by Part 1 anyway. |
| Patch sets and fleet runs that include the self host | The self host runs with the limits above. The preview marks it "labrat's host: no reboot, no rollback". |

The guard sits in `Runner.Enqueue` and in the apply step, not only in the
UI, so API and fleet calls obey it too.

## UI

- Host page of the self host: a badge reading "labrat runs here" with a
  tooltip listing the limits.
- Container page of the self container: a badge reading "labrat", the image's
  vulnerabilities as for any container, and no action buttons.
- Containers list: a runtime column (docker, podman).

## Storage

- `containers.runtime` and `images.runtime`: `TEXT NOT NULL DEFAULT 'docker'`.
- `containers.systemd_unit`: `TEXT NOT NULL DEFAULT ''`.
- Settings: `self_host` (host id or empty), `self_container` (container id
  or empty), `self_override` (host id, or empty to detect).

## Tests

- Parser: podman lines (no slash, empty labels, podman date format), the
  `@@RUNTIME` marker, and a host reporting both runtimes.
- SBOM script: the podman variant quotes the ID and trivy image, and picks
  the socket, then enable-and-use, then the archive fallback, in that order.
  The `host_change` line is recorded once. The fallback fails on low disk
  space and cleans up its temp dir. The output round-trips through
  `ParseSBOMOutput`.
- Eligibility and Enqueue refuse every podman container job.
- Self detection: a 12-hex hostname matches; a name that isn't hex doesn't;
  the label or repo check is required; a match on two hosts gives no self host;
  the override wins.
- Guard: on the self host, apply runs with the reboot policy forced to
  `never` and with `NEEDRESTART_SUSPEND=1`; rollback, power and self-container
  jobs are refused through both Enqueue and the fleet path; other hosts are
  unaffected.
- Startup recovery: a job that was interrupted on the self host before this
  change still recovers as today.

## Later

- podman container updates through `container-update`, `container-bump` and
  rollback (after 0.1.0, as planned). Adoption of bare `podman run`
  containers into quadlets.
- Rootless podman: enumerate users with lingering enabled and their
  containers.
- Guarding *other* labrat instances (a dev instance's host) as well as
  itself.
