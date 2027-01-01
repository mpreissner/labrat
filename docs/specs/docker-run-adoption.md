# Adopting `docker run` containers into compose

Status: draft 2027-01-01, awaiting approval.

§3 of `inventory-risk-container-updates.md` updates only compose-managed
containers. A container started with a bare `docker run` shows "manual",
because labrat cannot recreate it with the same options. This feature closes
that gap. labrat reads the container's `docker inspect`, writes a compose
file that reproduces it, and then swaps the running container for a
compose-managed one. After that the container is compose-managed, and
refreshes, version bumps and rollback all apply to it unchanged.

Docker only. Podman comes after 0.1.0.

## What the prod cluster has (sampled 2027-01-01)

| Host | Bare containers | Verdict |
|---|---|---|
| VM 100 (Home Assistant OS) | 17 `hassio_*`, `app_*`, `homeassistant` | **Never adopt.** The HA Supervisor creates and updates them. It is an appliance, so the fix is to tag it `labrat-ignore` (it is not tagged today). |
| LXC 107 | `ost` (`openspeedtest/latest`, host network, one anonymous volume) | Candidate |
| VM 117 | `ad-zpa-sync` (`…:latest`, exited, port 8080→80) | Candidate; it must stay stopped |
| VM 124 | `k12zia` (`k12zia:m9`, built locally, port bound to one IP, named volume) | Candidate; custom image, so updates still will not apply |

Both candidate hosts run Docker 29.10 with Compose v5.8.

`ost`'s environment and labels are **identical to its image's**. Copying them
into compose would pin `NGINX_VERSION=1.26.2` and similar values over every
later update. The generator must therefore write only what differs from the
image.

## Ignored hosts

A host tagged `labrat-ignore` in Proxmox, or excluded in labrat, is out of
scope **with everything installed on it**: its containers, its off-manager
software (§2 of the inventory spec) and anything adoption would touch. labrat
does not scan it, so nothing from it reaches exposure, updates, adoption,
warnings or the reviews (`Host.InScope()` already gates scans and jobs).
This is the main way to keep appliances out, as the README already says.

## Eligibility

labrat offers **Convert to compose** when all of these hold:

- the host is in scope (see above);
- the container has no `com.docker.compose.project` label;
- it is not owned by an orchestrator: no label with the prefix `io.hass.`,
  `com.docker.swarm.`, `io.kubernetes.` or `io.portainer.stack`, and not
  labrat's own container. This is a backstop for an appliance that has not
  been tagged yet. It affects only adoption and updates; scanning and risk
  still count such containers;
- the host has `docker compose` v2 or later (checked at run time);
- the inspection maps with no **blocking field** (see below).

Custom images can be adopted. The preview says that adoption makes them
compose-managed, and that they stay "rebuild" (custom images are never
updated automatically).

## Generating the compose file

This runs in Go, on labrat. The job fetches the container's
`docker inspect` and its image's `docker image inspect` over the remote
session **at job time**. Neither is stored in the database, because the
environment can hold secrets.

**Rule: every field is mapped, ignored on purpose, or blocking.** The
generator walks `Config`, `HostConfig` and `NetworkSettings.Networks`. A field
that is neither at its Docker default nor in one of the two tables below
blocks adoption, and the UI names it ("labrat cannot reproduce
`HostConfig.Links`"). As a result a future Docker field can never be dropped
silently.

### Mapped

| Inspect | Compose | Notes |
|---|---|---|
| `Name` | `container_name` | Keeps the name that scripts and monitoring use |
| `Config.Image` | `image` | The reference as the user wrote it (not the image ID), so bumps can edit a literal tag |
| `Config.Env` | `environment` | **Only entries that are missing from the image's `Config.Env` or have a different value there.** Values go to `.env`, see Secrets. |
| `Config.Cmd`, `Config.Entrypoint` | `command`, `entrypoint` | Only when they differ from the image's |
| `Config.User`, `WorkingDir`, `StopSignal`, `Healthcheck` | same names | Only when they differ from the image's |
| `Config.Labels` | `labels` | Minus the image's labels |
| `Config.Hostname`, `Domainname` | `hostname`, `domainname` | Skipped when `Hostname` is the container ID's first 12 characters (Docker's default) |
| `Config.Tty`, `OpenStdin` | `tty`, `stdin_open` | |
| `HostConfig.RestartPolicy` | `restart` | `on-failure:N` included |
| `HostConfig.NetworkMode` | `network_mode` for `host`, `none` and `container:<name>`; otherwise `networks` | |
| `NetworkSettings.Networks` (user-defined) | `networks:` with top-level `external: true` | Aliases, plus `ipv4_address`/`ipv6_address` from `IPAMConfig` and `mac_address`, when set |
| `HostConfig.PortBindings` | `ports` | Long syntax, with `host_ip`, `published`, `target`, `protocol`. `PublishAllPorts` becomes `ports: ["<exposed>"]` for each exposed port. |
| `Mounts` type `bind` | `volumes` long syntax, `type: bind` | `read_only`, `bind.propagation`; `create_host_path: false` |
| `Mounts` type `volume` (named **and anonymous**) | `volumes` with `type: volume`, and top-level `external: true, name: <volume name>` | An anonymous volume is referred to by its hash name, so its data survives the swap |
| `Mounts` type `tmpfs`, `HostConfig.Tmpfs` | `tmpfs` | |
| `HostConfig.CapAdd`, `CapDrop`, `Privileged`, `SecurityOpt`, `ReadonlyRootfs`, `Init` | same names | |
| `HostConfig.Devices`, `DeviceCgroupRules`, `DeviceRequests` (GPUs) | `devices`, `device_cgroup_rules`, `deploy.resources.reservations.devices` | |
| `HostConfig.Dns`, `DnsSearch`, `DnsOptions`, `ExtraHosts` | `dns`, `dns_search`, `dns_opt`, `extra_hosts` | |
| `HostConfig.PidMode`, `IpcMode`, `UsernsMode`, `CgroupnsMode`, `GroupAdd` | `pid`, `ipc`, `userns_mode`, `cgroup`, `group_add` | |
| `HostConfig.Sysctls`, `Ulimits`, `ShmSize`, `OomScoreAdj` | same names | |
| `HostConfig.Memory`, `MemoryReservation`, `MemorySwap`, `NanoCpus`, `CpuShares`, `CpusetCpus`, `PidsLimit` | `mem_limit`, `mem_reservation`, `memswap_limit`, `cpus`, `cpu_shares`, `cpuset`, `pids_limit` | |
| `HostConfig.LogConfig` | `logging` | Only when it differs from the daemon's default (`docker info --format '{{.LoggingDriver}}'`) |
| `HostConfig.VolumesFrom` | `volumes_from: [container:<name>]` | |

### Ignored on purpose

Runtime state that compose recreates: `Id`, `Created`, `State`, `Image` (the
ID), `ResolvConfPath`, `HostnamePath`, `HostsPath`, `LogPath`,
`NetworkSettings` other than user-defined networks, the default bridge's IP,
`Config.ExposedPorts` (it comes from the image), `HostConfig.ContainerIDFile`,
`Platform`, `MountLabel`, `ProcessLabel`, `AppArmorProfile` when it is
`docker-default`, and `HostConfig.ConsoleSize`.

### Blocking

`HostConfig.Links` (legacy links), `HostConfig.Runtime` other than `runc`,
`HostConfig.Isolation`, `HostConfig.AutoRemove` (`--rm`: compose cannot
express it, and the container vanishes when stopped), `Config.OnBuild`, and
any unknown non-default field.

### Round-trip check

Before it touches anything, labrat runs `docker compose -f <file> config
--format json` on the host. It maps the result back to the same normalised
model it built from the inspection, and the two must be equal. This catches
interpolation surprises: a `$` in an environment value is written as `$$`,
and the check proves that it was.

## Secrets

- Environment values are written to `<dir>/.env` with mode 0600, owned by
  root. The compose file refers to them by `${VAR}` in `environment:`.
  Values never reach the job log, the database or the preview.
- The preview shows the compose file with each environment value replaced
  by `••••` and a count ("11 variables, values in .env").

## Where the files go

A Setting, **Adopted compose directory**, defaults to `/opt/compose`. Each
container gets `<dir>/<project>/compose.yaml` plus `.env`. The project name
is the container name, lowercased and reduced to `[a-z0-9_-]`. If the
directory exists and is not empty, the preflight fails.

## Execution (job kind `container-adopt`)

1. **Preflight:** eligibility; `docker compose version`; the target directory
   is free; the image is still present locally; the container's config hash
   (`.Created` + `.Config` digest) still matches what the preview showed.
2. **Snapshot** the guest. The Skip option exists, as for refresh.
3. Write `compose.yaml` and `.env`, then run the round-trip check. On a
   mismatch, delete the directory and fail with nothing changed.
4. **Park the old container:** remember its restart policy, then run
   `docker update --restart=no`, `docker stop`, and `docker rename <name>
   <name>-labrat-<job>`. The restart policy is turned off first, so that a
   daemon restart during the job cannot bring the old container back next to
   the new one.
5. `docker compose -p <project> up -d` (`create` instead, when the old
   container was not running).
6. **Verify:** the same 3-minute health wait as an update (running, and
   healthy when there is a healthcheck). Then inspect the new container,
   normalise it, and compare it with the old one's model. Differences in
   mapped fields fail the job.
7. **On success:** `docker rm <name>-labrat-<job>`, without `-v`, so that
   anonymous volumes stay attached to the new container by name. Rescan the
   host. The container is now compose-managed.
8. **On failure at step 5 or 6:** `docker compose -p <project> down`
   (without `-v`; the volumes are external anyway), rename the old
   container back, restore its restart policy and start it if it was
   running. Then move the generated directory to `<dir>/<project>.failed-<job>`
   for inspection.

Nothing is pulled: adoption recreates the container from the same local
image, so the image is unchanged and only the management changes.

## UI

- The container page for a bare container replaces "manual" with **Convert to
  compose** when the container is eligible. When it is not, the page gives
  the reason: "managed by Home Assistant Supervisor", or "cannot reproduce
  `HostConfig.Links`".
- **Preview page:** the generated compose file (values masked), the target
  path, a list of "ignored: runtime state" fields, and a note about the
  restart and the brief downtime. The confirm button posts with
  `hx-confirm`.
- Hosts with eligible bare containers get a Summary tab note: "2 containers
  can be brought under compose for updates".

## Storage

No new tables. Jobs use the existing `jobs` table with kind
`container-adopt`. The collector's container line gains
`{{index .Config.Labels "io.hass.type"}}`-style orchestrator detection as a
single `owner` field (`hass`, `swarm`, `k8s`, `portainer` or empty), which is
parsed into `containers.detail`.

## Tests

- Table tests for the mapper from canned inspect JSON: `ost` (host network,
  anonymous volume, environment identical to the image, so no
  `environment:`), `ad-zpa-sync` (exited, port), `k12zia` (IP-bound port,
  named volume), a GPU device request, a user network with a static IP, `$`
  in an environment value, and a blocking `Links`.
- A test that any unknown non-default field blocks, using a synthetic field.
- Round-trip tests: the generated YAML, read back through a `config --format
  json` fixture, equals the model.
- Script-generation tests showing that names and paths are validated before
  they are spliced in.
- A fake-remote test of the full job: park, up, health degraded, then
  rollback that restores the name, the restart policy and the running state.
- Exclusion tests: `io.hass.*` containers are never offered, and a host
  tagged `labrat-ignore` has no Convert button and no adoption job.

## Later

- Adopting several containers that share a user network into one project.
- Podman (`podman generate` / quadlets).
