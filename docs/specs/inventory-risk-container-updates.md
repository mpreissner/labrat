# Full-stack inventory, risk roll-up and container updates

Status: approved 2026-12-31. The owner's decisions on draft 1 are
folded in:

- Risk rolls up from the lowest level (package, venv, image) through
  container and host to node and datacenter. Software in a container or venv
  carries real risk, and virtualized software can escape its sandbox, so all
  of it counts in the risk reviews.
- Home directories and `/root` are searched.
- Unowned executables raise a warning. They may mean unwanted software or a
  compromise, and they are candidates for removal.
- Container updates are in scope. Off-the-shelf images are pulled and
  recreated in place. Custom images raise a "rebuild" warning.

It ships as three PRs, in this order. Each is usable alone:

| PR | Part | Depends on |
|---|---|---|
| A | §1 Risk model and roll-up (existing OS and container CVEs) | — |
| B | §2 Off-manager software inventory | A |
| C | §3 Container updates | A |

---

## §1 Risk model and roll-up

### Two measures, everywhere

labrat already tracks two different things. This spec names them and carries
both up every level:

- **Exposure:** how much exploitable vulnerability the thing carries now.
  Today it is the `vuln_fixable`, `vuln_kev` and `max_cvss` columns for OS
  packages only.
- **Update risk:** the chance that applying the pending updates breaks
  something. Today it is `risk_score` (heuristics, then the LLM review).

Both get a 0–100 score and a band (low < 25 ≤ medium < 55 ≤ high < 80 ≤
critical). Update risk keeps its current formula and the critical band is
new. Exposure is new.

### Exposure at the leaf

Each finding scores as follows. A finding is one CVE in one package at one
location: OS package, image package, venv package or npm package.

| Condition | Score |
|---|---|
| Listed in CISA KEV | 95 |
| CVSS ≥ 9.0 | 80 |
| CVSS ≥ 7.0, or EPSS ≥ 0.5 | 60 |
| CVSS ≥ 4.0 | 35 |
| Other or unknown | 10 |

A finding with no fix available keeps its score: it still carries risk. It is
counted separately as "unfixed" so it is not reported as patchable.

### Roll-up

Every level has the same shape: **score = max(child scores) + 3 for each
additional child scoring ≥ 60 (at most +15) + context modifiers**, capped at
100. Counts (fixable, unfixed, KEV, by source) are summed so the UI can show
where the exposure comes from.

| Level | Children | Context modifiers |
|---|---|---|
| Env / image | its findings | — |
| Container | its image | **+10 escape-prone**: privileged, `pid`/`network` = host, Docker socket mounted, or `CAP_SYS_ADMIN`. Running containers count in full; stopped ones at half score. |
| Host | OS findings, its containers, its envs | **+15 per unowned executable that is running** (at most +30). Any unowned executable sets the floor to at least medium. |
| Node | the node's own host score, and its guests | **+10 per privileged LXC whose score is ≥ 60**: an escape from a privileged LXC is root on the node. |
| Datacenter | nodes | — |

The collector gains the inputs for the escape-prone modifiers. It adds
`HostConfig.Privileged`, `HostConfig.PidMode`, `HostConfig.NetworkMode`,
`HostConfig.CapAdd` and whether any bind mount targets `docker.sock` to the
`docker inspect` format. On nodes, `unprivileged:` is read from each LXC's
PVE config (the PVE API already returns it).

The weights live in `internal/risk/exposure.go` as named constants, with
table tests. They are a starting point to tune.

### Storage

The scans table gains:

```sql
exposure_score INTEGER NOT NULL DEFAULT 0,
exposure_band  TEXT    NOT NULL DEFAULT '',
exposure       TEXT    NOT NULL DEFAULT '{}'  -- JSON: counts by source
                                              -- {os,containers,software}
                                              -- x {fixable,unfixed,kev},
                                              -- plus escape-prone, unowned
                                              -- and running-unowned counts
```

Host exposure is computed when a scan is stored, and again when a container
image finishes matching, because images match after the scan. Node and
datacenter values are computed when a page is rendered, from the hosts'
latest scans, and are not stored.

### Risk reviews

- **Heuristic review (`RulesReview`):** exposure becomes a reason. When host
  exposure is high or critical and the pending updates fix part of it, the
  review says so and names the sources. The verdict's "apply now" bias
  follows exposure that the updates *fix*, not exposure they leave behind.
- **LLM synthesis prompt (`BuildSynthesisPrompt`)** gains these sections,
  each capped to keep the prompt bounded:
  - Container findings: the 10 worst by exposure, with the container name,
    image, running or stopped, the escape-prone flags and whether a
    container update (§3) fixes them.
  - Software findings: the 10 worst, with their location (venv path or npm
    prefix).
  - Unowned executables: count, how many are running, and the first 10
    paths.
  - Host and node context: privileged LXC, and which guests on the node are
    escape-prone.

  The system prompt gets one added instruction: weigh exposure that the
  pending updates do not fix, and call out escape-prone findings.
  `PromptVersion` is bumped so stored reviews are recomputed.
- The review fingerprint includes the exposure JSON, so a new container CVE
  makes the old review stale.

### UI

- **Tree:** each host, node and the datacenter gets a small exposure dot
  (none, medium, high or critical) beside the existing state icon. The color
  is paired with a `title` and an `aria-label`, so meaning does not rely on
  color alone.
- **Datacenter → Summary:** an exposure card with the score, band and a
  by-source split (OS / containers / software), plus the five hosts that
  contribute most.
- **Datacenter → Vulnerabilities:** the existing roll-up adds container and
  software findings. It gains a Source column and source filter chips.
- **Node → Summary:** node exposure, with each guest's contribution and a
  privileged LXC marker.
- **Host → Summary:** exposure and update risk side by side, each with its
  reasons.

---

## §2 Off-manager software inventory

For every scanned Linux guest and node, labrat lists the software no
`apt`/`dnf`/`apk` upgrade will touch, matches what it can against
vulnerability data, and feeds the results into §1.

### Non-goals

- Updating or removing this software. labrat only recommends removal.
- Windows. Almost everything on Windows is outside Windows Update, so it
  needs its own design built on the registry Uninstall keys and winget.
- Conda, Ruby gems, Cargo, Composer, project `node_modules`, jars and Go
  binaries. See *Later*.
- Container filesystems. Image scanning covers them, and the collector
  prunes container storage.

### Discovery (collector)

`scan.sh` gains an `inventory` stage after `services`. It uses POSIX sh with
`find` and `awk` only, and **executes nothing it finds**: it reads metadata
files and never runs `pip`, `python` or `npm`.

Bounds:

- **Time:** the searches run under `timeout 90` when it exists. On timeout
  the stage adds `@@ERR inventory search timed out` and keeps what it found.
- **Filesystems:** `find -xdev` over `/`, plus any other local mount of type
  ext4, xfs, btrfs or zfs (from `/proc/mounts`). NFS/CIFS, fuse (such as
  `/etc/pve`), tmpfs and proc are skipped.
- **Pruned paths:** `/proc /sys /dev /run /var/lib/docker
  /var/lib/containers /var/lib/lxc /var/lib/vz /snap /var/lib/snapd
  /var/cache /nix`, and inside home directories `.cache`,
  `.local/share/Trash` and `node_modules`. `/home` and `/root` are searched.
- **Size:** at most 5000 lines per section. Past that, the stage adds
  `@@TRUNC <section> <n>`.

Sections:

| Section | Line format (tab-separated) | Source |
|---|---|---|
| `local_pkgs` | name, version, arch | Distro packages no configured repository provides. `apt`: packages `apt list --installed` tags `[installed,local]`. `dnf`: `dnf list --extras` (yum: `yum list extras`). `apk`: packages `apk version -v` marks `?`. Check `apk` on a real host before coding it. |
| `held_pkgs` | name | `apt-mark showhold`, and `dnf versionlock list` when the plugin is present. |
| `py_envs` | path, python version, kind | Each `pyvenv.cfg` found is a venv (kind `venv`, or `pipx` when under `*/pipx/venvs/`). The site directories under `/usr/local/lib/python3*` are kind `system-pip`. |
| `py_pkgs` | env path, name, version | The `Name:` and `Version:` headers of each `*.dist-info/METADATA` and `*.egg-info/PKG-INFO` in the env. |
| `npm_pkgs` | prefix, name, version | `lib/node_modules/{*,@*/*}/package.json` under `/usr/local`, `/usr`, `/opt/*` and each home's `.npm-global`, minus those the package manager owns. |
| `unowned` | path, size, mtime, sha256, running (0/1) | Described below. |

**Unowned executables** are regular files with an execute bit that the
package manager does not own (`dpkg -S`, `rpm -qf`, `apk info --who-owns`,
batched like the existing `inuse` stage). Two sources:

1. **On disk:** `/usr/local/bin`, `/usr/local/sbin`, `/opt` (depth 3), and
   `bin` and `.local/bin` in each home directory.
2. **Running:** every `/proc/*/exe` whose process shares labrat's mount
   namespace. This is checked by comparing `/proc/<pid>/ns/mnt`, so
   processes inside containers, which would be false positives, are left
   out. A running unowned binary anywhere is listed, including `/tmp`,
   `/dev/shm` and deleted files (`(deleted)`). These are the strongest
   signal of a compromise.

The collector skips files owned by a venv or npm prefix it already listed.
`sha256` is computed for files under 256 MB and left empty for larger ones.

### Matching

PyPI and npm packages are turned into a CycloneDX 1.5 SBOM built in Go:
purls `pkg:pypi/<PEP 503 name>@<v>` and `pkg:npm/<name>@<v>`, each with a
`labrat:location` property. The SBOM is matched with the existing Trivy
`Matcher`, so there is no new network dependency and severities and the
table layout stay the same. Findings go through §1 like any other.

Local distro packages are not matched by name: a vendor `.deb` that shares a
distro package's name would produce false positives. They are listed as **No
update source**, which becomes a host warning.

If Trivy is missing or fails, labrat sets `software_match_error` on the scan.
The inventory still shows, with its exposure marked unknown. An unknown
exposure is reported as such and never as zero.

### Unowned executables

- Each unowned executable is a **host warning**, worded "unexpected
  executable, review or remove". It appears in the host header, on the
  Summary tab and in the datacenter warnings list.
- A running one is a **high warning** and applies the §1 modifier.
- **Acknowledge:** the user can mark a file as expected. labrat stores
  `(host, path, sha256)` in a new `acknowledged_files` table. An
  acknowledged file drops out of warnings and exposure **until its hash
  changes**. A changed hash raises the warning again, with "changed since
  acknowledged".
- labrat never deletes files. The warning text suggests removal and shows the
  path.

### Storage

```sql
CREATE TABLE IF NOT EXISTS software (
  scan_id INTEGER NOT NULL REFERENCES scans(id) ON DELETE CASCADE,
  kind TEXT NOT NULL,        -- local-pkg | held | pypi | npm | unowned
  location TEXT NOT NULL DEFAULT '',  -- env path, npm prefix, file path
  env_kind TEXT NOT NULL DEFAULT '',  -- venv | pipx | system-pip
  name TEXT NOT NULL,
  version TEXT NOT NULL DEFAULT '',
  detail TEXT NOT NULL DEFAULT '{}',  -- JSON: arch, python, size, mtime, sha256, running
  PRIMARY KEY (scan_id, kind, location, name)
);
CREATE TABLE IF NOT EXISTS software_vulns (
  scan_id INTEGER NOT NULL REFERENCES scans(id) ON DELETE CASCADE,
  location TEXT NOT NULL, pkg TEXT NOT NULL, pkg_type TEXT NOT NULL,
  installed TEXT NOT NULL, vuln_id TEXT NOT NULL,
  fixed TEXT NOT NULL DEFAULT '', status TEXT NOT NULL DEFAULT '',
  severity TEXT NOT NULL DEFAULT '', cvss_score REAL NOT NULL DEFAULT 0,
  title TEXT NOT NULL DEFAULT '',
  PRIMARY KEY (scan_id, location, pkg, vuln_id)
);
CREATE TABLE IF NOT EXISTS acknowledged_files (
  host_id TEXT NOT NULL REFERENCES hosts(id) ON DELETE CASCADE,
  path TEXT NOT NULL, sha256 TEXT NOT NULL, note TEXT NOT NULL DEFAULT '',
  created_at INTEGER NOT NULL,
  PRIMARY KEY (host_id, path)
);
```

The scans table gains `inventory_collected INTEGER NOT NULL DEFAULT 0` and
`software_match_error TEXT NOT NULL DEFAULT ''`. A scan from an older
collector shows "not collected", not "none found".

### UI: Host → Software tab (between Vulnerabilities and Containers)

- **Summary line:** "3 venvs · 212 Python · 4 npm · 2 no update source · 1
  held · 3 unexpected executables (1 running) · 5 CVEs (2 fixable)".
- **Unexpected executables** (first, when there are any): path, size,
  modified date, running badge, and an Acknowledge button that posts with
  `hx-confirm`.
- **No update source:** name, version, arch.
- **Held:** name, with a link to its pending update if there is one.
- **Python environments and npm:** a `<details>` for each env or prefix with
  its path, kind and CVE badge. Inside, the packages, vulnerable ones first.
- **Vulnerabilities:** `imagevulnstable`, with a Location column, capped at
  200 rows plus a More count.
- Collector `@@ERR` and `@@TRUNC` lines show as warnings at the top.

### Settings

- **Software inventory:** on (default) or off. Off removes the stage from the
  script.
- **Extra search roots:** absolute paths, validated to contain no `..` and no
  shell metacharacters, because they are spliced into the script.

### Cost

- A typical LXC takes about 1–3 s. A VM with large home directories should
  stay within 90 s. The job log records the stage's duration.
- The output adds at most about 2 MB in the worst case.
- On PVE nodes, guest disks (`/var/lib/vz`, `/var/lib/lxc`) are pruned, and
  `-xdev` keeps `/etc/pve` out.

---

## §3 Container updates

Container scanning phase 2. It covers Docker only, as phase 1 did.

### Classification

Each container gets an update class, shown on the container page and the
host's Containers tab:

| Class | Rule | Action |
|---|---|---|
| **Off-the-shelf** | The image came from a registry (its `RepoDigests` has an entry for the same repo), is referenced by tag, not digest, and is not under one of the owner's **own namespaces** (a Setting, e.g. `ghcr.io/mpreissner/`). | Updatable in place when its status is `outdated`. |
| **Pinned** | Referenced by digest. | None. Shown as pinned. |
| **Custom** | Built locally (no `RepoDigests`; compose `build:` images land here), or under one of the owner's namespaces. | A **rebuild warning**, described below. Never auto-updated. |
| **Unknown** | The registry could not be reached, or the image was pulled under another name. | None. The reason is shown. |

**Rebuild warning (custom images).** labrat raises it when either is true:

- the image has fixable CVEs (from the SBOM match), giving "N fixable CVEs:
  rebuild to pick up dependency and base-image fixes"; or
- the image declares its base image in OCI labels
  (`org.opencontainers.image.base.name` and `.base.digest`) and the
  registry's digest for that base has moved, giving "base image
  `<name>` has been updated since this image was built".

Image age comes from `{{.Created}}`, which is added to the image inspect
format. It is shown on the page but does not raise a warning by itself.

### What "update" means

An update pulls the **same reference** (same tag) and recreates the
container. labrat never changes a tag (`postgres:16` is never moved to `17`).
A newer tag that exists is at most shown as information.

### Eligibility

An update runs only when all of these hold:

- the class is off-the-shelf and the status is `outdated`;
- the container is **compose-managed**: it has the
  `com.docker.compose.project`, `.service`, `.project.working_dir` and
  `.project.config_files` labels, and the config files still exist on the
  host (checked at run time);
- it does not carry the `labrat.update=false` label, and the user has not
  excluded it in labrat.

Containers started with a bare `docker run` are **not** recreated. labrat
cannot rebuild their options faithfully. They show "manual: recreate with
the same options after `docker pull <ref>`", and the update is left to the
user.

### Update risk

Each container update gets an update-risk score through the same
`Assessment` path, so it appears in the LLM review and in §1:

| Factor | Score |
|---|---|
| Base: digest moved under the same tag | 10 |
| The tag is floating (`latest`, `stable`, or a major-only tag like `16`) | +15 |
| Stateful image (postgres, mysql, mariadb, mongo, redis, valkey, elasticsearch, opensearch, influxdb, clickhouse, etcd, consul, vault, minio, rabbitmq, kafka, zookeeper) | +20 |
| Stateful image **and** the `latest` tag | +30 more, and the update is excluded from bulk actions |
| The host's reverse proxy or identity provider (image matches traefik, nginx-proxy-manager, caddy, authentik, keycloak, authelia) | +10, with the reason "other services depend on this" |
| Escape-prone (from §1) | a reason only, with no score |

The stateful and dependent lists are constants, matched on the repository
name.

### Execution

New job kind `container-update`. It takes a host and a list of container
IDs, or "all eligible".

1. **Preflight** over SSH: the containers and labels still match the
   database, the config files exist, and the compose CLI is present (`docker
   compose` or `docker-compose`).
2. **Snapshot** the guest, as a normal apply does. It uses the same per-node
   concurrency limit, so there is no update storm.
3. For each compose project, in one detached script (the `detach.sh`
   pattern, so a dropped SSH session does not kill it):
   - record each service's current image ID;
   - `docker compose -p P --project-directory D -f F… pull --ignore-buildable S…`;
   - `docker compose -p P --project-directory D -f F… up -d --no-deps S…`.
4. **Health:** wait up to 3 minutes for each recreated container to be
   `running` and, if it has a healthcheck, `healthy`. If any is not, the job
   is **degraded**.
5. **Rollback (degraded):** a *Roll back containers* action retags each
   recorded old image ID to its reference (`docker tag <old-id> <ref>`) and
   runs `up -d --no-deps` again. Old images are **not pruned**, so this
   works. The existing guest-snapshot rollback remains the heavier option.
6. A rescan runs afterwards, as after an apply.

labrat's own container is never updated by labrat: it is skipped because its
image matches labrat's build.

### UI

- **Container page:** the class, the status, and an **Update** button (with
  `hx-confirm` showing the update risk and the stateful warning) or the
  reason it is not updatable. A custom image shows the rebuild warning.
- **Host → Containers tab:** a class column and **Update eligible
  containers**, which skips containers excluded from bulk actions. Those are
  listed with their reason.
- **Patch sets (datacenter and node Security/All):** an **Include container
  updates** checkbox, off by default. Container updates then run as
  separate jobs after the host's package apply, in the same snapshot window.
- **Settings:** the own-namespaces list, and a per-container exclude list
  that a toggle on the container page also sets.

### Storage

- The containers table gains `update_class`, `compose_dir`,
  `compose_files` (JSON) and the escape-prone flags.
- The container_images table gains `created`, `base_name` and
  `base_digest`.
- New `container_exclusions (host_id, container_name)`. It is keyed by name
  because IDs change on recreate.
- A container-update job stores `{containers:[{id,name,old_image,new_image}]}`
  in `jobs.options` for rollback.

---

## Tests

- **§1:** exposure table tests for every modifier and level; a test that
  roll-up caps at 100; review fingerprint tests showing that a container CVE
  makes a review stale; synthesis prompt golden tests with container and
  software sections.
- **§2:** parser tests for each section, `@@ERR`, `@@TRUNC`, scoped npm,
  egg-info and PEP 503 names; a golden test for the SBOM builder; a
  finding-mapping test with canned Trivy JSON; a `scan.sh` run over a fixture
  tree (fake venv, npm prefix, unowned binary); acknowledgement tests (hidden
  while the hash is unchanged, shown again when it changes).
- **§3:** classification table tests (pinned, local build, own namespace,
  renamed); update-risk tests (stateful `latest` excluded from bulk);
  script-generation tests in which names and paths are validated before they
  are spliced in; a fake-remote test of preflight, snapshot, pull and up,
  health degraded, then rollback; web tests for the button states and the
  patch-set checkbox.

## Later

- On Docker hosts, run `trivy rootfs` over `/` mounted read-only in the
  existing Trivy container, to add Go binaries, jars and project
  `node_modules`.
- Update actions for venvs and held packages.
- Pruning old images after an update has held for N days.
- Updating bare `docker run` containers.
- Windows installed-programs inventory.
