# Full-stack inventory, risk roll-up and container updates

Status: approved 2026-12-31; §1 exposure revised the same day from a 0–100
scale to expected exploitable vulnerabilities. §2 revised 2027-01-01 after
sampling the prod hosts (approved 2027-01-01). The owner's decisions on draft 1 are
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

Update risk keeps its 0–100 score and band (low < 25 ≤ medium < 55 ≤ high
< 80 ≤ critical) and its current formula; the critical band is new.

Exposure is **not** a 0–100 scale. Draft 2 used one (worst finding plus a
capped breadth bonus) and it saturated: every node and every host running a
few off-the-shelf images sat at 100, so the number could not rank them.
Exposure is instead an absolute quantity: **expected exploitable
vulnerabilities**, the number of findings we expect to see exploited, shown as
"≈23 likely exploitable". It is uncapped and it adds up, so a node with twice
the exploitable surface reads twice as high, however big the numbers get.

### Exposure at the leaf

A finding is one CVE in one package at one location: OS package, image
package, venv package or npm package. Its value is:

| Condition | Value |
|---|---|
| Listed in CISA KEV | 1.0 (it is being exploited) |
| Otherwise | its EPSS: FIRST's probability of exploitation in the next 30 days |

FIRST never publishes an EPSS of exactly 0, so 0 means "not known" and adds
nothing. Coverage on the lab is about 99% of OS and image findings. CVSS does
not enter the value; it stays on every finding for display and sorting.

A finding with no fix available keeps its value: it still carries risk. It is
counted separately as "unfixed" so it is not reported as patchable. A finding
is "actionable" (counted, not weighted) when it is KEV or its EPSS is ≥ 0.1.

### Roll-up

Every level is a **sum** of its children, with multipliers for context.
Counts (fixable, unfixed, KEV, actionable, by source) are summed too, so the
UI can show where the exposure comes from.

| Level | Value | Context |
|---|---|---|
| Env / image | Σ its findings | — |
| Container | its image's value | **× 1.5 escape-prone**: privileged, `pid` = host, Docker socket mounted, or `CAP_SYS_ADMIN` (`network` = host no longer counts: see `exposure-actionability.md`). **× 0.5 stopped.** Both can apply (× 0.75). |
| Host | OS + Σ containers + software | **+1.0 per running unowned executable, +0.25 per other unowned executable**, at most +5 in all. |
| Node | its own host + Σ guests | **A privileged LXC counts × 1.5** toward its node: an escape from it is root on the node. |
| Datacenter | Σ nodes | — |

Each container counts on its own: two containers from the same image on one
host are two attack surfaces, so both count.

Bands, at every level:

| Band | Value |
|---|---|
| none | 0 |
| low | < 0.5 |
| medium | < 2 |
| high | < 5 |
| critical | ≥ 5, **or any KEV finding** |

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
exposure_value REAL    NOT NULL DEFAULT 0,  -- expected exploitable
exposure_band  TEXT    NOT NULL DEFAULT '',
exposure       TEXT    NOT NULL DEFAULT '{}'  -- JSON: counts and value by
                                              -- source {os,containers,software}
                                              -- x {fixable,unfixed,kev,
                                              -- actionable,expected}, plus
                                              -- escape-prone, unowned and
                                              -- running-unowned counts
```

(`exposure_score INTEGER`, from draft 2, is left in place and no longer
written.)

Host exposure is computed when a scan is stored, and again when a container
image finishes matching, because images match after the scan. It is
recomputed for every host at startup, so a formula change needs no rescan.
Node and datacenter values are computed when a page is rendered, from the
hosts' latest scans, and are not stored.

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
  (low, medium, high or critical) beside the existing state icon. The color
  is paired with a `title` and an `aria-label`, so meaning does not rely on
  color alone.
- **Datacenter → Summary:** an exposure card with the value ("≈N likely
  exploitable"), band and a by-source split (OS / containers / software),
  plus the five hosts that contribute most.
- **Datacenter → Vulnerabilities:** the existing roll-up adds container and
  software findings. It gains a Source column and source filter chips.
- **Node → Summary:** node exposure, with each guest's contribution (× 1.5
  for a privileged LXC) and a privileged LXC marker.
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
- Conda, Ruby gems, Cargo, Composer, project `node_modules` in homes and
  jars. See *Later*. (Go binaries and npm apps were added in revision 2.)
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

### Revision 2 (after sampling the prod cluster, 2027-01-01)

Before the build, a read-only copy of the discovery logic was run on every
reachable Linux guest and node of the prod cluster at node1 (3 nodes, the
LXCs and the VMs with a guest agent). What it found:

| Kind | Found | Notes |
|---|---|---|
| venvs | 2 real, 1 in a CI workspace | `/opt/keystone/venv` (42 pkgs); a runner's `_work/**/.venv` (66) |
| system pip | 0 | — |
| global npm | 0 | `/usr/share/node_modules` on two hosts is dpkg-owned |
| npm apps in `/opt`, `/srv` | 0 | one CI workspace `node_modules` (460 pkgs) in a home |
| Go binaries | 4 apps, 3 hosts | elastic-agent (570 MB, go1.24), nebula-sync, a custom tool and its `.bak` (go1.26) |
| local debs | 33, 4 hosts | 23 are bookworm leftovers on a host upgraded to trixie; the rest are vendor (Intel GPU, pihole) |
| unowned in `/opt` | 5 app dirs | curl-pipe installers, shell tools, a vendor agent |
| runtimes outside the package manager | uv pythons on 1 host | no nvm, `/usr/local/go`, JDK or pyenv |
| Composer, gems, Cargo, conda | 0 | — |

The first pass also counted thousands of fake packages inside Docker 29's
containerd image store, so the prune list was wrong. Revision 2 changes §2
as follows.

**Ignored hosts.** Everything installed on a host tagged `labrat-ignore` or
excluded in labrat is out of scope: no inventory stage runs there, and none
of its software, warnings or exposure reach the node, the datacenter or the
reviews.

**Pruned paths.** Add `/var/lib/containerd`, `/var/lib/rancher`,
`/var/lib/kubelet` and `/var/lib/incus`.

**Go binaries (now in scope).** Go is the largest blind spot the sample
found: vendor agents ship as static binaries, and their dependencies carry
CVEs that no distro scan sees.

- **Candidates:** every unowned executable (both sources) that is an ELF file,
  recognised by the first four bytes `\177ELF`, read with `head -c 4`.
  Nothing is executed.
- **Extraction:** `grep -a -E '^(path|mod|dep|=>)<TAB>'` (a literal tab) prints the module lines
  Go embeds as plain text, and `grep -a -o -m1 -E 'go1\.[0-9]+(\.[0-9]+)?'`
  gives the toolchain version. Both GNU grep and busybox (Alpine, checked on
  a real host) accept `-a`. A binary with no `path` line is not a Go binary,
  or was built without module info, and stays a plain unowned executable.
- **Section** `go_bins`: path, go version, main module, main version. Section
  `go_mods`: path, module, version (a `=>` line replaces the module before
  it). `(devel)` versions are kept in the inventory but not matched.
- **Matching:** `pkg:golang/<module>@<v>` for each module and
  `pkg:golang/stdlib@v<go version>` for the toolchain, in the same SBOM as
  PyPI and npm. The stdlib version comes from a heuristic, so it is checked
  against `go version -m` on a real binary (at build time, on the dev
  machine) before the code is merged.
- **Bounds:** files over 1 GB are skipped with `@@ERR`. Go extraction gets 30 s
  of the 90 s stage budget; whatever is left unread is reported with
  `@@TRUNC go_bins`.
- **`/opt` depth** goes from 3 to 6, because vendor agents nest their
  components (`/opt/Elastic/Agent/data/elastic-agent-*/components/`).

**Grouping unowned executables.** Deeper `/opt` search would flood the
warnings, so unowned files under one `/opt/<name>` directory become a
**single warning** ("12 unexpected executables in /opt/Elastic, 1 running").
Acknowledging the group stores every file's hash, and a change to any of
them raises the group again. Files elsewhere stay one warning each. A
running file still makes its group a high warning.

**Hashing large files.** sha256 is still computed only under 256 MB. Above
that, the acknowledgement key is `size:mtime`, so a changed 570 MB agent
still raises the warning again.

**npm apps (widened).** In addition to global prefixes, the collector looks
for `package-lock.json`, `npm-shrinkwrap.json`, `yarn.lock` and
`pnpm-lock.yaml` at depth 1–4 under `/opt`, `/srv`, `/usr/local/lib` and
`/var/www`, skipping any inside `node_modules`.

- A lockfile whose directory the package manager owns is skipped.
- The collector sends lockfiles back raw between `@@FILE <path> <bytes>` and
  `@@END` lines, at most 4 MB each and 16 MB in total, and Go parses them
  (npm lockfile v1–v3, yarn v1 and berry, pnpm). A lockfile over the limit
  falls back to reading the `package.json` files one level under its
  `node_modules`.
- The prefix in `npm_pkgs` is the lockfile's directory; the UI shows these as
  "npm app" beside "npm global".

**Build workspaces.** A venv whose path contains a directory that also holds
`.git`, or sits under a CI runner's `_work`, gets `env_kind` `workspace`. It
is inventoried and its CVEs count toward exposure like any venv, because
code in a workspace does run, but it is labeled "build workspace" in the UI
so it is not mistaken for a deployed app. `node_modules` in home directories
stays pruned.

**Local packages: obsolete versus vendor.** `local_pkgs` gains a fourth
field, `origin`:

- **obsolete:** the package's maintainer (`dpkg-query -W -f '${Maintainer}'`,
  `rpm -q --qf '%{VENDOR}'`, apk `m:` in the installed database) belongs to
  the distribution or Proxmox (`@debian.org`, `@lists.debian.org`,
  `@ubuntu.com`, `@canonical.com`, `@proxmox.com`, `@alpinelinux.org`,
  Red Hat, Oracle, Rocky). These are leftovers of a release upgrade. The
  warning says "left from an older release, remove" and names the packages.
- **vendor:** anything else. This keeps the "No update source" warning.

The UI lists the two separately. The review synthesis gets the obsolete
count as a cleanup item, not a risk item.

**Still out of scope, with the sample as the reason:**

- Runtimes installed outside the package manager (nvm, `/usr/local/go`, JDK
  tarballs, pyenv). None were found. uv's managed pythons are covered
  indirectly: a venv built on one records its version in `pyvenv.cfg`.
- Composer, Ruby gems, Cargo, conda: none found.
- Jars: only one non-distro jar was found, inside the elastic-agent tree.

These stay in *Later* and return if a later scan's unowned list shows them.

**Storage.** `software.kind` gains `go` (one row per module, `location` the
binary path, the main module flagged in `detail`). `env_kind` gains
`workspace` and `npm-app`. `detail` for `local-pkg` gains `origin`. Nothing
else changes.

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

There are two kinds of update:

- **Refresh:** pull the **same reference** (same tag) and recreate. This is
  what the first container-updates PR built. It only helps floating tags
  (`16-alpine`, `latest`); a version-pinned tag such as
  `server:2026.8.5` pulls the same image again.
- **Version bump** (revision 2, below): move the tag to a newer version by
  editing the file that sets it, then recreate. The first draft said labrat
  never edits compose files or `.env`; the owner reversed that on
  2026-12-31 after the authentik case: its image is pinned by
  `${AUTHENTIK_TAG:-2026.8.5}`, so a refresh never upgrades it.

### Version bumps (revision 2)

**Detecting newer tags.** For off-the-shelf images whose tag looks like a
version, labrat lists the repository's tags (`/v2/<repo>/tags/list`, paged
through `Link`, cached per repository for 24 hours) and keeps only tags with
the same shape:

- the same number of numeric parts (`2026.8.5` compares with `2026.11.1`,
  not `2026.11`);
- the same suffix (`-alpine` stays `-alpine`, `-distroless` stays
  `-distroless`);
- no pre-releases (`rc`, `beta`, `alpha`, `dev`, `nightly`).

Each candidate is sorted into one of three groups:

| Group | Rule | Example | Offered as |
|---|---|---|---|
| **Patch** | Same release line: every part but the last matches. | `2026.8.5` → `2026.8.7` | A bump. Allowed in bulk. |
| **Next release** | The next release line after the current one. | `2026.8.x` → `2026.11.1` (the newest patch of that line) | A bump for this container only, never in bulk, with a "read the release notes" confirmation. |
| **Major** | The first part changes, or the tag has a single part. | `postgres:16-alpine` → `17-alpine` | Information only: "major version available: manual". Never bumped by labrat, because data formats can change (postgres needs `pg_upgrade`). |

Two refinements, as built:

- **Calendar versions.** A three-part tag whose first part is a year
  (2000–2199) moves to a new year as a *next release*, not a major one:
  `2025.12.3` → `2026.2.1` is authentik's next line, not a breaking major.
- **Two-part tags** (`postgres:16.4`) have no next group: the line is the
  first part, so `16.4` → `16.6` is a patch and `16.x` → `17.x` is major.

A bump moves **at most one release line per job**. Projects such as
authentik require upgrades in order, so a container two lines behind is
offered the next line first. The container page shows the current tag, the
newest patch, the next release and any major version, with a link to the
image's release notes when it has an `org.opencontainers.image.source`
label that points to GitHub.

**Finding where the tag is set.** The compose file's `image:` line for the
service decides:

| `image:` value | labrat edits |
|---|---|
| A literal: `repo:2026.8.5` | That line in the compose file. |
| A variable that `.env` in the project directory sets: `${AUTHENTIK_TAG}` with `AUTHENTIK_TAG=2026.8.5` | That line in `.env`. |
| A variable with a default that `.env` does not set: `${AUTHENTIK_TAG:-2026.8.5}` | A new `AUTHENTIK_TAG=<new>` line appended to `.env`, which is the vendor's documented method. The compose default is left alone. |
| Anything else: a tag from the shell environment, an `--env-file` labrat cannot see, a nested or computed variable | Nothing. "Manual: the tag is set outside files labrat can edit." |

Every service whose image comes from the same literal or variable moves
together (authentik's `server` and `worker`), and the job includes all of
them even if only one was selected.

**Execution** (job kind `container-bump`, in the same runner as
`container-update`):

1. **Preflight:** as for a refresh, plus checks that the file to edit is a
   regular, writable file and that `docker compose config --images` now
   resolves to the current tag.
2. **Snapshot** the guest. It cannot be skipped for a next-release bump.
3. Back the file up beside itself as `<file>.labrat-<job id>`. Change only
   the tag token (or append the one `.env` line), keeping everything else
   byte for byte, and write the diff to the job log.
4. Run `docker compose config --images` again. If the affected services do
   not resolve to the new reference, restore the backup and fail, with
   nothing recreated.
5. `docker compose … pull S…` for the affected services. If the pull fails
   (a tag that was listed but has no image for this platform, a registry
   outage), restore the backup and fail with nothing recreated. Pulling as
   its own step, rather than `up --pull always`, is what makes that failure
   safe to undo.
6. `docker compose … up -d --no-deps S…`, then the same health wait
   (3 minutes, degraded on failure) and rescan as a refresh.

Only the changed tag line goes to the job log: `.env` files hold secrets, so
labrat reads them without logging and never prints the rest of the file.
When anything fails before the recreate, the files are left as they were
and there is nothing to roll back.

**Rollback:** `container-rollback` restores the backup file and runs
`up -d --no-deps` with the old image, which is still present because old
images are not pruned. For anything that migrates its database on start
(identity providers and stateful images, as listed under Update risk), the
button says that the guest snapshot is the safe rollback, and the
file-restore rollback needs a second confirmation.

**What labrat does not do:** download a vendor's new compose file or merge
other changes into it. A bump changes only the tag. If the vendor's compose
file changed in other ways, that is for the user to bring across; the
release-notes link is where to look.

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
| Version bump: patch | +20 |
| Version bump: next release | +40, never in bulk |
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
3. For each compose project, in one script run over the normal remote
   runner with a 30-minute limit. *As built this does not use the
   `detach.sh` wrapper:* recreating containers does not restart the guest's
   SSH daemon or network the way a package apply can, and `pull` and
   `up -d` are idempotent, so a dropped session is recovered by running the
   job again. The script:
   - record each service's current image ID;
   - `docker compose -p P --project-directory D -f F… pull --ignore-buildable S…`;
   - `docker compose -p P --project-directory D -f F… up -d --no-deps S…`.
4. **Health:** wait up to 3 minutes for each recreated container to be
   `running` and, if it has a healthcheck, `healthy`. If any is not, the job
   is **degraded**.
5. **Rollback:** job kind `container-rollback`, with `from_job` naming the
   container-update job. A *Roll back containers* button on that job's
   dialog (shown once it has finished and recorded an old image that differs
   from the new one, whether the job was ok or degraded) retags each recorded
   old image ID to its reference (`docker tag <old-id> <ref>`) and runs
   `up -d --no-deps` again. Old images are **not pruned**, so this works.
   The existing guest-snapshot rollback remains the heavier option. The API
   takes `{"from_job": N}` on `POST /api/v1/hosts/{id}/containers-rollback`.
6. A rescan runs afterwards, as after an apply.

labrat's own container is never updated by labrat: it is skipped because its
image matches labrat's build.

### Removing leftover containers

Added at the user's request, to clean up orphaned leftovers.

- **What counts as a leftover** (`OrphanReason`): compose files gone,
  stopped (`exited`), `created` but never started, or `dead`. These get a
  *leftover?* badge on the Containers tab. It is a hint, not a verdict:
  any container except labrat's own can be removed from its page.
- **Job kind `container-remove`:** takes container IDs from the latest scan.
  It snapshots the guest first (the "skip snapshot" box needs the same
  acknowledgement as an apply), then `docker rm -f` by ID, one at a time.
  **Volumes are kept** (no `-v`). With *also remove images*, each image is
  removed too when no other container uses it.
- **Guards:** labrat's own container is refused. A running container can
  only be removed on its own, and only after typing its name
  (`confirm_name`); bulk removal takes stopped containers only.
- **UI:** the Containers tab has a checkbox per leftover and *Remove
  selected*; the container page has a Remove card with the reason.
- A rescan runs afterwards.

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
  *Deferred:* not in the first container-updates PR; bulk updates run per
  host from the Containers tab.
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
  in `jobs.options` for rollback. A container-rollback job stores
  `{from_job}`.
- Exclusions are listed under Settings → Containers with an *Include*
  button, and toggled from the container page.
- Revision 2: containers gain `tag_patch`, `tag_next`, `tag_major` (the
  newest tag in each group, empty when none) and `tag_source` (`literal`,
  `env`, `default` or `manual`, with the file path). A registry tag cache
  table holds `(repo, tags JSON, fetched_at)`. A container-bump job stores
  `{file, backup, var, old_tag, new_tag, services}` for rollback.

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
- **§2 revision 2:** Go buildinfo parsing from canned `grep` output
  (`=>` replacement, `(devel)`, no module info); lockfile parsers for npm
  v1–v3, yarn v1 and berry, pnpm, with the size fallback; `/opt` grouping and
  group acknowledgement; `size:mtime` keys over 256 MB; origin
  classification by maintainer; a fixture-tree run that includes a
  containerd store and proves it is pruned.
- **§3:** classification table tests (pinned, local build, own namespace,
  renamed); update-risk tests (stateful `latest` excluded from bulk);
  script-generation tests in which names and paths are validated before they
  are spliced in; a fake-remote test of preflight, snapshot, pull and up,
  health degraded, then rollback; web tests for the button states and the
  patch-set checkbox.
- **§3 revision 2:** tag-shape and grouping tests (suffixes, pre-releases,
  calendar versions, single-part tags as major, one line at a time);
  tag-source tests for a literal, a `.env` variable, a compose default and a
  shell variable (manual); edit tests showing that only the tag token
  changes and that a failed `config --images` check restores the backup; a
  fake-remote test of bump, health and file-restore rollback.

## Later

- On Docker hosts, run `trivy rootfs` over `/` mounted read-only in the
  existing Trivy container, to add jars and project `node_modules`.
- Runtimes installed outside the package manager (nvm/fnm, `/usr/local/go`,
  JDK tarballs, pyenv), with an end-of-life warning; Composer, Ruby gems,
  Cargo and conda. None were found in the 2027-01-01 sample.
- Update actions for venvs and held packages.
- Pruning old images after an update has held for N days.
- Updating bare `docker run` containers.
- Windows installed-programs inventory.
