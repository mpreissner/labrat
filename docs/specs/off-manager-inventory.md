# Off-manager software inventory

Status: draft, awaiting approval.

## Goal

Today labrat sees only what the distro package manager can update. A host can
also run software that no `apt`/`dnf`/`apk` upgrade will ever touch:

- a `.deb`/`.rpm`/`.apk` installed from a file, or from a repository that has
  since been removed;
- Python virtualenvs (app venvs, pipx) and `pip install` into the system
  interpreter;
- global npm packages;
- binaries dropped into `/usr/local` or `/opt` by hand or by an installer
  script.

For every scanned Linux guest and node, labrat lists this software on the
host page, says where each item lives, and matches what it can against
vulnerability data. The aim is visibility: nothing in this phase updates
software.

## Non-goals (phase 1)

- Updating or removing any of this software. Venv and pip upgrades are a
  possible later phase.
- Windows. Almost everything on Windows sits outside Windows Update, so it
  needs its own design built on the registry Uninstall keys and winget.
- Conda environments, Ruby gems, Cargo, Composer, project `node_modules`
  trees, jars, and Go binaries. See *Phase 2* for how to reach the last three
  cheaply on Docker hosts.
- Container filesystems. Container scanning already covers them, and the
  collector prunes `/var/lib/docker` and `/var/lib/containers`.
- Folding these findings into the host risk score or the LLM review. This
  matches container phase 1. See the open questions.

## Design

### 1. Discovery (collector)

`scan.sh` gains an `inventory` stage after `services` and before
`containers`. It uses POSIX sh with coreutils, `find` and `awk` only. It
executes nothing it finds: it reads metadata files and never runs `pip`,
`python` or `npm`, so a broken or hostile venv cannot hang or subvert the
scan.

The stage is bounded:

- **Time:** `find` runs under `timeout 60` when `timeout` exists (BusyBox has
  it). On timeout the section ends with `@@ERR inventory search timed out`,
  and whatever was found is kept.
- **Filesystems:** `find -xdev` over `/`, then over each additional local
  mount whose type is ext4, xfs, btrfs or zfs (read from `/proc/mounts`).
  This skips NFS/CIFS, fuse (such as `/etc/pve`), tmpfs and proc.
- **Pruned paths:** `/proc /sys /dev /run /tmp /var/tmp /var/lib/docker
  /var/lib/containers /var/lib/lxc /var/lib/vz /snap /var/lib/snapd
  /var/cache /nix`, plus `*/node_modules/*` inside the venv search.
- **Size:** at most 5000 lines per section. Past that, the section ends with
  `@@TRUNC <n>`.

New sections:

| Section | Line format (tab-separated) | Source |
|---|---|---|
| `local_pkgs` | name, version, arch | Distro packages with no installable source. `apt`: packages `apt list --installed` tags `[installed,local]`. `dnf`: `dnf list --extras` (yum: `yum list extras`). `apk`: installed packages `apk version -v` reports as not in any repository (`?`). The `apk` query is to be confirmed on a real host before the code is written. |
| `held_pkgs` | name | `apt-mark showhold` and `dnf versionlock list`. These are in a repository but pinned, so upgrades skip them silently. This is cheap to collect and belongs under the same heading. |
| `py_envs` | env path, python version, kind | Each `pyvenv.cfg` found gives a venv (kind `venv`; a path under `*/pipx/venvs/` gives kind `pipx`). The system interpreters' site directories that the package manager does not own (`/usr/local/lib/python3*/{site,dist}-packages`) give kind `system-pip`. |
| `py_pkgs` | env path, name, version | One line for each `*.dist-info/METADATA` (or `*.egg-info/PKG-INFO`) in each env's `site-packages`, reading its `Name:` and `Version:` headers. |
| `npm_pkgs` | prefix, name, version | `*/lib/node_modules/*/package.json` and `*/lib/node_modules/@*/*/package.json` under `/usr/local`, `/usr`, `/opt/*` and each user's `~/.npm-global`. Only packages the package manager does not own (see below) are listed. |
| `unowned` | path, size, mtime | Regular executable files in `/usr/local/bin`, `/usr/local/sbin` and `/opt/*/bin` (depth 3 under `/opt`) that `dpkg -S`, `rpm -qf` or `apk info --who-owns` do not claim. Each file gets one line; labrat matches nothing against these. |

Ownership checks reuse the batched `xargs` form of the existing `inuse`
section. On `apt`, `/usr/lib/python3/dist-packages` is left out entirely,
because dpkg owns it by design.

`collect.Result` gains `Inventory`:

```go
type Inventory struct {
    LocalPkgs []Package          // reuses Package; Source = "local"
    Held      []string
    PyEnvs    []PyEnv            // Path, Python, Kind
    PyPkgs    []LangPkg          // Env, Name, Version
    NpmPkgs   []LangPkg          // Env = prefix
    Unowned   []File             // Path, Size, MTime
    Errors    []string           // @@ERR lines
    Truncated map[string]int     // section -> lines dropped
}
```

Older collectors have no `inventory` sections. Their output parses to a nil
`Inventory`, and the page shows "not collected" rather than "none found".

### 2. Matching in labrat

Matching reuses the Trivy matcher from container scanning, so this adds no
new network dependency and uses the same database, severities and table
layout:

1. For each scan, labrat builds a CycloneDX 1.5 SBOM in Go from `PyPkgs`
   (`pkg:pypi/<normalized-name>@<version>`) and `NpmPkgs`
   (`pkg:npm/<name>@<version>`, with the scope URL-encoded). Each component
   records its location in a `labrat:location` property.
2. `Matcher.Match` runs `trivy sbom` on it, as it does for images.
3. Findings are mapped back to `(location, name, version)` and stored.

Local distro packages are not matched again. The existing OSV path matches
only updates, so a package with no repository was never scored. Phase 1 adds
no scoring for them: an OSV lookup on a vendor `.deb` whose name collides
with a distro package would produce false positives. The host page lists
them as **No update source**, which is the actionable fact.

Matching runs after the scan is stored, in the same job, and is capped by
`sbomTimeout`. If Trivy is missing or fails, labrat sets
`software_match_error` on the scan. The inventory is still shown, with its
findings marked unknown.

### 3. Storage

```sql
CREATE TABLE IF NOT EXISTS software (
  scan_id INTEGER NOT NULL REFERENCES scans(id) ON DELETE CASCADE,
  kind TEXT NOT NULL,        -- local-pkg | held | pypi | npm | unowned
  location TEXT NOT NULL DEFAULT '',  -- venv path, npm prefix, file path
  env_kind TEXT NOT NULL DEFAULT '',  -- venv | pipx | system-pip
  name TEXT NOT NULL,
  version TEXT NOT NULL DEFAULT '',
  detail TEXT NOT NULL DEFAULT '',    -- arch, python version, size/mtime
  PRIMARY KEY (scan_id, kind, location, name)
);
CREATE TABLE IF NOT EXISTS software_vulns (
  scan_id INTEGER NOT NULL REFERENCES scans(id) ON DELETE CASCADE,
  location TEXT NOT NULL,
  pkg TEXT NOT NULL,
  pkg_type TEXT NOT NULL,    -- pypi | npm
  installed TEXT NOT NULL,
  vuln_id TEXT NOT NULL,
  fixed TEXT NOT NULL DEFAULT '',
  status TEXT NOT NULL DEFAULT '',
  severity TEXT NOT NULL DEFAULT '',
  cvss_score REAL NOT NULL DEFAULT 0,
  title TEXT NOT NULL DEFAULT '',
  PRIMARY KEY (scan_id, location, pkg, vuln_id)
);
```

The scans table gains `software_match_error TEXT NOT NULL DEFAULT ''` and
`inventory_collected INTEGER NOT NULL DEFAULT 0`. Rows belong to a scan and
go when the scan is pruned, as updates do.

### 4. UI

- **Host → new `Software` tab**, between Vulnerabilities and Containers. It
  is hidden when `inventory_collected` is 0 and the host is not Linux.
  - Summary line: "3 venvs · 212 Python packages · 4 npm · 2 with no update
    source · 1 held · 7 unowned binaries · 5 CVEs (2 fixable)".
  - **No update source** table: name, version, arch.
  - **Held** table: name. Each row links to the update if one is pending.
  - **Python environments**: one collapsible `<details>` per env with its
    path, kind and Python version, and a CVE count badge. Opening it shows
    the package table, with vulnerable rows first.
  - **npm global**: the same, grouped by prefix.
  - **Unowned binaries**: path, size and modified date.
  - **Vulnerabilities**: `imagevulnstable` reused, with an added Location
    column, capped at 200 rows plus a More count, as on the container page.
  - Collector truncation and `@@ERR` lines show as warnings at the top.
- **Datacenter → Vulnerabilities tab**: app-level CVEs roll up beside
  container CVEs in their own "Software" column. They do not count toward the
  host's OS risk.
- **Tree:** no change. Venvs are not tree nodes.

### 5. Settings

- **Software inventory:** on (default) or off. Off removes the stage from the
  script, so it costs nothing.
- **Extra search roots:** an optional list, empty by default, for venvs on
  data disks that live on other filesystem types. Each root is validated as
  an absolute path, with no `..` and no shell metacharacters, because roots
  are spliced into the script.

## Cost and safety

- The stage is read-only and never executes anything it found.
- The apt, dnf and apk queries used here do not take the package manager
  lock.
- A typical LXC takes about 1–3 s. A VM with a large `/home` should stay
  within the 60 s budget. Job logs record the stage's duration so it can be
  tuned.
- The output adds at most 5000 lines per section. At about 80 bytes a line,
  the worst case is about 2 MB, well under what the remote runner already
  handles for dpkg output.
- On PVE nodes, `/var/lib/vz` and `/var/lib/lxc` are pruned so labrat does not
  walk guest disks, and `-xdev` keeps `/etc/pve` out.

## Tests

- Parser tests for every new section, including `@@ERR`, `@@TRUNC`, scoped
  npm names, egg-info, and names with dots or underscores (PEP 503
  normalization).
- An SBOM builder test checks the purls and location properties against a
  golden file.
- A matcher mapping test feeds canned Trivy JSON and checks that findings
  land on the right `(location, pkg)`.
- A collector test runs `scan.sh` against a fixture directory tree with a
  fake venv, a fake dist-info and a fake global npm package. It is skipped
  when it cannot run under `sh`.
- Web tests: the Software tab renders, is hidden for old scans, and the
  vulnerability cap and the datacenter roll-up work.

## Phase 2 (not in this PR)

- **Docker hosts:** run `trivy rootfs` over `/` in the existing Trivy
  container, mounting `/` read-only and pruning the same paths. This adds Go
  binaries, jars and project `node_modules` at no collector cost. On hosts
  without Docker there is no equivalent unless a Trivy binary is pushed to
  them, which phase 1 avoids on purpose.
- Update actions for venvs (`pip install -U` inside the env, with a snapshot)
  and for held packages (unhold and upgrade).
- Windows installed-programs inventory.

## Open questions for the owner

1. **Risk score:** should fixable app CVEs raise the host risk and feed the
   LLM review? This spec keeps them separate, as container CVEs were in phase
   1.
2. **Home directories:** should the search include `/home` and `/root` by
   default? Users' venvs are "full visibility", but search time grows with
   them. This spec includes them.
3. **Unowned binaries:** is listing them useful, or is it noise? It is cheap
   to collect and simple to drop.
