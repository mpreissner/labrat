# labrat

Agentless patch, CVE and upgrade-risk management for a Proxmox VE lab.

labrat is one static Go binary with one SQLite file. Nothing runs on your guests: every host is reached
through Proxmox itself (the QEMU guest agent for VMs, `pct exec` for containers, SSH for the nodes).
For each in-scope host it:

1. **Inventories** installed packages and pending updates from the platform's own package manager
   (apk, apt, dnf/yum, Windows Update Agent), after refreshing repository metadata.
2. **Evaluates CVEs**. Where the CVEs come from depends on the platform:
   - Alpine, Debian, Ubuntu, Rocky and Alma: pending updates are matched against [OSV.dev](https://osv.dev)
     for that distro.
   - RHEL, Rocky, Alma, Oracle Linux and Fedora: the host's own `dnf updateinfo` security advisories.
   - Oracle Linux: also Oracle's [OVAL errata feed](https://linux.oracle.com/security/oval/) for its
     release. Every installed package is compared with the fixed versions in Oracle's advisories. labrat
     reports the CVEs the pending updates fix, and the "open" ones whose fix is published but can't yet be
     installed from the host's repositories. Oracle's CVSS v3 scores fill in what other sources lack.
     Oracle's ksplice and FIPS builds are matched only against hosts that run them. labrat downloads the
     feed (about 4 MB per release) at most every 12 hours and keeps it in memory.
   - Windows: the CVE IDs Microsoft publishes with each update.

   All of them are enriched with the CISA KEV catalog and FIRST EPSS scores.
3. **Scores upgrade risk** (0–100): the chance an update breaks something. The score follows the size of
   the version jump. Distribution stable and security updates (`~deb13u1`, `+deb12u6`, Ubuntu SRUs,
   `.el9_4` errata) count as low-risk "stable" changes even when the upstream number moves. Being a core
   package (kernel, libc, systemd, openssl, docker, PVE/QEMU and others) or used by a running process adds
   weight only on real upstream upgrades. Reboots and restarts are flagged as downtime but don't raise the
   score. Optionally, an LLM (Anthropic or any OpenAI-compatible local server) can review the plan and add
   its own opinion.
4. **Applies updates safely**:
   - takes a pre-patch Proxmox snapshot;
   - runs the upgrade;
   - optionally reboots;
   - runs a post-patch health scan that flags newly failed services. It first waits up to 2 minutes
     (5 on Windows) for services that are still starting. On Windows, services that stopped cleanly and
     trigger-start services, which Windows stops when idle, don't count as failed;
   - lets you roll back to the snapshot in one click.
5. **Checks Docker containers** on hosts where Docker runs: it lists the containers, flags images whose
   registry now has a newer build under the same tag, and reports the CVEs in each image (see
   [Containers](#containers)).

Supported platforms are Alpine, Debian/Ubuntu (Proxmox nodes included), RHEL/Rocky/Alma/Fedora and
Windows. Virtual appliances are kept out of scope: tag them `labrat-ignore` in Proxmox, or exclude
them in the UI.

The UI is server-rendered (htmx, no build step) and works on phones. Every action is also available
through a JSON API at `/api/v1/`, for scripts or a future mobile app.

## Install

Releases publish a multi-arch image (`linux/amd64`, `linux/arm64`) to
`ghcr.io/mpreissner/labrat`, tagged with the version (`0.1.0`), the minor line (`0.1`) and `latest`.
Static binaries for both architectures are attached to each
[GitHub release](https://github.com/mpreissner/labrat/releases).

The image runs as uid 65532 with a read-only root filesystem. Its only state is the `/data` volume:
the database, the SSH key and the trivy database.

### Docker or podman compose (Docker Engine, Docker Desktop)

```sh
curl -O https://raw.githubusercontent.com/mpreissner/labrat/main/deploy/compose.yaml
curl -o .env https://raw.githubusercontent.com/mpreissner/labrat/main/.env.example
$EDITOR .env            # the Proxmox URL and token
docker compose up -d
docker compose logs labrat | grep -E 'password|SSH public key'
```

### Podman quadlet (for example, in an LXC)

labrat runs well in a small unprivileged Debian 13 LXC with **nesting** enabled (Options → Features).
Run podman rootful inside it: the LXC is already the user-namespace boundary, and rootless podman
nested inside an unprivileged LXC runs out of subordinate ids.

```sh
apt install podman
install -d -m 0700 /etc/labrat
curl -o /etc/labrat/labrat.env https://raw.githubusercontent.com/mpreissner/labrat/main/.env.example
chmod 0600 /etc/labrat/labrat.env && $EDITOR /etc/labrat/labrat.env
curl -o /etc/containers/systemd/labrat.container \
  https://raw.githubusercontent.com/mpreissner/labrat/main/deploy/labrat.container
systemctl daemon-reload && systemctl start labrat
journalctl -u labrat | grep -E 'password|SSH public key'
```

The quadlet pins the `0.1` line and sets `AutoUpdate=registry`. Run `systemctl enable --now
podman-auto-update.timer` to pick up patch releases automatically.

### Volumes and ownership

A **named volume** needs no setup: Docker and podman copy the image's `/data`, owned by 65532, into a
new volume. For a **bind-mounted directory**, run `chown 65532:65532 <dir>` first. With **rootless
podman**, add `:U` to the volume (`-v ./data:/data:U`).

First start: open `http://<host>:8080`. If you didn't set `LABRAT_ADMIN_PASSWORD`, labrat prints a
generated admin password in the log. Change it under **Settings**.

### Bare metal (systemd)

```sh
curl -LO https://github.com/mpreissner/labrat/releases/latest/download/labrat-linux-amd64
install -m 0755 labrat-linux-amd64 /usr/local/bin/labrat
useradd --system --home /var/lib/labrat --shell /usr/sbin/nologin labrat
install -d -m 0750 /etc/labrat && install -m 0640 -g labrat .env.example /etc/labrat/labrat.env   # then edit it
install -m 0644 deploy/labrat.service /etc/systemd/system/labrat.service
systemctl daemon-reload && systemctl enable --now labrat
```

Container image matching needs [trivy](https://trivy.dev) on the `PATH` (or `LABRAT_TRIVY`); the image
includes it.

### From source

`docker compose up -d --build` builds the repository's `docker-compose.yml`, which is for development.

labrat has no TLS of its own. Put it behind a reverse proxy (Caddy, nginx, Traefik) that sets
`X-Forwarded-Proto: https`, so session cookies are marked `Secure`.

## Proxmox setup

### 1. API token

Create a role, a user and a privilege-separated token, then grant the role to the token.

Proxmox VE 9 and later split guest-agent access into `VM.GuestAgent.*` privileges:

```sh
pveum role add Labrat -privs "VM.Audit VM.GuestAgent.Audit VM.GuestAgent.Unrestricted VM.Snapshot VM.Snapshot.Rollback VM.PowerMgmt Sys.Audit"
```

On Proxmox VE 8, use `VM.Monitor` for the guest agent instead:

```sh
pveum role add Labrat -privs "VM.Audit VM.Monitor VM.Snapshot VM.Snapshot.Rollback VM.PowerMgmt Sys.Audit"
```

Then, for either version:

```sh
pveum user add labrat@pve --comment "labrat patch manager"
pveum user token add labrat@pve labrat --privsep 1     # prints the secret once
pveum acl modify / --users labrat@pve --roles Labrat
pveum acl modify / --tokens 'labrat@pve!labrat' --roles Labrat
```

A token created with `--privsep 1` only gets permissions that both it and its user hold, so the role
must be granted to both. Granting it to only one gives the token no permissions at all.

Set `LABRAT_PVE_TOKEN_ID=labrat@pve!labrat` and `LABRAT_PVE_TOKEN_SECRET=<secret>`.

If your cluster uses the default self-signed certificate, copy `/etc/pve/pve-root-ca.pem` into the data
directory and set `LABRAT_PVE_CA`. As a last resort, set `LABRAT_PVE_INSECURE=true` to skip
certificate verification.

Guest agent exec runs commands as root inside your VMs. Treat this token, and the labrat admin login,
as root-equivalent on every VM.

### 2. Guest agent (VMs)

Install and enable `qemu-guest-agent` in each Linux VM (on Windows, the VirtIO guest tools), then
enable *QEMU Guest Agent* in the VM's Options. A VM without a guest agent shows as **unsupported**.

### 3. SSH key (containers and nodes)

On first start labrat generates `id_ed25519` in its data directory and shows the public key under
**Settings**. Add it to `/root/.ssh/authorized_keys` on every node. Containers are reached by SSH to
their node followed by `pct exec`, and the nodes themselves are scanned over SSH.

The first connection to each node trusts and records its host key. You can instead pin known keys with
`LABRAT_SSH_KNOWN_HOSTS`. If you rebuild a node, use **Settings → Forget host key**.

## Configuration

| Variable | Default | Purpose |
|---|---|---|
| `LABRAT_LISTEN` | `:8080` | HTTP listen address |
| `LABRAT_DATA` | `./data` | Database, SSH key |
| `LABRAT_PVE_URL` | | e.g. `https://pve1.lan:8006` |
| `LABRAT_PVE_TOKEN_ID` / `LABRAT_PVE_TOKEN_SECRET` | | API token |
| `LABRAT_PVE_CA` / `LABRAT_PVE_INSECURE` | | TLS trust for the PVE API |
| `LABRAT_SSH_USER` | `root` | SSH user on nodes |
| `LABRAT_SSH_KEY` | `$LABRAT_DATA/id_ed25519` | Private key (generated if missing) |
| `LABRAT_SSH_KNOWN_HOSTS` | | Pinned host keys; otherwise trust on first use |
| `LABRAT_ADMIN_PASSWORD` | | Sets the admin password at startup |
| `LABRAT_LLM_API_KEY` | | Key for the Anthropic LLM provider |
| `LABRAT_TRIVY` | `trivy` | trivy binary used to match container image SBOMs (included in the Docker image) |
| `LABRAT_SCAN_INTERVAL` | `6h` | How often each host is rescanned (checked hourly, so a restart only scans hosts that are due); `0` disables scheduled scans |
| `LABRAT_WORKERS` | `4` | Concurrent jobs |

Other settings live in the UI: the LLM provider, container scanning, snapshots kept per guest, the API
token and the password.

## Patching workflow

- **Scan** refreshes the package metadata on the host and re-evaluates it.
- **Apply** works like this:
  1. Takes a `labrat-YYYYMMDDHHMMSS` snapshot and keeps the newest *N* labrat snapshots (other
     snapshots are never touched).
  2. Upgrades the packages. If the upgrade restarts the QEMU guest agent (for example when it
     includes `qemu-guest-agent` itself), labrat loses the command's output. It waits for the
     package manager to finish, then runs the upgrade again to complete and verify it.
  3. Reboots according to the chosen policy (never, if required, or always).
  4. Rescans. If services that were healthy before have failed, the job ends **degraded** with a
     rollback hint.

  You can skip the snapshot only by ticking a second acknowledgement box. The host page can apply
  **All**, **Security** or **Feature** updates (Alpine: All only).
- **Patch sets.** The dashboard's **Security**, **Feature** and **All** buttons open a preview of the
  packages each host would install, grouped by Proxmox node. Untick hosts, pick a reboot policy (it
  defaults to *if required* here), and labrat queues one apply job per host.
  - *Security*: updates from a security pocket or advisory, with a vendor severity, or fixing a known
    CVE.
  - *Feature*: every other upgrade or new dependency. Package removals happen only with *All*.
  - Only package names are passed, so the package manager still pulls in the dependencies it needs.
  - If a host was rescanned after you opened the preview, its apply is skipped as *scan changed*,
    because the list you reviewed may be out of date.
  - Hosts that are busy, unscanned, failed their last scan or are Proxmox nodes are listed as not
    eligible. A running LLM review is cancelled.
- **Per-node limit.** Applies and rollbacks on guests of the same Proxmox node run at most
  **Settings → Patching → Guests patched at once per node** at a time (default **1**). This holds for
  every apply, single-host ones included. Extra jobs wait in the queue without holding a worker, so
  scans keep running. A node apply waits until its guests are done, and blocks them while it runs.
- **Rollback** reverts to the newest labrat snapshot (or one you pick) and rescans.
- **Proxmox nodes** cannot be snapshotted, so labrat never reboots them. Patching a node requires
  typing its name. Migrate or stop guests yourself before kernel or QEMU updates.

## LLM review (optional)

The heuristic score always works offline. An LLM review adds a second opinion on whether the pending
updates could break what the host runs. Configure it under **Settings → LLM review**. Enable
*auto-review* to queue one after every scan that finds updates. Reviews run as their own jobs, one
at a time across all hosts, so a local model server gets one request at a time and scans never wait
on it. A review never blocks a host. If you start a scan, apply or rollback while a review is still
waiting its turn, labrat cancels the review. If the review is already running, labrat asks you to
confirm first, then cancels it and discards its result. Through the API, send `"cancel_review": true`.
Without it, the request gets 409 Conflict. The next scan queues a fresh review.

**Anthropic**: the provider is `anthropic` and the model defaults to `claude-opus-5-6`. labrat reads the
key from `LABRAT_LLM_API_KEY`, then `ANTHROPIC_API_KEY`, then the key saved in Settings. Server-side
model fallbacks are enabled, so a review still completes if the primary model is overloaded.

```sh
ant auth login   # or set ANTHROPIC_API_KEY, ant CLI: https://platform.claude.com/docs/en/cli-sdks-libraries/cli/quickstart
```

`ant auth login` is for trying prompts on your workstation. A server deployment of labrat needs an
API key in `LABRAT_LLM_API_KEY` or `ANTHROPIC_API_KEY`.

**Local or OpenAI-compatible** (Ollama, llama.cpp server, vLLM, LM Studio, OpenAI): set the provider to
`openai` and the base URL to the server's `/v1` root, for example `http://ollama.lan:11434/v1`. Then set the model name.
The API key is optional. labrat asks for JSON output and retries without `response_format` for servers
that don't support it. `<think>` blocks from reasoning models are ignored.

**Thinking** is off by default for OpenAI-compatible servers: labrat sends `reasoning_effort: "none"`.
Small local models such as qwen3 can think for many minutes on a batch of updates without producing an
answer. Choose *server default* or a level to turn thinking back on. A server that rejects the
parameter is retried without it.

Replies are streamed, so a long answer is not cut off as long as the model keeps producing output,
thinking included. A call fails after 3 minutes with no output, or after the **call timeout** in Settings
(15 minutes by default, for both providers). Each reply is capped at 16,000 tokens. In hybrid mode, a
batch that runs out of tokens is retried in smaller pieces.

### Review modes

**Hybrid** (the default) keeps model use low on fleets of similar hosts:

1. Updates are grouped into units (a source package, or a Windows KB) per distro. Each unit
   (`distro, unit, from, to, action`) is evaluated once for breakage risk, in batches of 20, and
   cached by model and prompt version. Another host with the same update reuses the cached result.
2. A short per-host summary is written from those results plus the host's tags, failed services
   and notable vulnerabilities.
3. **Rules shortcut** (on by default): if every unit is rated low, nothing is removed, no service
   has failed and the host is not tagged `prod`, the summary is written by a rule, with no model
   call.
4. A host whose scan has the same fingerprint (distro, updates, tags, failed services,
   vulnerabilities) as one reviewed in the last 30 days copies that review. Such a review shows
   "Copied from <host>". A review you start by hand is never copied.

The host page shows each update's cached rating in an *LLM* column. The API returns it as `llm_eval`.
**Settings → LLM review** shows how many evaluations are cached and can clear them. Evaluations
unused for 90 days are pruned. Changing the model starts a fresh cache.

**Per host** sends one prompt per host with everything in it, as earlier versions did.

Hybrid evaluation prompts carry no host name: they hold only the distro, package names and versions,
advisory IDs and CVE counts. Summary prompts add the host's tags, failed services and notable
vulnerabilities. Per-host prompts also include the host name. No credentials or file contents are
sent.

## Containers

Every scan of a Linux host looks for Docker. If its daemon answers, labrat records each container
(running or stopped) with its image, state and Compose project. Podman is detected but not yet supported.
Choose what happens next under **Settings → Containers**:

- **Newer image check** (both modes): labrat asks the image's registry for the digest its tag points to
  now and compares it with the digests of the image the container runs. The image is **current** or has a
  **newer image**. It is **pinned** when the container was started from a digest and **local** when the
  image was never pulled from a registry. It is **unknown** when the registry can't be reached or needs
  credentials. Docker Hub, GHCR, Quay, lscr.io and other registries that allow anonymous pulls work.
  Answers are cached for 6 hours.
- **CVE matching** (full mode, the default): the host builds a CycloneDX SBOM of each image with the
  trivy container (`mirror.gcr.io/aquasec/trivy:0.77.0` unless you set another image), which it pulls
  once. Only the SBOM, gzipped, comes back to labrat. labrat matches it with its own copy of trivy, so the
  vulnerability database lives in one place. Images are shared across hosts by image ID, so each image
  gets one SBOM. labrat builds at most 10 new SBOMs per host scan, and retries a failed one after a day.
  Images are re-matched at most hourly as the database updates. For images that bundle Java archives,
  the SBOM skips the jar files when trivy can't fetch its Java index, and the host page says so.

Container problems never fail a scan; they show as scan warnings. trivy's database (about 2 GB) downloads
to `$LABRAT_DATA/trivy` on first use. Building an SBOM needs the Docker socket on the host, which
`pct exec` and the guest agent run as root.

Updating containers is not supported yet.

## API

Generate a token under **Settings → API token**, then:

```sh
TOKEN=lr_...
curl -H "Authorization: Bearer $TOKEN" http://labrat:8080/api/v1/hosts
curl -H "Authorization: Bearer $TOKEN" http://labrat:8080/api/v1/hosts/qemu/101
curl -X POST -H "Authorization: Bearer $TOKEN" http://labrat:8080/api/v1/sync
curl -X POST -H "Authorization: Bearer $TOKEN" -d '{"refresh":true}' http://labrat:8080/api/v1/hosts/qemu/101/scan
curl -X POST -H "Authorization: Bearer $TOKEN" -d '{"reboot":"if-required"}' http://labrat:8080/api/v1/hosts/lxc/200/apply
curl -X POST -H "Authorization: Bearer $TOKEN" -d '{"confirm_name":"pve1"}' http://labrat:8080/api/v1/hosts/node/pve1/apply
curl -X POST -H "Authorization: Bearer $TOKEN" http://labrat:8080/api/v1/hosts/qemu/101/rollback
curl -H "Authorization: Bearer $TOKEN" "http://labrat:8080/api/v1/jobs?host=qemu/101&limit=10"
curl -H "Authorization: Bearer $TOKEN" http://labrat:8080/api/v1/jobs/42
```

Actions return `202 {"job_id": N}`. A host that already has a queued or running job returns `409`.
An apply that skips the snapshot needs both `"no_snapshot": true` and `"ack_no_snapshot": true`.
A host apply also takes `"set": "security"|"feature"|"all"` and, optionally, `"scan_id"`. If the host
was rescanned since that scan, the apply is refused with `409`.

Patch sets across hosts:

```sh
curl -H "Authorization: Bearer $TOKEN" http://labrat:8080/api/v1/patch/security
curl -X POST -H "Authorization: Bearer $TOKEN" \
  -d '{"hosts":["qemu/101","lxc/200"],"scans":{"qemu/101":812},"reboot":"if-required"}' \
  http://labrat:8080/api/v1/patch/security
```

The GET returns the plan: hosts by node with their packages, and the hosts that are not eligible.
The POST returns `202 {"queued":[{"host":…,"job_id":…}],"skipped":[{"id":…,"reason":…}]}`.
`scans` is optional: pass the plan's `scan_id` per host to skip hosts rescanned since.

## Security notes

- Single admin account. Passwords are stored with bcrypt, and failed logins are throttled per IP.
  Sessions are random tokens stored hashed, in HttpOnly, SameSite=Strict cookies.
- State-changing requests in the UI must come from the same origin. A strict CSP allows no inline
  script or style.
- The API token is stored hashed and shown only once.
- labrat's own outbound traffic goes to the Proxmox API, the nodes over SSH, OSV.dev, CISA (KEV),
  FIRST (EPSS), linux.oracle.com (OVAL, only when Oracle Linux hosts are scanned), container registries
  (manifest digests only, when Docker hosts are scanned), trivy's database on `mirror.gcr.io` (in full
  container mode) and, if you configure it, your LLM provider. Guests themselves still reach their own
  package mirrors, and Docker hosts pull the trivy image.

## Development

```sh
go test ./...
LABRAT_DATA=./data LABRAT_ADMIN_PASSWORD=devpassword go run ./cmd/labrat
```

See [docs/specs/labrat-v1.md](docs/specs/labrat-v1.md) for the design.

### Releasing

Merge `dev` into `main`, then tag the merge commit:

```sh
git tag -a v0.1.0 -m "labrat 0.1.0" && git push origin v0.1.0
```

The `Release` workflow runs the tests, pushes the multi-arch image to GHCR with provenance and an
SBOM, attaches the binaries and creates the GitHub release with generated notes. A tag with a suffix
(`v0.2.0-rc1`) is published as a pre-release and does not move `latest`.
