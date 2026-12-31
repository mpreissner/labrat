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
   - runs a post-patch health scan that flags newly failed services;
   - lets you roll back to the snapshot in one click.

Supported platforms are Alpine, Debian/Ubuntu (Proxmox nodes included), RHEL/Rocky/Alma/Fedora and
Windows. Virtual appliances are kept out of scope: tag them `labrat-ignore` in Proxmox, or exclude
them in the UI.

The UI is server-rendered (htmx, no build step) and works on phones. Every action is also available
through a JSON API at `/api/v1/`, for scripts or a future mobile app.

## Quick start (Docker)

```sh
cp .env.example .env    # fill in the Proxmox URL and token
docker compose up -d --build
docker compose logs labrat | grep -E 'password|SSH public key'
```

Open `http://<host>:8080`. If you didn't set `LABRAT_ADMIN_PASSWORD`, labrat prints a generated
admin password in the log on first start. Change it under **Settings**.

### LXC or bare metal (systemd)

```sh
CGO_ENABLED=0 go build -trimpath -ldflags "-s -w -X main.version=$(git describe --tags --always)" -o labrat ./cmd/labrat
install -m 0755 labrat /usr/local/bin/labrat
useradd --system --home /var/lib/labrat --shell /usr/sbin/nologin labrat
install -d -m 0750 /etc/labrat && install -m 0640 -g labrat .env.example /etc/labrat/labrat.env   # then edit it
install -m 0644 deploy/labrat.service /etc/systemd/system/labrat.service
systemctl daemon-reload && systemctl enable --now labrat
```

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
| `LABRAT_SCAN_INTERVAL` | `6h` | How often each host is rescanned (checked hourly, so a restart only scans hosts that are due); `0` disables scheduled scans |
| `LABRAT_WORKERS` | `4` | Concurrent jobs |

Other settings live in the UI: the LLM provider, snapshots kept per guest, the API token and the password.

## Patching workflow

- **Scan** refreshes the package metadata on the host and re-evaluates it.
- **Apply** works like this:
  1. Takes a `labrat-YYYYMMDDHHMMSS` snapshot and keeps the newest *N* labrat snapshots (other
     snapshots are never touched).
  2. Upgrades the packages.
  3. Reboots according to the chosen policy (never, if required, or always).
  4. Rescans. If services that were healthy before have failed, the job ends **degraded** with a
     rollback hint.

  You can skip the snapshot only by ticking a second acknowledgement box.
- **Rollback** reverts to the newest labrat snapshot (or one you pick) and rescans.
- **Proxmox nodes** cannot be snapshotted, so labrat never reboots them. Patching a node requires
  typing its name. Migrate or stop guests yourself before kernel or QEMU updates.

## LLM review (optional)

The heuristic score always works offline. An LLM review adds a second opinion on whether the pending
updates could break what the host runs. Configure it under **Settings → LLM review**. Enable
*auto-review* to queue one after every scan that finds updates. Reviews run as their own jobs, one
at a time across all hosts, so a local model server gets one request at a time and scans never wait
on it. A review still waiting its turn is cancelled if another job (a scan or an apply) is started
on that host; the next scan queues a fresh one.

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

Each review sends the host name, OS, tags, pending package names and versions, and vulnerability IDs
to the provider. It sends no credentials or file contents.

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

## Security notes

- Single admin account. Passwords are stored with bcrypt, and failed logins are throttled per IP.
  Sessions are random tokens stored hashed, in HttpOnly, SameSite=Strict cookies.
- State-changing requests in the UI must come from the same origin. A strict CSP allows no inline
  script or style.
- The API token is stored hashed and shown only once.
- labrat's own outbound traffic goes to the Proxmox API, the nodes over SSH, OSV.dev, CISA (KEV),
  FIRST (EPSS), linux.oracle.com (OVAL, only when Oracle Linux hosts are scanned) and, if you configure it, your LLM provider. Guests themselves still reach their own
  package mirrors.

## Development

```sh
go test ./...
LABRAT_DATA=./data LABRAT_ADMIN_PASSWORD=devpassword go run ./cmd/labrat
```

See [docs/specs/labrat-v1.md](docs/specs/labrat-v1.md) for the design.
