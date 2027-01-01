# labrat v1 — design spec

Lightweight, agentless patch and vulnerability manager for a Proxmox VE homelab.

## Goals

- One static Go binary + one SQLite file. No agents on guests: every host is reached through Proxmox.
- For every in-scope guest and PVE node: refresh the platform's own package metadata, list
  installed vs. available versions, map available updates to CVEs, and score the risk that an
  update breaks what runs on the host.
- Apply updates safely: snapshot → patch → health check → one-click rollback.
- Server-rendered web UI (htmx) that works on a phone, plus a JSON API for a future mobile app.

## Non-goals (v1)

- Multi-user / RBAC (single local admin).
- NVD enrichment (OSV + CISA KEV + EPSS only).
- Non-Proxmox hypervisors.

## Access model

| Target | Transport |
|---|---|
| Proxmox inventory, snapshots, rollback | PVE API with an API token (`PVEAPIToken=` header) |
| QEMU guests (Linux + Windows) | PVE API `POST /nodes/{node}/qemu/{vmid}/agent/exec`, poll `exec-status` |
| LXC guests | SSH to owning PVE node, `pct exec <vmid> -- sh -c '<script>'` |
| PVE nodes themselves | SSH to node, run script directly |

Node addresses come from `/cluster/status`. SSH host keys: `LABRAT_SSH_KNOWN_HOSTS` if set,
otherwise trust-on-first-use pinned in the DB (key changes are refused).

### Proxmox token privileges

`VM.Audit`, `VM.Monitor` (guest agent), `VM.Snapshot`, `VM.Snapshot.Rollback`, `VM.PowerMgmt`
(for rollback restart), `Sys.Audit` on `/`.

## Platforms

| Platform | Detect | Refresh | Installed | Updates | Advisory CVEs |
|---|---|---|---|---|---|
| Alpine | `/etc/os-release` ID=alpine | `apk update` | `/lib/apk/db/installed` (P/V/o) | `apk version -l '<'` | OSV `Alpine:vX.Y` |
| Debian / Ubuntu / PVE | ID=debian/ubuntu | `apt-get update` | `dpkg-query` incl. source pkg | `apt-get -s dist-upgrade` | OSV `Debian:N`, `Ubuntu:X.Y[:LTS]` |
| RHEL / Rocky / Alma / Fedora | ID in rhel/rocky/almalinux/fedora/centos | `dnf makecache` | `rpm -qa` | `dnf check-update` | `dnf updateinfo list --with-cve` (+OSV for Rocky/Alma) |
| Windows | guest-agent `guest-get-osinfo` id=mswindows | WUA search | — | WUA `IsInstalled=0 and IsHidden=0` | WUA `CveIDs`, `MsrcSeverity` |

Every collector also reports: running processes → owning packages (`/proc/*/exe` and mapped
`.so` files resolved via `dpkg -S` / `rpm -qf` / `apk info --who-owns`), reboot-required state,
and failed services (`systemctl --failed` / `rc-status --crashed`) as the baseline for health checks.

Collectors are single POSIX `sh` scripts (PowerShell for Windows) that print tagged sections
(`@@SECTION name`), parsed by pure Go functions with unit tests.

### Scope

- Hosts tagged `labrat-ignore` in Proxmox are out of scope.
- Hosts can be toggled out of scope in the UI (virtual appliances).
- Hosts where no platform is detected (no guest agent, unknown OS) show as *unsupported*.

## Vulnerability evaluation

1. Per update, query OSV `querybatch` for `{ecosystem, name, installed_version}` and
   `{ecosystem, name, candidate_version}`. Vulns present for installed but not for candidate
   are **fixed by this update**; present in both are **still open**.
   Debian/Ubuntu query by source package name.
2. Vuln details (`/v1/vulns/{id}`) cached in SQLite; CVE aliases extracted.
3. CISA KEV catalogue refreshed daily; EPSS scores fetched per CVE batch and cached for 24h.
4. CVSS v3.x base score computed locally from the vector string.

Host security posture = max CVSS of fixable vulns, KEV flag, count by severity.

## Risk scoring (0–100)

Heuristic contributions per update, then combined per host:

| Factor | Points |
|---|---|
| Version jump: major / minor / patch / release-only | 40 / 20 / 8 / 3 |
| Critical package (kernel, libc, openssl, systemd, init, python, java, docker/containerd, db engines, web servers, PVE stack) | +25 |
| Package is used by a running process | +15 |
| Requires reboot | +10 |
| Package is a removal or new dependency in the transaction | +10 |
| Windows: feature update / driver / cumulative / definitions | 70 / 50 / 30 / 5 |

Band: <25 low, <55 medium, else high. Host risk = max update score, plus +5 per extra
high-risk update (capped at 100).

### Optional LLM review

Settings page chooses provider:

- `anthropic` — official Go SDK, model `claude-opus-5-6` (adaptive thinking is on by default),
  effort `medium`, structured JSON output, server-side fallback enabled.
- `openai-compatible` — base URL + optional key + model, `/v1/chat/completions` with
  `response_format: json_object`. Covers Ollama, LM Studio, vLLM, llama.cpp server.

Input: host OS, running services, update list with jumps and heuristic scores, CVE summary.
Output (JSON): `risk` (low/medium/high), `summary`, `concerns[]`, `recommendations[]`.
Stored per scan; shown next to the heuristic score. LLM never triggers actions.

## Patch workflow

1. **Preflight**: host in scope, latest scan exists, not already running a job.
2. **Snapshot** (guests): `POST .../snapshot` named `labrat-YYYYMMDDHHMMSS`, wait for task.
   PVE nodes cannot be snapshotted: apply requires typing the node name to confirm.
3. **Apply**: `apk upgrade` / `apt-get -y dist-upgrade` (noninteractive, keep conf files) /
   `dnf -y upgrade` / WUA install (no automatic reboot).
4. **Health check**: rescan; compare failed services against the pre-patch baseline; any
   new failure marks the job *degraded*.
5. **Rollback** button on any job with a snapshot: `POST .../snapshot/{name}/rollback`
   (with `start=1` for QEMU).

Jobs run in-process with a bounded worker pool; log lines are persisted and streamed to the UI
by htmx polling.

## Data model (SQLite)

`hosts`, `scans`, `packages` (per scan), `updates` (per scan), `vulns` (OSV cache),
`update_vulns`, `kev`, `epss`, `jobs`, `job_logs`, `settings`, `sessions`, `known_hosts`.

## Web / API

- `/login`, `/` dashboard, `/hosts/{id}`, `/jobs/{id}`, `/settings`.
- `/api/v1/hosts`, `/api/v1/hosts/{id}`, `POST /api/v1/hosts/{id}/scan`,
  `POST /api/v1/hosts/{id}/apply`, `POST /api/v1/jobs/{id}/rollback`, `/api/v1/jobs/{id}`.
- Auth: bcrypt admin password; session cookie (HttpOnly, SameSite=Strict, Secure when TLS);
  POST requires same-origin `Origin`/`Referer`. API uses `Authorization: Bearer` token stored
  as SHA-256 hash, generated in Settings.

## Configuration (env)

`LABRAT_LISTEN` (`:8080`), `LABRAT_DATA` (`./data`), `LABRAT_PVE_URL`, `LABRAT_PVE_TOKEN_ID`,
`LABRAT_PVE_TOKEN_SECRET`, `LABRAT_PVE_INSECURE`, `LABRAT_PVE_CA`, `LABRAT_SSH_USER` (`root`),
`LABRAT_SSH_KEY`, `LABRAT_SSH_KNOWN_HOSTS`, `LABRAT_ADMIN_PASSWORD` (first-run seed),
`LABRAT_LLM_API_KEY`, `LABRAT_SCAN_INTERVAL` (`6h`).

## Layout

```
cmd/labrat           main, wiring, scheduler
internal/config      env config
internal/store       SQLite schema + queries
internal/pve         Proxmox API client
internal/remote      exec over guest agent / ssh+pct
internal/collect     collector scripts + parsers
internal/vuln        OSV, KEV, EPSS, CVSS
internal/risk        heuristics + version jump
internal/llm         anthropic + openai-compatible reviewers
internal/patch       snapshot / apply / health / rollback jobs
internal/web         handlers, templates, static (htmx vendored)
```

## Testing

Unit tests for collector parsers (fixtures per platform), version-jump classification,
CVSS calculation, risk scoring, OSV diffing. Integration against a live PVE is manual.
