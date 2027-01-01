# Container scanning (phase 1)

## Goal

For every scanned guest or node that runs Docker, labrat lists the containers
and shows, for each one:

- the image and whether a newer image is published under the same tag
- the CVEs in that image, by severity, split into fixable and unfixed

Updating containers is phase 2 and out of scope here.

## Non-goals

- Podman, Kubernetes, k3s. A host with only podman gets a warning.
- Rootless Docker, or a Docker socket somewhere other than `/var/run/docker.sock`.
- Private registries that need credentials. Their images show as `unknown`.
- Folding container CVEs into the host risk score or the LLM review.

## Design

### 1. Discovery (collector)

`scan.sh` gains two sections, written only when `docker` is on PATH:

- `@@SECTION containers` has one tab-separated line per container (from
  `docker inspect`): ID, name, image reference as configured, image ID, state,
  compose project, compose service.
- `@@SECTION container_images` has one line per image in use (from
  `docker image inspect`): ID, RepoTags (JSON), RepoDigests (JSON), os/arch.

If the daemon is unreachable, the section holds `@@ERR <reason>`. If only
podman is installed, the section holds `@@ERR podman is not supported yet`.

`collect.Result` gains `Containers`, `Images` and `ContainerError`.

### 2. SBOM on the host, matching in labrat

The vulnerability database (about 2 GB unpacked) lives only in labrat. Each
host produces a CycloneDX SBOM, which needs no database:

```
docker run --rm -v /var/run/docker.sock:/var/run/docker.sock:ro <trivy image> \
  image --quiet --format cyclonedx --skip-java-db-update --image-src docker <image id>
```

- The output is gzipped and base64-encoded when `gzip` and `base64` exist.
  Otherwise it is sent as plain text.
- Trivy refuses `--skip-java-db-update` on its first run when the image holds
  jars. The script then retries with `--skip-files` for `*.jar`, `*.war`,
  `*.ear` and `*.par`, and records the note `java libraries skipped`.
- There is one remote run per image, with a 10-minute timeout. A scan
  generates at most 10 new SBOMs; the rest follow on the next scans.
- SBOMs are cached per image ID, since an image ID is a content hash. A failed
  SBOM is retried after 24 hours.
- The trivy image is the `trivy_image` setting. It defaults to
  `mirror.gcr.io/aquasec/trivy:0.77.0`, the same version that is bundled with
  labrat; `mirror.gcr.io` avoids Docker Hub pull limits.

labrat bundles the trivy binary (`/usr/local/bin/trivy`, or `LABRAT_TRIVY`) and
runs:

```
trivy sbom --format json --quiet --cache-dir $LABRAT_DATA/trivy <sbom>
```

- Runs are serialised.
- Trivy keeps its own database fresh (it checks daily).
- An image is matched again when its last match is more than an hour old. The
  match is shared by every host that runs the image.
- Findings go to `image_vulns`, and the vulnerability details (title, CVSS,
  URL) go to `vulns` unless a fresher record is already there. CVEs get EPSS
  scores the same way host CVEs do.

### 3. Out-of-date detection

For each image reference, labrat asks the registry for the digest currently
published under the tag:

1. Send `HEAD /v2/<repo>/manifests/<tag>`, accepting OCI and Docker indexes
   and manifests.
2. If the reply is 401, get an anonymous bearer token from the
   `WWW-Authenticate` challenge and retry.

Docker Hub names are normalised (`nginx` → `registry-1.docker.io`,
`library/nginx`). Results are cached per reference for 6 hours.

The status is one of:

| Status    | Meaning |
|-----------|---------|
| current   | the published digest is one of the image's RepoDigests |
| outdated  | a different digest is published under the tag |
| pinned    | the reference names a digest, so there is no tag to follow |
| local     | the image has no RepoDigests (built locally) |
| unknown   | the registry lookup failed, for example private or rate-limited; the reason is recorded |

### 4. Storage

New tables (no `ALTER` needed):

- `containers`: one row per container per scan, holding the update status.
  `scan_id` uses `ON DELETE CASCADE`, so it is pruned along with old scans.
- `container_images`: keyed by image ID, holding metadata, the gzipped SBOM,
  SBOM and match times, and a note or error. Images that no container has
  used for 30 days are deleted.
- `image_vulns`: findings per image, deleted when the image is.

### 5. Settings and UI

The setting `containers` takes one of three values:

- `full` (the default) discovers containers, checks updates and generates
  SBOMs and CVEs.
- `discover` lists containers and checks updates only.
- `off` skips container work.

The `trivy_image` setting is edited on the Settings page.

The host page has a **Containers** section. Each container shows:

- its name and compose project/service
- its image
- its state
- an update-status badge
- CVE counts (critical, high, medium, low, with how many are fixable)

Expanding a container shows the CVE table: ID, severity or CVSS, KEV, EPSS,
package, installed version → fixed version, and title.

### 6. Failure handling

Container work never fails a host scan. Errors become scan warnings:

- the daemon is unreachable
- the SBOM run failed
- trivy is missing
- a registry lookup failed

### Outbound traffic

- Hosts pull the trivy image once.
- labrat downloads the trivy DB, about 80 MB compressed, on first use and then
  about once a day.
- labrat queries each image's registry for manifest digests.
