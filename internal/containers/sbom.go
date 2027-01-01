package containers

import (
	"bytes"
	"compress/gzip"
	"encoding/base64"
	"errors"
	"io"
	"regexp"
	"strings"

	"github.com/mpreissner/labrat/internal/collect"
)

// NoteJavaSkipped marks an SBOM built without the image's Java archives.
const NoteJavaSkipped = "java libraries skipped"

var (
	reImageID    = regexp.MustCompile(`^sha256:[0-9a-f]{64}$`)
	reTrivyImage = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._/:@-]*$`)
)

// ValidTrivyImage reports whether s is safe to use as the trivy image.
func ValidTrivyImage(s string) bool { return reTrivyImage.MatchString(s) && len(s) < 256 }

// SBOMScript returns a script that builds a CycloneDX SBOM for one image on
// a Docker or podman host. Trivy needs no vulnerability database for this.
// When the image holds jars, trivy insists on downloading its ~1 GB Java DB
// unless the jars are skipped, so the script retries without them.
//
// On podman, trivy talks to podman.socket through the Docker API. When the
// unit is installed but not running the script enables it, once, and says
// so in a host_change section. Without the unit it saves the image to an
// archive in /var/tmp and scans that instead.
func SBOMScript(runtime, trivyImage, imageID string) (string, error) {
	if !reImageID.MatchString(imageID) {
		return "", errors.New("bad image id")
	}
	if !ValidTrivyImage(trivyImage) {
		return "", errors.New("bad trivy image")
	}
	head := `set -u
IMG='` + imageID + `'
TRIVY='` + trivyImage + `'
out=$(mktemp) err=$(mktemp) tmp=
trap 'rm -f "$out" "$err"; [ -z "$tmp" ] || rm -rf "$tmp"' EXIT
`
	var setup string
	switch runtime {
	case "", collect.RuntimeDocker:
		setup = `sbom() {
  docker run --rm -v /var/run/docker.sock:/var/run/docker.sock:ro "$TRIVY" image \
    --quiet --format cyclonedx --skip-java-db-update --image-src docker "$@" "$IMG" >"$out" 2>"$err"
}
`
	case collect.RuntimePodman:
		setup = `SOCK=/run/podman/podman.sock
if [ ! -S "$SOCK" ] && command -v systemctl >/dev/null 2>&1 && systemctl cat podman.socket >/dev/null 2>&1; then
  if systemctl enable --now podman.socket >/dev/null 2>"$err"; then
    echo '@@SECTION host_change'
    echo '` + HostChangePodmanSocket + `'
    i=0
    while [ ! -S "$SOCK" ] && [ "$i" -lt 10 ]; do sleep 1; i=$((i+1)); done
  fi
fi
if [ -S "$SOCK" ]; then
  sbom() {
    podman run --rm -v "$SOCK":/var/run/docker.sock:ro "$TRIVY" image \
      --quiet --format cyclonedx --skip-java-db-update --image-src docker "$@" "$IMG" >"$out" 2>"$err"
  }
else
  # No podman.socket: scan a saved copy of the image.
  size=$(podman image inspect --format '{{.Size}}' "$IMG" 2>"$err") || { tail -n 20 "$err" >&2; exit 3; }
  free=$(df -Pk /var/tmp | awk 'NR==2 {print $4}')
  need=$(( size / 1024 * 11 / 10 ))
  if [ "$need" -gt "${free:-0}" ]; then
    echo "podman.socket is not available and /var/tmp has $((free / 1024)) MiB free; saving the image needs $((need / 1024)) MiB" >&2
    exit 3
  fi
  tmp=$(mktemp -d /var/tmp/labrat-sbom.XXXXXX)
  podman image save --format docker-archive -o "$tmp/img.tar" "$IMG" >/dev/null 2>"$err" || { tail -n 20 "$err" >&2; exit 3; }
  sbom() {
    podman run --rm --network none -v "$tmp":/in:ro "$TRIVY" image \
      --quiet --format cyclonedx --skip-java-db-update "$@" --input /in/img.tar >"$out" 2>"$err"
  }
fi
`
	default:
		return "", errors.New("unknown container runtime")
	}
	return head + setup + `echo '@@SECTION note'
if ! sbom; then
  if grep -q 'cannot skip downloading Java DB' "$err"; then
    echo '` + NoteJavaSkipped + `'
    if ! sbom --skip-files '**/*.jar' --skip-files '**/*.war' --skip-files '**/*.ear' --skip-files '**/*.par'; then
      tail -n 20 "$err" >&2; exit 3
    fi
  else
    tail -n 20 "$err" >&2; exit 3
  fi
fi
echo '@@SECTION encoding'
if command -v gzip >/dev/null 2>&1 && command -v base64 >/dev/null 2>&1; then
  echo gzip-base64
  echo '@@SECTION sbom'
  gzip -c "$out" | base64
else
  echo plain
  echo '@@SECTION sbom'
  cat "$out"
fi
echo '@@SECTION end'
`, nil
}

// HostChangePodmanSocket is what the podman SBOM script reports when it
// enabled podman.socket.
const HostChangePodmanSocket = "enabled podman.socket"

// SBOMHostChange returns what the SBOM script changed on the host, if anything.
func SBOMHostChange(out string) string {
	secs, _ := collect.Sections(out)
	return strings.TrimSpace(strings.Join(secs["host_change"], " "))
}

// ParseSBOMOutput decodes the script's output into a gzipped SBOM and a note.
func ParseSBOMOutput(out string) (gz []byte, note string, err error) {
	secs, _ := collect.Sections(out)
	if _, ok := secs["end"]; !ok {
		return nil, "", errors.New("SBOM script did not finish")
	}
	note = strings.TrimSpace(strings.Join(secs["note"], " "))
	body := strings.Join(secs["sbom"], "\n")
	switch strings.TrimSpace(strings.Join(secs["encoding"], "")) {
	case "gzip-base64":
		raw, err := base64.StdEncoding.DecodeString(strings.Join(strings.Fields(body), ""))
		if err != nil {
			return nil, "", errors.New("SBOM is not valid base64")
		}
		zr, err := gzip.NewReader(bytes.NewReader(raw))
		if err != nil {
			return nil, "", errors.New("SBOM is not valid gzip")
		}
		if _, err := io.Copy(io.Discard, zr); err != nil {
			return nil, "", errors.New("SBOM gzip stream is corrupt")
		}
		gz = raw
	case "plain":
		if strings.TrimSpace(body) == "" {
			return nil, "", errors.New("empty SBOM")
		}
		var buf bytes.Buffer
		zw := gzip.NewWriter(&buf)
		_, _ = zw.Write([]byte(body))
		_ = zw.Close()
		gz = buf.Bytes()
	default:
		return nil, "", errors.New("SBOM output has no encoding")
	}
	return gz, note, nil
}

// Gunzip expands a stored SBOM.
func Gunzip(gz []byte) ([]byte, error) {
	zr, err := gzip.NewReader(bytes.NewReader(gz))
	if err != nil {
		return nil, err
	}
	return io.ReadAll(io.LimitReader(zr, 256<<20))
}
