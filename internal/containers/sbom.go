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
// a Docker host. Trivy needs no vulnerability database for this. When the
// image holds jars, trivy insists on downloading its ~1 GB Java DB unless
// the jars are skipped, so the script retries without them.
func SBOMScript(trivyImage, imageID string) (string, error) {
	if !reImageID.MatchString(imageID) {
		return "", errors.New("bad image id")
	}
	if !ValidTrivyImage(trivyImage) {
		return "", errors.New("bad trivy image")
	}
	return `set -u
IMG='` + imageID + `'
TRIVY='` + trivyImage + `'
out=$(mktemp) err=$(mktemp)
trap 'rm -f "$out" "$err"' EXIT
sbom() {
  docker run --rm -v /var/run/docker.sock:/var/run/docker.sock:ro "$TRIVY" image \
    --quiet --format cyclonedx --skip-java-db-update --image-src docker "$@" "$IMG" >"$out" 2>"$err"
}
echo '@@SECTION note'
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
