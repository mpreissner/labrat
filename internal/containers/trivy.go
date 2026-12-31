package containers

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strings"
	"sync"
)

// DefaultTrivyImage is the image hosts run to build SBOMs. Keep it on the
// same version as the trivy binary in labrat's Dockerfile.
const DefaultTrivyImage = "mirror.gcr.io/aquasec/trivy:0.77.0"

// Matcher matches SBOMs against trivy's vulnerability database.
type Matcher struct {
	Bin      string // trivy binary
	CacheDir string // trivy DB cache

	mu sync.Mutex // one trivy at a time: the DB is large and shared
}

// Available reports whether the trivy binary can be found.
func (m *Matcher) Available() bool {
	if m == nil || m.Bin == "" {
		return false
	}
	_, err := exec.LookPath(m.Bin)
	return err == nil
}

// Finding is one vulnerable package in an image.
type Finding struct {
	VulnID     string
	PkgName    string
	PkgType    string // debian, alpine, gobinary, python-pkg, jar…
	Installed  string
	Fixed      string
	Status     string // fixed (a fix exists) | affected | will_not_fix | …
	Severity   string // critical | high | medium | low | unknown
	Title      string
	URL        string
	CVSSVector string
	CVSSScore  float64
}

// Fixable reports whether a newer package version fixes the finding.
func (f Finding) Fixable() bool { return f.Fixed != "" }

// Report is the result of matching one SBOM.
type Report struct {
	OS       string // e.g. "debian 12.8"
	Findings []Finding
}

// Match runs `trivy sbom` on a CycloneDX document.
func (m *Matcher) Match(ctx context.Context, sbom []byte) (*Report, error) {
	if !m.Available() {
		return nil, errors.New("trivy is not installed in labrat")
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	tmp := filepath.Join(m.CacheDir, "tmp")
	if err := os.MkdirAll(tmp, 0o700); err != nil {
		return nil, err
	}
	f, err := os.CreateTemp(tmp, "sbom-*.cdx.json")
	if err != nil {
		return nil, err
	}
	defer os.Remove(f.Name())
	if _, err := f.Write(sbom); err != nil {
		f.Close()
		return nil, err
	}
	if err := f.Close(); err != nil {
		return nil, err
	}
	cmd := exec.CommandContext(ctx, m.Bin, "sbom", "--format", "json", "--quiet", "--cache-dir", m.CacheDir, f.Name())
	cmd.Env = append(os.Environ(), "TMPDIR="+tmp, "TRIVY_NO_PROGRESS=true", "HOME="+m.CacheDir)
	var stdout, stderr bytes.Buffer
	cmd.Stdout, cmd.Stderr = &stdout, &stderr
	if err := cmd.Run(); err != nil {
		msg := strings.TrimSpace(stderr.String())
		if len(msg) > 500 {
			msg = "…" + msg[len(msg)-500:]
		}
		return nil, fmt.Errorf("trivy: %v: %s", err, msg)
	}
	return ParseReport(stdout.Bytes())
}

// ParseReport reads trivy's JSON output.
func ParseReport(b []byte) (*Report, error) {
	var doc struct {
		Metadata struct {
			OS *struct {
				Family string `json:"Family"`
				Name   string `json:"Name"`
			} `json:"OS"`
		} `json:"Metadata"`
		Results []struct {
			Type            string `json:"Type"`
			Vulnerabilities []struct {
				VulnerabilityID  string `json:"VulnerabilityID"`
				PkgName          string `json:"PkgName"`
				InstalledVersion string `json:"InstalledVersion"`
				FixedVersion     string `json:"FixedVersion"`
				Status           string `json:"Status"`
				Severity         string `json:"Severity"`
				Title            string `json:"Title"`
				Description      string `json:"Description"`
				PrimaryURL       string `json:"PrimaryURL"`
				CVSS             map[string]struct {
					V3Vector string  `json:"V3Vector"`
					V3Score  float64 `json:"V3Score"`
					V40Vec   string  `json:"V40Vector"`
					V40Score float64 `json:"V40Score"`
				} `json:"CVSS"`
			} `json:"Vulnerabilities"`
		} `json:"Results"`
	}
	if err := json.Unmarshal(b, &doc); err != nil {
		return nil, fmt.Errorf("parse trivy report: %w", err)
	}
	r := &Report{}
	if o := doc.Metadata.OS; o != nil {
		r.OS = strings.TrimSpace(o.Family + " " + o.Name)
	}
	for _, res := range doc.Results {
		for _, v := range res.Vulnerabilities {
			f := Finding{
				VulnID: v.VulnerabilityID, PkgName: v.PkgName, PkgType: res.Type,
				Installed: v.InstalledVersion, Fixed: v.FixedVersion, Status: v.Status,
				Severity: strings.ToLower(v.Severity), Title: v.Title, URL: v.PrimaryURL,
			}
			if f.Title == "" {
				f.Title = firstLine(v.Description, 200)
			}
			// Prefer NVD's score, then any vendor's v3 score.
			sources := make([]string, 0, len(v.CVSS))
			for k := range v.CVSS {
				sources = append(sources, k)
			}
			sort.Slice(sources, func(i, j int) bool {
				if (sources[i] == "nvd") != (sources[j] == "nvd") {
					return sources[i] == "nvd"
				}
				return sources[i] < sources[j]
			})
			for _, k := range sources {
				if c := v.CVSS[k]; c.V3Score > 0 {
					f.CVSSVector, f.CVSSScore = c.V3Vector, c.V3Score
					break
				}
			}
			if f.Severity == "" {
				f.Severity = "unknown"
			}
			r.Findings = append(r.Findings, f)
		}
	}
	return r, nil
}

func firstLine(s string, n int) string {
	s = strings.TrimSpace(s)
	if i := strings.IndexByte(s, '\n'); i >= 0 {
		s = s[:i]
	}
	if len(s) > n {
		s = s[:n] + "…"
	}
	return s
}
