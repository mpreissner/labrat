package vuln

import (
	"bufio"
	"compress/bzip2"
	"context"
	"encoding/xml"
	"fmt"
	"io"
	"net/http"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/mpreissner/labrat/internal/collect"
	"github.com/mpreissner/labrat/internal/store"
)

// Oracle Linux is not in OSV. Oracle publishes its errata (ELSA) as OVAL, one
// file per major release, with the fixed package versions, the CVEs each
// advisory fixes and their CVSS v3 vectors.
const (
	oracleOVALBase = "https://linux.oracle.com/security/oval"
	oracleOVALTTL  = 12 * time.Hour
)

type ovalAdvisory struct {
	ID, Title, Severity, URL string
	CVEs                     []string
}

type ovalCVE struct {
	Vector string
	Score  float64
	URL    string
	Adv    *ovalAdvisory
}

type ovalFix struct {
	Adv  *ovalAdvisory
	Arch string // "" = any
	EVR  string
}

type ovalIndex struct {
	Fetched time.Time
	Fixes   map[string][]ovalFix // by binary package name
	CVEs    map[string]ovalCVE
	Advs    map[string]*ovalAdvisory
}

var (
	reOVALOS      = regexp.MustCompile(`^Oracle Linux (\d+) is installed$`)
	reOVALArch    = regexp.MustCompile(`^Oracle Linux arch is (\S+)$`)
	reOVALEarlier = regexp.MustCompile(`^(\S+) is earlier than (\S+)$`)
)

type ovalCriteria struct {
	Criteria  []ovalCriteria `xml:"criteria"`
	Criterion []struct {
		Comment string `xml:"comment,attr"`
	} `xml:"criterion"`
}

type ovalDefinition struct {
	Title string `xml:"metadata>title"`
	Refs  []struct {
		Source string `xml:"source,attr"`
		ID     string `xml:"ref_id,attr"`
		URL    string `xml:"ref_url,attr"`
	} `xml:"metadata>reference"`
	Severity string `xml:"metadata>advisory>severity"`
	CVEs     []struct {
		CVSS3 string `xml:"cvss3,attr"`
		Href  string `xml:"href,attr"`
		ID    string `xml:",chardata"`
	} `xml:"metadata>advisory>cve"`
	Criteria ovalCriteria `xml:"criteria"`
}

// parseOVAL reads an Oracle OVAL document (plain or bzip2) and keeps the
// fixes that apply to the given major release.
func parseOVAL(r io.Reader, major string) (*ovalIndex, error) {
	br := bufio.NewReader(r)
	if magic, _ := br.Peek(3); string(magic) == "BZh" {
		r = bzip2.NewReader(br)
	} else {
		r = br
	}
	idx := &ovalIndex{Fixes: map[string][]ovalFix{}, CVEs: map[string]ovalCVE{}, Advs: map[string]*ovalAdvisory{}}
	dec := xml.NewDecoder(r)
	for {
		tok, err := dec.Token()
		if err == io.EOF {
			break
		}
		if err != nil {
			return nil, err
		}
		se, ok := tok.(xml.StartElement)
		if !ok || se.Name.Local != "definition" {
			continue
		}
		var d ovalDefinition
		if err := dec.DecodeElement(&d, &se); err != nil {
			return nil, err
		}
		adv := &ovalAdvisory{Title: strings.TrimSpace(d.Title), Severity: oracleSeverity(d.Severity)}
		for _, ref := range d.Refs {
			if ref.Source == "elsa" {
				adv.ID, adv.URL = ref.ID, ref.URL
			}
		}
		if adv.ID == "" {
			continue
		}
		var fixes []ovalFix
		walkOVAL(&d.Criteria, "", "", func(m, arch, name, evr string) {
			if m == "" || m == major {
				f := ovalFix{Adv: adv, Arch: arch, EVR: evr}
				fixes = append(fixes, f)
				idx.Fixes[name] = append(idx.Fixes[name], f)
			}
		})
		if len(fixes) == 0 {
			continue // advisory for another release
		}
		for _, c := range d.CVEs {
			id := strings.TrimSpace(c.ID)
			if id == "" {
				continue
			}
			adv.CVEs = append(adv.CVEs, id)
			e := ovalCVE{URL: c.Href, Adv: adv}
			// cvss3="7.5/CVSS:3.1/AV:N/..."
			if s, vec, ok := strings.Cut(c.CVSS3, "/"); ok {
				if f, err := strconv.ParseFloat(s, 64); err == nil {
					e.Score, e.Vector = f, vec
				}
			}
			if old, ok := idx.CVEs[id]; !ok || e.Score > old.Score {
				idx.CVEs[id] = e
			}
		}
		idx.Advs[adv.ID] = adv
	}
	if len(idx.Advs) == 0 {
		return nil, fmt.Errorf("no advisories for Oracle Linux %s in feed", major)
	}
	return idx, nil
}

// walkOVAL visits every "<pkg> is earlier than <evr>" test with the release
// and architecture set by the criteria around it.
func walkOVAL(c *ovalCriteria, major, arch string, fn func(major, arch, name, evr string)) {
	for _, cr := range c.Criterion {
		if m := reOVALOS.FindStringSubmatch(cr.Comment); m != nil {
			major = m[1]
		} else if m := reOVALArch.FindStringSubmatch(cr.Comment); m != nil {
			arch = m[1]
		}
	}
	for _, cr := range c.Criterion {
		if m := reOVALEarlier.FindStringSubmatch(cr.Comment); m != nil {
			fn(major, arch, m[1], m[2])
		}
	}
	for i := range c.Criteria {
		walkOVAL(&c.Criteria[i], major, arch, fn)
	}
}

func oracleSeverity(s string) string {
	switch strings.ToUpper(strings.TrimSpace(s)) {
	case "CRITICAL":
		return "critical"
	case "IMPORTANT":
		return "high"
	case "MODERATE":
		return "medium"
	case "LOW":
		return "low"
	}
	return ""
}

// oracleIndex returns the cached OVAL index for a release, downloading it
// when it is missing or older than oracleOVALTTL. A stale index is kept
// (with an error) when the refresh fails.
func (c *Client) oracleIndex(ctx context.Context, major string) (*ovalIndex, error) {
	c.ovalMu.Lock()
	defer c.ovalMu.Unlock()
	cur := c.oval[major]
	if cur != nil && time.Since(cur.Fetched) < oracleOVALTTL {
		return cur, nil
	}
	idx, err := c.fetchOVAL(ctx, major)
	if err != nil {
		return cur, err
	}
	if c.oval == nil {
		c.oval = map[string]*ovalIndex{}
	}
	c.oval[major] = idx
	return idx, nil
}

func (c *Client) fetchOVAL(ctx context.Context, major string) (*ovalIndex, error) {
	u := fmt.Sprintf("%s/com.oracle.elsa-ol%s.xml.bz2", c.OracleOVALBase, major)
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("User-Agent", "labrat")
	hc := *c.HTTP
	hc.Timeout = 5 * time.Minute // ~4 MiB download, ~80 MiB of XML
	resp, err := hc.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("GET %s: %s", u, resp.Status)
	}
	idx, err := parseOVAL(resp.Body, major)
	if err != nil {
		return nil, fmt.Errorf("parse %s: %w", u, err)
	}
	idx.Fetched = time.Now()
	return idx, nil
}

// oracleLinks matches installed packages against the advisories. A package
// older than an advisory's fixed version is affected; the vuln is "fixed"
// when the pending update reaches that version, otherwise "open" (the fix
// is released but this host cannot install it from its repositories).
func oracleLinks(idx *ovalIndex, pkgs []collect.Package, updates []collect.Update, link func(pkg, id, status string)) {
	// The OS architecture is that of most of its arch-specific packages.
	count := map[string]int{}
	for _, p := range pkgs {
		if p.Arch != "" && p.Arch != "noarch" && p.Arch != "i686" {
			count[p.Arch]++
		}
	}
	hostArch := ""
	for a, n := range count {
		if n > count[hostArch] {
			hostArch = a
		}
	}
	// Several versions can be installed at once (kernels): the newest counts.
	type key struct{ name, arch string }
	newest := map[key]string{}
	for _, p := range pkgs {
		k := key{p.Name, p.Arch}
		if v, ok := newest[k]; !ok || CompareRPM(p.Version, v) > 0 {
			newest[k] = p.Version
		}
	}
	cand := map[key]string{}
	for _, u := range updates {
		if u.Action == "upgrade" && u.Candidate != "" {
			cand[key{u.Name, u.Arch}] = u.Candidate
			if _, ok := cand[key{u.Name, ""}]; !ok {
				cand[key{u.Name, ""}] = u.Candidate
			}
		}
	}
	for k, inst := range newest {
		for _, f := range idx.Fixes[k.name] {
			if f.Arch != "" && hostArch != "" && f.Arch != hostArch {
				continue
			}
			if rpmFlavor(inst) != rpmFlavor(f.EVR) {
				continue
			}
			if CompareRPM(inst, f.EVR) >= 0 {
				continue
			}
			c, ok := cand[k]
			if !ok {
				c, ok = cand[key{k.name, ""}]
			}
			status := "open"
			if ok && CompareRPM(c, f.EVR) >= 0 {
				status = "fixed"
			}
			ids := f.Adv.CVEs
			if len(ids) == 0 {
				ids = []string{f.Adv.ID}
			}
			for _, id := range ids {
				link(k.name, id, status)
			}
		}
	}
}

// rpmFlavor tells apart Oracle's parallel builds of a package: ksplice
// (epoch 2) and FIPS (epoch 10) builds carry a higher epoch than the regular
// build, so they must only be compared with installed builds of the same kind.
func rpmFlavor(evr string) string {
	_, _, rel := splitEVR(evr)
	switch {
	case strings.Contains(rel, "ksplice"):
		return "ksplice"
	case strings.Contains(rel, "_fips"):
		return "fips"
	}
	return ""
}

// enrichOracle fills what OSV lacks (CVSS, summary, URL) from the advisory
// data and saves the result.
func (c *Client) enrichOracle(ctx context.Context, idx *ovalIndex, vulns map[string]*store.Vuln) {
	for id, v := range vulns {
		changed := false
		if e, ok := idx.CVEs[id]; ok {
			if v.CVSSScore == 0 && e.Score > 0 {
				v.CVSSVector, v.CVSSScore, v.Severity = e.Vector, e.Score, Band(e.Score)
				changed = true
			}
			if v.Summary == "" && e.Adv != nil {
				v.Summary, changed = e.Adv.Title, true
			}
			if v.Severity == "" && e.Adv != nil && e.Adv.Severity != "" {
				v.Severity, changed = e.Adv.Severity, true
			}
			if v.URL == "" && e.URL != "" {
				v.URL, changed = e.URL, true
			}
		} else if a, ok := idx.Advs[id]; ok {
			if v.Summary == "" {
				v.Summary, changed = a.Title, true
			}
			if v.Severity == "" && a.Severity != "" {
				v.Severity, changed = a.Severity, true
			}
			if a.URL != "" && v.URL != a.URL {
				v.URL, changed = a.URL, true
			}
			if len(v.CVEs) == 0 && len(a.CVEs) > 0 {
				v.CVEs, changed = a.CVEs, true
			}
		}
		if changed {
			_ = c.Store.PutVuln(ctx, v)
		}
	}
}
