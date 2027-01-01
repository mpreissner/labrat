// Package vuln evaluates updates against OSV, CISA KEV and FIRST EPSS.
package vuln

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/mpreissner/labrat/internal/collect"
	"github.com/mpreissner/labrat/internal/store"
)

const (
	osvBase  = "https://api.osv.dev/v1"
	kevURL   = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
	epssURL  = "https://api.first.org/data/v1/epss"
	vulnTTL  = 7 * 24 * time.Hour
	epssTTL  = 24 * time.Hour
	batchMax = 1000
)

var reCVE = regexp.MustCompile(`CVE-\d{4}-\d{4,}`)

// Client talks to the public vulnerability feeds and caches results.
type Client struct {
	HTTP    *http.Client
	Store   *store.Store
	OSVBase string // overridable for tests
	EPSSURL string
	// OracleOVALBase serves com.oracle.elsa-ol<N>.xml.bz2 (overridable for tests).
	OracleOVALBase string

	ovalMu sync.Mutex
	oval   map[string]*ovalIndex // by Oracle Linux major release
}

func New(st *store.Store) *Client {
	return &Client{HTTP: &http.Client{Timeout: 60 * time.Second}, Store: st, OSVBase: osvBase, EPSSURL: epssURL, OracleOVALBase: oracleOVALBase}
}

func (c *Client) getJSON(ctx context.Context, method, u string, body any, out any) error {
	var rd io.Reader
	if body != nil {
		b, err := json.Marshal(body)
		if err != nil {
			return err
		}
		rd = bytes.NewReader(b)
	}
	req, err := http.NewRequestWithContext(ctx, method, u, rd)
	if err != nil {
		return err
	}
	req.Header.Set("User-Agent", "labrat")
	req.Header.Set("Accept", "application/json")
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	resp, err := c.HTTP.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode == http.StatusNotFound {
		return errNotFound
	}
	if resp.StatusCode/100 != 2 {
		b, _ := io.ReadAll(io.LimitReader(resp.Body, 512))
		return fmt.Errorf("%s: %d %s", u, resp.StatusCode, strings.TrimSpace(string(b)))
	}
	return json.NewDecoder(resp.Body).Decode(out)
}

var errNotFound = fmt.Errorf("not found")

// ---- OSV ----

type osvQuery struct {
	Package struct {
		Name      string `json:"name"`
		Ecosystem string `json:"ecosystem"`
	} `json:"package"`
	Version string `json:"version"`
}

type pkgVer struct{ name, version string }

// queryBatch returns the vuln IDs affecting each name@version.
func (c *Client) queryBatch(ctx context.Context, eco string, pvs []pkgVer) (map[pkgVer][]string, error) {
	out := map[pkgVer][]string{}
	for start := 0; start < len(pvs); start += batchMax {
		end := min(start+batchMax, len(pvs))
		chunk := pvs[start:end]
		qs := make([]osvQuery, len(chunk))
		for i, pv := range chunk {
			qs[i].Package.Name, qs[i].Package.Ecosystem, qs[i].Version = pv.name, eco, pv.version
		}
		var resp struct {
			Results []struct {
				Vulns []struct {
					ID string `json:"id"`
				} `json:"vulns"`
			} `json:"results"`
		}
		if err := c.getJSON(ctx, http.MethodPost, c.OSVBase+"/querybatch", map[string]any{"queries": qs}, &resp); err != nil {
			return nil, err
		}
		for i, r := range resp.Results {
			if i >= len(chunk) {
				break
			}
			for _, v := range r.Vulns {
				out[chunk[i]] = append(out[chunk[i]], v.ID)
			}
		}
	}
	return out, nil
}

type osvVuln struct {
	ID       string   `json:"id"`
	Summary  string   `json:"summary"`
	Details  string   `json:"details"`
	Aliases  []string `json:"aliases"`
	Upstream []string `json:"upstream"`
	Severity []struct {
		Type  string `json:"type"`
		Score string `json:"score"`
	} `json:"severity"`
	DatabaseSpecific map[string]any `json:"database_specific"`
}

// Details returns vuln metadata, from cache when fresh.
func (c *Client) Details(ctx context.Context, id string) (*store.Vuln, error) {
	if v, ok := c.Store.VulnFresh(ctx, id, vulnTTL); ok {
		return v, nil
	}
	v := &store.Vuln{ID: id, URL: vulnURL(id)}
	var o osvVuln
	err := c.getJSON(ctx, http.MethodGet, c.OSVBase+"/vulns/"+url.PathEscape(id), nil, &o)
	switch {
	case err == errNotFound:
		if reCVE.MatchString(id) {
			v.CVEs = []string{id}
		}
	case err != nil:
		return nil, err
	default:
		fillFromOSV(v, &o)
	}
	// Distro records often lack CVSS; borrow it from the upstream CVE record.
	if v.CVSSScore == 0 && len(v.CVEs) > 0 && v.CVEs[0] != id {
		var cr osvVuln
		if err := c.getJSON(ctx, http.MethodGet, c.OSVBase+"/vulns/"+url.PathEscape(v.CVEs[0]), nil, &cr); err == nil {
			tmp := &store.Vuln{}
			fillFromOSV(tmp, &cr)
			if tmp.CVSSScore > 0 || v.Severity == "" {
				v.CVSSVector, v.CVSSScore = tmp.CVSSVector, tmp.CVSSScore
				if tmp.Severity != "" {
					v.Severity = tmp.Severity
				}
			}
			if v.Summary == "" {
				v.Summary = tmp.Summary
			}
		}
	}
	if err := c.Store.PutVuln(ctx, v); err != nil {
		return nil, err
	}
	return v, nil
}

func vulnURL(id string) string {
	if strings.HasPrefix(id, "CVE-") {
		return "https://nvd.nist.gov/vuln/detail/" + id
	}
	return "https://osv.dev/vulnerability/" + id
}

func fillFromOSV(v *store.Vuln, o *osvVuln) {
	v.Summary = o.Summary
	if v.Summary == "" {
		v.Summary = firstLine(o.Details, 240)
	}
	seen := map[string]bool{}
	for _, s := range append(append([]string{o.ID}, o.Aliases...), o.Upstream...) {
		for _, cve := range reCVE.FindAllString(s, -1) {
			if !seen[cve] {
				seen[cve] = true
				v.CVEs = append(v.CVEs, cve)
			}
		}
	}
	for _, s := range o.Severity {
		switch s.Type {
		case "CVSS_V3":
			if sc, ok := CVSS3Score(s.Score); ok && sc >= v.CVSSScore {
				v.CVSSVector, v.CVSSScore = s.Score, sc
			}
		case "CVSS_V4":
			if v.CVSSVector == "" {
				v.CVSSVector = s.Score
			}
		case "Ubuntu":
			if v.Severity == "" {
				v.Severity = strings.ToLower(s.Score)
			}
		}
	}
	if v.CVSSScore > 0 {
		v.Severity = Band(v.CVSSScore)
	}
	if v.Severity == "" {
		if s, ok := o.DatabaseSpecific["severity"].(string); ok {
			v.Severity = strings.ToLower(s)
		}
	}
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

// ---- evaluation ----

// Evaluation is the result of matching a host's updates against advisories.
type Evaluation struct {
	Links    []store.UpdateVuln
	Vulns    map[string]*store.Vuln
	Warnings []string
}

// Host is what Evaluate needs to know about a scanned host.
type Host struct {
	Ecosystem string // OSV ecosystem, "" when OSV has no data
	OSID      string // os-release ID
	OSVersion string // os-release VERSION_ID
	Packages  []collect.Package
	Updates   []collect.Update
}

// Evaluate matches updates against OSV only; see EvaluateHost.
func (c *Client) Evaluate(ctx context.Context, eco string, updates []collect.Update) *Evaluation {
	return c.EvaluateHost(ctx, Host{Ecosystem: eco, Updates: updates})
}

// EvaluateHost finds vulns fixed by each update ("fixed": affects the
// installed version but not the candidate) and those still present after it
// ("open"). Advisory CVEs reported by the package manager (dnf updateinfo,
// Windows Update) are added as "fixed". Oracle Linux hosts are also matched
// against Oracle's OVAL errata feed. Network problems become warnings.
func (c *Client) EvaluateHost(ctx context.Context, h Host) *Evaluation {
	eco, updates := h.Ecosystem, h.Updates
	ev := &Evaluation{Vulns: map[string]*store.Vuln{}}
	seen := map[[2]string]bool{}
	link := func(pkg, id, status string) {
		k := [2]string{pkg, id}
		if seen[k] {
			return
		}
		seen[k] = true
		ev.Links = append(ev.Links, store.UpdateVuln{Package: pkg, VulnID: id, Status: status})
	}

	if eco != "" {
		bySource := collect.OSVBySource(eco)
		var pvs []pkgVer
		uniq := map[pkgVer]bool{}
		add := func(pv pkgVer) {
			if pv.version != "" && !uniq[pv] {
				uniq[pv] = true
				pvs = append(pvs, pv)
			}
		}
		qname := func(u collect.Update) string {
			if bySource && u.Source != "" {
				return u.Source
			}
			return u.Name
		}
		for _, u := range updates {
			if u.Action != "upgrade" || u.Installed == "" || u.Candidate == "" {
				continue
			}
			add(pkgVer{qname(u), u.Installed})
			add(pkgVer{qname(u), u.Candidate})
		}
		res, err := c.queryBatch(ctx, eco, pvs)
		if err != nil {
			ev.Warnings = append(ev.Warnings, "OSV query failed: "+err.Error())
		} else {
			for _, u := range updates {
				if u.Action != "upgrade" || u.Installed == "" || u.Candidate == "" {
					continue
				}
				before := res[pkgVer{qname(u), u.Installed}]
				after := map[string]bool{}
				for _, id := range res[pkgVer{qname(u), u.Candidate}] {
					after[id] = true
				}
				for _, id := range before {
					if after[id] {
						link(u.Name, id, "open")
					} else {
						link(u.Name, id, "fixed")
					}
				}
			}
		}
	}
	for _, u := range updates {
		for _, cve := range u.CVEs {
			if cve = strings.TrimSpace(cve); cve != "" {
				link(u.Name, cve, "fixed")
			}
		}
	}
	var oval *ovalIndex
	if h.OSID == "ol" && c.OracleOVALBase != "" {
		major, _, _ := strings.Cut(h.OSVersion, ".")
		idx, err := c.oracleIndex(ctx, major)
		if err != nil {
			ev.Warnings = append(ev.Warnings, "Oracle OVAL feed: "+err.Error())
		}
		if idx != nil {
			oval = idx
			oracleLinks(idx, h.Packages, updates, link)
		}
	}

	ids := map[string]bool{}
	for _, l := range ev.Links {
		ids[l.VulnID] = true
	}
	c.fetchDetails(ctx, ids, ev)
	if oval != nil {
		c.enrichOracle(ctx, oval, ev.Vulns)
	}
	var cves []string
	for _, v := range ev.Vulns {
		cves = append(cves, v.CVEs...)
	}
	if err := c.RefreshEPSS(ctx, cves); err != nil {
		ev.Warnings = append(ev.Warnings, "EPSS lookup failed: "+err.Error())
	}
	return ev
}

func (c *Client) fetchDetails(ctx context.Context, ids map[string]bool, ev *Evaluation) {
	var mu sync.Mutex
	var wg sync.WaitGroup
	sem := make(chan struct{}, 8)
	failures := 0
	var lastErr error
	for id := range ids {
		wg.Add(1)
		sem <- struct{}{}
		go func(id string) {
			defer wg.Done()
			defer func() { <-sem }()
			v, err := c.Details(ctx, id)
			mu.Lock()
			defer mu.Unlock()
			if err != nil {
				failures++
				lastErr = err
				v = &store.Vuln{ID: id, URL: vulnURL(id)}
				if reCVE.MatchString(id) {
					v.CVEs = []string{id}
				}
			}
			ev.Vulns[id] = v
		}(id)
	}
	wg.Wait()
	if failures > 0 {
		ev.Warnings = append(ev.Warnings, fmt.Sprintf("could not fetch details for %d vulnerabilities: %v", failures, lastErr))
	}
}

// ---- KEV ----

// RefreshKEV downloads the CISA Known Exploited Vulnerabilities catalog.
func (c *Client) RefreshKEV(ctx context.Context) (int, error) {
	var feed struct {
		Vulnerabilities []struct {
			CVE        string `json:"cveID"`
			Name       string `json:"vulnerabilityName"`
			DateAdded  string `json:"dateAdded"`
			Ransomware string `json:"knownRansomwareCampaignUse"`
		} `json:"vulnerabilities"`
	}
	if err := c.getJSON(ctx, http.MethodGet, kevURL, nil, &feed); err != nil {
		return 0, err
	}
	if len(feed.Vulnerabilities) == 0 {
		return 0, fmt.Errorf("KEV feed was empty")
	}
	entries := make([][4]string, 0, len(feed.Vulnerabilities))
	for _, v := range feed.Vulnerabilities {
		entries = append(entries, [4]string{v.CVE, v.Name, v.DateAdded, v.Ransomware})
	}
	return len(entries), c.Store.ReplaceKEV(ctx, entries)
}

// ---- EPSS ----

// RefreshEPSS fetches EPSS scores for CVEs not looked up in the last day.
func (c *Client) RefreshEPSS(ctx context.Context, cves []string) error {
	uniq := map[string]bool{}
	var need []string
	for _, cve := range cves {
		if uniq[cve] || !reCVE.MatchString(cve) {
			continue
		}
		uniq[cve] = true
		if !c.Store.EPSSFresh(ctx, cve, epssTTL) {
			need = append(need, cve)
		}
	}
	sort.Strings(need)
	for start := 0; start < len(need); start += 50 {
		chunk := need[start:min(start+50, len(need))]
		var resp struct {
			Data []struct {
				CVE        string  `json:"cve"`
				EPSS       float64 `json:"epss,string"`
				Percentile float64 `json:"percentile,string"`
			} `json:"data"`
		}
		if err := c.getJSON(ctx, http.MethodGet, c.EPSSURL+"?cve="+strings.Join(chunk, ","), nil, &resp); err != nil {
			return err
		}
		got := map[string]bool{}
		for _, d := range resp.Data {
			got[d.CVE] = true
			_ = c.Store.PutEPSS(ctx, d.CVE, d.EPSS, d.Percentile)
		}
		for _, cve := range chunk {
			if !got[cve] { // remember the miss so we don't ask again today
				_ = c.Store.PutEPSS(ctx, cve, 0, 0)
			}
		}
	}
	return nil
}
