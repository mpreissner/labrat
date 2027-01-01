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
	Version   string `json:"version"`
	PageToken string `json:"page_token,omitempty"`
}

type pkgVer struct{ name, version string }

// osvQueryTTL is how long a package version's vuln list is reused: OSV
// changes daily, and evaluating every installed package on every scan would
// otherwise send thousands of queries a day.
const osvQueryTTL = 24 * time.Hour

// maxPages bounds the pages followed for one package version (OSV returns
// up to 1000 IDs a page; the kernel has a few thousand).
const maxPages = 20

// queryBatch returns the vuln IDs affecting each name@version, from the
// cache when fetched within a day.
func (c *Client) queryBatch(ctx context.Context, eco string, pvs []pkgVer) (map[pkgVer][]string, error) {
	out := map[pkgVer][]string{}
	keys := make([]store.OSVKey, len(pvs))
	for i, pv := range pvs {
		keys[i] = store.OSVKey{Name: pv.name, Version: pv.version}
	}
	cached, err := c.Store.OSVCached(ctx, eco, keys, osvQueryTTL)
	if err != nil {
		cached = nil
	}
	var todo []pkgVer
	for _, pv := range pvs {
		if ids, ok := cached[store.OSVKey{Name: pv.name, Version: pv.version}]; ok {
			if len(ids) > 0 {
				out[pv] = ids
			}
			continue
		}
		todo = append(todo, pv)
	}
	fresh := map[store.OSVKey][]string{}
	queue := make([]osvPending, len(todo))
	for i, pv := range todo {
		queue[i] = osvPending{pv: pv}
		fresh[store.OSVKey{Name: pv.name, Version: pv.version}] = []string{}
	}
	for len(queue) > 0 {
		chunk := queue[:min(batchMax, len(queue))]
		queue = queue[len(chunk):]
		qs := make([]osvQuery, len(chunk))
		for i, q := range chunk {
			qs[i].Package.Name, qs[i].Package.Ecosystem, qs[i].Version, qs[i].PageToken = q.pv.name, eco, q.pv.version, q.token
		}
		var resp struct {
			Results []struct {
				Vulns []struct {
					ID string `json:"id"`
				} `json:"vulns"`
				NextPageToken string `json:"next_page_token"`
			} `json:"results"`
		}
		if err := c.getJSON(ctx, http.MethodPost, c.OSVBase+"/querybatch", map[string]any{"queries": qs}, &resp); err != nil {
			// keep what is complete; a half-read package is not cached
			c.putOSVCache(ctx, eco, fresh, queue, chunk)
			return out, err
		}
		for i, r := range resp.Results {
			if i >= len(chunk) {
				break
			}
			q := chunk[i]
			k := store.OSVKey{Name: q.pv.name, Version: q.pv.version}
			for _, v := range r.Vulns {
				out[q.pv] = append(out[q.pv], v.ID)
				fresh[k] = append(fresh[k], v.ID)
			}
			if r.NextPageToken != "" && q.pages+1 < maxPages {
				queue = append(queue, osvPending{pv: q.pv, token: r.NextPageToken, pages: q.pages + 1})
			}
		}
	}
	c.putOSVCache(ctx, eco, fresh)
	return out, nil
}

type osvPending struct {
	pv    pkgVer
	token string // next page
	pages int
}

// putOSVCache stores the complete results in fresh, leaving out package
// versions with pages still queued or in a request that failed.
func (c *Client) putOSVCache(ctx context.Context, eco string, fresh map[store.OSVKey][]string, unfinished ...[]osvPending) {
	for _, l := range unfinished {
		for _, q := range l {
			delete(fresh, store.OSVKey{Name: q.pv.name, Version: q.pv.version})
		}
	}
	if len(fresh) > 0 {
		_ = c.Store.PutOSVCache(ctx, eco, fresh)
	}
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
	Affected         []struct {
		Package struct {
			Ecosystem string `json:"ecosystem"`
			Name      string `json:"name"`
		} `json:"package"`
		Ranges []struct {
			Events []map[string]string `json:"events"`
		} `json:"ranges"`
	} `json:"affected"`
}

// Details returns vuln metadata, from cache when fresh.
func (c *Client) Details(ctx context.Context, id string) (*store.Vuln, error) {
	if v, ok := c.Store.VulnFresh(ctx, id, vulnTTL); ok {
		return v, nil
	}
	v := &store.Vuln{ID: id, URL: vulnURL(id), Fixes: map[string]string{}}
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
	if v.Fixes == nil {
		v.Fixes = map[string]string{}
	}
	for _, a := range o.Affected {
		for _, r := range a.Ranges {
			for _, e := range r.Events {
				if f := e["fixed"]; f != "" && a.Package.Name != "" {
					v.Fixes[a.Package.Ecosystem+"/"+a.Package.Name] = f
				}
			}
		}
	}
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
	// Evaluated is how many installed packages were checked against OSV.
	Evaluated int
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

// EvaluateHost matches every installed package against OSV. A vuln in a
// package with a pending upgrade is "fixed" when the upgrade removes it; any
// other is "unoffered" when the distro has released a fix the host is not
// offered (held back, a missing repo, a later point release) and "open" when
// there is no fix yet. Advisory CVEs reported by the package manager (dnf
// updateinfo, Windows Update) are added as "fixed". Oracle Linux hosts are
// also matched against Oracle's OVAL errata feed. Network problems become
// warnings.
func (c *Client) EvaluateHost(ctx context.Context, h Host) *Evaluation {
	eco, updates := h.Ecosystem, h.Updates
	ev := &Evaluation{Vulns: map[string]*store.Vuln{}}
	seen := map[[2]string]int{}
	qnames := map[int]string{} // link index -> the OSV package name, for its fixed version
	link := func(l store.UpdateVuln) int {
		k := [2]string{l.Package, l.VulnID}
		if i, ok := seen[k]; ok {
			// a later source may know more: an advisory marks it fixed
			if l.Status == store.VulnFixed && ev.Links[i].Status != store.VulnFixed {
				ev.Links[i].Status, ev.Links[i].Fix = l.Status, l.Fix
			}
			return -1
		}
		seen[k] = len(ev.Links)
		ev.Links = append(ev.Links, l)
		return len(ev.Links) - 1
	}
	simple := func(pkg, id, status string) { link(store.UpdateVuln{Package: pkg, VulnID: id, Status: status}) }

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
		qname := func(name, source string) string {
			if bySource && source != "" {
				return source
			}
			return name
		}
		upgrade := map[string]collect.Update{}
		for _, u := range updates {
			if u.Action != "upgrade" || u.Installed == "" || u.Candidate == "" {
				continue
			}
			upgrade[u.Name] = u
			add(pkgVer{qname(u.Name, u.Source), u.Installed})
			add(pkgVer{qname(u.Name, u.Source), u.Candidate})
		}
		for _, p := range h.Packages {
			if _, ok := upgrade[p.Name]; !ok {
				add(pkgVer{qname(p.Name, p.Source), p.Version})
			}
		}
		ev.Evaluated = len(h.Packages)
		res, err := c.queryBatch(ctx, eco, pvs)
		if err != nil {
			ev.Warnings = append(ev.Warnings, "OSV query failed: "+err.Error())
		}
		for _, u := range updates {
			if _, ok := upgrade[u.Name]; !ok {
				continue
			}
			q := qname(u.Name, u.Source)
			after := map[string]bool{}
			for _, id := range res[pkgVer{q, u.Candidate}] {
				after[id] = true
			}
			for _, id := range res[pkgVer{q, u.Installed}] {
				if after[id] {
					if i := link(store.UpdateVuln{Package: u.Name, VulnID: id, Status: store.VulnOpen, Version: u.Installed}); i >= 0 {
						qnames[i] = q
					}
				} else {
					link(store.UpdateVuln{Package: u.Name, VulnID: id, Status: store.VulnFixed, Version: u.Installed, Fix: u.Candidate})
				}
			}
		}
		for _, p := range h.Packages {
			if _, ok := upgrade[p.Name]; ok {
				continue
			}
			q := qname(p.Name, p.Source)
			for _, id := range res[pkgVer{q, p.Version}] {
				if i := link(store.UpdateVuln{Package: p.Name, VulnID: id, Status: store.VulnOpen, Version: p.Version}); i >= 0 {
					qnames[i] = q
				}
			}
		}
	}
	for _, u := range updates {
		for _, cve := range u.CVEs {
			if cve = strings.TrimSpace(cve); cve != "" {
				link(store.UpdateVuln{Package: u.Name, VulnID: cve, Status: store.VulnFixed, Version: u.Installed, Fix: u.Candidate})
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
			oracleLinks(idx, h.Packages, updates, simple)
		}
	}

	ids := map[string]bool{}
	for _, l := range ev.Links {
		ids[l.VulnID] = true
	}
	c.fetchDetails(ctx, ids, ev)
	// an open vuln the distro has fixed is a fix this host is not offered
	for i, q := range qnames {
		l := &ev.Links[i]
		if l.Status != store.VulnOpen {
			continue
		}
		if v := ev.Vulns[l.VulnID]; v != nil {
			if f := fixFor(v.Fixes, eco, q); f != "" {
				l.Status, l.Fix = store.VulnUnoffered, f
			}
		}
	}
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

// fixFor is the version fixing pkg in ecosystem eco, matching a record
// that names the ecosystem a little differently ("Ubuntu:22.04:LTS").
func fixFor(fixes map[string]string, eco, pkg string) string {
	if f := fixes[eco+"/"+pkg]; f != "" {
		return f
	}
	for k, f := range fixes {
		e, name, _ := strings.Cut(k, "/")
		if name == pkg && (strings.HasPrefix(e, eco+":") || strings.HasPrefix(eco, e+":")) {
			return f
		}
	}
	return ""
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
