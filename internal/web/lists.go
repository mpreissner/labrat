package web

import (
	"context"
	"net/http"
	"net/url"
	"sort"
	"strings"
	"time"

	"github.com/mpreissner/labrat/internal/patch"
	"github.com/mpreissner/labrat/internal/risk"
	"github.com/mpreissner/labrat/internal/store"
)

// The Datacenter list tabs (Hosts, Vulnerabilities, Containers, Tasks) are
// filtered and sorted by query parameters, so every view has a URL that can
// be linked, bookmarked and reloaded.

// listKeys are the query parameters a list tab keeps in its links.
var listKeys = []string{"q", "f", "sort", "src", "inert", "kev", "fix", "sev", "status", "kind", "class", "managed"}

// query is a list tab's filter state. Its methods build absolute links
// ("/?tab=..."), which work from / and from /jobs/{id} alike.
type query struct {
	tab  string
	vals url.Values
}

func newQuery(r *http.Request, tab string) *query {
	q := &query{tab: tab, vals: url.Values{}}
	in := r.URL.Query()
	for _, k := range listKeys {
		if v := strings.TrimSpace(in.Get(k)); v != "" {
			q.vals.Set(k, v)
		}
	}
	return q
}

// Get returns the value of k.
func (q *query) Get(k string) string { return q.vals.Get(k) }

// Is reports whether k is v.
func (q *query) Is(k, v string) bool { return q.vals.Get(k) == v }

// Href links to this tab with the pairs k1, v1, k2, v2... set over the
// current filters; an empty value drops its key.
func (q *query) Href(kv ...string) string {
	vals := url.Values{}
	for k, v := range q.vals {
		vals[k] = v
	}
	for i := 0; i+1 < len(kv); i += 2 {
		if kv[i+1] == "" {
			vals.Del(kv[i])
		} else {
			vals.Set(kv[i], kv[i+1])
		}
	}
	h := "/?tab=" + q.tab
	if q.tab == "summary" {
		h = "/"
	}
	if e := vals.Encode(); e != "" {
		if q.tab == "summary" {
			return h + "?" + e
		}
		h += "&" + e
	}
	return h
}

// Toggle links with k set to v, or without k when it already is v.
func (q *query) Toggle(k, v string) string {
	if q.Is(k, v) {
		return q.Href(k, "")
	}
	return q.Href(k, v)
}

// Sort links sorted by key, reversed when it already is.
func (q *query) Sort(key string) string {
	if q.Get("sort") == key {
		return q.Href("sort", "-"+key)
	}
	return q.Href("sort", key)
}

// SortMark shows whether the list is sorted by key and which way.
func (q *query) SortMark(key string) string {
	switch q.Get("sort") {
	case key:
		return " ▾"
	case "-" + key:
		return " ▴"
	}
	return ""
}

// sortKey splits a sort parameter into its key and whether it is reversed.
func sortKey(s string) (string, bool) {
	if strings.HasPrefix(s, "-") {
		return s[1:], true
	}
	return s, false
}

func sevOf(score float64) string {
	switch {
	case score >= 9:
		return "critical"
	case score >= 7:
		return "high"
	case score >= 4:
		return "medium"
	case score > 0:
		return "low"
	}
	return "none"
}

// ---- hosts ----

// staleAfter: a host whose last scan is older than this counts as stale.
const staleAfter = 24 * time.Hour

// hostItem is a row of a hosts table: the host and its exposure.
type hostItem struct {
	*store.Host
	X   *hostExposure // nil when out of scope or not scanned
	Sec int           // pending security updates, from the host's history
}

// hostsTable is what the hoststable template draws. Q is nil where the
// table cannot be sorted (a node's Guests tab).
type hostsTable struct {
	Rows []hostItem
	Q    *query
}

func hostItems(hosts []*store.Host) []hostItem {
	out := make([]hostItem, len(hosts))
	for i, h := range hosts {
		out[i] = hostItem{Host: h}
		if h.InScope() && h.Scan != nil {
			x := scanExposureOf(h)
			out[i].X = &x
		}
	}
	return out
}

// hostFilters are the Hosts tab's chips: key, label.
var hostFilters = [][2]string{
	{"actionable", "fixable now"}, {"kev", "known exploited"}, {"security", "security updates"}, {"fixable", "fixable vulns"}, {"updates", "pending updates"},
	{"risk", "high patch risk"}, {"reboot", "need reboot"}, {"failed", "failed services"},
	{"stale", "stale scans"}, {"unscanned", "not scanned"},
}

// withSecurity sets the pending security updates of items.
func withSecurity(items []hostItem, sec map[string]store.SecPending) []hostItem {
	for i := range items {
		items[i].Sec = sec[items[i].ID].Count
	}
	return items
}

func (it hostItem) stale(now time.Time) bool {
	return it.Scan == nil || now.Sub(time.Unix(it.Scan.FinishedAt, 0)) > staleAfter
}

func (it hostItem) matches(f string, now time.Time) bool {
	sc := it.Scan
	switch f {
	case "":
		return true
	case "unscanned":
		return sc == nil
	case "stale":
		return it.stale(now)
	}
	if sc == nil {
		return false
	}
	switch f {
	case "kev":
		return it.X != nil && it.X.Value.KEV > 0
	case "actionable":
		// something to do now: a fixable-now share worth a band, or a known
		// exploited finding to fix or mitigate
		return it.X != nil && (it.X.Fix.Expected >= risk.BandLow || it.X.Value.KEV > 0)
	case "security":
		return it.Sec > 0
	case "fixable":
		return sc.VulnFixable > 0
	case "updates":
		return sc.UpdateCount > 0
	case "risk":
		return sc.RiskBand == "high" || sc.RiskBand == "critical"
	case "reboot":
		return sc.RebootRequired
	case "failed":
		return len(sc.FailedServices) > 0
	}
	return true
}

func (it hostItem) text(q string) bool {
	if q == "" {
		return true
	}
	hay := strings.ToLower(it.Name + " " + it.ID + " " + it.Node)
	if it.Scan != nil {
		hay += " " + strings.ToLower(it.Scan.OSName+" "+it.Scan.Platform)
	}
	return strings.Contains(hay, strings.ToLower(q))
}

// filterHosts applies the Hosts tab's filter, text and sort.
func filterHosts(items []hostItem, q *query, now time.Time) []hostItem {
	var out []hostItem
	for _, it := range items {
		if it.matches(q.Get("f"), now) && it.text(q.Get("q")) {
			out = append(out, it)
		}
	}
	key, rev := sortKey(q.Get("sort"))
	num := func(it hostItem) float64 {
		sc := it.Scan
		if sc == nil {
			return -1
		}
		switch key {
		case "exposure":
			if it.X == nil {
				return -1
			}
			return float64(it.X.Value.KEV)*1e6 + it.X.Value.Expected
		case "updates":
			return float64(sc.UpdateCount)
		case "risk":
			return float64(sc.RiskScore)
		case "vulns":
			return float64(sc.VulnFixable)
		case "kev":
			return float64(sc.VulnKEV)
		case "cvss":
			return sc.MaxCVSS
		case "scan":
			return float64(sc.FinishedAt)
		}
		return 0
	}
	sort.SliceStable(out, func(i, j int) bool {
		a, b := out[i], out[j]
		if key == "" || key == "name" {
			if rev {
				return strings.ToLower(a.Name) > strings.ToLower(b.Name)
			}
			return strings.ToLower(a.Name) < strings.ToLower(b.Name)
		}
		if na, nb := num(a), num(b); na != nb {
			return (na > nb) != rev // biggest first
		}
		return a.Name < b.Name
	})
	return out
}

// ---- vulnerabilities ----

// filterVulns applies the Vulnerabilities tab's filters and sort to the
// roll-up, then keeps at most maxRollup rows; it returns how many it cut.
func filterVulns(roll []*rollVuln, q *query) ([]*rollVuln, int) {
	var out []*rollVuln
	for _, v := range roll {
		if q.Is("kev", "1") && !v.KEV {
			continue
		}
		switch q.Get("fix") {
		case "fixable":
			if v.Fixed == 0 {
				continue
			}
		case "awaiting":
			if v.Awaiting == 0 {
				continue
			}
		case "open":
			if v.Unfixed() == 0 {
				continue
			}
		}
		if s := q.Get("sev"); s != "" && vulnSev(v) != s {
			continue
		}
		if t := strings.ToLower(q.Get("q")); t != "" {
			hay := strings.ToLower(v.ID + " " + strings.Join(v.CVEs, " ") + " " + strings.Join(v.Packages, " ") + " " + v.Summary)
			for _, h := range v.Hosts {
				hay += " " + strings.ToLower(h.Name+" "+h.Container)
			}
			if !strings.Contains(hay, t) {
				continue
			}
		}
		out = append(out, v)
	}
	key, rev := sortKey(q.Get("sort"))
	if key != "" {
		num := func(v *rollVuln) float64 {
			switch key {
			case "exposure":
				if v.KEV {
					return 2
				}
				return v.EPSS
			case "epss":
				return v.EPSS
			case "hosts":
				return float64(len(v.Hosts))
			case "cvss":
				return v.CVSSScore
			}
			return 0
		}
		sort.SliceStable(out, func(i, j int) bool {
			if na, nb := num(out[i]), num(out[j]); na != nb {
				return (na > nb) != rev
			}
			return false
		})
	}
	more := 0
	if len(out) > maxRollup {
		more = len(out) - maxRollup
		out = out[:maxRollup]
	}
	return out, more
}

// vulnSev is a vuln's severity: from its CVSS score, else the one it was
// published with.
func vulnSev(v *rollVuln) string {
	if v.CVSSScore > 0 {
		return sevOf(v.CVSSScore)
	}
	switch s := strings.ToLower(v.Severity); s {
	case "critical", "high", "medium", "low":
		return s
	case "moderate":
		return "medium"
	}
	return "none"
}

// ---- containers ----

// containerItem is a row of the Datacenter Containers tab.
type containerItem struct {
	containerView
	Host    *store.Host
	X       risk.Value
	Band    string // empty when it has no exposure
	Managed string // compose | podman | run
}

// Href is the container's page.
func (c containerItem) Href() string { return "/hosts/" + c.Host.ID + "/containers/" + c.ID }

func managedBy(c store.Container) string {
	switch {
	case c.Project != "":
		return "compose"
	case c.Runtime == "podman":
		return "podman"
	}
	return "run"
}

// containerItems lists the containers of every in-scope, scanned host.
func (s *Server) containerItems(ctx context.Context, hosts []*store.Host) ([]containerItem, error) {
	score := patch.NewContainerScorer(s.Store)
	var out []containerItem
	for _, h := range hosts {
		if !h.InScope() || h.Scan == nil {
			continue
		}
		cs, err := s.Store.Containers(ctx, h.Scan.ID)
		if err != nil {
			return nil, err
		}
		vs, err := s.containerViews(ctx, h.ID, cs)
		if err != nil {
			return nil, err
		}
		for _, v := range vs {
			it := containerItem{containerView: v, Host: h, X: score.Value(ctx, v.Container), Managed: managedBy(v.Container)}
			if !it.X.IsZero() {
				it.Band = it.X.Band()
			}
			out = append(out, it)
		}
	}
	return out, nil
}

// filterContainers applies the Containers tab's filters and sort.
func filterContainers(items []containerItem, q *query) []containerItem {
	var out []containerItem
	for _, it := range items {
		if st := q.Get("status"); st != "" && it.UpdateStatus != st {
			continue
		}
		if cl := q.Get("class"); cl != "" && it.UpdateClass != cl {
			continue
		}
		if m := q.Get("managed"); m != "" && it.Managed != m {
			continue
		}
		if q.Is("kev", "1") && it.X.KEV == 0 {
			continue
		}
		if t := strings.ToLower(q.Get("q")); t != "" &&
			!strings.Contains(strings.ToLower(it.Name+" "+it.ImageRef+" "+it.Host.Name+" "+it.Project), t) {
			continue
		}
		out = append(out, it)
	}
	key, rev := sortKey(q.Get("sort"))
	str := func(it containerItem) string {
		switch key {
		case "host":
			return strings.ToLower(it.Host.Name + "/" + it.Name)
		case "image":
			return strings.ToLower(it.ImageRef)
		}
		return strings.ToLower(it.Name)
	}
	sort.SliceStable(out, func(i, j int) bool {
		a, b := out[i], out[j]
		switch key {
		case "name", "host", "image":
			if sa, sb := str(a), str(b); sa != sb {
				return (sa < sb) != rev
			}
			return false
		case "cves":
			if a.VulnTotal != b.VulnTotal {
				return (a.VulnTotal > b.VulnTotal) != rev
			}
		}
		// default: most exposed first
		va, vb := float64(a.X.KEV)*1e6+a.X.Expected, float64(b.X.KEV)*1e6+b.X.Expected
		if va != vb {
			return (va > vb) != rev
		}
		return str(a) < str(b)
	})
	return out
}
