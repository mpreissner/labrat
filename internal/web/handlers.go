package web

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"html/template"
	"net/http"
	"net/url"
	"path"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/mpreissner/labrat/internal/containers"
	"github.com/mpreissner/labrat/internal/llm"
	"github.com/mpreissner/labrat/internal/patch"
	"github.com/mpreissner/labrat/internal/pve"
	"github.com/mpreissner/labrat/internal/risk"
	"github.com/mpreissner/labrat/internal/store"
)

var funcs = template.FuncMap{
	"ago":  ago,
	"vtag": versionTag,
	"ts": func(ts int64) string {
		if ts == 0 {
			return "—"
		}
		return time.Unix(ts, 0).Format("2006-01-02 15:04:05")
	},
	// clock is a compact time for the task pane: today's times without the date.
	"clock": func(ts int64) string {
		if ts == 0 {
			return ""
		}
		t := time.Unix(ts, 0)
		if time.Since(t) < 20*time.Hour {
			return t.Format("15:04:05")
		}
		return t.Format("Jan 2 15:04")
	},
	"dur": func(a, b int64) string {
		if a == 0 || b == 0 {
			return ""
		}
		return (time.Duration(b-a) * time.Second).String()
	},
	"join":  strings.Join,
	"mul":   func(a, b int) int { return a * b },
	"split": func(s string) []string { return strings.Split(s, "|") },
	"pct":   func(f float64) string { return fmt.Sprintf("%.1f%%", f*100) },
	"f1":    func(f float64) string { return fmt.Sprintf("%.1f", f) },
	"band": func(b string) string {
		switch b {
		case "low", "medium", "high", "critical", "none", "unknown":
			return b
		}
		return "unknown"
	},
	"sev":  sevOf,
	"list": func(xs ...string) []string { return xs },
	// th builds a sortable column header for the sorth template; q may be nil.
	"th": func(q *query, key, label string, num bool) map[string]any {
		return map[string]any{"Q": q, "Key": key, "Label": label, "Num": num}
	},
	"hostURL": func(id string) string { return "/hosts/" + id },
	// xp formats an expected count of exploitable vulnerabilities.
	"xp": risk.FormatExpected,
	// optsummary describes a job's patch set, e.g. "security, 12 packages".
	"optsummary": func(raw string) string { return patch.ParseOptions(raw).Summary() },
}

func hostIDFromPath(r *http.Request) (string, error) {
	kind, name := r.PathValue("kind"), r.PathValue("name")
	switch kind {
	case "qemu", "lxc", "node":
	default:
		return "", store.ErrNotFound
	}
	if name == "" || strings.Contains(name, "/") {
		return "", store.ErrNotFound
	}
	return kind + "/" + name, nil
}

// versionTag is the build version as the header shows it: v0.2.1 for a
// release, the short commit for a CI build, otherwise as built (dev).
func versionTag(v string) string {
	switch {
	case v == "":
		return "dev"
	case v[0] >= '0' && v[0] <= '9':
		return "v" + v
	case strings.HasPrefix(v, "ci-") && len(v) > 10:
		return v[:10]
	}
	return v
}

func ago(ts int64) string {
	if ts == 0 {
		return "never"
	}
	d := time.Since(time.Unix(ts, 0))
	switch {
	case d < time.Minute:
		return "just now"
	case d < time.Hour:
		return fmt.Sprintf("%dm ago", int(d.Minutes()))
	case d < 48*time.Hour:
		return fmt.Sprintf("%dh ago", int(d.Hours()))
	default:
		return fmt.Sprintf("%dd ago", int(d.Hours()/24))
	}
}

// ---- dashboard ----

type totals struct {
	InScope, Updates, Fixable, KEV, FixKEV, High, Reboot, Unscanned, Failed int
}

// addExposure counts a host's fixable-now and known-exploited findings.
func (t *totals) addExposure(e risk.Exposure) {
	t.Fixable += fixNow(e)
	t.KEV += e.KEV()
	t.FixKEV += e.Fixable().KEV
}

func sortHosts(hosts []*store.Host) {
	score := func(h *store.Host) int {
		if h.Scan == nil {
			return -1
		}
		return h.Scan.RiskScore
	}
	sort.SliceStable(hosts, func(i, j int) bool {
		a, b := hosts[i], hosts[j]
		if a.InScope() != b.InScope() {
			return a.InScope()
		}
		if score(a) != score(b) {
			return score(a) > score(b)
		}
		return a.Name < b.Name
	})
}

func (s *Server) dashboard(w http.ResponseWriter, r *http.Request) {
	hosts, err := s.Store.Hosts(r.Context())
	if err != nil {
		s.fail(w, r, err)
		return
	}
	sortHosts(hosts)
	var t totals
	var scoped, other []*store.Host
	for _, h := range hosts {
		if !h.InScope() {
			other = append(other, h)
			continue
		}
		scoped = append(scoped, h)
		t.InScope++
		if h.Scan == nil {
			t.Unscanned++
			continue
		}
		t.Updates += h.Scan.UpdateCount
		t.addExposure(risk.ParseExposure(h.Scan.Exposure))
		if h.Scan.RiskBand == "high" || h.Scan.RiskBand == "critical" {
			t.High++
		}
		if h.Scan.RebootRequired {
			t.Reboot++
		}
		if len(h.Scan.FailedServices) > 0 {
			t.Failed++
		}
	}
	s.datacenter(w, r, hosts, scoped, other, t)
}

var jobStatuses = []string{"running", "queued", "ok", "degraded", "failed", "rolled-back", "cancelled"}

// datacenter renders the Datacenter workspace; /jobs and /jobs/{id} show it
// on the Tasks tab.
func (s *Server) datacenter(w http.ResponseWriter, r *http.Request, hosts, scoped, other []*store.Host, t totals) {
	ctx := r.Context()
	tabs := []tab{{"summary", "Dashboard", 0}, {"hosts", "Hosts", len(scoped)}, {"vulns", "Vulnerabilities", 0}, {"containers", "Containers", 0}, {"tasks", "Tasks", 0}}
	sel := pickTab(r, tabs)
	var openJob int64
	if strings.HasPrefix(r.URL.Path, "/jobs/") {
		sel = "tasks"
		openJob, _ = strconv.ParseInt(r.PathValue("id"), 10, 64)
	}
	q := newQuery(r, sel)
	data := map[string]any{
		"Title": "Datacenter", "Tabs": tabs, "Tab": sel, "Other": other, "T": t,
		"PVE": s.PVE != nil, "OpenJob": openJob, "Q": q,
		// absolute links: the same tabs show on / and on /jobs/{id}, where a
		// bare ?tab= would stay on the job.
		"TabHrefs":  map[string]string{"summary": "/", "hosts": "/?tab=hosts", "vulns": "/?tab=vulns", "containers": "/?tab=containers", "tasks": "/?tab=tasks"},
		"HostCount": len(scoped),
	}
	if n, err := s.containerCount(ctx, scoped); err == nil && n > 0 {
		tabs[3].Count = n
	}
	switch sel {
	case "hosts":
		sec, _ := s.Store.SecurityPending(ctx, hostIDs(scoped))
		data["Hosts"] = hostsTable{Rows: filterHosts(withSecurity(hostItems(scoped), sec), q, time.Now()), Q: q}
		data["HostFilters"] = hostFilters
	case "summary":
		active, recent := s.activity(ctx)
		data["Active"], data["Recent"], data["Waiting"] = active, recent, s.Runner.Waiting()
		x := exposureRollup(hosts)
		for i := range x.Top {
			if tr := s.historyTrends(ctx, []string{x.Top[i].ID}); tr != nil {
				x.Top[i].Spark = tr.Score.Spark
			}
		}
		ids := hostIDs(scoped)
		tr := s.historyTrends(ctx, ids)
		sec, _ := s.Store.SecurityPending(ctx, ids)
		jobs, _ := s.Store.Jobs(ctx, "", 500)
		data["X"], data["Shares"] = x, shares(x)
		data["KPIs"] = dcKPIs(t, x, tr, sec, scoped, time.Now())
		data["Chart"] = s.chart(ctx, ids, jobs, chartRange(r.URL.Query().Get("range")), "/")
		data["ScoringBanner"] = s.scoringBanner(ctx)
	case "vulns":
		src := r.URL.Query().Get("src")
		if src != srcOS && src != srcContainer {
			src = ""
		}
		showInert := r.URL.Query().Get("inert") == "1"
		roll, inert, err := s.vulnRollup(ctx, hosts, src, showInert)
		if err != nil {
			s.fail(w, r, err)
			return
		}
		roll, more := filterVulns(roll, q)
		data["Roll"], data["RollMore"], data["Src"], data["Inert"], data["ShowInert"] = roll, more, src, inert, showInert
		data["Sevs"] = []string{"critical", "high", "medium", "low"}
	case "containers":
		items, err := s.containerItems(ctx, hosts)
		if err != nil {
			s.fail(w, r, err)
			return
		}
		data["Containers"], data["ContainerTotal"] = filterContainers(items, q), len(items)
	case "tasks":
		data["Title"] = "Tasks"
		jobs, err := s.Store.Jobs(ctx, "", 200)
		if err != nil {
			s.fail(w, r, err)
			return
		}
		st, kind := r.URL.Query().Get("status"), r.URL.Query().Get("kind")
		var kinds []string
		var shown []*store.Job
		for _, j := range jobs {
			if !contains(kinds, j.Kind) {
				kinds = append(kinds, j.Kind)
			}
			if (st == "" || j.Status == st) && (kind == "" || j.Kind == kind) {
				shown = append(shown, j)
			}
		}
		sort.Strings(kinds)
		data["Jobs"], data["Kinds"], data["Statuses"], data["FStatus"], data["FKind"] = shown, kinds, jobStatuses, st, kind
	}
	s.render(w, r, "ws_datacenter.html", data)
}

func (s *Server) activeJobs(ctx context.Context) []*store.Job {
	jobs, _ := s.Store.Jobs(ctx, "", 200)
	var out []*store.Job
	for _, j := range jobs {
		if !j.Done() {
			out = append(out, j)
		}
	}
	return out
}

func (s *Server) activeFragment(w http.ResponseWriter, r *http.Request) {
	active, recent := s.activity(r.Context())
	s.fragment(w, http.StatusOK, "ws_datacenter.html", "active", map[string]any{"Active": active, "Recent": recent, "Waiting": s.Runner.Waiting()})
}

func (s *Server) syncInventory(w http.ResponseWriter, r *http.Request) {
	ctx, cancel := context.WithTimeout(r.Context(), 30*time.Second)
	defer cancel()
	n, err := s.Runner.SyncInventory(ctx)
	if err != nil {
		redirectMsg(w, r, "/", "err", err.Error())
		return
	}
	redirectMsg(w, r, "/", "msg", fmt.Sprintf("Inventory synced: %d hosts", n))
}

func (s *Server) scanAll(w http.ResponseWriter, r *http.Request) {
	n, err := s.Runner.ScanAll(r.Context(), r.FormValue("refresh") != "0")
	if err != nil {
		redirectMsg(w, r, "/", "err", err.Error())
		return
	}
	redirectMsg(w, r, "/", "msg", fmt.Sprintf("Queued %d scans", n))
}

// ---- host ----

type hostDetail struct {
	Host    *store.Host
	Updates []store.Update
	Vulns   []*store.Vuln
	Jobs    []*store.Job
	Review  *llm.Review
	// Evals holds the cached per-update LLM evaluation for the configured
	// model, aligned with Updates; nil when there are none.
	Evals     []*store.UpdateEval
	LastError *store.Scan
	// Containers seen by the latest scan; ImageVulns holds the worst
	// findings per image ID (at most maxImageVulns), ImageVulnMore the rest's count.
	Containers    []store.Container
	CViews        []containerView
	CSum          containerSummary
	ImageVulns    map[string][]store.ImageVuln
	ImageVulnMore map[string]int
}

const maxImageVulns = 200

// markInert flags the findings that count for nothing on this host: kernel
// headers, and kernels in a container, which boots none of its own.
func markInert(vs []*store.Vuln, inContainer bool) {
	for _, v := range vs {
		v.Inert = risk.InertAll(v.Packages, inContainer)
	}
}

func countInert(vs []*store.Vuln) (n int) {
	for _, v := range vs {
		if v.Inert != "" {
			n++
		}
	}
	return n
}

// hideInert drops inert findings and returns how many it dropped.
func hideInert(vs []*store.Vuln) ([]*store.Vuln, int) {
	out, n := vs[:0:0], 0
	for _, v := range vs {
		if v.Inert != "" {
			n++
			continue
		}
		out = append(out, v)
	}
	return out, n
}

func (s *Server) loadHost(ctx context.Context, id string) (*hostDetail, error) {
	h, err := s.Store.Host(ctx, id)
	if err != nil {
		return nil, err
	}
	d := &hostDetail{Host: h}
	if h.Scan != nil {
		if d.Updates, err = s.Store.Updates(ctx, h.Scan.ID); err != nil {
			return nil, err
		}
		if d.Vulns, err = s.Store.ScanVulns(ctx, h.Scan.ID); err != nil {
			return nil, err
		}
		markInert(d.Vulns, h.Kind == "lxc")
		if d.Containers, err = s.Store.Containers(ctx, h.Scan.ID); err != nil {
			return nil, err
		}
		if d.CViews, err = s.containerViews(ctx, id, d.Containers); err != nil {
			return nil, err
		}
		d.CSum = summarizeContainers(d.CViews)
		d.ImageVulns, d.ImageVulnMore = map[string][]store.ImageVuln{}, map[string]int{}
		for _, c := range d.Containers {
			if _, ok := d.ImageVulns[c.ImageID]; ok || !c.Scanned {
				continue
			}
			vs, err := s.Store.ImageVulns(ctx, c.ImageID)
			if err != nil {
				return nil, err
			}
			if len(vs) > maxImageVulns {
				d.ImageVulnMore[c.ImageID] = len(vs) - maxImageVulns
				vs = vs[:maxImageVulns]
			}
			d.ImageVulns[c.ImageID] = vs
		}
		if d.Evals, err = s.updateEvals(ctx, h.Scan, d.Updates); err != nil {
			return nil, err
		}
		if h.Scan.LLMReview != "" {
			var rv llm.Review
			if json.Unmarshal([]byte(h.Scan.LLMReview), &rv) == nil {
				d.Review = &rv
			}
		}
	}
	if sc, err := s.Store.LatestScanAttempt(ctx, id); err == nil && sc.Status == "failed" && (h.Scan == nil || sc.ID > h.Scan.ID) {
		d.LastError = sc
	}
	if d.Jobs, err = s.Store.Jobs(ctx, id, 15); err != nil {
		return nil, err
	}
	return d, nil
}

func (s *Server) hostPage(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	id, err := hostIDFromPath(r)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	d, err := s.loadHost(ctx, id)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	h := d.Host
	isNode := h.Kind == "node"
	showInert := r.URL.Query().Get("inert") == "1"
	var inert int
	if showInert {
		for _, v := range d.Vulns {
			if v.Inert != "" {
				inert++
			}
		}
	} else {
		d.Vulns, inert = hideInert(d.Vulns)
	}
	var guests []*store.Host
	var roll totals
	var nodeX *nodeExposure
	if isNode {
		all, err := s.Store.Hosts(ctx)
		if err != nil {
			s.fail(w, r, err)
			return
		}
		nodeX = exposureRollup(all).Nodes[nodeName(h)]
		sortHosts(all)
		for _, g := range all {
			if g.Kind == "node" || g.Node != nodeName(h) {
				continue
			}
			guests = append(guests, g)
			if !g.InScope() {
				continue
			}
			roll.InScope++
			if g.Scan == nil {
				roll.Unscanned++
				continue
			}
			roll.Updates += g.Scan.UpdateCount
			roll.addExposure(risk.ParseExposure(g.Scan.Exposure))
			if g.Scan.RebootRequired {
				roll.Reboot++
			}
			if len(g.Scan.FailedServices) > 0 {
				roll.Failed++
			}
		}
	}
	tabs := []tab{{"summary", "Summary", 0}}
	if isNode {
		tabs = append(tabs, tab{"guests", "Guests", len(guests)})
	}
	if h.Scan != nil {
		tabs = append(tabs, tab{"updates", "Updates", len(d.Updates)})
	}
	if len(d.Vulns) > 0 || inert > 0 {
		tabs = append(tabs, tab{"vulns", "Vulnerabilities", len(d.Vulns) - countInert(d.Vulns)})
	}
	if len(d.Containers) > 0 {
		tabs = append(tabs, tab{"containers", "Containers", len(d.Containers)})
	}
	if !isNode {
		tabs = append(tabs, tab{"snapshots", "Snapshots", 0})
	}
	tabs = append(tabs, tab{"tasks", "Tasks", 0}, tab{"options", "Options", 0})
	sel := pickTab(r, tabs)

	active, busy := s.Store.ActiveJob(ctx, id)
	// An LLM review does not block the other actions: starting one cancels
	// the review after the user confirms.
	reviewing := busy && active.Kind == patch.KindReview
	data := map[string]any{
		"Title": h.Name, "D": d, "Tabs": tabs, "Tab": sel, "Guests": hostsTable{Rows: hostItems(guests)}, "Roll": roll, "NodeX": nodeX,
		"Busy": busy && !reviewing, "Reviewing": reviewing, "ActiveJob": active, "LLM": s.llmEnabled(ctx),
		"SelfHost": s.Runner.IsSelfHost(id), "SelfLimits": selfLimits, "Inert": inert, "ShowInert": showInert,
		"Sets": map[string]int{
			store.SetAll:      len(d.Updates),
			store.SetSecurity: len(store.FilterSet(d.Updates, store.SetSecurity)),
			store.SetFeature:  len(store.FilterSet(d.Updates, store.SetFeature)),
		},
	}
	if h.Scan != nil {
		data["HX"] = risk.ParseExposure(h.Scan.Exposure)
		tr := s.historyTrends(ctx, []string{h.ID})
		data["Trend"] = tr
		sec, _ := s.Store.SecurityPending(ctx, []string{h.ID})
		data["KPIs"] = hostKPIs(h, tr, sec[h.ID], time.Now())
		if sel == "summary" {
			jobs, _ := s.Store.Jobs(ctx, h.ID, 200)
			days := chartRange(r.URL.Query().Get("range"))
			data["Chart"] = s.chart(ctx, []string{h.ID}, jobs, days, "/hosts/"+h.ID)
			rows, _ := s.Store.HostDays(ctx, h.ID, store.Day(time.Now().AddDate(0, 0, -(days-1))))
			data["Changes"] = bandChanges(rows, jobs)
		}
	}
	if isNode {
		data["NodeKPIs"] = nodeKPIs(h, len(guests), roll)
	}
	switch sel {
	case "snapshots":
		// Only this tab talks to Proxmox.
		data["Snapshots"], data["SnapErr"] = s.labratSnapshots(ctx, h)
	case "tasks":
		jobs, err := s.hostJobs(ctx, h, guests)
		if err != nil {
			s.fail(w, r, err)
			return
		}
		data["Jobs"] = jobs
	}
	s.render(w, r, "ws_host.html", data)
}

// selfLimits is the tooltip of the "labrat runs here" badge.
const selfLimits = "labrat runs on this host, so it applies updates here without rebooting and without restarting services, " +
	"never rolls it back, and never updates, removes or bumps its own container"

// labratSnapshots lists the guest's labrat snapshots, newest first.
func (s *Server) labratSnapshots(ctx context.Context, h *store.Host) ([]pve.Snapshot, string) {
	if s.PVE == nil || !h.Present {
		return nil, ""
	}
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	all, err := s.PVE.Snapshots(ctx, h.Kind, h.Node, h.VMID)
	var snaps []pve.Snapshot
	for _, sn := range all {
		if strings.HasPrefix(sn.Name, patch.SnapshotPrefix) {
			snaps = append(snaps, sn)
		}
	}
	sort.Slice(snaps, func(i, j int) bool { return snaps[i].Name > snaps[j].Name })
	if err != nil {
		return snaps, err.Error()
	}
	return snaps, ""
}

// hostJobs returns a guest's jobs, or a node's and its guests'.
func (s *Server) hostJobs(ctx context.Context, h *store.Host, guests []*store.Host) ([]*store.Job, error) {
	if h.Kind != "node" {
		return s.Store.Jobs(ctx, h.ID, 100)
	}
	ids := map[string]bool{h.ID: true}
	for _, g := range guests {
		ids[g.ID] = true
	}
	all, err := s.Store.Jobs(ctx, "", 200)
	var out []*store.Job
	for _, j := range all {
		if ids[j.HostID] {
			out = append(out, j)
		}
	}
	return out, err
}

func (s *Server) containerPage(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	id, err := hostIDFromPath(r)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	h, err := s.Store.Host(ctx, id)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	if h.Scan == nil {
		s.fail(w, r, store.ErrNotFound)
		return
	}
	cs, err := s.Store.Containers(ctx, h.Scan.ID)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	var c *containerView
	for i := range cs {
		if cs[i].ID == r.PathValue("cid") {
			excl := s.Store.ContainerExcluded(ctx, id, cs[i].Name)
			v := viewContainer(cs[i], excl, s.Runner.IsSelfContainer(cs[i]))
			v.Adopt = s.Runner.AdoptEligibility(cs[i], excl)
			c = &v
		}
	}
	if c == nil {
		s.fail(w, r, store.ErrNotFound)
		return
	}
	var vulns []store.ImageVuln
	more := 0
	if c.Scanned {
		if vulns, err = s.Store.ImageVulns(ctx, c.ImageID); err != nil {
			s.fail(w, r, err)
			return
		}
		if len(vulns) > maxImageVulns {
			more = len(vulns) - maxImageVulns
			vulns = vulns[:maxImageVulns]
		}
	}
	active, busy := s.Store.ActiveJob(ctx, id)
	tabs := []tab{{"summary", "Summary", 0}}
	if c.Scanned {
		tabs = append(tabs, tab{"vulns", "Vulnerabilities", len(vulns) + more})
	}
	s.render(w, r, "ws_container.html", map[string]any{
		"Title": c.Name, "Host": h, "C": c, "Vulns": vulns, "More": more, "Tabs": tabs, "Tab": pickTab(r, tabs),
		"Busy": busy && active.Kind != patch.KindReview, "PVE": s.PVE != nil,
	})
}

// adoptPreview renders the convert-to-compose dialog for one container:
// the compose file labrat would write, the environment's variable names
// (never their values) and what stops the conversion.
func (s *Server) adoptPreview(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	id, err := hostIDFromPath(r)
	if err != nil {
		http.Error(w, err.Error(), http.StatusNotFound)
		return
	}
	h, err := s.Store.Host(ctx, id)
	if err != nil {
		http.Error(w, err.Error(), http.StatusNotFound)
		return
	}
	data := map[string]any{"Host": h}
	p, err := s.Runner.PreviewAdopt(ctx, h, r.PathValue("cid"))
	if err != nil {
		data["Err"] = err.Error()
	} else {
		data["P"] = p
	}
	active, busy := s.Store.ActiveJob(ctx, id)
	data["Busy"] = busy && active.Kind != patch.KindReview
	s.fragment(w, http.StatusOK, "ws_container.html", "adoptpreview", data)
}

// updateEvals looks up the cached evaluation of each update for the
// configured model. The result is aligned with updates, or nil when the LLM
// is off or nothing is cached.
func (s *Server) updateEvals(ctx context.Context, sc *store.Scan, updates []store.Update) ([]*store.UpdateEval, error) {
	if !s.llmEnabled(ctx) || len(updates) == 0 {
		return nil, nil
	}
	distro := llm.Distro(sc)
	keys := make([]store.EvalKey, len(updates))
	for i, u := range updates {
		keys[i] = llm.UnitKey(distro, u)
	}
	got, err := s.Store.UpdateEvals(ctx, llm.ModelKey(s.Runner.LLMSettings(ctx)), llm.PromptVersion, keys)
	if err != nil || len(got) == 0 {
		return nil, err
	}
	out := make([]*store.UpdateEval, len(updates))
	for i, k := range keys {
		if e, ok := got[k]; ok {
			out[i] = &e
		}
	}
	return out, nil
}

func (s *Server) llmEnabled(ctx context.Context) bool {
	p := s.Store.Setting(ctx, "llm_provider")
	return p != "" && p != "none"
}

// optionsFromForm maps a form post to job options.
func optionsFromForm(r *http.Request) patch.Options {
	// The page's scan: a partial apply is refused if the host was rescanned
	// since, because the package list shown may have changed.
	scanID, _ := strconv.ParseInt(r.FormValue("scan_id"), 10, 64)
	opts := patch.Options{
		Refresh:     r.FormValue("refresh") == "1",
		NoSnapshot:  r.FormValue("no_snapshot") == "1",
		Reboot:      r.FormValue("reboot"),
		ConfirmName: strings.TrimSpace(r.FormValue("confirm_name")),
		Snapshot:    r.FormValue("snapshot"),
		// Set by the host page when its confirm dialog warned that the
		// running LLM review will be cancelled.
		CancelReview: r.FormValue("cancel_review") == "1",
		Set:          r.FormValue("set"),
		ScanID:       scanID,
	}
	containerOptions(r, &opts)
	return opts
}

var jobActions = map[string]string{
	"scan": patch.KindScan, "apply": patch.KindApply, "rollback": patch.KindRollback, "review": patch.KindReview,
	"containers-update": patch.KindContainerUpdate, "containers-rollback": patch.KindContainerRollback,
	"containers-remove": patch.KindContainerRemove, "containers-bump": patch.KindContainerBump,
	"containers-adopt": patch.KindContainerAdopt,
}

func (s *Server) hostAction(w http.ResponseWriter, r *http.Request) {
	id, err := hostIDFromPath(r)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	back := "/hosts/" + id
	action := r.PathValue("action")
	switch action {
	case "exclude", "include":
		if err := s.Store.SetHostExcluded(r.Context(), id, action == "exclude"); err != nil {
			s.fail(w, r, err)
			return
		}
		redirectMsg(w, r, back, "msg", "Host "+action+"d")
		return
	case "forget":
		if err := s.Store.DeleteHost(r.Context(), id); err != nil {
			s.fail(w, r, err)
			return
		}
		redirectMsg(w, r, "/", "msg", "Host removed")
		return
	case "container-exclude", "container-include":
		excl := action == "container-exclude"
		name, err := s.setContainerExcluded(r.Context(), id, r.FormValue("cid"), excl)
		if err != nil {
			s.fail(w, r, err)
			return
		}
		verb := "included in"
		if excl {
			verb = "excluded from"
		}
		redirectMsg(w, r, back+"?tab=containers", "msg", name+" "+verb+" container updates")
		return
	}
	kind, ok := jobActions[action]
	if !ok {
		s.fail(w, r, store.ErrNotFound)
		return
	}
	opts := optionsFromForm(r)
	if kind == patch.KindContainerAdopt {
		opts.Adopt = &patch.AdoptPlan{ContainerID: strings.TrimSpace(r.FormValue("cid")), ConfigHash: r.FormValue("config_hash")}
	}
	if needsSnapshotAck(kind) && opts.NoSnapshot && r.FormValue("ack_no_snapshot") != "1" {
		redirectMsg(w, r, back, "err", "Confirm that you accept patching without a snapshot")
		return
	}
	jobID, err := s.Runner.Enqueue(r.Context(), id, kind, opts)
	if err != nil {
		redirectMsg(w, r, back, "err", err.Error())
		return
	}
	// Stay on the page the action came from: the job opens in the modal over
	// it, not over the Datacenter Tasks tab.
	to := returnTo(r, back)
	sep := "?"
	if strings.Contains(to, "?") {
		sep = "&"
	}
	http.Redirect(w, r, to+sep+"job="+strconv.FormatInt(jobID, 10), http.StatusSeeOther)
}

// returnTo is the page a form was posted from: htmx's HX-Current-URL, else the
// Referer, when it is one of the host's own pages; fallback otherwise. Flash
// and job parameters from an earlier action are dropped.
func returnTo(r *http.Request, fallback string) string {
	for _, raw := range []string{r.Header.Get("HX-Current-URL"), r.Referer()} {
		if raw == "" {
			continue
		}
		u, err := url.Parse(raw)
		if err != nil || (u.Host != "" && u.Host != r.Host) {
			continue
		}
		if u.Path != fallback && !strings.HasPrefix(u.Path, fallback+"/") {
			continue
		}
		q := u.Query()
		for _, k := range []string{"msg", "err", "job"} {
			q.Del(k)
		}
		to := u.Path
		if e := q.Encode(); e != "" {
			to += "?" + e
		}
		return to
	}
	return fallback
}

// ---- jobs ----

// jobsPage: the task list is the Datacenter Tasks tab.
func (s *Server) jobsPage(w http.ResponseWriter, r *http.Request) {
	v := url.Values{}
	for _, k := range []string{"status", "kind", "msg", "err"} {
		if x := r.URL.Query().Get(k); x != "" {
			v.Set(k, x)
		}
	}
	to := "/?tab=tasks"
	if e := v.Encode(); e != "" {
		to += "&" + e
	}
	http.Redirect(w, r, to, http.StatusSeeOther)
}

func (s *Server) loadJob(r *http.Request) (*store.Job, []store.LogLine, error) {
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil {
		return nil, nil, store.ErrNotFound
	}
	j, err := s.Store.Job(r.Context(), id)
	if err != nil {
		return nil, nil, err
	}
	logs, err := s.Store.Logs(r.Context(), id)
	return j, logs, err
}

func (s *Server) jobPage(w http.ResponseWriter, r *http.Request) {
	if _, _, err := s.loadJob(r); err != nil {
		s.fail(w, r, err)
		return
	}
	s.dashboard(w, r)
}

func (s *Server) jobLogFragment(w http.ResponseWriter, r *http.Request) {
	j, logs, err := s.loadJob(r)
	if err != nil {
		http.Error(w, err.Error(), http.StatusNotFound)
		return
	}
	s.fragment(w, http.StatusOK, "ws_datacenter.html", "joblog", map[string]any{"Job": j, "Logs": logs, "CanRollBack": patch.CanRollBackContainers(j),
		"RestoreConfirm": patch.BumpRestoreNeedsConfirm(j)})
}

// ---- settings ----

func (s *Server) settingsPage(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	data := map[string]any{
		"Title":      "Settings",
		"PublicKey":  s.Remote.PublicKey(),
		"KEVCount":   s.Store.KEVCount(ctx),
		"Provider":   s.Store.Setting(ctx, "llm_provider"),
		"Model":      s.Store.Setting(ctx, "llm_model"),
		"BaseURL":    s.Store.Setting(ctx, "llm_base_url"),
		"Effort":     s.Store.Setting(ctx, "llm_effort"),
		"Reasoning":  s.Store.Setting(ctx, "llm_reasoning"),
		"LLMTimeout": s.Store.Setting(ctx, "llm_timeout"),
		"Auto":       s.Store.Setting(ctx, "llm_auto") == "1",
		"Mode":       s.Store.Setting(ctx, "llm_mode"),
		"RulesOff":   s.Store.Setting(ctx, "llm_rules_synth") == "0",
		"EvalCount":  s.Store.CountUpdateEvals(ctx),
		"KeySet":     s.Store.Setting(ctx, "llm_api_key") != "",
		"EnvKey":     s.Runner.LLMKeyEnv != "",
		"Keep":       s.Store.Setting(ctx, "snapshot_keep"),
		"PerNode":    s.Runner.PerNode(ctx),
		"MaxPerNode": patch.MaxPerNode,
		"Workers":    s.Runner.Workers(),
		"NodeCount":  s.nodeCount(ctx),
		"TokenSet":   s.Store.Setting(ctx, "api_token_hash") != "",
		"CMode":      s.Runner.ContainerMode(ctx),
		"TrivyImg":   s.Store.Setting(ctx, "trivy_image"),
		"TrivyDef":   containers.DefaultTrivyImage,
		"TrivyOK":    s.Runner.Trivy != nil && s.Runner.Trivy.Available(),
		"OwnNS":      s.Store.Setting(ctx, patch.SettingOwnNamespaces),
		"AdoptDir":   s.Store.Setting(ctx, patch.SettingAdoptDir),
		"AdoptDef":   containers.DefaultAdoptDir,
	}
	data["CExcl"], _ = s.Store.AllContainerExclusions(ctx)
	self := s.Runner.Self()
	data["Self"], data["SelfName"] = self, self.HostID
	if h, err := s.Store.Host(ctx, self.HostID); self.HostID != "" && err == nil {
		data["SelfName"] = h.Name
	}
	data["SelfOverride"] = s.Store.Setting(ctx, patch.SettingSelfOverride)
	data["SelfHosts"] = s.selfChoices(ctx)
	if data["Keep"] == "" {
		data["Keep"] = "2"
	}
	if s.PVE != nil {
		vctx, cancel := context.WithTimeout(ctx, 5*time.Second)
		v, err := s.PVE.Version(vctx)
		cancel()
		if err != nil {
			data["PVEErr"] = err.Error()
		} else {
			data["PVEVersion"] = v
		}
	}
	s.render(w, r, "settings.html", data)
}

// validAdoptDir accepts an empty setting (the default) or a plain
// absolute directory other than the root.
func validAdoptDir(d string) bool {
	if d == "" {
		return true
	}
	if d == "/" || !path.IsAbs(d) {
		return false
	}
	_, err := containers.AdoptDir(d, "x")
	return err == nil
}

// selfChoices lists the guests the "labrat runs on" picker offers.
func (s *Server) selfChoices(ctx context.Context) []*store.Host {
	hosts, err := s.Store.Hosts(ctx)
	if err != nil {
		return nil
	}
	sortHosts(hosts)
	var out []*store.Host
	for _, h := range hosts {
		if h.Kind != "node" && h.Present {
			out = append(out, h)
		}
	}
	return out
}

// nodeCount is the number of PVE nodes with guests in scope.
func (s *Server) nodeCount(ctx context.Context) int {
	hosts, err := s.Store.Hosts(ctx)
	if err != nil {
		return 0
	}
	nodes := map[string]bool{}
	for _, h := range hosts {
		if h.InScope() && h.Kind != "node" && h.Node != "" {
			nodes[h.Node] = true
		}
	}
	return len(nodes)
}

func (s *Server) settingsSubmit(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	set := func(k, v string) error { return s.Store.SetSetting(ctx, k, v) }
	var err error
	msg := "Saved"
	switch r.PathValue("section") {
	case "scoring-banner":
		if err := set(settingScoringBannerSeen, "1"); err != nil {
			redirectMsg(w, r, "/", "err", err.Error())
			return
		}
		http.Redirect(w, r, "/", http.StatusSeeOther)
		return
	case "llm":
		p := r.FormValue("provider")
		switch p {
		case "none", "anthropic", "openai":
		default:
			err = errors.New("unknown provider")
		}
		effort := r.FormValue("effort")
		switch effort {
		case "", "low", "medium", "high", "xhigh", "max":
		default:
			err = errors.New("unknown effort level")
		}
		reasoning := r.FormValue("reasoning")
		switch reasoning {
		case "", "default", "low", "medium", "high":
		default:
			err = errors.New("unknown thinking level")
		}
		timeout := strings.TrimSpace(r.FormValue("timeout"))
		if timeout != "" {
			if m, e := strconv.Atoi(timeout); e != nil || m < 1 || m > 120 {
				err = errors.New("call timeout must be 1 to 120 minutes")
			}
		}
		base := strings.TrimRight(strings.TrimSpace(r.FormValue("base_url")), "/")
		if base != "" && !strings.HasPrefix(base, "http://") && !strings.HasPrefix(base, "https://") {
			err = errors.New("base URL must start with http:// or https://")
		}
		if p == "openai" && (base == "" || strings.TrimSpace(r.FormValue("model")) == "") {
			err = errors.New("OpenAI-compatible endpoints need a base URL and a model name")
		}
		mode := r.FormValue("mode")
		if mode != "hybrid" && mode != "host" {
			err = errors.New("unknown review mode")
		}
		if err == nil {
			auto, rules := "0", "0"
			if r.FormValue("auto") == "1" {
				auto = "1"
			}
			if r.FormValue("rules_synth") == "1" {
				rules = "1"
			}
			for k, v := range map[string]string{"llm_provider": p, "llm_model": strings.TrimSpace(r.FormValue("model")), "llm_base_url": base, "llm_effort": effort, "llm_reasoning": reasoning, "llm_timeout": timeout, "llm_auto": auto, "llm_mode": mode, "llm_rules_synth": rules} {
				if err = set(k, v); err != nil {
					break
				}
			}
		}
		if err == nil {
			if r.FormValue("clear_key") == "1" {
				err = set("llm_api_key", "")
			} else if k := strings.TrimSpace(r.FormValue("api_key")); k != "" {
				err = set("llm_api_key", k)
			}
		}
	case "llm-cache":
		n := s.Store.CountUpdateEvals(ctx)
		err = s.Store.ClearUpdateEvals(ctx)
		msg = fmt.Sprintf("Cleared %d cached LLM evaluations", n)
	case "general", "patching":
		n, e := strconv.Atoi(r.FormValue("snapshot_keep"))
		per, pe := strconv.Atoi(r.FormValue("patch_per_node"))
		switch {
		case e != nil || n < 1 || n > 20:
			err = errors.New("snapshots to keep must be between 1 and 20")
		case r.FormValue("patch_per_node") != "" && (pe != nil || per < 1 || per > patch.MaxPerNode):
			err = fmt.Errorf("guests patched at once per node must be between 1 and %d", patch.MaxPerNode)
		default:
			if err = set("snapshot_keep", strconv.Itoa(n)); err == nil && r.FormValue("patch_per_node") != "" {
				err = set("patch_per_node", strconv.Itoa(per))
			}
		}
	case "containers":
		mode := r.FormValue("mode")
		img := strings.TrimSpace(r.FormValue("trivy_image"))
		adoptDir := strings.TrimRight(strings.TrimSpace(r.FormValue("adopt_dir")), "/")
		switch {
		case mode != patch.ContainersFull && mode != patch.ContainersDiscover && mode != patch.ContainersOff:
			err = errors.New("unknown container scanning mode")
		case img != "" && !containers.ValidTrivyImage(img):
			err = errors.New("trivy image must be an image reference such as " + containers.DefaultTrivyImage)
		case !validAdoptDir(adoptDir):
			err = errors.New("adopted compose directory must be an absolute path such as " + containers.DefaultAdoptDir)
		default:
			if err = set("containers", mode); err == nil {
				err = set("trivy_image", img)
			}
			if err == nil {
				ns := containers.ParseNamespaces(r.FormValue("own_namespaces"))
				err = set(patch.SettingOwnNamespaces, strings.Join(ns, "\n"))
			}
			if err == nil {
				err = set(patch.SettingAdoptDir, adoptDir)
			}
		}
	case "self":
		id := strings.TrimSpace(r.FormValue("self_host"))
		if id != "" {
			if h, e := s.Store.Host(ctx, id); e != nil || h.Kind == "node" {
				err = errors.New("pick a guest labrat runs on, or detect")
			}
		}
		if err == nil {
			if err = set(patch.SettingSelfOverride, id); err == nil {
				s.Runner.DetectSelf(ctx)
				msg = "labrat's host saved"
			}
		}
	case "container-include":
		err = s.Store.SetContainerExcluded(ctx, r.FormValue("host_id"), r.FormValue("name"), false)
		msg = "Container included in updates"
	case "password":
		if !CheckAdminPassword(ctx, s.Store, r.FormValue("current")) {
			err = errors.New("current password is wrong")
		} else if pw := r.FormValue("new"); len(pw) < 10 {
			err = errors.New("new password must be at least 10 characters")
		} else if pw != r.FormValue("confirm") {
			err = errors.New("passwords do not match")
		} else if err = SetAdminPassword(ctx, s.Store, pw); err == nil {
			err = s.Store.DeleteAllSessions(ctx)
			msg = "Password changed; sign in again"
		}
	case "token":
		if r.FormValue("revoke") == "1" {
			err = set("api_token_hash", "")
			msg = "API token revoked"
		} else {
			tok := "lr_" + RandomToken(24)
			if err = set("api_token_hash", hashToken(tok)); err == nil {
				s.render(w, r, "token.html", map[string]any{"Title": "API token", "Token": tok})
				return
			}
		}
	case "kev":
		kctx, cancel := context.WithTimeout(ctx, 60*time.Second)
		var n int
		n, err = s.Runner.Vuln.RefreshKEV(kctx)
		cancel()
		if err == nil {
			s.Runner.RefreshAllExposure(ctx)
		}
		msg = fmt.Sprintf("KEV catalog refreshed: %d entries", n)
	case "forget-key":
		addr := strings.TrimSpace(r.FormValue("addr"))
		if addr == "" {
			err = errors.New("enter a node address")
		} else {
			err = s.Store.ForgetKnownHost(ctx, addr)
			msg = "Host key forgotten for " + addr + "; it will be trusted again on next connection"
		}
	default:
		s.fail(w, r, store.ErrNotFound)
		return
	}
	if err != nil {
		redirectMsg(w, r, "/settings", "err", err.Error())
		return
	}
	redirectMsg(w, r, "/settings", "msg", msg)
}
