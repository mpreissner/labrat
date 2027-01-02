package web

import (
	"context"
	"encoding/json"
	"fmt"
	"hash/fnv"
	"log/slog"
	"net/http"
	"sort"
	"strconv"
	"strings"

	"github.com/mpreissner/labrat/internal/patch"
	"github.com/mpreissner/labrat/internal/risk"
	"github.com/mpreissner/labrat/internal/store"
)

// The console is a persistent shell: header, resource tree, workspace and
// task pane. Every URL renders the whole shell; a boosted htmx request (a tree
// click, a tab, a form) gets only the workspace back.

// isBoosted reports whether r only wants the workspace element.
func isBoosted(r *http.Request) bool {
	return r.Header.Get("HX-Request") == "true" &&
		r.Header.Get("HX-Target") == "workspace" &&
		r.Header.Get("HX-History-Restore-Request") != "true"
}

// shell adds the tree and task pane data to a full-page render.
func (s *Server) shell(ctx context.Context, data map[string]any) {
	data["Tree"] = s.treeData(ctx)
	data["Tasks"] = s.tasksData(ctx)
}

// ---- tree ----

type treeNode struct {
	Key     string // stable id for the open/closed state in localStorage
	Name    string
	Href    string
	Icon    string // symbol id in static/icons.svg
	Sub     string // VMID, shown muted after the name
	State   string // up | down | unknown; empty for groups
	Flag    string // kev | warn | info | new; the most important one only
	Updates int
	Busy    bool
	Tip     string
	Exp     risk.Value // exposure
	XBand   string     // exposure band; empty when there is none to show
	Open    bool       // default state before the user toggles it
	Kids    []*treeNode
}

func (s *Server) treeData(ctx context.Context) *treeNode {
	root := &treeNode{Key: "dc", Name: "Datacenter", Href: "/", Icon: "datacenter", Open: true, Tip: "All nodes and guests"}
	hosts, err := s.Store.Hosts(ctx)
	if err != nil {
		slog.Warn("tree", "err", err)
		return root
	}
	busy := map[string]bool{}
	for _, j := range s.activeJobs(ctx) {
		busy[j.HostID] = true
	}
	sort.SliceStable(hosts, func(i, j int) bool {
		if hosts[i].VMID != hosts[j].VMID {
			return hosts[i].VMID < hosts[j].VMID
		}
		return hosts[i].Name < hosts[j].Name
	})
	nodes := map[string]*treeNode{}
	nodeRow := func(name string) *treeNode {
		n, ok := nodes[name]
		if !ok {
			n = &treeNode{Key: "node:" + name, Name: name, Icon: "node", Open: true, Tip: "Proxmox node " + name}
			nodes[name] = n
		}
		return n
	}
	x := exposureRollup(hosts)
	root.setExposure(x.Value)
	score := patch.NewContainerScorer(s.Store)
	oos := &treeNode{Key: "oos", Name: "Out of scope", Icon: "folder", Tip: "Excluded, tagged labrat-ignore, or gone from Proxmox"}
	for _, h := range hosts {
		row := hostRow(h, busy[h.ID])
		if h.Kind == "node" {
			n := nodeRow(nodeName(h))
			n.Href, n.State, n.Flag, n.Updates, n.Busy, n.Tip = row.Href, row.State, row.Flag, row.Updates, row.Busy, row.Tip
			n.Exp, n.XBand = row.Exp, row.XBand // replaced by the node roll-up below
			continue
		}
		if !h.InScope() {
			oos.Kids = append(oos.Kids, row)
			continue
		}
		if h.Scan != nil {
			cs, err := s.Store.Containers(ctx, h.Scan.ID)
			if err != nil {
				slog.Warn("tree containers", "host", h.ID, "err", err)
			}
			sort.Slice(cs, func(i, j int) bool { return cs[i].Name < cs[j].Name })
			for _, c := range cs {
				k := containerRow(h, c)
				k.setExposure(score.Value(ctx, c))
				row.Kids = append(row.Kids, k)
			}
		}
		nodeRow(h.Node).Kids = append(nodeRow(h.Node).Kids, row)
	}
	names := make([]string, 0, len(nodes))
	for n := range nodes {
		names = append(names, n)
	}
	sort.Strings(names)
	for _, n := range names {
		if nx, ok := x.Nodes[n]; ok {
			nodes[n].setExposure(nx.Value)
		}
		root.Kids = append(root.Kids, nodes[n])
	}
	if len(oos.Kids) > 0 {
		oos.Name = fmt.Sprintf("Out of scope (%d)", len(oos.Kids))
		root.Kids = append(root.Kids, oos)
	}
	return root
}

// setExposure shows v on the row; nothing when there is none.
func (t *treeNode) setExposure(v risk.Value) {
	t.Exp, t.XBand = v, ""
	if !v.IsZero() {
		t.XBand = v.Band()
	}
}

func nodeName(h *store.Host) string {
	if h.Node != "" {
		return h.Node
	}
	return h.Name
}

func hostState(status string) string {
	switch status {
	case "running", "online":
		return "up"
	case "stopped", "offline":
		return "down"
	}
	return "unknown"
}

func hostRow(h *store.Host, busy bool) *treeNode {
	t := &treeNode{Key: h.ID, Name: h.Name, Href: "/hosts/" + h.ID, Icon: h.Kind, State: hostState(h.Status), Busy: busy}
	tip := []string{h.ID, h.Status}
	if h.VMID > 0 {
		t.Sub = strconv.Itoa(h.VMID)
	}
	if sc := h.Scan; sc == nil {
		t.Flag = "new"
		tip = append(tip, "not scanned")
	} else {
		t.Updates = sc.UpdateCount
		tip = append(tip, fmt.Sprintf("%d updates", sc.UpdateCount))
		switch {
		case sc.VulnKEV > 0:
			t.Flag = "kev"
			tip = append(tip, fmt.Sprintf("%d known exploited", sc.VulnKEV))
		case len(sc.FailedServices) > 0:
			t.Flag = "warn"
			tip = append(tip, "failed services: "+strings.Join(sc.FailedServices, ", "))
		case sc.Status != "ok":
			t.Flag = "warn"
			tip = append(tip, "last scan "+sc.Status)
		case sc.RebootRequired:
			t.Flag = "info"
			tip = append(tip, "reboot pending")
		}
	}
	if busy {
		tip = append(tip, "job running")
	}
	if h.InScope() && h.Scan != nil {
		t.setExposure(risk.Value{Expected: h.Scan.ExposureValue, KEV: risk.ParseExposure(h.Scan.Exposure).KEV()})
	}
	t.Tip = strings.Join(tip, " · ")
	return t
}

func containerRow(h *store.Host, c store.Container) *treeNode {
	t := &treeNode{Key: h.ID + "/" + c.ID, Name: c.Name, Href: "/hosts/" + h.ID + "/containers/" + c.ID, Icon: "container", State: "down"}
	if c.State == "running" {
		t.State = "up"
	}
	tip := []string{c.ImageRef, c.State}
	switch {
	case c.KEV > 0:
		t.Flag = "kev"
		tip = append(tip, fmt.Sprintf("%d known exploited", c.KEV))
	case c.ScanError != "":
		t.Flag = "warn"
		tip = append(tip, "image not scanned")
	case c.UpdateStatus == "outdated":
		t.Flag = "info"
		tip = append(tip, "newer image available")
	}
	t.Tip = strings.Join(tip, " · ")
	return t
}

// Version fingerprints the tree's content. The tree polls with the version
// it shows and gets 204 (htmx swaps nothing) while nothing changed, so a
// periodic refresh does not rebuild the pane under the user's scroll.
func (n *treeNode) Version() string {
	b, _ := json.Marshal(n)
	h := fnv.New64a()
	h.Write(b)
	return strconv.FormatUint(h.Sum64(), 36)
}

func (s *Server) treeFragment(w http.ResponseWriter, r *http.Request) {
	tree := s.treeData(r.Context())
	if v := r.URL.Query().Get("v"); v != "" && v == tree.Version() {
		w.WriteHeader(http.StatusNoContent)
		return
	}
	s.fragment(w, http.StatusOK, "ws_datacenter.html", "tree", map[string]any{"Tree": tree})
}

// ---- task pane ----

const taskPaneJobs = 50

type tasksView struct {
	Jobs    []*store.Job
	Active  string // "id:host,id:host" of running and queued jobs
	Poll    int    // seconds until the pane refreshes itself
	Waiting map[int64]string
}

func (s *Server) tasksData(ctx context.Context) tasksView {
	jobs, err := s.Store.Jobs(ctx, "", 200)
	if err != nil {
		slog.Warn("tasks", "err", err)
	}
	v := tasksView{Poll: 15, Waiting: s.Runner.Waiting()}
	var active []string
	for i, j := range jobs {
		if !j.Done() {
			active = append(active, fmt.Sprintf("%d:%s", j.ID, j.HostID))
		}
		if i < taskPaneJobs || !j.Done() {
			v.Jobs = append(v.Jobs, j)
		}
	}
	if len(active) > 0 {
		v.Poll = 3
	}
	v.Active = strings.Join(active, ",")
	return v
}

func (s *Server) tasksFragment(w http.ResponseWriter, r *http.Request) {
	s.fragment(w, http.StatusOK, "ws_datacenter.html", "tasks", map[string]any{"Tasks": s.tasksData(r.Context())})
}

// ---- tabs ----

type tab struct {
	ID    string
	Label string
	Count int
}

// pickTab returns the requested tab if it is offered, else the first.
func pickTab(r *http.Request, tabs []tab) string {
	want := r.URL.Query().Get("tab")
	for _, t := range tabs {
		if t.ID == want {
			return want
		}
	}
	return tabs[0].ID
}

// ---- datacenter vulnerability roll-up ----

const maxRollup = 500

type rollHost struct {
	ID        string
	Name      string
	Container string // the container it was found in; empty for OS packages
	Href      string
	Fixed     bool   // fixable now: a pending update, or an image update labrat can apply
	Hold      string // why a fix that exists is not applicable here; "" when fixed or unfixed
}

type rollVuln struct {
	store.Vuln
	Hosts    []rollHost
	Fixed    int      // where it is fixable now
	Awaiting int      // where a fix exists but none is applicable yet
	Holds    []string // why, one entry per distinct reason
	OS       bool     // found in OS packages
	InImage  bool     // found in container images
}

// tally counts one place the vuln was found: fixable now, awaiting a fix
// (hold says why) or neither.
func (v *rollVuln) tally(fixed bool, hold string) {
	switch {
	case fixed:
		v.Fixed++
	case hold != "":
		v.Awaiting++
		if !contains(v.Holds, hold) {
			v.Holds = append(v.Holds, hold)
		}
	}
}

// Unfixed is how many places have no fixed version at all.
func (v *rollVuln) Unfixed() int { return len(v.Hosts) - v.Fixed - v.Awaiting }

// Where the datacenter roll-up finds a vulnerability.
const (
	srcOS        = "os"
	srcContainer = "container"
)

// vulnRollup groups the vulns of every in-scope host's latest scan, OS
// packages and container images, by vuln: known exploited first, then by
// CVSS. src limits it to one source. Findings that cannot run where they
// are (risk.Inert) are left out unless showInert. It returns the rows and
// the inert findings it hid; filterVulns trims it to maxRollup rows.
func (s *Server) vulnRollup(ctx context.Context, hosts []*store.Host, src string, showInert bool) ([]*rollVuln, int, error) {
	hidden := 0
	byID := map[string]*rollVuln{}
	get := func(v store.Vuln) *rollVuln {
		rv, ok := byID[v.ID]
		if !ok {
			rv = &rollVuln{Vuln: v}
			rv.Packages = nil
			byID[v.ID] = rv
		}
		return rv
	}
	addPkg := func(rv *rollVuln, p string) {
		if !contains(rv.Packages, p) {
			rv.Packages = append(rv.Packages, p)
		}
	}
	for _, h := range hosts {
		if !h.InScope() || h.Scan == nil {
			continue
		}
		if src != srcContainer {
			vs, err := s.Store.ScanVulns(ctx, h.Scan.ID)
			if err != nil {
				return nil, 0, err
			}
			for _, v := range vs {
				if !showInert && risk.InertAll(v.Packages, h.Kind == "lxc") != "" {
					hidden++
					continue
				}
				rv := get(*v)
				rv.OS = true
				if len(rv.CVEs) == 0 {
					rv.CVEs = v.CVEs // first seen in an image, which lists no aliases
				}
				rv.KEV = rv.KEV || v.KEV
				rv.CVSSScore, rv.EPSS = max(rv.CVSSScore, v.CVSSScore), max(rv.EPSS, v.EPSS)
				fixed := v.Status == store.VulnFixed
				hold := ""
				if v.Status == store.VulnUnoffered {
					hold = patch.HoldNotOffered
				}
				rv.Hosts = append(rv.Hosts, rollHost{ID: h.ID, Name: h.Name, Href: "/hosts/" + h.ID + "?tab=vulns", Fixed: fixed, Hold: hold})
				rv.tally(fixed, hold)
				for _, p := range v.Packages {
					addPkg(rv, p)
				}
			}
		}
		if src == srcOS {
			continue
		}
		cs, err := s.Store.Containers(ctx, h.Scan.ID)
		if err != nil {
			return nil, 0, err
		}
		for _, c := range cs {
			ctrHold := patch.ContainerHold(c)
			ivs, err := s.Store.ImageVulns(ctx, c.ImageID)
			if err != nil {
				return nil, 0, err
			}
			seen := map[string]int{} // vuln -> its index in rv.Hosts for this container
			for _, iv := range ivs {
				if !showInert && risk.Inert(iv.Pkg, true) != "" {
					hidden++
					continue
				}
				rv := get(store.Vuln{ID: iv.VulnID, Summary: iv.Title, CVSSScore: iv.CVSSScore, Severity: iv.Severity, URL: iv.URL, KEV: iv.KEV, EPSS: iv.EPSS})
				rv.InImage = true
				rv.KEV = rv.KEV || iv.KEV
				rv.CVSSScore, rv.EPSS = max(rv.CVSSScore, iv.CVSSScore), max(rv.EPSS, iv.EPSS)
				if rv.Summary == "" {
					rv.Summary = iv.Title
				}
				if rv.URL == "" {
					rv.URL = iv.URL
				}
				addPkg(rv, iv.Pkg)
				fixed, hold := iv.Fixed != "" && ctrHold == "", ""
				if iv.Fixed != "" {
					hold = ctrHold
				}
				if i, ok := seen[iv.VulnID]; ok {
					// the same vuln in another package of this image: the
					// container's hold is the same, so only a fix can be new
					if (fixed || hold != "") && !rv.Hosts[i].Fixed && rv.Hosts[i].Hold == "" {
						rv.Hosts[i].Fixed, rv.Hosts[i].Hold = fixed, hold
						rv.tally(fixed, hold)
					}
					continue
				}
				seen[iv.VulnID] = len(rv.Hosts)
				rv.Hosts = append(rv.Hosts, rollHost{ID: h.ID, Name: h.Name, Container: c.Name,
					Href: "/hosts/" + h.ID + "/containers/" + c.ID, Fixed: fixed, Hold: hold})
				rv.tally(fixed, hold)
			}
		}
	}
	out := make([]*rollVuln, 0, len(byID))
	for _, v := range byID {
		sort.Strings(v.Packages)
		out = append(out, v)
	}
	sort.Slice(out, func(i, j int) bool {
		a, b := out[i], out[j]
		if a.KEV != b.KEV {
			return a.KEV
		}
		if a.CVSSScore != b.CVSSScore {
			return a.CVSSScore > b.CVSSScore
		}
		if len(a.Hosts) != len(b.Hosts) {
			return len(a.Hosts) > len(b.Hosts)
		}
		return a.ID < b.ID
	})
	return out, hidden, nil
}

func contains(xs []string, x string) bool {
	for _, y := range xs {
		if y == x {
			return true
		}
	}
	return false
}

// containerCount counts the containers of the in-scope, scanned hosts.
func (s *Server) containerCount(ctx context.Context, hosts []*store.Host) (int, error) {
	n := 0
	for _, h := range hosts {
		if !h.InScope() || h.Scan == nil {
			continue
		}
		cs, err := s.Store.Containers(ctx, h.Scan.ID)
		if err != nil {
			return 0, err
		}
		n += len(cs)
	}
	return n, nil
}
