package web

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/mpreissner/labrat/internal/patch"
	"github.com/mpreissner/labrat/internal/risk"
	"github.com/mpreissner/labrat/internal/store"
)

// Fleet patch sets: the dashboard's Apply Security / Feature / All buttons.
// The plan lists, per PVE node, the hosts that would get an apply job and the
// packages each would install; submitting it queues one apply job per host.

// maxFleetHosts bounds one fleet submission.
const maxFleetHosts = 1000

var setTitles = map[string]string{
	store.SetSecurity: "Security", store.SetFeature: "Feature", store.SetAll: "All",
}

type planHost struct {
	ID        string         `json:"id"`
	Name      string         `json:"name"`
	Node      string         `json:"node"`
	ScanID    int64          `json:"scan_id"`
	ScannedAt int64          `json:"scanned_at"`
	Stale     bool           `json:"stale"`
	MaxRisk   int            `json:"max_risk"`
	Band      string         `json:"band"`
	Fixed     int            `json:"vulns_fixed"`
	ReviewJob int64          `json:"review_job,omitempty"`
	Self      bool           `json:"labrat_host,omitempty"` // no reboot, no rollback
	Updates   []store.Update `json:"updates"`
}

type planNode struct {
	Node  string     `json:"node"`
	Hosts []planHost `json:"hosts"`
}

type planSkip struct {
	ID     string `json:"id"`
	Name   string `json:"name"`
	Reason string `json:"reason"`
}

type patchPlan struct {
	Set      string     `json:"set"`
	Node     string     `json:"node,omitempty"`
	Title    string     `json:"title"`
	PerNode  int        `json:"per_node"`
	Count    int        `json:"count"`
	Nodes    []planNode `json:"nodes"`
	Skipped  []planSkip `json:"skipped"`
	UpToDate int        `json:"up_to_date"`
}

func riskBand(score int) string { return risk.Band(score) }

// patchPlan works out which hosts a fleet apply of set would touch.
// patchPlan builds the fleet plan for set. A non-empty node limits it to
// guests on that Proxmox node.
func (s *Server) patchPlan(ctx context.Context, set, node string) (*patchPlan, error) {
	hosts, err := s.Store.Hosts(ctx)
	if err != nil {
		return nil, err
	}
	sortHosts(hosts)
	p := &patchPlan{Set: set, Node: node, Title: setTitles[set], PerNode: s.Runner.PerNode(ctx), Nodes: []planNode{}, Skipped: []planSkip{}}
	byNode := map[string]int{}
	skip := func(h *store.Host, reason string) {
		p.Skipped = append(p.Skipped, planSkip{ID: h.ID, Name: h.Name, Reason: reason})
	}
	for _, h := range hosts {
		if !h.InScope() {
			continue // listed on the dashboard as out of scope already
		}
		if node != "" && h.Node != node {
			continue
		}
		if h.Kind == "node" {
			skip(h, "Proxmox node: apply from its host page")
			continue
		}
		if h.Scan == nil || h.LastScanID == 0 {
			skip(h, "not scanned")
			continue
		}
		if h.Scan.Status != "ok" {
			skip(h, "last scan "+h.Scan.Status)
			continue
		}
		var review int64
		if a, busy := s.Store.ActiveJob(ctx, h.ID); busy {
			if a.Kind != patch.KindReview {
				skip(h, fmt.Sprintf("busy: %s job #%d", a.Kind, a.ID))
				continue
			}
			if a.Status == "running" {
				review = a.ID
			}
		}
		if set != store.SetAll && h.Platform == "alpine" {
			skip(h, "Alpine: All only")
			continue
		}
		ups, err := s.Store.PatchSet(ctx, h.LastScanID, set)
		if err != nil {
			return nil, err
		}
		if len(ups) == 0 {
			p.UpToDate++
			continue
		}
		ph := planHost{ID: h.ID, Name: h.Name, Node: h.Node, ScanID: h.LastScanID, ScannedAt: h.Scan.FinishedAt, ReviewJob: review, Self: s.Runner.IsSelfHost(h.ID), Updates: ups}
		if s.Runner.ScanInterval > 0 && h.Scan.FinishedAt > 0 {
			ph.Stale = time.Since(time.Unix(h.Scan.FinishedAt, 0)) > s.Runner.ScanInterval
		}
		for _, u := range ups {
			ph.MaxRisk = max(ph.MaxRisk, u.RiskScore)
			ph.Fixed += len(u.Fixed)
		}
		ph.Band = riskBand(ph.MaxRisk)
		i, ok := byNode[h.Node]
		if !ok {
			i = len(p.Nodes)
			byNode[h.Node] = i
			p.Nodes = append(p.Nodes, planNode{Node: h.Node})
		}
		p.Nodes[i].Hosts = append(p.Nodes[i].Hosts, ph)
		p.Count++
	}
	sort.SliceStable(p.Nodes, func(i, j int) bool { return p.Nodes[i].Node < p.Nodes[j].Node })
	return p, nil
}

type fleetRequest struct {
	Hosts      []string
	Scans      map[string]int64 // host ID -> scan ID the plan showed; 0 = latest
	NoSnapshot bool
	Reboot     string
}

type fleetQueued struct {
	Host  string `json:"host"`
	JobID int64  `json:"job_id"`
}

type fleetResult struct {
	Queued  []fleetQueued `json:"queued"`
	Skipped []planSkip    `json:"skipped"`
}

// enqueueFleet queues one apply job per host. The modal showed any running
// LLM review as cancelled, so the jobs supersede it.
func (s *Server) enqueueFleet(ctx context.Context, set string, req fleetRequest) fleetResult {
	res := fleetResult{Queued: []fleetQueued{}, Skipped: []planSkip{}}
	if req.Reboot == "" {
		req.Reboot = patch.RebootIfRequired
	}
	seen := map[string]bool{}
	for _, id := range req.Hosts {
		if seen[id] {
			continue
		}
		seen[id] = true
		h, err := s.Store.Host(ctx, id)
		if err != nil {
			res.Skipped = append(res.Skipped, planSkip{ID: id, Name: id, Reason: "not found"})
			continue
		}
		reason := ""
		var jobID int64
		if h.Kind == "node" {
			reason = "Proxmox node: apply from its host page"
		} else {
			jobID, err = s.Runner.Enqueue(ctx, id, patch.KindApply, patch.Options{
				Set: set, ScanID: req.Scans[id], NoSnapshot: req.NoSnapshot, Reboot: req.Reboot, CancelReview: true,
			})
			switch {
			case err == nil:
			case errors.Is(err, patch.ErrBusy):
				reason = "busy"
			case errors.Is(err, patch.ErrScanChanged):
				reason = "scan changed"
			default:
				reason = err.Error()
			}
		}
		if reason != "" {
			res.Skipped = append(res.Skipped, planSkip{ID: id, Name: h.Name, Reason: reason})
			continue
		}
		res.Queued = append(res.Queued, fleetQueued{Host: id, JobID: jobID})
	}
	return res
}

// summary reads "Queued 9 jobs; 3 skipped (busy: x, y; scan changed: z)".
func (f fleetResult) summary() string {
	msg := fmt.Sprintf("Queued %d job%s", len(f.Queued), plural(len(f.Queued)))
	if len(f.Skipped) == 0 {
		return msg
	}
	var order []string
	names := map[string][]string{}
	for _, sk := range f.Skipped {
		if _, ok := names[sk.Reason]; !ok {
			order = append(order, sk.Reason)
		}
		names[sk.Reason] = append(names[sk.Reason], sk.Name)
	}
	parts := make([]string, len(order))
	for i, r := range order {
		parts[i] = r + ": " + strings.Join(names[r], ", ")
	}
	return fmt.Sprintf("%s; %d skipped (%s)", msg, len(f.Skipped), strings.Join(parts, "; "))
}

func plural(n int) string {
	if n == 1 {
		return ""
	}
	return "s"
}

func setFromPath(r *http.Request) (string, bool) {
	set := r.PathValue("set")
	return set, store.ValidSet(set)
}

func (s *Server) patchModal(w http.ResponseWriter, r *http.Request) {
	set, ok := setFromPath(r)
	if !ok {
		s.fail(w, r, store.ErrNotFound)
		return
	}
	p, err := s.patchPlan(r.Context(), set, r.URL.Query().Get("node"))
	if err != nil {
		s.fail(w, r, err)
		return
	}
	title := "Apply " + p.Title + " patches"
	if p.Node != "" {
		title += " on " + p.Node
	}
	data := map[string]any{"Title": title, "P": p}
	if r.Header.Get("HX-Request") == "true" {
		s.fragment(w, http.StatusOK, "patch.html", "patchmodal", data)
		return
	}
	s.render(w, r, "patch.html", data)
}

func (s *Server) patchSubmit(w http.ResponseWriter, r *http.Request) {
	set, ok := setFromPath(r)
	if !ok {
		s.fail(w, r, store.ErrNotFound)
		return
	}
	if err := r.ParseForm(); err != nil {
		redirectMsg(w, r, "/", "err", "invalid form")
		return
	}
	req := fleetRequest{Hosts: r.PostForm["host"], Scans: map[string]int64{}, NoSnapshot: r.PostFormValue("no_snapshot") == "1", Reboot: r.PostFormValue("reboot")}
	switch {
	case len(req.Hosts) == 0:
		redirectMsg(w, r, "/", "err", "No hosts selected")
		return
	case len(req.Hosts) > maxFleetHosts:
		redirectMsg(w, r, "/", "err", "Too many hosts selected")
		return
	case req.NoSnapshot && r.PostFormValue("ack_no_snapshot") != "1":
		redirectMsg(w, r, "/", "err", "Confirm that you accept patching without a snapshot")
		return
	}
	for _, id := range req.Hosts {
		if n, err := strconv.ParseInt(r.PostFormValue("scan_"+id), 10, 64); err == nil {
			req.Scans[id] = n
		}
	}
	res := s.enqueueFleet(r.Context(), set, req)
	key := "msg"
	if len(res.Queued) == 0 {
		key = "err"
	}
	redirectMsg(w, r, "/?tab=tasks", key, res.summary())
}

func (s *Server) apiPatchPlan(w http.ResponseWriter, r *http.Request) {
	set, ok := setFromPath(r)
	if !ok {
		apiError(w, store.ErrNotFound)
		return
	}
	p, err := s.patchPlan(r.Context(), set, r.URL.Query().Get("node"))
	if err != nil {
		apiError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, p)
}

// apiPatchSubmit takes {"hosts": [...], "scans": {"qemu/101": 42},
// "no_snapshot": false, "ack_no_snapshot": false, "reboot": "if-required"}.
// scans is optional; a host listed there is skipped if it was rescanned.
func (s *Server) apiPatchSubmit(w http.ResponseWriter, r *http.Request) {
	set, ok := setFromPath(r)
	if !ok {
		apiError(w, store.ErrNotFound)
		return
	}
	var body struct {
		Hosts         []string         `json:"hosts"`
		Scans         map[string]int64 `json:"scans"`
		NoSnapshot    bool             `json:"no_snapshot"`
		AckNoSnapshot bool             `json:"ack_no_snapshot"`
		Reboot        string           `json:"reboot"`
	}
	if err := json.NewDecoder(io.LimitReader(r.Body, 1<<20)).Decode(&body); err != nil {
		apiError(w, errors.New("invalid JSON body"))
		return
	}
	switch {
	case len(body.Hosts) == 0:
		apiError(w, errors.New("hosts is required"))
		return
	case len(body.Hosts) > maxFleetHosts:
		apiError(w, fmt.Errorf("at most %d hosts per request", maxFleetHosts))
		return
	case body.NoSnapshot && !body.AckNoSnapshot:
		apiError(w, errors.New("no_snapshot requires ack_no_snapshot: true"))
		return
	}
	res := s.enqueueFleet(r.Context(), set, fleetRequest{Hosts: body.Hosts, Scans: body.Scans, NoSnapshot: body.NoSnapshot, Reboot: body.Reboot})
	writeJSON(w, http.StatusAccepted, res)
}
