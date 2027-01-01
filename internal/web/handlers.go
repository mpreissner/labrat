package web

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"html/template"
	"net/http"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/mpreissner/labrat/internal/containers"
	"github.com/mpreissner/labrat/internal/llm"
	"github.com/mpreissner/labrat/internal/patch"
	"github.com/mpreissner/labrat/internal/pve"
	"github.com/mpreissner/labrat/internal/store"
)

var funcs = template.FuncMap{
	"ago": func(ts int64) string {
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
	},
	"ts": func(ts int64) string {
		if ts == 0 {
			return "—"
		}
		return time.Unix(ts, 0).Format("2006-01-02 15:04:05")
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
		case "low", "medium", "high", "none", "unknown":
			return b
		}
		return "unknown"
	},
	"sev": func(score float64) string {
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
	},
	"hostURL": func(id string) string { return "/hosts/" + id },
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

// ---- dashboard ----

type totals struct {
	InScope, Updates, Fixable, KEV, High, Reboot, Unscanned, Failed int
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
		t.Fixable += h.Scan.VulnFixable
		t.KEV += h.Scan.VulnKEV
		if h.Scan.RiskBand == "high" {
			t.High++
		}
		if h.Scan.RebootRequired {
			t.Reboot++
		}
		if len(h.Scan.FailedServices) > 0 {
			t.Failed++
		}
	}
	s.render(w, r, "dashboard.html", map[string]any{
		"Title": "Dashboard", "Hosts": scoped, "Other": other, "T": t,
		"Active": s.activeJobs(r.Context()), "Waiting": s.Runner.Waiting(), "PVE": s.PVE != nil,
	})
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
	s.fragment(w, http.StatusOK, "dashboard.html", "active", map[string]any{"Active": s.activeJobs(r.Context()), "Waiting": s.Runner.Waiting()})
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
	ImageVulns    map[string][]store.ImageVuln
	ImageVulnMore map[string]int
}

const maxImageVulns = 200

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
		if d.Containers, err = s.Store.Containers(ctx, h.Scan.ID); err != nil {
			return nil, err
		}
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
	id, err := hostIDFromPath(r)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	d, err := s.loadHost(r.Context(), id)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	var snaps []pve.Snapshot
	var snapErr string
	if d.Host.Kind != "node" && s.PVE != nil && d.Host.Present {
		ctx, cancel := context.WithTimeout(r.Context(), 5*time.Second)
		all, err := s.PVE.Snapshots(ctx, d.Host.Kind, d.Host.Node, d.Host.VMID)
		cancel()
		if err != nil {
			snapErr = err.Error()
		}
		for _, sn := range all {
			if strings.HasPrefix(sn.Name, patch.SnapshotPrefix) {
				snaps = append(snaps, sn)
			}
		}
		sort.Slice(snaps, func(i, j int) bool { return snaps[i].Name > snaps[j].Name })
	}
	active, busy := s.Store.ActiveJob(r.Context(), id)
	// An LLM review does not block the other actions: starting one cancels
	// the review after the user confirms.
	reviewing := busy && active.Kind == patch.KindReview
	sets := map[string]int{
		store.SetAll:      len(d.Updates),
		store.SetSecurity: len(store.FilterSet(d.Updates, store.SetSecurity)),
		store.SetFeature:  len(store.FilterSet(d.Updates, store.SetFeature)),
	}
	s.render(w, r, "host.html", map[string]any{
		"Title": d.Host.Name, "D": d, "Snapshots": snaps, "SnapErr": snapErr, "Sets": sets,
		"Busy": busy && !reviewing, "Reviewing": reviewing, "ActiveJob": active, "LLM": s.llmEnabled(r.Context()),
	})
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
	return patch.Options{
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
}

var jobActions = map[string]string{
	"scan": patch.KindScan, "apply": patch.KindApply, "rollback": patch.KindRollback, "review": patch.KindReview,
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
	}
	kind, ok := jobActions[action]
	if !ok {
		s.fail(w, r, store.ErrNotFound)
		return
	}
	opts := optionsFromForm(r)
	if kind == patch.KindApply && opts.NoSnapshot && r.FormValue("ack_no_snapshot") != "1" {
		redirectMsg(w, r, back, "err", "Confirm that you accept patching without a snapshot")
		return
	}
	jobID, err := s.Runner.Enqueue(r.Context(), id, kind, opts)
	if err != nil {
		redirectMsg(w, r, back, "err", err.Error())
		return
	}
	http.Redirect(w, r, "/jobs/"+strconv.FormatInt(jobID, 10), http.StatusSeeOther)
}

// ---- jobs ----

func (s *Server) jobsPage(w http.ResponseWriter, r *http.Request) {
	jobs, err := s.Store.Jobs(r.Context(), "", 200)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	s.render(w, r, "jobs.html", map[string]any{"Title": "Jobs", "Jobs": jobs})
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
	j, logs, err := s.loadJob(r)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	s.render(w, r, "job.html", map[string]any{"Title": fmt.Sprintf("Job %d", j.ID), "Job": j, "Logs": logs})
}

func (s *Server) jobLogFragment(w http.ResponseWriter, r *http.Request) {
	j, logs, err := s.loadJob(r)
	if err != nil {
		http.Error(w, err.Error(), http.StatusNotFound)
		return
	}
	s.fragment(w, http.StatusOK, "job.html", "joblog", map[string]any{"Job": j, "Logs": logs})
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
	}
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
		switch {
		case mode != patch.ContainersFull && mode != patch.ContainersDiscover && mode != patch.ContainersOff:
			err = errors.New("unknown container scanning mode")
		case img != "" && !containers.ValidTrivyImage(img):
			err = errors.New("trivy image must be an image reference such as " + containers.DefaultTrivyImage)
		default:
			if err = set("containers", mode); err == nil {
				err = set("trivy_image", img)
			}
		}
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
