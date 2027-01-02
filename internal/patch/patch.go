// Package patch runs labrat's background jobs: inventory sync, scans, patch
// application with snapshots, rollback and LLM review.
package patch

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/mpreissner/labrat/internal/collect"
	"github.com/mpreissner/labrat/internal/containers"
	"github.com/mpreissner/labrat/internal/llm"
	"github.com/mpreissner/labrat/internal/pve"
	"github.com/mpreissner/labrat/internal/remote"
	"github.com/mpreissner/labrat/internal/risk"
	"github.com/mpreissner/labrat/internal/store"
	"github.com/mpreissner/labrat/internal/vuln"
)

// Job kinds.
const (
	KindScan     = "scan"
	KindApply    = "apply"
	KindRollback = "rollback"
	KindReview   = "review"
)

// Reboot policies for apply jobs.
const (
	RebootNever      = "never"
	RebootIfRequired = "if-required"
	RebootAlways     = "always"
)

// Options are the per-job parameters stored with the job.
type Options struct {
	Refresh     bool   `json:"refresh,omitempty"`      // scan: refresh package metadata first
	NoSnapshot  bool   `json:"no_snapshot,omitempty"`  // apply: user explicitly skipped the snapshot
	Reboot      string `json:"reboot,omitempty"`       // apply: never | if-required | always
	ConfirmName string `json:"confirm_name,omitempty"` // apply on a PVE node: must equal the node name
	Snapshot    string `json:"snapshot,omitempty"`     // rollback: snapshot name (default: newest labrat-*)
	Auto        bool   `json:"auto,omitempty"`         // review: queued after a scan, not asked for by hand
	// CancelReview confirms that a scan, apply or rollback may cancel the
	// host's running LLM review. A review still queued is always cancelled.
	CancelReview bool `json:"cancel_review,omitempty"`
	// Set is the patch set an apply installs: all (the default), security
	// or feature. Packages is the set's update names, frozen at enqueue from
	// ScanID, the host's latest scan, so the job installs what was shown.
	Set      string   `json:"set,omitempty"`
	Packages []string `json:"packages,omitempty"`
	ScanID   int64    `json:"scan_id,omitempty"`
	// Containers are a container job's containers, frozen from ScanID.
	// AllEligible asks a container update for every container eligible for
	// a bulk update. RemoveImages also removes a removed container's image
	// when nothing else uses it. FromJob is the update a container rollback
	// undoes.
	Containers   []ContainerChange `json:"containers,omitempty"`
	AllEligible  bool              `json:"all_eligible,omitempty"`
	RemoveImages bool              `json:"remove_images,omitempty"`
	FromJob      int64             `json:"from_job,omitempty"`
	// Bump is a version bump's group (patch or next) and BumpPlans its tag
	// tokens, frozen from ScanID. ReadNotes confirms the release notes of a
	// next-release bump were read. ConfirmRestore confirms rolling back a
	// bump of a stateful image or identity provider by restoring its files
	// rather than the guest snapshot.
	Bump           string     `json:"bump,omitempty"`
	BumpPlans      []BumpPlan `json:"bump_plans,omitempty"`
	ReadNotes      bool       `json:"read_notes,omitempty"`
	ConfirmRestore bool       `json:"confirm_restore,omitempty"`
	// Adopt is a conversion of a docker run container to compose.
	Adopt *AdoptPlan `json:"adopt,omitempty"`
}

// Summary describes an apply's patch set for job lists: "security, 12
// packages". It is empty for a full upgrade.
func (o Options) Summary() string {
	switch {
	case o.Adopt != nil:
		return o.Adopt.Name + " → compose"
	case o.FromJob != 0:
		return fmt.Sprintf("from job %d", o.FromJob)
	case len(o.BumpPlans) == 1 && len(o.BumpPlans[0].Containers) == 1:
		return o.BumpPlans[0].Containers[0] + " → " + o.BumpPlans[0].NewTag
	case len(o.BumpPlans) == 1:
		return fmt.Sprintf("%d containers → %s", len(o.BumpPlans[0].Containers), o.BumpPlans[0].NewTag)
	case len(o.BumpPlans) > 1:
		return fmt.Sprintf("%s, %d containers", o.Bump, len(o.Containers))
	case o.AllEligible && o.Bump != "":
		return o.Bump + ", all eligible"
	case o.AllEligible:
		return "all eligible"
	case len(o.Containers) == 1:
		return o.Containers[0].Name
	case len(o.Containers) > 1:
		return fmt.Sprintf("%d containers", len(o.Containers))
	}
	if o.Set == "" || o.Set == store.SetAll {
		return ""
	}
	n := len(o.Packages)
	if n == 1 {
		return o.Set + ", 1 package"
	}
	return fmt.Sprintf("%s, %d packages", o.Set, n)
}

// ParseOptions decodes a job's stored options; bad JSON gives zero options.
func ParseOptions(raw string) Options {
	var o Options
	_ = json.Unmarshal([]byte(raw), &o)
	return o
}

// SnapshotPrefix marks snapshots labrat created (and may prune).
const SnapshotPrefix = "labrat-"

// Runner owns the worker pool.
type Runner struct {
	Store  *store.Store
	PVE    *pve.Client
	Remote *remote.Runner
	Vuln   *vuln.Client
	// Trivy matches container image SBOMs; Registry checks for newer images.
	// Either may be nil, which skips that part of container scanning.
	Trivy    *containers.Matcher
	Registry *containers.Checker
	// LLMKeyEnv is the API key from the environment, used when the
	// llm_api_key setting is empty.
	LLMKeyEnv string
	// NewReviewer builds the LLM client; nil means llm.New. Tests swap it.
	NewReviewer func(llm.Settings) (llm.Reviewer, error)

	queue   chan int64
	reviews chan int64 // LLM reviews: one worker, so a local model gets one request at a time
	mu      sync.Mutex
	cancels map[int64]context.CancelFunc // running review jobs, guarded by mu
	slots   nodeSlots                    // per-node apply limits, guarded by mu
	wg      sync.WaitGroup
	ctx     context.Context
	started bool
	workers int

	// ScanInterval is the scheduled rescan period; the patch modal warns
	// about scans older than it. Zero disables the warning.
	ScanInterval time.Duration

	selfS selfState // where labrat itself runs
}

// New creates a runner; call Start to launch workers.
func New(st *store.Store, client *pve.Client, rr *remote.Runner, vc *vuln.Client) *Runner {
	return &Runner{Store: st, PVE: client, Remote: rr, Vuln: vc, queue: make(chan int64, 4096), reviews: make(chan int64, 4096)}
}

// Start launches n job workers, plus one worker for LLM reviews, that run
// until ctx is cancelled. Reviews have their own single worker so they never
// hold up scans or applies, and so a local model server, which usually
// handles one request at a time, is not sent several at once.
func (r *Runner) Start(ctx context.Context, n int) {
	r.mu.Lock()
	r.ctx, r.started, r.workers = ctx, true, n
	r.mu.Unlock()
	work := func(q chan int64) {
		defer r.wg.Done()
		for {
			select {
			case <-ctx.Done():
				return
			case id := <-q:
				r.run(ctx, id)
			}
		}
	}
	r.wg.Add(n + 1)
	for range n {
		go work(r.queue)
	}
	go work(r.reviews)
}

// Wait blocks until all workers have exited.
func (r *Runner) Wait() { r.wg.Wait() }

// Workers returns the number of job workers Start launched.
func (r *Runner) Workers() int {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.workers
}

// ErrBusy means the host already has a queued or running job.
var ErrBusy = errors.New("host already has an active job")

// ErrReviewRunning means the host's LLM review is running and the request did
// not confirm cancelling it (Options.CancelReview).
var ErrReviewRunning = fmt.Errorf("%w: an LLM review is running; confirm cancelling it", ErrBusy)

// ErrScanChanged means a partial apply named a scan that is no longer the
// host's latest, so its package list may be out of date.
var ErrScanChanged = errors.New("the host was rescanned; review the new package list")

// Enqueue validates and queues a job for a host.
func (r *Runner) Enqueue(ctx context.Context, hostID, kind string, opts Options) (int64, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	h, err := r.Store.Host(ctx, hostID)
	if err != nil {
		return 0, err
	}
	// A review gives way to any other job: the host's next scan queues a
	// fresh one. A queued review is cancelled silently; a running one only
	// when the request confirms it. It is cancelled after validation, so a
	// rejected request leaves it running.
	active, busy := r.Store.ActiveJob(ctx, hostID)
	if busy {
		if active.Kind != KindReview || kind == KindReview {
			return 0, ErrBusy
		}
		if active.Status == "running" && !opts.CancelReview {
			return 0, ErrReviewRunning
		}
	}
	switch kind {
	case KindScan, KindReview:
	case KindApply:
		if !h.InScope() {
			return 0, errors.New("host is out of scope")
		}
		if h.Kind == "node" {
			if opts.ConfirmName != h.Name {
				return 0, errors.New("type the node name to confirm patching a Proxmox node")
			}
		}
		switch opts.Reboot {
		case "":
			opts.Reboot = RebootNever
		case RebootNever, RebootIfRequired, RebootAlways:
		default:
			return 0, fmt.Errorf("invalid reboot policy %q", opts.Reboot)
		}
		if err := r.freezeSet(ctx, h, &opts); err != nil {
			return 0, err
		}
	case KindRollback:
		if h.Kind == "node" {
			return 0, errors.New("proxmox nodes cannot be rolled back")
		}
		if r.IsSelfHost(h.ID) {
			return 0, errors.New(SelfRollbackReason)
		}
	case KindContainerUpdate, KindContainerRemove:
		if !h.InScope() {
			return 0, errors.New("host is out of scope")
		}
		if err := r.freezeContainers(ctx, h, kind, &opts); err != nil {
			return 0, err
		}
	case KindContainerBump:
		if !h.InScope() {
			return 0, errors.New("host is out of scope")
		}
		if err := r.freezeBump(ctx, h, &opts); err != nil {
			return 0, err
		}
	case KindContainerRollback:
		if !h.InScope() {
			return 0, errors.New("host is out of scope")
		}
		if err := r.checkRollbackSource(ctx, h, &opts); err != nil {
			return 0, err
		}
	case KindContainerAdopt:
		if !h.InScope() {
			return 0, errors.New("host is out of scope")
		}
		if err := r.freezeAdopt(ctx, h, &opts); err != nil {
			return 0, err
		}
	default:
		return 0, fmt.Errorf("unknown job kind %q", kind)
	}
	if kind != KindReview && !h.Present {
		return 0, errors.New("host is no longer in the Proxmox inventory")
	}
	if busy {
		_ = r.Store.FinishJob(ctx, active.ID, "failed", "cancelled: superseded by a "+kind+" job")
		if cancel := r.cancels[active.ID]; cancel != nil {
			cancel()
		}
		if _, still := r.Store.ActiveJob(ctx, hostID); still {
			return 0, ErrBusy
		}
	}
	id, err := r.Store.CreateJob(ctx, hostID, kind, opts)
	if err != nil {
		return 0, err
	}
	q := r.queue
	if kind == KindReview {
		q = r.reviews
	}
	select {
	case q <- id:
	default:
		_ = r.Store.FinishJob(ctx, id, "failed", "job queue is full")
		return 0, errors.New("job queue is full")
	}
	return id, nil
}

// freezeSet checks an apply's patch set and records the package names it
// will install, taken from the host's latest scan.
func (r *Runner) freezeSet(ctx context.Context, h *store.Host, opts *Options) error {
	if opts.Set == "" {
		opts.Set = store.SetAll
	}
	if !store.ValidSet(opts.Set) {
		return fmt.Errorf("unknown patch set %q", opts.Set)
	}
	if opts.Set == store.SetAll {
		opts.Packages, opts.ScanID = nil, 0
		return nil
	}
	if h.Platform == "alpine" {
		return errors.New("alpine hosts can only apply all updates")
	}
	if h.LastScanID == 0 {
		return errors.New("host has not been scanned")
	}
	if opts.ScanID != 0 && opts.ScanID != h.LastScanID {
		return ErrScanChanged
	}
	opts.ScanID = h.LastScanID
	ups, err := r.Store.PatchSet(ctx, h.LastScanID, opts.Set)
	if err != nil {
		return err
	}
	// Names repeat across architectures and in scans stored before dnf
	// duplicates were dropped; the frozen list holds each name once.
	opts.Packages = nil
	seen := map[string]bool{}
	for _, u := range ups {
		if !seen[u.Name] {
			seen[u.Name] = true
			opts.Packages = append(opts.Packages, u.Name)
		}
	}
	if len(opts.Packages) == 0 {
		return fmt.Errorf("no pending %s updates", opts.Set)
	}
	if _, err := collect.PackageArgs(false, opts.Packages); err != nil {
		if _, werr := collect.PackageArgs(true, opts.Packages); werr != nil {
			return err
		}
	}
	return nil
}

func (r *Runner) logf(ctx context.Context, jobID int64, format string, args ...any) {
	r.Store.Log(context.WithoutCancel(ctx), jobID, fmt.Sprintf(format, args...))
}

// jobError lets a job end in a status other than failed.
type jobError struct {
	status string
	msg    string
}

func (e *jobError) Error() string { return e.msg }

func degraded(format string, args ...any) error {
	return &jobError{status: "degraded", msg: fmt.Sprintf(format, args...)}
}

func (r *Runner) run(ctx context.Context, id int64) {
	j, err := r.Store.Job(ctx, id)
	if err != nil {
		slog.Error("load job", "id", id, "err", err)
		return
	}
	var opts Options
	_ = json.Unmarshal([]byte(j.Options), &opts)
	if j.Kind == KindReview {
		// Registered before the claim, so a job that supersedes the review
		// right after it starts can always cancel it.
		var cancel context.CancelFunc
		ctx, cancel = context.WithCancel(ctx)
		r.mu.Lock()
		if r.cancels == nil {
			r.cancels = map[int64]context.CancelFunc{}
		}
		r.cancels[id] = cancel
		r.mu.Unlock()
		defer func() {
			r.mu.Lock()
			delete(r.cancels, id)
			r.mu.Unlock()
			cancel()
		}()
	}
	if j.Kind == KindApply || j.Kind == KindRollback || IsContainerKind(j.Kind) {
		h, err := r.Store.Host(ctx, j.HostID)
		if err == nil {
			isNode := h.Kind == "node"
			if !r.acquire(ctx, j, h.Node, isNode) {
				return // waits for a slot on its node; release requeues it
			}
			defer r.release(ctx, h.Node, isNode)
		}
	}
	if ok, err := r.Store.ClaimJob(ctx, id); err != nil || !ok {
		return // cancelled while it waited
	}
	r.logf(ctx, id, "%s job started", j.Kind)

	defer func() {
		if p := recover(); p != nil {
			slog.Error("job panic", "id", id, "panic", p)
			_ = r.Store.FinishJob(context.WithoutCancel(ctx), id, "failed", fmt.Sprintf("internal error: %v", p))
		}
	}()

	h, err := r.Store.Host(ctx, j.HostID)
	if err == nil {
		switch j.Kind {
		case KindScan:
			_, err = r.scan(ctx, id, h, opts.Refresh)
		case KindApply:
			err = r.apply(ctx, j, h, opts)
		case KindRollback:
			err = r.rollback(ctx, j, h, opts)
		case KindReview:
			err = r.review(ctx, id, h.ID, opts)
		case KindContainerUpdate:
			err = r.containerUpdate(ctx, j, h, opts)
		case KindContainerRollback:
			err = r.containerRollback(ctx, j, h, opts)
		case KindContainerRemove:
			err = r.containerRemove(ctx, j, h, opts)
		case KindContainerBump:
			err = r.containerBump(ctx, j, h, opts)
		case KindContainerAdopt:
			err = r.containerAdopt(ctx, j, h, opts)
		default:
			err = fmt.Errorf("unknown job kind %q", j.Kind)
		}
	}

	status, msg := "ok", ""
	if err != nil {
		status, msg = "failed", err.Error()
		var je *jobError
		if errors.As(err, &je) {
			status = je.status
		}
		if ctx.Err() != nil {
			msg = "cancelled: " + msg
		}
		r.logf(ctx, id, "%s: %s", status, msg)
	} else {
		r.logf(ctx, id, "finished")
	}
	_ = r.Store.FinishJob(context.WithoutCancel(ctx), id, status, msg)
	if j.Kind == KindScan && err == nil && ctx.Err() == nil {
		r.autoReview(ctx, id, j.HostID)
	}
}

// ---- target resolution ----

func (r *Runner) target(ctx context.Context, jobID int64, h *store.Host) (remote.Target, error) {
	t := remote.Target{Kind: h.Kind, Node: h.Node, VMID: h.VMID}
	if h.Kind == "node" {
		return t, nil
	}
	if r.PVE == nil {
		return t, errors.New("proxmox API is not configured")
	}
	st, err := r.PVE.Status(ctx, h.Kind, h.Node, h.VMID)
	if err != nil {
		return t, fmt.Errorf("guest status: %w", err)
	}
	if st.Status != "running" {
		return t, fmt.Errorf("guest is %s; start it to scan or patch", st.Status)
	}
	if h.Kind == "qemu" {
		info, err := r.PVE.AgentOSInfo(ctx, h.Node, h.VMID)
		if err != nil {
			return t, fmt.Errorf("qemu guest agent not responding (install and enable qemu-guest-agent): %w", err)
		}
		t.Windows = info.ID == "mswindows"
		r.logf(ctx, jobID, "guest agent reports %s", firstNonEmpty(info.PrettyName, info.Name, info.ID))
	}
	return t, nil
}

func firstNonEmpty(s ...string) string {
	for _, v := range s {
		if v != "" {
			return v
		}
	}
	return ""
}

// collect runs the scan script and parses its output.
func (r *Runner) collect(ctx context.Context, jobID int64, t remote.Target, refresh bool) (*collect.Result, error) {
	ctx, cancel := context.WithTimeout(ctx, 20*time.Minute)
	defer cancel()
	res, err := r.Remote.Run(ctx, t, collect.ScanScript(t.Windows, refresh))
	if err != nil {
		return nil, err
	}
	cr := collect.Parse(res.Stdout)
	if !cr.Complete {
		return nil, fmt.Errorf("collector did not finish (exit %d): %s", res.Exit, tail(res.Stderr, 600))
	}
	if strings.TrimSpace(res.Stderr) != "" {
		r.logf(ctx, jobID, "collector stderr: %s", tail(res.Stderr, 600))
	}
	return cr, nil
}

func tail(s string, n int) string {
	s = strings.TrimSpace(s)
	if len(s) <= n {
		return s
	}
	return "…" + s[len(s)-n:]
}

// ---- scan ----

// scan collects, evaluates and stores a full scan. It returns the parsed
// collector result for callers that need more than the stored summary.
func (r *Runner) scan(ctx context.Context, jobID int64, h *store.Host, refresh bool) (*collect.Result, error) {
	scanID, err := r.Store.StartScan(ctx, h.ID)
	if err != nil {
		return nil, err
	}
	cr, err := r.scanInto(ctx, jobID, scanID, h, refresh)
	if err != nil {
		_ = r.Store.FailScan(context.WithoutCancel(ctx), scanID, err.Error())
		return nil, err
	}
	return cr, nil
}

func (r *Runner) scanInto(ctx context.Context, jobID, scanID int64, h *store.Host, refresh bool) (*collect.Result, error) {
	t, err := r.target(ctx, jobID, h)
	if err != nil {
		return nil, err
	}
	r.logf(ctx, jobID, "collecting packages (refresh=%v)", refresh)
	cr, err := r.collect(ctx, jobID, t, refresh)
	if err != nil {
		return nil, err
	}
	if refresh && cr.RefreshLog != "" {
		r.logf(ctx, jobID, "metadata refresh: %s", tail(cr.RefreshLog, 400))
	}

	sr := &store.ScanResult{Scan: store.Scan{
		ID: scanID, HostID: h.ID, Platform: cr.Platform(), OSName: cr.OSName(),
		PackageCount: len(cr.Packages), RebootRequired: cr.RebootRequired, FailedServices: cr.FailedServices,
		// An LXC whose root maps to the node's root is privileged.
		Privileged: h.Kind == "lxc" && cr.IdentityUIDMap,
	}}
	if t.Windows && sr.OSName == "" {
		sr.OSName = "Windows"
	}
	for p := range cr.InUse {
		sr.InUse = append(sr.InUse, p)
	}
	sort.Strings(sr.InUse)

	if !cr.Supported() {
		sr.Status = "unsupported"
		sr.Error = "no supported package manager found (apk, apt, dnf/yum, Windows Update)"
		r.logf(ctx, jobID, "platform %q is unsupported; marking host unsupported", sr.Platform)
		sr.Warnings = append(sr.Warnings, r.scanContainers(ctx, jobID, scanID, t, cr)...)
		if err := r.Store.FinishScan(ctx, sr); err != nil {
			return cr, err
		}
		r.refreshExposure(ctx, jobID, scanID, cr)
		return cr, nil
	}
	if cr.UpdateError != "" {
		// An empty update list from a crashed package manager is not "fully
		// patched"; fail the scan so the last good result stays in place.
		return nil, errors.New(cr.UpdateError)
	}
	sr.Warnings = append(sr.Warnings, cr.Warnings...)
	r.logf(ctx, jobID, "%s: %d packages installed, %d updates pending", sr.OSName, len(cr.Packages), len(cr.Updates))

	sr.Ecosystem = cr.Ecosystem()
	if sr.Ecosystem == "" && !t.Windows && cr.OSID() != "ol" { // Oracle Linux uses its OVAL feed
		sr.Warnings = append(sr.Warnings, "OSV has no data for "+sr.Platform+"; CVEs come from package manager advisories only")
	}
	ev := r.Vuln.EvaluateHost(ctx, vuln.Host{
		Ecosystem: sr.Ecosystem,
		OSID:      cr.OSID(),
		OSVersion: cr.OSVersionID(),
		Packages:  cr.Packages,
		Updates:   cr.Updates,
	})
	sr.Warnings = append(sr.Warnings, ev.Warnings...)
	sr.Vulns = ev.Links
	if ev.Evaluated > 0 {
		r.logf(ctx, jobID, "%d packages evaluated against OSV", ev.Evaluated)
	}

	// findings that cannot run here (kernel headers; a kernel in a
	// container) stay listed but count for nothing
	pkgsOf := map[string][]string{}
	for _, l := range ev.Links {
		pkgsOf[l.VulnID] = append(pkgsOf[l.VulnID], l.Package)
	}
	inert := map[string]bool{}
	for id, ps := range pkgsOf {
		inert[id] = risk.InertAll(ps, h.Kind == "lxc") != ""
	}
	fixedBy := map[string]int{}
	fixed, open := map[string]bool{}, map[string]bool{}
	for _, l := range ev.Links {
		if inert[l.VulnID] {
			continue
		}
		if l.Status == store.VulnFixed {
			fixed[l.VulnID] = true
			fixedBy[l.Package]++
		} else {
			open[l.VulnID] = true
		}
	}
	for id := range fixed {
		delete(open, id)
		v := ev.Vulns[id]
		if v == nil {
			continue
		}
		sr.MaxCVSS = max(sr.MaxCVSS, v.CVSSScore)
		cves := v.CVEs
		if len(cves) == 0 {
			cves = []string{v.ID}
		}
		for _, c := range cves {
			if r.Store.IsKEV(ctx, c) {
				sr.VulnKEV++
				break
			}
		}
	}
	sr.VulnFixable, sr.VulnOpen = len(fixed), len(open)

	var scores []int
	for _, u := range cr.Updates {
		a := risk.Assess(u, cr.InUse, t.Windows)
		reasons := a.Reasons
		if n := fixedBy[u.Name]; n > 0 {
			reasons = append(reasons, fmt.Sprintf("fixes %d known vulnerabilities", n))
		}
		scores = append(scores, a.Score)
		sr.Updates = append(sr.Updates, store.Update{
			Name: u.Name, Source: u.Source, Arch: u.Arch, Installed: u.Installed, Candidate: u.Candidate,
			Action: u.Action, Title: u.Title, KB: u.KB, Category: u.Category, Advisory: u.Advisory, Severity: u.Severity,
			Jump: a.Jump, Critical: a.Critical, InUse: a.InUse, Reboot: a.Reboot, RiskScore: a.Score, RiskReasons: reasons,
		})
	}
	sr.RiskScore = risk.HostScore(scores)
	sr.RiskBand = risk.Band(sr.RiskScore)
	if len(cr.Updates) == 0 {
		sr.RiskBand = "none"
	}
	sr.Warnings = append(sr.Warnings, r.scanContainers(ctx, jobID, scanID, t, cr)...)
	sr.Status = "ok"
	if err := r.Store.FinishScan(ctx, sr); err != nil {
		return nil, err
	}
	r.DetectSelf(ctx)
	r.refreshExposure(ctx, jobID, scanID, cr)
	r.logf(ctx, jobID, "risk %d (%s); %d vulns fixed by updates (%d KEV, max CVSS %.1f), %d still open",
		sr.RiskScore, sr.RiskBand, sr.VulnFixable, sr.VulnKEV, sr.MaxCVSS, sr.VulnOpen)
	for _, w := range sr.Warnings {
		r.logf(ctx, jobID, "warning: %s", w)
	}
	return cr, nil
}

// ---- apply ----

func (r *Runner) apply(ctx context.Context, j *store.Job, h *store.Host, opts Options) error {
	if !h.InScope() {
		return errors.New("host is out of scope")
	}
	if h.Kind == "node" && opts.ConfirmName != h.Name {
		return errors.New("node name confirmation does not match")
	}
	t, err := r.target(ctx, j.ID, h)
	if err != nil {
		return err
	}

	// Preflight: fresh baseline without refreshing metadata.
	r.logf(ctx, j.ID, "preflight: collecting baseline")
	base, err := r.collect(ctx, j.ID, t, false)
	if err != nil {
		return fmt.Errorf("preflight: %w", err)
	}
	if !base.Supported() {
		return errors.New("preflight: platform is unsupported")
	}
	if len(base.FailedServices) > 0 {
		r.logf(ctx, j.ID, "preflight: already failed before patching: %s", strings.Join(base.FailedServices, ", "))
	}
	var packages []string
	if opts.Set != "" && opts.Set != store.SetAll {
		if base.Family == "apk" {
			return errors.New("alpine hosts can only apply all updates")
		}
		var gone []string
		packages, gone = stillPending(opts.Packages, base.Updates)
		r.logf(ctx, j.ID, "patch set %s: %d of %d packages still pending", opts.Set, len(packages), len(opts.Packages))
		if len(gone) > 0 {
			r.logf(ctx, j.ID, "already up to date: %s", strings.Join(gone, ", "))
		}
		if len(packages) == 0 {
			r.logf(ctx, j.ID, "nothing left to install")
			return nil
		}
	}
	// Upgrade the guest agent on its own, after everything else: its
	// upgrade restarts the agent, which loses the output of whatever the
	// agent is running. Kept last, only this small step needs recovering.
	steps := [][]string{packages}
	if h.Kind == "qemu" && !t.Windows {
		if rest, agent := splitAgent(packages); len(agent) > 0 && len(rest) > 0 {
			steps = [][]string{rest, agent}
		}
	}
	self := r.IsSelfHost(h.ID)
	scripts := make([]string, len(steps))
	for i, pk := range steps {
		if self && !t.Windows {
			scripts[i], err = collect.SelfApplyScript(pk)
		} else {
			scripts[i], err = collect.ApplyScript(t.Windows, pk)
		}
		if err != nil {
			return err
		}
	}
	if self {
		r.logf(ctx, j.ID, "labrat's own host: needrestart will restart no services and labrat will not reboot it")
	}

	if err := r.snapshot(ctx, j, h, opts, "pre-patch"); err != nil {
		return err
	}

	// Apply.
	var out strings.Builder
	for i, script := range scripts {
		switch {
		case len(scripts) == 1:
			r.logf(ctx, j.ID, "applying updates")
		case i == 0:
			r.logf(ctx, j.ID, "applying updates (%d packages; the guest agent follows separately)", len(steps[0]))
		default:
			r.logf(ctx, j.ID, "upgrading the guest agent: %s", strings.Join(steps[i], " "))
		}
		actx, cancel := context.WithTimeout(ctx, 2*time.Hour)
		st := r.newStreamer(ctx, j.ID, nil)
		res, err := r.Remote.RunStream(actx, t, script, st.line)
		if errors.Is(err, pve.ErrExecLost) {
			res, err = r.recoverApply(actx, j.ID, t, script)
			if err == nil {
				st.all(res.Stdout)
			}
		}
		cancel()
		st.finish()
		if err != nil {
			return fmt.Errorf("apply: %w%s", err, r.rollbackHint(ctx, j.ID))
		}
		if s := strings.TrimSpace(res.Stderr); s != "" {
			r.logf(ctx, j.ID, "stderr: %s", tail(s, 2000))
		}
		if res.Exit != 0 {
			return fmt.Errorf("package manager exited with status %d%s", res.Exit, r.rollbackHint(ctx, j.ID))
		}
		out.WriteString(res.Stdout)
	}
	res := &remote.Result{Stdout: out.String()}
	if self {
		if svcs := collect.WouldRestart(res.Stdout); len(svcs) > 0 {
			r.logf(ctx, j.ID, "needrestart would have restarted: %s (restart them, or reboot, when convenient)", strings.Join(svcs, ", "))
		}
	}

	// Reboot.
	needReboot := opts.Reboot == RebootAlways
	if opts.Reboot == RebootIfRequired {
		if post, err := r.collect(ctx, j.ID, t, false); err == nil {
			needReboot = post.RebootRequired || strings.Contains(res.Stdout, "reboot=True")
		} else {
			r.logf(ctx, j.ID, "could not check reboot requirement: %v", err)
		}
	}
	if needReboot {
		if self {
			r.logf(ctx, j.ID, "reboot required: reboot labrat's host (%s) manually", hostLabel(h))
		} else if h.Kind == "node" {
			r.logf(ctx, j.ID, "reboot required: reboot node %s manually after migrating guests", h.Name)
		} else if err := r.reboot(ctx, j.ID, h); err != nil {
			return degraded("updates applied but reboot failed: %v%s", err, r.rollbackHint(ctx, j.ID))
		}
	}

	// Health check.
	r.settle(ctx, j.ID, t, base.FailedServices)
	r.logf(ctx, j.ID, "health check: rescanning")
	post, err := r.scan(ctx, j.ID, h, false)
	if err != nil {
		return degraded("updates applied but health check failed: %v%s", err, r.rollbackHint(ctx, j.ID))
	}
	if newly := newlyFailed(base.FailedServices, post.FailedServices); len(newly) > 0 {
		return degraded("services failing after patch: %s%s", strings.Join(newly, ", "), r.rollbackHint(ctx, j.ID))
	}
	r.logf(ctx, j.ID, "health check passed; %d updates still pending", len(post.Updates))
	return nil
}

// snapshot takes the pre-change guest snapshot, unless the host is a node
// or the request skipped it, and prunes old labrat snapshots.
func (r *Runner) snapshot(ctx context.Context, j *store.Job, h *store.Host, opts Options, what string) error {
	switch {
	case h.Kind == "node":
		r.logf(ctx, j.ID, "proxmox node: no snapshot possible, proceeding as confirmed")
		return nil
	case opts.NoSnapshot:
		r.logf(ctx, j.ID, "snapshot skipped by request")
		return nil
	}
	if r.PVE == nil {
		return errors.New("proxmox API is not configured")
	}
	name := SnapshotPrefix + time.Now().UTC().Format("20060102150405")
	r.logf(ctx, j.ID, "creating snapshot %s", name)
	sctx, cancel := context.WithTimeout(ctx, 30*time.Minute)
	err := r.PVE.CreateSnapshot(sctx, h.Kind, h.Node, h.VMID, name, "labrat "+what+" snapshot (job "+strconv.FormatInt(j.ID, 10)+")")
	cancel()
	if err != nil {
		return fmt.Errorf("snapshot failed, nothing was changed: %w", err)
	}
	_ = r.Store.SetJobSnapshot(ctx, j.ID, name)
	r.pruneSnapshots(ctx, j.ID, h, name)
	return nil
}

// splitAgent separates the guest agent package from the rest of a list.
func splitAgent(packages []string) (rest, agent []string) {
	for _, p := range packages {
		if p == "qemu-guest-agent" || strings.HasPrefix(p, "qemu-guest-agent.") || strings.HasPrefix(p, "qemu-guest-agent:") {
			agent = append(agent, p)
		} else {
			rest = append(rest, p)
		}
	}
	return rest, agent
}

// stillPending splits a frozen package list into the names the fresh
// baseline still shows as pending and those already up to date.
func stillPending(names []string, pending []collect.Update) (keep, gone []string) {
	now := map[string]bool{}
	for _, u := range pending {
		now[u.Name] = true
	}
	for _, n := range names {
		if now[n] {
			keep = append(keep, n)
		} else {
			gone = append(gone, n)
		}
	}
	return keep, gone
}

// How long settle waits for services to start, and how often it checks.
// Windows starts automatic (delayed start) services about two minutes after
// boot, and a loaded guest can take longer.
var settleLinux, settleWindows, settlePoll = 2 * time.Minute, 5 * time.Minute, 15 * time.Second

// settle waits until no service is failing that was not failing before the
// patch, or until the grace period ends. Right after a reboot many services
// have not started yet, so the health check would report them as failed.
// settle only waits; the health check that follows decides.
func (r *Runner) settle(ctx context.Context, jobID int64, t remote.Target, base []string) {
	grace := settleLinux
	if t.Windows {
		grace = settleWindows
	}
	deadline := time.Now().Add(grace)
	waited := false
	for {
		res, err := r.Remote.Run(ctx, t, collect.FailedScript(t.Windows))
		if err != nil {
			r.logf(ctx, jobID, "could not check services: %v", err)
			return
		}
		newly := newlyFailed(base, collect.ParseFailed(res.Stdout))
		if len(newly) == 0 {
			if waited {
				r.logf(ctx, jobID, "services settled")
			}
			return
		}
		if !time.Now().Before(deadline) {
			r.logf(ctx, jobID, "services still not running after %s", grace)
			return
		}
		r.logf(ctx, jobID, "waiting for services to start: %s", strings.Join(newly, ", "))
		waited = true
		select {
		case <-ctx.Done():
			return
		case <-time.After(settlePoll):
		}
	}
}

// newlyFailed returns the services in now that are not in before.
func newlyFailed(before, now []string) []string {
	was := map[string]bool{}
	for _, s := range before {
		was[s] = true
	}
	var newly []string
	for _, s := range now {
		if !was[s] {
			newly = append(newly, s)
		}
	}
	return newly
}

// recoverApply handles a guest agent that restarted while the upgrade ran,
// usually because the upgrade included qemu-guest-agent. The upgrade itself
// may still be running or may have finished, but its outcome is lost. Wait
// for the package manager to exit, then run the upgrade again: it finishes
// whatever is left (or does nothing) and reports a real exit status.
func (r *Runner) recoverApply(ctx context.Context, jobID int64, t remote.Target, script string) (*remote.Result, error) {
	r.logf(ctx, jobID, "the guest agent restarted during the upgrade (it probably upgraded itself); its output is lost")
	if t.Windows {
		return nil, errors.New("guest agent restarted during the upgrade; check the host and rescan")
	}
	r.logf(ctx, jobID, "waiting for the package manager to finish")
	res, err := r.runWhenAgentUp(ctx, t, collect.WaitScript())
	if err != nil {
		return nil, fmt.Errorf("waiting for the package manager: %w", err)
	}
	if res.Exit != 0 {
		return nil, fmt.Errorf("package manager still running after the guest agent restarted: %s", strings.TrimSpace(res.Stderr))
	}
	r.logf(ctx, jobID, "re-running the upgrade to finish and verify it")
	return r.runWhenAgentUp(ctx, t, script)
}

// runWhenAgentUp runs a script, retrying for a few minutes while the guest
// agent is not answering.
func (r *Runner) runWhenAgentUp(ctx context.Context, t remote.Target, script string) (*remote.Result, error) {
	deadline := time.Now().Add(agentWait)
	for {
		res, err := r.Remote.Run(ctx, t, script)
		if err == nil || !pve.AgentUnavailable(err) || time.Now().After(deadline) {
			return res, err
		}
		select {
		case <-ctx.Done():
			return nil, ctx.Err()
		case <-time.After(agentRetry):
		}
	}
}

// How long runWhenAgentUp waits for the guest agent, and how often it tries.
var agentWait, agentRetry = 3 * time.Minute, 5 * time.Second

func (r *Runner) rollbackHint(ctx context.Context, jobID int64) string {
	j, err := r.Store.Job(ctx, jobID)
	if err != nil || j.Snapshot == "" || r.IsSelfHost(j.HostID) {
		return ""
	}
	return " (snapshot " + j.Snapshot + " is available for rollback)"
}

func (r *Runner) logOutput(ctx context.Context, jobID int64, out string, maxLines int) {
	lines := strings.Split(strings.ReplaceAll(strings.TrimSpace(out), "\r\n", "\n"), "\n")
	if len(lines) > maxLines {
		r.logf(ctx, jobID, "… %d earlier lines omitted", len(lines)-maxLines)
		lines = lines[len(lines)-maxLines:]
	}
	for _, l := range lines {
		if l = strings.TrimRight(l, " \r"); l != "" {
			r.Store.Log(context.WithoutCancel(ctx), jobID, "| "+l)
		}
	}
}

// Limits on the output a streamer logs: the first streamHead lines as they
// come, then, when the command ends, the last streamTail of the rest.
const streamHead, streamTail = 1000, 100

// streamer logs a remote command's output to a job as it arrives, so a long
// upgrade shows progress in the job log instead of all at once at the end.
// Blank lines, and lines keep rejects, are dropped.
type streamer struct {
	r     *Runner
	ctx   context.Context
	jobID int64
	keep  func(string) bool

	mu      sync.Mutex
	n       int      // lines logged
	skipped int      // lines past streamHead
	rest    []string // the last streamTail of those
	done    bool
}

func (r *Runner) newStreamer(ctx context.Context, jobID int64, keep func(string) bool) *streamer {
	return &streamer{r: r, ctx: context.WithoutCancel(ctx), jobID: jobID, keep: keep}
}

func (s *streamer) line(l string) {
	l = strings.TrimRight(l, " \r")
	if l == "" || (s.keep != nil && !s.keep(l)) {
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.done {
		return
	}
	if s.n < streamHead {
		s.n++
		s.r.Store.Log(s.ctx, s.jobID, "| "+l)
		return
	}
	s.skipped++
	s.rest = append(s.rest, l)
	if len(s.rest) > streamTail {
		s.rest = s.rest[len(s.rest)-streamTail:]
	}
}

// all feeds a whole output through line.
func (s *streamer) all(out string) {
	for _, l := range strings.Split(strings.ReplaceAll(out, "\r\n", "\n"), "\n") {
		s.line(l)
	}
}

// finish logs the tail of what went past streamHead.
func (s *streamer) finish() {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.done {
		return
	}
	s.done = true
	if s.skipped == 0 {
		return
	}
	if omitted := s.skipped - len(s.rest); omitted > 0 {
		s.r.logf(s.ctx, s.jobID, "… %d lines omitted", omitted)
	}
	for _, l := range s.rest {
		s.r.Store.Log(s.ctx, s.jobID, "| "+l)
	}
}

func (r *Runner) snapshotKeep(ctx context.Context) int {
	n, err := strconv.Atoi(r.Store.Setting(ctx, "snapshot_keep"))
	if err != nil || n < 1 {
		return 2
	}
	return n
}

// pruneSnapshots deletes the oldest labrat snapshots beyond the keep count.
func (r *Runner) pruneSnapshots(ctx context.Context, jobID int64, h *store.Host, keepName string) {
	snaps, err := r.PVE.Snapshots(ctx, h.Kind, h.Node, h.VMID)
	if err != nil {
		r.logf(ctx, jobID, "could not list snapshots for pruning: %v", err)
		return
	}
	var ours []pve.Snapshot
	for _, s := range snaps {
		if strings.HasPrefix(s.Name, SnapshotPrefix) {
			ours = append(ours, s)
		}
	}
	sort.Slice(ours, func(i, k int) bool { return ours[i].Name > ours[k].Name }) // timestamped names: newest first
	keep := r.snapshotKeep(ctx)
	for i, s := range ours {
		if i < keep || s.Name == keepName {
			continue
		}
		r.logf(ctx, jobID, "pruning old snapshot %s", s.Name)
		if err := r.PVE.DeleteSnapshot(ctx, h.Kind, h.Node, h.VMID, s.Name); err != nil {
			r.logf(ctx, jobID, "could not delete snapshot %s: %v", s.Name, err)
		}
	}
}

func (r *Runner) reboot(ctx context.Context, jobID int64, h *store.Host) error {
	if r.IsSelfHost(h.ID) {
		return errors.New(SelfRebootReason)
	}
	r.logf(ctx, jobID, "rebooting guest")
	rctx, cancel := context.WithTimeout(ctx, 10*time.Minute)
	defer cancel()
	if err := r.PVE.Power(rctx, h.Kind, h.Node, h.VMID, "reboot"); err != nil {
		return err
	}
	return r.waitUp(ctx, jobID, h)
}

// waitUp waits until the guest accepts commands again.
func (r *Runner) waitUp(ctx context.Context, jobID int64, h *store.Host) error {
	ctx, cancel := context.WithTimeout(ctx, 10*time.Minute)
	defer cancel()
	tick := time.NewTicker(5 * time.Second)
	defer tick.Stop()
	select {
	case <-time.After(10 * time.Second):
	case <-ctx.Done():
		return ctx.Err()
	}
	for {
		var err error
		if h.Kind == "qemu" {
			err = r.PVE.AgentPing(ctx, h.Node, h.VMID)
		} else {
			var res *remote.Result
			res, err = r.Remote.Run(ctx, remote.Target{Kind: h.Kind, Node: h.Node, VMID: h.VMID}, "true\n")
			if err == nil && res.Exit != 0 {
				err = fmt.Errorf("exit %d", res.Exit)
			}
		}
		if err == nil {
			r.logf(ctx, jobID, "guest is back up")
			return nil
		}
		select {
		case <-ctx.Done():
			return fmt.Errorf("guest did not come back within 10 minutes: %w", err)
		case <-tick.C:
		}
	}
}

// ---- rollback ----

func (r *Runner) rollback(ctx context.Context, j *store.Job, h *store.Host, opts Options) error {
	if h.Kind == "node" {
		return errors.New("proxmox nodes cannot be rolled back")
	}
	if r.IsSelfHost(h.ID) {
		return errors.New(SelfRollbackReason)
	}
	if r.PVE == nil {
		return errors.New("proxmox API is not configured")
	}
	snaps, err := r.PVE.Snapshots(ctx, h.Kind, h.Node, h.VMID)
	if err != nil {
		return err
	}
	name := opts.Snapshot
	if name == "" {
		for _, s := range snaps {
			if strings.HasPrefix(s.Name, SnapshotPrefix) && s.Name > name {
				name = s.Name
			}
		}
		if name == "" {
			return errors.New("no labrat snapshot found")
		}
	} else {
		found := false
		for _, s := range snaps {
			found = found || s.Name == name
		}
		if !found {
			return fmt.Errorf("snapshot %q not found", name)
		}
	}
	_ = r.Store.SetJobSnapshot(ctx, j.ID, name)
	r.logf(ctx, j.ID, "rolling back to %s", name)
	rctx, cancel := context.WithTimeout(ctx, 30*time.Minute)
	err = r.PVE.RollbackSnapshot(rctx, h.Kind, h.Node, h.VMID, name)
	cancel()
	if err != nil {
		return err
	}
	if err := r.waitUp(ctx, j.ID, h); err != nil {
		return degraded("rolled back but %v", err)
	}
	if _, err := r.scan(ctx, j.ID, h, false); err != nil {
		return degraded("rolled back but rescan failed: %v", err)
	}
	return nil
}

// ---- review ----

// LLMSettings reads the provider configuration.
func (r *Runner) LLMSettings(ctx context.Context) llm.Settings {
	s := llm.Settings{
		Provider: r.Store.Setting(ctx, "llm_provider"),
		Model:    r.Store.Setting(ctx, "llm_model"),
		BaseURL:  r.Store.Setting(ctx, "llm_base_url"),
		APIKey:   r.Store.Setting(ctx, "llm_api_key"),
		Effort:   r.Store.Setting(ctx, "llm_effort"),
		// OpenAI-compatible thinking; empty turns it off.
		Reasoning: r.Store.Setting(ctx, "llm_reasoning"),
	}
	if m, err := strconv.Atoi(r.Store.Setting(ctx, "llm_timeout")); err == nil && m > 0 {
		s.Timeout = time.Duration(m) * time.Minute
	}
	if s.APIKey == "" {
		s.APIKey = r.LLMKeyEnv
	}
	if s.APIKey == "" && s.Provider == "anthropic" {
		s.APIKey = os.Getenv("ANTHROPIC_API_KEY")
	}
	return s
}

// llmEnabled reports whether a provider is configured.
func (r *Runner) llmEnabled(ctx context.Context) bool {
	p := r.Store.Setting(ctx, "llm_provider")
	return p != "" && p != "none"
}

// hybridMode reports whether reviews use the per-update cache (the default)
// rather than one prompt per host.
func (r *Runner) hybridMode(ctx context.Context) bool {
	m := r.Store.Setting(ctx, "llm_mode")
	return m == "" || m == "hybrid"
}

// fingerprintWindow is how old a review may be and still be copied to a host
// whose review inputs are identical.
const fingerprintWindow = 30 * 24 * time.Hour

// autoReview queues an LLM review after a successful scan, when automatic
// reviews are on and the host has pending updates.
func (r *Runner) autoReview(ctx context.Context, scanJobID int64, hostID string) {
	if r.Store.Setting(ctx, "llm_auto") != "1" || !r.llmEnabled(ctx) {
		return
	}
	h, err := r.Store.Host(ctx, hostID)
	if err != nil || h.Scan == nil || h.Scan.Status != "ok" || h.Scan.UpdateCount == 0 {
		return
	}
	if r.hybridMode(ctx) {
		// Copy a recent review of identical inputs (this host's last scan
		// or another host's) without queueing a job at all.
		if updates, err := r.Store.Updates(ctx, h.Scan.ID); err == nil {
			fp := llm.Fingerprint(llm.ModelKey(r.LLMSettings(ctx)), h, h.Scan, updates)
			if m, err := r.copyReview(ctx, h, fp); err == nil {
				r.logf(ctx, scanJobID, "review inputs match scan %d of %s; copied its llm review", m.ScanID, m.HostName)
				return
			}
		}
	} else if prevID, review, err := r.Store.PreviousReview(ctx, hostID, h.Scan.ID); err == nil {
		// Reuse the last review when the pending updates have not changed,
		// so a rescan does not tie up the model for the same answer.
		cur, err1 := r.Store.Updates(ctx, h.Scan.ID)
		prev, err2 := r.Store.Updates(ctx, prevID)
		if err1 == nil && err2 == nil && sameUpdates(cur, prev) {
			if err := r.Store.SetLLMReview(ctx, h.Scan.ID, review); err == nil {
				r.logf(ctx, scanJobID, "pending updates unchanged since scan %d; reused its llm review", prevID)
				return
			}
		}
	}
	id, err := r.Enqueue(ctx, hostID, KindReview, Options{Auto: true})
	if err != nil {
		r.logf(ctx, scanJobID, "warning: could not queue llm review: %v", err)
		return
	}
	r.logf(ctx, scanJobID, "queued llm review as job %d", id)
}

// copyReview stores, for the host's latest scan, a recent review whose
// fingerprint matches, marked with where it came from.
func (r *Runner) copyReview(ctx context.Context, h *store.Host, fp string) (*store.FingerprintMatch, error) {
	m, err := r.Store.ReviewByFingerprint(ctx, fp, fingerprintWindow, h.Scan.ID)
	if err != nil {
		return nil, err
	}
	var rv llm.Review
	if err := json.Unmarshal([]byte(m.Review), &rv); err != nil {
		return nil, err
	}
	if rv.Synth == "rules" && r.Store.Setting(ctx, "llm_rules_synth") == "0" {
		return nil, errors.New("matching review was written by rule, and the rules shortcut is off")
	}
	// A copy of a copy still points at the review the model wrote.
	if rv.InheritedFrom == nil && m.HostID != h.ID {
		rv.InheritedFrom = &llm.Ref{HostID: m.HostID, Host: m.HostName, Scan: m.ScanID}
	}
	if rv.InheritedFrom != nil && rv.InheritedFrom.HostID == h.ID {
		rv.InheritedFrom = nil
	}
	rv.Evaluated, rv.Cached, rv.Skipped = 0, 0, 0
	b, _ := json.Marshal(rv)
	if err := r.Store.SetLLMReview(ctx, h.Scan.ID, string(b)); err != nil {
		return nil, err
	}
	_ = r.Store.SetReviewFingerprint(ctx, h.Scan.ID, fp)
	return m, nil
}

// sameUpdates reports whether two scans offer the same set of updates.
func sameUpdates(a, b []store.Update) bool {
	if len(a) != len(b) {
		return false
	}
	key := func(us []store.Update) []string {
		out := make([]string, len(us))
		for i, u := range us {
			out[i] = strings.Join([]string{u.Name, u.Arch, u.Installed, u.Candidate, u.Action, u.KB}, "\x00")
		}
		sort.Strings(out)
		return out
	}
	ka, kb := key(a), key(b)
	for i := range ka {
		if ka[i] != kb[i] {
			return false
		}
	}
	return true
}

func (r *Runner) newReviewer(s llm.Settings) (llm.Reviewer, error) {
	if r.NewReviewer != nil {
		return r.NewReviewer(s)
	}
	return llm.New(s)
}

func (r *Runner) review(ctx context.Context, jobID int64, hostID string, opts Options) error {
	h, err := r.Store.Host(ctx, hostID)
	if err != nil {
		return err
	}
	if h.Scan == nil {
		return errors.New("host has no successful scan to review")
	}
	if h.Scan.Status != "ok" {
		return errors.New("host platform is unsupported")
	}
	settings := r.LLMSettings(ctx)
	rev, err := r.newReviewer(settings)
	if err != nil {
		return err
	}
	updates, err := r.Store.Updates(ctx, h.Scan.ID)
	if err != nil {
		return err
	}
	if len(updates) == 0 {
		r.logf(ctx, jobID, "no pending updates; nothing to review")
		return nil
	}
	vulns, err := r.Store.ScanVulns(ctx, h.Scan.ID)
	if err != nil {
		return err
	}
	var out *llm.Review
	var fp string
	if r.hybridMode(ctx) {
		fp = llm.Fingerprint(llm.ModelKey(settings), h, h.Scan, updates)
		// A queued automatic review may find a matching review that finished
		// while it waited. A review asked for by hand always runs.
		if opts.Auto {
			if m, err := r.copyReview(ctx, h, fp); err == nil {
				r.logf(ctx, jobID, "review inputs match scan %d of %s; copied its llm review", m.ScanID, m.HostName)
				return nil
			}
		}
		out, err = r.hybridReview(ctx, jobID, rev, h, updates, vulns)
	} else {
		r.logf(ctx, jobID, "requesting review from %s", rev.Name())
		out, err = llm.ReviewHost(ctx, rev, llm.BuildPrompt(h, h.Scan, updates, vulns, r.hostContext(ctx, h.Scan)))
		if out != nil {
			out.Mode = "host"
		}
	}
	if err != nil {
		return err
	}
	if err := ctx.Err(); err != nil {
		return err // cancelled by another job: do not store a late result
	}
	b, _ := json.Marshal(out)
	if err := r.Store.SetLLMReview(ctx, h.Scan.ID, string(b)); err != nil {
		return err
	}
	if fp != "" {
		if err := r.Store.SetReviewFingerprint(ctx, h.Scan.ID, fp); err != nil {
			r.logf(ctx, jobID, "warning: could not store review fingerprint: %v", err)
		}
	}
	r.logf(ctx, jobID, "llm verdict: %s — %s", out.Risk, out.Summary)
	return nil
}

// hybridReview evaluates each update unit once per model (reusing cached
// evaluations from any host), then turns the evaluations into a host review:
// by rule when every unit is low risk, otherwise with one short model call.
func (r *Runner) hybridReview(ctx context.Context, jobID int64, rev llm.Reviewer, h *store.Host, updates []store.Update, vulns []*store.Vuln) (*llm.Review, error) {
	units := llm.GroupUnits(llm.Distro(h.Scan), updates)
	keys := make([]store.EvalKey, len(units))
	for i, u := range units {
		keys[i] = u.Key
	}
	modelKey := rev.Name()
	cached, err := r.Store.UpdateEvals(ctx, modelKey, llm.PromptVersion, keys)
	if err != nil {
		return nil, err
	}
	evals := make([]*store.UpdateEval, len(units))
	var todo []llm.Unit
	var todoIdx []int
	for i, u := range units {
		if e, ok := cached[u.Key]; ok {
			evals[i] = &e
		} else {
			todo = append(todo, u)
			todoIdx = append(todoIdx, i)
		}
	}
	nCached := len(units) - len(todo)
	r.logf(ctx, jobID, "%d update units: %d cached, %d to evaluate with %s", len(units), nCached, len(todo), modelKey)

	skipped := 0
	if len(todo) > 0 {
		got, evalErr := llm.EvaluateUnits(ctx, rev, todo)
		fresh := map[store.EvalKey]store.UpdateEval{}
		for j, e := range got {
			if e != nil {
				evals[todoIdx[j]] = e
				fresh[todo[j].Key] = *e
			}
		}
		// Keep what the model did answer, even when a later batch failed.
		if len(fresh) > 0 {
			if err := r.Store.PutUpdateEvals(ctx, modelKey, llm.PromptVersion, fresh); err != nil {
				r.logf(ctx, jobID, "warning: could not cache evaluations: %v", err)
			}
		}
		if evalErr != nil {
			return nil, fmt.Errorf("evaluating updates (%d of %d cached for next time): %w", len(fresh), len(todo), evalErr)
		}
		skipped = len(todo) - len(fresh)
		if skipped > 0 {
			r.logf(ctx, jobID, "warning: the model gave no usable evaluation for %d units; the summary uses their heuristic scores", skipped)
		}
	}

	hc := r.hostContext(ctx, h.Scan)
	var out *llm.Review
	if r.Store.Setting(ctx, "llm_rules_synth") != "0" && llm.RulesApply(h, h.Scan, units, evals) {
		r.logf(ctx, jobID, "every update is low risk; summarised by rule without a model call")
		out = llm.RulesReview(h.Scan, units, evals, hc)
		out.CreatedAt = time.Now().Unix()
	} else {
		r.logf(ctx, jobID, "requesting summary from %s", modelKey)
		out, err = llm.Synthesize(ctx, rev, llm.BuildSynthesisPrompt(h, h.Scan, units, evals, vulns, hc))
		if err != nil {
			return nil, err
		}
		out.Synth = "llm"
	}
	out.Mode = "hybrid"
	out.Evaluated = len(todo) - skipped
	out.Cached = nCached
	out.Skipped = skipped
	return out, nil
}

// ---- inventory & schedule ----

// SyncInventory pulls guests and nodes from PVE into the host table.
func (r *Runner) SyncInventory(ctx context.Context) (int, error) {
	if r.PVE == nil {
		return 0, errors.New("proxmox API is not configured")
	}
	guests, err := r.PVE.Guests(ctx)
	if err != nil {
		return 0, fmt.Errorf("list guests: %w", err)
	}
	nodes, err := r.PVE.Nodes(ctx)
	if err != nil {
		return 0, fmt.Errorf("list nodes: %w", err)
	}
	var hosts []store.Host
	addrs := map[string]string{}
	for _, n := range nodes {
		status := "offline"
		if n.Online == 1 {
			status = "online"
		}
		if n.IP != "" {
			addrs[n.Name] = n.IP
		}
		hosts = append(hosts, store.Host{ID: "node/" + n.Name, Kind: "node", Node: n.Name, Name: n.Name, Status: status})
	}
	for _, g := range guests {
		name := g.Name
		if name == "" {
			name = fmt.Sprintf("%s-%d", g.Type, g.VMID)
		}
		hosts = append(hosts, store.Host{ID: fmt.Sprintf("%s/%d", g.Type, g.VMID), Kind: g.Type, Node: g.Node, VMID: g.VMID, Name: name, Status: g.Status, Tags: g.Tags})
	}
	r.Remote.SetNodeAddrs(addrs)
	return len(hosts), r.Store.SyncHosts(ctx, hosts)
}

// ScanAll queues a scan for every in-scope, reachable host without an active job.
func (r *Runner) ScanAll(ctx context.Context, refresh bool) (int, error) {
	return r.scanHosts(ctx, refresh, 0)
}

// ScanDue queues a scan for every in-scope, reachable host whose last scan
// attempt started at least interval ago, so a restart does not rescan hosts
// that were scanned recently.
func (r *Runner) ScanDue(ctx context.Context, refresh bool, interval time.Duration) (int, error) {
	// Some slack, so a host scanned just after one tick is due at the next.
	return r.scanHosts(ctx, refresh, interval-interval/10)
}

func (r *Runner) scanHosts(ctx context.Context, refresh bool, minAge time.Duration) (int, error) {
	hosts, err := r.Store.Hosts(ctx)
	if err != nil {
		return 0, err
	}
	var last map[string]int64
	if minAge > 0 {
		if last, err = r.Store.LastScanStarts(ctx); err != nil {
			return 0, err
		}
	}
	cutoff := time.Now().Add(-minAge).Unix()
	n := 0
	for _, h := range hosts {
		if !h.InScope() || (h.Kind != "node" && h.Status != "running") || (h.Kind == "node" && h.Status != "online") {
			continue
		}
		if h.Scan != nil && h.Scan.Status == "unsupported" {
			continue
		}
		if at, ok := last[h.ID]; ok && at > cutoff {
			continue
		}
		if _, err := r.Enqueue(ctx, h.ID, KindScan, Options{Refresh: refresh}); err == nil {
			n++
		}
	}
	return n, nil
}

// Schedule syncs inventory, scans each host once per interval, refreshes KEV
// daily and prunes old jobs. It blocks until ctx is cancelled.
func (r *Runner) Schedule(ctx context.Context, interval time.Duration) {
	kevEvery := 24 * time.Hour
	var lastKEV, lastEvalPrune time.Time
	tick := func() {
		if time.Since(lastKEV) >= kevEvery || r.Store.KEVCount(ctx) == 0 {
			if n, err := r.Vuln.RefreshKEV(ctx); err != nil {
				slog.Warn("KEV refresh failed", "err", err)
			} else {
				lastKEV = time.Now()
				slog.Info("KEV catalog refreshed", "entries", n)
				r.RefreshAllExposure(ctx)
			}
		}
		if _, err := r.SyncInventory(ctx); err != nil {
			slog.Warn("inventory sync failed", "err", err)
		}
		if interval > 0 {
			if n, err := r.ScanDue(ctx, true, interval); err != nil {
				slog.Warn("scheduled scans failed", "err", err)
			} else if n > 0 {
				slog.Info("scheduled scans queued", "count", n)
			}
		}
		_ = r.Store.PruneJobs(ctx, 30*24*time.Hour)
		_ = r.Store.PurgeSessions(ctx)
		if time.Since(lastEvalPrune) >= 24*time.Hour {
			if n, err := r.Store.PruneUpdateEvals(ctx, 90*24*time.Hour); err != nil {
				slog.Warn("pruning llm evaluations failed", "err", err)
			} else {
				lastEvalPrune = time.Now()
				if n > 0 {
					slog.Info("pruned unused llm evaluations", "count", n)
				}
			}
		}
	}
	tick()
	// Check hourly; each tick scans only the hosts that are due, so a restart
	// neither rescans everything nor pushes the next scan a full interval out.
	period := time.Hour
	if interval > 0 && interval < period {
		period = interval
	}
	t := time.NewTicker(period)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			tick()
		}
	}
}
