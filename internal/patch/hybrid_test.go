package patch

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/mpreissner/labrat/internal/llm"
	"github.com/mpreissner/labrat/internal/store"
)

// fakeLLM answers evaluation prompts with one eval per id (medium for units
// whose line mentions "kernel", low otherwise) and summary prompts with a
// fixed review, counting both.
type fakeLLM struct {
	model string
	mu    sync.Mutex
	evals int
	synth int
	units []string // unit lines sent for evaluation
}

var idLine = regexp.MustCompile(`(?m)^- id=(u\d+) (.*)$`)

func (f *fakeLLM) Name() string { return "openai/" + f.model }
func (f *fakeLLM) Call(_ context.Context, _, user string, _ map[string]any) (string, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	ms := idLine.FindAllStringSubmatch(user, -1)
	if len(ms) == 0 {
		f.synth++
		return `{"risk":"medium","summary":"kernel update needs a reboot","concerns":["kernel"],"recommendations":["reboot"]}`, nil
	}
	f.evals++
	var parts []string
	for _, m := range ms {
		f.units = append(f.units, m[2])
		risk := "low"
		if strings.Contains(m[2], "kernel") {
			risk = "medium"
		}
		parts = append(parts, fmt.Sprintf(`{"id":%q,"risk":%q,"note":"n","watch":[]}`, m[1], risk))
	}
	return `{"evals":[` + strings.Join(parts, ",") + `]}`, nil
}

type hybridEnv struct {
	t   *testing.T
	ctx context.Context
	st  *store.Store
	r   *Runner
	llm *fakeLLM
}

func newHybridEnv(t *testing.T, hosts int) *hybridEnv {
	ctx := context.Background()
	st, err := store.Open(filepath.Join(t.TempDir(), "t.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { st.Close() })
	var hs []store.Host
	for i := range hosts {
		hs = append(hs, store.Host{ID: fmt.Sprintf("lxc/%d", 100+i), Kind: "lxc", Node: "pve1", VMID: 100 + i, Name: fmt.Sprintf("ct%d", i), Status: "running"})
	}
	if err := st.SyncHosts(ctx, hs); err != nil {
		t.Fatal(err)
	}
	_ = st.SetSetting(ctx, "llm_auto", "1")
	_ = st.SetSetting(ctx, "llm_provider", "openai")
	_ = st.SetSetting(ctx, "llm_model", "m1")
	f := &fakeLLM{model: "m1"}
	r := New(st, nil, nil, nil)
	r.NewReviewer = func(s llm.Settings) (llm.Reviewer, error) {
		f.model = s.Model
		return f, nil
	}
	return &hybridEnv{t: t, ctx: ctx, st: st, r: r, llm: f}
}

func (e *hybridEnv) scan(host string, updates ...store.Update) int64 {
	id, err := e.st.StartScan(e.ctx, host)
	if err != nil {
		e.t.Fatal(err)
	}
	if err := e.st.FinishScan(e.ctx, &store.ScanResult{Scan: store.Scan{ID: id, HostID: host, Status: "ok", Platform: "debian", Ecosystem: "Debian:12"}, Updates: updates}); err != nil {
		e.t.Fatal(err)
	}
	return id
}

// afterScan does what a finished scan job does: auto-review, then run any
// queued review job inline.
func (e *hybridEnv) afterScan(host string) {
	e.r.autoReview(e.ctx, 0, host)
	for len(e.r.reviews) > 0 {
		id := <-e.r.reviews
		e.r.run(e.ctx, id)
	}
}

func (e *hybridEnv) review(scanID int64) llm.Review {
	sc, err := e.st.Scan(e.ctx, scanID)
	if err != nil {
		e.t.Fatal(err)
	}
	var rv llm.Review
	if err := json.Unmarshal([]byte(sc.LLMReview), &rv); err != nil {
		e.t.Fatalf("scan %d review %q: %v", scanID, sc.LLMReview, err)
	}
	return rv
}

var (
	upVim    = store.Update{Name: "vim", Installed: "9.0.1", Candidate: "9.0.2", Action: "upgrade", Jump: "stable"}
	upCurl   = store.Update{Name: "curl", Installed: "8.1", Candidate: "8.2", Action: "upgrade", Jump: "minor"}
	upKernel = store.Update{Name: "linux-image-amd64", Source: "linux-kernel", Installed: "6.1.1", Candidate: "6.1.2", Action: "upgrade", Jump: "stable", Reboot: true}
)

func TestHybridIdenticalHostsShareOneReview(t *testing.T) {
	e := newHybridEnv(t, 10)
	var scans []int64
	for i := range 10 {
		host := fmt.Sprintf("lxc/%d", 100+i)
		scans = append(scans, e.scan(host, upVim, upCurl, upKernel))
		e.afterScan(host)
	}
	if e.llm.evals != 1 || e.llm.synth != 1 {
		t.Fatalf("model calls: evals=%d synth=%d, want 1 and 1", e.llm.evals, e.llm.synth)
	}
	first := e.review(scans[0])
	if first.Mode != "hybrid" || first.Synth != "llm" || first.Evaluated != 3 || first.Risk != "medium" || first.InheritedFrom != nil {
		t.Fatalf("first review: %+v", first)
	}
	for _, id := range scans[1:] {
		rv := e.review(id)
		if rv.InheritedFrom == nil || rv.InheritedFrom.Scan != scans[0] || rv.InheritedFrom.Host != "ct0" || rv.Risk != "medium" {
			t.Fatalf("scan %d review: %+v", id, rv)
		}
	}
}

func TestHybridOverlapUsesCache(t *testing.T) {
	e := newHybridEnv(t, 2)
	e.scan("lxc/100", upVim, upCurl, upKernel)
	e.afterScan("lxc/100")
	// The second host shares vim and the kernel but has a newer curl and an extra package.
	curl2 := upCurl
	curl2.Candidate = "8.3"
	jq := store.Update{Name: "jq", Installed: "1.6", Candidate: "1.7", Action: "upgrade", Jump: "minor"}
	id := e.scan("lxc/101", upVim, curl2, upKernel, jq)
	e.llm.units = nil
	e.afterScan("lxc/101")
	if len(e.llm.units) != 2 {
		t.Fatalf("units re-evaluated: %q, want only curl 8.3 and jq", e.llm.units)
	}
	rv := e.review(id)
	if rv.Evaluated != 2 || rv.Cached != 2 || rv.InheritedFrom != nil {
		t.Fatalf("review: %+v", rv)
	}
}

func TestHybridRulesShortcut(t *testing.T) {
	e := newHybridEnv(t, 2)
	id := e.scan("lxc/100", upVim, upCurl)
	e.afterScan("lxc/100")
	if e.llm.evals != 1 || e.llm.synth != 0 {
		t.Fatalf("calls with rules on: evals=%d synth=%d", e.llm.evals, e.llm.synth)
	}
	if rv := e.review(id); rv.Synth != "rules" || rv.Risk != "low" {
		t.Fatalf("rules review: %+v", rv)
	}

	// Rules off: same (cached) units, but the summary goes to the model.
	_ = e.st.SetSetting(e.ctx, "llm_rules_synth", "0")
	id = e.scan("lxc/101", upVim, upCurl)
	e.afterScan("lxc/101")
	if e.llm.evals != 1 || e.llm.synth != 1 {
		t.Fatalf("calls with rules off: evals=%d synth=%d", e.llm.evals, e.llm.synth)
	}
	if rv := e.review(id); rv.Synth != "llm" || rv.Cached != 2 || rv.Evaluated != 0 {
		t.Fatalf("llm review: %+v", rv)
	}

	// A prod host never takes the shortcut.
	_ = e.st.SetSetting(e.ctx, "llm_rules_synth", "1")
	if err := e.st.SyncHosts(e.ctx, []store.Host{
		{ID: "lxc/100", Kind: "lxc", Node: "pve1", VMID: 100, Name: "ct0", Status: "running", Tags: "prod"},
		{ID: "lxc/101", Kind: "lxc", Node: "pve1", VMID: 101, Name: "ct1", Status: "running"},
	}); err != nil {
		t.Fatal(err)
	}
	id = e.scan("lxc/100", upVim)
	e.afterScan("lxc/100")
	if rv := e.review(id); rv.Synth != "llm" {
		t.Fatalf("prod host review: %+v", rv)
	}
}

func TestHybridModelChangeAndClear(t *testing.T) {
	e := newHybridEnv(t, 1)
	e.scan("lxc/100", upVim)
	e.afterScan("lxc/100")
	if n := e.st.CountUpdateEvals(e.ctx); n != 1 {
		t.Fatalf("cached evals=%d", n)
	}
	// Another model: neither the fingerprint nor the cache matches.
	_ = e.st.SetSetting(e.ctx, "llm_model", "m2")
	e.scan("lxc/100", upVim)
	e.afterScan("lxc/100")
	if e.llm.evals != 2 {
		t.Fatalf("evals=%d after a model change, want 2", e.llm.evals)
	}
	// Clearing drops evaluations and fingerprints, so the next review asks again.
	if err := e.st.ClearUpdateEvals(e.ctx); err != nil {
		t.Fatal(err)
	}
	e.scan("lxc/100", upVim)
	e.afterScan("lxc/100")
	if e.llm.evals != 3 {
		t.Fatalf("evals=%d after clearing, want 3", e.llm.evals)
	}
}

func TestHybridManualReviewSkipsCopy(t *testing.T) {
	e := newHybridEnv(t, 2)
	e.scan("lxc/100", upVim, upKernel)
	e.afterScan("lxc/100")
	id := e.scan("lxc/101", upVim, upKernel)
	// Asked for by hand: runs even though host 100's review would match.
	if _, err := e.r.Enqueue(e.ctx, "lxc/101", KindReview, Options{}); err != nil {
		t.Fatal(err)
	}
	e.r.run(e.ctx, <-e.r.reviews)
	rv := e.review(id)
	if rv.InheritedFrom != nil || rv.Cached != 2 || e.llm.synth != 2 {
		t.Fatalf("manual review: %+v (synth calls %d)", rv, e.llm.synth)
	}
}

// blockingLLM signals each call on started, then waits for its context.
type blockingLLM struct{ started chan struct{} }

func (b *blockingLLM) Name() string { return "openai/m1" }
func (b *blockingLLM) Call(ctx context.Context, _, _ string, _ map[string]any) (string, error) {
	b.started <- struct{}{}
	<-ctx.Done()
	return "", ctx.Err()
}

// An apply confirmed over a running review cancels the review's model call,
// and the review stores nothing.
func TestApplyCancelsRunningReview(t *testing.T) {
	e := newHybridEnv(t, 1)
	b := &blockingLLM{started: make(chan struct{}, 1)}
	e.r.NewReviewer = func(llm.Settings) (llm.Reviewer, error) { return b, nil }
	scanID := e.scan("lxc/100", upVim, upKernel)
	rid, err := e.r.Enqueue(e.ctx, "lxc/100", KindReview, Options{})
	if err != nil {
		t.Fatal(err)
	}
	<-e.r.reviews
	done := make(chan struct{})
	go func() { e.r.run(e.ctx, rid); close(done) }()
	<-b.started

	if _, err := e.r.Enqueue(e.ctx, "lxc/100", KindApply, Options{}); !errors.Is(err, ErrReviewRunning) {
		t.Fatalf("unconfirmed apply: %v, want ErrReviewRunning", err)
	}
	if _, err := e.r.Enqueue(e.ctx, "lxc/100", KindApply, Options{CancelReview: true}); err != nil {
		t.Fatalf("confirmed apply: %v", err)
	}
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("review did not stop after cancellation")
	}
	j, _ := e.st.Job(e.ctx, rid)
	if j.Status != "failed" || j.Error != "cancelled: superseded by a apply job" {
		t.Errorf("review job = %s %q, want failed/cancelled", j.Status, j.Error)
	}
	if sc, _ := e.st.Scan(e.ctx, scanID); sc.LLMReview != "" {
		t.Errorf("cancelled review stored %q", sc.LLMReview)
	}
	e.r.mu.Lock()
	n := len(e.r.cancels)
	e.r.mu.Unlock()
	if n != 0 {
		t.Errorf("%d cancel funcs left registered", n)
	}
}
