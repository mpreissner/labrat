package web

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/mpreissner/labrat/internal/llm"
	"github.com/mpreissner/labrat/internal/patch"
	"github.com/mpreissner/labrat/internal/remote"
	"github.com/mpreissner/labrat/internal/store"
	"github.com/mpreissner/labrat/internal/vuln"
)

func newTestServer(t *testing.T) (*httptest.Server, *store.Store, *http.Client) {
	t.Helper()
	ts, st, c, _ := newTestServerRunner(t)
	return ts, st, c
}

func newTestServerRunner(t *testing.T) (*httptest.Server, *store.Store, *http.Client, *patch.Runner) {
	t.Helper()
	dir := t.TempDir()
	st, err := store.Open(filepath.Join(dir, "t.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { st.Close() })
	rr, err := remote.NewRunner(nil, "root", filepath.Join(dir, "id"), "", st)
	if err != nil {
		t.Fatal(err)
	}
	rn := patch.New(st, nil, rr, vuln.New(st))
	srv, err := New(st, rn, nil, rr, "test")
	if err != nil {
		t.Fatal(err)
	}
	ts := httptest.NewServer(srv.Handler())
	t.Cleanup(ts.Close)

	ctx := context.Background()
	if err := SetAdminPassword(ctx, st, "correct horse"); err != nil {
		t.Fatal(err)
	}
	seed(t, st)

	jar := &cookieJar{}
	c := &http.Client{Jar: jar, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	return ts, st, c, rn
}

func seed(t *testing.T, st *store.Store) {
	ctx := context.Background()
	if err := st.SyncHosts(ctx, []store.Host{
		{ID: "qemu/101", Kind: "qemu", Node: "pve1", VMID: 101, Name: "web01", Status: "running", Tags: "prod"},
		{ID: "lxc/200", Kind: "lxc", Node: "pve1", VMID: 200, Name: "appliance", Status: "running", Tags: "labrat-ignore"},
		{ID: "node/pve1", Kind: "node", Node: "pve1", Name: "pve1", Status: "online"},
	}); err != nil {
		t.Fatal(err)
	}
	id, err := st.StartScan(ctx, "qemu/101")
	if err != nil {
		t.Fatal(err)
	}
	if err := st.PutVuln(ctx, &store.Vuln{ID: "DSA-1-1", CVEs: []string{"CVE-2026-0001"}, Summary: "openssl <bug>", CVSSScore: 9.8, Severity: "critical", URL: "https://example.invalid/x"}); err != nil {
		t.Fatal(err)
	}
	sc := store.Scan{ID: id, HostID: "qemu/101", Status: "ok", Platform: "debian", OSName: "Debian 13", Ecosystem: "Debian:13",
		PackageCount: 400, RebootRequired: true, FailedServices: []string{"foo.service"}, InUse: []string{"openssl"},
		RiskScore: 61, RiskBand: "high", VulnFixable: 1, VulnKEV: 1, MaxCVSS: 9.8, Warnings: []string{"osv slow"}}
	err = st.FinishScan(ctx, &store.ScanResult{Scan: sc,
		Updates: []store.Update{{Name: "openssl", Installed: "3.0.1", Candidate: "3.0.2", Action: "upgrade", Jump: "patch",
			Critical: true, InUse: true, RiskScore: 40, RiskReasons: []string{"library in use", "fixes 1 known vulnerabilities"}}},
		Vulns: []store.UpdateVuln{{Package: "openssl", VulnID: "DSA-1-1", Status: "fixed"}}})
	if err != nil {
		t.Fatal(err)
	}
	img := "sha256:" + strings.Repeat("a", 64)
	if err := st.PutImages(ctx, []store.ContainerImage{{ID: img, RepoTags: []string{"nginx:1.27"}}}); err != nil {
		t.Fatal(err)
	}
	if err := st.SetImageSBOM(ctx, img, []byte("gz"), ""); err != nil {
		t.Fatal(err)
	}
	if err := st.SetImageMatch(ctx, img, "debian 12.8", []store.ImageVuln{
		{VulnID: "CVE-2026-0001", Pkg: "libssl3", PkgType: "debian", Installed: "3.0.1", Fixed: "3.0.2", Severity: "critical", CVSSScore: 9.8, Title: "ssl <hole>"},
		{VulnID: "CVE-2026-0001", Pkg: "openssl", PkgType: "debian", Installed: "3.0.1", Fixed: "3.0.2", Severity: "critical", CVSSScore: 9.8},
		{VulnID: "CVE-2026-0002", Pkg: "zlib1g", PkgType: "debian", Installed: "1.2", Severity: "low"},
	}); err != nil {
		t.Fatal(err)
	}
	if err := st.PutContainers(ctx, id, []store.Container{{ID: "c1", Name: "proxy", ImageRef: "nginx:1.27", ImageID: img, State: "running",
		Project: "edge", Service: "proxy", UpdateStatus: "outdated", UpdateDetail: "registry has a newer nginx:1.27",
		UpdateClass: "off-the-shelf", ClassReason: "public image", ComposeDir: "/srv/edge", ComposeFiles: []string{"/srv/edge/compose.yaml"}},
		{ID: "c2", Name: "old-worker", ImageRef: "nginx:1.27", ImageID: img, State: "exited", Project: "gone", Service: "worker",
			UpdateStatus: "current", UpdateClass: "off-the-shelf", ComposeDir: "/srv/gone", ComposeFiles: []string{"/srv/gone/compose.yaml"}, ComposeMissing: true}}); err != nil {
		t.Fatal(err)
	}
	b, _ := json.Marshal(llm.Review{Risk: "medium", Summary: "ok", Concerns: []string{"c"}, Recommendations: []string{"r"}, Model: "m", CreatedAt: time.Now().Unix()})
	_ = st.SetLLMReview(ctx, id, string(b))
	jid, _ := st.CreateJob(ctx, "qemu/101", "apply", patch.Options{Reboot: "never"})
	_ = st.StartJob(ctx, jid)
	st.Log(ctx, jid, "hello <world>")
	_ = st.FinishJob(ctx, jid, "degraded", "new failed services")
}

type cookieJar struct{ c []*http.Cookie }

func (j *cookieJar) SetCookies(_ *url.URL, cs []*http.Cookie) { j.c = append(j.c, cs...) }
func (j *cookieJar) Cookies(*url.URL) []*http.Cookie          { return j.c }

func post(t *testing.T, c *http.Client, ts *httptest.Server, path string, form url.Values, origin string) *http.Response {
	t.Helper()
	req, _ := http.NewRequest(http.MethodPost, ts.URL+path, strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	if origin != "" {
		req.Header.Set("Origin", origin)
	}
	resp, err := c.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	return resp
}

func get(t *testing.T, c *http.Client, url string) (int, string) {
	t.Helper()
	resp, err := c.Get(url)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(resp.Body)
	return resp.StatusCode, string(b)
}

func TestAuthAndPages(t *testing.T) {
	ts, st, c := newTestServer(t)

	if code, _ := get(t, c, ts.URL+"/"); code != http.StatusSeeOther {
		t.Fatalf("unauthenticated / = %d, want 303", code)
	}
	if r := post(t, c, ts, "/login", url.Values{"password": {"correct horse"}}, "https://evil.example"); r.StatusCode != http.StatusForbidden {
		t.Fatalf("cross-origin login = %d, want 403", r.StatusCode)
	}
	if r := post(t, c, ts, "/login", url.Values{"password": {"wrong"}}, ts.URL); r.StatusCode == http.StatusSeeOther {
		t.Fatal("wrong password accepted")
	}
	if r := post(t, c, ts, "/login", url.Values{"password": {"correct horse"}}, ts.URL); r.StatusCode != http.StatusSeeOther {
		t.Fatalf("login = %d, want 303", r.StatusCode)
	}

	pages := map[string][]string{
		"/":                              {"web01", "pve1", "appliance", `<span class="ver" title="labrat test">test</span>`},
		"/hosts/qemu/101":                {"foo.service", "Debian 13"},
		"/hosts/qemu/101?tab=updates":    {"openssl"},
		"/hosts/qemu/101?tab=vulns":      {"CVE-2026-0001", "openssl &lt;bug&gt;"},
		"/hosts/qemu/101?tab=containers": {"proxy", "edge / proxy", "newer image", "1 critical", "1 low", "1 of 2 fixed upstream"},
		"/hosts/node/pve1":               {"pve1"},
		"/hosts/lxc/200":                 {"appliance"},
		"/?tab=tasks":                    {"web01", `href="/?tab=hosts"`, `href="/?tab=vulns"`, `href="/?tab=containers"`},
		"/jobs/1":                        {`data-open-job="1"`, "degraded"},
		"/jobs/1/log":                    {"hello &lt;world&gt;"},
		"/settings":                      {"ssh-ed25519", "Container scanning", "mirror.gcr.io/aquasec/trivy"},
		"/fragments/active":              nil,
		"/static/app.css":                nil,
		"/static/htmx.min.js":            nil,
	}
	for p, want := range pages {
		code, body := get(t, c, ts.URL+p)
		if code != http.StatusOK {
			t.Errorf("GET %s = %d: %.300s", p, code, body)
			continue
		}
		for _, w := range want {
			if !strings.Contains(body, w) {
				t.Errorf("GET %s: missing %q", p, w)
			}
		}
	}
	if code, _ := get(t, c, ts.URL+"/hosts/qemu/999"); code != http.StatusNotFound {
		t.Errorf("missing host = %d, want 404", code)
	}
	if r := post(t, c, ts, "/hosts/qemu/101/exclude", nil, "https://evil.example"); r.StatusCode != http.StatusForbidden {
		t.Errorf("cross-origin action = %d, want 403", r.StatusCode)
	}
	post(t, c, ts, "/settings/containers", url.Values{"mode": {"discover"}, "trivy_image": {"$(id)"}}, ts.URL)
	if v := st.Setting(context.Background(), "trivy_image"); v != "" {
		t.Errorf("invalid trivy image saved: %q", v)
	}
	post(t, c, ts, "/settings/containers", url.Values{"mode": {"discover"}, "trivy_image": {"registry.lan/trivy:0.77.0"}}, ts.URL)
	if m, v := st.Setting(context.Background(), "containers"), st.Setting(context.Background(), "trivy_image"); m != "discover" || v != "registry.lan/trivy:0.77.0" {
		t.Errorf("container settings = %q, %q", m, v)
	}
	if r := post(t, c, ts, "/hosts/qemu/101/exclude", nil, ts.URL); r.StatusCode != http.StatusSeeOther {
		t.Errorf("exclude = %d, want 303", r.StatusCode)
	}
	if r := post(t, c, ts, "/hosts/node/pve1/apply", url.Values{"confirm_name": {"nope"}}, ts.URL); r.StatusCode != http.StatusSeeOther || !strings.Contains(r.Header.Get("Location"), "err=") {
		t.Errorf("node apply without confirmation should be refused, got %d %s", r.StatusCode, r.Header.Get("Location"))
	}
}

func TestAPIToken(t *testing.T) {
	ts, st, c := newTestServer(t)
	if code, _ := get(t, c, ts.URL+"/api/v1/hosts"); code != http.StatusUnauthorized {
		t.Fatalf("no token = %d, want 401", code)
	}
	tok := "lr_" + RandomToken(16)
	if err := st.SetSetting(context.Background(), "api_token_hash", hashToken(tok)); err != nil {
		t.Fatal(err)
	}
	req, _ := http.NewRequest(http.MethodGet, ts.URL+"/api/v1/hosts", nil)
	req.Header.Set("Authorization", "Bearer "+tok)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	var hosts []map[string]any
	if err := json.NewDecoder(resp.Body).Decode(&hosts); err != nil || resp.StatusCode != 200 {
		t.Fatalf("api hosts: %d %v", resp.StatusCode, err)
	}
	if len(hosts) != 3 {
		t.Fatalf("got %d hosts, want 3", len(hosts))
	}
	req, _ = http.NewRequest(http.MethodGet, ts.URL+"/api/v1/hosts/qemu/101", nil)
	req.Header.Set("Authorization", "Bearer wrong")
	resp2, _ := http.DefaultClient.Do(req)
	resp2.Body.Close()
	if resp2.StatusCode != http.StatusUnauthorized {
		t.Fatalf("bad token = %d", resp2.StatusCode)
	}
}

func TestHybridLLMUI(t *testing.T) {
	ts, st, c := newTestServer(t)
	ctx := context.Background()
	post(t, c, ts, "/login", url.Values{"password": {"correct horse"}}, ts.URL)

	// Hybrid is the default mode and the rules shortcut is on.
	_, body := get(t, c, ts.URL+"/settings")
	if !strings.Contains(body, `<option value="hybrid" selected>`) || !strings.Contains(body, `name="rules_synth" value="1" checked`) {
		t.Fatal("settings page does not default to hybrid with the rules shortcut on")
	}
	form := url.Values{"provider": {"openai"}, "model": {"m1"}, "base_url": {"http://llm.lan/v1"}, "mode": {"host"}}
	post(t, c, ts, "/settings/llm", form, ts.URL)
	if st.Setting(ctx, "llm_mode") != "host" || st.Setting(ctx, "llm_rules_synth") != "0" {
		t.Fatalf("mode=%q rules=%q", st.Setting(ctx, "llm_mode"), st.Setting(ctx, "llm_rules_synth"))
	}
	form.Set("mode", "bogus")
	if r := post(t, c, ts, "/settings/llm", form, ts.URL); !strings.Contains(r.Header.Get("Location"), "err=") {
		t.Fatal("unknown mode accepted")
	}
	form.Set("mode", "hybrid")
	form.Set("rules_synth", "1")
	post(t, c, ts, "/settings/llm", form, ts.URL)

	// A cached evaluation for the configured model shows in the updates table and the API.
	key := store.EvalKey{Distro: "Debian:13", Unit: "openssl", From: "3.0.1", To: "3.0.2", Action: "upgrade"}
	if err := st.PutUpdateEvals(ctx, "openai/m1", llm.PromptVersion, map[store.EvalKey]store.UpdateEval{key: {Risk: "medium", Note: "TLS <library>", Watch: []string{"restart nginx"}}}); err != nil {
		t.Fatal(err)
	}
	h, _ := st.Host(ctx, "qemu/101")
	b, _ := json.Marshal(llm.Review{Risk: "low", Summary: "fine", Mode: "hybrid", InheritedFrom: &llm.Ref{HostID: "lxc/300", Host: "twin", Scan: 7}})
	_ = st.SetLLMReview(ctx, h.Scan.ID, string(b))
	_, body = get(t, c, ts.URL+"/hosts/qemu/101")
	_, upd := get(t, c, ts.URL+"/hosts/qemu/101?tab=updates")
	body += upd
	for _, w := range []string{"<th>LLM</th>", "TLS &lt;library&gt;", "watch: restart nginx", `Copied from <a href="/hosts/lxc/300">twin</a> (scan 7)`} {
		if !strings.Contains(body, w) {
			t.Errorf("host page missing %q", w)
		}
	}
	tok := "lr_test"
	_ = st.SetSetting(ctx, "api_token_hash", hashToken(tok))
	req, _ := http.NewRequest(http.MethodGet, ts.URL+"/api/v1/hosts/qemu/101", nil)
	req.Header.Set("Authorization", "Bearer "+tok)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	var out struct {
		Updates []struct {
			Name    string            `json:"name"`
			LLMEval *store.UpdateEval `json:"llm_eval"`
		} `json:"updates"`
	}
	_ = json.NewDecoder(resp.Body).Decode(&out)
	resp.Body.Close()
	if len(out.Updates) != 1 || out.Updates[0].Name != "openssl" || out.Updates[0].LLMEval == nil || out.Updates[0].LLMEval.Risk != "medium" {
		t.Fatalf("api updates: %+v", out.Updates)
	}

	// Another model has no evaluations: no LLM column.
	form.Set("model", "m2")
	post(t, c, ts, "/settings/llm", form, ts.URL)
	if _, body = get(t, c, ts.URL+"/hosts/qemu/101"); strings.Contains(body, "<th>LLM</th>") {
		t.Error("LLM column shown for a model with no evaluations")
	}

	// Clearing the cache.
	if _, body = get(t, c, ts.URL+"/settings"); !strings.Contains(body, "1 cached update evaluations") {
		t.Error("settings page does not show the cache size")
	}
	post(t, c, ts, "/settings/llm-cache", nil, ts.URL)
	if n := st.CountUpdateEvals(ctx); n != 0 {
		t.Fatalf("cache not cleared: %d", n)
	}
}

// A running LLM review does not lock the host: scan and apply stay enabled,
// warn that they cancel the review, and cancel it once confirmed.
func TestRunningReviewDoesNotGate(t *testing.T) {
	ts, st, c := newTestServer(t)
	ctx := context.Background()
	post(t, c, ts, "/login", url.Values{"password": {"correct horse"}}, ts.URL)
	_ = st.SetSetting(ctx, "llm_provider", "openai")
	_ = st.SetSetting(ctx, "llm_model", "m1")
	rid, _ := st.CreateJob(ctx, "qemu/101", patch.KindReview, patch.Options{})
	_ = st.StartJob(ctx, rid)

	_, body := get(t, c, ts.URL+"/hosts/qemu/101?tab=updates")
	for _, want := range []string{
		`hx-confirm="The LLM review of web01 is running and will be cancelled. Apply the selected updates to web01?"`,
		`hx-confirm="The LLM review of web01 is running and will be cancelled. Scan web01 anyway?"`,
		`<input type="hidden" name="cancel_review" value="1">`,
		`<button class="danger" >Apply updates</button>`,
		`<option value="security" >Security (1)</option>`,
		`<button disabled>LLM review</button>`,
		"Scanning, applying or rolling back now cancels it.",
	} {
		if !strings.Contains(body, want) {
			t.Errorf("host page lacks %q", want)
		}
	}

	// Without the confirmation the apply is refused and the review keeps running.
	form := url.Values{"reboot": {"never"}}
	if r := post(t, c, ts, "/hosts/qemu/101/apply", form, ts.URL); !strings.Contains(r.Header.Get("Location"), "err=") {
		t.Fatalf("unconfirmed apply redirected to %q", r.Header.Get("Location"))
	}
	if j, _ := st.Job(ctx, rid); j.Status != "running" {
		t.Fatalf("review status %s after refused apply", j.Status)
	}
	form.Set("cancel_review", "1")
	if r := post(t, c, ts, "/hosts/qemu/101/apply", form, ts.URL); !strings.HasPrefix(r.Header.Get("Location"), "/hosts/qemu/101?job=") {
		t.Fatalf("confirmed apply redirected to %q", r.Header.Get("Location"))
	}
	if j, _ := st.Job(ctx, rid); j.Status != "failed" || !strings.Contains(j.Error, "cancelled") {
		t.Errorf("review = %s %q, want failed/cancelled", j.Status, j.Error)
	}
}

func TestPatchSets(t *testing.T) {
	ts, st, c := newTestServer(t)
	ctx := context.Background()
	post(t, c, ts, "/login", url.Values{"password": {"correct horse"}}, ts.URL)
	h, _ := st.Host(ctx, "qemu/101")
	scan := strconv.FormatInt(h.LastScanID, 10)

	_, body := get(t, c, ts.URL+"/patch/security")
	for _, want := range []string{
		`<input type="checkbox" name="host" value="qemu/101" checked>`,
		`<input type="hidden" name="scan_qemu/101" value="` + scan + `">`,
		"1 CVE fixes", "Queue 1 job</button>", "Proxmox node: apply from its host page",
	} {
		if !strings.Contains(body, want) {
			t.Errorf("security plan lacks %q", want)
		}
	}
	if strings.Contains(body, `value="lxc/200"`) {
		t.Error("ignored host in the plan")
	}
	if _, body = get(t, c, ts.URL+"/patch/feature"); !strings.Contains(body, "No host has pending feature updates (1 up to date)") {
		t.Error("feature plan not empty")
	}
	req, _ := http.NewRequest(http.MethodGet, ts.URL+"/patch/all", nil)
	req.Header.Set("HX-Request", "true")
	if resp, err := c.Do(req); err != nil {
		t.Fatal(err)
	} else {
		b, _ := io.ReadAll(resp.Body)
		resp.Body.Close()
		if !strings.Contains(string(b), "data-close-dialog") || strings.Contains(string(b), "<html") {
			t.Error("htmx request did not get the modal fragment")
		}
	}
	if _, body = get(t, c, ts.URL+"/"); !strings.Contains(body, `hx-get="/patch/security"`) || !strings.Contains(body, `<dialog id="patchdialog"`) {
		t.Error("dashboard lacks the patch buttons")
	}
	if r := post(t, c, ts, "/settings/patching", url.Values{"patch_per_node": {"99"}, "snapshot_keep": {"3"}}, ts.URL); !strings.Contains(r.Header.Get("Location"), "err=") {
		t.Error("per-node limit 99 accepted")
	}
	post(t, c, ts, "/settings/patching", url.Values{"patch_per_node": {"2"}, "snapshot_keep": {"3"}}, ts.URL)
	if _, body = get(t, c, ts.URL+"/settings"); !strings.Contains(body, `name="patch_per_node" min="1" max="16" value="2"`) {
		t.Error("per-node limit not saved")
	}
	if code, _ := get(t, c, ts.URL+"/patch/bogus"); code != http.StatusNotFound {
		t.Errorf("unknown set = %d, want 404", code)
	}

	// A running review is flagged, and left alone while the apply is refused.
	rid, _ := st.CreateJob(ctx, "qemu/101", patch.KindReview, patch.Options{})
	_ = st.StartJob(ctx, rid)
	if _, body = get(t, c, ts.URL+"/patch/security"); !strings.Contains(body, fmt.Sprintf("LLM review #%d will be cancelled", rid)) {
		t.Error("running review not flagged")
	}
	submit := func(scanID string, extra url.Values) string {
		form := url.Values{"host": {"qemu/101", "node/pve1"}, "scan_qemu/101": {scanID}, "reboot": {"if-required"}}
		for k, v := range extra {
			form[k] = v
		}
		loc, _ := url.QueryUnescape(post(t, c, ts, "/patch/security", form, ts.URL).Header.Get("Location"))
		return loc
	}
	if loc := submit("999999", nil); !strings.Contains(loc, "err=") || !strings.Contains(loc, "scan changed: web01") {
		t.Fatalf("stale scan redirected to %q", loc)
	}
	if j, _ := st.Job(ctx, rid); j.Status != "running" {
		t.Fatalf("review %s after a refused apply", j.Status)
	}
	if loc := submit(scan, url.Values{"no_snapshot": {"1"}}); !strings.Contains(loc, "err=") {
		t.Fatalf("unacknowledged no-snapshot redirected to %q", loc)
	}

	loc := submit(scan, nil)
	if !strings.HasPrefix(loc, "/?tab=tasks&msg=") || !strings.Contains(loc, "Queued 1 job; 1 skipped") || !strings.Contains(loc, "pve1") {
		t.Fatalf("submit redirected to %q", loc)
	}
	if j, _ := st.Job(ctx, rid); j.Status != "failed" || !strings.Contains(j.Error, "superseded") {
		t.Fatalf("review %s %q, want superseded", j.Status, j.Error)
	}
	active, ok := st.ActiveJob(ctx, "qemu/101")
	if !ok || active.Kind != patch.KindApply {
		t.Fatal("no apply queued")
	}
	o := patch.ParseOptions(active.Options)
	if o.Set != "security" || o.Reboot != "if-required" || strings.Join(o.Packages, ",") != "openssl" {
		t.Fatalf("queued options %+v", o)
	}

	// The API: the plan, then a busy host is skipped, not queued twice.
	tok := "lr_" + RandomToken(16)
	_ = st.SetSetting(ctx, "api_token_hash", hashToken(tok))
	api := func(method, path, body string) (int, map[string]any) {
		req, _ := http.NewRequest(method, ts.URL+path, strings.NewReader(body))
		req.Header.Set("Authorization", "Bearer "+tok)
		req.Header.Set("Content-Type", "application/json")
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		var out map[string]any
		_ = json.NewDecoder(resp.Body).Decode(&out)
		return resp.StatusCode, out
	}
	code, plan := api(http.MethodGet, "/api/v1/patch/security", "")
	if code != 200 || plan["set"] != "security" {
		t.Fatalf("api plan %d %v", code, plan)
	}
	code, res := api(http.MethodPost, "/api/v1/patch/security", `{"hosts":["qemu/101"]}`)
	if q, _ := res["queued"].([]any); code != http.StatusAccepted || len(q) != 0 {
		t.Fatalf("api submit %d %v", code, res)
	}
	if sk, _ := res["skipped"].([]any); len(sk) != 1 || !strings.Contains(fmt.Sprint(sk[0]), "busy") {
		t.Fatalf("api skipped %v", res["skipped"])
	}
}

// The console shell: full pages carry the tree and task pane, boosted
// navigation gets only the workspace, and the panes refresh as fragments.
func TestConsole(t *testing.T) {
	ts, _, c := newTestServer(t)
	post(t, c, ts, "/login", url.Values{"password": {"correct horse"}}, ts.URL)

	hx := func(path string, hdr map[string]string) (int, string, http.Header) {
		t.Helper()
		req, _ := http.NewRequest(http.MethodGet, ts.URL+path, nil)
		for k, v := range hdr {
			req.Header.Set(k, v)
		}
		resp, err := c.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		b, _ := io.ReadAll(resp.Body)
		return resp.StatusCode, string(b), resp.Header
	}

	_, full, hdr := hx("/hosts/qemu/101", nil)
	for _, w := range []string{`id="tree"`, `id="tasks"`, `id="workspace"`, `href="/hosts/node/pve1"`, `href="/hosts/qemu/101/containers/c1"`, `<dialog id="jobdialog"`} {
		if !strings.Contains(full, w) {
			t.Errorf("full page lacks %q", w)
		}
	}
	if !strings.Contains(hdr.Get("Vary"), "HX-Target") {
		t.Errorf("Vary = %q", hdr.Get("Vary"))
	}
	_, boosted, _ := hx("/hosts/qemu/101?tab=updates", map[string]string{"HX-Request": "true", "HX-Target": "workspace", "HX-Boosted": "true"})
	if !strings.Contains(boosted, `<main id="workspace"`) || strings.Contains(boosted, `id="tree"`) || strings.Contains(boosted, "<html") {
		t.Errorf("boosted render is not workspace-only: %.300s", boosted)
	}
	if !strings.Contains(boosted, `class="on" aria-selected="true">Updates`) {
		t.Error("updates tab not selected")
	}

	if _, tree, _ := hx("/fragments/tree", nil); !strings.Contains(tree, `id="tree"`) || !strings.Contains(tree, "web01") || strings.Contains(tree, "<html") {
		t.Errorf("tree fragment: %.300s", tree)
	}
	if _, tasks, _ := hx("/fragments/tasks", nil); !strings.Contains(tasks, `id="tasks"`) || !strings.Contains(tasks, `data-job="1"`) {
		t.Errorf("tasks fragment: %.300s", tasks)
	}

	if code, body, _ := hx("/hosts/qemu/101/containers/c1?tab=vulns", nil); code != http.StatusOK ||
		!strings.Contains(body, "ssl &lt;hole&gt;") || !strings.Contains(body, "libssl3") {
		t.Errorf("container vulns = %d: %.300s", code, body)
	}
	if _, body, _ := hx("/hosts/qemu/101/containers/c1", nil); !strings.Contains(body, "debian 12.8") || !strings.Contains(body, "registry has a newer nginx:1.27") {
		t.Error("container summary lacks image facts")
	}
	if code, _, _ := hx("/hosts/qemu/101/containers/nope", nil); code != http.StatusNotFound {
		t.Errorf("unknown container = %d, want 404", code)
	}

	for _, p := range []string{"/?tab=hosts", "/?tab=vulns", "/hosts/node/pve1?tab=guests", "/hosts/node/pve1?tab=tasks",
		"/hosts/qemu/101?tab=snapshots", "/hosts/qemu/101?tab=tasks", "/hosts/qemu/101?tab=options"} {
		if code, body, _ := hx(p, nil); code != http.StatusOK {
			t.Errorf("GET %s = %d: %.200s", p, code, body)
		}
	}
	if _, body, _ := hx("/hosts/node/pve1?tab=guests", nil); !strings.Contains(body, "web01") {
		t.Error("node guests tab lacks web01")
	}
	if _, body, _ := hx("/?tab=tasks", nil); !strings.Contains(body, `data-job="1"`) {
		t.Error("datacenter tasks tab lacks job 1")
	}
	if _, body, _ := hx("/patch/security?node=pve1", nil); !strings.Contains(body, "on pve1") || !strings.Contains(body, `value="qemu/101"`) {
		t.Error("node patch plan lacks pve1's guest")
	}
	if _, body, _ := hx("/patch/security?node=pve2", nil); strings.Contains(body, `value="qemu/101"`) {
		t.Error("node patch plan includes another node's guest")
	}
}

func TestContainerUpdateUI(t *testing.T) {
	ts, st, c := newTestServer(t)
	ctx := context.Background()
	post(t, c, ts, "/login", url.Values{"password": {"correct horse"}}, ts.URL)

	_, body := get(t, c, ts.URL+"/hosts/qemu/101?tab=containers")
	for _, want := range []string{
		"Update 1 eligible container</button>",
		`action="/hosts/qemu/101/containers-remove"`,
		`name="cid" value="c2" form="rmleft"`,
		"leftover?",
		"off-the-shelf",
	} {
		if !strings.Contains(body, want) {
			t.Errorf("containers tab lacks %q", want)
		}
	}
	if strings.Contains(body, `value="c1" form="rmleft"`) {
		t.Error("running container offered for leftover removal")
	}

	_, body = get(t, c, ts.URL+"/hosts/qemu/101/containers/c1")
	for _, want := range []string{"Update class", `action="/hosts/qemu/101/containers-update"`, "Exclude from container updates", "Type its name to confirm"} {
		if !strings.Contains(body, want) {
			t.Errorf("container page lacks %q", want)
		}
	}
	_, body = get(t, c, ts.URL+"/hosts/qemu/101/containers/c2")
	if !strings.Contains(body, "its compose files are gone") || strings.Contains(body, "Type its name to confirm") {
		t.Error("leftover container page: want orphan reason and no name confirmation")
	}

	// Exclude and include round trip, from the container page and settings.
	r := post(t, c, ts, "/hosts/qemu/101/container-exclude", url.Values{"cid": {"c1"}}, ts.URL)
	if loc := r.Header.Get("Location"); !strings.Contains(loc, "msg=") {
		t.Fatalf("exclude redirected to %q", loc)
	}
	if !st.ContainerExcluded(ctx, "qemu/101", "proxy") {
		t.Fatal("proxy not excluded")
	}
	_, body = get(t, c, ts.URL+"/hosts/qemu/101?tab=containers")
	if strings.Contains(body, "eligible container</button>") {
		t.Error("excluded container still counted as eligible")
	}
	_, body = get(t, c, ts.URL+"/settings")
	if !strings.Contains(body, `name="name" value="proxy"`) {
		t.Error("settings lacks the exclusion")
	}
	post(t, c, ts, "/settings/container-include", url.Values{"host_id": {"qemu/101"}, "name": {"proxy"}}, ts.URL)
	if st.ContainerExcluded(ctx, "qemu/101", "proxy") {
		t.Fatal("proxy still excluded after include")
	}

	// Skipping the snapshot needs the acknowledgement.
	r = post(t, c, ts, "/hosts/qemu/101/containers-update", url.Values{"cid": {"c1"}, "no_snapshot": {"1"}}, ts.URL)
	if loc := r.Header.Get("Location"); !strings.Contains(loc, "err=") || !strings.Contains(loc, "Confirm") {
		t.Errorf("unacknowledged no-snapshot update redirected to %q", loc)
	}
	// Removing a running container needs its name.
	r = post(t, c, ts, "/hosts/qemu/101/containers-remove", url.Values{"cid": {"c1"}}, ts.URL)
	if loc := r.Header.Get("Location"); !strings.Contains(loc, "err=") {
		t.Errorf("unconfirmed removal of a running container redirected to %q", loc)
	}

	// Own namespaces are saved one per line.
	post(t, c, ts, "/settings/containers", url.Values{"mode": {"discover"}, "own_namespaces": {"ghcr.io/Me, registry.lan/team"}}, ts.URL)
	if v := st.Setting(ctx, patch.SettingOwnNamespaces); v != "ghcr.io/me\nregistry.lan/team" {
		t.Errorf("own namespaces = %q", v)
	}
}

func TestContainerRollbackButton(t *testing.T) {
	ts, st, c := newTestServer(t)
	ctx := context.Background()
	post(t, c, ts, "/login", url.Values{"password": {"correct horse"}}, ts.URL)
	opts := patch.Options{Containers: []patch.ContainerChange{{ID: "c1", Name: "proxy", OldImage: "sha256:old", NewImage: "sha256:new"}}}
	jid, _ := st.CreateJob(ctx, "qemu/101", patch.KindContainerUpdate, opts)
	_ = st.StartJob(ctx, jid)
	_ = st.FinishJob(ctx, jid, "ok", "")
	_, body := get(t, c, ts.URL+"/jobs/"+strconv.FormatInt(jid, 10)+"/log")
	if !strings.Contains(body, "Roll back containers") || !strings.Contains(body, `name="from_job" value="`+strconv.FormatInt(jid, 10)+`"`) {
		t.Errorf("job log lacks the rollback button:\n%s", body)
	}
	if s := opts.Summary(); s != "proxy" {
		t.Errorf("summary %q", s)
	}
	if s := (patch.Options{AllEligible: true}).Summary(); s != "all eligible" {
		t.Errorf("summary %q", s)
	}
	if s := (patch.Options{FromJob: 7}).Summary(); s != "from job 7" {
		t.Errorf("summary %q", s)
	}
}

func TestContainerBumpUI(t *testing.T) {
	ts, st, c := newTestServer(t)
	ctx := context.Background()
	post(t, c, ts, "/login", url.Values{"password": {"correct horse"}}, ts.URL)
	h, err := st.Host(ctx, "qemu/101")
	if err != nil {
		t.Fatal(err)
	}
	pg := "sha256:" + strings.Repeat("b", 64)
	if err := st.PutImages(ctx, []store.ContainerImage{{ID: pg, RepoTags: []string{"postgres:16.4"}, Source: "https://github.com/docker-library/postgres"}}); err != nil {
		t.Fatal(err)
	}
	if err := st.PutContainers(ctx, h.LastScanID, []store.Container{
		{ID: "c3", Name: "db", ImageRef: "postgres:16.4", ImageID: pg, State: "running", Project: "edge", Service: "db",
			UpdateStatus: "current", UpdateClass: "off-the-shelf", ComposeDir: "/srv/edge", ComposeFiles: []string{"/srv/edge/compose.yaml"},
			TagPatch: "16.6", TagNext: "17.2", TagMajor: "", TagSource: "literal", TagFile: "/srv/edge/compose.yaml", TagKey: "/srv/edge/compose.yaml:9"},
		{ID: "c4", Name: "cache", ImageRef: "caddy:2.8.1", State: "running", Project: "edge", Service: "cache",
			UpdateStatus: "current", UpdateClass: "off-the-shelf", ComposeDir: "/srv/edge", ComposeFiles: []string{"/srv/edge/compose.yaml"},
			TagPatch: "2.8.4", TagSource: "manual", TagNote: "the tag is set outside files labrat can edit"},
	}); err != nil {
		t.Fatal(err)
	}

	_, body := get(t, c, ts.URL+"/hosts/qemu/101?tab=containers")
	for _, want := range []string{`action="/hosts/qemu/101/containers-bump"`, "Bump 1 to the newest patch", "newer tags: patch 16.6 · next 17.2"} {
		if !strings.Contains(body, want) {
			t.Errorf("containers tab lacks %q", want)
		}
	}

	_, body = get(t, c, ts.URL+"/hosts/qemu/101/containers/c3")
	for _, want := range []string{
		"Newer version", "Bump to 16.6", "Bump to 17.2", `name="bump" value="next"`,
		`name="read_notes" value="1" required`, "https://github.com/docker-library/postgres/releases",
		"changes the tag on the image line",
	} {
		if !strings.Contains(body, want) {
			t.Errorf("container page lacks %q", want)
		}
	}
	// The next form never offers to skip the snapshot.
	next := body[strings.Index(body, `value="next"`):]
	next = next[:strings.Index(next, "</form>")]
	if strings.Contains(next, "no_snapshot") {
		t.Error("next-release form offers to skip the snapshot")
	}

	_, body = get(t, c, ts.URL+"/hosts/qemu/101/containers/c4")
	if !strings.Contains(body, "manual</span>") || strings.Contains(body, "Bump to 2.8.4") {
		t.Error("manual tag source: want the manual reason, not a bump form")
	}
}

func TestSelfGuardUI(t *testing.T) {
	ts, st, c, rn := newTestServerRunner(t)
	ctx := context.Background()
	post(t, c, ts, "/login", url.Values{"password": {"correct horse"}}, ts.URL)

	_, body := get(t, c, ts.URL+"/settings")
	if !strings.Contains(body, "labrat has not found its own host yet") {
		t.Error("settings lacks the not-found notice")
	}
	// Detection without an override shows in the select.
	if err := st.SetSetting(ctx, patch.SettingSelfHost, "qemu/101"); err != nil {
		t.Fatal(err)
	}
	rn.LoadSelf(ctx)
	_, body = get(t, c, ts.URL+"/settings")
	if !strings.Contains(body, "detected: web01 (qemu/101)") {
		t.Error("settings select does not show the detected host")
	}
	if err := st.SetSetting(ctx, patch.SettingSelfHost, ""); err != nil {
		t.Fatal(err)
	}
	rn.LoadSelf(ctx)
	r := post(t, c, ts, "/settings/self", url.Values{"self_host": {"node/pve1"}}, ts.URL)
	if loc := r.Header.Get("Location"); !strings.Contains(loc, "err=") {
		t.Errorf("node as labrat's host redirected to %q", loc)
	}
	post(t, c, ts, "/settings/self", url.Values{"self_host": {"qemu/101"}}, ts.URL)
	if v := st.Setting(ctx, patch.SettingSelfOverride); v != "qemu/101" {
		t.Fatalf("self_override = %q", v)
	}
	_, body = get(t, c, ts.URL+"/settings")
	if strings.Contains(body, "has not found its own host") || !strings.Contains(body, "labrat runs on <a") {
		t.Error("settings does not show the chosen host")
	}

	_, body = get(t, c, ts.URL+"/hosts/qemu/101")
	if !strings.Contains(body, "labrat runs here</span>") {
		t.Error("host page lacks the badge")
	}
	_, body = get(t, c, ts.URL+"/hosts/qemu/101?tab=updates")
	if !strings.Contains(body, `<input type="hidden" name="reboot" value="never">`) || strings.Contains(body, `<select name="reboot">`) {
		t.Error("apply form on labrat's host offers a reboot")
	}
	_, body = get(t, c, ts.URL+"/hosts/qemu/101?tab=snapshots")
	if strings.Contains(body, "/rollback") {
		t.Error("snapshots tab offers a rollback on labrat's host")
	}
	_, body = get(t, c, ts.URL+"/patch/all")
	if !strings.Contains(body, "labrat's host: no reboot, no rollback") {
		t.Error("patch preview lacks the labrat's host marker")
	}

	// A podman scan with labrat's own quadlet container.
	id, err := st.StartScan(ctx, "qemu/101")
	if err != nil {
		t.Fatal(err)
	}
	if err := st.FinishScan(ctx, &store.ScanResult{Scan: store.Scan{ID: id, HostID: "qemu/101", Status: "ok", Platform: "debian"}}); err != nil {
		t.Fatal(err)
	}
	img := "sha256:" + strings.Repeat("b", 64)
	if err := st.PutImages(ctx, []store.ContainerImage{{ID: img, RepoTags: []string{"ghcr.io/mpreissner/labrat:0.1"}, Title: "labrat", Runtime: "podman"}}); err != nil {
		t.Fatal(err)
	}
	if err := st.PutContainers(ctx, id, []store.Container{
		{ID: "l1", Name: "labrat", ImageRef: "ghcr.io/mpreissner/labrat:0.1", ImageID: img, State: "running", Runtime: "podman",
			SystemdUnit: "labrat.service", AutoUpdate: "registry", UpdateStatus: "outdated", UpdateClass: "off-the-shelf"},
		{ID: "p1", Name: "cache", ImageRef: "redis:7", ImageID: img, State: "running", Runtime: "podman", UpdateStatus: "outdated", UpdateClass: "off-the-shelf"},
	}); err != nil {
		t.Fatal(err)
	}
	_, body = get(t, c, ts.URL+"/hosts/qemu/101?tab=containers")
	for _, want := range []string{"<th>Runtime</th>", "labrat.service", ">labrat</span>", "podman: updates not supported yet"} {
		if !strings.Contains(body, want) {
			t.Errorf("containers tab lacks %q", want)
		}
	}
	_, body = get(t, c, ts.URL+"/hosts/qemu/101/containers/l1")
	for _, want := range []string{">labrat</span>", "podman auto-update handles this", "managed by <code>labrat.service</code>"} {
		if !strings.Contains(body, want) {
			t.Errorf("labrat container page lacks %q", want)
		}
	}
	for _, bad := range []string{"containers-update", "containers-remove", "container-exclude"} {
		if strings.Contains(body, bad) {
			t.Errorf("labrat container page offers %q", bad)
		}
	}
}

func TestAdoptUI(t *testing.T) {
	ts, st, c := newTestServer(t)
	ctx := context.Background()
	post(t, c, ts, "/login", url.Values{"password": {"correct horse"}}, ts.URL)

	id, err := st.StartScan(ctx, "qemu/101")
	if err != nil {
		t.Fatal(err)
	}
	if err := st.FinishScan(ctx, &store.ScanResult{Scan: store.Scan{ID: id, HostID: "qemu/101", Status: "ok", Platform: "debian"}}); err != nil {
		t.Fatal(err)
	}
	img := "sha256:" + strings.Repeat("c", 64)
	if err := st.PutImages(ctx, []store.ContainerImage{{ID: img, RepoTags: []string{"nginx:1.27"}, Title: "nginx"}}); err != nil {
		t.Fatal(err)
	}
	if err := st.PutContainers(ctx, id, []store.Container{
		{ID: "r1", Name: "web", ImageRef: "nginx:1.27", ImageID: img, State: "running", Runtime: "docker", UpdateClass: "off-the-shelf"},
		{ID: "r2", Name: "portainer-agent", ImageRef: "nginx:1.27", ImageID: img, State: "running", Runtime: "docker", Owner: "portainer", UpdateClass: "off-the-shelf"},
		{ID: "k1", Name: "app", ImageRef: "nginx:1.27", ImageID: img, State: "running", Runtime: "docker", Project: "app", Service: "app", UpdateClass: "off-the-shelf"},
	}); err != nil {
		t.Fatal(err)
	}

	_, body := get(t, c, ts.URL+"/hosts/qemu/101")
	if !strings.Contains(body, "1 container started with <code>docker run</code> can be brought under compose") {
		t.Error("host summary lacks the adoption note")
	}
	_, body = get(t, c, ts.URL+"/hosts/qemu/101?tab=containers")
	if !strings.Contains(body, "1 container was started with <code>docker run</code> and can be brought under compose") {
		t.Error("containers tab lacks the adoption note")
	}
	_, body = get(t, c, ts.URL+"/hosts/qemu/101/containers/r1")
	for _, want := range []string{"Convert to compose", `hx-get="/hosts/qemu/101/containers/r1/adopt"`} {
		if !strings.Contains(body, want) {
			t.Errorf("docker run container page lacks %q", want)
		}
	}
	_, body = get(t, c, ts.URL+"/hosts/qemu/101/containers/r2")
	if strings.Contains(body, "/adopt") || !strings.Contains(body, "Not convertible to compose: managed by portainer") {
		t.Error("portainer container: want the reason, no convert button")
	}
	_, body = get(t, c, ts.URL+"/hosts/qemu/101/containers/k1")
	if strings.Contains(body, "/adopt") || strings.Contains(body, "Not convertible") {
		t.Error("compose container offers or explains conversion")
	}

	// The preview of an unknown container is an error fragment.
	code, body := get(t, c, ts.URL+"/hosts/qemu/101/containers/nope/adopt")
	if code != http.StatusOK || !strings.Contains(body, `class="flash err"`) {
		t.Errorf("preview of unknown container = %d %q", code, body)
	}
	// Queuing needs the previewed configuration hash.
	r := post(t, c, ts, "/hosts/qemu/101/containers-adopt", url.Values{"cid": {"r1"}, "config_hash": {"bogus"}}, ts.URL)
	if loc := r.Header.Get("Location"); !strings.Contains(loc, "err=") {
		t.Errorf("adopt without a valid hash redirected to %q", loc)
	}
	r = post(t, c, ts, "/hosts/qemu/101/containers-adopt", url.Values{"cid": {"r1"}, "config_hash": {strings.Repeat("a", 64)}, "no_snapshot": {"1"}}, ts.URL)
	if loc := r.Header.Get("Location"); !strings.Contains(loc, "Confirm") {
		t.Errorf("unacknowledged no-snapshot adopt redirected to %q", loc)
	}

	// The adopted compose directory setting.
	post(t, c, ts, "/settings/containers", url.Values{"mode": {"discover"}, "adopt_dir": {"/srv/compose/"}}, ts.URL)
	if v := st.Setting(ctx, patch.SettingAdoptDir); v != "/srv/compose" {
		t.Errorf("adopt_dir = %q", v)
	}
	r = post(t, c, ts, "/settings/containers", url.Values{"mode": {"discover"}, "adopt_dir": {"compose"}}, ts.URL)
	if loc := r.Header.Get("Location"); !strings.Contains(loc, "err=") {
		t.Errorf("relative adopt_dir redirected to %q", loc)
	}
	if v := st.Setting(ctx, patch.SettingAdoptDir); v != "/srv/compose" {
		t.Errorf("adopt_dir after a bad value = %q", v)
	}
	_, body = get(t, c, ts.URL+"/settings")
	if !strings.Contains(body, `name="adopt_dir" value="/srv/compose"`) {
		t.Error("settings lacks the adopted compose directory")
	}
}

func TestReturnTo(t *testing.T) {
	cases := []struct{ hx, ref, want string }{
		{"", "", "/hosts/qemu/101"},
		{"http://labrat.test/hosts/qemu/101?tab=vulns&msg=hi&job=4", "", "/hosts/qemu/101?tab=vulns"},
		{"", "http://labrat.test/hosts/qemu/101/containers/abc?tab=logs", "/hosts/qemu/101/containers/abc?tab=logs"},
		{"http://labrat.test/", "", "/hosts/qemu/101"},                   // not this host's page
		{"http://labrat.test/hosts/qemu/1012", "", "/hosts/qemu/101"},    // a different host
		{"http://evil.test/hosts/qemu/101?tab=x", "", "/hosts/qemu/101"}, // another origin
	}
	for _, c := range cases {
		r := httptest.NewRequest(http.MethodPost, "http://labrat.test/hosts/qemu/101/scan", nil)
		if c.hx != "" {
			r.Header.Set("HX-Current-URL", c.hx)
		}
		if c.ref != "" {
			r.Header.Set("Referer", c.ref)
		}
		if got := returnTo(r, "/hosts/qemu/101"); got != c.want {
			t.Errorf("returnTo(hx=%q ref=%q) = %q, want %q", c.hx, c.ref, got, c.want)
		}
	}
}

func TestVersionTag(t *testing.T) {
	for in, want := range map[string]string{
		"":                "dev",
		"dev":             "dev",
		"0.2.1":           "v0.2.1",
		"ci-1a3cabb9f0e2": "ci-1a3cabb",
		"ci-abc":          "ci-abc",
		"dev-d6f8056":     "dev-d6f8056",
	} {
		if got := versionTag(in); got != want {
			t.Errorf("versionTag(%q) = %q, want %q", in, got, want)
		}
	}
}
