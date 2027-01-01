package vuln

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/mpreissner/labrat/internal/collect"
	"github.com/mpreissner/labrat/internal/store"
)

// TestEvaluateHostAllPackages checks that packages with no pending update
// are evaluated too, that a published fix the host is not offered is
// "unoffered", that result pages are followed, and that a second run is
// answered from the cache.
func TestEvaluateHostAllPackages(t *testing.T) {
	st, err := store.Open(filepath.Join(t.TempDir(), "t.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()

	var batches atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.URL.Path == "/querybatch":
			batches.Add(1)
			var req struct {
				Queries []osvQuery `json:"queries"`
			}
			_ = json.NewDecoder(r.Body).Decode(&req)
			var results []map[string]any
			for _, q := range req.Queries {
				res := map[string]any{}
				switch {
				case q.Package.Name == "curl" && q.PageToken == "":
					res["vulns"] = []map[string]string{{"id": "CVE-2026-0001"}}
					res["next_page_token"] = "p2"
				case q.Package.Name == "curl" && q.PageToken == "p2":
					res["vulns"] = []map[string]string{{"id": "CVE-2026-0002"}}
				case q.Package.Name == "zlib":
					res["vulns"] = []map[string]string{{"id": "CVE-2026-0003"}}
				}
				results = append(results, res)
			}
			_ = json.NewEncoder(w).Encode(map[string]any{"results": results})
		case strings.HasPrefix(r.URL.Path, "/vulns/CVE-2026-0001"):
			_, _ = w.Write([]byte(`{"id":"CVE-2026-0001","affected":[{"package":{"ecosystem":"Debian:13","name":"curl"},"ranges":[{"type":"ECOSYSTEM","events":[{"introduced":"0"},{"fixed":"8.14.1-2"}]}]}]}`))
		case strings.HasPrefix(r.URL.Path, "/vulns/CVE-2026-0002"):
			_, _ = w.Write([]byte(`{"id":"CVE-2026-0002"}`))
		case strings.HasPrefix(r.URL.Path, "/vulns/CVE-2026-0003"):
			_, _ = w.Write([]byte(`{"id":"CVE-2026-0003","affected":[{"package":{"ecosystem":"Debian:13","name":"zlib"},"ranges":[{"type":"ECOSYSTEM","events":[{"introduced":"0"}]}]}]}`))
		case r.URL.Path == "/epss":
			_, _ = w.Write([]byte(`{"data":[]}`))
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	c := New(st)
	c.OSVBase, c.EPSSURL, c.HTTP = srv.URL, srv.URL+"/epss", srv.Client()
	h := Host{Ecosystem: "Debian:13", Packages: []collect.Package{
		{Name: "curl", Version: "8.14.1-1", Source: "curl"},
		{Name: "zlib1g", Version: "1:1.3", Source: "zlib"},
		{Name: "bash", Version: "5.2"},
	}}
	ev := c.EvaluateHost(context.Background(), h)
	if len(ev.Warnings) != 0 {
		t.Fatalf("warnings %v", ev.Warnings)
	}
	got := map[string]store.UpdateVuln{}
	for _, l := range ev.Links {
		got[l.Package+"/"+l.VulnID] = l
	}
	if l := got["curl/CVE-2026-0001"]; l.Status != store.VulnUnoffered || l.Fix != "8.14.1-2" || l.Version != "8.14.1-1" {
		t.Errorf("published fix: %+v", l)
	}
	if l := got["curl/CVE-2026-0002"]; l.Status != store.VulnOpen {
		t.Errorf("second page: %+v (links %v)", l, got)
	}
	if l := got["zlib1g/CVE-2026-0003"]; l.Status != store.VulnOpen || l.Fix != "" {
		t.Errorf("no fix: %+v", l)
	}
	if len(got) != 3 {
		t.Errorf("links %v", got)
	}
	if ev.Evaluated != 3 {
		t.Errorf("evaluated %d, want 3", ev.Evaluated)
	}

	n := batches.Load()
	ev = c.EvaluateHost(context.Background(), h)
	if batches.Load() != n {
		t.Errorf("second run queried OSV again (%d → %d batches)", n, batches.Load())
	}
	if len(ev.Links) != 3 {
		t.Errorf("cached run links %v", ev.Links)
	}
}
