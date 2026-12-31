package vuln

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"

	"github.com/mpreissner/labrat/internal/collect"
	"github.com/mpreissner/labrat/internal/store"
)

func TestCVSS3(t *testing.T) {
	cases := map[string]float64{
		"CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H": 9.8,
		"CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H": 10.0,
		"CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N": 6.1,
		"CVSS:3.1/AV:L/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H": 7.8,
		"CVSS:3.0/AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:N/A:N": 5.9,
		"CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:N": 0,
	}
	for vec, want := range cases {
		got, ok := CVSS3Score(vec)
		if !ok || got != want {
			t.Errorf("%s = %v,%v want %v", vec, got, ok, want)
		}
	}
	if _, ok := CVSS3Score("CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N"); ok {
		t.Error("v4 should not score")
	}
	if _, ok := CVSS3Score("CVSS:3.1/AV:N"); ok {
		t.Error("partial vector should not score")
	}
}

func TestEvaluate(t *testing.T) {
	st, err := store.Open(filepath.Join(t.TempDir(), "t.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.URL.Path == "/querybatch":
			var req struct {
				Queries []osvQuery `json:"queries"`
			}
			_ = json.NewDecoder(r.Body).Decode(&req)
			type v struct {
				ID string `json:"id"`
			}
			var results []map[string][]v
			for _, q := range req.Queries {
				if q.Package.Name != "openssl" || q.Package.Ecosystem != "Debian:12" {
					t.Errorf("unexpected query %+v", q)
				}
				switch q.Version {
				case "3.0.11-1~deb12u1":
					results = append(results, map[string][]v{"vulns": {{"DSA-1"}, {"CVE-2024-0002"}}})
				default:
					results = append(results, map[string][]v{"vulns": {{"CVE-2024-0002"}}})
				}
			}
			_ = json.NewEncoder(w).Encode(map[string]any{"results": results})
		case strings.HasPrefix(r.URL.Path, "/vulns/DSA-1"):
			_, _ = w.Write([]byte(`{"id":"DSA-1","summary":"openssl fix","upstream":["CVE-2024-0001"]}`))
		case strings.HasPrefix(r.URL.Path, "/vulns/CVE-2024-0001"):
			_, _ = w.Write([]byte(`{"id":"CVE-2024-0001","severity":[{"type":"CVSS_V3","score":"CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"}]}`))
		case r.URL.Path == "/epss":
			_, _ = w.Write([]byte(`{"data":[{"cve":"CVE-2024-0001","epss":"0.91","percentile":"0.99"}]}`))
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	c := New(st)
	c.OSVBase = srv.URL
	c.EPSSURL = srv.URL + "/epss"
	c.HTTP = srv.Client()
	ups := []collect.Update{
		{Name: "libssl3", Source: "openssl", Installed: "3.0.11-1~deb12u1", Candidate: "3.0.11-1~deb12u2", Action: "upgrade"},
		{Name: "openssl", Source: "openssl", Installed: "3.0.11-1~deb12u1", Candidate: "3.0.11-1~deb12u2", Action: "upgrade"},
	}
	ev := c.Evaluate(context.Background(), "Debian:12", ups)
	status := map[string]string{}
	for _, l := range ev.Links {
		status[l.Package+"/"+l.VulnID] = l.Status
	}
	if status["libssl3/DSA-1"] != "fixed" || status["libssl3/CVE-2024-0002"] != "open" || status["openssl/DSA-1"] != "fixed" {
		t.Errorf("links %v", status)
	}
	d := ev.Vulns["DSA-1"]
	if d == nil || d.CVSSScore != 9.8 || d.Severity != "critical" || len(d.CVEs) != 1 || d.CVEs[0] != "CVE-2024-0001" {
		t.Errorf("details %+v", d)
	}
	if len(ev.Warnings) != 0 {
		t.Errorf("warnings %v", ev.Warnings)
	}
	if e, _, ok := st.EPSS(context.Background(), "CVE-2024-0001"); !ok || e != 0.91 {
		t.Errorf("epss %v %v", e, ok)
	}
	if _, _, ok := st.EPSS(context.Background(), "CVE-2024-0002"); !ok {
		t.Error("EPSS miss should be cached")
	}
}
