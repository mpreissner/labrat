package vuln

import (
	"context"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/mpreissner/labrat/internal/collect"
	"github.com/mpreissner/labrat/internal/store"
)

func TestCompareRPM(t *testing.T) {
	cases := []struct {
		a, b string
		want int
	}{
		{"1.0-1", "1.0-1", 0},
		{"0:1.0-1", "1.0-1", 0},
		{"1:1.0-1", "2.0-1", 1},
		{"1.0-1.el9", "1.0-2.el9", -1},
		{"1.10-1", "1.9-1", 1},
		{"1.0a-1", "1.0-1", 1},
		{"1.0-1", "1.0.1-1", -1},
		{"1.0~rc1-1", "1.0-1", -1},
		{"1.0^git1-1", "1.0-1", 1},
		{"1.0^git1-1", "1.0.1-1", -1},
		{"5.15.0-327.226.5.6.el8uek", "5.15.0-327.226.5.5.el8uek", 1},
		{"5.14.0-611.5.1.0.1.el9_7", "5.14.0-611.5.1.el9_7", 1},
		{"2.34-125.0.1.el9_5.8", "2.34-125.0.1.el9_5.10", -1},
		{"1.2.3-4.el9", "1.2.3-4.el9_6", -1},
		{"007-1", "7-1", 0},
		{"1a-1", "1.1-1", -1}, // alpha segment is older than numeric
	}
	for _, c := range cases {
		if got := CompareRPM(c.a, c.b); got != c.want {
			t.Errorf("CompareRPM(%q, %q) = %d, want %d", c.a, c.b, got, c.want)
		}
		if got := CompareRPM(c.b, c.a); got != -c.want {
			t.Errorf("CompareRPM(%q, %q) = %d, want %d", c.b, c.a, got, -c.want)
		}
	}
}

const testOVAL = `<?xml version="1.0" encoding="UTF-8"?>
<oval_definitions xmlns="http://oval.mitre.org/XMLSchema/oval-definitions-5">
<definitions>
<definition id="oval:com.oracle.elsa:def:20260001" version="501" class="patch">
 <metadata>
  <title>ELSA-2026-0001: openssl security update (IMPORTANT)</title>
  <affected family="unix"><platform>Oracle Linux 9</platform></affected>
  <reference source="elsa" ref_id="ELSA-2026-0001" ref_url="https://linux.oracle.com/errata/ELSA-2026-0001.html"/>
  <reference source="CVE" ref_id="CVE-2026-1111" ref_url="https://linux.oracle.com/cve/CVE-2026-1111.html"/>
  <advisory>
   <severity>IMPORTANT</severity>
   <cve cvss3="7.5/CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:H" href="https://linux.oracle.com/cve/CVE-2026-1111.html" public="20260101">CVE-2026-1111</cve>
  </advisory>
 </metadata>
 <criteria operator="AND">
  <criterion test_ref="t1" comment="Oracle Linux 9 is installed"/>
  <criteria operator="OR">
   <criteria operator="AND">
    <criterion test_ref="t2" comment="Oracle Linux arch is x86_64"/>
    <criteria operator="OR">
     <criteria operator="AND">
      <criterion test_ref="t3" comment="openssl is earlier than 1:3.2.2-6.0.1.el9_5"/>
      <criterion test_ref="t4" comment="openssl is signed with the Oracle Linux 9 key"/>
     </criteria>
     <criteria operator="AND">
      <criterion test_ref="t9" comment="openssl-libs is earlier than 10:3.2.2-6.0.1.el9_5_fips"/>
     </criteria>
     <criteria operator="AND">
      <criterion test_ref="t10" comment="kernel is earlier than 2:5.14.0-611.5.1.ksplice1.el9_7"/>
     </criteria>
     <criteria operator="AND">
      <criterion test_ref="t5" comment="openssl-libs is earlier than 1:3.2.2-6.0.1.el9_5"/>
      <criterion test_ref="t6" comment="openssl-libs is signed with the Oracle Linux 9 key"/>
     </criteria>
    </criteria>
   </criteria>
   <criteria operator="AND">
    <criterion test_ref="t7" comment="Oracle Linux arch is aarch64"/>
    <criteria operator="AND">
     <criterion test_ref="t8" comment="openssl is earlier than 1:3.2.2-6.0.2.el9_5"/>
    </criteria>
   </criteria>
  </criteria>
 </criteria>
</definition>
<definition id="oval:com.oracle.elsa:def:20260002" version="501" class="patch">
 <metadata>
  <title>ELSA-2026-0002: kernel security update (MODERATE)</title>
  <reference source="elsa" ref_id="ELSA-2026-0002" ref_url="https://linux.oracle.com/errata/ELSA-2026-0002.html"/>
  <advisory>
   <severity>MODERATE</severity>
   <cve cvss3="5.5/CVSS:3.1/AV:L/AC:L/PR:L/UI:N/S:U/C:N/I:N/A:H" href="https://linux.oracle.com/cve/CVE-2026-2222.html">CVE-2026-2222</cve>
  </advisory>
 </metadata>
 <criteria operator="AND">
  <criterion comment="Oracle Linux 9 is installed"/>
  <criterion comment="Oracle Linux arch is x86_64"/>
  <criterion comment="kernel is earlier than 0:5.14.0-611.5.1.el9_7"/>
 </criteria>
</definition>
<definition id="oval:com.oracle.elsa:def:20260003" version="501" class="patch">
 <metadata>
  <title>ELBA-2026-0003: tzdata bug fix update (N/A)</title>
  <reference source="elsa" ref_id="ELBA-2026-0003" ref_url="https://linux.oracle.com/errata/ELBA-2026-0003.html"/>
  <advisory><severity>N/A</severity></advisory>
 </metadata>
 <criteria operator="AND">
  <criterion comment="Oracle Linux 9 is installed"/>
  <criterion comment="tzdata is earlier than 0:2026a-1.el9"/>
 </criteria>
</definition>
<definition id="oval:com.oracle.elsa:def:20260004" version="501" class="patch">
 <metadata>
  <title>ELSA-2026-0004: curl security update (LOW)</title>
  <reference source="elsa" ref_id="ELSA-2026-0004" ref_url="https://linux.oracle.com/errata/ELSA-2026-0004.html"/>
  <advisory><severity>LOW</severity><cve>CVE-2026-4444</cve></advisory>
 </metadata>
 <criteria operator="AND">
  <criterion comment="Oracle Linux 8 is installed"/>
  <criterion comment="curl is earlier than 0:7.61.1-99.el8"/>
 </criteria>
</definition>
</definitions>
</oval_definitions>`

func TestParseOVAL(t *testing.T) {
	idx, err := parseOVAL(strings.NewReader(testOVAL), "9")
	if err != nil {
		t.Fatal(err)
	}
	if len(idx.Advs) != 3 || idx.Advs["ELSA-2026-0004"] != nil {
		t.Fatalf("advisories = %v, want the three OL9 ones", idx.Advs)
	}
	if got := idx.Fixes["openssl"]; len(got) != 2 || got[0].Arch != "x86_64" || got[0].EVR != "1:3.2.2-6.0.1.el9_5" || got[1].Arch != "aarch64" {
		t.Errorf("openssl fixes = %+v", got)
	}
	if got := idx.Fixes["openssl-libs"]; len(got) != 2 || got[0].Arch != "x86_64" {
		t.Errorf("openssl-libs fixes = %+v", got)
	}
	if got := idx.Fixes["tzdata"]; len(got) != 1 || got[0].Arch != "" || got[0].Adv.Severity != "" {
		t.Errorf("tzdata fixes = %+v", got)
	}
	cve := idx.CVEs["CVE-2026-1111"]
	if cve.Score != 7.5 || !strings.HasPrefix(cve.Vector, "CVSS:3.1/") || cve.Adv.ID != "ELSA-2026-0001" || cve.Adv.Severity != "high" {
		t.Errorf("CVE-2026-1111 = %+v", cve)
	}
	if _, err := parseOVAL(strings.NewReader(testOVAL), "7"); err == nil {
		t.Error("want an error for a release with no advisories")
	}
}

func TestEvaluateOracle(t *testing.T) {
	st, err := store.Open(filepath.Join(t.TempDir(), "t.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()

	var ovalHits atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.URL.Path == "/oval/com.oracle.elsa-ol9.xml.bz2":
			ovalHits.Add(1)
			_, _ = w.Write([]byte(testOVAL))
		case r.URL.Path == "/epss":
			_, _ = w.Write([]byte(`{"data":[]}`))
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()
	c := New(st)
	c.OSVBase, c.EPSSURL, c.OracleOVALBase = srv.URL, srv.URL+"/epss", srv.URL+"/oval"

	h := Host{
		OSID: "ol", OSVersion: "9.6",
		Packages: []collect.Package{
			{Name: "openssl", Version: "1:3.2.2-6.el9_5", Arch: "x86_64"},
			{Name: "openssl-libs", Version: "1:3.2.2-6.0.1.el9_5", Arch: "x86_64"}, // already fixed
			{Name: "kernel", Version: "5.14.0-570.1.1.el9_6", Arch: "x86_64"},
			{Name: "kernel", Version: "5.14.0-611.5.1.el9_7", Arch: "x86_64"}, // newest kernel is fixed
			{Name: "tzdata", Version: "2025b-1.el9", Arch: "noarch"},
			{Name: "bash", Version: "5.1.8-9.el9", Arch: "x86_64"},
		},
		Updates: []collect.Update{
			{Name: "openssl", Arch: "x86_64", Installed: "1:3.2.2-6.el9_5", Candidate: "1:3.2.2-6.0.1.el9_5", Action: "upgrade"},
		},
	}
	ev := c.EvaluateHost(context.Background(), h)
	if len(ev.Warnings) != 0 {
		t.Errorf("warnings: %v", ev.Warnings)
	}
	got := map[string]string{}
	for _, l := range ev.Links {
		got[l.Package+" "+l.VulnID] = l.Status
	}
	want := map[string]string{
		"openssl CVE-2026-1111": "fixed", // the pending update reaches the fixed version
		"tzdata ELBA-2026-0003": "open",  // no update available yet
	}
	if len(got) != len(want) {
		t.Errorf("links = %v, want %v", got, want)
	}
	for k, s := range want {
		if got[k] != s {
			t.Errorf("link %s = %q, want %q", k, got[k], s)
		}
	}
	v := ev.Vulns["CVE-2026-1111"]
	if v == nil || v.CVSSScore != 7.5 || v.Severity != "high" || v.Summary != "ELSA-2026-0001: openssl security update (IMPORTANT)" {
		t.Errorf("CVE-2026-1111 = %+v", v)
	}
	if b := ev.Vulns["ELBA-2026-0003"]; b == nil || b.URL != "https://linux.oracle.com/errata/ELBA-2026-0003.html" || b.Summary == "" {
		t.Errorf("ELBA-2026-0003 = %+v", b)
	}
	// Enrichment is saved, so the next scan's cached details carry it.
	if cached, ok := st.VulnFresh(context.Background(), "CVE-2026-1111", vulnTTL); !ok || cached.CVSSScore != 7.5 {
		t.Errorf("cached CVE-2026-1111 = %+v, %v", cached, ok)
	}

	// The feed is downloaded once and reused.
	c.EvaluateHost(context.Background(), h)
	if n := ovalHits.Load(); n != 1 {
		t.Errorf("OVAL downloaded %d times, want 1", n)
	}

	// A host on a release with no feed gets a warning, not a failure.
	h.OSVersion = "10.0"
	ev = c.EvaluateHost(context.Background(), h)
	if len(ev.Warnings) != 1 || !strings.Contains(ev.Warnings[0], "Oracle OVAL feed") {
		t.Errorf("warnings = %v", ev.Warnings)
	}
}
