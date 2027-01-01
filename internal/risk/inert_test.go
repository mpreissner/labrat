package risk

import (
	"strings"
	"testing"
)

func TestInert(t *testing.T) {
	cases := []struct {
		pkg         string
		inContainer bool
		want        string
	}{
		{"linux-libc-dev", false, ReasonHeaders},
		{"linux-headers-6.8.0-45", false, ReasonHeaders},
		{"kernel-headers", true, ReasonHeaders},
		{"linux-image-6.8.0-45-generic", false, ""},
		{"linux-image-6.8.0-45-generic", true, ReasonNoKernel},
		{"linux-firmware", true, ReasonNoKernel},
		{"kernel-core", false, ""},
		{"openssl", true, ""},
		{"libc6", false, ""},
	}
	for _, c := range cases {
		if got := Inert(c.pkg, c.inContainer); got != c.want {
			t.Errorf("Inert(%q, %v) = %q, want %q", c.pkg, c.inContainer, got, c.want)
		}
	}
	if got := InertAll([]string{"linux-libc-dev", "linux-headers-6.1"}, false); got != ReasonHeaders {
		t.Errorf("all headers: %q", got)
	}
	if got := InertAll([]string{"linux-libc-dev", "linux-image-6.1"}, false); got != "" {
		t.Errorf("a booted kernel makes it live: %q", got)
	}
	if got := InertAll(nil, true); got != "" {
		t.Errorf("no packages: %q", got)
	}
}

func TestInertFindingsCountForNothing(t *testing.T) {
	e := HostExposure(HostInput{OS: []Finding{
		{ID: "CVE-1", Pkg: "linux-libc-dev", KEV: true, Inert: ReasonHeaders},
		{ID: "CVE-2", Pkg: "curl", Version: "8.14.1-1", EPSS: 0.6, Fix: "8.14.1-2", Fixable: true},
	}})
	if e.OS.Inert != 1 || e.OS.Total() != 1 || e.OS.KEV != 0 || e.Inert() != 1 {
		t.Errorf("counts %+v", e.OS)
	}
	if e.Band != "high" && e.Band != "medium" || e.Value().KEV != 0 {
		t.Errorf("an inert KEV must not make the host critical: %+v", e)
	}
	if !strings.Contains(e.Why, "CVE-2 in curl 8.14.1-1, fix 8.14.1-2, EPSS 60%") {
		t.Errorf("why %q", e.Why)
	}
}

func TestWhyNamesTheKEV(t *testing.T) {
	e := HostExposure(HostInput{Containers: []ContainerInput{{Name: "open-webui", Running: true, Findings: []Finding{
		{ID: "CVE-2026-111497", Pkg: "pyarrow", Version: "20.0.0", KEV: true, CVSS: 7.5, Fix: "26.0.1", Fixable: true},
		{ID: "CVE-3", Pkg: "zlib", EPSS: 0.01},
	}}}})
	want := "critical: 1 known exploited (CVE-2026-111497 in pyarrow 20.0.0 in container open-webui, fix 26.0.1)"
	if e.Band != "critical" || e.Why != want {
		t.Errorf("why %q band %s, want %q", e.Why, e.Band, want)
	}
	if HostExposure(HostInput{}).Why != "" {
		t.Error("a clean host needs no reason")
	}
}
