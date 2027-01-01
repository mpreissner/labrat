package store

import "testing"

func TestPatchSetClassification(t *testing.T) {
	ups := []Update{
		{Name: "openssl", Action: "upgrade", Fixed: []string{"CVE-2026-0001"}}, // CVE fix
		{Name: "libssl3", Action: "upgrade", Category: "Debian-Security"},      // security pocket
		{Name: "kernel", Action: "upgrade", Severity: "Important"},             // vendor severity
		{Name: "vim", Action: "upgrade"},                                       // plain bugfix
		{Name: "curl", Action: "install"},                                      // new dependency
		{Name: "oldpkg", Action: "remove"},                                     // only in All
		{Name: "tzdata", Action: "upgrade", Open: []string{"CVE-2026-0009"}},   // open, not fixed
	}
	names := func(us []Update) (out []string) {
		for _, u := range us {
			out = append(out, u.Name)
		}
		return out
	}
	cases := map[string][]string{
		SetAll:      {"openssl", "libssl3", "kernel", "vim", "curl", "oldpkg", "tzdata"},
		SetSecurity: {"openssl", "libssl3", "kernel"},
		SetFeature:  {"vim", "curl", "tzdata"},
	}
	for set, want := range cases {
		got := names(FilterSet(ups, set))
		if len(got) != len(want) {
			t.Errorf("%s = %v, want %v", set, got, want)
			continue
		}
		for i := range want {
			if got[i] != want[i] {
				t.Errorf("%s = %v, want %v", set, got, want)
				break
			}
		}
	}
	if FilterSet(ups, "bogus") != nil || ValidSet("bogus") || !ValidSet(SetFeature) {
		t.Error("unknown set accepted")
	}
}
