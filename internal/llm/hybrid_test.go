package llm

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"testing"

	"github.com/mpreissner/labrat/internal/risk"
	"github.com/mpreissner/labrat/internal/store"
)

func TestGroupUnits(t *testing.T) {
	ups := []store.Update{
		{Name: "libsystemd0", Source: "systemd", Installed: "257.7-1", Candidate: "257.8-1", Action: "upgrade", Jump: "stable", Fixed: []string{"CVE-1"}},
		{Name: "systemd", Source: "systemd", Installed: "257.7-1", Candidate: "257.8-1", Action: "upgrade", Jump: "stable", InUse: true, RiskScore: 20, Fixed: []string{"CVE-1", "CVE-2"}},
		{Name: "udev", Source: "systemd", Installed: "257.7-1", Candidate: "257.8-1", Action: "upgrade", Jump: "stable"},
		{Name: "curl", Installed: "8.1", Candidate: "8.2", Action: "upgrade", Jump: "minor", RiskScore: 30},
		{Name: "KB5050001", KB: "KB5050001", Action: "install"},
	}
	us := GroupUnits("Debian:13", ups)
	if len(us) != 3 {
		t.Fatalf("units=%d, want 3: %+v", len(us), us)
	}
	if us[0].Key.Unit != "curl" || us[1].Key.Unit != "systemd" {
		t.Fatalf("order: %s, %s", us[0].Key.Unit, us[1].Key.Unit)
	}
	sd := us[1]
	if len(sd.Binaries) != 3 || !sd.InUse || sd.Fixes != 2 || sd.RiskScore != 20 || sd.Key.Distro != "Debian:13" {
		t.Fatalf("systemd unit: %+v", sd)
	}
	if us[2].Key.Unit != "KB5050001" {
		t.Fatalf("windows unit: %+v", us[2])
	}
	p := BuildEvalPrompt(us, []int{0, 1})
	if strings.Contains(p, "in use") || !strings.Contains(p, "packages=libsystemd0,systemd,udev") || !strings.Contains(p, "id=u1 systemd") {
		t.Fatalf("eval prompt:\n%s", p)
	}
}

func TestFingerprintStable(t *testing.T) {
	h := &store.Host{Name: "a", Kind: "lxc", Tags: "web;lab"}
	h2 := &store.Host{Name: "b", Kind: "lxc", Tags: "lab;web", VMID: 7, Node: "other"}
	sc := &store.Scan{Ecosystem: "Debian:13"}
	a := store.Update{Name: "vim", Installed: "1", Candidate: "2", Action: "upgrade"}
	b := store.Update{Name: "curl", Installed: "1", Candidate: "2", Action: "upgrade", InUse: true}
	f1 := Fingerprint("openai/m", h, sc, []store.Update{a, b})
	if f2 := Fingerprint("openai/m", h2, sc, []store.Update{b, a}); f1 != f2 {
		t.Error("fingerprint depends on update order, host name or tag order")
	}
	if f := Fingerprint("openai/other", h, sc, []store.Update{a, b}); f == f1 {
		t.Error("fingerprint ignores the model")
	}
	b.InUse = false
	if f := Fingerprint("openai/m", h, sc, []store.Update{a, b}); f == f1 {
		t.Error("fingerprint ignores in-use packages")
	}
	if f := Fingerprint("openai/m", h, &store.Scan{Ecosystem: "Debian:13", FailedServices: []string{"x"}}, []store.Update{a, b}); f == f1 {
		t.Error("fingerprint ignores failed services")
	}
	b.InUse = true
	exposed := &store.Scan{Ecosystem: "Debian:13", Exposure: risk.HostExposure(risk.HostInput{OS: []risk.Finding{{KEV: true}}}).JSON()}
	if f := Fingerprint("openai/m", h, exposed, []store.Update{a, b}); f == f1 {
		t.Error("fingerprint ignores exposure: a review that weighed old exposure would be copied")
	}
}

// scripted answers each Call with the next reply, recording prompts.
type scripted struct {
	replies []string
	prompts []string
}

func (s *scripted) Name() string { return "fake/m" }
func (s *scripted) Call(_ context.Context, _, user string, _ map[string]any) (string, error) {
	s.prompts = append(s.prompts, user)
	if len(s.replies) == 0 {
		return "", errors.New("provider down")
	}
	r := s.replies[0]
	s.replies = s.replies[1:]
	return r, nil
}

func units(n int) []Unit {
	var us []Unit
	for i := range n {
		us = append(us, Unit{Key: store.EvalKey{Distro: "d", Unit: fmt.Sprintf("p%d", i), From: "1", To: "2", Action: "upgrade"}})
	}
	return us
}

func TestEvaluateUnitsRetries(t *testing.T) {
	// u2 missing from the first reply, then the retry fails to parse: u2 is skipped.
	f := &scripted{replies: []string{
		"<think>hmm</think>```json\n" + `{"evals":[{"id":"u0","risk":"low","note":"ok","watch":[]},{"id":"u1","risk":"MEDIUM","note":"minor","watch":["restart"]},{"id":"u9","risk":"low","note":"x","watch":[]}]}` + "\n```",
		"not json",
	}}
	got, err := EvaluateUnits(context.Background(), f, units(3))
	if err != nil {
		t.Fatal(err)
	}
	if got[0] == nil || got[1] == nil || got[1].Risk != "medium" || got[2] != nil {
		t.Fatalf("evals: %+v %+v %+v", got[0], got[1], got[2])
	}
	if len(f.prompts) != 2 || !strings.Contains(f.prompts[1], "id=u2") || strings.Contains(f.prompts[1], "id=u0") {
		t.Fatalf("retry prompts: %q", f.prompts)
	}
}

func TestEvaluateUnitsSplitsAndBatches(t *testing.T) {
	// 22 units: batch of 20 fails to parse, halves succeed; then a batch of 2.
	reply := func(ids ...int) string {
		var parts []string
		for _, i := range ids {
			parts = append(parts, fmt.Sprintf(`{"id":"u%d","risk":"low","note":"n","watch":[]}`, i))
		}
		return `{"evals":[` + strings.Join(parts, ",") + `]}`
	}
	var first, second []int
	for i := range 10 {
		first = append(first, i)
		second = append(second, i+10)
	}
	f := &scripted{replies: []string{"garbage", reply(first...), reply(second...), reply(20, 21)}}
	got, err := EvaluateUnits(context.Background(), f, units(22))
	if err != nil {
		t.Fatal(err)
	}
	for i, e := range got {
		if e == nil {
			t.Fatalf("unit %d not evaluated", i)
		}
	}
	if len(f.prompts) != 4 {
		t.Fatalf("calls=%d, want 4", len(f.prompts))
	}

	// Provider down after the first batch: partial results come back with the error.
	f = &scripted{replies: []string{reply(first...)}}
	f.replies[0] = reply(append(first, second...)...)
	got, err = EvaluateUnits(context.Background(), f, units(22))
	if err == nil || got[0] == nil || got[21] != nil {
		t.Fatalf("err=%v got0=%v got21=%v", err, got[0], got[21])
	}
}

func TestSynthesisAndRules(t *testing.T) {
	h := &store.Host{Name: "secret-name", Kind: "lxc"}
	sc := &store.Scan{Ecosystem: "Debian:13", VulnFixable: 3}
	us := units(3)
	us[1].InUse = true
	us[2].Reboot = true
	low := &store.UpdateEval{Risk: "low", Note: "fine", Watch: []string{"restart sshd"}}
	evals := []*store.UpdateEval{low, low, low}
	if !RulesApply(h, sc, us, evals) {
		t.Fatal("rules should apply when all units are low")
	}
	r := RulesReview(sc, us, evals, nil)
	if r.Risk != "low" || r.Synth != "rules" || len(r.Recommendations) != 2 || len(r.Concerns) != 1 {
		t.Fatalf("rules review: %+v", r)
	}
	if RulesApply(&store.Host{Tags: "prod"}, sc, us, evals) {
		t.Error("rules applied to a prod host")
	}
	if RulesApply(h, sc, us, []*store.UpdateEval{low, nil, low}) {
		t.Error("rules applied with an unevaluated unit")
	}
	evals[0] = &store.UpdateEval{Risk: "medium", Note: "minor bump"}
	if RulesApply(h, sc, us, evals) {
		t.Error("rules applied with a medium unit")
	}
	p := BuildSynthesisPrompt(h, sc, us, []*store.UpdateEval{evals[0], low, nil}, nil, nil)
	for _, w := range []string{"p0 1 -> 2: medium. minor bump", "p1 1 -> 2: low. fine", "in use on this host", "not evaluated"} {
		if !strings.Contains(p, w) {
			t.Errorf("synthesis prompt missing %q:\n%s", w, p)
		}
	}
	if strings.Contains(p, "secret-name") {
		t.Error("synthesis prompt carries the host name")
	}
}

func TestExposureInReviews(t *testing.T) {
	h := &store.Host{Name: "secret-name", Kind: "lxc"}
	sc := &store.Scan{Ecosystem: "Debian:13"}
	us := units(1)
	low := &store.UpdateEval{Risk: "low", Note: "fine"}
	hc := &HostContext{
		Exposure: risk.HostExposure(risk.HostInput{
			OS:            []risk.Finding{{CVSS: 5}},
			Containers:    []risk.ContainerInput{{Name: "agent", Running: true, Escape: []string{"docker-sock"}, Findings: []risk.Finding{{KEV: true}}}},
			PrivilegedLXC: true,
		}),
		Containers: []ContainerFact{{Name: "agent", Image: "portainer/agent:2", Running: true, Escape: []string{"docker-sock"}, Value: risk.Value{Expected: 1.5, KEV: 1}, KEV: 1, Unfixed: 1, Outdated: true}},
	}
	p := BuildSynthesisPrompt(h, sc, us, []*store.UpdateEval{low}, nil, hc)
	for _, w := range []string{
		"Security exposure (rule-based, every source, for context): about 1.5 likely exploitable vulnerabilities, the sum of each finding's EPSS with KEV findings counted as 1 (critical)",
		"Container image findings (not fixed by these updates): 1, 0 fixable now by a container update or rebuild, 0 awaiting a fix that no update applies (KEV: 1)",
		"Do not recommend patching or updating for it.",
		"privileged LXC",
		"- agent (portainer/agent:2, running): ≈1.5 likely exploitable, ≈0 fixable now; 1 findings, 1 KEV, 0 fixable now, 0 awaiting a fix; escape-prone: docker-sock; a newer image is published under its tag",
	} {
		if !strings.Contains(p, w) {
			t.Errorf("synthesis prompt missing %q:\n%s", w, p)
		}
	}
	if strings.Contains(p, "secret-name") {
		t.Error("synthesis prompt carries the host name")
	}
	if !strings.Contains(synthSystemPrompt, "escape-prone") || !strings.Contains(systemPrompt, "escape-prone") {
		t.Error("system prompts do not ask about escape-prone containers")
	}

	r := RulesReview(sc, us, []*store.UpdateEval{low}, hc)
	if r.Risk != "low" || len(r.Concerns) == 0 || !strings.HasPrefix(r.Concerns[0], "Exposure: ") {
		t.Errorf("rules review ignores exposure: %+v", r)
	}
	quiet := &HostContext{Exposure: risk.HostExposure(risk.HostInput{OS: []risk.Finding{{CVSS: 5}}})}
	if r := RulesReview(sc, us, []*store.UpdateEval{low}, quiet); len(r.Concerns) != 0 {
		t.Errorf("rules review raises low exposure: %+v", r.Concerns)
	}
}

// A high exposure with nothing fixable now gets a watch concern, not a call
// to patch; an unfixed KEV finding gets a mitigation concern.
func TestExposureConcernsAwaiting(t *testing.T) {
	hc := &HostContext{Exposure: risk.Exposure{Expected: 2.9, Band: "high",
		Containers: risk.Counts{Awaiting: 80, Expected: 2.9},
		Holds:      []string{"container ost: awaiting a new image from the maintainer"}}}
	cs := strings.Join(exposureConcerns(hc), "\n")
	if !strings.Contains(cs, "awaiting upstream releases (container ost: awaiting a new image from the maintainer). No action now") {
		t.Errorf("awaiting concerns:\n%s", cs)
	}
	if strings.Contains(strings.ToLower(cs), "patch") || strings.Contains(cs, "mitigate") {
		t.Errorf("awaiting host told to act:\n%s", cs)
	}
	hc.Exposure.Containers.KEV = 1
	hc.Exposure.Band = "critical"
	if cs := strings.Join(exposureConcerns(hc), "\n"); !strings.Contains(cs, "mitigate them") {
		t.Errorf("unfixed KEV concerns:\n%s", cs)
	}
}
