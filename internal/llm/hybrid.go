package llm

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"slices"
	"sort"
	"strings"

	"github.com/mpreissner/labrat/internal/store"
)

// PromptVersion is part of the evaluation cache key. Raise it when the unit
// evaluation prompt changes in a way that should discard old answers.
const PromptVersion = 1

// evalBatch is how many units go to the model in one evaluation call.
const evalBatch = 20

// maxBinaries caps the binary package names listed per unit.
const maxBinaries = 10

// Unit is one source package moving between two versions on one distro:
// the thing a hybrid review evaluates once and caches.
type Unit struct {
	Key      store.EvalKey
	Binaries []string // update names that belong to the unit
	Jump     string
	Category string
	Advisory string
	Severity string
	Fixes    int // distinct vulnerabilities fixed
	// Host facts: used for the summary and fingerprint, never sent for evaluation.
	InUse     bool
	Reboot    bool
	Critical  bool
	RiskScore int // highest heuristic score among the binaries
}

// Distro names the package universe a scan's versions belong to.
func Distro(sc *store.Scan) string {
	if sc.Ecosystem != "" {
		return sc.Ecosystem
	}
	if sc.OSName != "" {
		return sc.OSName
	}
	return sc.Platform
}

// UnitKey names the evaluation unit an update belongs to: its KB for
// Windows, else its source package, else its own name.
func UnitKey(distro string, u store.Update) store.EvalKey {
	name := u.Name
	switch {
	case u.KB != "":
		name = u.KB
	case u.Source != "":
		name = u.Source
	}
	return store.EvalKey{Distro: distro, Unit: name, From: u.Installed, To: u.Candidate, Action: u.Action}
}

// GroupUnits folds pending updates into evaluation units, ordered by
// heuristic risk then name.
func GroupUnits(distro string, updates []store.Update) []Unit {
	idx := map[store.EvalKey]int{}
	var out []Unit
	fixed := map[store.EvalKey]map[string]bool{}
	for _, u := range updates {
		k := UnitKey(distro, u)
		i, ok := idx[k]
		if !ok {
			i = len(out)
			idx[k] = i
			out = append(out, Unit{Key: k})
			fixed[k] = map[string]bool{}
		}
		un := &out[i]
		if !slices.Contains(un.Binaries, u.Name) {
			un.Binaries = append(un.Binaries, u.Name)
		}
		un.Jump = firstNonEmpty(un.Jump, u.Jump)
		un.Category = firstNonEmpty(un.Category, u.Category)
		un.Advisory = firstNonEmpty(un.Advisory, u.Advisory)
		un.Severity = firstNonEmpty(un.Severity, u.Severity)
		un.InUse = un.InUse || u.InUse
		un.Reboot = un.Reboot || u.Reboot
		un.Critical = un.Critical || u.Critical
		un.RiskScore = max(un.RiskScore, u.RiskScore)
		for _, v := range u.Fixed {
			fixed[k][v] = true
		}
	}
	for i := range out {
		out[i].Fixes = len(fixed[out[i].Key])
		sort.Strings(out[i].Binaries)
	}
	sort.SliceStable(out, func(a, b int) bool {
		if out[a].RiskScore != out[b].RiskScore {
			return out[a].RiskScore > out[b].RiskScore
		}
		return out[a].Key.Unit < out[b].Key.Unit
	})
	return out
}

func firstNonEmpty(s ...string) string {
	for _, v := range s {
		if v != "" {
			return v
		}
	}
	return ""
}

// ---- unit evaluation ----

const evalSystemPrompt = `You are an experienced Linux and Windows systems administrator. For each package upgrade listed, judge how likely it is to break things on a typical server, and say what an admin should watch for after applying it.
Judge breakage risk only. Do not weigh security value; that is handled elsewhere. You know nothing about the host, so judge the upgrade itself.
Be calibrated, not alarmist. Updates from a distribution's own stable or security channel (Debian point and security releases such as ~deb13u1 or +deb12u6, Ubuntu SRUs, RHEL-family errata, Alpine stable-branch rebuilds, Windows cumulative updates) are backported and tested to avoid behaviour changes, and they rarely break anything, including for core packages such as the kernel, libc, systemd, dbus, OpenSSL or Python. Upgrades marked jump=stable are of this kind and are normally "low".
A required reboot or service restart is downtime, not breakage; put it in watch, not in the risk.
Rate "high" only for a specific, nameable reason: a major version upgrade of a database, web server, language runtime, container runtime or hypervisor component; a package removal; or an upgrade likely to prompt about changed config files. Rate "medium" for real upstream minor upgrades of core software. Otherwise rate "low".
Respond only with JSON: {"evals": [{"id": string, "risk": "low"|"medium"|"high", "note": string, "watch": [string]}]} with exactly one entry per listed id. Keep each note to one sentence and each watch item to a few words; watch may be empty.`

var evalSchema = map[string]any{
	"type": "object",
	"properties": map[string]any{
		"evals": map[string]any{
			"type": "array",
			"items": map[string]any{
				"type": "object",
				"properties": map[string]any{
					"id":    map[string]any{"type": "string"},
					"risk":  map[string]any{"type": "string", "enum": []string{"low", "medium", "high"}},
					"note":  map[string]any{"type": "string"},
					"watch": map[string]any{"type": "array", "items": map[string]any{"type": "string"}},
				},
				"required":             []string{"id", "risk", "note", "watch"},
				"additionalProperties": false,
			},
		},
	},
	"required":             []string{"evals"},
	"additionalProperties": false,
}

// BuildEvalPrompt lists units for evaluation, keyed u<index>. It carries
// package facts only, never host facts.
func BuildEvalPrompt(units []Unit, ids []int) string {
	var b strings.Builder
	if len(units) > 0 {
		fmt.Fprintf(&b, "Distribution: %s\n", units[ids[0]].Key.Distro)
	}
	fmt.Fprintf(&b, "Package upgrades (%d):\n", len(ids))
	for _, i := range ids {
		u := units[i]
		fmt.Fprintf(&b, "- id=u%d %s %s -> %s", i, u.Key.Unit, orDash(u.Key.From), orDash(u.Key.To))
		if u.Key.Action != "upgrade" {
			fmt.Fprintf(&b, " [%s]", u.Key.Action)
		}
		var flags []string
		if u.Jump != "" {
			flags = append(flags, "jump="+u.Jump)
		}
		if u.Category != "" {
			flags = append(flags, "category="+u.Category)
		}
		if u.Advisory != "" {
			flags = append(flags, "advisory="+u.Advisory)
		}
		if u.Severity != "" {
			flags = append(flags, "severity="+u.Severity)
		}
		if u.Fixes > 0 {
			flags = append(flags, fmt.Sprintf("fixes %d CVEs", u.Fixes))
		}
		bins := u.Binaries
		if len(bins) > 1 || (len(bins) == 1 && bins[0] != u.Key.Unit) {
			more := ""
			if len(bins) > maxBinaries {
				more = fmt.Sprintf(" +%d more", len(bins)-maxBinaries)
				bins = bins[:maxBinaries]
			}
			flags = append(flags, "packages="+strings.Join(bins, ",")+more)
		}
		if len(flags) > 0 {
			fmt.Fprintf(&b, " (%s)", strings.Join(flags, "; "))
		}
		b.WriteString("\n")
	}
	return b.String()
}

// EvaluateUnits evaluates units in batches. The result is aligned with
// units; a nil entry was not evaluated. On a provider error it returns what
// it has so far together with the error, so the caller can keep it.
func EvaluateUnits(ctx context.Context, r Reviewer, units []Unit) ([]*store.UpdateEval, error) {
	out := make([]*store.UpdateEval, len(units))
	for start := 0; start < len(units); start += evalBatch {
		ids := make([]int, 0, evalBatch)
		for i := start; i < min(start+evalBatch, len(units)); i++ {
			ids = append(ids, i)
		}
		if err := evalRec(ctx, r, units, ids, false, out); err != nil {
			return out, err
		}
	}
	return out, nil
}

// evalRec evaluates ids: missing answers are retried once, and a reply that
// does not parse is split in half down to single units.
func evalRec(ctx context.Context, r Reviewer, units []Unit, ids []int, retried bool, out []*store.UpdateEval) error {
	if len(ids) == 0 {
		return nil
	}
	got, err := evalCall(ctx, r, units, ids)
	if err != nil {
		if _, ok := err.(*parseError); !ok {
			return err
		}
		if len(ids) == 1 {
			return nil // skipped
		}
		mid := len(ids) / 2
		if err := evalRec(ctx, r, units, ids[:mid], retried, out); err != nil {
			return err
		}
		return evalRec(ctx, r, units, ids[mid:], retried, out)
	}
	var missing []int
	for _, i := range ids {
		if e, ok := got[i]; ok {
			out[i] = e
		} else {
			missing = append(missing, i)
		}
	}
	if retried || len(missing) == 0 {
		return nil
	}
	return evalRec(ctx, r, units, missing, true, out)
}

func evalCall(ctx context.Context, r Reviewer, units []Unit, ids []int) (map[int]*store.UpdateEval, error) {
	text, err := r.Call(ctx, evalSystemPrompt, BuildEvalPrompt(units, ids), evalSchema)
	if err != nil {
		return nil, err
	}
	var reply struct {
		Evals []struct {
			ID    string   `json:"id"`
			Risk  string   `json:"risk"`
			Note  string   `json:"note"`
			Watch []string `json:"watch"`
		} `json:"evals"`
	}
	if err := extractJSON(text, &reply); err != nil {
		return nil, err
	}
	want := map[int]bool{}
	for _, i := range ids {
		want[i] = true
	}
	got := map[int]*store.UpdateEval{}
	for _, e := range reply.Evals {
		var i int
		if _, err := fmt.Sscanf(strings.TrimSpace(e.ID), "u%d", &i); err != nil || !want[i] {
			continue
		}
		risk := normRisk(e.Risk)
		if risk == "unknown" {
			continue
		}
		got[i] = &store.UpdateEval{Risk: risk, Note: strings.TrimSpace(e.Note), Watch: e.Watch}
	}
	return got, nil
}

// ---- per-host summary ----

const synthSystemPrompt = `You are an experienced Linux and Windows systems administrator reviewing pending patches for a homelab host before they are applied.
Each package upgrade was already evaluated on its own for breakage risk. Weigh those evaluations against this host: what it runs, its tags, failed services and pending reboot. A medium-risk upgrade of a package nothing on the host uses may not matter; a low-risk upgrade of a library a production service uses may still deserve a restart plan. Weigh the risk against the security value of the fixes listed.
A required reboot or service restart is downtime to schedule, not a risk of breakage; mention it as a recommendation, not as a reason to rate the risk higher.
Rate "high" only for a specific, nameable reason, "medium" for real minor upgrades of core or in-use packages, otherwise "low". Name the packages behind every concern.
The risk rating is about breakage from the updates. Separately, weigh the security exposure that remains after they are applied: container image findings, software outside the package manager and unfixed OS findings. Containers can be escaped, so call out escape-prone containers with findings, known-exploited findings, executables no package owns and a privileged container in the concerns, and recommend the next step (pull a newer image, rebuild a custom image, remove unowned software) when one is clear. Only recommend patching, pulling or rebuilding for findings marked fixable now; when a fix exists but is not applicable (awaiting a new image from the maintainer, not offered to this host, pinned), say so and recommend monitoring for it, and for known-exploited findings with no applicable fix recommend mitigation (isolate, stop or replace the service) instead.
Respond only with JSON: {"risk": "low"|"medium"|"high", "summary": string, "concerns": [string], "recommendations": [string]}. Keep the summary under 80 words and each list item to one sentence.`

// BuildSynthesisPrompt describes a host and its evaluated units. evals is
// aligned with units; nil marks a unit that was not evaluated.
// hc, when set, describes the exposure the updates leave.
func BuildSynthesisPrompt(h *store.Host, sc *store.Scan, units []Unit, evals []*store.UpdateEval, vulns []*store.Vuln, hc *HostContext) string {
	var b strings.Builder
	fmt.Fprintf(&b, "Host: %s (%s)\n", h.Kind, Distro(sc))
	writeHostFacts(&b, h, sc)
	fmt.Fprintf(&b, "Pending upgrades: %d source packages\n", len(units))
	var full, low, none []string
	for i, u := range units {
		e := evals[i]
		label := fmt.Sprintf("%s %s -> %s", u.Key.Unit, orDash(u.Key.From), orDash(u.Key.To))
		if u.Key.Action != "upgrade" {
			label += " [" + u.Key.Action + "]"
		}
		var flags []string
		if u.InUse {
			flags = append(flags, "in use on this host")
		}
		if u.Reboot {
			flags = append(flags, "needs reboot")
		}
		if u.Fixes > 0 {
			flags = append(flags, fmt.Sprintf("fixes %d CVEs", u.Fixes))
		}
		switch {
		case e == nil:
			flags = append(flags, fmt.Sprintf("not evaluated; heuristic risk %d", u.RiskScore))
			none = append(none, fmt.Sprintf("- %s (%s)", label, strings.Join(flags, ", ")))
		case e.Risk != "low" || u.InUse:
			line := fmt.Sprintf("- %s: %s. %s", label, e.Risk, e.Note)
			if len(e.Watch) > 0 {
				line += " Watch: " + strings.Join(e.Watch, "; ") + "."
			}
			if len(flags) > 0 {
				line += " (" + strings.Join(flags, ", ") + ")"
			}
			full = append(full, line)
		default:
			low = append(low, u.Key.Unit)
		}
	}
	if len(full) > 0 {
		b.WriteString("Evaluated upgrades that are not low risk, or are in use here:\n")
		b.WriteString(strings.Join(full, "\n"))
		b.WriteString("\n")
	}
	if len(low) > 0 {
		fmt.Fprintf(&b, "%d low-risk upgrades not in use here: %s\n", len(low), strings.Join(low, ", "))
	}
	if len(none) > 0 {
		b.WriteString("Upgrades the model could not evaluate:\n")
		b.WriteString(strings.Join(none, "\n"))
		b.WriteString("\n")
	}
	writeNotableVulns(&b, vulns)
	writeExposure(&b, hc)
	return b.String()
}

// Synthesize asks for the host verdict from a synthesis prompt.
func Synthesize(ctx context.Context, r Reviewer, prompt string) (*Review, error) {
	return reviewCall(ctx, r, synthSystemPrompt, prompt)
}

// RulesApply reports whether a host needs no summary call: every unit was
// evaluated low, nothing is removed, no service is failing and the host is
// not tagged prod.
func RulesApply(h *store.Host, sc *store.Scan, units []Unit, evals []*store.UpdateEval) bool {
	if len(sc.FailedServices) > 0 || slices.Contains(h.TagList(), "prod") {
		return false
	}
	for i, u := range units {
		if evals[i] == nil || evals[i].Risk != "low" || u.Key.Action == "remove" {
			return false
		}
	}
	return true
}

// RulesReview writes the review for a host where RulesApply holds. hc, when
// set, adds the exposure the updates leave to the concerns.
func RulesReview(sc *store.Scan, units []Unit, evals []*store.UpdateEval, hc *HostContext) *Review {
	r := &Review{Risk: "low", Synth: "rules", Concerns: []string{}, Recommendations: []string{}}
	r.Summary = fmt.Sprintf("All %d pending upgrades were evaluated as low risk, and nothing on this host calls for a closer look.", len(units))
	if sc.VulnFixable > 0 {
		r.Summary += fmt.Sprintf(" Applying them fixes %d vulnerabilities", sc.VulnFixable)
		if sc.VulnKEV > 0 {
			r.Summary += fmt.Sprintf(", %d of them known to be exploited", sc.VulnKEV)
		}
		r.Summary += "."
	}
	var inUse []string
	reboot := sc.RebootRequired
	for _, u := range units {
		if u.InUse {
			inUse = append(inUse, u.Key.Unit)
		}
		reboot = reboot || u.Reboot
	}
	if len(inUse) > 0 {
		more := ""
		if len(inUse) > 10 {
			more = fmt.Sprintf(" and %d more", len(inUse)-10)
			inUse = inUse[:10]
		}
		r.Recommendations = append(r.Recommendations, "Restart the services that use "+strings.Join(inUse, ", ")+more+" after applying.")
	}
	if reboot {
		r.Recommendations = append(r.Recommendations, "Schedule a reboot after applying.")
	}
	r.Concerns = append(r.Concerns, exposureConcerns(hc)...)
	seen := map[string]bool{}
	for i, e := range evals {
		for _, w := range e.Watch {
			if len(r.Concerns) < 6 && !seen[w] {
				seen[w] = true
				r.Concerns = append(r.Concerns, units[i].Key.Unit+": "+w)
			}
		}
	}
	return r
}

// ---- fingerprint ----

// Fingerprint hashes every input of a hybrid review. Hosts with the same
// fingerprint would get the same review, so one can copy another's.
func Fingerprint(modelKey string, h *store.Host, sc *store.Scan, updates []store.Update) string {
	var keys, inUse []string
	for _, u := range updates {
		keys = append(keys, strings.Join([]string{u.Name, u.Arch, u.Installed, u.Candidate, u.Action, u.KB}, "\x1f"))
		if u.InUse {
			inUse = append(inUse, u.Name)
		}
	}
	tags := slices.Clone(h.TagList())
	failed := slices.Clone(sc.FailedServices)
	sort.Strings(keys)
	sort.Strings(inUse)
	sort.Strings(tags)
	sort.Strings(failed)
	hash := sha256.New()
	field := func(parts ...string) {
		for _, p := range parts {
			hash.Write([]byte(p))
			hash.Write([]byte{0})
		}
		hash.Write([]byte{1})
	}
	field(Distro(sc), modelKey, fmt.Sprint(PromptVersion), fmt.Sprint(SynthVersion), fmt.Sprint(sc.RebootRequired), h.Kind)
	// the exposure the review weighs (stored as canonical JSON)
	field(sc.Exposure)
	field(keys...)
	field(inUse...)
	field(tags...)
	field(failed...)
	return hex.EncodeToString(hash.Sum(nil))
}
