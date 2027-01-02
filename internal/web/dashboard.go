package web

import (
	"context"
	"fmt"
	"html/template"
	"math"
	"strconv"
	"strings"
	"time"

	"github.com/mpreissner/labrat/internal/patch"
	"github.com/mpreissner/labrat/internal/risk"
	"github.com/mpreissner/labrat/internal/store"
)

// The Dashboard (Datacenter) and a host's Summary tab open with KPI cards:
// each one a link to the view that explains it, with a 7-day delta and a
// 30-day sparkline where history allows.

// kpi is one KPI card.
type kpi struct {
	Label, Value, Sub, Href string
	Level                   string // "", "warn" or "bad": the value calls for action
	Action                  string // names what Level asks for, when the default does not fit
	Trend                   *trend
}

// Flag names what Level asks for.
func (k kpi) Flag() string {
	if k.Action != "" && k.Level != "" {
		return k.Action
	}
	switch k.Level {
	case "bad":
		return "Act now"
	case "warn":
		return "Needs attention"
	}
	return ""
}

func lvl(bad, warn bool) string {
	switch {
	case bad:
		return "bad"
	case warn:
		return "warn"
	}
	return ""
}

func noun(n int, one, many string) string {
	if n == 1 {
		return one
	}
	return many
}

// daysSince counts whole days from day (YYYY-MM-DD) to now.
func daysSince(day string, now time.Time) int {
	t, err := time.ParseInLocation("2006-01-02", day, time.Local)
	if err != nil {
		return 0
	}
	return int(now.Sub(t).Hours() / 24)
}

// fixableSub is the Fixable vulns card's sub-line.
const fixableSub = "a pending update or image update fixes them"

// staleSecurityDays: a security update pending this long turns compliance red.
const staleSecurityDays = 14

// exposureKPI is the Exposure card: the band colours the value, while the
// flag follows what is fixable now (risk.Action).
func exposureKPI(total, fix risk.Value, href string, tr *trend) kpi {
	k := kpi{Label: "Exposure", Value: "≈" + total.String(), Sub: exposureSub(total, fix), Href: href, Trend: tr}
	k.Level, k.Action = risk.Action(total, fix)
	return k
}

// kevKPI is a known-exploited card: Act now when a KEV finding has a fix
// that applies, Mitigate when none does.
func kevKPI(label, sub, href string, kev, fixKEV int, tr *trend) kpi {
	k := kpi{Label: label, Value: strconv.Itoa(kev), Sub: sub, Href: href, Trend: tr}
	switch {
	case fixKEV > 0:
		k.Level, k.Action = "bad", risk.ActNow
	case kev > 0:
		k.Level, k.Action = "warn", risk.Mitigate
		k.Sub += " · no fix applicable yet"
	}
	return k
}

// fixNow counts the findings of every source that are fixable now.
func fixNow(e risk.Exposure) int { return e.OS.Fixable + e.Containers.Fixable + e.Software.Fixable }

func trendOf(tr *trends, pick func(*trends) trend) *trend {
	if tr == nil {
		return nil
	}
	t := pick(tr)
	if t.Spark == "" {
		return nil
	}
	return &t
}

// dcKPIs builds the Dashboard's cards over the in-scope hosts.
func dcKPIs(t totals, x *dcExposure, tr *trends, sec map[string]store.SecPending, scoped []*store.Host, now time.Time) []kpi {
	var secCount, stale, scanned, clean int
	oldest := ""
	for _, h := range scoped {
		if hostItem.stale(hostItem{Host: h}, now) {
			stale++
		}
		if h.Scan == nil {
			continue
		}
		scanned++
		p, ok := sec[h.ID]
		if !ok || p.Count == 0 {
			clean++
			continue
		}
		secCount += p.Count
		if oldest == "" || p.Since < oldest {
			oldest = p.Since
		}
	}
	exp := exposureKPI(x.Value, x.Fix, "/?tab=vulns&sort=exposure", trendOf(tr, func(t *trends) trend { return t.Score }))
	if x.Scanned == 0 {
		exp.Value, exp.Sub = "0", "nothing scanned yet: Scan all"
	}
	upd := kpi{Label: "Pending updates", Value: strconv.Itoa(t.Updates), Href: "/?tab=hosts&f=updates", Level: lvl(false, secCount > 0),
		Sub: fmt.Sprintf("%d security", secCount), Trend: trendOf(tr, func(t *trends) trend { return t.Updates })}
	comp := kpi{Label: "Patch compliance", Href: "/?tab=hosts&f=security"}
	if scanned == 0 {
		comp.Value, comp.Sub = "0%", "no host scanned yet: Scan all"
	} else {
		comp.Value = strconv.Itoa(clean*100/scanned) + "%"
		comp.Sub = fmt.Sprintf("%d of %d scanned hosts fully patched", clean, scanned)
		if oldest != "" {
			age := daysSince(oldest, now)
			comp.Sub += fmt.Sprintf(" · oldest pending %dd", age)
			comp.Level = lvl(age >= staleSecurityDays, true)
		}
	}
	return []kpi{
		exp,
		kevKPI("Known exploited", "findings in CISA KEV", "/?tab=vulns&kev=1", t.KEV, t.FixKEV, trendOf(tr, func(t *trends) trend { return t.KEV })),
		{Label: "Fixable vulns", Value: strconv.Itoa(t.Fixable), Sub: fixableSub, Href: "/?tab=vulns&fix=fixable",
			Trend: trendOf(tr, func(t *trends) trend { return t.Fixable })},
		upd,
		{Label: "Need reboot", Value: strconv.Itoa(t.Reboot), Sub: noun(t.Reboot, "host", "hosts"), Href: "/?tab=hosts&f=reboot", Level: lvl(false, t.Reboot > 0),
			Trend: trendOf(tr, func(t *trends) trend { return t.Reboot })},
		{Label: "Failed services", Value: strconv.Itoa(t.Failed), Sub: noun(t.Failed, "host", "hosts") + " with a failed unit", Href: "/?tab=hosts&f=failed", Level: lvl(t.Failed > 0, false),
			Trend: trendOf(tr, func(t *trends) trend { return t.Failed })},
		{Label: "Stale scans", Value: strconv.Itoa(stale), Sub: "no scan in 24h", Href: "/?tab=hosts&f=stale", Level: lvl(false, stale > 0)},
		comp,
	}
}

// hostKPIs builds a host Summary's cards; each links to the host's own tab.
func hostKPIs(h *store.Host, tr *trends, sec store.SecPending, now time.Time) []kpi {
	sc := h.Scan
	base := "/hosts/" + h.ID + "?tab="
	x := scanExposureOf(h)
	age := now.Sub(time.Unix(sc.FinishedAt, 0))
	secK := kpi{Label: "Security updates", Value: strconv.Itoa(sec.Count), Href: base + "updates", Sub: "none pending"}
	if sec.Count > 0 {
		d := daysSince(sec.Since, now)
		secK.Sub = fmt.Sprintf("pending for %dd", d)
		secK.Level = lvl(d >= staleSecurityDays, true)
	}
	reboot := kpi{Label: "Reboot", Value: "no", Sub: "not required", Href: base + "updates"}
	if sc.RebootRequired {
		reboot.Value, reboot.Sub, reboot.Level = "yes", "required by an update", "warn"
	}
	e := risk.ParseExposure(sc.Exposure)
	return []kpi{
		exposureKPI(x.Value, x.Fix, base+"vulns", trendOf(tr, func(t *trends) trend { return t.Score })),
		kevKPI("Known exploited", "findings in CISA KEV", base+"vulns", e.KEV(), e.Fixable().KEV, trendOf(tr, func(t *trends) trend { return t.KEV })),
		{Label: "Fixable vulns", Value: strconv.Itoa(fixNow(e)), Sub: fixableSub, Href: base + "vulns",
			Trend: trendOf(tr, func(t *trends) trend { return t.Fixable })},
		{Label: "Pending updates", Value: strconv.Itoa(sc.UpdateCount), Sub: "from the package manager", Href: base + "updates",
			Trend: trendOf(tr, func(t *trends) trend { return t.Updates })},
		secK,
		reboot,
		{Label: "Failed services", Value: strconv.Itoa(len(sc.FailedServices)), Sub: strings.Join(sc.FailedServices, ", "), Href: base + "tasks", Level: lvl(len(sc.FailedServices) > 0, false)},
		{Label: "Last scan", Value: ago(sc.FinishedAt), Sub: "scanned every cycle", Href: base + "tasks", Level: lvl(false, age > staleAfter)},
	}
}

// nodeKPIs are a node's guest rollup cards; they link to its Guests tab.
func nodeKPIs(h *store.Host, guests int, roll totals) []kpi {
	g := "/hosts/" + h.ID + "?tab=guests"
	return []kpi{
		{Label: "Guests", Value: strconv.Itoa(guests), Sub: fmt.Sprintf("%d in scope", roll.InScope), Href: g},
		{Label: "Guest updates", Value: strconv.Itoa(roll.Updates), Sub: "pending on guests", Href: g},
		kevKPI("Guest KEV", "known exploited on guests", g, roll.KEV, roll.FixKEV, nil),
		{Label: "Guests to reboot", Value: strconv.Itoa(roll.Reboot), Sub: noun(roll.Reboot, "guest", "guests"), Href: g, Level: lvl(false, roll.Reboot > 0)},
		{Label: "Guests failing", Value: strconv.Itoa(roll.Failed), Sub: "with a failed service", Href: g, Level: lvl(roll.Failed > 0, false)},
		{Label: "Guests not scanned", Value: strconv.Itoa(roll.Unscanned), Sub: "scan them from their page", Href: g, Level: lvl(false, roll.Unscanned > 0)},
	}
}

// ---- exposure trend chart ----

// chartRange reads ?range=: 30 or 90 days.
func chartRange(v string) int {
	if v == "90" {
		return 90
	}
	return 30
}

// exposureChart is the trend card: the chart, its range and a legend.
type exposureChart struct {
	SVG        template.HTML
	Days       int
	OS, Ctr    float64 // latest values
	Fix        float64 // latest fixable-now value; -1 if not recorded yet
	Href30     string
	Href90     string
	HasHistory bool
}

// patchKinds are the jobs marked on the trend chart and credited with band
// changes.
var patchKinds = map[string]bool{patch.KindApply: true, "container-update": true, "container-bump": true}

func patched(j *store.Job) bool {
	return patchKinds[j.Kind] && (j.Status == "ok" || j.Status == "degraded") && j.FinishedAt > 0
}

// chart builds the trend card over hostIDs; jobs are marked when they
// patched one of them within the range.
func (s *Server) chart(ctx context.Context, hostIDs []string, jobs []*store.Job, days int, href string) *exposureChart {
	now := time.Now()
	from := now.AddDate(0, 0, -(days - 1))
	rows, err := s.Store.History(ctx, hostIDs, store.Day(from), store.Day(now))
	sep := "?"
	if strings.Contains(href, "?") {
		sep = "&"
	}
	c := &exposureChart{Days: days, Href30: href, Href90: href + sep + "range=90"}
	if err != nil || len(rows) == 0 {
		return c
	}
	in := map[string]bool{}
	for _, id := range hostIDs {
		in[id] = true
	}
	var marks []mark
	for _, j := range jobs {
		if patched(j) && in[j.HostID] && j.FinishedAt >= from.Unix() {
			marks = append(marks, mark{Day: store.Day(time.Unix(j.FinishedAt, 0)), Label: fmt.Sprintf("%s #%d", j.Kind, j.ID)})
		}
	}
	last := rows[len(rows)-1]
	c.OS, c.Ctr, c.Fix, c.HasHistory = last.OSScore, last.CtrScore, last.FixScore, true
	c.SVG = svgArea(rows, marks)
	return c
}

// mark is a job drawn on the trend chart.
type mark struct{ Day, Label string }

// svgArea draws OS and container exposure stacked over days, with the band
// thresholds as dashed lines and patch jobs as markers. Fewer than two days
// draw nothing.
func svgArea(days []store.HostDay, marks []mark) template.HTML {
	if len(days) < 2 {
		return ""
	}
	const w, h, l, r, t, b = 640.0, 210.0, 34.0, 8.0, 16.0, 20.0
	pw, ph := w-l-r, h-t-b
	hi := 1.0
	for _, d := range days {
		hi = math.Max(hi, d.OSScore+d.CtrScore)
	}
	hi *= 1.15
	x := func(i int) float64 { return l + float64(i)*pw/float64(len(days)-1) }
	y := func(v float64) float64 { return t + ph*(1-v/hi) }

	var sb strings.Builder
	first, last := days[0], days[len(days)-1]
	summary := fmt.Sprintf("exposure %s → %s over %d days", risk.FormatExpected(first.OSScore+first.CtrScore), risk.FormatExpected(last.OSScore+last.CtrScore), len(days))
	fmt.Fprintf(&sb, `<svg class="area" viewBox="0 0 %g %g" role="img" aria-label="%s"><title>%s</title>`, w, h, template.HTMLEscapeString(summary), template.HTMLEscapeString(summary))

	// band thresholds that fall inside the chart
	for _, bl := range []struct {
		v    float64
		name string
	}{{risk.BandLow, "medium"}, {risk.BandMedium, "high"}, {risk.BandHigh, "critical"}} {
		if bl.v >= hi {
			continue
		}
		fmt.Fprintf(&sb, `<line class="bandline" x1="%g" x2="%g" y1="%.1f" y2="%.1f"/><text class="axis" x="%g" y="%.1f" text-anchor="end">%g</text><text class="axis" x="%g" y="%.1f" text-anchor="end">%s</text>`,
			l, w-r, y(bl.v), y(bl.v), l-4, y(bl.v)+3, bl.v, w-r, y(bl.v)-3, bl.name)
	}
	fmt.Fprintf(&sb, `<line class="baseline" x1="%g" x2="%g" y1="%g" y2="%g"/>`, l, w-r, t+ph, t+ph)

	// areas: OS from zero, containers on top of OS
	poly := func(class string, lo, top func(store.HostDay) float64) {
		var pts strings.Builder
		for i, d := range days {
			fmt.Fprintf(&pts, "%.1f,%.1f ", x(i), y(top(d)))
		}
		for i := len(days) - 1; i >= 0; i-- {
			fmt.Fprintf(&pts, "%.1f,%.1f ", x(i), y(lo(days[i])))
		}
		fmt.Fprintf(&sb, `<polygon class="%s" points="%s"/>`, class, strings.TrimSpace(pts.String()))
	}
	zero := func(store.HostDay) float64 { return 0 }
	osTop := func(d store.HostDay) float64 { return d.OSScore }
	poly("a-os", zero, osTop)
	poly("a-ctr", osTop, func(d store.HostDay) float64 { return d.OSScore + d.CtrScore })

	// the fixable-now part, from the first day it was recorded
	var fix strings.Builder
	n := 0
	for i, d := range days {
		if d.FixScore < 0 {
			continue
		}
		fmt.Fprintf(&fix, "%.1f,%.1f ", x(i), y(d.FixScore))
		n++
	}
	if n >= 2 {
		fmt.Fprintf(&sb, `<polyline class="l-fix" points="%s"><title>fixable now</title></polyline>`, strings.TrimSpace(fix.String()))
	}

	// patch jobs, one marker a day
	idx := map[string]int{}
	for i, d := range days {
		idx[d.Day] = i
	}
	byDay := map[string][]string{}
	var order []string
	for _, m := range marks {
		if _, ok := idx[m.Day]; !ok {
			continue
		}
		if byDay[m.Day] == nil {
			order = append(order, m.Day)
		}
		byDay[m.Day] = append(byDay[m.Day], m.Label)
	}
	for _, day := range order {
		ls := byDay[day]
		label := ls[0]
		if len(ls) > 1 {
			label = fmt.Sprintf("%d patch jobs", len(ls))
		}
		mx := x(idx[day])
		anchor := "middle"
		switch {
		case mx < l+60:
			anchor = "start"
		case mx > w-r-60:
			anchor = "end"
		}
		fmt.Fprintf(&sb, `<g class="mark"><title>%s: %s</title><line x1="%.1f" x2="%.1f" y1="%g" y2="%g"/><text x="%.1f" y="%g" text-anchor="%s">▲ %s</text></g>`,
			template.HTMLEscapeString(day), template.HTMLEscapeString(strings.Join(ls, ", ")), mx, mx, t, t+ph, mx, t-4, anchor, template.HTMLEscapeString(label))
	}

	// dates: first, middle, last
	for _, i := range []int{0, len(days) / 2, len(days) - 1} {
		anchor := "middle"
		if i == 0 {
			anchor = "start"
		} else if i == len(days)-1 {
			anchor = "end"
		}
		fmt.Fprintf(&sb, `<text class="axis" x="%.1f" y="%g" text-anchor="%s">%s</text>`, x(i), h-5, anchor, shortDay(days[i].Day))
	}
	sb.WriteString(`</svg>`)
	return template.HTML(sb.String()) // #nosec G203 -- numbers and escaped labels only
}

func shortDay(day string) string {
	t, err := time.Parse("2006-01-02", day)
	if err != nil {
		return day
	}
	return t.Format("Jan 2")
}

// ---- band changes ----

// bandChange is a day a host's exposure band moved, and the patch job that
// finished that day, if one did.
type bandChange struct {
	Day, From, To string
	Job           *store.Job
}

// Better reports whether the band went down.
func (c bandChange) Better() bool { return bandRank[c.To] < bandRank[c.From] }

var bandRank = map[string]int{"none": 0, "low": 1, "medium": 2, "high": 3, "critical": 4}

// bandChanges lists a host's band moves over its stored rows, newest first.
func bandChanges(rows []store.HostDay, jobs []*store.Job) []bandChange {
	var out []bandChange
	for i := 1; i < len(rows); i++ {
		prev, cur := rows[i-1], rows[i]
		if prev.Band == cur.Band || prev.Band == "" || cur.Band == "" {
			continue
		}
		c := bandChange{Day: cur.Day, From: prev.Band, To: cur.Band}
		// the latest patch job after the previous row and on the day itself
		for _, j := range jobs {
			d := store.Day(time.Unix(j.FinishedAt, 0))
			if patched(j) && d > prev.Day && d <= cur.Day && (c.Job == nil || j.FinishedAt > c.Job.FinishedAt) {
				c.Job = j
			}
		}
		out = append([]bandChange{c}, out...)
	}
	return out
}

// ---- recent activity ----

// recentDone is how many finished jobs Recent activity lists.
const recentDone = 8

// activity splits recent jobs into running or queued ones and the latest
// finished ones.
func (s *Server) activity(ctx context.Context) (active, recent []*store.Job) {
	jobs, _ := s.Store.Jobs(ctx, "", 200)
	for _, j := range jobs {
		switch {
		case !j.Done():
			active = append(active, j)
		case len(recent) < recentDone:
			recent = append(recent, j)
		}
	}
	return active, recent
}

// ---- exposure by source ----

// sourceShare is a source's slice of the exposure bar.
type sourceShare struct {
	exposureSource
	Pct   int     // share of the expected count, 0-100
	X, W  float64 // its segment of a 100-wide bar
	Class string
}

func shares(x *dcExposure) []sourceShare {
	srcs := x.Sources()
	var total float64
	for _, s := range srcs {
		total += s.Expected
	}
	classes := []string{"s-os", "s-ctr", "s-sw"}
	out := make([]sourceShare, len(srcs))
	var at float64
	for i, s := range srcs {
		out[i] = sourceShare{exposureSource: s, Class: classes[i%len(classes)]}
		if total > 0 {
			w := s.Expected * 100 / total
			out[i].Pct, out[i].X, out[i].W = int(math.Round(w)), at, w
			at += w
		}
	}
	return out
}
