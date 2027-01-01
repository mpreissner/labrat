package web

import (
	"context"
	"fmt"
	"html/template"
	"math"
	"strconv"
	"strings"
	"time"

	"github.com/mpreissner/labrat/internal/risk"
	"github.com/mpreissner/labrat/internal/store"
)

const (
	sparkDays = 30 // days a sparkline covers
	deltaDays = 7  // a delta compares today with this many days ago
)

// trend is one metric's recent history: a sparkline and the change over
// deltaDays. Fewer is better for every metric labrat trends.
type trend struct {
	Spark template.HTML
	Delta string // "▼ 27.6 vs 7 days ago"; "" with too little history
	Dir   string // "better", "worse" or "same"
}

// trends holds the trended metrics of a host or a rollup.
type trends struct {
	Score, Fixable, KEV, Updates, Reboot, Failed trend
}

// metric picks one value from a history row.
type metric func(store.HostDay) float64

var (
	mScore   metric = func(d store.HostDay) float64 { return d.Score }
	mFixable metric = func(d store.HostDay) float64 { return float64(d.OSFixable + d.CtrFixable) }
	mKEV     metric = func(d store.HostDay) float64 { return float64(d.KEV) }
	mUpdates metric = func(d store.HostDay) float64 { return float64(d.Updates) }
	mReboot  metric = func(d store.HostDay) float64 { return float64(d.Reboot) }
	mFailed  metric = func(d store.HostDay) float64 { return float64(d.Failed) }
)

// historyTrends builds the trends of hostIDs over the last sparkDays; nil when
// there is no history.
func (s *Server) historyTrends(ctx context.Context, hostIDs []string) *trends {
	now := time.Now()
	days, err := s.Store.History(ctx, hostIDs, store.Day(now.AddDate(0, 0, -(sparkDays-1))), store.Day(now))
	if err != nil || len(days) == 0 {
		return nil
	}
	return &trends{
		Score:   mkTrend("likely exploitable", days, mScore, true),
		Fixable: mkTrend("vulns fixable", days, mFixable, false),
		KEV:     mkTrend("known exploited", days, mKEV, false),
		Updates: mkTrend("pending updates", days, mUpdates, false),
		Reboot:  mkTrend("need reboot", days, mReboot, false),
		Failed:  mkTrend("failed services", days, mFailed, false),
	}
}

func mkTrend(label string, days []store.HostDay, m metric, frac bool) trend {
	vs := make([]float64, len(days))
	for i, d := range days {
		vs[i] = m(d)
	}
	t := trend{Spark: svgSpark(label, days[0].Day, vs, frac)}
	t.Delta, t.Dir = delta(days, m, frac)
	return t
}

// delta compares the last row with the row deltaDays before it.
func delta(days []store.HostDay, m metric, frac bool) (string, string) {
	last := days[len(days)-1]
	lt, err := time.ParseInLocation("2006-01-02", last.Day, time.Local)
	if err != nil {
		return "", ""
	}
	want := store.Day(lt.AddDate(0, 0, -deltaDays))
	var then *store.HostDay
	for i := range days {
		if days[i].Day == want {
			then = &days[i]
			break
		}
	}
	if then == nil {
		return "", ""
	}
	d := m(last) - m(*then)
	if math.Abs(d) < 0.05 {
		return fmt.Sprintf("no change vs %d days ago", deltaDays), "same"
	}
	arrow, dir := "▲", "worse"
	if d < 0 {
		arrow, dir = "▼", "better"
	}
	return fmt.Sprintf("%s %s vs %d days ago", arrow, num(math.Abs(d), frac), deltaDays), dir
}

func num(v float64, frac bool) string {
	if frac {
		return strconv.FormatFloat(v, 'f', 1, 64)
	}
	return strconv.FormatFloat(math.Round(v), 'f', 0, 64)
}

// svgSpark draws values as a line in a fixed 100×24 viewBox that scales to its
// box. It starts at day first, one value a day; fewer than two values draw
// nothing.
func svgSpark(label, first string, vs []float64, frac bool) template.HTML {
	if len(vs) < 2 {
		return ""
	}
	const w, h, pad = 100.0, 24.0, 2.0
	lo, hi := vs[0], vs[0]
	for _, v := range vs {
		lo, hi = math.Min(lo, v), math.Max(hi, v)
	}
	if lo > 0 {
		lo = 0 // anchor at zero so a small change does not look dramatic
	}
	span := hi - lo
	if span == 0 {
		span = 1
	}
	var pts strings.Builder
	for i, v := range vs {
		x := float64(i) * w / float64(len(vs)-1)
		y := pad + (h-2*pad)*(1-(v-lo)/span)
		fmt.Fprintf(&pts, "%.1f,%.1f ", x, y)
	}
	last := vs[len(vs)-1]
	summary := fmt.Sprintf("%s %s → %s over %d days", label, num(vs[0], frac), num(last, frac), len(vs))
	lx, ly := w, pad+(h-2*pad)*(1-(last-lo)/span)
	return template.HTML(fmt.Sprintf( // #nosec G203 -- numbers and an escaped label only
		`<svg class="spark" viewBox="0 0 %g %g" preserveAspectRatio="none" role="img" aria-label="%s"><title>%s (from %s)</title>`+
			`<polyline fill="none" stroke="currentColor" stroke-width="1.5" vector-effect="non-scaling-stroke" points="%s"/>`+
			`<circle cx="%.1f" cy="%.1f" r="1.8" fill="currentColor"/></svg>`,
		w, h, template.HTMLEscapeString(summary), template.HTMLEscapeString(summary), template.HTMLEscapeString(first),
		strings.TrimSpace(pts.String()), lx, ly))
}

// historyBand sets the band of rollup rows, which History leaves empty.
func historyBand(days []store.HostDay) {
	for i := range days {
		if days[i].Band == "" {
			days[i].Band = risk.ExposureBand(days[i].Score, days[i].KEV)
		}
	}
}

func hostIDs(hs []*store.Host) []string {
	ids := make([]string, 0, len(hs))
	for _, h := range hs {
		if h.InScope() {
			ids = append(ids, h.ID)
		}
	}
	return ids
}

// settingScoringBannerSeen is set once the user dismisses the banner that
// explains the jump in findings after labrat began evaluating every package.
const settingScoringBannerSeen = "scoring_banner_seen"

// scoringBanner returns the day scoring changed while its banner is still to
// be shown, or "".
func (s *Server) scoringBanner(ctx context.Context) string {
	day := s.Store.Setting(ctx, store.SettingScoringChanged)
	if day == "" || day == "none" || s.Store.Setting(ctx, settingScoringBannerSeen) != "" {
		return ""
	}
	return day
}
