package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"sort"
	"strings"
	"time"
)

// historySchema holds the daily history behind the trend charts and the
// OSV query cache.
const historySchema = `
CREATE TABLE IF NOT EXISTS host_daily (
  host_id   TEXT    NOT NULL,
  day       TEXT    NOT NULL,      -- YYYY-MM-DD, server local time
  scan_id   INTEGER NOT NULL,      -- the scan that wrote the row (may be pruned later)
  score     REAL    NOT NULL,      -- exposure: likely exploitable
  band      TEXT    NOT NULL,
  os_fixable INTEGER NOT NULL, os_open INTEGER NOT NULL,
  ctr_fixable INTEGER NOT NULL, ctr_open INTEGER NOT NULL,
  kev       INTEGER NOT NULL,
  updates   INTEGER NOT NULL,      -- pending updates
  security  INTEGER NOT NULL,      -- pending security updates
  reboot    INTEGER NOT NULL,      -- 0/1
  failed    INTEGER NOT NULL,      -- failed services
  os_score  REAL    NOT NULL DEFAULT 0,  -- the part of score from OS packages
  ctr_score REAL    NOT NULL DEFAULT 0,  -- the part of score from containers
  PRIMARY KEY (host_id, day)
);
CREATE TABLE IF NOT EXISTS osv_cache (
  ecosystem TEXT NOT NULL,
  name      TEXT NOT NULL,
  version   TEXT NOT NULL,
  ids       TEXT NOT NULL,         -- JSON list of vuln IDs
  fetched_at INTEGER NOT NULL,
  PRIMARY KEY (ecosystem, name, version)
);
`

// SettingScoringChanged holds the day (YYYY-MM-DD) labrat began evaluating
// every installed package rather than pending updates only, or "none" for an
// install that never scored the old way.
const SettingScoringChanged = "scoring_changed"

// HistoryDays is how long daily history is kept: a year and a margin.
const HistoryDays = 400

// osvCacheKeep is how long OSV cache rows are kept before they are deleted
// (they are only used while fresh, a day).
const osvCacheKeep = 7 * 24 * time.Hour

// HostDay is one host's state at the end of a day, or in a rollup the sum
// over hosts.
type HostDay struct {
	HostID     string  `json:"host_id,omitempty"`
	Day        string  `json:"day"`
	ScanID     int64   `json:"scan_id,omitempty"`
	Score      float64 `json:"score"`
	OSScore    float64 `json:"os_score"`
	CtrScore   float64 `json:"ctr_score"`
	FixScore   float64 `json:"fix_score"` // the part of score fixable now; -1 if not recorded
	FixKEV     int     `json:"fix_kev"`   // KEV findings fixable now
	Band       string  `json:"band"`
	OSFixable  int     `json:"os_fixable"`
	OSOpen     int     `json:"os_open"`
	CtrFixable int     `json:"ctr_fixable"`
	CtrOpen    int     `json:"ctr_open"`
	KEV        int     `json:"kev"`
	Updates    int     `json:"updates"`
	Security   int     `json:"security"`
	Reboot     int     `json:"reboot"` // hosts needing a reboot (0/1 for one host)
	Failed     int     `json:"failed"`
	Hosts      int     `json:"hosts,omitempty"` // rollup: hosts counted
}

// Day formats t as a history day.
func Day(t time.Time) string { return t.Local().Format("2006-01-02") }

// UpsertHostDay writes a host's row for d.Day; the last write of a day wins.
// It returns the band of the host's previous row (today's earlier one or the
// latest before it), "" when there is none, and prunes rows past HistoryDays.
func (s *Store) UpsertHostDay(ctx context.Context, d HostDay) (prev string, err error) {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return "", err
	}
	defer tx.Rollback()
	_ = tx.QueryRowContext(ctx, `SELECT band FROM host_daily WHERE host_id=? AND day<=? ORDER BY day DESC LIMIT 1`, d.HostID, d.Day).Scan(&prev)
	if err := upsertDay(ctx, tx, d); err != nil {
		return "", err
	}
	cut, _ := time.ParseInLocation("2006-01-02", d.Day, time.Local)
	if _, err := tx.ExecContext(ctx, `DELETE FROM host_daily WHERE host_id=? AND day<?`, d.HostID, Day(cut.AddDate(0, 0, -HistoryDays))); err != nil {
		return "", err
	}
	return prev, tx.Commit()
}

func upsertDay(ctx context.Context, tx *sql.Tx, d HostDay) error {
	_, err := tx.ExecContext(ctx, `INSERT INTO host_daily(host_id,day,scan_id,score,band,os_fixable,os_open,ctr_fixable,ctr_open,kev,updates,security,reboot,failed,os_score,ctr_score,fix_score,fix_kev)
		VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)
		ON CONFLICT(host_id,day) DO UPDATE SET scan_id=excluded.scan_id,score=excluded.score,band=excluded.band,os_fixable=excluded.os_fixable,
		os_open=excluded.os_open,ctr_fixable=excluded.ctr_fixable,ctr_open=excluded.ctr_open,kev=excluded.kev,updates=excluded.updates,
		security=excluded.security,reboot=excluded.reboot,failed=excluded.failed,os_score=excluded.os_score,ctr_score=excluded.ctr_score,
		fix_score=excluded.fix_score,fix_kev=excluded.fix_kev`,
		d.HostID, d.Day, d.ScanID, d.Score, d.Band, d.OSFixable, d.OSOpen, d.CtrFixable, d.CtrOpen, d.KEV, d.Updates, d.Security,
		min(d.Reboot, 1), d.Failed, d.OSScore, d.CtrScore, d.FixScore, d.FixKEV)
	return err
}

// History sums the daily rows of hostIDs over the days from..to (inclusive,
// YYYY-MM-DD). A host not scanned on a day carries its latest earlier row
// forward, so a missed scan does not look like an improvement. Days before
// any of the hosts has a row are left out. Band is left for the caller.
func (s *Store) History(ctx context.Context, hostIDs []string, from, to string) ([]HostDay, error) {
	if len(hostIDs) == 0 || from > to {
		return nil, nil
	}
	in := "?" + strings.Repeat(",?", len(hostIDs)-1)
	args := make([]any, 0, len(hostIDs)+2)
	for _, id := range hostIDs {
		args = append(args, id)
	}
	// each host's rows in range, plus its latest row before it to carry in
	q := `SELECT ` + dayCols + ` FROM host_daily d WHERE host_id IN (` + in + `) AND day<=? AND
		(day>=? OR day=(SELECT MAX(day) FROM host_daily p WHERE p.host_id=d.host_id AND p.day<?)) ORDER BY host_id, day`
	args = append(args, to, from, from)
	rows, err := s.db.QueryContext(ctx, q, args...)
	if err != nil {
		return nil, err
	}
	byHost := map[string][]HostDay{}
	for rows.Next() {
		d, err := scanDay(rows)
		if err != nil {
			rows.Close()
			return nil, err
		}
		byHost[d.HostID] = append(byHost[d.HostID], d)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return nil, err
	}

	start, err := time.ParseInLocation("2006-01-02", from, time.Local)
	if err != nil {
		return nil, err
	}
	var out []HostDay
	next := map[string]int{} // per host: index of its next row
	cur := map[string]*HostDay{}
	for t := start; Day(t) <= to; t = t.AddDate(0, 0, 1) {
		day := Day(t)
		sum := HostDay{Day: day}
		for id, ds := range byHost {
			for next[id] < len(ds) && ds[next[id]].Day <= day {
				cur[id] = &ds[next[id]]
				next[id]++
			}
			d := cur[id]
			if d == nil {
				continue
			}
			sum.Hosts++
			sum.Score += d.Score
			sum.OSScore += d.OSScore
			sum.CtrScore += d.CtrScore
			if d.FixScore < 0 || sum.FixScore < 0 {
				sum.FixScore = -1 // a host not yet recorded by this version
			} else {
				sum.FixScore += d.FixScore
			}
			sum.FixKEV += d.FixKEV
			sum.OSFixable += d.OSFixable
			sum.OSOpen += d.OSOpen
			sum.CtrFixable += d.CtrFixable
			sum.CtrOpen += d.CtrOpen
			sum.KEV += d.KEV
			sum.Updates += d.Updates
			sum.Security += d.Security
			sum.Reboot += d.Reboot
			sum.Failed += d.Failed
			if len(hostIDs) == 1 {
				sum.HostID, sum.ScanID, sum.Band = d.HostID, d.ScanID, d.Band
			}
		}
		if sum.Hosts > 0 {
			out = append(out, sum)
		}
	}
	return out, nil
}

// HostDays returns one host's stored rows from day from on, oldest first:
// what was recorded, without carrying rows forward.
func (s *Store) HostDays(ctx context.Context, hostID, from string) ([]HostDay, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT `+dayCols+` FROM host_daily WHERE host_id=? AND day>=? ORDER BY day`, hostID, from)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []HostDay
	for rows.Next() {
		d, err := scanDay(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, d)
	}
	return out, rows.Err()
}

const dayCols = `host_id,day,scan_id,score,band,os_fixable,os_open,ctr_fixable,ctr_open,kev,updates,security,reboot,failed,os_score,ctr_score,fix_score,fix_kev`

func scanDay(r interface{ Scan(...any) error }) (HostDay, error) {
	var d HostDay
	err := r.Scan(&d.HostID, &d.Day, &d.ScanID, &d.Score, &d.Band, &d.OSFixable, &d.OSOpen, &d.CtrFixable, &d.CtrOpen,
		&d.KEV, &d.Updates, &d.Security, &d.Reboot, &d.Failed, &d.OSScore, &d.CtrScore, &d.FixScore, &d.FixKEV)
	return d, err
}

// storedExposure is the part of a scan's exposure JSON (risk.Exposure) that
// the history keeps; store does not import risk.
type storedExposure struct {
	Expected   float64 `json:"expected"`
	Band       string  `json:"band"`
	OS         counts  `json:"os"`
	Containers counts  `json:"containers"`
	Software   counts  `json:"software"`
}

type counts struct {
	Fixable  int     `json:"fixable"`
	Awaiting int     `json:"awaiting"`
	Unfixed  int     `json:"unfixed"`
	KEV      int     `json:"kev"`
	Expected float64 `json:"expected"`
	FixExp   float64 `json:"fix_exp"`
	FixKEV   int     `json:"fix_kev"`
}

// ScanDay builds a host's history row for day from a stored scan: its
// exposure, pending updates and health.
func (s *Store) ScanDay(ctx context.Context, scanID int64, day string) (HostDay, error) {
	sc, err := s.Scan(ctx, scanID)
	if err != nil {
		return HostDay{}, err
	}
	ups, err := s.Updates(ctx, scanID)
	if err != nil {
		return HostDay{}, err
	}
	return scanDayRow(sc, ups, day), nil
}

func scanDayRow(sc *Scan, ups []Update, day string) HostDay {
	var e storedExposure
	_ = json.Unmarshal([]byte(sc.Exposure), &e)
	d := HostDay{
		HostID: sc.HostID, Day: day, ScanID: sc.ID, Score: sc.ExposureValue, Band: sc.ExposureBand,
		OSScore: e.OS.Expected, CtrScore: e.Containers.Expected,
		OSFixable: e.OS.Fixable, OSOpen: e.OS.Unfixed + e.OS.Awaiting,
		CtrFixable: e.Containers.Fixable, CtrOpen: e.Containers.Unfixed + e.Containers.Awaiting,
		KEV:      e.OS.KEV + e.Containers.KEV + e.Software.KEV,
		FixScore: e.OS.FixExp + e.Containers.FixExp + e.Software.FixExp,
		FixKEV:   e.OS.FixKEV + e.Containers.FixKEV + e.Software.FixKEV, Updates: len(ups), Failed: len(sc.FailedServices),
	}
	if d.Band == "" {
		d.Band = "none"
	}
	if sc.RebootRequired {
		d.Reboot = 1
	}
	for _, u := range ups {
		if u.Action != "remove" && u.IsSecurity() {
			d.Security++
		}
	}
	return d
}

// backfillHostDaily fills an empty history from the scans that still exist:
// one row per host per day, the day's last successful scan winning.
func (s *Store) backfillHostDaily(ctx context.Context) error {
	// the first start of a version that evaluates every installed package
	// marks the day, for the banner and the chart marker; a new install
	// has nothing to explain
	if s.Setting(ctx, SettingScoringChanged) == "" {
		var scans int
		if err := s.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM scans`).Scan(&scans); err != nil {
			return err
		}
		v := "none"
		if scans > 0 {
			v = Day(time.Now())
		}
		if err := s.SetSetting(ctx, SettingScoringChanged, v); err != nil {
			return err
		}
	}
	var n int
	if err := s.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM host_daily`).Scan(&n); err != nil || n > 0 {
		return err
	}
	rows, err := s.db.QueryContext(ctx, `SELECT id, finished_at FROM scans WHERE status IN ('ok','unsupported') AND finished_at>0 ORDER BY id`)
	if err != nil {
		return err
	}
	type ref struct {
		id  int64
		day string
	}
	var refs []ref
	for rows.Next() {
		var r ref
		var fin int64
		if err := rows.Scan(&r.id, &fin); err != nil {
			rows.Close()
			return err
		}
		r.day = Day(time.Unix(fin, 0))
		refs = append(refs, r)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return err
	}
	last := map[[2]string]HostDay{} // host, day -> the day's last scan
	for _, r := range refs {
		d, err := s.ScanDay(ctx, r.id, r.day)
		if err != nil {
			continue
		}
		last[[2]string{d.HostID, d.Day}] = d
	}
	if len(last) == 0 {
		return nil
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	for _, d := range last {
		if err := upsertDay(ctx, tx, d); err != nil {
			return err
		}
	}
	return tx.Commit()
}

// ---- OSV query cache ----

// OSVKey is a package version as OSV is asked about it.
type OSVKey struct{ Name, Version string }

// OSVCached returns the cached vuln IDs of keys in ecosystem eco that were
// fetched within maxAge; keys missing from the result need a query.
func (s *Store) OSVCached(ctx context.Context, eco string, keys []OSVKey, maxAge time.Duration) (map[OSVKey][]string, error) {
	want := make(map[OSVKey]bool, len(keys))
	for _, k := range keys {
		want[k] = true
	}
	rows, err := s.db.QueryContext(ctx, `SELECT name,version,ids FROM osv_cache WHERE ecosystem=? AND fetched_at>=?`,
		eco, time.Now().Add(-maxAge).Unix())
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[OSVKey][]string{}
	for rows.Next() {
		var k OSVKey
		var ids string
		if err := rows.Scan(&k.Name, &k.Version, &ids); err != nil {
			return nil, err
		}
		if !want[k] {
			continue
		}
		var l []string
		_ = json.Unmarshal([]byte(ids), &l)
		out[k] = nonNil(l)
	}
	return out, rows.Err()
}

// PutOSVCache stores query results (an empty list is a result too) and
// deletes rows too old to use.
func (s *Store) PutOSVCache(ctx context.Context, eco string, res map[OSVKey][]string) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	t := now()
	keys := make([]OSVKey, 0, len(res))
	for k := range res {
		keys = append(keys, k)
	}
	sort.Slice(keys, func(a, b int) bool {
		return keys[a].Name < keys[b].Name || keys[a].Name == keys[b].Name && keys[a].Version < keys[b].Version
	})
	for _, k := range keys {
		if _, err := tx.ExecContext(ctx, `INSERT OR REPLACE INTO osv_cache(ecosystem,name,version,ids,fetched_at) VALUES(?,?,?,?,?)`,
			eco, k.Name, k.Version, mustJSON(nonNil(res[k])), t); err != nil {
			return err
		}
	}
	if _, err := tx.ExecContext(ctx, `DELETE FROM osv_cache WHERE fetched_at<?`, t-int64(osvCacheKeep/time.Second)); err != nil {
		return err
	}
	return tx.Commit()
}

// SecPending is a host's pending security updates at its latest daily row:
// how many, and Since, the first day of the unbroken run of days on which it
// had any ("" when Count is 0).
type SecPending struct {
	Count int
	Since string
}

// SecurityPending returns the pending security updates of hostIDs that have
// history.
func (s *Store) SecurityPending(ctx context.Context, hostIDs []string) (map[string]SecPending, error) {
	out := map[string]SecPending{}
	if len(hostIDs) == 0 {
		return out, nil
	}
	in := "?" + strings.Repeat(",?", len(hostIDs)-1)
	args := make([]any, len(hostIDs))
	for i, id := range hostIDs {
		args[i] = id
	}
	rows, err := s.db.QueryContext(ctx, `SELECT host_id,day,security FROM host_daily WHERE host_id IN (`+in+`) ORDER BY host_id, day DESC`, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	done := map[string]bool{} // the host's run has ended
	for rows.Next() {
		var id, day string
		var n int
		if err := rows.Scan(&id, &day, &n); err != nil {
			return nil, err
		}
		p, seen := out[id]
		switch {
		case !seen:
			p.Count = n
			if n > 0 {
				p.Since = day
			}
			done[id] = n == 0
		case done[id]:
		case n > 0:
			p.Since = day
		default:
			done[id] = true
		}
		out[id] = p
	}
	return out, rows.Err()
}
