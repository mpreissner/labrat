// Package store persists labrat state in SQLite.
package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	_ "modernc.org/sqlite"
)

var ErrNotFound = errors.New("not found")

type Store struct{ db *sql.DB }

const schema = `
CREATE TABLE IF NOT EXISTS settings (key TEXT PRIMARY KEY, value TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS sessions (token_hash TEXT PRIMARY KEY, expires INTEGER NOT NULL);
CREATE TABLE IF NOT EXISTS known_hosts (addr TEXT PRIMARY KEY, key TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS hosts (
  id TEXT PRIMARY KEY,           -- qemu/101, lxc/200, node/pve1
  kind TEXT NOT NULL,            -- qemu | lxc | node
  node TEXT NOT NULL,
  vmid INTEGER NOT NULL DEFAULT 0,
  name TEXT NOT NULL,
  status TEXT NOT NULL DEFAULT '',
  tags TEXT NOT NULL DEFAULT '',
  platform TEXT NOT NULL DEFAULT '',
  os_name TEXT NOT NULL DEFAULT '',
  excluded INTEGER NOT NULL DEFAULT 0,   -- user marked out of scope
  present INTEGER NOT NULL DEFAULT 1,    -- still in PVE inventory
  last_scan_id INTEGER,
  updated_at INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS scans (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  host_id TEXT NOT NULL REFERENCES hosts(id) ON DELETE CASCADE,
  started_at INTEGER NOT NULL,
  finished_at INTEGER NOT NULL DEFAULT 0,
  status TEXT NOT NULL,          -- running | ok | error | unsupported
  error TEXT NOT NULL DEFAULT '',
  warnings TEXT NOT NULL DEFAULT '[]',
  platform TEXT NOT NULL DEFAULT '',
  os_name TEXT NOT NULL DEFAULT '',
  ecosystem TEXT NOT NULL DEFAULT '',
  package_count INTEGER NOT NULL DEFAULT 0,
  reboot_required INTEGER NOT NULL DEFAULT 0,
  failed_services TEXT NOT NULL DEFAULT '[]',
  in_use TEXT NOT NULL DEFAULT '[]',
  risk_score INTEGER NOT NULL DEFAULT 0,
  risk_band TEXT NOT NULL DEFAULT '',
  vuln_fixable INTEGER NOT NULL DEFAULT 0,
  vuln_open INTEGER NOT NULL DEFAULT 0,
  vuln_kev INTEGER NOT NULL DEFAULT 0,
  max_cvss REAL NOT NULL DEFAULT 0,
  llm_review TEXT NOT NULL DEFAULT ''
);
CREATE INDEX IF NOT EXISTS scans_host ON scans(host_id, id);
CREATE TABLE IF NOT EXISTS updates (
  scan_id INTEGER NOT NULL REFERENCES scans(id) ON DELETE CASCADE,
  name TEXT NOT NULL,
  source TEXT NOT NULL DEFAULT '',
  arch TEXT NOT NULL DEFAULT '',
  installed TEXT NOT NULL DEFAULT '',
  candidate TEXT NOT NULL DEFAULT '',
  action TEXT NOT NULL DEFAULT 'upgrade',  -- upgrade | install | remove
  title TEXT NOT NULL DEFAULT '',
  kb TEXT NOT NULL DEFAULT '',
  category TEXT NOT NULL DEFAULT '',
  advisory TEXT NOT NULL DEFAULT '',
  severity TEXT NOT NULL DEFAULT '',
  jump TEXT NOT NULL DEFAULT '',
  critical INTEGER NOT NULL DEFAULT 0,
  in_use INTEGER NOT NULL DEFAULT 0,
  reboot INTEGER NOT NULL DEFAULT 0,
  risk_score INTEGER NOT NULL DEFAULT 0,
  risk_reasons TEXT NOT NULL DEFAULT '[]'
);
CREATE INDEX IF NOT EXISTS updates_scan ON updates(scan_id);
CREATE TABLE IF NOT EXISTS update_vulns (
  scan_id INTEGER NOT NULL REFERENCES scans(id) ON DELETE CASCADE,
  package TEXT NOT NULL,
  vuln_id TEXT NOT NULL,
  status TEXT NOT NULL,          -- fixed | open | unoffered
  PRIMARY KEY (scan_id, package, vuln_id)
);
CREATE TABLE IF NOT EXISTS vulns (
  id TEXT PRIMARY KEY,
  cves TEXT NOT NULL DEFAULT '[]',
  summary TEXT NOT NULL DEFAULT '',
  cvss_vector TEXT NOT NULL DEFAULT '',
  cvss_score REAL NOT NULL DEFAULT 0,
  severity TEXT NOT NULL DEFAULT '',
  url TEXT NOT NULL DEFAULT '',
  fetched_at INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS kev (cve TEXT PRIMARY KEY, name TEXT NOT NULL, date_added TEXT NOT NULL, ransomware TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS epss (cve TEXT PRIMARY KEY, score REAL NOT NULL, percentile REAL NOT NULL, fetched_at INTEGER NOT NULL);
CREATE TABLE IF NOT EXISTS jobs (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  host_id TEXT NOT NULL REFERENCES hosts(id) ON DELETE CASCADE,
  kind TEXT NOT NULL,            -- scan | apply | rollback | review
  status TEXT NOT NULL,          -- queued | running | ok | degraded | failed
  snapshot TEXT NOT NULL DEFAULT '',
  options TEXT NOT NULL DEFAULT '{}',
  error TEXT NOT NULL DEFAULT '',
  created_at INTEGER NOT NULL,
  started_at INTEGER NOT NULL DEFAULT 0,
  finished_at INTEGER NOT NULL DEFAULT 0
);
CREATE INDEX IF NOT EXISTS jobs_host ON jobs(host_id, id);
CREATE TABLE IF NOT EXISTS job_logs (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  job_id INTEGER NOT NULL REFERENCES jobs(id) ON DELETE CASCADE,
  ts INTEGER NOT NULL,
  line TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS job_logs_job ON job_logs(job_id, id);
`

// Open opens (and migrates) the database at path.
func Open(path string) (*Store, error) {
	dsn := "file:" + path + "?_pragma=busy_timeout(10000)&_pragma=journal_mode(WAL)&_pragma=foreign_keys(1)&_pragma=synchronous(NORMAL)"
	db, err := sql.Open("sqlite", dsn)
	if err != nil {
		return nil, err
	}
	// One connection serialises writers and avoids SQLITE_BUSY entirely; the
	// workload is tiny. Never nest queries while holding rows open.
	db.SetMaxOpenConns(1)
	if _, err := db.Exec(schema + containerSchema + evalSchema + historySchema); err != nil {
		db.Close()
		return nil, fmt.Errorf("migrate: %w", err)
	}
	for _, c := range addedColumns {
		if err := addColumn(db, c.table, c.column, c.decl); err != nil {
			db.Close()
			return nil, fmt.Errorf("migrate %s.%s: %w", c.table, c.column, err)
		}
	}
	s := &Store{db: db}
	if err := s.backfillHostDaily(context.Background()); err != nil {
		db.Close()
		return nil, fmt.Errorf("migrate host_daily: %w", err)
	}
	return s, nil
}

// addedColumns are columns added to tables after their first release. The
// CREATE TABLE statements leave them out; Open adds any that are missing.
var addedColumns = []struct{ table, column, decl string }{
	{"scans", "exposure_score", "INTEGER NOT NULL DEFAULT 0"}, // unused since exposure_value
	{"scans", "exposure_value", "REAL NOT NULL DEFAULT 0"},
	{"scans", "exposure_band", "TEXT NOT NULL DEFAULT ''"},
	{"scans", "exposure", "TEXT NOT NULL DEFAULT '{}'"},
	{"scans", "privileged", "INTEGER NOT NULL DEFAULT 0"},      // privileged LXC (uid map is the identity)
	{"containers", "escape_flags", "TEXT NOT NULL DEFAULT ''"}, // comma-separated escape-prone settings
	{"containers", "update_class", "TEXT NOT NULL DEFAULT ''"}, // off-the-shelf | pinned | custom | unknown
	{"containers", "class_reason", "TEXT NOT NULL DEFAULT ''"},
	{"containers", "compose_dir", "TEXT NOT NULL DEFAULT ''"},
	{"containers", "compose_files", "TEXT NOT NULL DEFAULT '[]'"}, // JSON list
	{"containers", "compose_missing", "INTEGER NOT NULL DEFAULT 0"},
	{"containers", "opt_out", "INTEGER NOT NULL DEFAULT 0"},    // labrat.update=false
	{"containers", "base_moved", "INTEGER NOT NULL DEFAULT 0"}, // OCI base image updated upstream
	{"container_images", "created", "TEXT NOT NULL DEFAULT ''"},
	{"container_images", "base_name", "TEXT NOT NULL DEFAULT ''"},
	{"container_images", "base_digest", "TEXT NOT NULL DEFAULT ''"},
	{"container_images", "source", "TEXT NOT NULL DEFAULT ''"}, // org.opencontainers.image.source
	{"containers", "tag_patch", "TEXT NOT NULL DEFAULT ''"},    // newest tag on the same release line
	{"containers", "tag_next", "TEXT NOT NULL DEFAULT ''"},     // newest tag on the next release line
	{"containers", "tag_major", "TEXT NOT NULL DEFAULT ''"},    // newest tag on a later major line
	{"containers", "tag_source", "TEXT NOT NULL DEFAULT ''"},   // literal | env | default | manual
	{"containers", "tag_file", "TEXT NOT NULL DEFAULT ''"},
	{"containers", "tag_var", "TEXT NOT NULL DEFAULT ''"},
	{"containers", "tag_key", "TEXT NOT NULL DEFAULT ''"}, // services with one key move together
	{"containers", "tag_note", "TEXT NOT NULL DEFAULT ''"},
	{"update_vulns", "version", "TEXT NOT NULL DEFAULT ''"},     // installed version of the package
	{"update_vulns", "fix", "TEXT NOT NULL DEFAULT ''"},         // version that fixes it, when known
	{"vulns", "fixes", "TEXT NOT NULL DEFAULT ''"},              // JSON {"eco/name": fixed version}; '' = not yet read
	{"containers", "runtime", "TEXT NOT NULL DEFAULT 'docker'"}, // docker | podman
	{"containers", "systemd_unit", "TEXT NOT NULL DEFAULT ''"},  // PODMAN_SYSTEMD_UNIT (quadlet)
	{"containers", "auto_update", "TEXT NOT NULL DEFAULT ''"},   // io.containers.autoupdate
	{"containers", "owner", "TEXT NOT NULL DEFAULT ''"},         // orchestrator labels: home-assistant, swarm, …
	{"container_images", "runtime", "TEXT NOT NULL DEFAULT 'docker'"},
	{"container_images", "title", "TEXT NOT NULL DEFAULT ''"}, // org.opencontainers.image.title
	{"host_daily", "fix_score", "REAL NOT NULL DEFAULT -1"},   // the fixable-now part of score; -1: recorded before it was
	{"host_daily", "fix_kev", "INTEGER NOT NULL DEFAULT 0"},   // KEV findings fixable now
}

// addColumn adds a column to a table unless it is already there.
func addColumn(db *sql.DB, table, column, decl string) error {
	var n int
	if err := db.QueryRow(`SELECT COUNT(*) FROM pragma_table_info(?) WHERE name=?`, table, column).Scan(&n); err != nil {
		return err
	}
	if n > 0 {
		return nil
	}
	_, err := db.Exec(`ALTER TABLE ` + table + ` ADD COLUMN ` + column + ` ` + decl)
	return err
}

func (s *Store) Close() error { return s.db.Close() }

func now() int64 { return time.Now().Unix() }

func mustJSON(v any) string {
	b, err := json.Marshal(v)
	if err != nil {
		return "null"
	}
	return string(b)
}

func b2i(b bool) int {
	if b {
		return 1
	}
	return 0
}

// ---- settings ----

func (s *Store) Setting(ctx context.Context, key string) string {
	var v string
	_ = s.db.QueryRowContext(ctx, `SELECT value FROM settings WHERE key=?`, key).Scan(&v)
	return v
}

func (s *Store) SetSetting(ctx context.Context, key, value string) error {
	_, err := s.db.ExecContext(ctx, `INSERT INTO settings(key,value) VALUES(?,?) ON CONFLICT(key) DO UPDATE SET value=excluded.value`, key, value)
	return err
}

// ---- sessions ----

func (s *Store) CreateSession(ctx context.Context, tokenHash string, ttl time.Duration) error {
	_, err := s.db.ExecContext(ctx, `INSERT INTO sessions(token_hash,expires) VALUES(?,?)`, tokenHash, time.Now().Add(ttl).Unix())
	return err
}

func (s *Store) SessionValid(ctx context.Context, tokenHash string) bool {
	var exp int64
	if err := s.db.QueryRowContext(ctx, `SELECT expires FROM sessions WHERE token_hash=?`, tokenHash).Scan(&exp); err != nil {
		return false
	}
	return exp > now()
}

func (s *Store) DeleteSession(ctx context.Context, tokenHash string) error {
	_, err := s.db.ExecContext(ctx, `DELETE FROM sessions WHERE token_hash=?`, tokenHash)
	return err
}

func (s *Store) DeleteAllSessions(ctx context.Context) error {
	_, err := s.db.ExecContext(ctx, `DELETE FROM sessions`)
	return err
}

func (s *Store) PurgeSessions(ctx context.Context) error {
	_, err := s.db.ExecContext(ctx, `DELETE FROM sessions WHERE expires < ?`, now())
	return err
}

// ---- known hosts (TOFU) ----

func (s *Store) KnownHost(ctx context.Context, addr string) (string, bool) {
	var k string
	err := s.db.QueryRowContext(ctx, `SELECT key FROM known_hosts WHERE addr=?`, addr).Scan(&k)
	return k, err == nil
}

func (s *Store) AddKnownHost(ctx context.Context, addr, key string) error {
	_, err := s.db.ExecContext(ctx, `INSERT OR IGNORE INTO known_hosts(addr,key) VALUES(?,?)`, addr, key)
	return err
}

func (s *Store) ForgetKnownHost(ctx context.Context, addr string) error {
	_, err := s.db.ExecContext(ctx, `DELETE FROM known_hosts WHERE addr=?`, addr)
	return err
}

// ---- hosts ----

type Host struct {
	ID         string `json:"id"`
	Kind       string `json:"kind"`
	Node       string `json:"node"`
	VMID       int    `json:"vmid"`
	Name       string `json:"name"`
	Status     string `json:"status"`
	Tags       string `json:"tags"`
	Platform   string `json:"platform"`
	OSName     string `json:"os_name"`
	Excluded   bool   `json:"excluded"`
	Present    bool   `json:"present"`
	LastScanID int64  `json:"last_scan_id"`
	UpdatedAt  int64  `json:"updated_at"`
	// joined from last scan
	Scan *Scan `json:"last_scan,omitempty"`
}

// IgnoredByTag reports whether the host carries the labrat-ignore PVE tag.
func (h *Host) IgnoredByTag() bool {
	for _, t := range splitTags(h.Tags) {
		if t == "labrat-ignore" {
			return true
		}
	}
	return false
}

// InScope reports whether labrat should scan / patch this host.
func (h *Host) InScope() bool { return h.Present && !h.Excluded && !h.IgnoredByTag() }

func splitTags(s string) []string {
	var out []string
	cur := ""
	for _, r := range s {
		if r == ';' || r == ',' || r == ' ' {
			if cur != "" {
				out = append(out, cur)
			}
			cur = ""
			continue
		}
		cur += string(r)
	}
	if cur != "" {
		out = append(out, cur)
	}
	return out
}

// TagList splits the PVE tag string.
func (h *Host) TagList() []string { return splitTags(h.Tags) }

// SyncHosts upserts the inventory seen in PVE and marks the rest absent.
func (s *Store) SyncHosts(ctx context.Context, hosts []Host) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if _, err := tx.ExecContext(ctx, `UPDATE hosts SET present=0`); err != nil {
		return err
	}
	for _, h := range hosts {
		_, err := tx.ExecContext(ctx, `INSERT INTO hosts(id,kind,node,vmid,name,status,tags,present,updated_at)
			VALUES(?,?,?,?,?,?,?,1,?)
			ON CONFLICT(id) DO UPDATE SET kind=excluded.kind,node=excluded.node,vmid=excluded.vmid,name=excluded.name,
			status=excluded.status,tags=excluded.tags,present=1,updated_at=excluded.updated_at`,
			h.ID, h.Kind, h.Node, h.VMID, h.Name, h.Status, h.Tags, now())
		if err != nil {
			return err
		}
	}
	return tx.Commit()
}

const hostCols = `h.id,h.kind,h.node,h.vmid,h.name,h.status,h.tags,h.platform,h.os_name,h.excluded,h.present,COALESCE(h.last_scan_id,0),h.updated_at`

func scanHost(r interface{ Scan(...any) error }) (*Host, error) {
	var h Host
	err := r.Scan(&h.ID, &h.Kind, &h.Node, &h.VMID, &h.Name, &h.Status, &h.Tags, &h.Platform, &h.OSName, &h.Excluded, &h.Present, &h.LastScanID, &h.UpdatedAt)
	return &h, err
}

func (s *Store) Hosts(ctx context.Context) ([]*Host, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT `+hostCols+` FROM hosts h ORDER BY h.present DESC, CASE h.kind WHEN 'node' THEN 0 ELSE 1 END, h.name`)
	if err != nil {
		return nil, err
	}
	var out []*Host
	for rows.Next() {
		h, err := scanHost(rows)
		if err != nil {
			rows.Close()
			return nil, err
		}
		out = append(out, h)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return nil, err
	}
	for _, h := range out {
		if h.LastScanID > 0 {
			if sc, err := s.Scan(ctx, h.LastScanID); err == nil {
				h.Scan = sc
			}
		}
	}
	return out, nil
}

func (s *Store) Host(ctx context.Context, id string) (*Host, error) {
	h, err := scanHost(s.db.QueryRowContext(ctx, `SELECT `+hostCols+` FROM hosts h WHERE h.id=?`, id))
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	if h.LastScanID > 0 {
		if sc, err := s.Scan(ctx, h.LastScanID); err == nil {
			h.Scan = sc
		}
	}
	return h, nil
}

func (s *Store) SetHostExcluded(ctx context.Context, id string, excluded bool) error {
	_, err := s.db.ExecContext(ctx, `UPDATE hosts SET excluded=? WHERE id=?`, b2i(excluded), id)
	return err
}

func (s *Store) SetHostPlatform(ctx context.Context, id, platform, osName string) error {
	_, err := s.db.ExecContext(ctx, `UPDATE hosts SET platform=?, os_name=? WHERE id=?`, platform, osName, id)
	return err
}

func (s *Store) DeleteHost(ctx context.Context, id string) error {
	_, err := s.db.ExecContext(ctx, `DELETE FROM hosts WHERE id=?`, id)
	return err
}

// ---- scans ----

type Scan struct {
	ID             int64    `json:"id"`
	HostID         string   `json:"host_id"`
	StartedAt      int64    `json:"started_at"`
	FinishedAt     int64    `json:"finished_at"`
	Status         string   `json:"status"`
	Error          string   `json:"error,omitempty"`
	Warnings       []string `json:"warnings,omitempty"`
	Platform       string   `json:"platform"`
	OSName         string   `json:"os_name"`
	Ecosystem      string   `json:"ecosystem,omitempty"`
	PackageCount   int      `json:"package_count"`
	RebootRequired bool     `json:"reboot_required"`
	FailedServices []string `json:"failed_services"`
	InUse          []string `json:"-"`
	RiskScore      int      `json:"risk_score"`
	RiskBand       string   `json:"risk_band"`
	VulnFixable    int      `json:"vuln_fixable"`
	VulnOpen       int      `json:"vuln_open"`
	VulnKEV        int      `json:"vuln_kev"`
	MaxCVSS        float64  `json:"max_cvss"`
	LLMReview      string   `json:"llm_review,omitempty"` // JSON
	UpdateCount    int      `json:"update_count"`
	// Exposure is the security measure (risk.HostExposure); the Risk fields
	// above are update risk. ExposureValue is expected exploitable
	// vulnerabilities; Exposure is the JSON of risk.Exposure.
	ExposureValue float64 `json:"exposure_value"`
	ExposureBand  string  `json:"exposure_band"`
	Exposure      string  `json:"-"`
	Privileged    bool    `json:"privileged,omitempty"` // a privileged LXC
}

func (s *Store) StartScan(ctx context.Context, hostID string) (int64, error) {
	res, err := s.db.ExecContext(ctx, `INSERT INTO scans(host_id,started_at,status) VALUES(?,?,'running')`, hostID, now())
	if err != nil {
		return 0, err
	}
	return res.LastInsertId()
}

// ScanResult is everything a finished scan writes.
type ScanResult struct {
	Scan
	Updates []Update
	Vulns   []UpdateVuln
}

type Update struct {
	Name        string   `json:"name"`
	Source      string   `json:"source,omitempty"`
	Arch        string   `json:"arch,omitempty"`
	Installed   string   `json:"installed,omitempty"`
	Candidate   string   `json:"candidate,omitempty"`
	Action      string   `json:"action"`
	Title       string   `json:"title,omitempty"`
	KB          string   `json:"kb,omitempty"`
	Category    string   `json:"category,omitempty"`
	Advisory    string   `json:"advisory,omitempty"`
	Severity    string   `json:"severity,omitempty"`
	Jump        string   `json:"jump"`
	Critical    bool     `json:"critical"`
	InUse       bool     `json:"in_use"`
	Reboot      bool     `json:"reboot"`
	RiskScore   int      `json:"risk_score"`
	RiskReasons []string `json:"risk_reasons"`
	// filled on read
	Fixed []string `json:"fixed_vulns,omitempty"`
	Open  []string `json:"open_vulns,omitempty"`
}

// UpdateVuln links a package to a vulnerability found in it. Status is
// "fixed" (a pending update fixes it), "open" (no fix known) or "unoffered"
// (a fixed version exists, but no update to it is offered to this host).
type UpdateVuln struct {
	Package string
	VulnID  string
	Status  string
	Version string // installed
	Fix     string // the fixing version, when known
}

// Vuln link statuses.
const (
	VulnFixed     = "fixed"
	VulnOpen      = "open"
	VulnUnoffered = "unoffered"
)

// FinishScan stores scan results and points the host at this scan.
func (s *Store) FinishScan(ctx context.Context, r *ScanResult) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	sc := r.Scan
	_, err = tx.ExecContext(ctx, `UPDATE scans SET finished_at=?,status=?,error=?,warnings=?,platform=?,os_name=?,ecosystem=?,package_count=?,
		reboot_required=?,failed_services=?,in_use=?,risk_score=?,risk_band=?,vuln_fixable=?,vuln_open=?,vuln_kev=?,max_cvss=?,privileged=? WHERE id=?`,
		now(), sc.Status, sc.Error, mustJSON(nonNil(sc.Warnings)), sc.Platform, sc.OSName, sc.Ecosystem, sc.PackageCount,
		b2i(sc.RebootRequired), mustJSON(nonNil(sc.FailedServices)), mustJSON(nonNil(sc.InUse)), sc.RiskScore, sc.RiskBand,
		sc.VulnFixable, sc.VulnOpen, sc.VulnKEV, sc.MaxCVSS, b2i(sc.Privileged), sc.ID)
	if err != nil {
		return err
	}
	for _, u := range r.Updates {
		_, err = tx.ExecContext(ctx, `INSERT INTO updates(scan_id,name,source,arch,installed,candidate,action,title,kb,category,advisory,severity,jump,critical,in_use,reboot,risk_score,risk_reasons)
			VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)`,
			sc.ID, u.Name, u.Source, u.Arch, u.Installed, u.Candidate, u.Action, u.Title, u.KB, u.Category, u.Advisory, u.Severity,
			u.Jump, b2i(u.Critical), b2i(u.InUse), b2i(u.Reboot), u.RiskScore, mustJSON(nonNil(u.RiskReasons)))
		if err != nil {
			return err
		}
	}
	for _, v := range r.Vulns {
		if _, err = tx.ExecContext(ctx, `INSERT OR IGNORE INTO update_vulns(scan_id,package,vuln_id,status,version,fix) VALUES(?,?,?,?,?,?)`, sc.ID, v.Package, v.VulnID, v.Status, v.Version, v.Fix); err != nil {
			return err
		}
	}
	if sc.Status == "ok" || sc.Status == "unsupported" {
		if _, err = tx.ExecContext(ctx, `UPDATE hosts SET last_scan_id=?, platform=?, os_name=? WHERE id=?`, sc.ID, sc.Platform, sc.OSName, sc.HostID); err != nil {
			return err
		}
	}
	// keep the last 10 scans per host
	if _, err = tx.ExecContext(ctx, `DELETE FROM scans WHERE host_id=? AND id NOT IN (SELECT id FROM scans WHERE host_id=? ORDER BY id DESC LIMIT 10)`, sc.HostID, sc.HostID); err != nil {
		return err
	}
	return tx.Commit()
}

// SetScanExposure stores a scan's exposure.
func (s *Store) SetScanExposure(ctx context.Context, scanID int64, value float64, band, exposure string) error {
	_, err := s.db.ExecContext(ctx, `UPDATE scans SET exposure_value=?,exposure_band=?,exposure=? WHERE id=?`, value, band, exposure, scanID)
	return err
}

// ScansUsingImages returns the current scan of every present host that has
// a container on one of the images.
func (s *Store) ScansUsingImages(ctx context.Context, imageIDs []string) ([]int64, error) {
	if len(imageIDs) == 0 {
		return nil, nil
	}
	q := `SELECT DISTINCT h.last_scan_id FROM hosts h JOIN containers c ON c.scan_id=h.last_scan_id
		WHERE h.present=1 AND c.image_id IN (?` + strings.Repeat(",?", len(imageIDs)-1) + `)`
	args := make([]any, len(imageIDs))
	for i, id := range imageIDs {
		args[i] = id
	}
	rows, err := s.db.QueryContext(ctx, q, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []int64
	for rows.Next() {
		var id int64
		if err := rows.Scan(&id); err != nil {
			return nil, err
		}
		out = append(out, id)
	}
	return out, rows.Err()
}

// FailScan records a scan error without touching the host's last good scan.
func (s *Store) FailScan(ctx context.Context, id int64, msg string) error {
	_, err := s.db.ExecContext(ctx, `UPDATE scans SET finished_at=?, status='error', error=? WHERE id=?`, now(), msg, id)
	return err
}

func nonNil[T any](v []T) []T {
	if v == nil {
		return []T{}
	}
	return v
}

func (s *Store) Scan(ctx context.Context, id int64) (*Scan, error) {
	var sc Scan
	var warnings, failed, inUse string
	err := s.db.QueryRowContext(ctx, `SELECT id,host_id,started_at,finished_at,status,error,warnings,platform,os_name,ecosystem,package_count,
		reboot_required,failed_services,in_use,risk_score,risk_band,vuln_fixable,vuln_open,vuln_kev,max_cvss,llm_review,
		(SELECT COUNT(*) FROM updates u WHERE u.scan_id=scans.id),exposure_value,exposure_band,exposure,privileged FROM scans WHERE id=?`, id).Scan(
		&sc.ID, &sc.HostID, &sc.StartedAt, &sc.FinishedAt, &sc.Status, &sc.Error, &warnings, &sc.Platform, &sc.OSName, &sc.Ecosystem,
		&sc.PackageCount, &sc.RebootRequired, &failed, &inUse, &sc.RiskScore, &sc.RiskBand, &sc.VulnFixable, &sc.VulnOpen, &sc.VulnKEV,
		&sc.MaxCVSS, &sc.LLMReview, &sc.UpdateCount, &sc.ExposureValue, &sc.ExposureBand, &sc.Exposure, &sc.Privileged)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	_ = json.Unmarshal([]byte(warnings), &sc.Warnings)
	_ = json.Unmarshal([]byte(failed), &sc.FailedServices)
	_ = json.Unmarshal([]byte(inUse), &sc.InUse)
	return &sc, nil
}

// LatestScanAttempt returns the newest scan row for a host, successful or not.
func (s *Store) LatestScanAttempt(ctx context.Context, hostID string) (*Scan, error) {
	var id int64
	if err := s.db.QueryRowContext(ctx, `SELECT id FROM scans WHERE host_id=? ORDER BY id DESC LIMIT 1`, hostID).Scan(&id); err != nil {
		return nil, ErrNotFound
	}
	return s.Scan(ctx, id)
}

// LastScanStarts returns, per host, when its newest scan attempt (successful
// or not) started, in Unix seconds.
func (s *Store) LastScanStarts(ctx context.Context) (map[string]int64, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT host_id, MAX(started_at) FROM scans GROUP BY host_id`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[string]int64{}
	for rows.Next() {
		var id string
		var at int64
		if err := rows.Scan(&id, &at); err != nil {
			return nil, err
		}
		out[id] = at
	}
	return out, rows.Err()
}

// PreviousReview returns the newest scan of a host older than before that
// carries an LLM review.
func (s *Store) PreviousReview(ctx context.Context, hostID string, before int64) (int64, string, error) {
	var id int64
	var review string
	err := s.db.QueryRowContext(ctx, `SELECT id, llm_review FROM scans WHERE host_id=? AND id<? AND llm_review!='' ORDER BY id DESC LIMIT 1`,
		hostID, before).Scan(&id, &review)
	if errors.Is(err, sql.ErrNoRows) {
		return 0, "", ErrNotFound
	}
	return id, review, err
}

func (s *Store) SetLLMReview(ctx context.Context, scanID int64, review string) error {
	_, err := s.db.ExecContext(ctx, `UPDATE scans SET llm_review=? WHERE id=?`, review, scanID)
	return err
}

func (s *Store) Updates(ctx context.Context, scanID int64) ([]Update, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT name,source,arch,installed,candidate,action,title,kb,category,advisory,severity,jump,critical,in_use,reboot,risk_score,risk_reasons
		FROM updates WHERE scan_id=? ORDER BY risk_score DESC, name`, scanID)
	if err != nil {
		return nil, err
	}
	var out []Update
	for rows.Next() {
		var u Update
		var reasons string
		if err := rows.Scan(&u.Name, &u.Source, &u.Arch, &u.Installed, &u.Candidate, &u.Action, &u.Title, &u.KB, &u.Category, &u.Advisory,
			&u.Severity, &u.Jump, &u.Critical, &u.InUse, &u.Reboot, &u.RiskScore, &reasons); err != nil {
			rows.Close()
			return nil, err
		}
		_ = json.Unmarshal([]byte(reasons), &u.RiskReasons)
		out = append(out, u)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return nil, err
	}
	links, err := s.updateVulns(ctx, scanID)
	if err != nil {
		return nil, err
	}
	for i := range out {
		key := out[i].Name
		for _, l := range links[key] {
			if l.Status == "fixed" {
				out[i].Fixed = append(out[i].Fixed, l.VulnID)
			} else {
				out[i].Open = append(out[i].Open, l.VulnID)
			}
		}
	}
	return out, nil
}

// Patch sets: which pending updates an apply installs.
const (
	SetAll      = "all"
	SetSecurity = "security"
	SetFeature  = "feature"
)

// ValidSet reports whether set names a patch set.
func ValidSet(set string) bool {
	return set == SetAll || set == SetSecurity || set == SetFeature
}

// IsSecurity reports whether the update fixes a known vulnerability: the
// collector marked it security (apt -security pocket, dnf security advisory,
// Windows security category), the vendor gave it a severity, or the
// vulnerability match found a CVE it fixes. Fixed must be filled, as Updates
// does.
func (u Update) IsSecurity() bool {
	return strings.Contains(strings.ToLower(u.Category), "security") || u.Severity != "" || len(u.Fixed) > 0
}

// InSet reports whether the update belongs to a patch set. Removals are
// only part of All, as a full upgrade may remove packages.
func (u Update) InSet(set string) bool {
	switch set {
	case SetAll:
		return true
	case SetSecurity:
		return u.Action != "remove" && u.IsSecurity()
	case SetFeature:
		return u.Action != "remove" && !u.IsSecurity()
	}
	return false
}

// FilterSet returns the updates in a patch set, in their original order.
func FilterSet(updates []Update, set string) []Update {
	var out []Update
	for _, u := range updates {
		if u.InSet(set) {
			out = append(out, u)
		}
	}
	return out
}

// PatchSet returns the updates of a scan that belong to a patch set.
func (s *Store) PatchSet(ctx context.Context, scanID int64, set string) ([]Update, error) {
	if !ValidSet(set) {
		return nil, fmt.Errorf("unknown patch set %q", set)
	}
	all, err := s.Updates(ctx, scanID)
	if err != nil {
		return nil, err
	}
	return FilterSet(all, set), nil
}

func (s *Store) updateVulns(ctx context.Context, scanID int64) (map[string][]UpdateVuln, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT package,vuln_id,status,version,fix FROM update_vulns WHERE scan_id=? ORDER BY vuln_id`, scanID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[string][]UpdateVuln{}
	for rows.Next() {
		var v UpdateVuln
		if err := rows.Scan(&v.Package, &v.VulnID, &v.Status, &v.Version, &v.Fix); err != nil {
			return nil, err
		}
		out[v.Package] = append(out[v.Package], v)
	}
	return out, rows.Err()
}

// ---- vulnerability cache ----

type Vuln struct {
	ID         string   `json:"id"`
	CVEs       []string `json:"cves"`
	Summary    string   `json:"summary"`
	CVSSVector string   `json:"cvss_vector,omitempty"`
	CVSSScore  float64  `json:"cvss_score"`
	Severity   string   `json:"severity"`
	URL        string   `json:"url"`
	FetchedAt  int64    `json:"-"`
	// Fixes maps "ecosystem/package" to the version that fixes it, from the
	// advisory's affected ranges.
	Fixes map[string]string `json:"-"`
	// enrichment (on read)
	KEV      bool     `json:"kev"`
	EPSS     float64  `json:"epss"`
	Packages []string `json:"packages,omitempty"`
	Status   string   `json:"status,omitempty"`
	Version  string   `json:"version,omitempty"` // installed version of the first package
	Fix      string   `json:"fix,omitempty"`     // fixing version, when known
	Inert    string   `json:"inert,omitempty"`   // why it cannot run here (set by the caller)
}

// Ref is the identifier to show: the first CVE when there is one.
func (v *Vuln) Ref() string {
	if len(v.CVEs) > 0 {
		return v.CVEs[0]
	}
	return v.ID
}

func (s *Store) PutVuln(ctx context.Context, v *Vuln) error {
	fixes := "" // not read from an advisory: VulnFresh treats it as stale
	if v.Fixes != nil {
		fixes = mustJSON(v.Fixes)
	}
	_, err := s.db.ExecContext(ctx, `INSERT INTO vulns(id,cves,summary,cvss_vector,cvss_score,severity,url,fixes,fetched_at) VALUES(?,?,?,?,?,?,?,?,?)
		ON CONFLICT(id) DO UPDATE SET cves=excluded.cves,summary=excluded.summary,cvss_vector=excluded.cvss_vector,cvss_score=excluded.cvss_score,
		severity=excluded.severity,url=excluded.url,fixes=excluded.fixes,fetched_at=excluded.fetched_at`,
		v.ID, mustJSON(nonNil(v.CVEs)), v.Summary, v.CVSSVector, v.CVSSScore, v.Severity, v.URL, fixes, now())
	return err
}

// VulnFresh returns a cached vuln if it was fetched within maxAge. A row
// stored before fixed versions were kept is stale.
func (s *Store) VulnFresh(ctx context.Context, id string, maxAge time.Duration) (*Vuln, bool) {
	v, err := s.vuln(ctx, id)
	if err != nil || v.Fixes == nil || time.Since(time.Unix(v.FetchedAt, 0)) > maxAge {
		return nil, false
	}
	return v, true
}

func (s *Store) vuln(ctx context.Context, id string) (*Vuln, error) {
	var v Vuln
	var cves, fixes string
	err := s.db.QueryRowContext(ctx, `SELECT id,cves,summary,cvss_vector,cvss_score,severity,url,fixes,fetched_at FROM vulns WHERE id=?`, id).Scan(
		&v.ID, &cves, &v.Summary, &v.CVSSVector, &v.CVSSScore, &v.Severity, &v.URL, &fixes, &v.FetchedAt)
	if err != nil {
		return nil, err
	}
	_ = json.Unmarshal([]byte(cves), &v.CVEs)
	if fixes != "" {
		v.Fixes = map[string]string{}
		_ = json.Unmarshal([]byte(fixes), &v.Fixes)
	}
	return &v, nil
}

// ScanVulns returns every vuln linked to a scan, enriched with KEV and EPSS.
func (s *Store) ScanVulns(ctx context.Context, scanID int64) ([]*Vuln, error) {
	links, err := s.updateVulns(ctx, scanID)
	if err != nil {
		return nil, err
	}
	byID := map[string]*Vuln{}
	var order []string
	for pkg, ls := range links {
		for _, l := range ls {
			v, ok := byID[l.VulnID]
			if !ok {
				v, err = s.vuln(ctx, l.VulnID)
				if err != nil {
					v = &Vuln{ID: l.VulnID}
				}
				v.Status, v.Version, v.Fix = l.Status, l.Version, l.Fix
				byID[l.VulnID] = v
				order = append(order, l.VulnID)
			}
			// fixed beats unoffered beats open
			if rank(l.Status) > rank(v.Status) {
				v.Status, v.Version, v.Fix = l.Status, l.Version, l.Fix
			}
			v.Packages = append(v.Packages, pkg)
		}
	}
	out := make([]*Vuln, 0, len(order))
	for _, id := range order {
		v := byID[id]
		ids := v.CVEs
		if len(ids) == 0 {
			ids = []string{v.ID}
		}
		for _, c := range ids {
			if s.IsKEV(ctx, c) {
				v.KEV = true
			}
			if e, _, ok := s.EPSS(ctx, c); ok && e > v.EPSS {
				v.EPSS = e
			}
		}
		out = append(out, v)
	}
	return out, nil
}

func rank(status string) int {
	switch status {
	case VulnFixed:
		return 2
	case VulnUnoffered:
		return 1
	}
	return 0
}

func (s *Store) ReplaceKEV(ctx context.Context, entries [][4]string) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if _, err := tx.ExecContext(ctx, `DELETE FROM kev`); err != nil {
		return err
	}
	for _, e := range entries {
		if _, err := tx.ExecContext(ctx, `INSERT OR REPLACE INTO kev(cve,name,date_added,ransomware) VALUES(?,?,?,?)`, e[0], e[1], e[2], e[3]); err != nil {
			return err
		}
	}
	return tx.Commit()
}

func (s *Store) KEVCount(ctx context.Context) int {
	var n int
	_ = s.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM kev`).Scan(&n)
	return n
}

func (s *Store) IsKEV(ctx context.Context, cve string) bool {
	var n int
	_ = s.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM kev WHERE cve=?`, cve).Scan(&n)
	return n > 0
}

func (s *Store) PutEPSS(ctx context.Context, cve string, score, pct float64) error {
	_, err := s.db.ExecContext(ctx, `INSERT OR REPLACE INTO epss(cve,score,percentile,fetched_at) VALUES(?,?,?,?)`, cve, score, pct, now())
	return err
}

// EPSS returns the cached EPSS score for a CVE (any age).
func (s *Store) EPSS(ctx context.Context, cve string) (score, pct float64, ok bool) {
	err := s.db.QueryRowContext(ctx, `SELECT score,percentile FROM epss WHERE cve=?`, cve).Scan(&score, &pct)
	return score, pct, err == nil
}

// EPSSFresh reports whether the cached EPSS entry is newer than maxAge.
func (s *Store) EPSSFresh(ctx context.Context, cve string, maxAge time.Duration) bool {
	var ts int64
	if err := s.db.QueryRowContext(ctx, `SELECT fetched_at FROM epss WHERE cve=?`, cve).Scan(&ts); err != nil {
		return false
	}
	return time.Since(time.Unix(ts, 0)) < maxAge
}

// ---- jobs ----

type Job struct {
	ID         int64  `json:"id"`
	HostID     string `json:"host_id"`
	HostName   string `json:"host_name"`
	Kind       string `json:"kind"`
	Status     string `json:"status"`
	Snapshot   string `json:"snapshot,omitempty"`
	Options    string `json:"options"`
	Error      string `json:"error,omitempty"`
	CreatedAt  int64  `json:"created_at"`
	StartedAt  int64  `json:"started_at"`
	FinishedAt int64  `json:"finished_at"`
}

func (j *Job) Done() bool { return j.Status != "queued" && j.Status != "running" }

func (s *Store) CreateJob(ctx context.Context, hostID, kind string, options any) (int64, error) {
	res, err := s.db.ExecContext(ctx, `INSERT INTO jobs(host_id,kind,status,options,created_at) VALUES(?,?,'queued',?,?)`, hostID, kind, mustJSON(options), now())
	if err != nil {
		return 0, err
	}
	return res.LastInsertId()
}

func (s *Store) StartJob(ctx context.Context, id int64) error {
	_, err := s.db.ExecContext(ctx, `UPDATE jobs SET status='running', started_at=? WHERE id=?`, now(), id)
	return err
}

// ClaimJob marks a queued job running. It reports false when the job is no
// longer queued (cancelled while it waited), so it is not run.
func (s *Store) ClaimJob(ctx context.Context, id int64) (bool, error) {
	res, err := s.db.ExecContext(ctx, `UPDATE jobs SET status='running', started_at=? WHERE id=? AND status='queued'`, now(), id)
	if err != nil {
		return false, err
	}
	n, err := res.RowsAffected()
	return n == 1, err
}

func (s *Store) SetJobSnapshot(ctx context.Context, id int64, snap string) error {
	_, err := s.db.ExecContext(ctx, `UPDATE jobs SET snapshot=? WHERE id=?`, snap, id)
	return err
}

// SetJobOptions replaces a job's stored options: a container update records
// the images it replaced, for rollback.
func (s *Store) SetJobOptions(ctx context.Context, id int64, options any) error {
	_, err := s.db.ExecContext(ctx, `UPDATE jobs SET options=? WHERE id=?`, mustJSON(options), id)
	return err
}

// FinishJob records a job's outcome. A job that has already finished keeps
// its first outcome, so a review cancelled by another job stays cancelled
// when its worker winds down.
func (s *Store) FinishJob(ctx context.Context, id int64, status, errMsg string) error {
	_, err := s.db.ExecContext(ctx, `UPDATE jobs SET status=?, error=?, finished_at=? WHERE id=? AND status IN ('queued','running')`, status, errMsg, now(), id)
	return err
}

// ActiveJob returns the queued/running job for a host, if any.
func (s *Store) ActiveJob(ctx context.Context, hostID string) (*Job, bool) {
	var id int64
	if err := s.db.QueryRowContext(ctx, `SELECT id FROM jobs WHERE host_id=? AND status IN ('queued','running') ORDER BY id LIMIT 1`, hostID).Scan(&id); err != nil {
		return nil, false
	}
	j, err := s.Job(ctx, id)
	return j, err == nil
}

// FailStaleJobs marks jobs that were running when the process died.
func (s *Store) FailStaleJobs(ctx context.Context) error {
	_, err := s.db.ExecContext(ctx, `UPDATE jobs SET status='failed', error='interrupted by restart', finished_at=? WHERE status IN ('queued','running')`, now())
	if err != nil {
		return err
	}
	_, err = s.db.ExecContext(ctx, `UPDATE scans SET status='error', error='interrupted by restart', finished_at=? WHERE status='running'`, now())
	return err
}

const jobCols = `j.id,j.host_id,COALESCE(h.name,j.host_id),j.kind,j.status,j.snapshot,j.options,j.error,j.created_at,j.started_at,j.finished_at`

func scanJob(r interface{ Scan(...any) error }) (*Job, error) {
	var j Job
	err := r.Scan(&j.ID, &j.HostID, &j.HostName, &j.Kind, &j.Status, &j.Snapshot, &j.Options, &j.Error, &j.CreatedAt, &j.StartedAt, &j.FinishedAt)
	return &j, err
}

func (s *Store) Job(ctx context.Context, id int64) (*Job, error) {
	j, err := scanJob(s.db.QueryRowContext(ctx, `SELECT `+jobCols+` FROM jobs j LEFT JOIN hosts h ON h.id=j.host_id WHERE j.id=?`, id))
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrNotFound
	}
	return j, err
}

// Jobs lists recent jobs, optionally for one host.
func (s *Store) Jobs(ctx context.Context, hostID string, limit int) ([]*Job, error) {
	q := `SELECT ` + jobCols + ` FROM jobs j LEFT JOIN hosts h ON h.id=j.host_id`
	args := []any{}
	if hostID != "" {
		q += ` WHERE j.host_id=?`
		args = append(args, hostID)
	}
	q += ` ORDER BY j.id DESC LIMIT ?`
	args = append(args, limit)
	rows, err := s.db.QueryContext(ctx, q, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []*Job
	for rows.Next() {
		j, err := scanJob(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, j)
	}
	return out, rows.Err()
}

func (s *Store) Log(ctx context.Context, jobID int64, line string) {
	_, _ = s.db.ExecContext(ctx, `INSERT INTO job_logs(job_id,ts,line) VALUES(?,?,?)`, jobID, now(), line)
}

type LogLine struct {
	TS   int64  `json:"ts"`
	Line string `json:"line"`
}

func (s *Store) Logs(ctx context.Context, jobID int64) ([]LogLine, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT ts,line FROM job_logs WHERE job_id=? ORDER BY id`, jobID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []LogLine
	for rows.Next() {
		var l LogLine
		if err := rows.Scan(&l.TS, &l.Line); err != nil {
			return nil, err
		}
		out = append(out, l)
	}
	return out, rows.Err()
}

// PruneJobs deletes finished jobs older than the cutoff.
func (s *Store) PruneJobs(ctx context.Context, olderThan time.Duration) error {
	_, err := s.db.ExecContext(ctx, `DELETE FROM jobs WHERE status NOT IN ('queued','running') AND created_at < ?`, time.Now().Add(-olderThan).Unix())
	return err
}
