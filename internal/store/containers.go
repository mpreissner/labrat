package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"sort"
	"strings"
	"time"
)

// containerSchema holds container scan results. Images are keyed by image ID,
// which is a content hash, so an image on several hosts is analysed once.
const containerSchema = `
CREATE TABLE IF NOT EXISTS container_images (
  id TEXT PRIMARY KEY,                     -- sha256:… image ID
  repo_tags TEXT NOT NULL DEFAULT '[]',
  repo_digests TEXT NOT NULL DEFAULT '[]',
  platform TEXT NOT NULL DEFAULT '',
  sbom BLOB,                               -- gzipped CycloneDX
  sbom_at INTEGER NOT NULL DEFAULT 0,
  sbom_note TEXT NOT NULL DEFAULT '',
  sbom_error TEXT NOT NULL DEFAULT '',
  sbom_error_at INTEGER NOT NULL DEFAULT 0,
  os TEXT NOT NULL DEFAULT '',
  matched_at INTEGER NOT NULL DEFAULT 0,
  match_error TEXT NOT NULL DEFAULT '',
  seen_at INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS image_vulns (
  image_id TEXT NOT NULL REFERENCES container_images(id) ON DELETE CASCADE,
  vuln_id TEXT NOT NULL,
  pkg TEXT NOT NULL,
  pkg_type TEXT NOT NULL DEFAULT '',
  installed TEXT NOT NULL DEFAULT '',
  fixed TEXT NOT NULL DEFAULT '',
  status TEXT NOT NULL DEFAULT '',
  severity TEXT NOT NULL DEFAULT '',
  cvss_score REAL NOT NULL DEFAULT 0,
  title TEXT NOT NULL DEFAULT '',
  PRIMARY KEY (image_id, vuln_id, pkg, installed)
);
CREATE TABLE IF NOT EXISTS containers (
  scan_id INTEGER NOT NULL REFERENCES scans(id) ON DELETE CASCADE,
  id TEXT NOT NULL,
  name TEXT NOT NULL,
  image_ref TEXT NOT NULL DEFAULT '',
  image_id TEXT NOT NULL DEFAULT '',
  state TEXT NOT NULL DEFAULT '',
  project TEXT NOT NULL DEFAULT '',
  service TEXT NOT NULL DEFAULT '',
  update_status TEXT NOT NULL DEFAULT '',  -- current | outdated | pinned | local | unknown
  remote_digest TEXT NOT NULL DEFAULT '',
  update_detail TEXT NOT NULL DEFAULT '',
  PRIMARY KEY (scan_id, id)
);
CREATE INDEX IF NOT EXISTS containers_image ON containers(image_id);
-- Containers kept out of updates, by name: a recreated container gets a new ID.
-- Tags a registry repository lists, cached so scans stay cheap.
CREATE TABLE IF NOT EXISTS registry_tags (
  repo TEXT PRIMARY KEY,                   -- registry/repository
  tags TEXT NOT NULL DEFAULT '[]',
  fetched_at INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS container_exclusions (
  host_id TEXT NOT NULL,
  name TEXT NOT NULL,
  PRIMARY KEY (host_id, name)
);
`

// ContainerImage is an image's metadata as the host reported it.
type ContainerImage struct {
	ID          string
	RepoTags    []string
	RepoDigests []string
	Platform    string
	Created     string
	BaseName    string
	BaseDigest  string
	Source      string // org.opencontainers.image.source
	Title       string // org.opencontainers.image.title
	Runtime     string // docker | podman
}

// PutImages records images seen in a scan.
func (s *Store) PutImages(ctx context.Context, imgs []ContainerImage) error {
	for _, im := range imgs {
		_, err := s.db.ExecContext(ctx, `INSERT INTO container_images(id,repo_tags,repo_digests,platform,created,base_name,base_digest,source,title,runtime,seen_at) VALUES(?,?,?,?,?,?,?,?,?,?,?)
			ON CONFLICT(id) DO UPDATE SET repo_tags=excluded.repo_tags,repo_digests=excluded.repo_digests,platform=excluded.platform,
			created=excluded.created,base_name=excluded.base_name,base_digest=excluded.base_digest,source=excluded.source,
			title=excluded.title,runtime=excluded.runtime,seen_at=excluded.seen_at`,
			im.ID, mustJSON(nonNil(im.RepoTags)), mustJSON(nonNil(im.RepoDigests)), im.Platform, im.Created, im.BaseName, im.BaseDigest, im.Source,
			im.Title, runtimeOr(im.Runtime), now())
		if err != nil {
			return err
		}
	}
	return nil
}

// ImageState is how far an image's analysis has got.
type ImageState struct {
	HasSBOM     bool
	SBOMAt      time.Time
	SBOMNote    string
	SBOMError   string
	SBOMErrorAt time.Time
	OS          string
	MatchedAt   time.Time
	MatchError  string
}

// ImageState returns an image's analysis state; ok is false for an unknown image.
func (s *Store) ImageState(ctx context.Context, id string) (st ImageState, ok bool) {
	var sbomAt, errAt, matchedAt int64
	err := s.db.QueryRowContext(ctx, `SELECT sbom IS NOT NULL,sbom_at,sbom_note,sbom_error,sbom_error_at,os,matched_at,match_error
		FROM container_images WHERE id=?`, id).Scan(&st.HasSBOM, &sbomAt, &st.SBOMNote, &st.SBOMError, &errAt, &st.OS, &matchedAt, &st.MatchError)
	if err != nil {
		return st, false
	}
	st.SBOMAt, st.SBOMErrorAt, st.MatchedAt = unixOrZero(sbomAt), unixOrZero(errAt), unixOrZero(matchedAt)
	return st, true
}

func unixOrZero(t int64) time.Time {
	if t == 0 {
		return time.Time{}
	}
	return time.Unix(t, 0)
}

// SetImageSBOM stores a gzipped SBOM and clears any earlier SBOM error. The
// image will be re-matched.
func (s *Store) SetImageSBOM(ctx context.Context, id string, gz []byte, note string) error {
	_, err := s.db.ExecContext(ctx, `UPDATE container_images SET sbom=?,sbom_at=?,sbom_note=?,sbom_error='',sbom_error_at=0,matched_at=0 WHERE id=?`,
		gz, now(), note, id)
	return err
}

// SetImageSBOMError records a failed SBOM attempt.
func (s *Store) SetImageSBOMError(ctx context.Context, id, msg string) error {
	_, err := s.db.ExecContext(ctx, `UPDATE container_images SET sbom_error=?,sbom_error_at=? WHERE id=?`, msg, now(), id)
	return err
}

// ImageSBOM returns an image's gzipped SBOM.
func (s *Store) ImageSBOM(ctx context.Context, id string) ([]byte, error) {
	var b []byte
	err := s.db.QueryRowContext(ctx, `SELECT sbom FROM container_images WHERE id=? AND sbom IS NOT NULL`, id).Scan(&b)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrNotFound
	}
	return b, err
}

// ImageVuln is one vulnerable package in an image.
type ImageVuln struct {
	VulnID    string  `json:"id"`
	Pkg       string  `json:"package"`
	PkgType   string  `json:"package_type"`
	Installed string  `json:"installed"`
	Fixed     string  `json:"fixed,omitempty"`
	Status    string  `json:"status"`
	Severity  string  `json:"severity"`
	CVSSScore float64 `json:"cvss_score"`
	Title     string  `json:"title"`
	// enrichment (on read)
	KEV  bool    `json:"kev"`
	EPSS float64 `json:"epss"`
	URL  string  `json:"url,omitempty"`
}

// SetImageMatch replaces an image's vulnerabilities with a fresh match.
func (s *Store) SetImageMatch(ctx context.Context, id, os string, vulns []ImageVuln) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if _, err := tx.ExecContext(ctx, `DELETE FROM image_vulns WHERE image_id=?`, id); err != nil {
		return err
	}
	for _, v := range vulns {
		_, err := tx.ExecContext(ctx, `INSERT OR IGNORE INTO image_vulns(image_id,vuln_id,pkg,pkg_type,installed,fixed,status,severity,cvss_score,title)
			VALUES(?,?,?,?,?,?,?,?,?,?)`, id, v.VulnID, v.Pkg, v.PkgType, v.Installed, v.Fixed, v.Status, v.Severity, v.CVSSScore, v.Title)
		if err != nil {
			return err
		}
	}
	if _, err := tx.ExecContext(ctx, `UPDATE container_images SET os=?,matched_at=?,match_error='' WHERE id=?`, os, now(), id); err != nil {
		return err
	}
	return tx.Commit()
}

// SetImageMatchError records a failed match; the previous results stay.
func (s *Store) SetImageMatchError(ctx context.Context, id, msg string) error {
	_, err := s.db.ExecContext(ctx, `UPDATE container_images SET match_error=? WHERE id=?`, msg, id)
	return err
}

// ImageVulns returns an image's vulnerabilities, worst first, with KEV and EPSS.
func (s *Store) ImageVulns(ctx context.Context, imageID string) ([]ImageVuln, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT iv.vuln_id,iv.pkg,iv.pkg_type,iv.installed,iv.fixed,iv.status,iv.severity,iv.cvss_score,iv.title,
		EXISTS(SELECT 1 FROM kev k WHERE k.cve=iv.vuln_id), COALESCE((SELECT score FROM epss e WHERE e.cve=iv.vuln_id),0),
		COALESCE((SELECT url FROM vulns v WHERE v.id=iv.vuln_id),'')
		FROM image_vulns iv WHERE iv.image_id=?`, imageID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []ImageVuln
	for rows.Next() {
		var v ImageVuln
		if err := rows.Scan(&v.VulnID, &v.Pkg, &v.PkgType, &v.Installed, &v.Fixed, &v.Status, &v.Severity, &v.CVSSScore, &v.Title,
			&v.KEV, &v.EPSS, &v.URL); err != nil {
			return nil, err
		}
		out = append(out, v)
	}
	sort.SliceStable(out, func(i, j int) bool {
		a, b := out[i], out[j]
		if a.KEV != b.KEV {
			return a.KEV
		}
		if ra, rb := sevRank(a.Severity), sevRank(b.Severity); ra != rb {
			return ra > rb
		}
		if a.CVSSScore != b.CVSSScore {
			return a.CVSSScore > b.CVSSScore
		}
		return a.VulnID < b.VulnID
	})
	return out, rows.Err()
}

func sevRank(s string) int {
	switch s {
	case "critical":
		return 4
	case "high":
		return 3
	case "medium":
		return 2
	case "low":
		return 1
	}
	return 0
}

// Container is one container recorded by a scan, with its image's results.
type Container struct {
	ID           string `json:"id"`
	Name         string `json:"name"`
	ImageRef     string `json:"image"`
	ImageID      string `json:"image_id"`
	State        string `json:"state"`
	Project      string `json:"project,omitempty"`
	Service      string `json:"service,omitempty"`
	UpdateStatus string `json:"update_status"`
	RemoteDigest string `json:"remote_digest,omitempty"`
	UpdateDetail string `json:"update_detail,omitempty"`
	// Escape lists the runtime settings that let a breakout reach the host:
	// privileged, pid-host, net-host, docker-sock, cap-sys-admin.
	Escape []string `json:"escape,omitempty"`
	// Update class (off-the-shelf, pinned, custom, unknown) and why.
	UpdateClass  string   `json:"update_class,omitempty"`
	ClassReason  string   `json:"class_reason,omitempty"`
	ComposeDir   string   `json:"compose_dir,omitempty"`
	ComposeFiles []string `json:"compose_files,omitempty"`
	// ComposeMissing: a compose file is gone, so the container is a leftover.
	ComposeMissing bool `json:"compose_missing,omitempty"`
	OptOut         bool `json:"opt_out,omitempty"` // labeled labrat.update=false
	// BaseMoved: the image's OCI base image has been updated upstream.
	BaseMoved bool `json:"base_moved,omitempty"`
	// Runtime is docker or podman; SystemdUnit is a quadlet's unit.
	Runtime     string `json:"runtime"`
	SystemdUnit string `json:"systemd_unit,omitempty"`
	// AutoUpdate is podman's io.containers.autoupdate label.
	AutoUpdate string `json:"auto_update,omitempty"`
	// Owner names an orchestrator whose labels the container carries.
	Owner string `json:"owner,omitempty"`
	// Version bumps: the newest tag in each group, where the tag is set
	// (literal, env, default or manual), the file and variable, the key
	// shared by services that move together, and why a bump is manual.
	TagPatch  string `json:"tag_patch,omitempty"`
	TagNext   string `json:"tag_next,omitempty"`
	TagMajor  string `json:"tag_major,omitempty"`
	TagSource string `json:"tag_source,omitempty"`
	TagFile   string `json:"tag_file,omitempty"`
	TagVar    string `json:"tag_var,omitempty"`
	TagKey    string `json:"tag_key,omitempty"`
	TagNote   string `json:"tag_note,omitempty"`
	// image analysis (on read)
	ImageSource  string         `json:"image_source,omitempty"`
	ImageTitle   string         `json:"image_title,omitempty"`
	ImageCreated string         `json:"image_created,omitempty"`
	BaseName     string         `json:"base_name,omitempty"`
	ImageOS      string         `json:"image_os,omitempty"`
	SBOMNote     string         `json:"sbom_note,omitempty"`
	ScanError    string         `json:"scan_error,omitempty"`
	Scanned      bool           `json:"scanned"`
	MatchedAt    int64          `json:"matched_at,omitempty"`
	Counts       map[string]int `json:"counts"` // by severity
	Fixable      int            `json:"fixable"`
	KEV          int            `json:"kev"`
	VulnTotal    int            `json:"vuln_total"`
	MaxCVSS      float64        `json:"max_cvss"`
}

// PutContainers records the containers a scan found.
func (s *Store) PutContainers(ctx context.Context, scanID int64, cs []Container) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	for _, c := range cs {
		_, err := tx.ExecContext(ctx, `INSERT OR REPLACE INTO containers(scan_id,id,name,image_ref,image_id,state,project,service,update_status,remote_digest,update_detail,escape_flags,
			update_class,class_reason,compose_dir,compose_files,compose_missing,opt_out,base_moved,
			tag_patch,tag_next,tag_major,tag_source,tag_file,tag_var,tag_key,tag_note,runtime,systemd_unit,auto_update,owner)
			VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)`, scanID, c.ID, c.Name, c.ImageRef, c.ImageID, c.State, c.Project, c.Service,
			c.UpdateStatus, c.RemoteDigest, c.UpdateDetail, strings.Join(c.Escape, ","),
			c.UpdateClass, c.ClassReason, c.ComposeDir, mustJSON(nonNil(c.ComposeFiles)), b2i(c.ComposeMissing), b2i(c.OptOut), b2i(c.BaseMoved),
			c.TagPatch, c.TagNext, c.TagMajor, c.TagSource, c.TagFile, c.TagVar, c.TagKey, c.TagNote, runtimeOr(c.Runtime), c.SystemdUnit, c.AutoUpdate, c.Owner)
		if err != nil {
			return err
		}
	}
	return tx.Commit()
}

// Containers returns a scan's containers with their images' vulnerability
// counts, sorted by compose project then name.
func (s *Store) Containers(ctx context.Context, scanID int64) ([]Container, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT c.id,c.name,c.image_ref,c.image_id,c.state,c.project,c.service,c.update_status,c.remote_digest,c.update_detail,c.escape_flags,
		c.update_class,c.class_reason,c.compose_dir,c.compose_files,c.compose_missing,c.opt_out,c.base_moved,
		c.tag_patch,c.tag_next,c.tag_major,c.tag_source,c.tag_file,c.tag_var,c.tag_key,c.tag_note,c.runtime,c.systemd_unit,c.auto_update,c.owner,COALESCE(i.source,''),COALESCE(i.title,''),COALESCE(i.created,''),COALESCE(i.base_name,''),
		COALESCE(i.os,''),COALESCE(i.sbom_note,''),COALESCE(NULLIF(i.match_error,''),i.sbom_error,''),COALESCE(i.matched_at,0)
		FROM containers c LEFT JOIN container_images i ON i.id=c.image_id WHERE c.scan_id=?`, scanID)
	if err != nil {
		return nil, err
	}
	var out []Container
	for rows.Next() {
		var c Container
		var escape, files string
		if err := rows.Scan(&c.ID, &c.Name, &c.ImageRef, &c.ImageID, &c.State, &c.Project, &c.Service, &c.UpdateStatus, &c.RemoteDigest,
			&c.UpdateDetail, &escape, &c.UpdateClass, &c.ClassReason, &c.ComposeDir, &files, &c.ComposeMissing, &c.OptOut, &c.BaseMoved,
			&c.TagPatch, &c.TagNext, &c.TagMajor, &c.TagSource, &c.TagFile, &c.TagVar, &c.TagKey, &c.TagNote, &c.Runtime, &c.SystemdUnit, &c.AutoUpdate, &c.Owner, &c.ImageSource, &c.ImageTitle, &c.ImageCreated, &c.BaseName, &c.ImageOS, &c.SBOMNote, &c.ScanError, &c.MatchedAt); err != nil {
			rows.Close()
			return nil, err
		}
		c.Scanned = c.MatchedAt > 0
		c.Counts = map[string]int{}
		if escape != "" {
			c.Escape = strings.Split(escape, ",")
		}
		_ = json.Unmarshal([]byte(files), &c.ComposeFiles)
		out = append(out, c)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return nil, err
	}
	// One connection: finish the outer query before the per-image ones.
	stats := map[string]*Container{}
	for i := range out {
		c := &out[i]
		if st, ok := stats[c.ImageID]; ok {
			c.Counts, c.Fixable, c.KEV, c.VulnTotal, c.MaxCVSS = st.Counts, st.Fixable, st.KEV, st.VulnTotal, st.MaxCVSS
			continue
		}
		vs, err := s.ImageVulns(ctx, c.ImageID)
		if err != nil {
			return nil, err
		}
		seen := map[string]bool{}
		for _, v := range vs {
			if seen[v.VulnID] {
				continue // one CVE in several packages counts once
			}
			seen[v.VulnID] = true
			c.Counts[v.Severity]++
			c.VulnTotal++
			if v.Fixed != "" {
				c.Fixable++
			}
			if v.KEV {
				c.KEV++
			}
			c.MaxCVSS = max(c.MaxCVSS, v.CVSSScore)
		}
		stats[c.ImageID] = c
	}
	sort.SliceStable(out, func(i, j int) bool {
		if out[i].Project != out[j].Project {
			return out[i].Project < out[j].Project
		}
		return out[i].Name < out[j].Name
	})
	return out, nil
}

func runtimeOr(rt string) string {
	if rt == "" {
		return "docker"
	}
	return rt
}

// PruneImages deletes images no container has used within olderThan.
func (s *Store) PruneImages(ctx context.Context, olderThan time.Duration) error {
	_, err := s.db.ExecContext(ctx, `DELETE FROM container_images WHERE seen_at<? AND id NOT IN (SELECT image_id FROM containers)`,
		time.Now().Add(-olderThan).Unix())
	return err
}

// ContainerExcluded reports whether a container is kept out of updates.
func (s *Store) ContainerExcluded(ctx context.Context, hostID, name string) bool {
	var n int
	_ = s.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM container_exclusions WHERE host_id=? AND name=?`, hostID, name).Scan(&n)
	return n > 0
}

// ContainerExclusions returns the names of a host's excluded containers.
func (s *Store) ContainerExclusions(ctx context.Context, hostID string) (map[string]bool, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT name FROM container_exclusions WHERE host_id=?`, hostID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[string]bool{}
	for rows.Next() {
		var n string
		if err := rows.Scan(&n); err != nil {
			return nil, err
		}
		out[n] = true
	}
	return out, rows.Err()
}

// AllContainerExclusions lists every exclusion as "host_id name" pairs,
// sorted, for the settings page.
func (s *Store) AllContainerExclusions(ctx context.Context) ([][2]string, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT host_id,name FROM container_exclusions ORDER BY host_id,name`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out [][2]string
	for rows.Next() {
		var p [2]string
		if err := rows.Scan(&p[0], &p[1]); err != nil {
			return nil, err
		}
		out = append(out, p)
	}
	return out, rows.Err()
}

// SetContainerExcluded adds or removes a container's exclusion.
func (s *Store) SetContainerExcluded(ctx context.Context, hostID, name string, excluded bool) error {
	var err error
	if excluded {
		_, err = s.db.ExecContext(ctx, `INSERT OR IGNORE INTO container_exclusions(host_id,name) VALUES(?,?)`, hostID, name)
	} else {
		_, err = s.db.ExecContext(ctx, `DELETE FROM container_exclusions WHERE host_id=? AND name=?`, hostID, name)
	}
	return err
}

// RegistryTags returns a repository's cached tag list and when it was fetched.
func (s *Store) RegistryTags(ctx context.Context, repo string) ([]string, time.Time, error) {
	var tags string
	var at int64
	err := s.db.QueryRowContext(ctx, `SELECT tags,fetched_at FROM registry_tags WHERE repo=?`, repo).Scan(&tags, &at)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, time.Time{}, ErrNotFound
	}
	if err != nil {
		return nil, time.Time{}, err
	}
	var out []string
	if err := json.Unmarshal([]byte(tags), &out); err != nil {
		return nil, time.Time{}, err
	}
	return out, time.Unix(at, 0), nil
}

// PutRegistryTags caches a repository's tag list.
func (s *Store) PutRegistryTags(ctx context.Context, repo string, tags []string) error {
	_, err := s.db.ExecContext(ctx, `INSERT INTO registry_tags(repo,tags,fetched_at) VALUES(?,?,?)
		ON CONFLICT(repo) DO UPDATE SET tags=excluded.tags,fetched_at=excluded.fetched_at`, repo, mustJSON(nonNil(tags)), now())
	return err
}
