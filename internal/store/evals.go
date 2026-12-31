package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"time"
)

// evalSchema holds the hybrid LLM review cache. Unit evaluations are shared
// by every host that offers the same package upgrade; review fingerprints let
// identical hosts copy one review.
const evalSchema = `
CREATE TABLE IF NOT EXISTS update_evals (
  distro TEXT NOT NULL, unit TEXT NOT NULL,
  from_ver TEXT NOT NULL, to_ver TEXT NOT NULL, action TEXT NOT NULL,
  model_key TEXT NOT NULL, prompt_version INTEGER NOT NULL,
  risk TEXT NOT NULL, note TEXT NOT NULL, watch TEXT NOT NULL DEFAULT '[]',
  created_at INTEGER NOT NULL, used_at INTEGER NOT NULL,
  PRIMARY KEY (distro, unit, from_ver, to_ver, action, model_key, prompt_version)
);
CREATE TABLE IF NOT EXISTS review_fps (
  scan_id INTEGER PRIMARY KEY REFERENCES scans(id) ON DELETE CASCADE,
  fp TEXT NOT NULL,
  created_at INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS review_fps_fp ON review_fps(fp);
`

// EvalKey identifies one package upgrade on one distro.
type EvalKey struct {
	Distro, Unit, From, To, Action string
}

// UpdateEval is the model's breakage-risk verdict on one package upgrade.
type UpdateEval struct {
	Risk  string   `json:"risk"`
	Note  string   `json:"note"`
	Watch []string `json:"watch,omitempty"`
}

// UpdateEvals returns the cached evaluations among keys for one model and
// prompt version, and marks them used.
func (s *Store) UpdateEvals(ctx context.Context, modelKey string, promptVersion int, keys []EvalKey) (map[EvalKey]UpdateEval, error) {
	out := map[EvalKey]UpdateEval{}
	if len(keys) == 0 {
		return out, nil
	}
	want := map[EvalKey]bool{}
	distros := map[string]bool{}
	for _, k := range keys {
		want[k] = true
		distros[k.Distro] = true
	}
	for d := range distros {
		rows, err := s.db.QueryContext(ctx, `SELECT unit,from_ver,to_ver,action,risk,note,watch FROM update_evals
			WHERE distro=? AND model_key=? AND prompt_version=?`, d, modelKey, promptVersion)
		if err != nil {
			return nil, err
		}
		for rows.Next() {
			k := EvalKey{Distro: d}
			var e UpdateEval
			var watch string
			if err := rows.Scan(&k.Unit, &k.From, &k.To, &k.Action, &e.Risk, &e.Note, &watch); err != nil {
				rows.Close()
				return nil, err
			}
			if want[k] {
				_ = json.Unmarshal([]byte(watch), &e.Watch)
				out[k] = e
			}
		}
		if err := rows.Close(); err != nil {
			return nil, err
		}
	}
	if len(out) == 0 {
		return out, nil
	}
	// Rows are closed: now it is safe to write on the single connection.
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return nil, err
	}
	defer tx.Rollback()
	t := now()
	for k := range out {
		if _, err := tx.ExecContext(ctx, `UPDATE update_evals SET used_at=? WHERE distro=? AND unit=? AND from_ver=? AND to_ver=? AND action=? AND model_key=? AND prompt_version=?`,
			t, k.Distro, k.Unit, k.From, k.To, k.Action, modelKey, promptVersion); err != nil {
			return nil, err
		}
	}
	return out, tx.Commit()
}

// PutUpdateEvals stores evaluations, replacing any with the same key.
func (s *Store) PutUpdateEvals(ctx context.Context, modelKey string, promptVersion int, evals map[EvalKey]UpdateEval) error {
	if len(evals) == 0 {
		return nil
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	t := now()
	for k, e := range evals {
		watch := e.Watch
		if watch == nil {
			watch = []string{}
		}
		if _, err := tx.ExecContext(ctx, `INSERT INTO update_evals(distro,unit,from_ver,to_ver,action,model_key,prompt_version,risk,note,watch,created_at,used_at)
			VALUES(?,?,?,?,?,?,?,?,?,?,?,?)
			ON CONFLICT DO UPDATE SET risk=excluded.risk, note=excluded.note, watch=excluded.watch, created_at=excluded.created_at, used_at=excluded.used_at`,
			k.Distro, k.Unit, k.From, k.To, k.Action, modelKey, promptVersion, e.Risk, e.Note, mustJSON(watch), t, t); err != nil {
			return err
		}
	}
	return tx.Commit()
}

// CountUpdateEvals reports how many evaluations are cached.
func (s *Store) CountUpdateEvals(ctx context.Context) int {
	var n int
	_ = s.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM update_evals`).Scan(&n)
	return n
}

// ClearUpdateEvals empties the evaluation cache and forgets the review
// fingerprints, so the next reviews start fresh.
func (s *Store) ClearUpdateEvals(ctx context.Context) error {
	_, err := s.db.ExecContext(ctx, `DELETE FROM update_evals; DELETE FROM review_fps;`)
	return err
}

// PruneUpdateEvals removes evaluations not used within olderThan.
func (s *Store) PruneUpdateEvals(ctx context.Context, olderThan time.Duration) (int64, error) {
	res, err := s.db.ExecContext(ctx, `DELETE FROM update_evals WHERE used_at<?`, time.Now().Add(-olderThan).Unix())
	if err != nil {
		return 0, err
	}
	return res.RowsAffected()
}

// SetReviewFingerprint records the inputs fingerprint of a scan's review.
func (s *Store) SetReviewFingerprint(ctx context.Context, scanID int64, fp string) error {
	_, err := s.db.ExecContext(ctx, `INSERT INTO review_fps(scan_id,fp,created_at) VALUES(?,?,?)
		ON CONFLICT(scan_id) DO UPDATE SET fp=excluded.fp, created_at=excluded.created_at`, scanID, fp, now())
	return err
}

// FingerprintMatch is an earlier review with the same inputs.
type FingerprintMatch struct {
	ScanID   int64
	HostID   string
	HostName string
	Review   string
}

// ReviewByFingerprint finds the newest review with fingerprint fp recorded
// within notOlderThan, skipping scan exclude.
func (s *Store) ReviewByFingerprint(ctx context.Context, fp string, notOlderThan time.Duration, exclude int64) (*FingerprintMatch, error) {
	var m FingerprintMatch
	err := s.db.QueryRowContext(ctx, `SELECT s.id, s.host_id, h.name, s.llm_review
		FROM review_fps f JOIN scans s ON s.id=f.scan_id JOIN hosts h ON h.id=s.host_id
		WHERE f.fp=? AND f.created_at>=? AND s.id!=? AND s.llm_review!=''
		ORDER BY f.created_at DESC, s.id DESC LIMIT 1`,
		fp, time.Now().Add(-notOlderThan).Unix(), exclude).Scan(&m.ScanID, &m.HostID, &m.HostName, &m.Review)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	return &m, nil
}
