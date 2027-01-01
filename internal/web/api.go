package web

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"strconv"
	"time"

	"github.com/mpreissner/labrat/internal/patch"
	"github.com/mpreissner/labrat/internal/store"
)

func apiError(w http.ResponseWriter, err error) {
	code := http.StatusBadRequest
	switch {
	case errors.Is(err, store.ErrNotFound):
		code = http.StatusNotFound
	case errors.Is(err, patch.ErrBusy), errors.Is(err, patch.ErrScanChanged):
		code = http.StatusConflict
	}
	writeJSON(w, code, map[string]string{"error": err.Error()})
}

func (s *Server) apiHosts(w http.ResponseWriter, r *http.Request) {
	hosts, err := s.Store.Hosts(r.Context())
	if err != nil {
		apiError(w, err)
		return
	}
	type row struct {
		*store.Host
		InScope bool `json:"in_scope"`
	}
	out := make([]row, 0, len(hosts))
	for _, h := range hosts {
		out = append(out, row{h, h.InScope()})
	}
	writeJSON(w, http.StatusOK, out)
}

// apiUpdate is a pending update with its cached LLM evaluation, if any.
type apiUpdate struct {
	store.Update
	LLMEval *store.UpdateEval `json:"llm_eval,omitempty"`
}

func (s *Server) apiHost(w http.ResponseWriter, r *http.Request) {
	id, err := hostIDFromPath(r)
	if err != nil {
		apiError(w, err)
		return
	}
	d, err := s.loadHost(r.Context(), id)
	if err != nil {
		apiError(w, err)
		return
	}
	updates := make([]apiUpdate, len(d.Updates))
	for i, u := range d.Updates {
		updates[i].Update = u
		if d.Evals != nil {
			updates[i].LLMEval = d.Evals[i]
		}
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"host": d.Host, "in_scope": d.Host.InScope(), "updates": updates, "vulns": d.Vulns,
		"jobs": d.Jobs, "review": d.Review, "last_error": d.LastError,
		"containers": d.Containers, "image_vulns": d.ImageVulns,
	})
}

// apiHostAction accepts an optional JSON body of patch.Options. Apply without a
// snapshot additionally requires "ack_no_snapshot": true.
func (s *Server) apiHostAction(w http.ResponseWriter, r *http.Request) {
	id, err := hostIDFromPath(r)
	if err != nil {
		apiError(w, err)
		return
	}
	action := r.PathValue("action")
	if action == "exclude" || action == "include" {
		if err := s.Store.SetHostExcluded(r.Context(), id, action == "exclude"); err != nil {
			apiError(w, err)
			return
		}
		writeJSON(w, http.StatusOK, map[string]bool{"excluded": action == "exclude"})
		return
	}
	kind, ok := jobActions[action]
	if !ok {
		apiError(w, store.ErrNotFound)
		return
	}
	var body struct {
		patch.Options
		AckNoSnapshot bool `json:"ack_no_snapshot"`
	}
	if err := json.NewDecoder(io.LimitReader(r.Body, 1<<16)).Decode(&body); err != nil && !errors.Is(err, io.EOF) {
		apiError(w, errors.New("invalid JSON body"))
		return
	}
	if needsSnapshotAck(kind) && body.NoSnapshot && !body.AckNoSnapshot {
		apiError(w, errors.New("no_snapshot requires ack_no_snapshot: true"))
		return
	}
	jobID, err := s.Runner.Enqueue(r.Context(), id, kind, body.Options)
	if err != nil {
		apiError(w, err)
		return
	}
	writeJSON(w, http.StatusAccepted, map[string]any{"job_id": jobID, "url": "/api/v1/jobs/" + strconv.FormatInt(jobID, 10)})
}

func (s *Server) apiJobs(w http.ResponseWriter, r *http.Request) {
	limit, _ := strconv.Atoi(r.URL.Query().Get("limit"))
	if limit <= 0 || limit > 500 {
		limit = 100
	}
	jobs, err := s.Store.Jobs(r.Context(), r.URL.Query().Get("host"), limit)
	if err != nil {
		apiError(w, err)
		return
	}
	if jobs == nil {
		jobs = []*store.Job{}
	}
	writeJSON(w, http.StatusOK, jobs)
}

func (s *Server) apiJob(w http.ResponseWriter, r *http.Request) {
	j, logs, err := s.loadJob(r)
	if err != nil {
		apiError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"job": j, "log": logs})
}

func (s *Server) apiSync(w http.ResponseWriter, r *http.Request) {
	ctx, cancel := context.WithTimeout(r.Context(), 30*time.Second)
	defer cancel()
	n, err := s.Runner.SyncInventory(ctx)
	if err != nil {
		writeJSON(w, http.StatusBadGateway, map[string]string{"error": err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, map[string]int{"hosts": n})
}

// historyDays reads ?days= (default 90, at most store.HistoryDays).
func historyDays(r *http.Request) (from, to string) {
	days := 90
	if n, err := strconv.Atoi(r.URL.Query().Get("days")); err == nil && n > 0 {
		days = min(n, store.HistoryDays)
	}
	now := time.Now()
	return store.Day(now.AddDate(0, 0, -(days - 1))), store.Day(now)
}

// apiHostHistory returns one host's daily rows, a missed day carrying the
// row before it.
func (s *Server) apiHostHistory(w http.ResponseWriter, r *http.Request) {
	id, err := hostIDFromPath(r)
	if err != nil {
		apiError(w, err)
		return
	}
	if _, err := s.Store.Host(r.Context(), id); err != nil {
		apiError(w, err)
		return
	}
	from, to := historyDays(r)
	days, err := s.Store.History(r.Context(), []string{id}, from, to)
	if err != nil {
		apiError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"host": id, "from": from, "to": to, "days": nonNil(days)})
}

// apiHistory returns the daily rollup of the hosts in scope today.
func (s *Server) apiHistory(w http.ResponseWriter, r *http.Request) {
	hosts, err := s.Store.Hosts(r.Context())
	if err != nil {
		apiError(w, err)
		return
	}
	from, to := historyDays(r)
	days, err := s.Store.History(r.Context(), hostIDs(hosts), from, to)
	if err != nil {
		apiError(w, err)
		return
	}
	historyBand(days)
	writeJSON(w, http.StatusOK, map[string]any{"from": from, "to": to, "days": nonNil(days)})
}

func nonNil(d []store.HostDay) []store.HostDay {
	if d == nil {
		return []store.HostDay{}
	}
	return d
}
