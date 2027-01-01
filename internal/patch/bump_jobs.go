package patch

import (
	"context"
	"errors"
	"fmt"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/mpreissner/labrat/internal/containers"
	"github.com/mpreissner/labrat/internal/store"
)

// KindContainerBump moves containers to a newer version tag by editing the
// token that sets it and recreating their services.
const KindContainerBump = "container-bump"

// BumpPlan is one tag token a bump changes, and the containers whose tag
// it sets: every service that shares a literal or variable moves together.
type BumpPlan struct {
	Source     string   `json:"source"` // containers.Source*
	File       string   `json:"file"`
	Var        string   `json:"var,omitempty"`
	Key        string   `json:"key"`
	OldTag     string   `json:"old_tag"`
	NewTag     string   `json:"new_tag"`
	Containers []string `json:"containers"`
	// Backup is the copy of File the job made, once it edited it; Created
	// says the job created File (a .env), so a rollback removes it.
	Backup  string `json:"backup,omitempty"`
	Created bool   `json:"created,omitempty"`
}

// bumpTarget is the tag a container moves to in a group, or "".
func bumpTarget(c store.Container, group string) string {
	if group == containers.BumpNext {
		return c.TagNext
	}
	return c.TagPatch
}

func bumpCandidates(c store.Container) containers.TagCandidates {
	return containers.TagCandidates{Patch: c.TagPatch, Next: c.TagNext, Major: c.TagMajor}
}

// BumpEligibility is the version-bump verdict for one scanned container.
func BumpEligibility(c store.Container, excluded bool, group string) containers.Eligibility {
	if e, stop := runtimeGate(c); stop {
		return e
	}
	cmp := containers.Compose{Project: c.Project, Service: c.Service, Dir: c.ComposeDir, Files: c.ComposeFiles, Missing: c.ComposeMissing}
	src := containers.TagSource{Kind: c.TagSource, File: c.TagFile, Var: c.TagVar, Note: c.TagNote}
	return containers.BumpEligible(c.UpdateClass, cmp, c.OptOut, excluded, containers.IsSelf(c.ImageRef), group, bumpCandidates(c), src)
}

// BumpRisk scores moving a container to its group's tag.
func BumpRisk(c store.Container, group string) containers.UpdateRisk {
	return containers.AssessBump(c.ImageRef, c.Escape, group, bumpTarget(c, group))
}

// freezeBump resolves a bump's containers against the host's latest scan,
// adds every container sharing a selected one's tag token, checks each may
// move, and stores one plan per token.
func (r *Runner) freezeBump(ctx context.Context, h *store.Host, opts *Options) error {
	group := opts.Bump
	if group != containers.BumpPatch && group != containers.BumpNext {
		return fmt.Errorf("unknown bump %q: choose patch or next", group)
	}
	if h.LastScanID == 0 {
		return errors.New("host has not been scanned")
	}
	if opts.ScanID != 0 && opts.ScanID != h.LastScanID {
		return ErrScanChanged
	}
	opts.ScanID = h.LastScanID
	scanned, err := r.Store.Containers(ctx, h.LastScanID)
	if err != nil {
		return err
	}
	excl, err := r.Store.ContainerExclusions(ctx, h.ID)
	if err != nil {
		return err
	}

	// The selected tokens.
	keys := map[string]bool{}
	if opts.AllEligible {
		if group == containers.BumpNext {
			return errors.New("the next release is never bumped in bulk: bump each container on its own")
		}
		for _, c := range scanned {
			if BumpEligibility(c, excl[c.Name], group).OK && c.TagKey != "" {
				keys[c.TagKey] = true
			}
		}
		if len(keys) == 0 {
			return errors.New("no containers have a patch tag labrat can bump")
		}
	} else {
		if len(opts.Containers) == 0 {
			return errors.New("no containers selected")
		}
		byID := map[string]store.Container{}
		for _, c := range scanned {
			byID[c.ID] = c
		}
		for _, want := range opts.Containers {
			c, ok := byID[want.ID]
			if !ok {
				return fmt.Errorf("container %s is not in the latest scan", firstNonEmpty(want.Name, want.ID))
			}
			if e := BumpEligibility(c, excl[c.Name], group); !e.OK {
				return fmt.Errorf("%s cannot be bumped: %s", c.Name, e.Reason)
			}
			keys[c.TagKey] = true
		}
		if group == containers.BumpNext && len(keys) > 1 {
			return errors.New("the next release is never bumped in bulk: bump one container at a time")
		}
	}

	// Every container sharing a token moves with it.
	plans := map[string]*BumpPlan{}
	var moving []store.Container
	for _, c := range scanned {
		if c.TagKey == "" || !keys[c.TagKey] {
			continue
		}
		if e := BumpEligibility(c, excl[c.Name], group); !e.OK {
			return fmt.Errorf("%s shares its tag with the selected containers but cannot be bumped: %s", c.Name, e.Reason)
		}
		if r.IsSelfContainer(c) {
			return fmt.Errorf("%s: %s", c.Name, SelfContainerReason)
		}
		ref, err := containers.ParseRef(c.ImageRef)
		if err != nil {
			return fmt.Errorf("%s: %w", c.Name, err)
		}
		p := plans[c.TagKey]
		if p == nil {
			p = &BumpPlan{Source: c.TagSource, File: c.TagFile, Var: c.TagVar, Key: c.TagKey, OldTag: ref.Tag, NewTag: bumpTarget(c, group)}
			plans[c.TagKey] = p
		}
		if ref.Tag != p.OldTag || bumpTarget(c, group) != p.NewTag {
			return fmt.Errorf("the containers sharing %s would not move to the same tag: rescan, or bump by hand", c.TagKey)
		}
		if !contains(p.Containers, c.Name) {
			p.Containers = append(p.Containers, c.Name)
		}
		moving = append(moving, c)
	}

	if group == containers.BumpNext {
		if !opts.ReadNotes {
			return errors.New("confirm you have read the release notes before bumping to the next release")
		}
		if opts.NoSnapshot && h.Kind != "node" {
			return errors.New("a bump to the next release always takes a snapshot")
		}
	}

	opts.Containers = opts.Containers[:0]
	for _, c := range moving {
		opts.Containers = append(opts.Containers, ContainerChange{
			ID: c.ID, Name: c.Name, Image: c.ImageRef, ImageID: c.ImageID, State: c.State,
			Project: c.Project, Service: c.Service, Dir: c.ComposeDir, Files: c.ComposeFiles,
		})
	}
	opts.BumpPlans = opts.BumpPlans[:0]
	for _, k := range containers.SortedKeys(plans) {
		sort.Strings(plans[k].Containers)
		opts.BumpPlans = append(opts.BumpPlans, *plans[k])
	}
	opts.AllEligible = false
	return nil
}

// planContainers returns the job's containers a plan moves.
func planContainers(opts Options, p BumpPlan) []ContainerChange {
	var out []ContainerChange
	for _, c := range opts.Containers {
		if contains(p.Containers, c.Name) {
			out = append(out, c)
		}
	}
	return out
}

// bumpProjects groups the job's containers by compose project and old
// image reference, each group moving to its new reference.
func bumpProjects(opts Options) ([]containers.BumpProject, error) {
	var out []containers.BumpProject
	idx := map[string]int{}
	for _, p := range opts.BumpPlans {
		for _, c := range planContainers(opts, p) {
			newRef, err := containers.RetagRef(c.Image, p.NewTag)
			if err != nil {
				return nil, fmt.Errorf("%s: %w", c.Name, err)
			}
			k := c.Project + " " + c.Image
			i, ok := idx[k]
			if !ok {
				i = len(out)
				idx[k] = i
				out = append(out, containers.BumpProject{
					ProjectUpdate: containers.ProjectUpdate{Project: c.Project, Dir: c.Dir, Files: c.Files},
					OldRef:        c.Image, NewRef: newRef,
				})
			}
			if out[i].NewRef != newRef {
				return nil, fmt.Errorf("%s would move to two tags", c.Image)
			}
			if !contains(out[i].Services, c.Service) {
				out[i].Services = append(out[i].Services, c.Service)
			}
		}
	}
	for i := range out {
		sort.Strings(out[i].Services)
	}
	return out, nil
}

// bumpEdits re-reads the files a bump changes, checks each token is still
// where the scan found it, and returns the new content of each file and
// the diffs to log. It also names each plan's backup.
func (r *Runner) bumpEdits(ctx context.Context, j *store.Job, opts *Options, contents map[string]containers.FileContent) ([]containers.BumpWrite, []string, error) {
	newData := map[string][]byte{}
	var order []string
	var diffs []string
	for i := range opts.BumpPlans {
		p := &opts.BumpPlans[i]
		cs := planContainers(*opts, *p)
		if len(cs) == 0 {
			return nil, nil, fmt.Errorf("plan for %s has no containers", p.Key)
		}
		var src containers.TagSource
		for n, c := range cs {
			s := containers.DetectTagSource(c.Files, c.Dir, c.Service, p.OldTag, contents)
			if s.Key() != p.Key || s.Kind != p.Source {
				note := s.Note
				if note == "" {
					note = "it is now set in " + s.Key()
				}
				return nil, nil, fmt.Errorf("the tag of %s moved since the scan (%s): nothing was changed; rescan first", c.Name, note)
			}
			if n == 0 {
				src = s
			}
		}
		fc := contents[p.File]
		data, ok := newData[p.File]
		if !ok {
			if fc.TooBig || len(fc.Data) > containers.MaxEditFile {
				return nil, nil, fmt.Errorf("%s is too large to edit", p.File)
			}
			data = fc.Data
			order = append(order, p.File)
		}
		out, diff, err := containers.EditTag(data, fc.Exists || ok, src, p.OldTag, p.NewTag)
		if err != nil {
			return nil, nil, fmt.Errorf("%s: %w", p.File, err)
		}
		newData[p.File] = out
		diffs = append(diffs, diff)
		p.Backup = p.File + ".labrat-" + strconv.FormatInt(j.ID, 10)
		p.Created = !fc.Exists
	}
	var writes []containers.BumpWrite
	for _, f := range order {
		writes = append(writes, containers.BumpWrite{
			Path: f, Backup: f + ".labrat-" + strconv.FormatInt(j.ID, 10),
			OldSum: containers.Sum(contents[f]), Content: newData[f],
		})
	}
	return writes, diffs, nil
}

// Bump script exits that mean the files were left as they were.
func bumpUnchanged(exit int) bool { return exit >= 30 && exit <= 35 }

// containerBump edits the tag token of each plan and recreates its
// services from the new image.
func (r *Runner) containerBump(ctx context.Context, j *store.Job, h *store.Host, opts Options) error {
	if len(opts.BumpPlans) == 0 {
		return errors.New("nothing to bump")
	}
	if opts.Bump == containers.BumpNext && opts.NoSnapshot && h.Kind != "node" {
		return errors.New("a bump to the next release always takes a snapshot")
	}
	t, err := r.containerTarget(ctx, j, h)
	if err != nil {
		return err
	}
	projs, err := bumpProjects(opts)
	if err != nil {
		return err
	}

	// The files are read without logging them: a .env holds secrets.
	var paths []string
	for _, c := range opts.Containers {
		paths = append(paths, c.Files...)
		paths = append(paths, containers.EnvFile(c.Dir))
	}
	paths = dedupe(paths)
	contents, err := r.readGuestFiles(ctx, t, paths)
	if err != nil {
		return fmt.Errorf("reading the compose files: %w", err)
	}
	writes, diffs, err := r.bumpEdits(ctx, j, &opts, contents)
	if err != nil {
		return err
	}
	var edit []string
	for _, w := range writes {
		edit = append(edit, w.Path)
	}

	pre, err := containers.BumpPreflightScript(projs, edit)
	if err != nil {
		return err
	}
	r.logf(ctx, j.ID, "preflight: checking compose, the files to edit and the current tags")
	res, err := r.runScript(ctx, j.ID, t, pre, 2*time.Minute)
	if err != nil {
		return fmt.Errorf("preflight: %w", err)
	}
	if res.Exit != 0 {
		return fmt.Errorf("preflight failed (exit %d): %s", res.Exit, tail(res.Stderr, 400))
	}
	script, err := containers.BumpScript(projs, writes)
	if err != nil {
		return err
	}
	if err := r.snapshot(ctx, j, h, opts, "pre-bump"); err != nil {
		return err
	}

	for _, d := range diffs {
		r.logf(ctx, j.ID, "edit %s", d)
	}
	for _, p := range projs {
		r.logf(ctx, j.ID, "%s: %s → %s (%s)", p.Project, p.OldRef, p.NewRef, strings.Join(p.Services, ", "))
	}
	res, runErr := r.runScript(ctx, j.ID, t, script, 30*time.Minute)
	if res != nil && bumpUnchanged(res.Exit) {
		for i := range opts.BumpPlans {
			opts.BumpPlans[i].Backup, opts.BumpPlans[i].Created = "", false
		}
		_ = r.Store.SetJobOptions(context.WithoutCancel(ctx), j.ID, opts)
		return fmt.Errorf("bump failed (exit %d), the files were left as they were: %s", res.Exit, tail(res.Stderr, 400))
	}
	if res != nil {
		old := containers.ParseOldImages(res.Stdout)
		for i := range opts.Containers {
			opts.Containers[i].OldImage = old[opts.Containers[i].Name]
		}
	}
	// Recorded even when the run errored: the files may have been edited.
	_ = r.Store.SetJobOptions(context.WithoutCancel(ctx), j.ID, opts)
	if runErr != nil {
		return fmt.Errorf("bump: %w (the original files are kept as *.labrat-%d)%s", runErr, j.ID, r.rollbackHint(ctx, j.ID))
	}
	return r.afterRecreate(ctx, j, h, t, &opts, res, " (roll back to restore the original files and tag)"+r.rollbackHint(ctx, j.ID))
}

func dedupe(xs []string) []string {
	var out []string
	seen := map[string]bool{}
	for _, x := range xs {
		if !seen[x] {
			seen[x] = true
			out = append(out, x)
		}
	}
	return out
}

// bumpRestores lists the files a finished bump changed.
func bumpRestores(opts Options) []containers.BumpRestore {
	var out []containers.BumpRestore
	seen := map[string]bool{}
	for _, p := range opts.BumpPlans {
		if p.Backup == "" || seen[p.File] {
			continue
		}
		seen[p.File] = true
		out = append(out, containers.BumpRestore{Path: p.File, Backup: p.Backup, Created: p.Created})
	}
	return out
}

// BumpRestoreNeedsConfirm reports whether rolling back a bump by restoring
// its files needs a second confirmation, and names the containers why.
func BumpRestoreNeedsConfirm(j *store.Job) []string {
	if j == nil || j.Kind != KindContainerBump {
		return nil
	}
	var out []string
	for _, c := range ParseOptions(j.Options).Containers {
		if containers.RestoreNeedsConfirm(c.Image) {
			out = append(out, c.Name)
		}
	}
	return out
}

// bumpRollback restores the files a bump changed and recreates its
// services from the old tag's image.
func (r *Runner) bumpRollback(ctx context.Context, j *store.Job, h *store.Host, src *store.Job) error {
	so := ParseOptions(src.Options)
	restores := bumpRestores(so)
	if len(restores) == 0 {
		return errors.New("the bump changed no files")
	}
	t, err := r.containerTarget(ctx, j, h)
	if err != nil {
		return err
	}
	projs := projects(so.Containers)
	script, err := containers.BumpRollbackScript(projs, restores)
	if err != nil {
		return err
	}
	if err := r.preflight(ctx, j.ID, t, projs); err != nil {
		return err
	}
	r.logf(ctx, j.ID, "restoring the files job %d changed and recreating %s", src.ID, strings.Join(names(so.Containers), ", "))
	res, err := r.runScript(ctx, j.ID, t, script, 15*time.Minute)
	if err != nil {
		return fmt.Errorf("rollback: %w", err)
	}
	if res.Exit == 36 {
		return fmt.Errorf("rollback failed: %s%s", tail(res.Stderr, 400), r.snapshotHint(src))
	}
	bad, herr := r.waitHealthy(ctx, j.ID, t, names(so.Containers))
	r.logf(ctx, j.ID, "rescanning")
	_, serr := r.scan(ctx, j.ID, h, false)
	switch {
	case res.Exit != 0:
		return degraded("rollback reported errors (exit %d)%s", res.Exit, r.snapshotHint(src))
	case herr != nil:
		return degraded("files restored but %v", herr)
	case len(bad) > 0:
		return degraded("not ready after the rollback: %s%s", strings.Join(bad, ", "), r.snapshotHint(src))
	case serr != nil:
		return degraded("files restored but the rescan failed: %v", serr)
	}
	return nil
}
