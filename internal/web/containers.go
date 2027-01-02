package web

import (
	"context"
	"net/http"
	"strconv"
	"strings"

	"github.com/mpreissner/labrat/internal/containers"
	"github.com/mpreissner/labrat/internal/patch"
	"github.com/mpreissner/labrat/internal/store"
)

// containerView is a scanned container with what the UI offers for it.
type containerView struct {
	store.Container
	Elig containers.Eligibility
	// Bulk says why "update eligible containers" leaves it out, or "".
	Bulk     string
	Risk     containers.UpdateRisk
	Warnings []string // rebuild warnings for custom images
	Orphan   string   // why it looks like a leftover, or ""
	Excluded bool
	Self     bool // labrat's own container: never updated or removed here
	Running  bool
	// Adopt: whether it can be converted to a compose deployment.
	Adopt containers.Eligibility
	// Version bumps: the verdict and risk of moving to the patch and the
	// next release tag, and where to read the release notes.
	PatchElig, NextElig containers.Eligibility
	PatchRisk, NextRisk containers.UpdateRisk
	ReleaseNotes        string
	// Hold: why the fixes its image's vulns have upstream cannot reach it
	// now, or "" when an update applies them or it has none.
	Hold string
}

// HasTags: the scan found a newer version tag of any kind.
func (v containerView) HasTags() bool {
	return v.TagPatch != "" || v.TagNext != "" || v.TagMajor != ""
}

// Removable: a leftover labrat offers to remove in bulk (not running).
func (v containerView) Removable() bool {
	return v.Orphan != "" && !v.Running && !v.Self
}

func viewContainer(c store.Container, excluded, self bool) containerView {
	v := containerView{
		Container: c,
		Elig:      patch.ContainerEligibility(c, excluded),
		Risk:      containers.AssessUpdate(c.ImageRef, c.Escape),
		Orphan:    containers.OrphanReason(c.State, c.ComposeMissing),
		Excluded:  excluded,
		Self:      self,
		Running:   c.State == "running" || c.State == "restarting" || c.State == "paused",
	}
	if c.Fixable > 0 {
		v.Hold = patch.ContainerHold(c)
	}
	if v.Elig.OK {
		v.Bulk = patch.BulkSkip(c)
	}
	if v.HasTags() {
		v.PatchElig = patch.BumpEligibility(c, excluded, containers.BumpPatch)
		v.NextElig = patch.BumpEligibility(c, excluded, containers.BumpNext)
		v.PatchRisk = patch.BumpRisk(c, containers.BumpPatch)
		v.NextRisk = patch.BumpRisk(c, containers.BumpNext)
		v.ReleaseNotes = containers.ReleaseNotesURL(c.ImageSource)
	}
	if c.UpdateClass == containers.ClassCustom {
		v.Warnings = containers.RebuildWarnings(c.Fixable, c.BaseName, c.BaseMoved)
	}
	return v
}

func (s *Server) containerViews(ctx context.Context, hostID string, cs []store.Container) ([]containerView, error) {
	excl, err := s.Store.ContainerExclusions(ctx, hostID)
	if err != nil {
		return nil, err
	}
	out := make([]containerView, len(cs))
	for i, c := range cs {
		out[i] = viewContainer(c, excl[c.Name], s.Runner.IsSelfContainer(c))
		out[i].Adopt = s.Runner.AdoptEligibility(c, excl[c.Name])
	}
	return out, nil
}

// containerSummary counts what the host's containers tab offers in bulk.
type containerSummary struct {
	Eligible  int      // in a bulk update
	Skipped   []string // "name: reason" for containers updatable only on their own
	Removable int
	Patchable int // in a bulk patch bump
	Adoptable int // docker run containers that can be brought under compose
}

func summarizeContainers(vs []containerView) containerSummary {
	var sum containerSummary
	for _, v := range vs {
		switch {
		case v.Elig.OK && v.Bulk == "":
			sum.Eligible++
		case v.Elig.OK:
			sum.Skipped = append(sum.Skipped, v.Name+": "+v.Bulk)
		}
		if v.Removable() {
			sum.Removable++
		}
		if v.PatchElig.OK {
			sum.Patchable++
		}
		if v.Adopt.OK {
			sum.Adoptable++
		}
	}
	return sum
}

// containerOptions reads a container job's form fields: cid (repeatable),
// all_eligible, remove_images, from_job, bump, read_notes and
// confirm_restore.
func containerOptions(r *http.Request, opts *patch.Options) {
	_ = r.ParseForm()
	for _, id := range r.Form["cid"] {
		if id = strings.TrimSpace(id); id != "" {
			opts.Containers = append(opts.Containers, patch.ContainerChange{ID: id})
		}
	}
	opts.AllEligible = r.FormValue("all_eligible") == "1"
	opts.RemoveImages = r.FormValue("remove_images") == "1"
	opts.FromJob, _ = strconv.ParseInt(r.FormValue("from_job"), 10, 64)
	opts.Bump = r.FormValue("bump")
	opts.ReadNotes = r.FormValue("read_notes") == "1"
	opts.ConfirmRestore = r.FormValue("confirm_restore") == "1"
}

// needsSnapshotAck: skipping the snapshot of these jobs must be confirmed.
func needsSnapshotAck(kind string) bool {
	return kind == patch.KindApply || kind == patch.KindContainerUpdate || kind == patch.KindContainerRemove ||
		kind == patch.KindContainerBump || kind == patch.KindContainerAdopt
}

// setContainerExcluded excludes or includes a container of the host's
// latest scan, by name, from container updates.
func (s *Server) setContainerExcluded(ctx context.Context, hostID, cid string, excluded bool) (string, error) {
	h, err := s.Store.Host(ctx, hostID)
	if err != nil {
		return "", err
	}
	if h.Scan == nil {
		return "", store.ErrNotFound
	}
	cs, err := s.Store.Containers(ctx, h.Scan.ID)
	if err != nil {
		return "", err
	}
	for _, c := range cs {
		if c.ID == cid {
			return c.Name, s.Store.SetContainerExcluded(ctx, hostID, c.Name, excluded)
		}
	}
	return "", store.ErrNotFound
}
