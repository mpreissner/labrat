package patch

import (
	"context"
	"errors"
	"fmt"
	"sort"
	"strings"
	"time"

	"github.com/mpreissner/labrat/internal/collect"
	"github.com/mpreissner/labrat/internal/containers"
	"github.com/mpreissner/labrat/internal/remote"
	"github.com/mpreissner/labrat/internal/store"
)

// Container job kinds.
const (
	KindContainerUpdate   = "container-update"
	KindContainerRollback = "container-rollback"
	KindContainerRemove   = "container-remove"
)

// IsContainerKind reports whether a job kind changes a host's containers.
func IsContainerKind(kind string) bool {
	return kind == KindContainerUpdate || kind == KindContainerRollback || kind == KindContainerRemove || kind == KindContainerBump || kind == KindContainerAdopt
}

// ContainerChange is one container in a container job, frozen at enqueue
// from the host's latest scan. An update fills OldImage (and NewImage after
// the rescan) so a rollback can put the old image back.
type ContainerChange struct {
	ID       string   `json:"id"`
	Name     string   `json:"name"`
	Image    string   `json:"image,omitempty"` // reference, e.g. postgres:16
	ImageID  string   `json:"image_id,omitempty"`
	State    string   `json:"state,omitempty"`
	Project  string   `json:"project,omitempty"`
	Service  string   `json:"service,omitempty"`
	Dir      string   `json:"dir,omitempty"`
	Files    []string `json:"files,omitempty"`
	OldImage string   `json:"old_image,omitempty"`
	NewImage string   `json:"new_image,omitempty"`
}

// How long a container update waits for recreated containers to become
// ready, and how often it looks. Tests shorten them.
var healthWait, healthPoll = 3 * time.Minute, 10 * time.Second

// ContainerEligibility is the update verdict for one scanned container.
func ContainerEligibility(c store.Container, excluded bool) containers.Eligibility {
	if e, stop := runtimeGate(c); stop {
		return e
	}
	cmp := containers.Compose{Project: c.Project, Service: c.Service, Dir: c.ComposeDir, Files: c.ComposeFiles, Missing: c.ComposeMissing}
	return containers.Eligible(c.UpdateClass, c.UpdateStatus, cmp, c.OptOut, excluded, containers.IsSelf(c.ImageRef), c.ImageRef)
}

// runtimeGate refuses what labrat cannot update yet: its own container and
// podman containers.
func runtimeGate(c store.Container) (containers.Eligibility, bool) {
	switch {
	case containers.IsSelf(c.ImageRef):
		return containers.Eligibility{Reason: SelfContainerReason}, true
	case c.Runtime == collect.RuntimePodman:
		return containers.Eligibility{Manual: true, Reason: PodmanReason}, true
	}
	return containers.Eligibility{}, false
}

// BulkSkip says why "update all eligible" leaves out a container that could
// be updated on its own, or "".
func BulkSkip(c store.Container) string {
	if a := containers.AssessUpdate(c.ImageRef, c.Escape); a.NoBulk {
		return "stateful image on the latest tag: update it on its own"
	}
	return ""
}

// freezeContainers resolves a container job's containers against the
// host's latest scan and checks each is allowed.
func (r *Runner) freezeContainers(ctx context.Context, h *store.Host, kind string, opts *Options) error {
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
	byID := map[string]store.Container{}
	for _, c := range scanned {
		byID[c.ID] = c
	}
	var pick []store.Container
	if kind == KindContainerUpdate && opts.AllEligible {
		for _, c := range scanned {
			if ContainerEligibility(c, excl[c.Name]).OK && BulkSkip(c) == "" {
				pick = append(pick, c)
			}
		}
		if len(pick) == 0 {
			return errors.New("no containers are eligible for a bulk update")
		}
	} else {
		if len(opts.Containers) == 0 {
			return errors.New("no containers selected")
		}
		seen := map[string]bool{}
		for _, want := range opts.Containers {
			c, ok := byID[want.ID]
			if !ok {
				return fmt.Errorf("container %s is not in the latest scan", firstNonEmpty(want.Name, want.ID))
			}
			if !seen[c.ID] {
				seen[c.ID] = true
				pick = append(pick, c)
			}
		}
	}

	var running []string
	for _, c := range pick {
		if r.IsSelfContainer(c) {
			return fmt.Errorf("%s: %s", c.Name, SelfContainerReason)
		}
		if c.Runtime == collect.RuntimePodman {
			return fmt.Errorf("%s: %s", c.Name, PodmanReason)
		}
		switch kind {
		case KindContainerUpdate:
			if e := ContainerEligibility(c, excl[c.Name]); !e.OK {
				return fmt.Errorf("%s cannot be updated: %s", c.Name, e.Reason)
			}
		case KindContainerRemove:
			if c.State == "running" || c.State == "restarting" || c.State == "paused" {
				running = append(running, c.Name)
			}
		}
	}
	if len(running) > 1 {
		return fmt.Errorf("remove running containers one at a time: %s", strings.Join(running, ", "))
	}
	if len(running) == 1 && opts.ConfirmName != running[0] {
		return fmt.Errorf("%s is running: type its name to confirm removing it", running[0])
	}

	opts.Containers = opts.Containers[:0]
	for _, c := range pick {
		opts.Containers = append(opts.Containers, ContainerChange{
			ID: c.ID, Name: c.Name, Image: c.ImageRef, ImageID: c.ImageID, State: c.State,
			Project: c.Project, Service: c.Service, Dir: c.ComposeDir, Files: c.ComposeFiles,
		})
	}
	opts.AllEligible = false
	return nil
}

// checkRollbackSource validates a container rollback's source job.
func (r *Runner) checkRollbackSource(ctx context.Context, h *store.Host, opts *Options) error {
	if opts.FromJob == 0 {
		return errors.New("name the container update to roll back")
	}
	src, err := r.Store.Job(ctx, opts.FromJob)
	if err != nil {
		return fmt.Errorf("container update %d: %w", opts.FromJob, err)
	}
	if src.HostID != h.ID || (src.Kind != KindContainerUpdate && src.Kind != KindContainerBump) {
		return errors.New("that job is not a container update or bump on this host")
	}
	if !src.Done() {
		return errors.New("that container job has not finished")
	}
	if src.Kind == KindContainerBump {
		if len(bumpRestores(ParseOptions(src.Options))) == 0 {
			return errors.New("that bump changed no files to restore")
		}
		if who := BumpRestoreNeedsConfirm(src); len(who) > 0 && !opts.ConfirmRestore {
			return fmt.Errorf("%s may have migrated data the old version cannot read: the guest snapshot is the safe rollback; confirm to restore the files anyway", strings.Join(who, ", "))
		}
		return nil
	}
	if len(rollbackSet(ParseOptions(src.Options).Containers)) == 0 {
		return errors.New("that container update recorded no old images to roll back to")
	}
	return nil
}

// CanRollBackContainers reports whether a finished container update
// recorded old images a container rollback can restore.
func CanRollBackContainers(j *store.Job) bool {
	if j == nil || !j.Done() {
		return false
	}
	switch j.Kind {
	case KindContainerBump:
		return len(bumpRestores(ParseOptions(j.Options))) > 0
	case KindContainerUpdate:
		return len(rollbackSet(ParseOptions(j.Options).Containers)) > 0
	}
	return false
}

// rollbackSet keeps the containers an update recorded an old image for.
func rollbackSet(cs []ContainerChange) []ContainerChange {
	var out []ContainerChange
	for _, c := range cs {
		if c.OldImage != "" && c.OldImage != c.NewImage {
			out = append(out, c)
		}
	}
	return out
}

// projects groups containers by compose project, services sorted.
func projects(cs []ContainerChange) []containers.ProjectUpdate {
	idx := map[string]int{}
	var out []containers.ProjectUpdate
	for _, c := range cs {
		i, ok := idx[c.Project]
		if !ok {
			i = len(out)
			idx[c.Project] = i
			out = append(out, containers.ProjectUpdate{Project: c.Project, Dir: c.Dir, Files: c.Files})
		}
		if !contains(out[i].Services, c.Service) {
			out[i].Services = append(out[i].Services, c.Service)
		}
	}
	for i := range out {
		sort.Strings(out[i].Services)
	}
	return out
}

func names(cs []ContainerChange) []string {
	out := make([]string, len(cs))
	for i, c := range cs {
		out[i] = c.Name
	}
	return out
}

// containerTarget resolves the host and checks it is still in scope.
func (r *Runner) containerTarget(ctx context.Context, j *store.Job, h *store.Host) (remote.Target, error) {
	if !h.InScope() {
		return remote.Target{}, errors.New("host is out of scope")
	}
	t, err := r.target(ctx, j.ID, h)
	if err != nil {
		return t, err
	}
	if t.Windows {
		return t, errors.New("container jobs need a Linux host")
	}
	return t, nil
}

// runScript runs a container job script and logs its output.
func (r *Runner) runScript(ctx context.Context, jobID int64, t remote.Target, script string, timeout time.Duration) (*remote.Result, error) {
	rctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	res, err := r.Remote.Run(rctx, t, script)
	if err != nil {
		return nil, err
	}
	var lines []string
	for _, l := range strings.Split(res.Stdout, "\n") {
		if !strings.HasPrefix(strings.TrimSpace(l), "@@") {
			lines = append(lines, l)
		}
	}
	r.logOutput(ctx, jobID, strings.Join(lines, "\n"), 300)
	if s := strings.TrimSpace(res.Stderr); s != "" {
		r.logf(ctx, jobID, "stderr: %s", tail(s, 2000))
	}
	return res, nil
}

// preflight checks compose and the config files before any snapshot.
func (r *Runner) preflight(ctx context.Context, jobID int64, t remote.Target, projs []containers.ProjectUpdate) error {
	script, err := containers.PreflightScript(projs)
	if err != nil {
		return err
	}
	r.logf(ctx, jobID, "preflight: checking compose and its config files")
	res, err := r.runScript(ctx, jobID, t, script, 2*time.Minute)
	if err != nil {
		return fmt.Errorf("preflight: %w", err)
	}
	if res.Exit != 0 {
		return fmt.Errorf("preflight failed (exit %d): %s", res.Exit, tail(res.Stderr, 400))
	}
	return nil
}

// waitHealthy polls the named containers until each is ready or can no
// longer become ready, or healthWait passes. It returns the ones not ready.
func (r *Runner) waitHealthy(ctx context.Context, jobID int64, t remote.Target, names []string) ([]string, error) {
	script, err := containers.HealthScript(names)
	if err != nil {
		return nil, err
	}
	r.logf(ctx, jobID, "waiting up to %s for %d containers to become ready", healthWait, len(names))
	deadline := time.Now().Add(healthWait)
	for {
		res, err := r.Remote.Run(ctx, t, script)
		var bad []string
		settled := err == nil
		if err == nil {
			hs := containers.ParseHealth(res.Stdout)
			for _, n := range names {
				h, ok := hs[n]
				if !ok {
					h = containers.Health{Status: "missing"}
				}
				if !h.Ready() {
					bad = append(bad, fmt.Sprintf("%s (%s)", n, strings.TrimSpace(h.Status+" "+h.Health)))
				}
				if !h.Settled() {
					settled = false
				}
			}
		}
		if settled || time.Now().After(deadline) {
			if err != nil {
				return nil, fmt.Errorf("health check: %w", err)
			}
			return bad, nil
		}
		select {
		case <-ctx.Done():
			return nil, ctx.Err()
		case <-time.After(healthPoll):
		}
	}
}

// containerUpdate pulls and recreates the job's containers under their
// current tags.
func (r *Runner) containerUpdate(ctx context.Context, j *store.Job, h *store.Host, opts Options) error {
	t, err := r.containerTarget(ctx, j, h)
	if err != nil {
		return err
	}
	projs := projects(opts.Containers)
	if err := r.preflight(ctx, j.ID, t, projs); err != nil {
		return err
	}
	script, err := containers.UpdateScript(projs)
	if err != nil {
		return err
	}
	if err := r.snapshot(ctx, j, h, opts, "pre-update"); err != nil {
		return err
	}

	r.logf(ctx, j.ID, "pulling and recreating: %s", strings.Join(names(opts.Containers), ", "))
	res, runErr := r.runScript(ctx, j.ID, t, script, 30*time.Minute)
	if res != nil {
		old := containers.ParseOldImages(res.Stdout)
		for i := range opts.Containers {
			opts.Containers[i].OldImage = old[opts.Containers[i].Name]
		}
		_ = r.Store.SetJobOptions(context.WithoutCancel(ctx), j.ID, opts)
	}
	if runErr != nil {
		return fmt.Errorf("update: %w%s", runErr, r.rollbackHint(ctx, j.ID))
	}
	return r.afterRecreate(ctx, j, h, t, &opts, res, r.containerRollbackHint(opts)+r.rollbackHint(ctx, j.ID))
}

// afterRecreate waits for a container job's recreated containers, rescans
// and records each container's new image. hint is added to a degraded
// result.
func (r *Runner) afterRecreate(ctx context.Context, j *store.Job, h *store.Host, t remote.Target, opts *Options, res *remote.Result, hint string) error {
	failed := res.Exit != 0
	bad, herr := r.waitHealthy(ctx, j.ID, t, names(opts.Containers))
	r.logf(ctx, j.ID, "rescanning")
	post, serr := r.scan(ctx, j.ID, h, false)
	if serr == nil {
		now := map[string]string{}
		for _, c := range post.Containers {
			now[c.Name] = c.ImageID
		}
		unchanged := 0
		for i := range opts.Containers {
			opts.Containers[i].NewImage = now[opts.Containers[i].Name]
			if opts.Containers[i].NewImage != "" && opts.Containers[i].NewImage == opts.Containers[i].OldImage {
				unchanged++
			}
		}
		_ = r.Store.SetJobOptions(context.WithoutCancel(ctx), j.ID, *opts)
		if unchanged > 0 {
			r.logf(ctx, j.ID, "%d containers still run their old image", unchanged)
		}
	}
	switch {
	case failed:
		return degraded("compose reported errors (exit %d)%s", res.Exit, hint)
	case herr != nil:
		return degraded("containers recreated but %v%s", herr, hint)
	case len(bad) > 0:
		return degraded("not ready after the change: %s%s", strings.Join(bad, ", "), hint)
	case serr != nil:
		return degraded("containers changed but the rescan failed: %v", serr)
	}
	r.logf(ctx, j.ID, "all %d containers are ready", len(opts.Containers))
	return nil
}

func (r *Runner) containerRollbackHint(opts Options) string {
	if len(rollbackSet(opts.Containers)) == 0 {
		return ""
	}
	return " (the old images are kept: roll back containers to restore them)"
}

// containerRollback retags the images a container update replaced and
// recreates those containers from them.
func (r *Runner) containerRollback(ctx context.Context, j *store.Job, h *store.Host, opts Options) error {
	src, err := r.Store.Job(ctx, opts.FromJob)
	if err != nil {
		return err
	}
	if src.Kind == KindContainerBump {
		return r.bumpRollback(ctx, j, h, src)
	}
	cs := rollbackSet(ParseOptions(src.Options).Containers)
	if len(cs) == 0 {
		return errors.New("the container update recorded no old images")
	}
	t, err := r.containerTarget(ctx, j, h)
	if err != nil {
		return err
	}
	projs := projects(cs)
	var retags []containers.Retag
	seen := map[string]bool{}
	for _, c := range cs {
		if k := c.OldImage + " " + c.Image; !seen[k] {
			seen[k] = true
			retags = append(retags, containers.Retag{ImageID: c.OldImage, Ref: c.Image})
		}
	}
	script, err := containers.RollbackScript(projs, retags)
	if err != nil {
		return err
	}
	if err := r.preflight(ctx, j.ID, t, projs); err != nil {
		return err
	}
	r.logf(ctx, j.ID, "restoring the images job %d replaced: %s", src.ID, strings.Join(names(cs), ", "))
	res, err := r.runScript(ctx, j.ID, t, script, 15*time.Minute)
	if err != nil {
		return fmt.Errorf("rollback: %w", err)
	}
	bad, herr := r.waitHealthy(ctx, j.ID, t, names(cs))
	r.logf(ctx, j.ID, "rescanning")
	_, serr := r.scan(ctx, j.ID, h, false)
	switch {
	case res.Exit != 0:
		return degraded("rollback reported errors (exit %d)%s", res.Exit, r.snapshotHint(src))
	case herr != nil:
		return degraded("containers restored but %v", herr)
	case len(bad) > 0:
		return degraded("not ready after the rollback: %s%s", strings.Join(bad, ", "), r.snapshotHint(src))
	case serr != nil:
		return degraded("containers restored but the rescan failed: %v", serr)
	}
	return nil
}

func (r *Runner) snapshotHint(src *store.Job) string {
	if src.Snapshot == "" {
		return ""
	}
	return " (snapshot " + src.Snapshot + " from the update is available)"
}

// containerRemove removes the job's containers, and their images when asked
// and unused. Volumes are kept.
func (r *Runner) containerRemove(ctx context.Context, j *store.Job, h *store.Host, opts Options) error {
	t, err := r.containerTarget(ctx, j, h)
	if err != nil {
		return err
	}
	targets := make([]containers.RemoveTarget, len(opts.Containers))
	for i, c := range opts.Containers {
		if containers.IsSelf(c.Image) || r.Self().ContainerID == c.ID {
			return fmt.Errorf("%s: %s", c.Name, SelfContainerReason)
		}
		targets[i] = containers.RemoveTarget{ID: c.ID, Name: c.Name, ImageID: c.ImageID}
	}
	script, err := containers.RemoveScript(targets, opts.RemoveImages)
	if err != nil {
		return err
	}
	if err := r.snapshot(ctx, j, h, opts, "pre-removal"); err != nil {
		return err
	}
	r.logf(ctx, j.ID, "removing %s (volumes are kept)", strings.Join(names(opts.Containers), ", "))
	res, err := r.runScript(ctx, j.ID, t, script, 10*time.Minute)
	if err != nil {
		return fmt.Errorf("remove: %w%s", err, r.rollbackHint(ctx, j.ID))
	}
	removed := containers.ParseRemoved(res.Stdout)
	r.logf(ctx, j.ID, "removed %d of %d containers", len(removed), len(opts.Containers))
	r.logf(ctx, j.ID, "rescanning")
	_, serr := r.scan(ctx, j.ID, h, false)
	switch {
	case res.Exit != 0:
		return degraded("some containers could not be removed%s", r.rollbackHint(ctx, j.ID))
	case serr != nil:
		return degraded("containers removed but the rescan failed: %v", serr)
	}
	return nil
}
