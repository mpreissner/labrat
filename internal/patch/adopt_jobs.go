package patch

import (
	"context"
	"errors"
	"fmt"
	"path"
	"sort"
	"strings"
	"time"

	"github.com/mpreissner/labrat/internal/containers"
	"github.com/mpreissner/labrat/internal/remote"
	"github.com/mpreissner/labrat/internal/store"
)

// KindContainerAdopt converts a container started with docker run into a
// compose project that recreates it.
const KindContainerAdopt = "container-adopt"

// SettingAdoptDir is where adopted compose projects are written.
const SettingAdoptDir = "adopt_dir"

// AdoptPlan is a conversion's target, frozen at enqueue. ConfigHash is the
// hash the preview showed: the job refuses a container that changed since.
// WasRunning and Restart are recorded by the job before it stops anything.
type AdoptPlan struct {
	ContainerID string `json:"container_id"`
	Name        string `json:"name"`
	Project     string `json:"project"`
	Dir         string `json:"dir"`
	ConfigHash  string `json:"config_hash"`
	WasRunning  bool   `json:"was_running,omitempty"`
	Restart     string `json:"restart,omitempty"`
}

// AdoptBase is the directory adopted projects go under.
func (r *Runner) AdoptBase(ctx context.Context) string {
	d := strings.TrimSpace(r.Store.Setting(ctx, SettingAdoptDir))
	if d == "" || !path.IsAbs(d) || path.Clean(d) == "/" {
		return containers.DefaultAdoptDir
	}
	return path.Clean(d)
}

// AdoptEligibility is the conversion verdict for one scanned container.
func (r *Runner) AdoptEligibility(c store.Container, excluded bool) containers.Eligibility {
	return containers.AdoptEligible(c.Runtime, c.Project, c.Owner, r.IsSelfContainer(c), c.OptOut, excluded)
}

// AdoptPreview is what the conversion dialog shows: the compose file, the
// environment's variable names (never their values), where it goes and
// what stops it.
type AdoptPreview struct {
	ID, Name, Project, Dir string
	Compose                string
	EnvKeys                []string
	Ignored                []string
	Blockers               []string
	Problem                string // a host-side reason it cannot run now
	Hash                   string
	Running                bool
}

// OK reports whether the conversion can be queued.
func (p *AdoptPreview) OK() bool { return len(p.Blockers) == 0 && p.Problem == "" }

// resolveAdopt finds a container in the host's latest scan and checks it
// may be converted.
func (r *Runner) resolveAdopt(ctx context.Context, h *store.Host, cid string) (store.Container, error) {
	if h.LastScanID == 0 {
		return store.Container{}, errors.New("host has not been scanned")
	}
	scanned, err := r.Store.Containers(ctx, h.LastScanID)
	if err != nil {
		return store.Container{}, err
	}
	excl, err := r.Store.ContainerExclusions(ctx, h.ID)
	if err != nil {
		return store.Container{}, err
	}
	for _, c := range scanned {
		if c.ID != cid {
			continue
		}
		if e := r.AdoptEligibility(c, excl[c.Name]); !e.OK {
			return c, fmt.Errorf("%s cannot be converted: %s", c.Name, e.Reason)
		}
		return c, nil
	}
	return store.Container{}, errors.New("the container is not in the latest scan")
}

// adoptFetch reads the container, its image, the log driver, compose and
// the project directory from the host. The output holds the environment:
// it is never logged.
func (r *Runner) adoptFetch(ctx context.Context, t remote.Target, id, dir string) (*containers.Adoption, containers.AdoptFacts, error) {
	script, err := containers.AdoptFetchScript(id, dir)
	if err != nil {
		return nil, containers.AdoptFacts{}, err
	}
	rctx, cancel := context.WithTimeout(ctx, 2*time.Minute)
	defer cancel()
	res, err := r.Remote.Run(rctx, t, script)
	if err != nil {
		return nil, containers.AdoptFacts{}, err
	}
	if res.Exit != 0 {
		return nil, containers.AdoptFacts{}, fmt.Errorf("could not inspect the container (exit %d)", res.Exit)
	}
	facts, err := containers.ParseAdoptFacts(res.Stdout)
	if err != nil {
		return nil, facts, err
	}
	a, err := containers.MapRun(facts.Container, facts.Image, facts.LogDriver)
	if err != nil {
		return nil, facts, err
	}
	return a, facts, nil
}

// PreviewAdopt reads a container live and shows what converting it would
// write.
func (r *Runner) PreviewAdopt(ctx context.Context, h *store.Host, cid string) (*AdoptPreview, error) {
	if !h.InScope() {
		return nil, errors.New("host is out of scope")
	}
	c, err := r.resolveAdopt(ctx, h, cid)
	if err != nil {
		return nil, err
	}
	project := containers.ProjectName(c.Name)
	dir, err := containers.AdoptDir(r.AdoptBase(ctx), project)
	if err != nil {
		return nil, err
	}
	t, err := r.target(ctx, 0, h)
	if err != nil {
		return nil, err
	}
	if t.Windows {
		return nil, errors.New("container jobs need a Linux host")
	}
	a, facts, err := r.adoptFetch(ctx, t, c.ID, dir)
	if err != nil {
		return nil, err
	}
	p := &AdoptPreview{
		ID: a.ID, Name: a.Name, Project: project, Dir: dir, EnvKeys: a.EnvKeys(),
		Ignored: a.Ignored, Blockers: a.Blockers, Hash: a.Hash, Running: a.Running,
		Compose: string(containers.ComposeFile(project, a, time.Now())),
	}
	if err := facts.Check(a.ImageID); err != nil {
		p.Problem = err.Error()
	}
	return p, nil
}

// freezeAdopt validates a conversion request against the latest scan.
func (r *Runner) freezeAdopt(ctx context.Context, h *store.Host, opts *Options) error {
	p := opts.Adopt
	if p == nil || p.ContainerID == "" {
		return errors.New("no container selected")
	}
	if !containers.ValidHash(p.ConfigHash) {
		return errors.New("open the conversion preview first")
	}
	c, err := r.resolveAdopt(ctx, h, p.ContainerID)
	if err != nil {
		return err
	}
	project := containers.ProjectName(c.Name)
	dir, err := containers.AdoptDir(r.AdoptBase(ctx), project)
	if err != nil {
		return err
	}
	opts.Adopt = &AdoptPlan{ContainerID: c.ID, Name: c.Name, Project: project, Dir: dir, ConfigHash: p.ConfigHash}
	opts.ScanID = h.LastScanID
	opts.Containers = []ContainerChange{{
		ID: c.ID, Name: c.Name, Image: c.ImageRef, ImageID: c.ImageID, State: c.State,
	}}
	return nil
}

// redactor hides environment values in text that is about to be logged.
func redactor(env map[string]string) func(string) string {
	var vals []string
	for _, v := range env {
		if len(v) >= 3 {
			vals = append(vals, v)
		}
	}
	sort.Slice(vals, func(i, j int) bool { return len(vals[i]) > len(vals[j]) })
	return func(s string) string {
		for _, v := range vals {
			s = strings.ReplaceAll(s, v, "••••")
		}
		return s
	}
}

// adoptRun runs a conversion script whose output may hold the environment:
// only stderr is logged, redacted and cut short.
func (r *Runner) adoptRun(ctx context.Context, jobID int64, t remote.Target, script string, timeout time.Duration, redact func(string) string, logStdout bool) (*remote.Result, error) {
	rctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	res, err := r.Remote.Run(rctx, t, script)
	if err != nil {
		return nil, err
	}
	if logStdout {
		r.logOutput(ctx, jobID, redact(res.Stdout), 200)
	}
	if s := strings.TrimSpace(res.Stderr); s != "" {
		r.logf(ctx, jobID, "stderr: %s", tail(redact(s), 1500))
	}
	return res, nil
}

// containerAdopt converts a docker run container to compose: it checks the
// generated project reproduces the container before stopping anything,
// swaps the original for the compose service, verifies it and removes the
// original. Any failure after the swap puts the original back.
func (r *Runner) containerAdopt(ctx context.Context, j *store.Job, h *store.Host, opts Options) error {
	p := opts.Adopt
	if p == nil {
		return errors.New("the job names no container")
	}
	t, err := r.containerTarget(ctx, j, h)
	if err != nil {
		return err
	}

	// Stage A: read the container again and check nothing moved.
	r.logf(ctx, j.ID, "reading %s", p.Name)
	a, facts, err := r.adoptFetch(ctx, t, p.ContainerID, p.Dir)
	if err != nil {
		return fmt.Errorf("inspect: %w", err)
	}
	if r.Self().ContainerID == a.ID {
		return errors.New(SelfContainerReason)
	}
	if len(a.Blockers) > 0 {
		return fmt.Errorf("cannot be converted: %s", strings.Join(a.Blockers, "; "))
	}
	if a.Hash != p.ConfigHash {
		return errors.New("the container changed since the preview: open the preview again")
	}
	if err := facts.Check(a.ImageID); err != nil {
		return err
	}
	for _, n := range a.Ignored {
		r.logf(ctx, j.ID, "left out: %s", n)
	}
	p.WasRunning, p.Restart = a.Running, a.Restart
	_ = r.Store.SetJobOptions(context.WithoutCancel(ctx), j.ID, opts)
	tgt := containers.AdoptTarget{ID: a.ID, Name: a.Name, Project: p.Project, Dir: p.Dir, JobID: j.ID, Restart: a.Restart, Running: a.Running}
	redact := redactor(a.Env)
	yml := containers.ComposeFile(p.Project, a, time.Now())
	check, err := containers.AdoptCheckScript(tgt, yml, containers.EnvFileContent(a.Env))
	if err != nil {
		return err
	}
	discard, err := containers.AdoptDiscardScript(tgt)
	if err != nil {
		return err
	}
	swap, err := containers.AdoptSwapScript(tgt)
	if err != nil {
		return err
	}

	if err := r.snapshot(ctx, j, h, opts, "pre-adopt"); err != nil {
		return err
	}

	// Stage B: write the project and prove it reproduces the container
	// with a check container that is created, inspected and removed.
	r.logf(ctx, j.ID, "writing %s and checking it with a throwaway container (%d environment variables go to %s, mode 0600)", p.Dir, len(a.Env), containers.AdoptEnvFile)
	fail := func(format string, args ...any) error {
		if res, err := r.adoptRun(context.WithoutCancel(ctx), j.ID, t, discard, time.Minute, redact, false); err != nil || res.Exit != 0 {
			r.logf(ctx, j.ID, "could not remove the files written to %s", p.Dir)
		}
		return fmt.Errorf(format, args...)
	}
	res, err := r.adoptRun(ctx, j.ID, t, check, 5*time.Minute, redact, false)
	if err != nil {
		return fail("check: %v", err)
	}
	switch res.Exit {
	case 0:
	case 50:
		return fail("could not write %s", p.Dir)
	case 51:
		return fail("compose rejected the generated file")
	case 52:
		return fail("the check container could not be created from the generated file")
	default:
		return fail("check failed (exit %d)", res.Exit)
	}
	b, err := containers.MapRun(containers.ParseAdoptCheck(res.Stdout), facts.Image, facts.LogDriver)
	if err != nil {
		return fail("check: %v", err)
	}
	if d := append(containers.Diff(&a.Service, &b.Service), envDiff(a.Env, b.Env)...); len(d) > 0 {
		return fail("the generated file does not reproduce the container: %s differ; nothing was stopped", strings.Join(d, ", "))
	}
	r.logf(ctx, j.ID, "the check container matches the original")

	// Stage C: park the original and start the compose service.
	rollback := func(why string) error {
		r.logf(ctx, j.ID, "%s: putting the original back", why)
		script, err := containers.AdoptRollbackScript(tgt)
		if err == nil {
			var res *remote.Result
			res, err = r.adoptRun(context.WithoutCancel(ctx), j.ID, t, script, 5*time.Minute, redact, true)
			if err == nil && res.Exit != 0 {
				err = fmt.Errorf("exit %d", res.Exit)
			}
		}
		_, _ = r.scan(context.WithoutCancel(ctx), j.ID, h, false)
		if err != nil {
			return fmt.Errorf("%s, and restoring the original failed (%v): it is parked as %s%s", why, err, tgt.ParkedName(), r.rollbackHint(ctx, j.ID))
		}
		return fmt.Errorf("%s: the original was restored and the project moved to %s.failed-%d", why, p.Dir, j.ID)
	}
	res, err = r.adoptRun(ctx, j.ID, t, swap, 10*time.Minute, redact, true)
	switch {
	case err != nil:
		return rollback(fmt.Sprintf("swap: %v", err))
	case res.Exit >= 60 && res.Exit <= 62:
		return rollback(fmt.Sprintf("could not stop the original (exit %d)", res.Exit))
	case res.Exit != 0:
		return rollback(fmt.Sprintf("compose could not start the service (exit %d)", res.Exit))
	}

	// Stage D: wait for it and compare what runs with the original.
	if a.Running {
		bad, herr := r.waitHealthy(ctx, j.ID, t, []string{a.Name})
		switch {
		case herr != nil:
			return rollback(herr.Error())
		case len(bad) > 0:
			return rollback("not ready: " + strings.Join(bad, ", "))
		}
	}
	insp, err := containers.InspectScript(a.Name)
	if err != nil {
		return rollback(err.Error())
	}
	res, err = r.adoptRun(ctx, j.ID, t, insp, time.Minute, redact, false)
	if err != nil || res.Exit != 0 {
		return rollback("could not inspect the compose container")
	}
	n, err := containers.MapRun([]byte(res.Stdout), facts.Image, facts.LogDriver)
	if err != nil {
		return rollback(err.Error())
	}
	if d := append(containers.Diff(&a.Service, &n.Service), envDiff(a.Env, n.Env)...); len(d) > 0 {
		return rollback("the compose container differs from the original: " + strings.Join(d, ", "))
	}

	// Stage E: remove the parked original and rescan.
	finish, err := containers.AdoptFinishScript(tgt)
	if err != nil {
		return err
	}
	res, err = r.adoptRun(ctx, j.ID, t, finish, 2*time.Minute, redact, true)
	finishErr := err != nil || res.Exit != 0
	r.logf(ctx, j.ID, "rescanning")
	_, serr := r.scan(ctx, j.ID, h, false)
	switch {
	case finishErr:
		return degraded("%s now runs under compose in %s, but the parked original %s could not be removed", a.Name, p.Dir, tgt.ParkedName())
	case serr != nil:
		return degraded("%s now runs under compose, but the rescan failed: %v", a.Name, serr)
	}
	r.logf(ctx, j.ID, "%s now runs under compose in %s", a.Name, p.Dir)
	return nil
}

// envDiff names the environment variables that differ, prefixed so they
// read as such in a job message.
func envDiff(a, b map[string]string) []string {
	d := containers.DiffEnv(a, b)
	for i := range d {
		d[i] = "environment " + d[i]
	}
	return d
}
