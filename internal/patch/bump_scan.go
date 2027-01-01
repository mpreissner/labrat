package patch

import (
	"context"
	"fmt"
	"time"

	"github.com/mpreissner/labrat/internal/containers"
	"github.com/mpreissner/labrat/internal/remote"
	"github.com/mpreissner/labrat/internal/store"
)

const readFilesTimeout = time.Minute

// tagCandidates fills in the newer version tags of each compose-managed
// off-the-shelf container, and where its tag is set. The compose files and
// .env are read straight through Remote.Run, never through the job log:
// .env holds secrets. Only the parsed results are stored.
func (r *Runner) tagCandidates(ctx context.Context, t remote.Target, rows []store.Container) (warnings []string) {
	if r.Registry == nil {
		return nil
	}
	var want []int
	var paths []string
	seenPath := map[string]bool{}
	addPath := func(p string) {
		if !seenPath[p] {
			seenPath[p] = true
			paths = append(paths, p)
		}
	}
	failed := map[string]bool{} // repositories whose tags could not be listed
	for i := range rows {
		c := &rows[i]
		cmp := containers.Compose{Project: c.Project, Service: c.Service, Dir: c.ComposeDir, Files: c.ComposeFiles, Missing: c.ComposeMissing}
		if c.UpdateClass != containers.ClassOffShelf || !cmp.Managed() || cmp.Missing {
			continue
		}
		ref, err := containers.ParseRef(c.ImageRef)
		if err != nil || ref.Digest != "" || !containers.VersionTag(ref.Tag) {
			continue
		}
		repo := ref.Registry + "/" + ref.Repo
		if failed[repo] {
			continue
		}
		tags, err := r.Registry.Tags(ctx, ref)
		if err != nil {
			failed[repo] = true
			warnings = append(warnings, fmt.Sprintf("containers: listing tags of %s failed: %s", repo, tail(err.Error(), 200)))
			continue
		}
		cand := containers.GroupTags(ref.Tag, tags)
		c.TagPatch, c.TagNext, c.TagMajor = cand.Patch, cand.Next, cand.Major
		if cand.Patch == "" && cand.Next == "" {
			continue // major only: manual, the source does not matter
		}
		want = append(want, i)
		for _, f := range c.ComposeFiles {
			addPath(f)
		}
		addPath(containers.EnvFile(c.ComposeDir))
	}
	if len(want) == 0 {
		return warnings
	}
	contents, err := r.readGuestFiles(ctx, t, paths)
	if err != nil {
		for _, i := range want {
			rows[i].TagSource, rows[i].TagNote = containers.SourceManual, containers.ManualSource+" (the compose files could not be read)"
		}
		return append(warnings, "containers: reading compose files failed: "+tail(err.Error(), 200))
	}
	for _, i := range want {
		c := &rows[i]
		ref, _ := containers.ParseRef(c.ImageRef)
		src := containers.DetectTagSource(c.ComposeFiles, c.ComposeDir, c.Service, ref.Tag, contents)
		c.TagSource, c.TagFile, c.TagVar, c.TagKey, c.TagNote = src.Kind, src.File, src.Var, src.Key(), src.Note
	}
	return warnings
}

// readGuestFiles reads small text files from a guest without logging them.
func (r *Runner) readGuestFiles(ctx context.Context, t remote.Target, paths []string) (map[string]containers.FileContent, error) {
	script, err := containers.ReadFilesScript(paths)
	if err != nil {
		return nil, err
	}
	ctx, cancel := context.WithTimeout(ctx, readFilesTimeout)
	defer cancel()
	res, err := r.Remote.Run(ctx, t, script)
	if err != nil {
		return nil, err
	}
	if res.Exit != 0 {
		return nil, fmt.Errorf("exit %d: %s", res.Exit, tail(res.Stderr, 200))
	}
	return containers.ParseFiles(res.Stdout), nil
}
