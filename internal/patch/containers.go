package patch

import (
	"context"
	"fmt"
	"strings"
	"time"

	"github.com/mpreissner/labrat/internal/collect"
	"github.com/mpreissner/labrat/internal/containers"
	"github.com/mpreissner/labrat/internal/remote"
	"github.com/mpreissner/labrat/internal/store"
)

// Container scan modes (setting "containers").
const (
	ContainersFull     = "full"     // discover, check for newer images, and match CVEs
	ContainersDiscover = "discover" // discover and check for newer images only
	ContainersOff      = "off"
)

const (
	sbomsPerScan    = 10               // new SBOMs built per host scan; the rest wait for later scans
	sbomTimeout     = 10 * time.Minute // one image
	sbomRetryAfter  = 24 * time.Hour   // after a failed SBOM
	rematchAfter    = time.Hour        // trivy's DB updates every few hours
	matchTimeout    = 20 * time.Minute // the first match downloads the DB
	imageRetention  = 30 * 24 * time.Hour
	vulnDetailFresh = 7 * 24 * time.Hour
)

// SettingOwnNamespaces lists registry namespaces (one per line) whose images
// are built in-house: they are never updated in place, only flagged for a
// rebuild.
const SettingOwnNamespaces = "containers_own_namespaces"

// ContainerMode returns the configured container scan mode.
func (r *Runner) ContainerMode(ctx context.Context) string {
	switch m := r.Store.Setting(ctx, "containers"); m {
	case ContainersDiscover, ContainersOff:
		return m
	}
	return ContainersFull
}

// TrivyImage returns the image hosts run to build SBOMs.
func (r *Runner) TrivyImage(ctx context.Context) string {
	if s := strings.TrimSpace(r.Store.Setting(ctx, "trivy_image")); s != "" && containers.ValidTrivyImage(s) {
		return s
	}
	return containers.DefaultTrivyImage
}

// scanContainers records a Docker host's containers, checks their images for
// newer builds and matches the images against trivy's vulnerability data. It
// never fails the scan: problems come back as warnings.
func (r *Runner) scanContainers(ctx context.Context, jobID, scanID int64, t remote.Target, cr *collect.Result) (warnings []string) {
	mode := r.ContainerMode(ctx)
	if mode == ContainersOff || !cr.Docker || t.Windows {
		return nil
	}
	if cr.ContainerError != "" {
		warnings = append(warnings, "containers: "+cr.ContainerError)
	}
	if len(cr.Containers) == 0 {
		return warnings
	}

	imgs := map[string]collect.Image{}
	var meta []store.ContainerImage
	for _, im := range cr.Images {
		imgs[im.ID] = im
		meta = append(meta, store.ContainerImage{ID: im.ID, RepoTags: im.RepoTags, RepoDigests: im.RepoDigests, Platform: im.Platform,
			Created: im.Created, BaseName: im.BaseName, BaseDigest: im.BaseDigest, Source: im.Source, Title: im.Title, Runtime: im.Runtime})
	}
	for _, c := range cr.Containers {
		if _, ok := imgs[c.ImageID]; !ok { // image vanished between the two docker calls
			imgs[c.ImageID] = collect.Image{ID: c.ImageID, Runtime: c.Runtime}
			meta = append(meta, store.ContainerImage{ID: c.ImageID, Runtime: c.Runtime})
		}
	}
	if err := r.Store.PutImages(ctx, meta); err != nil {
		return append(warnings, "containers: "+err.Error())
	}

	// Newer image published under the same tag?
	type key struct{ ref, id string }
	checked := map[key][3]string{}
	statusCount := map[string]int{}
	ownNS := containers.ParseNamespaces(r.Store.Setting(ctx, SettingOwnNamespaces))
	baseMoved := map[string]bool{} // image ID → its base image has a newer build
	rows := make([]store.Container, 0, len(cr.Containers))
	for _, c := range cr.Containers {
		k := key{c.ImageRef, c.ImageID}
		res, ok := checked[k]
		if !ok {
			res = [3]string{containers.StatusUnknown, "", "update check not configured"}
			if r.Registry != nil {
				res[0], res[1], res[2] = r.Registry.Status(ctx, c.ImageRef, imgs[c.ImageID].RepoDigests)
			}
			checked[k] = res
		}
		statusCount[res[0]]++
		im := imgs[c.ImageID]
		class, reason := containers.Classify(c.ImageRef, im.RepoDigests, res[0], ownNS)
		moved, seen := baseMoved[c.ImageID]
		if !seen && class == containers.ClassCustom && im.BaseName != "" && im.BaseDigest != "" && r.Registry != nil {
			var err error
			if moved, err = r.Registry.BaseMoved(ctx, im.BaseName, im.BaseDigest); err != nil {
				moved = false
			}
			baseMoved[c.ImageID] = moved
		}
		rows = append(rows, store.Container{
			ID: c.ID, Name: c.Name, ImageRef: c.ImageRef, ImageID: c.ImageID, State: c.State, Project: c.Project, Service: c.Service,
			UpdateStatus: res[0], RemoteDigest: res[1], UpdateDetail: res[2], Escape: c.Escape,
			UpdateClass: class, ClassReason: reason, ComposeDir: c.ComposeDir, ComposeFiles: c.ComposeFiles,
			ComposeMissing: c.ComposeMissing, OptOut: strings.EqualFold(strings.TrimSpace(c.UpdateLabel), "false"), BaseMoved: moved,
			Runtime: c.Runtime, SystemdUnit: c.SystemdUnit, AutoUpdate: c.AutoUpdate, Owner: c.Owner,
		})
	}
	warnings = append(warnings, r.tagCandidates(ctx, t, rows)...)
	if err := r.Store.PutContainers(ctx, scanID, rows); err != nil {
		return append(warnings, "containers: "+err.Error())
	}
	summary := fmt.Sprintf("%d containers (%d images): %d outdated, %d current, %d pinned, %d local, %d unknown",
		len(rows), len(imgs), statusCount[containers.StatusOutdated], statusCount[containers.StatusCurrent],
		statusCount[containers.StatusPinned], statusCount[containers.StatusLocal], statusCount[containers.StatusUnknown])
	if mode == ContainersDiscover {
		r.logf(ctx, jobID, "%s", summary)
		return warnings
	}

	// SBOMs are built on the host, which has the image layers, by the
	// runtime that holds them (docker first when both have the image).
	ids := make([]string, 0, len(imgs))
	runtimeOf := map[string]string{}
	for _, c := range cr.Containers {
		if !contains(ids, c.ImageID) {
			ids = append(ids, c.ImageID)
		}
		if runtimeOf[c.ImageID] != collect.RuntimeDocker {
			runtimeOf[c.ImageID] = c.Runtime
		}
	}
	trivyImage := r.TrivyImage(ctx)
	built, waiting, failed := 0, 0, 0
	for _, id := range ids {
		st, _ := r.Store.ImageState(ctx, id)
		if st.HasSBOM || (!st.SBOMErrorAt.IsZero() && time.Since(st.SBOMErrorAt) < sbomRetryAfter) {
			continue
		}
		if built+failed >= sbomsPerScan {
			waiting++
			continue
		}
		if ctx.Err() != nil {
			break
		}
		if err := r.buildSBOM(ctx, jobID, t, runtimeOf[id], trivyImage, id, imageName(imgs[id], cr.Containers)); err != nil {
			failed++
			_ = r.Store.SetImageSBOMError(context.WithoutCancel(ctx), id, err.Error())
			warnings = append(warnings, fmt.Sprintf("containers: SBOM for %s failed: %s", imageName(imgs[id], cr.Containers), tail(err.Error(), 300)))
			continue
		}
		built++
	}
	if waiting > 0 {
		warnings = append(warnings, fmt.Sprintf("containers: %d images wait for an SBOM until the next scan", waiting))
	}

	// Match in labrat.
	if r.Trivy == nil || !r.Trivy.Available() {
		warnings = append(warnings, "containers: trivy is not available in labrat, so image CVEs were not matched")
	} else {
		var cves []string
		matched := 0
		for _, id := range ids {
			st, _ := r.Store.ImageState(ctx, id)
			if !st.HasSBOM || (!st.MatchedAt.IsZero() && time.Since(st.MatchedAt) < rematchAfter) {
				continue
			}
			if ctx.Err() != nil {
				break
			}
			found, err := r.matchImage(ctx, id)
			if err != nil {
				_ = r.Store.SetImageMatchError(context.WithoutCancel(ctx), id, err.Error())
				warnings = append(warnings, fmt.Sprintf("containers: matching %s failed: %s", imageName(imgs[id], cr.Containers), tail(err.Error(), 300)))
				continue
			}
			matched++
			cves = append(cves, found...)
		}
		if len(cves) > 0 && r.Vuln != nil {
			if err := r.Vuln.RefreshEPSS(ctx, cves); err != nil {
				warnings = append(warnings, "containers: EPSS lookup failed: "+err.Error())
			}
		}
		summary += fmt.Sprintf("; %d SBOMs built, %d images matched", built, matched)
	}
	r.logf(ctx, jobID, "%s", summary)
	_ = r.Store.PruneImages(ctx, imageRetention)
	return warnings
}

func (r *Runner) buildSBOM(ctx context.Context, jobID int64, t remote.Target, runtime, trivyImage, id, name string) error {
	script, err := containers.SBOMScript(runtime, trivyImage, id)
	if err != nil {
		return err
	}
	r.logf(ctx, jobID, "building SBOM for %s", name)
	ctx, cancel := context.WithTimeout(ctx, sbomTimeout)
	defer cancel()
	res, err := r.Remote.Run(ctx, t, script)
	if err != nil {
		return err
	}
	if res.Exit != 0 {
		msg := tail(res.Stderr, 400)
		if msg == "" {
			msg = fmt.Sprintf("exit %d", res.Exit)
		}
		return fmt.Errorf("%s", msg)
	}
	if change := containers.SBOMHostChange(res.Stdout); change != "" {
		// The only host change an SBOM job makes (podman.socket).
		r.logf(ctx, jobID, "host change: %s", change)
	}
	gz, note, err := containers.ParseSBOMOutput(res.Stdout)
	if err != nil {
		return err
	}
	if note != "" {
		r.logf(ctx, jobID, "SBOM for %s: %s", name, note)
	}
	return r.Store.SetImageSBOM(context.WithoutCancel(ctx), id, gz, note)
}

// matchImage matches a stored SBOM and returns the CVE IDs it found.
func (r *Runner) matchImage(ctx context.Context, id string) ([]string, error) {
	gz, err := r.Store.ImageSBOM(ctx, id)
	if err != nil {
		return nil, err
	}
	doc, err := containers.Gunzip(gz)
	if err != nil {
		return nil, fmt.Errorf("stored SBOM is corrupt: %w", err)
	}
	ctx, cancel := context.WithTimeout(ctx, matchTimeout)
	defer cancel()
	rep, err := r.Trivy.Match(ctx, doc)
	if err != nil {
		return nil, err
	}
	vulns := make([]store.ImageVuln, 0, len(rep.Findings))
	var cves []string
	seen := map[string]bool{}
	for _, f := range rep.Findings {
		vulns = append(vulns, store.ImageVuln{
			VulnID: f.VulnID, Pkg: f.PkgName, PkgType: f.PkgType, Installed: f.Installed, Fixed: f.Fixed,
			Status: f.Status, Severity: f.Severity, CVSSScore: f.CVSSScore, Title: f.Title,
		})
		if seen[f.VulnID] {
			continue
		}
		seen[f.VulnID] = true
		isCVE := strings.HasPrefix(f.VulnID, "CVE-")
		if isCVE {
			cves = append(cves, f.VulnID)
		}
		// Keep richer OSV/OVAL records; fill in what we don't have.
		if _, fresh := r.Store.VulnFresh(ctx, f.VulnID, vulnDetailFresh); !fresh {
			v := &store.Vuln{ID: f.VulnID, Summary: f.Title, CVSSVector: f.CVSSVector, CVSSScore: f.CVSSScore, Severity: f.Severity, URL: f.URL}
			if isCVE {
				v.CVEs = []string{f.VulnID}
			}
			_ = r.Store.PutVuln(ctx, v)
		}
	}
	return cves, r.Store.SetImageMatch(context.WithoutCancel(ctx), id, rep.OS, vulns)
}

// imageName is a readable name for an image: a tag, else a container's image reference.
func imageName(im collect.Image, cs []collect.Container) string {
	if len(im.RepoTags) > 0 {
		return im.RepoTags[0]
	}
	for _, c := range cs {
		if c.ImageID == im.ID && c.ImageRef != "" {
			return c.ImageRef
		}
	}
	if len(im.ID) > 19 {
		return im.ID[:19]
	}
	return im.ID
}

func contains(s []string, v string) bool {
	for _, x := range s {
		if x == v {
			return true
		}
	}
	return false
}
