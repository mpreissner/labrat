package patch

import (
	"context"
	"log/slog"
	"sort"
	"time"

	"github.com/mpreissner/labrat/internal/collect"
	"github.com/mpreissner/labrat/internal/containers"
	"github.com/mpreissner/labrat/internal/llm"
	"github.com/mpreissner/labrat/internal/risk"
	"github.com/mpreissner/labrat/internal/store"
)

// severityCVSS stands in for a missing CVSS score.
func severityCVSS(sev string) float64 {
	switch sev {
	case "critical":
		return 9
	case "high":
		return 7
	case "medium":
		return 4
	case "low":
		return 1
	}
	return 0
}

// imageFindings loads an image's findings once per call of ScanExposure.
type imageFindings map[string][]risk.Finding

func (m imageFindings) get(ctx context.Context, st *store.Store, imageID string) ([]risk.Finding, error) {
	if f, ok := m[imageID]; ok {
		return f, nil
	}
	vs, err := st.ImageVulns(ctx, imageID)
	if err != nil {
		return nil, err
	}
	seen := map[string]int{}
	var out []risk.Finding
	for _, v := range vs {
		f := risk.Finding{CVSS: v.CVSSScore, EPSS: v.EPSS, KEV: v.KEV, Fixable: v.Fixed != "",
			ID: v.VulnID, Pkg: v.Pkg, Version: v.Installed, Fix: v.Fixed, Inert: risk.Inert(v.Pkg, true)}
		if f.CVSS == 0 {
			f.CVSS = severityCVSS(v.Severity)
		}
		// one finding per vulnerability: an image often carries the same
		// CVE in several packages; keep the worst view of it. It is inert
		// only when it is inert in every package.
		if i, ok := seen[v.VulnID]; ok {
			o := &out[i]
			o.CVSS, o.EPSS = max(o.CVSS, f.CVSS), max(o.EPSS, f.EPSS)
			o.KEV = o.KEV || f.KEV
			if f.Fixable && !o.Fixable {
				o.Fixable, o.Fix = true, f.Fix
			}
			if o.Inert != "" && f.Inert == "" {
				o.Inert, o.Pkg, o.Version = "", f.Pkg, f.Version
			}
			continue
		}
		seen[v.VulnID] = len(out)
		out = append(out, f)
	}
	m[imageID] = out
	return out, nil
}

// ScanExposure computes a scan's exposure from what is stored for it: OS
// package vulnerabilities, its containers' image vulnerabilities and runtime
// settings, and whether it is a privileged LXC.
func ScanExposure(ctx context.Context, st *store.Store, scanID int64) (risk.Exposure, error) {
	return scanExposure(ctx, st, scanID, imageFindings{})
}

func scanExposure(ctx context.Context, st *store.Store, scanID int64, imgs imageFindings) (risk.Exposure, error) {
	sc, err := st.Scan(ctx, scanID)
	if err != nil {
		return risk.Exposure{}, err
	}
	var in risk.HostInput
	in.PrivilegedLXC = sc.Privileged
	vulns, err := st.ScanVulns(ctx, scanID)
	if err != nil {
		return risk.Exposure{}, err
	}
	inContainer := hostInContainer(ctx, st, sc.HostID)
	for _, v := range vulns {
		f := risk.Finding{CVSS: v.CVSSScore, EPSS: v.EPSS, KEV: v.KEV, Fixable: v.Status != store.VulnOpen,
			ID: v.Ref(), Version: v.Version, Fix: v.Fix, Inert: risk.InertAll(v.Packages, inContainer)}
		if v.Status == store.VulnUnoffered {
			f.Hold = HoldNotOffered
		}
		if len(v.Packages) > 0 {
			f.Pkg = v.Packages[0]
		}
		if f.CVSS == 0 {
			f.CVSS = severityCVSS(v.Severity)
		}
		in.OS = append(in.OS, f)
	}
	cs, err := st.Containers(ctx, scanID)
	if err != nil {
		return risk.Exposure{}, err
	}
	for _, c := range cs {
		fs, err := imgs.get(ctx, st, c.ImageID)
		if err != nil {
			return risk.Exposure{}, err
		}
		in.Containers = append(in.Containers, containerInput(c, fs))
	}
	return risk.HostExposure(in), nil
}

// Why a fix that exists cannot be applied.
const (
	HoldNotOffered = "fixed upstream, not offered to this host"
	HoldMaintainer = "awaiting a new image from the maintainer"
	HoldPinned     = "pinned by digest"
	HoldUnknown    = "image source unknown"
	HoldDisabled   = "updates disabled for this container"
)

// ContainerHold is why no action labrat offers gets c a newer image, or ""
// when one does: an off-the-shelf image whose tag moved or that has a newer
// version to bump to, or a custom image, which a rebuild refreshes. A moved
// tag does not prove the new image has the fix; it is the one action there
// is, and the next scan shows what it fixed.
func ContainerHold(c store.Container) string {
	if c.OptOut {
		return HoldDisabled
	}
	switch c.UpdateClass {
	case containers.ClassCustom:
		return ""
	case containers.ClassPinned:
		return HoldPinned
	case containers.ClassUnknown:
		return HoldUnknown
	}
	switch c.UpdateStatus {
	case containers.StatusOutdated:
		return ""
	case containers.StatusPinned:
		return HoldPinned
	case containers.StatusLocal, containers.StatusUnknown, "":
		if c.UpdateClass != containers.ClassOffShelf {
			return HoldUnknown
		}
	}
	if c.TagPatch != "" || c.TagNext != "" {
		return ""
	}
	return HoldMaintainer
}

// containerInput is c with its image's findings, for scoring.
func containerInput(c store.Container, fs []risk.Finding) risk.ContainerInput {
	return risk.ContainerInput{Name: c.Name, Running: c.State == "running", Escape: c.Escape, Findings: fs, Hold: ContainerHold(c)}
}

// hostInContainer reports whether a host is an LXC, where no kernel of its
// own boots.
func hostInContainer(ctx context.Context, st *store.Store, hostID string) bool {
	h, err := st.Host(ctx, hostID)
	return err == nil && h != nil && h.Kind == "lxc"
}

// refreshExposure recomputes and stores the exposure of scanID and of every
// current host scan that runs one of the given images, whose findings the
// scan may just have changed.
func (r *Runner) refreshExposure(ctx context.Context, jobID, scanID int64, cr *collect.Result) {
	ctx = context.WithoutCancel(ctx)
	ids := []int64{scanID}
	if cr != nil && len(cr.Containers) > 0 {
		imageIDs := make([]string, 0, len(cr.Containers))
		for _, c := range cr.Containers {
			imageIDs = append(imageIDs, c.ImageID)
		}
		others, err := r.Store.ScansUsingImages(ctx, imageIDs)
		if err != nil {
			r.logf(ctx, jobID, "warning: exposure: %s", err)
		}
		for _, id := range others {
			if id != scanID {
				ids = append(ids, id)
			}
		}
	}
	imgs := imageFindings{}
	for _, id := range ids {
		e, prev, err := r.storeExposure(ctx, id, imgs)
		if err != nil {
			r.logf(ctx, jobID, "warning: exposure: %s", err)
			continue
		}
		if id == scanID {
			r.logf(ctx, jobID, "exposure ≈%s likely exploitable (%s)", risk.FormatExpected(e.Expected), e.Band)
			if prev != "" && prev != e.Band {
				r.logf(ctx, jobID, "exposure band %s → %s", prev, e.Band)
			}
			if e.Why != "" {
				r.logf(ctx, jobID, "%s", e.Why)
			}
		}
	}
}

// storeExposure computes and stores a scan's exposure and writes it into
// the host's daily history for the day the scan finished. prev is the band
// of the host's previous history row, "" when it has none.
func (r *Runner) storeExposure(ctx context.Context, scanID int64, imgs imageFindings) (e risk.Exposure, prev string, err error) {
	e, err = scanExposure(ctx, r.Store, scanID, imgs)
	if err != nil {
		return e, "", err
	}
	if err := r.Store.SetScanExposure(ctx, scanID, e.Expected, e.Band, e.JSON()); err != nil {
		return e, "", err
	}
	sc, err := r.Store.Scan(ctx, scanID)
	if err != nil || sc.FinishedAt == 0 || (sc.Status != "ok" && sc.Status != "unsupported") {
		return e, "", nil
	}
	d, err := r.Store.ScanDay(ctx, scanID, store.Day(time.Unix(sc.FinishedAt, 0)))
	if err != nil {
		return e, "", err
	}
	prev, err = r.Store.UpsertHostDay(ctx, d)
	return e, prev, err
}

// RefreshAllExposure recomputes the exposure of every host's last scan: at
// startup (scans from before exposure existed carry none) and after the KEV
// catalog changes.
func (r *Runner) RefreshAllExposure(ctx context.Context) {
	hosts, err := r.Store.Hosts(ctx)
	if err != nil {
		slog.Warn("exposure refresh", "err", err)
		return
	}
	imgs := imageFindings{}
	n := 0
	for _, h := range hosts {
		if h.LastScanID == 0 {
			continue
		}
		if _, _, err := r.storeExposure(ctx, h.LastScanID, imgs); err != nil {
			slog.Warn("exposure refresh", "host", h.Name, "err", err)
			continue
		}
		n++
	}
	slog.Info("exposure refreshed", "scans", n)
}

// hostContext gathers what a review weighs about a host's exposure: the
// stored exposure and its containers with findings, worst first.
func (r *Runner) hostContext(ctx context.Context, sc *store.Scan) *llm.HostContext {
	hc := &llm.HostContext{Exposure: risk.ParseExposure(sc.Exposure)}
	cs, err := r.Store.Containers(ctx, sc.ID)
	if err != nil {
		return hc
	}
	imgs := imageFindings{}
	for _, c := range cs {
		fs, err := imgs.get(ctx, r.Store, c.ImageID)
		if err != nil || len(fs) == 0 {
			continue
		}
		in := containerInput(c, fs)
		v, fix := risk.ContainerSplit(in)
		f := llm.ContainerFact{
			Name: c.Name, Image: c.ImageRef, Running: in.Running, Escape: c.Escape, Value: v, Fix: fix,
			Outdated: c.UpdateStatus == containers.StatusOutdated, Hold: in.Hold,
		}
		for _, x := range fs {
			if x.Inert != "" {
				continue
			}
			switch {
			case x.Fixable && in.Hold == "":
				f.Fixable++
			case x.Fixable:
				f.Awaiting++
			default:
				f.Unfixed++
			}
			if x.KEV {
				f.KEV++
			}
		}
		hc.Containers = append(hc.Containers, f)
	}
	sort.SliceStable(hc.Containers, func(a, b int) bool { return hc.Containers[a].Value.Expected > hc.Containers[b].Value.Expected })
	return hc
}

// ContainerScorer scores containers for display, loading each image's
// findings once. It is not safe for concurrent use.
type ContainerScorer struct {
	st   *store.Store
	imgs imageFindings
}

func NewContainerScorer(st *store.Store) *ContainerScorer {
	return &ContainerScorer{st: st, imgs: imageFindings{}}
}

// Value returns c's exposure; zero when its image has no findings or they
// cannot be read.
func (s *ContainerScorer) Value(ctx context.Context, c store.Container) risk.Value {
	v, _, _ := s.Split(ctx, c)
	return v
}

// Split returns c's exposure, its fixable-now share and, when fixes in its
// image exist but none is applicable, why (see ContainerHold).
func (s *ContainerScorer) Split(ctx context.Context, c store.Container) (total, fix risk.Value, hold string) {
	fs, err := s.imgs.get(ctx, s.st, c.ImageID)
	if err != nil {
		return
	}
	in := containerInput(c, fs)
	total, fix = risk.ContainerSplit(in)
	for _, f := range fs {
		if f.Inert == "" && f.Fixable && in.Hold != "" {
			return total, fix, in.Hold
		}
	}
	return total, fix, ""
}
