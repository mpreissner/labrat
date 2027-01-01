package patch

import (
	"context"
	"fmt"
	"log/slog"
	"os"
	"strings"
	"sync"

	"github.com/mpreissner/labrat/internal/containers"
	"github.com/mpreissner/labrat/internal/store"
)

// Settings that record where labrat itself runs.
const (
	SettingSelfHost      = "self_host"
	SettingSelfContainer = "self_container"
	// SettingSelfOverride is a host ID chosen by hand; empty means detect.
	SettingSelfOverride = "self_override"
)

// Refusals on labrat's own host and container.
const (
	SelfContainerReason = "labrat's own container; podman auto-update (or your compose) updates it"
	SelfRebootReason    = "this would stop labrat"
	SelfRollbackReason  = "rolling back labrat's host would also roll back labrat's own database; restore it from the Proxmox UI after stopping labrat"
	PodmanReason        = "podman: updates not supported yet"
)

// Self is where labrat runs, as far as it knows.
type Self struct {
	HostID      string // empty until found
	ContainerID string // full ID of labrat's container, when it runs in one
	Override    bool   // HostID was chosen in Settings
	Note        string // why no host is known, when none is
}

// selfState is the runner's copy of Self plus the hostname it matches.
type selfState struct {
	mu        sync.RWMutex
	self      Self
	candidate string // os.Hostname() when it looks like a short container ID
	loaded    bool
}

// hostname is swapped by tests.
var hostname = os.Hostname

// selfCandidate returns the hostname when it is 12 lowercase hex digits,
// which is a container's short ID unless --hostname changed it.
func selfCandidate() string {
	h, err := hostname()
	if err != nil || len(h) != 12 {
		return ""
	}
	for _, c := range h {
		if (c < '0' || c > '9') && (c < 'a' || c > 'f') {
			return ""
		}
	}
	return h
}

// Self returns where labrat runs.
func (r *Runner) Self() Self {
	r.selfS.mu.RLock()
	defer r.selfS.mu.RUnlock()
	return r.selfS.self
}

// IsSelfHost reports whether the host is the one labrat runs on.
func (r *Runner) IsSelfHost(hostID string) bool {
	s := r.Self()
	return s.HostID != "" && s.HostID == hostID
}

// IsSelfContainer reports whether a container is labrat's own: the one
// detection found, or any container running a labrat image.
func (r *Runner) IsSelfContainer(c store.Container) bool {
	if containers.IsSelf(c.ImageRef) {
		return true
	}
	s := r.Self()
	return s.ContainerID != "" && c.ID == s.ContainerID
}

// LoadSelf reads the stored answer so a restart knows it before the first
// scan, then detects again from the latest scans.
func (r *Runner) LoadSelf(ctx context.Context) {
	r.selfS.mu.Lock()
	r.selfS.candidate = selfCandidate()
	r.selfS.self = Self{
		HostID:      r.Store.Setting(ctx, SettingSelfHost),
		ContainerID: r.Store.Setting(ctx, SettingSelfContainer),
	}
	r.selfS.loaded = true
	r.selfS.mu.Unlock()
	r.DetectSelf(ctx)
}

// DetectSelf works out labrat's host from the override or from the latest
// scans, and stores the answer. It runs at startup, after every scan and
// when the override changes.
func (r *Runner) DetectSelf(ctx context.Context) {
	r.selfS.mu.Lock()
	if !r.selfS.loaded {
		r.selfS.candidate = selfCandidate()
		r.selfS.loaded = true
	}
	cand := r.selfS.candidate
	prev := r.selfS.self
	r.selfS.mu.Unlock()

	next := r.detectSelf(ctx, cand, prev)

	r.selfS.mu.Lock()
	r.selfS.self = next
	r.selfS.mu.Unlock()
	if next.HostID != prev.HostID || next.ContainerID != prev.ContainerID {
		if next.HostID != "" {
			slog.Info("labrat's own host", "host", next.HostID, "container", next.ContainerID, "override", next.Override)
		}
	}
	if !next.Override {
		_ = r.Store.SetSetting(ctx, SettingSelfHost, next.HostID)
		_ = r.Store.SetSetting(ctx, SettingSelfContainer, next.ContainerID)
	}
}

func (r *Runner) detectSelf(ctx context.Context, cand string, prev Self) Self {
	override := r.Store.Setting(ctx, SettingSelfOverride)
	hosts, err := r.Store.Hosts(ctx)
	if err != nil {
		return prev
	}
	// Containers on each scanned host whose ID starts with the hostname
	// and whose image is labrat's.
	type hit struct{ host, ctr string }
	var hits []hit
	if cand != "" {
		for _, h := range hosts {
			if h.LastScanID == 0 {
				continue
			}
			cs, err := r.Store.Containers(ctx, h.LastScanID)
			if err != nil {
				continue
			}
			for _, c := range cs {
				if strings.HasPrefix(c.ID, cand) && (c.ImageTitle == "labrat" || containers.IsSelf(c.ImageRef)) {
					hits = append(hits, hit{h.ID, c.ID})
				}
			}
		}
	}
	if override != "" {
		s := Self{HostID: override, Override: true}
		for _, x := range hits {
			if x.host == override {
				s.ContainerID = x.ctr
			}
		}
		return s
	}
	switch {
	case len(hits) == 1:
		return Self{HostID: hits[0].host, ContainerID: hits[0].ctr}
	case len(hits) > 1:
		var names []string
		for _, x := range hits {
			names = append(names, x.host)
		}
		return Self{Note: fmt.Sprintf("more than one host runs a labrat container with ID %s (%s): choose labrat's host below", cand, strings.Join(names, ", "))}
	case prev.HostID != "" && !prev.Override:
		// The host's latest scan may have missed its containers (a
		// failed container listing): keep what was found before, as long
		// as the host still exists.
		for _, h := range hosts {
			if h.ID == prev.HostID && h.Present {
				return prev
			}
		}
	}
	if cand == "" {
		return Self{Note: "labrat does not appear to run in a container (its hostname is not a container ID): choose its host below"}
	}
	return Self{Note: "no scanned host runs a container with ID " + cand + " yet"}
}

// hostLabel names a host the way Proxmox shows it: "CT 129" or "VM 100".
func hostLabel(h *store.Host) string {
	switch h.Kind {
	case "lxc":
		return fmt.Sprintf("CT %d", h.VMID)
	case "qemu":
		return fmt.Sprintf("VM %d", h.VMID)
	}
	return h.Name
}
