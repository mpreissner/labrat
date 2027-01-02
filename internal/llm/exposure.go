package llm

import (
	"fmt"
	"strings"

	"github.com/mpreissner/labrat/internal/risk"
)

// SynthVersion is part of the review fingerprint. Raise it when the host
// summary prompt changes, so reviews written from the old prompt are not
// copied. (PromptVersion keys the per-unit evaluation cache, which a summary
// prompt change leaves valid.)
const SynthVersion = 4

// maxContainerFacts caps the containers described to the model.
const maxContainerFacts = 10

// ContainerFact is one container with findings, as a review sees it.
type ContainerFact struct {
	Name     string
	Image    string
	Running  bool
	Escape   []string
	Value    risk.Value // expected exploitable vulnerabilities
	Fix      risk.Value // the share an update or rebuild can remove now
	KEV      int
	Fixable  int // fixed in a newer package, and an update or rebuild applies it
	Awaiting int // fixed in a newer package, but no action applies it (see Hold)
	Unfixed  int
	// Outdated: a newer image is published under the same tag, so pulling
	// and recreating the container may fix some of its findings.
	Outdated bool
	// Hold is why no update applies the image's fixes, e.g. "awaiting a new
	// image from the maintainer"; "" when one does.
	Hold string
}

// HostContext is what a review knows about a host's exposure beyond its
// pending updates.
type HostContext struct {
	Exposure   risk.Exposure
	Containers []ContainerFact // worst first
}

// writeExposure describes the exposure that applying the updates leaves.
func writeExposure(b *strings.Builder, hc *HostContext) {
	if hc == nil {
		return
	}
	e := hc.Exposure
	fmt.Fprintf(b, "\nSecurity exposure (rule-based, every source, for context): about %s likely exploitable vulnerabilities, the sum of each finding's EPSS with KEV findings counted as 1 (%s)\n", risk.FormatExpected(e.Expected), e.Band)
	fix := e.Fixable()
	fmt.Fprintf(b, "Fixable now (by pending updates, container updates or rebuilds): about %s of that (KEV: %d)\n", risk.FormatExpected(fix.Expected), fix.KEV)
	if risk.AwaitingUpstream(e.Value(), fix) {
		b.WriteString("Nothing that would lower this exposure is applicable yet: the fixes are awaiting upstream releases. Do not recommend patching or updating for it.\n")
	}
	fmt.Fprintf(b, "OS package findings: %d fixed by pending updates, %d fixed upstream but not offered to this host, %d with no fix yet (KEV: %d)\n", e.OS.Fixable, e.OS.Awaiting, e.OS.Unfixed, e.OS.KEV)
	if e.Containers.Total() > 0 {
		fmt.Fprintf(b, "Container image findings (not fixed by these updates): %d, %d fixable now by a container update or rebuild, %d awaiting a fix that no update applies (KEV: %d)\n", e.Containers.Total(), e.Containers.Fixable, e.Containers.Awaiting, e.Containers.KEV)
	}
	if e.Software.Total() > 0 {
		fmt.Fprintf(b, "Findings in software outside the package manager (not fixed by these updates): %d (KEV: %d)\n", e.Software.Total(), e.Software.KEV)
	}
	if e.Unowned > 0 {
		fmt.Fprintf(b, "Executables no package owns: %d (%d running)\n", e.Unowned, e.RunningUnowned)
	}
	if e.PrivilegedLXC {
		b.WriteString("This is a privileged LXC: root inside it is root on its Proxmox node.\n")
	}
	if len(hc.Containers) > 0 {
		b.WriteString("Containers with the worst findings:\n")
		for i, c := range hc.Containers {
			if i == maxContainerFacts {
				fmt.Fprintf(b, "- and %d more\n", len(hc.Containers)-i)
				break
			}
			state := "running"
			if !c.Running {
				state = "stopped"
			}
			line := fmt.Sprintf("- %s (%s, %s): ≈%s likely exploitable, ≈%s fixable now; %d findings, %d KEV, %d fixable now, %d awaiting a fix",
				c.Name, c.Image, state, c.Value, c.Fix, c.Fixable+c.Awaiting+c.Unfixed, c.KEV, c.Fixable, c.Awaiting)
			if risk.EscapeProne(c.Escape) {
				line += "; escape-prone: " + strings.Join(c.Escape, ", ")
			} else if len(c.Escape) > 0 {
				line += "; shares the host network"
			}
			if c.Outdated {
				line += "; a newer image is published under its tag"
			}
			if c.Hold != "" && c.Awaiting > 0 {
				line += "; " + c.Hold
			}
			b.WriteString(line + "\n")
		}
	}
}

// exposureConcerns turns exposure reasons into review concerns for a host
// whose updates were all low risk.
func exposureConcerns(hc *HostContext) []string {
	if hc == nil {
		return nil
	}
	if b := hc.Exposure.Value().Band(); b != "high" && b != "critical" {
		return nil
	}
	var out []string
	for _, r := range hc.Exposure.Reasons {
		out = append(out, "Exposure: "+r+".")
		if len(out) == 3 {
			break
		}
	}
	e := hc.Exposure
	switch lvl, label := risk.Action(e.Value(), e.Fixable()); {
	case label == risk.Mitigate:
		out = append(out, "Exposure: known-exploited findings have no applicable fix yet; mitigate them (isolate, stop or replace the service) and watch for a fix.")
	case lvl == "" && risk.AwaitingUpstream(e.Value(), e.Fixable()):
		out = append(out, "Exposure: nothing applicable yet; the fixes are awaiting upstream releases"+holds(e)+". No action now; watch for new releases.")
	}
	return out
}

// holds lists why fixes are held, for a concern: " (container ost: …)".
func holds(e risk.Exposure) string {
	if len(e.Holds) == 0 {
		return ""
	}
	return " (" + strings.Join(e.Holds, "; ") + ")"
}
