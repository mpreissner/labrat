package risk

import (
	"path"
	"strings"
)

// Inert packages hold nothing that runs where they are installed: kernel
// headers anywhere, and a kernel or its firmware inside an LXC or container
// image, where the node's kernel runs. Their findings are listed but left out
// of exposure and the counts.
//
// One rule per line: a shell pattern on the package name, whether it is
// inert only in a container, and the reason shown beside the finding.
var inertRules = []struct {
	pattern     string
	inContainer bool // inert only inside an LXC or container image
	reason      string
}{
	{"linux-libc-dev", false, ReasonHeaders},
	{"linux-headers-*", false, ReasonHeaders},
	{"linux-kbuild-*", false, ReasonHeaders},
	{"kernel-headers", false, ReasonHeaders},
	{"kernel-devel", false, ReasonHeaders},
	{"kernel-devel-*", false, ReasonHeaders},
	{"linux-image-*", true, ReasonNoKernel},
	{"linux-modules-*", true, ReasonNoKernel},
	{"linux-firmware", true, ReasonNoKernel},
	{"*-firmware", true, ReasonNoKernel},
	{"kernel", true, ReasonNoKernel},
	{"kernel-core", true, ReasonNoKernel},
	{"kernel-modules*", true, ReasonNoKernel},
	{"kernel-uek*", true, ReasonNoKernel},
}

const (
	ReasonHeaders  = "headers only"
	ReasonNoKernel = "kernel not booted in a container"
)

// Inert returns why pkg is inert, or "" when its code can run. inContainer
// is true for an LXC and for a container image.
func Inert(pkg string, inContainer bool) string {
	pkg = strings.ToLower(pkg)
	for _, r := range inertRules {
		if r.inContainer && !inContainer {
			continue
		}
		if ok, _ := path.Match(r.pattern, pkg); ok {
			return r.reason
		}
	}
	return ""
}

// InertAll returns the reason when every one of pkgs is inert (the first
// one's reason), and "" when any can run or there are none.
func InertAll(pkgs []string, inContainer bool) string {
	reason := ""
	for i, p := range pkgs {
		r := Inert(p, inContainer)
		if r == "" {
			return ""
		}
		if i == 0 {
			reason = r
		}
	}
	return reason
}
