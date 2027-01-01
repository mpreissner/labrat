// Package collect holds the agentless collector scripts and the parsers for
// their output.
package collect

import (
	_ "embed"
	"encoding/json"
	"fmt"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"
)

//go:embed scripts/scan.sh
var scanSH string

//go:embed scripts/apply.sh
var applySH string

//go:embed scripts/wait.sh
var waitSH string

//go:embed scripts/scan.ps1
var scanPS1 string

//go:embed scripts/apply.ps1
var applyPS1 string

//go:embed scripts/failed.sh
var failedSH string

//go:embed scripts/detach.sh
var detachSH string

//go:embed scripts/failed.ps1
var failedPS1 string

// failedMarker in a collector is replaced by the failed-services script, so
// the baseline, the health check and the settle check agree on what counts
// as failed.
const failedMarker = "#@@FAILED@@\n"

// packagesMarker in an apply script is replaced by the package list of a
// partial apply (empty for a full upgrade).
const packagesMarker = "#@@PACKAGES@@\n"

// applyMarker in the apply wrapper is replaced by the Linux apply script.
const applyMarker = "#@@APPLY@@\n"

func init() {
	if !strings.Contains(scanSH, failedMarker) || !strings.Contains(scanPS1, failedMarker) {
		panic("collect: scan script lacks the failed-services marker")
	}
	if !strings.Contains(applySH, packagesMarker) || !strings.Contains(applyPS1, packagesMarker) {
		panic("collect: apply script lacks the packages marker")
	}
	if !strings.Contains(detachSH, applyMarker) || strings.Contains(applySH, "\nLABRAT_APPLY_EOF") || !strings.HasSuffix(applySH, "\n") {
		panic("collect: apply wrapper cannot hold the apply script")
	}
	scanSH = strings.Replace(scanSH, failedMarker, failedSH, 1)
	scanPS1 = strings.Replace(scanPS1, failedMarker, failedPS1, 1)
}

// ScanScript returns the collector for a Linux host or Windows guest.
func ScanScript(windows, refresh bool) string {
	if windows {
		return scanPS1
	}
	r := "0"
	if refresh {
		r = "1"
	}
	return "LABRAT_REFRESH=" + r + "\n" + scanSH
}

var (
	linuxPackageRe = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9+._:~-]*$`)
	windowsKBRe    = regexp.MustCompile(`^KB[0-9]+$`)
	windowsGUIDRe  = regexp.MustCompile(`^[0-9A-Fa-f]{8}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{12}$`)
)

// PackageArgs checks package names from a scan and returns the arguments an
// apply script gets, in order and without duplicates. A Windows update is
// named by its KB articles, comma-separated, or by its update ID when it has
// none; each KB becomes its own argument. Any name that could be read as
// anything but a package name is an error, as the names are spliced into a
// script.
func PackageArgs(windows bool, names []string) ([]string, error) {
	seen := map[string]bool{}
	var out []string
	add := func(a string) {
		if !seen[a] {
			seen[a] = true
			out = append(out, a)
		}
	}
	for _, n := range names {
		if !windows {
			if !linuxPackageRe.MatchString(n) {
				return nil, fmt.Errorf("invalid package name %q", n)
			}
			add(n)
			continue
		}
		if windowsGUIDRe.MatchString(n) {
			add(strings.ToLower(n))
			continue
		}
		for _, kb := range strings.Split(n, ",") {
			if !windowsKBRe.MatchString(kb) {
				return nil, fmt.Errorf("invalid update name %q", n)
			}
			add(kb)
		}
	}
	return out, nil
}

// ApplyScript returns the upgrade script. With no packages it upgrades
// everything; otherwise it upgrades only the named packages (Windows: the
// named KBs or update IDs), which the package manager completes with their
// dependencies.
func ApplyScript(windows bool, packages []string) (string, error) {
	args, err := PackageArgs(windows, packages)
	if err != nil {
		return "", err
	}
	if windows {
		quoted := make([]string, len(args))
		for i, a := range args {
			quoted[i] = "'" + a + "'"
		}
		return strings.Replace(applyPS1, packagesMarker, "$labratPackages = @("+strings.Join(quoted, ",")+")\n", 1), nil
	}
	body := strings.Replace(applySH, packagesMarker, "LABRAT_PACKAGES='"+strings.Join(args, " ")+"'\n", 1)
	return strings.Replace(detachSH, applyMarker, body, 1), nil
}

// SelfApplyScript is ApplyScript for the host labrat runs on: needrestart
// restarts no services, and the script lists the ones it would have
// restarted as "labrat: would restart <unit>" lines.
func SelfApplyScript(packages []string) (string, error) {
	args, err := PackageArgs(false, packages)
	if err != nil {
		return "", err
	}
	body := strings.Replace(applySH, packagesMarker, "LABRAT_PACKAGES='"+strings.Join(args, " ")+"'\n", 1)
	body = strings.Replace(body, "NEEDRESTART_MODE=a ", "NEEDRESTART_MODE=l NEEDRESTART_SUSPEND=1 ", 1)
	body = strings.Replace(body, applyFinished, selfRestartList+applyFinished, 1)
	return strings.Replace(detachSH, applyMarker, body, 1), nil
}

const applyFinished = `echo "labrat: apply finished"`

// selfRestartList prints the services needrestart would restart.
const selfRestartList = `if command -v needrestart >/dev/null 2>&1; then
  needrestart -b -r l 2>/dev/null | sed -n 's/^NEEDRESTART-SVC: */labrat: would restart /p' || true
fi
`

// WouldRestart returns the services a SelfApplyScript run reported.
func WouldRestart(out string) []string {
	var svcs []string
	for _, l := range strings.Split(out, "\n") {
		if s, ok := strings.CutPrefix(strings.TrimSpace(l), "labrat: would restart "); ok && s != "" {
			svcs = append(svcs, s)
		}
	}
	return svcs
}

// WaitScript waits up to ten minutes for a running package manager to exit,
// and exits non-zero if one is still running.
func WaitScript() string { return waitSH }

// FailedScript prints the failed services, one per line, as the collector's
// failed section does. Parse its output with ParseFailed.
func FailedScript(windows bool) string {
	if windows {
		return "$ErrorActionPreference = 'Stop'\n" + failedPS1
	}
	return failedSH
}

// ParseFailed parses FailedScript output.
func ParseFailed(out string) []string {
	return cleanList(strings.Split(strings.ReplaceAll(out, "\r", ""), "\n"))
}

type Package struct {
	Name    string
	Version string
	Source  string
	Arch    string
}

type Update struct {
	Name      string
	Source    string
	Arch      string
	Installed string
	Candidate string
	Action    string // upgrade | install | remove
	Title     string
	KB        string
	Category  string
	Severity  string
	Advisory  string
	CVEs      []string
	Reboot    bool
	Security  bool
}

type Result struct {
	Family         string // apt | apk | dnf | windows | unknown
	OS             map[string]string
	Kernel         string
	PVEVersion     string
	Packages       []Package
	Updates        []Update
	InUse          map[string]bool
	RebootRequired bool
	FailedServices []string
	Services       []string
	RefreshLog     string
	Complete       bool
	// UpdateError is set when the package manager failed to list updates, so
	// an empty Updates list must not be read as "fully patched".
	UpdateError string
	// Warnings are non-fatal collector problems, such as a failed advisory lookup.
	Warnings []string

	// Docker is set when the host runs (or has) a container engine.
	// IdentityUIDMap is set when uid 0 maps to host uid 0 across the whole
	// range: inside an LXC that means a privileged container.
	IdentityUIDMap bool

	Docker         bool
	Containers     []Container
	Images         []Image
	ContainerError string
}

// Container runtimes.
const (
	RuntimeDocker = "docker"
	RuntimePodman = "podman"
)

// Container is one container on a Docker or podman host.
type Container struct {
	ID       string
	Name     string
	ImageRef string // what the container was created from, e.g. nginx:1.27
	ImageID  string // sha256:…
	State    string // running | exited | …
	Project  string // compose project
	Service  string // compose service
	// Escape lists runtime settings that let a breakout reach the host.
	Escape []string
	// ComposeDir and ComposeFiles come from compose's labels: the project
	// directory and its config files (comma-separated in the label).
	ComposeDir   string
	ComposeFiles []string
	// ComposeMissing is true when a compose file no longer exists on the
	// host: the project was deleted and the container is left over.
	ComposeMissing bool
	// UpdateLabel is the labrat.update label: "false" opts out.
	UpdateLabel string
	// Runtime is the engine that runs it: docker or podman.
	Runtime string
	// SystemdUnit is the PODMAN_SYSTEMD_UNIT label a quadlet sets.
	SystemdUnit string
	// AutoUpdate is podman's io.containers.autoupdate label.
	AutoUpdate string
	// Owner names an orchestrator whose labels the container carries
	// (home-assistant, swarm, kubernetes, portainer): it manages the
	// container, so labrat does not recreate it outside compose.
	Owner string
}

// Image is one image used by a container.
type Image struct {
	ID          string
	RepoTags    []string
	RepoDigests []string
	Platform    string
	Created     string // RFC 3339
	// BaseName and BaseDigest are the OCI base-image labels, if set.
	BaseName   string
	BaseDigest string
	// Source is the org.opencontainers.image.source label: where the
	// image is built from, used to link its release notes.
	Source string
	// Title is the org.opencontainers.image.title label.
	Title string
	// Runtime is the engine that reported it: docker or podman.
	Runtime string
}

func (r *Result) OSID() string        { return r.OS["ID"] }
func (r *Result) OSVersionID() string { return r.OS["VERSION_ID"] }

// OSName is a human-readable OS label.
func (r *Result) OSName() string {
	n := r.OS["PRETTY_NAME"]
	if n == "" {
		n = strings.TrimSpace(r.OS["NAME"] + " " + r.OS["VERSION_ID"])
	}
	if r.PVEVersion != "" {
		// "pve-manager/8.2.4/faa83925c9641325 (running kernel: ...)" -> "Proxmox VE 8.2.4"
		f := strings.Split(strings.Fields(r.PVEVersion)[0], "/")
		if len(f) > 1 {
			n = "Proxmox VE " + f[1] + " (" + n + ")"
		}
	}
	return n
}

// Ecosystem returns the OSV ecosystem for this host, or "" when OSV has no
// data for the distribution (e.g. RHEL, Fedora, Windows).
func (r *Result) Ecosystem() string {
	return Ecosystem(r.OSID(), r.OSVersionID())
}

// Ecosystem maps an os-release ID/VERSION_ID pair to an OSV ecosystem.
func Ecosystem(id, ver string) string {
	if ver == "" {
		return ""
	}
	parts := strings.Split(ver, ".")
	switch id {
	case "alpine":
		if len(parts) < 2 {
			return ""
		}
		return "Alpine:v" + parts[0] + "." + parts[1]
	case "debian":
		return "Debian:" + parts[0]
	case "ubuntu":
		if len(parts) < 2 {
			return ""
		}
		e := "Ubuntu:" + parts[0] + "." + parts[1]
		if y, err := strconv.Atoi(parts[0]); err == nil && y%2 == 0 && parts[1] == "04" {
			e += ":LTS"
		}
		return e
	case "rocky":
		return "Rocky Linux:" + parts[0]
	case "almalinux":
		return "AlmaLinux:" + parts[0]
	}
	return ""
}

// OSVBySource reports whether OSV indexes this ecosystem by source package.
func OSVBySource(eco string) bool {
	return strings.HasPrefix(eco, "Debian:") || strings.HasPrefix(eco, "Ubuntu:") || strings.HasPrefix(eco, "Alpine:")
}

// Platform is the short platform key (os-release ID, or "proxmox").
func (r *Result) Platform() string {
	if r.PVEVersion != "" {
		return "proxmox"
	}
	if id := r.OSID(); id != "" {
		return id
	}
	return "unknown"
}

// Supported reports whether labrat can evaluate this host.
func (r *Result) Supported() bool { return r.Family != "unknown" && r.Family != "" }

// Sections splits collector output into named blocks.
func Sections(out string) (map[string][]string, []string) {
	secs := map[string][]string{}
	var order []string
	cur := ""
	for _, line := range strings.Split(strings.ReplaceAll(out, "\r\n", "\n"), "\n") {
		if strings.HasPrefix(line, "@@SECTION ") {
			cur = strings.TrimSpace(strings.TrimPrefix(line, "@@SECTION "))
			if _, ok := secs[cur]; !ok {
				order = append(order, cur)
				secs[cur] = nil
			}
			continue
		}
		if cur != "" {
			secs[cur] = append(secs[cur], line)
		}
	}
	return secs, order
}

// exitProblems checks the exit codes the collector recorded in rc_* sections.
// Output from older scripts has no rc_* sections and is trusted as before.
func exitProblems(family string, secs map[string][]string) (updateErr string, warnings []string) {
	code := func(name string) (int, bool) {
		lines, ok := secs["rc_"+name]
		if !ok {
			return 0, false
		}
		n, err := strconv.Atoi(firstNonEmpty(lines))
		if err != nil {
			return -1, true
		}
		return n, true
	}
	cmd := map[string]string{"apt": "apt-get dist-upgrade --simulate", "apk": "apk upgrade --simulate", "dnf": "dnf check-update"}[family]
	if c, ok := code("updates"); ok && c != 0 && !(family == "dnf" && c == 100) { // dnf check-update exits 100 when updates exist
		updateErr = fmt.Sprintf("%s failed (%s); pending updates are unknown", cmd, DescribeExit(c))
	}
	if c, ok := code("advisories"); ok && c != 0 {
		warnings = append(warnings, fmt.Sprintf("dnf advisory lookup failed (%s); updates have no advisory or severity data", DescribeExit(c)))
	}
	return updateErr, warnings
}

// DescribeExit explains a shell exit status, calling out signals.
func DescribeExit(c int) string {
	switch {
	case c == 137:
		return "exit 137: killed, most likely out of memory; give the guest more RAM or swap"
	case c > 128 && c < 160:
		return fmt.Sprintf("exit %d: killed by signal %d", c, c-128)
	case c < 0:
		return "unreadable exit status"
	}
	return fmt.Sprintf("exit %d", c)
}

// Parse interprets the collector output.
func Parse(out string) *Result {
	secs, _ := Sections(out)
	r := &Result{OS: ParseOSRelease(secs["os"]), InUse: map[string]bool{}}
	_, r.Complete = secs["end"]
	r.Family = strings.TrimSpace(strings.Join(secs["family"], ""))
	if r.Family == "" {
		r.Family = "unknown"
	}
	r.Kernel = firstNonEmpty(secs["kernel"])
	r.PVEVersion = firstNonEmpty(secs["pveversion"])
	r.RefreshLog = strings.TrimSpace(strings.Join(secs["refresh"], "\n"))

	switch r.Family {
	case "apt":
		r.Packages = ParseDpkg(secs["installed"])
		r.Updates = ParseAptSim(secs["updates"])
	case "apk":
		r.Packages = ParseApkDB(secs["installed"])
		r.Updates = ParseApkSim(secs["updates"])
	case "dnf":
		r.Packages = ParseRPM(secs["installed"])
		r.Updates = ParseDnfCheckUpdate(secs["updates"])
		adv := ParseDnfAdvisories(append(append([]string{}, secs["advisories"]...), secs["advisories_sev"]...))
		applyAdvisories(r.Updates, adv)
	case "windows":
		r.Updates = ParseWU(secs["wu"])
	}
	fillInstalled(r.Updates, r.Packages)
	r.UpdateError, r.Warnings = exitProblems(r.Family, secs)

	for _, l := range secs["reboot"] {
		if strings.TrimSpace(l) == "yes" {
			r.RebootRequired = true
		}
	}
	r.IdentityUIDMap = IdentityUIDMap(secs["uidmap"])
	if lines, ok := secs["containers"]; ok {
		r.Docker = true
		r.Containers, r.ContainerError = ParseContainers(lines)
		r.Images = ParseImages(secs["container_images"])
	}
	r.FailedServices = cleanList(secs["failed"])
	r.Services = cleanList(secs["services"])
	for _, l := range secs["inuse"] {
		l = strings.TrimSpace(l)
		if l == "" {
			continue
		}
		if r.Family == "apk" {
			l = apkStripVersion(l)
		}
		r.InUse[l] = true
	}
	return r
}

// ParseContainers parses the tab-separated `docker inspect` lines. An @@ERR
// line becomes the error text.
func ParseContainers(lines []string) ([]Container, string) {
	var out []Container
	var errs []string
	rt := RuntimeDocker
	for _, l := range lines {
		if r, ok := runtimeMarker(l); ok {
			rt = r
			continue
		}
		if e, ok := strings.CutPrefix(l, "@@ERR "); ok {
			errs = append(errs, strings.TrimSpace(e))
			continue
		}
		f := strings.Split(strings.TrimRight(l, "\r"), "\t")
		if len(f) < 5 {
			continue
		}
		f[3] = normImageID(f[3])
		if !strings.HasPrefix(f[3], "sha256:") {
			continue
		}
		// 18 template fields, then the compose-files check. Output from
		// the 0.1.1 collector has 17 template fields, from 0.1.0 15.
		missing, labels := "", ""
		switch {
		case len(f) >= 19:
			missing, labels = f[18], f[17]
		case len(f) == 18:
			missing = f[17]
		case len(f) == 16:
			missing, f = f[15], f[:15]
		}
		for len(f) < 17 {
			f = append(f, "")
		}
		for i := range f {
			if f[i] == "<no value>" {
				f[i] = ""
			}
		}
		out = append(out, Container{
			ID: f[0], Name: strings.TrimPrefix(f[1], "/"), ImageRef: f[2], ImageID: f[3],
			State: f[4], Project: f[5], Service: f[6],
			Escape:     escapeFlags(f[7], f[8], f[9], f[10], f[11]),
			ComposeDir: f[12], ComposeFiles: splitComma(f[13]), UpdateLabel: strings.TrimSpace(f[14]),
			SystemdUnit:    strings.TrimSpace(f[15]),
			AutoUpdate:     strings.TrimSpace(f[16]),
			ComposeMissing: strings.TrimSpace(missing) == "0",
			Owner:          OwnerFromLabels(strings.Fields(labels)),
			Runtime:        rt,
		})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	return out, strings.Join(errs, "; ")
}

// escapeFlags names the settings of a container that let code that breaks
// out of it reach the host: full privileges, the host's pid or network
// namespace, the Docker socket, or CAP_SYS_ADMIN.
func escapeFlags(privileged, pidMode, netMode, capAdd, mounts string) []string {
	var out []string
	if strings.TrimSpace(privileged) == "true" {
		out = append(out, "privileged")
	}
	if strings.TrimSpace(pidMode) == "host" {
		out = append(out, "pid-host")
	}
	if strings.TrimSpace(netMode) == "host" {
		out = append(out, "net-host")
	}
	for _, m := range strings.Fields(mounts) {
		if strings.HasSuffix(m, "/docker.sock") || strings.HasSuffix(m, "/podman.sock") {
			out = append(out, "docker-sock")
			break
		}
	}
	var caps []string
	_ = json.Unmarshal([]byte(capAdd), &caps)
	for _, c := range caps {
		c = strings.ToUpper(strings.TrimPrefix(strings.ToUpper(c), "CAP_"))
		if c == "SYS_ADMIN" || c == "ALL" {
			out = append(out, "cap-sys-admin")
			break
		}
	}
	return out
}

// IdentityUIDMap reports whether /proc/self/uid_map maps uid 0 to host uid 0
// over the full range.
func IdentityUIDMap(lines []string) bool {
	for _, l := range lines {
		f := strings.Fields(l)
		if len(f) == 3 && f[0] == "0" && f[1] == "0" && f[2] == "4294967295" {
			return true
		}
	}
	return false
}

// ParseImages parses the tab-separated `docker image inspect` lines.
func ParseImages(lines []string) []Image {
	var out []Image
	rt := RuntimeDocker
	for _, l := range lines {
		if r, ok := runtimeMarker(l); ok {
			rt = r
			continue
		}
		f := strings.Split(strings.TrimRight(l, "\r"), "\t")
		if len(f) < 3 {
			continue
		}
		f[0] = normImageID(f[0])
		if !strings.HasPrefix(f[0], "sha256:") {
			continue
		}
		im := Image{ID: f[0], Runtime: rt}
		_ = json.Unmarshal([]byte(f[1]), &im.RepoTags)
		_ = json.Unmarshal([]byte(f[2]), &im.RepoDigests)
		for len(f) < 6 {
			f = append(f, "")
		}
		for i := range f {
			if f[i] == "<no value>" {
				f[i] = ""
			}
		}
		im.Platform, im.Created = f[3], normCreated(f[4])
		// Field 6 is the image config as JSON, a struct or (containerd
		// image store) a map: either way its labels are under "Labels".
		var cfg struct {
			Labels map[string]string `json:"Labels"`
		}
		if json.Unmarshal([]byte(f[5]), &cfg) == nil {
			im.BaseName = cfg.Labels["org.opencontainers.image.base.name"]
			im.BaseDigest = cfg.Labels["org.opencontainers.image.base.digest"]
			im.Source = cfg.Labels["org.opencontainers.image.source"]
			im.Title = cfg.Labels["org.opencontainers.image.title"]
		}
		out = append(out, im)
	}
	return out
}

// runtimeMarker reads an "@@RUNTIME docker|podman" line.
func runtimeMarker(l string) (string, bool) {
	r, ok := strings.CutPrefix(strings.TrimSpace(l), "@@RUNTIME ")
	if !ok {
		return "", false
	}
	if strings.TrimSpace(r) == RuntimePodman {
		return RuntimePodman, true
	}
	return RuntimeDocker, true
}

// normImageID gives podman's bare image IDs docker's sha256: prefix.
func normImageID(s string) string {
	s = strings.TrimSpace(s)
	if len(s) == 64 && isHex(s) {
		return "sha256:" + s
	}
	return s
}

func isHex(s string) bool {
	for _, c := range s {
		if !(c >= '0' && c <= '9' || c >= 'a' && c <= 'f') {
			return false
		}
	}
	return s != ""
}

// normCreated turns podman's Go time format
// ("2027-01-01 18:35:51.345774319 +0000 UTC") into RFC 3339.
func normCreated(s string) string {
	s = strings.TrimSpace(s)
	if t, err := time.Parse("2006-01-02 15:04:05.999999999 -0700 MST", s); err == nil {
		return t.Format(time.RFC3339Nano)
	}
	return s
}

func splitComma(s string) []string {
	var out []string
	for _, p := range strings.Split(s, ",") {
		if p = strings.TrimSpace(p); p != "" {
			out = append(out, p)
		}
	}
	return out
}

func firstNonEmpty(lines []string) string {
	for _, l := range lines {
		if s := strings.TrimSpace(l); s != "" {
			return s
		}
	}
	return ""
}

func cleanList(lines []string) []string {
	var out []string
	seen := map[string]bool{}
	for _, l := range lines {
		l = strings.TrimSpace(l)
		if l == "" || strings.HasPrefix(l, "Runlevel") || strings.HasPrefix(l, "Dynamic") || strings.HasPrefix(l, "*") {
			continue
		}
		f := strings.Fields(l)[0]
		if !seen[f] {
			seen[f] = true
			out = append(out, f)
		}
	}
	sort.Strings(out)
	return out
}

// ParseOSRelease parses KEY=value lines.
func ParseOSRelease(lines []string) map[string]string {
	m := map[string]string{}
	for _, l := range lines {
		k, v, ok := strings.Cut(strings.TrimSpace(l), "=")
		if !ok || k == "" || strings.ContainsAny(k, " \t") {
			continue
		}
		if uq, err := strconv.Unquote(v); err == nil {
			v = uq
		} else {
			v = strings.Trim(v, `"'`)
		}
		m[k] = v
	}
	return m
}

// ---- apt ----

// ParseDpkg parses "name\tversion\tsource\tarch" lines from dpkg-query.
func ParseDpkg(lines []string) []Package {
	var out []Package
	for _, l := range lines {
		f := strings.Split(l, "\t")
		if len(f) < 2 || f[0] == "" {
			continue
		}
		p := Package{Name: f[0], Version: f[1], Source: f[0]}
		if len(f) > 2 && strings.TrimSpace(f[2]) != "" {
			p.Source = strings.Fields(f[2])[0]
		}
		if len(f) > 3 {
			p.Arch = f[3]
		}
		out = append(out, p)
	}
	return out
}

var (
	aptInst = regexp.MustCompile(`^Inst (\S+) (?:\[([^\]]+)\] )?\((\S+) ([^)]*)\)`)
	aptRemv = regexp.MustCompile(`^Remv (\S+)(?: \[([^\]]+)\])?`)
	aptArch = regexp.MustCompile(`\[(\S+)\]\s*$`)
)

// ParseAptSim parses `apt-get -s dist-upgrade` output.
func ParseAptSim(lines []string) []Update {
	var out []Update
	for _, l := range lines {
		if m := aptInst.FindStringSubmatch(l); m != nil {
			name, arch := splitArch(m[1])
			u := Update{Name: name, Installed: m[2], Candidate: m[3], Action: "upgrade"}
			if m[2] == "" {
				u.Action = "install"
			}
			if a := aptArch.FindStringSubmatch(m[4]); a != nil {
				u.Arch = a[1]
			} else {
				u.Arch = arch
			}
			if strings.Contains(m[4], "-security") || strings.Contains(m[4], "Debian-Security") {
				u.Security = true
				u.Category = "security"
			}
			out = append(out, u)
		} else if m := aptRemv.FindStringSubmatch(l); m != nil {
			name, arch := splitArch(m[1])
			out = append(out, Update{Name: name, Arch: arch, Installed: m[2], Action: "remove"})
		}
	}
	return out
}

func splitArch(n string) (string, string) {
	if name, arch, ok := strings.Cut(n, ":"); ok {
		return name, arch
	}
	return n, ""
}

// ---- apk ----

// ParseApkDB parses P:/V:/o:/A: records from /lib/apk/db/installed.
func ParseApkDB(lines []string) []Package {
	var out []Package
	var cur Package
	flush := func() {
		if cur.Name != "" {
			if cur.Source == "" {
				cur.Source = cur.Name
			}
			out = append(out, cur)
		}
		cur = Package{}
	}
	for _, l := range lines {
		if strings.TrimSpace(l) == "" {
			flush()
			continue
		}
		if len(l) < 2 || l[1] != ':' {
			continue
		}
		v := l[2:]
		switch l[0] {
		case 'P':
			if cur.Name != "" {
				flush()
			}
			cur.Name = v
		case 'V':
			cur.Version = v
		case 'o':
			cur.Source = v
		case 'A':
			cur.Arch = v
		}
	}
	flush()
	return out
}

var apkLine = regexp.MustCompile(`^\(\d+/\d+\)\s+(Upgrading|Installing|Purging|Downgrading|Replacing|Reinstalling|Updating pinning)\s+(\S+)\s+\(([^)]*)\)`)

// ParseApkSim parses `apk upgrade --simulate` output.
func ParseApkSim(lines []string) []Update {
	var out []Update
	for _, l := range lines {
		m := apkLine.FindStringSubmatch(strings.TrimSpace(l))
		if m == nil {
			continue
		}
		u := Update{Name: m[2]}
		from, to, isPair := strings.Cut(m[3], " -> ")
		switch m[1] {
		case "Upgrading", "Downgrading", "Replacing", "Updating pinning":
			u.Action = "upgrade"
			if isPair {
				u.Installed, u.Candidate = strings.TrimSpace(from), strings.TrimSpace(to)
			} else {
				u.Candidate = strings.TrimSpace(m[3])
			}
		case "Installing":
			u.Action, u.Candidate = "install", strings.TrimSpace(m[3])
		case "Purging":
			u.Action, u.Installed = "remove", strings.TrimSpace(m[3])
		default:
			continue
		}
		out = append(out, u)
	}
	return out
}

var apkVer = regexp.MustCompile(`^(.+)-\d[^-]*-r\d+$`)

func apkStripVersion(s string) string {
	if m := apkVer.FindStringSubmatch(s); m != nil {
		return m[1]
	}
	return s
}

// ---- rpm / dnf ----

// ParseRPM parses "name\tepoch:version-release\tsourcerpm\tarch" lines.
func ParseRPM(lines []string) []Package {
	var out []Package
	for _, l := range lines {
		f := strings.Split(l, "\t")
		if len(f) < 2 || f[0] == "" || f[0] == "gpg-pubkey" {
			continue
		}
		p := Package{Name: f[0], Version: normEpoch(f[1]), Source: f[0]}
		if len(f) > 2 {
			if s := srpmName(f[2]); s != "" {
				p.Source = s
			}
		}
		if len(f) > 3 {
			p.Arch = f[3]
		}
		out = append(out, p)
	}
	return out
}

func normEpoch(v string) string {
	v = strings.TrimPrefix(v, "(none):")
	v = strings.TrimPrefix(v, "0:")
	return v
}

func srpmName(s string) string {
	s = strings.TrimSuffix(strings.TrimSpace(s), ".src.rpm")
	s = strings.TrimSuffix(s, ".nosrc.rpm")
	for i := 0; i < 2; i++ {
		idx := strings.LastIndex(s, "-")
		if idx <= 0 {
			return ""
		}
		s = s[:idx]
	}
	return s
}

// ParseDnfCheckUpdate parses `dnf check-update` output, joining wrapped lines.
// dnf prints a package once per enabled repo that carries the same build, so
// repeated name.arch entries are dropped.
func ParseDnfCheckUpdate(lines []string) []Update {
	var out []Update
	var carry string
	seen := map[string]bool{}
	for _, l := range lines {
		t := strings.TrimSpace(l)
		if t == "" {
			continue
		}
		if strings.HasPrefix(t, "Obsoleting") || strings.HasPrefix(t, "Security:") {
			break
		}
		if strings.HasPrefix(t, "Last metadata") || strings.HasPrefix(t, "Updating and loading") || strings.HasPrefix(t, "Repositories loaded") {
			continue
		}
		if carry != "" {
			t = carry + " " + t
			carry = ""
		}
		f := strings.Fields(t)
		if len(f) == 1 {
			carry = f[0]
			continue
		}
		if len(f) < 2 {
			continue
		}
		dot := strings.LastIndex(f[0], ".")
		if dot <= 0 {
			continue
		}
		if seen[f[0]] {
			continue
		}
		seen[f[0]] = true
		out = append(out, Update{Name: f[0][:dot], Arch: f[0][dot+1:], Candidate: normEpoch(f[1]), Action: "upgrade"})
	}
	return out
}

type advisory struct {
	ID       string
	Severity string
	CVEs     []string
}

var (
	reCVE   = regexp.MustCompile(`^CVE-\d{4}-\d{4,}$`)
	reAdvID = regexp.MustCompile(`^[A-Z][A-Z0-9]*(-[A-Z0-9]+)*-\d{4}[:-][0-9A-Za-z]+(-\d+)?$`)
	reNEVRA = regexp.MustCompile(`^(.+)-(?:\d+:)?[^-]+-[^-]+\.(x86_64|aarch64|noarch|i686|ppc64le|s390x|armv7hl)$`)
	sevRank = map[string]int{"low": 1, "moderate": 2, "important": 3, "critical": 4}
)

// ParseDnfAdvisories extracts package -> advisory/CVE/severity from
// `dnf updateinfo list` (dnf4) or `dnf advisory list` (dnf5) output.
func ParseDnfAdvisories(lines []string) map[string]*advisory {
	out := map[string]*advisory{}
	for _, l := range lines {
		f := strings.Fields(l)
		var pkg, sev, advID string
		var cves []string
		for _, tok := range f {
			switch {
			case reCVE.MatchString(tok):
				cves = append(cves, tok)
			case reNEVRA.MatchString(tok):
				pkg = reNEVRA.FindStringSubmatch(tok)[1]
			case reAdvID.MatchString(tok):
				advID = tok
			default:
				s := strings.ToLower(strings.SplitN(tok, "/", 2)[0])
				if _, ok := sevRank[s]; ok {
					sev = s
				}
			}
		}
		if pkg == "" {
			continue
		}
		a := out[pkg]
		if a == nil {
			a = &advisory{}
			out[pkg] = a
		}
		if advID != "" && a.ID == "" {
			a.ID = advID
		}
		if sevRank[sev] > sevRank[a.Severity] {
			a.Severity = sev
		}
		a.CVEs = appendUniq(a.CVEs, cves...)
	}
	return out
}

func applyAdvisories(updates []Update, adv map[string]*advisory) {
	for i := range updates {
		if a, ok := adv[updates[i].Name]; ok {
			updates[i].Advisory = a.ID
			updates[i].Severity = a.Severity
			updates[i].CVEs = appendUniq(updates[i].CVEs, a.CVEs...)
			updates[i].Security = true
			updates[i].Category = "security"
		}
	}
}

func appendUniq(dst []string, src ...string) []string {
	for _, s := range src {
		dup := false
		for _, d := range dst {
			if d == s {
				dup = true
				break
			}
		}
		if !dup {
			dst = append(dst, s)
		}
	}
	return dst
}

// ---- windows ----

// ParseWU parses the tab-separated WUA search output.
func ParseWU(lines []string) []Update {
	var out []Update
	for _, l := range lines {
		f := strings.Split(strings.TrimRight(l, "\r"), "\t")
		if len(f) < 7 {
			continue
		}
		u := Update{
			KB:       f[1],
			Title:    f[2],
			Severity: strings.ToLower(f[3]),
			Category: f[4],
			Action:   "install",
			Reboot:   strings.TrimSpace(f[6]) == "1",
		}
		u.Name = u.KB
		if u.Name == "" {
			u.Name = f[0]
		}
		if f[5] != "" {
			u.CVEs = strings.Split(f[5], ",")
		}
		u.Security = u.Severity != "" || strings.Contains(strings.ToLower(u.Category), "security")
		out = append(out, u)
	}
	return out
}

// fillInstalled adds installed versions/sources to updates from the package list.
func fillInstalled(updates []Update, pkgs []Package) {
	byName := make(map[string]Package, len(pkgs))
	for _, p := range pkgs {
		byName[p.Name] = p
		if p.Arch != "" {
			byName[p.Name+"."+p.Arch] = p
		}
	}
	for i := range updates {
		u := &updates[i]
		p, ok := byName[u.Name+"."+u.Arch]
		if !ok {
			p, ok = byName[u.Name]
		}
		if !ok {
			continue
		}
		if u.Installed == "" && u.Action != "install" {
			u.Installed = p.Version
		}
		if u.Source == "" {
			u.Source = p.Source
		}
		if u.Arch == "" {
			u.Arch = p.Arch
		}
	}
	for i := range updates {
		if updates[i].Source == "" {
			updates[i].Source = updates[i].Name
		}
	}
}

// Owners: labels that mean something other than docker run manages a
// container. Recreating it under compose would fight that manager.
const (
	OwnerHass      = "home-assistant"
	OwnerSwarm     = "swarm"
	OwnerK8s       = "kubernetes"
	OwnerPortainer = "portainer"
)

var ownerPrefixes = []struct{ prefix, owner string }{
	{"io.hass.", OwnerHass},
	{"com.docker.swarm.", OwnerSwarm},
	{"io.kubernetes.", OwnerK8s},
	{"io.portainer.stack", OwnerPortainer},
}

// OwnerFromLabels names the orchestrator a container's label keys point
// to, or "".
func OwnerFromLabels(keys []string) string {
	for _, k := range keys {
		for _, p := range ownerPrefixes {
			if strings.HasPrefix(k, p.prefix) {
				return p.owner
			}
		}
	}
	return ""
}
