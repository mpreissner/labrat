package containers

import (
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"strings"
)

// Update classes: what labrat can do about a container's image.
const (
	ClassOffShelf = "off-the-shelf" // pulled from a registry by tag: updatable in place
	ClassPinned   = "pinned"        // referenced by digest: left alone
	ClassCustom   = "custom"        // built locally or the owner's own image: rebuild it
	ClassUnknown  = "unknown"
)

// UpdateLabel is the container label that opts a container out of updates
// when it is "false".
const UpdateLabel = "labrat.update"

// NormalizeNamespace turns an own-namespace setting entry such as
// "ghcr.io/me/" or "me" into "registry/path" form, as Ref renders it
// without a tag. It returns "" for an entry that is not a namespace.
func NormalizeNamespace(s string) string {
	s = strings.ToLower(strings.Trim(strings.TrimSpace(s), "/"))
	if s == "" || strings.ContainsAny(s, " \t@") {
		return ""
	}
	first, _, _ := strings.Cut(s, "/")
	if !strings.ContainsAny(first, ".:") && first != "localhost" {
		return DockerHub + "/" + s
	}
	if first == "index.docker.io" || first == "registry-1.docker.io" {
		return DockerHub + strings.TrimPrefix(s, first)
	}
	return s
}

// ParseNamespaces splits the own-namespaces setting (one per line, or
// comma-separated) into normalised namespaces.
func ParseNamespaces(setting string) []string {
	var out []string
	for _, f := range strings.FieldsFunc(setting, func(r rune) bool { return r == '\n' || r == ',' || r == '\r' }) {
		if n := NormalizeNamespace(f); n != "" {
			out = append(out, n)
		}
	}
	return out
}

// InNamespace reports whether a reference lives under one of the namespaces.
func (r Ref) InNamespace(namespaces []string) bool {
	full := r.Registry + "/" + r.Repo
	for _, ns := range namespaces {
		if full == ns || strings.HasPrefix(full, ns+"/") {
			return true
		}
	}
	return false
}

// Classify sorts a container's image into an update class. status is the
// registry check's result (see Checker.Status). The reason explains the
// class when it is not off-the-shelf.
func Classify(imageRef string, repoDigests []string, status string, ownNamespaces []string) (class, reason string) {
	ref, err := ParseRef(imageRef)
	if err != nil {
		return ClassUnknown, err.Error()
	}
	if ref.Digest != "" {
		return ClassPinned, "referenced by digest"
	}
	if ref.InNamespace(ownNamespaces) {
		return ClassCustom, "under one of your own namespaces"
	}
	if len(repoDigests) == 0 {
		return ClassCustom, "built or loaded locally"
	}
	same := false
	for _, rd := range repoDigests {
		if _, ok := ref.SameRepo(rd); ok {
			same = true
		}
	}
	if !same {
		return ClassUnknown, "image was pulled under a different name"
	}
	switch status {
	case StatusCurrent, StatusOutdated:
		return ClassOffShelf, ""
	}
	return ClassUnknown, "registry could not be checked"
}

// RebuildWarnings explains why a custom image should be rebuilt: fixable
// CVEs, or a base image that has moved since it was built.
func RebuildWarnings(fixable int, baseName string, baseMoved bool) []string {
	var out []string
	switch {
	case fixable == 1:
		out = append(out, "1 fixable CVE: rebuild to pick up dependency and base-image fixes")
	case fixable > 1:
		out = append(out, fmt.Sprintf("%d fixable CVEs: rebuild to pick up dependency and base-image fixes", fixable))
	}
	if baseMoved && baseName != "" {
		out = append(out, "base image "+baseName+" has been updated since this image was built")
	}
	return out
}

// Compose describes how compose created a container, from its labels.
type Compose struct {
	Project string
	Service string
	Dir     string   // com.docker.compose.project.working_dir
	Files   []string // com.docker.compose.project.config_files
	// Missing: a config file no longer exists on the host.
	Missing bool
}

// Managed reports whether compose can recreate the container.
func (c Compose) Managed() bool {
	return c.Project != "" && c.Service != "" && c.Dir != "" && len(c.Files) > 0
}

// Eligibility is whether labrat may update a container, and why not.
type Eligibility struct {
	OK bool
	// Manual is set for a container labrat cannot recreate itself: the
	// user should pull and recreate it.
	Manual bool
	Reason string
}

// Eligible decides whether a container can be updated in place. self is
// true for labrat's own container.
func Eligible(class, status string, cmp Compose, optOut, excluded, self bool, imageRef string) Eligibility {
	switch {
	case self:
		return Eligibility{Reason: "this is labrat's own container"}
	case class == ClassCustom:
		return Eligibility{Reason: "custom image: rebuild it to update"}
	case class == ClassPinned:
		return Eligibility{Reason: "pinned to a digest"}
	case class != ClassOffShelf:
		return Eligibility{Reason: "update class is unknown"}
	case status != StatusOutdated:
		return Eligibility{Reason: "already current"}
	case optOut:
		return Eligibility{Reason: "labeled " + UpdateLabel + "=false"}
	case excluded:
		return Eligibility{Reason: "excluded from updates in labrat"}
	case cmp.Missing:
		return Eligibility{Reason: "its compose files are gone: this looks like a leftover, remove it instead"}
	case !cmp.Managed():
		return Eligibility{Manual: true, Reason: "manual: recreate with the same options after docker pull " + imageRef}
	}
	return Eligibility{OK: true}
}

// IsSelf reports whether an image reference is labrat's own image.
func IsSelf(imageRef string) bool {
	ref, err := ParseRef(imageRef)
	if err != nil {
		return false
	}
	return ref.Repo == "labrat" || strings.HasSuffix(ref.Repo, "/labrat")
}

// Stateful images hold data whose format can change between versions.
var statefulImages = []string{"postgres", "mysql", "mariadb", "mongo", "redis", "valkey", "elasticsearch", "opensearch",
	"influxdb", "clickhouse", "etcd", "consul", "vault", "minio", "rabbitmq", "kafka", "zookeeper"}

// Dependent images are reverse proxies and identity providers other
// services rely on.
var dependentImages = []string{"traefik", "nginx-proxy-manager", "caddy", "authentik", "keycloak", "authelia"}

// matchImage reports whether the repository's last path component names
// one of the images, e.g. "bitnami/postgresql" matches postgres and
// "goauthentik/server" matches authentik through its namespace.
func matchImage(repo string, names []string) bool {
	parts := strings.Split(repo, "/")
	for _, p := range parts {
		for _, n := range names {
			if p == n || strings.HasPrefix(p, n+"-") || strings.HasPrefix(p, n+"ql") || strings.HasPrefix(p, "go"+n) {
				return true
			}
		}
	}
	return false
}

var majorOnlyTag = regexp.MustCompile(`^v?[0-9]+(-[a-z0-9]+)?$`)

// FloatingTag reports whether a tag moves to new major or minor versions:
// latest, stable, or a major-only tag such as 16 or 16-alpine.
func FloatingTag(tag string) bool {
	switch strings.ToLower(tag) {
	case "latest", "stable", "lts", "mainline", "edge", "release":
		return true
	}
	return majorOnlyTag.MatchString(strings.ToLower(tag))
}

// UpdateRisk is a container update's risk score with its reasons.
type UpdateRisk struct {
	Score   int
	Reasons []string
	// NoBulk keeps the update out of bulk actions: a stateful image on
	// latest may cross a major version with a data migration.
	NoBulk   bool
	Stateful bool
}

// AssessUpdate scores updating a container's image in place.
func AssessUpdate(imageRef string, escape []string) UpdateRisk {
	ref, err := ParseRef(imageRef)
	if err != nil {
		return UpdateRisk{Score: 10, Reasons: []string{"image reference could not be parsed"}}
	}
	r := UpdateRisk{Score: 10, Reasons: []string{"newer image published under tag " + ref.Tag}}
	if FloatingTag(ref.Tag) {
		r.Score += 15
		r.Reasons = append(r.Reasons, "tag "+ref.Tag+" floats: the update may cross a minor or major version")
	}
	if matchImage(ref.Repo, statefulImages) {
		r.Stateful = true
		r.Score += 20
		r.Reasons = append(r.Reasons, "stateful: holds data whose format can change between versions")
		if strings.EqualFold(ref.Tag, "latest") {
			r.Score += 30
			r.NoBulk = true
			r.Reasons = append(r.Reasons, "stateful image on latest: may cross a major version; excluded from bulk updates")
		}
	}
	if matchImage(ref.Repo, dependentImages) {
		r.Score += 10
		r.Reasons = append(r.Reasons, "other services depend on this")
	}
	var prone []string
	for _, f := range escape {
		if f == "net-host" {
			r.Reasons = append(r.Reasons, "shares the host network")
			continue
		}
		prone = append(prone, f)
	}
	if len(prone) > 0 {
		r.Reasons = append(r.Reasons, "escape-prone: "+strings.Join(prone, ", "))
	}
	r.Score = min(r.Score, 100)
	return r
}

// ---- update script ----

var (
	composeNameRe   = regexp.MustCompile(`^[a-z0-9][a-z0-9_.-]*$`)
	containerNameRe = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_.-]*$`)
	containerIDRe   = regexp.MustCompile(`^[0-9a-f]{64}$`)
	// Paths are absolute and free of anything a shell would read.
	composePathRe = regexp.MustCompile(`^/[A-Za-z0-9._/@+-]*$`)
	imageIDRe     = regexp.MustCompile(`^sha256:[0-9a-f]{64}$`)
	imageRefRe    = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._/:@-]*$`)
)

// ProjectUpdate is one compose project's part of a container update.
type ProjectUpdate struct {
	Project  string
	Dir      string
	Files    []string
	Services []string
}

// validate checks every value that is spliced into the script.
func (p ProjectUpdate) validate() error {
	if !composeNameRe.MatchString(p.Project) {
		return fmt.Errorf("invalid compose project name %q", p.Project)
	}
	if !composePathRe.MatchString(p.Dir) || strings.Contains(p.Dir, "..") {
		return fmt.Errorf("invalid compose directory %q", p.Dir)
	}
	if len(p.Files) == 0 {
		return errors.New("compose project has no config files")
	}
	for _, f := range p.Files {
		if !composePathRe.MatchString(f) || strings.Contains(f, "..") {
			return fmt.Errorf("invalid compose file %q", f)
		}
	}
	if len(p.Services) == 0 {
		return errors.New("no services to update")
	}
	for _, s := range p.Services {
		if !composeNameRe.MatchString(s) {
			return fmt.Errorf("invalid compose service name %q", s)
		}
	}
	return nil
}

// composePrefix is the shared "compose -p P --project-directory D -f F…"
// part of a command; $dc is the compose CLI the script found.
func (p ProjectUpdate) composePrefix() string {
	var b strings.Builder
	b.WriteString(`$dc -p '` + p.Project + `' --project-directory '` + p.Dir + `'`)
	for _, f := range p.Files {
		b.WriteString(` -f '` + f + `'`)
	}
	return b.String()
}

func (p ProjectUpdate) services() string {
	return "'" + strings.Join(p.Services, "' '") + "'"
}

// scriptHead finds the compose CLI and checks the config files exist.
func scriptHead(projects []ProjectUpdate) string {
	var b strings.Builder
	b.WriteString("set -u\n")
	b.WriteString("if docker compose version >/dev/null 2>&1; then dc='docker compose'\n")
	b.WriteString("elif command -v docker-compose >/dev/null 2>&1; then dc=docker-compose\n")
	b.WriteString("else echo 'labrat: neither docker compose nor docker-compose is installed' >&2; exit 20; fi\n")
	for _, p := range projects {
		for _, f := range p.Files {
			b.WriteString("[ -f '" + f + "' ] || { echo 'labrat: compose file " + f + " no longer exists' >&2; exit 21; }\n")
		}
	}
	return b.String()
}

// PreflightScript checks, before a snapshot is taken, that the compose CLI
// is installed and every config file still exists (exit 20 or 21 if not).
func PreflightScript(projects []ProjectUpdate) (string, error) {
	if len(projects) == 0 {
		return "", errors.New("nothing to update")
	}
	for _, p := range projects {
		if err := p.validate(); err != nil {
			return "", err
		}
	}
	return scriptHead(projects) + "echo \"labrat: compose is $dc\"\n", nil
}

// UpdateScript pulls each project's services under their current tags and
// recreates them. Before the pull it prints "@@OLD <container> <image id>"
// for each of the services' containers, so a rollback can retag the old
// image.
func UpdateScript(projects []ProjectUpdate) (string, error) {
	if len(projects) == 0 {
		return "", errors.New("nothing to update")
	}
	for _, p := range projects {
		if err := p.validate(); err != nil {
			return "", err
		}
	}
	var b strings.Builder
	b.WriteString(scriptHead(projects))
	b.WriteString("rc=0\n")
	for _, p := range projects {
		pre, svc := p.composePrefix(), p.services()
		b.WriteString("echo 'labrat: updating " + p.Project + ": " + strings.Join(p.Services, " ") + "'\n")
		for _, s := range p.Services {
			b.WriteString("for c in $(docker ps -aq --filter 'label=com.docker.compose.project=" + p.Project +
				"' --filter 'label=com.docker.compose.service=" + s + "'); do\n")
			b.WriteString("  echo \"@@OLD $(docker inspect --format '{{.Name}} {{.Image}}' \"$c\")\"\n")
			b.WriteString("done\n")
		}
		// --ignore-buildable is compose v2 only: retry without it.
		b.WriteString("if " + pre + " pull --ignore-buildable " + svc + " 2>&1 || " + pre + " pull " + svc + " 2>&1; then\n")
		b.WriteString("  " + pre + " up -d --no-deps " + svc + " 2>&1 || { echo 'labrat: up failed for " + p.Project + "'; rc=1; }\n")
		b.WriteString("else\n  echo 'labrat: pull failed for " + p.Project + ": nothing was recreated'; rc=1\nfi\n")
	}
	b.WriteString("exit $rc\n")
	return b.String(), nil
}

// Retag is one image to put back under its reference on rollback.
type Retag struct {
	ImageID string
	Ref     string
}

// RollbackScript retags each old image to its reference and recreates the
// services from it, without pulling.
func RollbackScript(projects []ProjectUpdate, retags []Retag) (string, error) {
	if len(projects) == 0 {
		return "", errors.New("nothing to roll back")
	}
	for _, p := range projects {
		if err := p.validate(); err != nil {
			return "", err
		}
	}
	var b strings.Builder
	b.WriteString(scriptHead(projects))
	b.WriteString("rc=0\n")
	for _, t := range retags {
		if !imageIDRe.MatchString(t.ImageID) || !imageRefRe.MatchString(t.Ref) {
			return "", fmt.Errorf("invalid image %q or reference %q", t.ImageID, t.Ref)
		}
		b.WriteString("docker tag '" + t.ImageID + "' '" + t.Ref + "' || { echo 'labrat: old image " + t.ImageID + " is gone'; rc=1; }\n")
	}
	for _, p := range projects {
		// The retagged image is local, so up uses it without pulling.
		b.WriteString(p.composePrefix() + " up -d --no-deps " + p.services() + " 2>&1 || rc=1\n")
	}
	b.WriteString("exit $rc\n")
	return b.String(), nil
}

// ParseOldImages reads the "@@OLD /name sha256:…" lines of an update
// script's output: container name to old image ID.
func ParseOldImages(out string) map[string]string {
	m := map[string]string{}
	for _, l := range strings.Split(out, "\n") {
		rest, ok := strings.CutPrefix(strings.TrimSpace(l), "@@OLD ")
		if !ok {
			continue
		}
		f := strings.Fields(rest)
		if len(f) == 2 && imageIDRe.MatchString(f[1]) {
			m[strings.TrimPrefix(f[0], "/")] = f[1]
		}
	}
	return m
}

// HealthScript prints each named container's state and health, one per
// line: "name<TAB>status<TAB>health". A missing container prints "missing".
func HealthScript(names []string) (string, error) {
	var b strings.Builder
	for _, n := range names {
		if !containerNameRe.MatchString(n) {
			return "", fmt.Errorf("invalid container name %q", n)
		}
		b.WriteString("printf '%s\\t%s\\n' '" + n + "' \"$(docker inspect --format '{{.State.Status}}\t{{if .State.Health}}{{.State.Health.Status}}{{end}}' '" + n + "' 2>/dev/null || echo missing)\"\n")
	}
	return b.String(), nil
}

// Health is a container's state after an update.
type Health struct {
	Status string // running, restarting, exited, missing…
	Health string // healthy, unhealthy, starting, or "" without a healthcheck
}

// Ready reports whether the container is running and, with a healthcheck,
// healthy.
func (h Health) Ready() bool {
	return h.Status == "running" && (h.Health == "" || h.Health == "healthy")
}

// Settled reports whether waiting longer cannot help.
func (h Health) Settled() bool {
	return h.Ready() || h.Status == "missing" || h.Status == "exited" || h.Status == "dead" || h.Health == "unhealthy"
}

// ParseHealth reads HealthScript's output.
func ParseHealth(out string) map[string]Health {
	m := map[string]Health{}
	for _, l := range strings.Split(out, "\n") {
		f := strings.Split(strings.TrimRight(l, "\r"), "\t")
		if len(f) < 2 || f[0] == "" {
			continue
		}
		h := Health{Status: strings.TrimSpace(f[1])}
		if len(f) > 2 {
			h.Health = strings.TrimSpace(f[2])
		}
		if h.Status == "" {
			h.Status = "missing"
		}
		m[f[0]] = h
	}
	return m
}

// MarshalFiles renders compose files for storage.
func MarshalFiles(files []string) string {
	if len(files) == 0 {
		return "[]"
	}
	b, _ := json.Marshal(files)
	return string(b)
}

// ---- removal ----

// OrphanReason says why a container looks like a leftover worth removing,
// or "" if it does not. Removal is always the user's call: a stopped
// container may be a one-shot job that is meant to stay.
func OrphanReason(state string, composeMissing bool) string {
	stopped := state == "exited" || state == "created" || state == "dead"
	switch {
	case composeMissing && stopped:
		return "stopped, and its compose files are gone"
	case composeMissing:
		return "its compose files are gone: nothing can recreate or update it"
	case state == "dead":
		return "dead: docker could not stop or remove it cleanly"
	case state == "created":
		return "created but never started"
	case state == "exited":
		return "stopped"
	}
	return ""
}

// RemoveTarget is one container to remove.
type RemoveTarget struct {
	ID      string // full 64-hex container ID
	Name    string
	ImageID string // sha256:…, removed too when RemoveImages is set and unused
}

// RemoveScript removes containers by ID, force-stopping running ones. With
// removeImages it also removes each container's image when nothing else
// uses it (docker refuses an image in use, and the script carries on).
// Volumes are never removed. It prints "@@REMOVED <name>" for each
// container removed.
func RemoveScript(targets []RemoveTarget, removeImages bool) (string, error) {
	if len(targets) == 0 {
		return "", errors.New("nothing to remove")
	}
	var b strings.Builder
	b.WriteString("set -u\nrc=0\n")
	seen := map[string]bool{}
	var imgs []string
	for _, t := range targets {
		if !containerIDRe.MatchString(t.ID) || !containerNameRe.MatchString(t.Name) {
			return "", fmt.Errorf("invalid container %q (%q)", t.Name, t.ID)
		}
		b.WriteString("if docker rm -f '" + t.ID + "' >/dev/null 2>&1; then echo '@@REMOVED " + t.Name +
			"'; else echo 'labrat: could not remove " + t.Name + "'; rc=1; fi\n")
		if removeImages && t.ImageID != "" && !seen[t.ImageID] {
			if !imageIDRe.MatchString(t.ImageID) {
				return "", fmt.Errorf("invalid image %q", t.ImageID)
			}
			seen[t.ImageID] = true
			imgs = append(imgs, t.ImageID)
		}
	}
	for _, im := range imgs {
		b.WriteString("if docker image rm '" + im + "' >/dev/null 2>&1; then echo 'labrat: removed image " + im +
			"'; else echo 'labrat: image " + im + " is still in use or tagged elsewhere: kept'; fi\n")
	}
	b.WriteString("exit $rc\n")
	return b.String(), nil
}

// ParseRemoved reads RemoveScript's output: the names removed.
func ParseRemoved(out string) []string {
	var names []string
	for _, l := range strings.Split(out, "\n") {
		if n, ok := strings.CutPrefix(strings.TrimSpace(l), "@@REMOVED "); ok && n != "" {
			names = append(names, n)
		}
	}
	return names
}
