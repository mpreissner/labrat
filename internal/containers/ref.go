// Package containers finds container images with known vulnerabilities and
// images that have a newer build published under the same tag.
package containers

import (
	"errors"
	"strings"
)

// Ref is a parsed image reference.
type Ref struct {
	Registry string // registry host, e.g. docker.io, ghcr.io, localhost:5000
	Repo     string // repository path, e.g. library/nginx
	Tag      string // tag, "latest" when the reference has neither tag nor digest
	Digest   string // sha256:… when the reference pins a digest
}

// DockerHub is the registry name Docker uses for unqualified references.
const DockerHub = "docker.io"

// ParseRef parses an image reference the way the Docker CLI does: a first
// path component with a dot or colon, or "localhost", is a registry host;
// anything else lives on Docker Hub, where one-component names are under
// library/.
func ParseRef(s string) (Ref, error) {
	s = strings.TrimSpace(s)
	if s == "" {
		return Ref{}, errors.New("empty image reference")
	}
	var r Ref
	if i := strings.Index(s, "@"); i >= 0 {
		r.Digest = s[i+1:]
		s = s[:i]
		if !strings.Contains(r.Digest, ":") {
			return Ref{}, errors.New("bad digest in image reference")
		}
	}
	// A tag follows the last colon after the last slash.
	if i := strings.LastIndex(s, ":"); i > strings.LastIndex(s, "/") {
		r.Tag = s[i+1:]
		s = s[:i]
	}
	if s == "" {
		return Ref{}, errors.New("image reference has no repository")
	}
	if i := strings.Index(s, "/"); i > 0 {
		first := s[:i]
		if strings.ContainsAny(first, ".:") || first == "localhost" {
			r.Registry, s = first, s[i+1:]
		}
	}
	if r.Registry == "" || r.Registry == "index.docker.io" || r.Registry == "registry-1.docker.io" {
		r.Registry = DockerHub
		if !strings.Contains(s, "/") {
			s = "library/" + s
		}
	}
	r.Repo = strings.ToLower(s)
	if r.Tag == "" && r.Digest == "" {
		r.Tag = "latest"
	}
	return r, nil
}

// APIHost is the host that serves the registry's /v2 API.
func (r Ref) APIHost() string {
	if r.Registry == DockerHub {
		return "registry-1.docker.io"
	}
	return r.Registry
}

// String renders the normalised reference.
func (r Ref) String() string {
	s := r.Registry + "/" + r.Repo
	if r.Tag != "" {
		s += ":" + r.Tag
	}
	if r.Digest != "" {
		s += "@" + r.Digest
	}
	return s
}

// SameRepo reports whether a RepoDigests entry such as "nginx@sha256:…"
// belongs to the same repository as r, and returns its digest.
func (r Ref) SameRepo(repoDigest string) (string, bool) {
	i := strings.Index(repoDigest, "@")
	if i < 0 {
		return "", false
	}
	o, err := ParseRef(repoDigest[:i])
	if err != nil {
		return "", false
	}
	return repoDigest[i+1:], o.Registry == r.Registry && o.Repo == r.Repo
}
