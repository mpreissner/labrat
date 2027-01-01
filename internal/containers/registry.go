package containers

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"
)

// Update statuses.
const (
	StatusCurrent  = "current"
	StatusOutdated = "outdated"
	StatusPinned   = "pinned"
	StatusLocal    = "local"
	StatusUnknown  = "unknown"
)

const manifestAccept = "application/vnd.oci.image.index.v1+json, application/vnd.docker.distribution.manifest.list.v2+json, " +
	"application/vnd.oci.image.manifest.v1+json, application/vnd.docker.distribution.manifest.v2+json"

// Checker looks up the digest a registry currently publishes for a tag.
type Checker struct {
	HTTP *http.Client
	TTL  time.Duration
	// Scheme is "https" unless a test sets it.
	Scheme string

	// TagCache, when set, keeps tag lists between restarts.
	TagCache TagStore

	mu    sync.Mutex
	cache map[string]digestEntry
	tags  map[string]tagEntry
}

type digestEntry struct {
	digest string
	err    error
	at     time.Time
}

// NewChecker returns a checker with a 6-hour cache.
func NewChecker() *Checker {
	return &Checker{HTTP: &http.Client{Timeout: 20 * time.Second}, TTL: 6 * time.Hour}
}

// Status compares a container's image with what its registry publishes.
// repoDigests are the image's RepoDigests. It returns the status, the remote
// digest when known, and a reason for unknown results.
func (c *Checker) Status(ctx context.Context, imageRef string, repoDigests []string) (status, remote, detail string) {
	ref, err := ParseRef(imageRef)
	if err != nil {
		return StatusUnknown, "", err.Error()
	}
	if ref.Digest != "" {
		return StatusPinned, "", ""
	}
	var local []string
	for _, rd := range repoDigests {
		if d, ok := ref.SameRepo(rd); ok {
			local = append(local, d)
		}
	}
	if len(local) == 0 {
		if len(repoDigests) == 0 {
			return StatusLocal, "", "image has no registry digest (built or loaded locally)"
		}
		return StatusUnknown, "", "image was pulled under a different name"
	}
	remote, err = c.Digest(ctx, ref)
	if err != nil {
		return StatusUnknown, "", err.Error()
	}
	for _, d := range local {
		if d == remote {
			return StatusCurrent, remote, ""
		}
	}
	return StatusOutdated, remote, ""
}

// Digest returns the manifest digest published for ref's tag.
func (c *Checker) Digest(ctx context.Context, ref Ref) (string, error) {
	key := ref.String()
	c.mu.Lock()
	if e, ok := c.cache[key]; ok && time.Since(e.at) < c.TTL {
		c.mu.Unlock()
		return e.digest, e.err
	}
	c.mu.Unlock()
	d, _, err := c.lookup(ctx, ref, false)
	if ctx.Err() != nil {
		return "", err // don't cache a cancellation
	}
	c.mu.Lock()
	if c.cache == nil {
		c.cache = map[string]digestEntry{}
	}
	c.cache[key] = digestEntry{d, err, time.Now()}
	c.mu.Unlock()
	return d, err
}

// lookup fetches ref's manifest digest, and with get its body too.
func (c *Checker) lookup(ctx context.Context, ref Ref, get bool) (string, []byte, error) {
	scheme := c.Scheme
	if scheme == "" {
		scheme = "https"
	}
	u := scheme + "://" + ref.APIHost() + "/v2/" + ref.Repo + "/manifests/" + url.PathEscape(ref.Tag)
	method := http.MethodHead
	if get {
		method = http.MethodGet
	}
	resp, body, err := c.manifest(ctx, method, u, "")
	if err != nil {
		return "", nil, err
	}
	tok := ""
	if resp.StatusCode == http.StatusUnauthorized {
		tok, err = c.token(ctx, resp.Header.Get("Www-Authenticate"), ref)
		if err != nil {
			return "", nil, err
		}
		if resp, body, err = c.manifest(ctx, method, u, tok); err != nil {
			return "", nil, err
		}
	}
	if resp.StatusCode == http.StatusOK && !get && resp.Header.Get("Docker-Content-Digest") == "" {
		// some registries omit the digest on HEAD
		if resp, body, err = c.manifest(ctx, http.MethodGet, u, tok); err != nil {
			return "", nil, err
		}
	}
	switch resp.StatusCode {
	case http.StatusOK:
	case http.StatusNotFound:
		return "", nil, errors.New("tag no longer published")
	case http.StatusUnauthorized, http.StatusForbidden:
		return "", nil, errors.New("registry requires credentials")
	case http.StatusTooManyRequests:
		return "", nil, errors.New("registry rate limit reached")
	default:
		return "", nil, fmt.Errorf("registry returned %s", resp.Status)
	}
	d := resp.Header.Get("Docker-Content-Digest")
	if d == "" {
		return "", nil, errors.New("registry did not report a digest")
	}
	return d, body, nil
}

// BaseMoved reports whether an image's OCI base image (its
// org.opencontainers.image.base.name and .base.digest labels) has been
// republished since the image was built. The digest label may name the
// multi-platform index or one platform's manifest, so the base counts as
// unmoved if it matches either.
func (c *Checker) BaseMoved(ctx context.Context, baseName, baseDigest string) (bool, error) {
	if baseName == "" || baseDigest == "" {
		return false, errors.New("image has no base-image labels")
	}
	ref, err := ParseRef(baseName)
	if err != nil {
		return false, err
	}
	if ref.Digest != "" {
		return false, nil // base pinned by digest: it cannot move
	}
	key := "base " + ref.String() + " " + baseDigest
	c.mu.Lock()
	if e, ok := c.cache[key]; ok && time.Since(e.at) < c.TTL {
		c.mu.Unlock()
		return e.digest == "moved", e.err
	}
	c.mu.Unlock()
	moved, err := c.baseMoved(ctx, ref, baseDigest)
	if ctx.Err() != nil {
		return false, err
	}
	v := ""
	if moved {
		v = "moved"
	}
	c.mu.Lock()
	if c.cache == nil {
		c.cache = map[string]digestEntry{}
	}
	c.cache[key] = digestEntry{v, err, time.Now()}
	c.mu.Unlock()
	return moved, err
}

func (c *Checker) baseMoved(ctx context.Context, ref Ref, baseDigest string) (bool, error) {
	d, body, err := c.lookup(ctx, ref, true)
	if err != nil {
		return false, err
	}
	if d == baseDigest {
		return false, nil
	}
	var idx struct {
		Manifests []struct {
			Digest string `json:"digest"`
		} `json:"manifests"`
	}
	if json.Unmarshal(body, &idx) == nil {
		for _, m := range idx.Manifests {
			if m.Digest == baseDigest {
				return false, nil
			}
		}
	}
	return true, nil
}

func (c *Checker) manifest(ctx context.Context, method, u, token string) (*http.Response, []byte, error) {
	req, err := http.NewRequestWithContext(ctx, method, u, nil)
	if err != nil {
		return nil, nil, err
	}
	req.Header.Set("Accept", manifestAccept)
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	resp, err := c.HTTP.Do(req)
	if err != nil {
		return nil, nil, err
	}
	body, _ := io.ReadAll(io.LimitReader(resp.Body, 4<<20))
	resp.Body.Close()
	return resp, body, nil
}

// token fetches an anonymous pull token from a Bearer challenge.
func (c *Checker) token(ctx context.Context, challenge string, ref Ref) (string, error) {
	p := parseChallenge(challenge)
	realm := p["realm"]
	if realm == "" {
		return "", errors.New("registry requires credentials")
	}
	ru, err := url.Parse(realm)
	if err != nil || (ru.Scheme != "https" && ru.Scheme != "http") {
		return "", errors.New("registry sent a bad auth realm")
	}
	q := ru.Query()
	if s := p["service"]; s != "" {
		q.Set("service", s)
	}
	scope := p["scope"]
	if scope == "" {
		scope = "repository:" + ref.Repo + ":pull"
	}
	q.Set("scope", scope)
	ru.RawQuery = q.Encode()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, ru.String(), nil)
	if err != nil {
		return "", err
	}
	resp, err := c.HTTP.Do(req)
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return "", errors.New("registry requires credentials")
	}
	var t struct {
		Token       string `json:"token"`
		AccessToken string `json:"access_token"`
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, 1<<20)).Decode(&t); err != nil {
		return "", fmt.Errorf("registry token: %w", err)
	}
	if t.Token == "" {
		t.Token = t.AccessToken
	}
	if t.Token == "" {
		return "", errors.New("registry returned no token")
	}
	return t.Token, nil
}

// parseChallenge parses `Bearer realm="…",service="…",scope="…"`.
func parseChallenge(h string) map[string]string {
	out := map[string]string{}
	h = strings.TrimSpace(h)
	if !strings.HasPrefix(strings.ToLower(h), "bearer ") {
		return out
	}
	h = h[len("bearer "):]
	for h != "" {
		h = strings.TrimLeft(h, " ,")
		eq := strings.Index(h, "=")
		if eq < 0 {
			break
		}
		k := strings.ToLower(strings.TrimSpace(h[:eq]))
		h = h[eq+1:]
		var v string
		if strings.HasPrefix(h, `"`) {
			end := strings.Index(h[1:], `"`)
			if end < 0 {
				v, h = h[1:], ""
			} else {
				v, h = h[1:end+1], h[end+2:]
			}
		} else {
			end := strings.Index(h, ",")
			if end < 0 {
				v, h = h, ""
			} else {
				v, h = h[:end], h[end:]
			}
		}
		out[k] = v
	}
	return out
}
