package containers

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"time"
)

// ---- version tags ----

// tagVersion is a tag that looks like a version: an optional "v", numeric
// parts separated by dots, and an optional suffix such as "-alpine".
type tagVersion struct {
	tag    string
	prefix string
	nums   []int
	suffix string
}

var versionTagRe = regexp.MustCompile(`^([vV]?)([0-9]+(?:\.[0-9]+)*)((?:[-_][A-Za-z0-9._-]*)?)$`)

// preRelease matches suffixes of builds that are not releases.
var preRelease = regexp.MustCompile(`(?i)(^|[^a-z])(rc|beta|alpha|dev|nightly|preview|snapshot|pre|canary|test|edge)([^a-z]|$)`)

func parseVersionTag(tag string) (tagVersion, bool) {
	m := versionTagRe.FindStringSubmatch(tag)
	if m == nil {
		return tagVersion{}, false
	}
	v := tagVersion{tag: tag, prefix: m[1], suffix: m[3]}
	for _, p := range strings.Split(m[2], ".") {
		if len(p) > 9 {
			return tagVersion{}, false // a build number or a date stamp, not a version part
		}
		n, _ := strconv.Atoi(p)
		v.nums = append(v.nums, n)
	}
	if preRelease.MatchString(v.suffix) {
		return tagVersion{}, false
	}
	return v, true
}

func (v tagVersion) sameShape(o tagVersion) bool {
	return len(v.nums) == len(o.nums) && v.prefix == o.prefix && v.suffix == o.suffix
}

// cmpNums compares two equal-length version number lists.
func cmpNums(a, b []int) int {
	for i := range a {
		if a[i] != b[i] {
			if a[i] < b[i] {
				return -1
			}
			return 1
		}
	}
	return 0
}

// calendar reports whether a version's first part is a year (2026.8.5):
// moving to the next year is then the next release, not a new major.
func (v tagVersion) calendar() bool { return len(v.nums) > 0 && v.nums[0] >= 2000 && v.nums[0] < 2200 }

// TagCandidates are the newer tags of the same shape as a container's.
type TagCandidates struct {
	Patch string // newest tag on the same release line
	Next  string // newest patch of the next release line
	Major string // newest tag of a newer major version: manual only
}

// Any reports whether any newer tag was found.
func (c TagCandidates) Any() bool { return c.Patch != "" || c.Next != "" || c.Major != "" }

// VersionTag reports whether a tag looks like a version labrat can bump.
func VersionTag(tag string) bool {
	_, ok := parseVersionTag(tag)
	return ok
}

// GroupTags sorts a repository's tags into the newer versions a container
// on current can move to. Only tags with the same number of numeric parts,
// the same "v" prefix and the same suffix count, and pre-releases never do.
//
//   - Patch: every part but the last matches current.
//   - Next: the release line after current's (the first two parts), at its
//     newest patch. For calendar versions the line may be in a later year.
//     Tags with two parts have no next line.
//   - Major: the first part changes (or the tag has a single part). For
//     calendar versions with three parts a new year is a next release
//     instead.
func GroupTags(current string, tags []string) TagCandidates {
	cur, ok := parseVersionTag(current)
	if !ok {
		return TagCandidates{}
	}
	n := len(cur.nums)
	var patch, next, major *tagVersion
	var nextLine []int
	newer := func(best *tagVersion, v tagVersion) bool { return best == nil || cmpNums(v.nums, best.nums) > 0 }
	for _, t := range tags {
		v, ok := parseVersionTag(t)
		if !ok || !cur.sameShape(v) || cmpNums(v.nums, cur.nums) <= 0 {
			continue
		}
		switch {
		case n == 1:
			if newer(major, v) {
				major = &v
			}
		case cmpNums(v.nums[:n-1], cur.nums[:n-1]) == 0:
			if newer(patch, v) {
				patch = &v
			}
		case n == 2:
			if newer(major, v) {
				major = &v
			}
		case v.nums[0] != cur.nums[0] && !cur.calendar():
			if newer(major, v) {
				major = &v
			}
		default:
			// A later release line (first two parts), possibly in a later
			// year for calendar versions: keep only the nearest line.
			line := v.nums[:2]
			switch {
			case nextLine == nil || cmpNums(line, nextLine) < 0:
				nextLine, next = line, &v
			case cmpNums(line, nextLine) == 0 && newer(next, v):
				next = &v
			}
		}
	}
	var c TagCandidates
	if patch != nil {
		c.Patch = patch.tag
	}
	if next != nil {
		c.Next = next.tag
	}
	if major != nil {
		c.Major = major.tag
	}
	return c
}

// ReleaseNotesURL returns a link to a project's releases from an image's
// org.opencontainers.image.source label, when it points to GitHub.
func ReleaseNotesURL(source string) string {
	u, err := url.Parse(strings.TrimSuffix(strings.TrimSpace(source), ".git"))
	if err != nil || u.Scheme != "https" || !strings.EqualFold(u.Host, "github.com") {
		return ""
	}
	parts := strings.Split(strings.Trim(u.Path, "/"), "/")
	if len(parts) < 2 || parts[0] == "" || parts[1] == "" {
		return ""
	}
	return "https://github.com/" + url.PathEscape(parts[0]) + "/" + url.PathEscape(parts[1]) + "/releases"
}

// ---- registry tag listing ----

// TagStore keeps tag lists between restarts.
type TagStore interface {
	RegistryTags(ctx context.Context, key string) (tags []string, fetched time.Time, err error)
	PutRegistryTags(ctx context.Context, key string, tags []string) error
}

// TagTTL is how long a repository's tag list is reused.
const TagTTL = 24 * time.Hour

const maxTagPages = 20

type tagEntry struct {
	tags []string
	err  error
	at   time.Time
}

// Tags lists the tags a repository publishes, paging through the
// registry's Link header. Lists are cached for TagTTL, in memory and in
// the checker's TagCache when it has one; errors for the checker's TTL.
func (c *Checker) Tags(ctx context.Context, ref Ref) ([]string, error) {
	key := ref.Registry + "/" + ref.Repo
	c.mu.Lock()
	ttl := TagTTL
	if e, ok := c.tags[key]; ok && e.err != nil {
		ttl = c.TTL
	}
	if e, ok := c.tags[key]; ok && time.Since(e.at) < ttl {
		c.mu.Unlock()
		return e.tags, e.err
	}
	c.mu.Unlock()
	if c.TagCache != nil {
		if tags, at, err := c.TagCache.RegistryTags(ctx, key); err == nil && time.Since(at) < TagTTL {
			c.putTags(key, tagEntry{tags, nil, at})
			return tags, nil
		}
	}
	tags, err := c.listTags(ctx, ref)
	if ctx.Err() != nil {
		return nil, err
	}
	c.putTags(key, tagEntry{tags, err, time.Now()})
	if err == nil && c.TagCache != nil {
		_ = c.TagCache.PutRegistryTags(ctx, key, tags)
	}
	return tags, err
}

func (c *Checker) putTags(key string, e tagEntry) {
	c.mu.Lock()
	if c.tags == nil {
		c.tags = map[string]tagEntry{}
	}
	c.tags[key] = e
	c.mu.Unlock()
}

func (c *Checker) listTags(ctx context.Context, ref Ref) ([]string, error) {
	scheme := c.Scheme
	if scheme == "" {
		scheme = "https"
	}
	u := scheme + "://" + ref.APIHost() + "/v2/" + ref.Repo + "/tags/list?n=1000"
	var all []string
	tok := ""
	for page := 0; page < maxTagPages && u != ""; page++ {
		resp, body, err := c.manifest(ctx, http.MethodGet, u, tok)
		if err != nil {
			return nil, err
		}
		if resp.StatusCode == http.StatusUnauthorized && tok == "" {
			if tok, err = c.token(ctx, resp.Header.Get("Www-Authenticate"), ref); err != nil {
				return nil, err
			}
			if resp, body, err = c.manifest(ctx, http.MethodGet, u, tok); err != nil {
				return nil, err
			}
		}
		switch resp.StatusCode {
		case http.StatusOK:
		case http.StatusNotFound:
			return nil, errors.New("repository not found")
		case http.StatusUnauthorized, http.StatusForbidden:
			return nil, errors.New("registry requires credentials")
		case http.StatusTooManyRequests:
			return nil, errors.New("registry rate limit reached")
		default:
			return nil, fmt.Errorf("registry returned %s", resp.Status)
		}
		var list struct {
			Tags []string `json:"tags"`
		}
		if err := json.Unmarshal(body, &list); err != nil {
			return nil, fmt.Errorf("registry tag list: %w", err)
		}
		all = append(all, list.Tags...)
		u = nextLink(u, resp.Header.Get("Link"))
	}
	return all, nil
}

// nextLink resolves a `<url>; rel="next"` Link header against the current
// page's URL. Only same-host links are followed, so a token is never sent
// elsewhere.
func nextLink(cur, header string) string {
	for _, part := range strings.Split(header, ",") {
		part = strings.TrimSpace(part)
		if !strings.Contains(part, `rel="next"`) && !strings.Contains(part, "rel=next") {
			continue
		}
		i, j := strings.Index(part, "<"), strings.Index(part, ">")
		if i < 0 || j < i {
			continue
		}
		base, err := url.Parse(cur)
		if err != nil {
			return ""
		}
		next, err := base.Parse(part[i+1 : j])
		if err != nil || next.Host != base.Host || next.Scheme != base.Scheme {
			return ""
		}
		return next.String()
	}
	return ""
}
