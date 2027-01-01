package web

import (
	"html"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"testing"
)

var (
	hrefRe   = regexp.MustCompile(`href="([^"]*)"`)
	selTabRe = regexp.MustCompile(`<a href="([^"]*)" role="tab" class="on" aria-selected="true"`)
)

// TestLinks crawls the console from / and checks that every internal link
// answers 200 and that a Datacenter tab link selects that tab.
func TestLinks(t *testing.T) {
	ts, _, c := newTestServer(t)
	if r := post(t, c, ts, "/login", url.Values{"password": {"correct horse"}}, ts.URL); r.StatusCode != http.StatusSeeOther {
		t.Fatal("login")
	}

	seen := map[string]bool{"/": true}
	frontier := []string{"/"}
	for depth := 0; depth < 3 && len(frontier) > 0; depth++ {
		var next []string
		for _, p := range frontier {
			code, body := get(t, c, ts.URL+p)
			if code != http.StatusOK {
				t.Errorf("GET %s = %d", p, code)
				continue
			}
			checkSelectedTab(t, p, body)
			for _, m := range hrefRe.FindAllStringSubmatch(body, -1) {
				h := html.UnescapeString(m[1])
				if i := strings.IndexByte(h, '#'); i >= 0 {
					h = h[:i]
				}
				if h == "" || !strings.HasPrefix(h, "/") || strings.HasPrefix(h, "//") || strings.HasPrefix(h, "/static/") {
					continue
				}
				if !seen[h] {
					seen[h] = true
					next = append(next, h)
				}
			}
		}
		frontier = next
	}
	if len(seen) < 20 {
		t.Errorf("crawled only %d links", len(seen))
	}
	for _, want := range []string{"/?tab=hosts", "/?tab=vulns", "/?tab=containers", "/?tab=tasks", "/?tab=hosts&f=reboot", "/?tab=vulns&kev=1"} {
		if !seen[want] {
			t.Errorf("no link to %s", want)
		}
	}
}

func checkSelectedTab(t *testing.T, p, body string) {
	t.Helper()
	u, _ := url.Parse(p)
	if u.Path != "/" {
		return
	}
	want := "/"
	if tab := u.Query().Get("tab"); tab != "" && tab != "summary" {
		want = "/?tab=" + tab
	}
	m := selTabRe.FindStringSubmatch(body)
	if m == nil {
		t.Errorf("GET %s: no selected tab", p)
		return
	}
	if got := html.UnescapeString(m[1]); got != want {
		t.Errorf("GET %s: selected tab %s, want %s", p, got, want)
	}
}

func TestListFilters(t *testing.T) {
	ts, _, c := newTestServer(t)
	if r := post(t, c, ts, "/login", url.Values{"password": {"correct horse"}}, ts.URL); r.StatusCode != http.StatusSeeOther {
		t.Fatal("login")
	}
	cases := []struct {
		path      string
		want, not []string
	}{
		{"/", []string{`<a class="tile" href="/?tab=hosts&amp;f=reboot">`, `href="/?tab=vulns&amp;kev=1"`}, []string{`<div class="tile`}},
		{"/?tab=hosts", []string{"web01", "pve1", `href="/?tab=hosts&amp;sort=exposure"`}, nil},
		{"/?tab=hosts&f=reboot", []string{"web01"}, []string{">pve1<"}},
		{"/?tab=hosts&f=unscanned", []string{">pve1<"}, []string{">web01<"}},
		{"/?tab=hosts&q=debian", []string{">web01<"}, []string{">pve1<"}},
		{"/?tab=hosts&q=nomatch", []string{"No hosts match"}, nil},
		{"/?tab=hosts&sort=name", []string{`href="/?tab=hosts&amp;sort=-name">Host ▾`}, nil},
		{"/?tab=containers", []string{"proxy", "old-worker", "edge / proxy", "newer image"}, nil},
		{"/?tab=containers&status=outdated", []string{">proxy<"}, []string{">old-worker<"}},
		{"/?tab=containers&managed=run", []string{"No containers match"}, nil},
		{"/?tab=containers&q=worker", []string{">old-worker<"}, []string{">proxy<"}},
		{"/?tab=vulns&sev=low&fix=open", nil, []string{"DSA-1-1"}},
		{"/?tab=tasks&status=degraded", []string{`href="/?tab=tasks"`}, nil},
	}
	for _, tc := range cases {
		code, body := get(t, c, ts.URL+tc.path)
		if code != http.StatusOK {
			t.Errorf("GET %s = %d", tc.path, code)
			continue
		}
		body = workspace(body)
		for _, w := range tc.want {
			if !strings.Contains(body, w) {
				t.Errorf("GET %s: missing %q", tc.path, w)
			}
		}
		for _, w := range tc.not {
			if strings.Contains(body, w) {
				t.Errorf("GET %s: unexpected %q", tc.path, w)
			}
		}
	}

	// the task list moved to the Datacenter Tasks tab
	for from, to := range map[string]string{
		"/jobs":                      "/?tab=tasks",
		"/jobs?status=failed&kind=x": "/?tab=tasks&kind=x&status=failed",
		"/jobs?msg=Queued+1":         "/?tab=tasks&msg=Queued+1",
	} {
		resp, err := c.Get(ts.URL + from)
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		if resp.StatusCode != http.StatusSeeOther || resp.Header.Get("Location") != to {
			t.Errorf("GET %s = %d %s, want 303 %s", from, resp.StatusCode, resp.Header.Get("Location"), to)
		}
	}
}

// workspace cuts the page down to the <main id="workspace"> element, leaving
// out the nav tree and the tasks pane, which name every host.
func workspace(body string) string {
	if i := strings.Index(body, `<main id="workspace"`); i >= 0 {
		body = body[i:]
	}
	if i := strings.Index(body, "</main>"); i >= 0 {
		body = body[:i]
	}
	return body
}

func TestQueryHref(t *testing.T) {
	r, _ := http.NewRequest("GET", "/?tab=hosts&f=kev&sort=name&bogus=1", nil)
	q := newQuery(r, "hosts")
	if got := q.Href("q", "web"); got != "/?tab=hosts&f=kev&q=web&sort=name" {
		t.Errorf("Href = %s", got)
	}
	if got := q.Toggle("f", "kev"); got != "/?tab=hosts&sort=name" {
		t.Errorf("Toggle off = %s", got)
	}
	if got := q.Sort("name"); got != "/?tab=hosts&f=kev&sort=-name" {
		t.Errorf("Sort = %s", got)
	}
	if q.SortMark("name") == "" || q.SortMark("updates") != "" {
		t.Error("SortMark")
	}
}
