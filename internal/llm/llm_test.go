package llm

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/mpreissner/labrat/internal/store"
)

func TestParseReview(t *testing.T) {
	cases := []struct {
		in, risk string
		ok       bool
	}{
		{`{"risk":"Low","summary":"s","concerns":[],"recommendations":[]}`, "low", true},
		{"<think>{\"risk\":\"high\"} hmm</think>\n```json\n{\"risk\":\"medium\",\"summary\":\"x\"}\n```", "medium", true},
		{`{"risk":"catastrophic"}`, "unknown", true},
		{`no json here`, "", false},
		{`{"risk": }`, "", false},
	}
	for _, c := range cases {
		r, err := parseReview(c.in)
		if (err == nil) != c.ok {
			t.Errorf("parseReview(%q) err=%v, want ok=%v", c.in, err, c.ok)
			continue
		}
		if c.ok && r.Risk != c.risk {
			t.Errorf("parseReview(%q).Risk=%q want %q", c.in, r.Risk, c.risk)
		}
	}
}

func TestOpenAICompatibleRetriesWithoutResponseFormat(t *testing.T) {
	calls := 0
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls++
		if r.URL.Path != "/v1/chat/completions" || r.Header.Get("Authorization") != "Bearer k" {
			t.Errorf("unexpected request %s auth=%q", r.URL.Path, r.Header.Get("Authorization"))
		}
		var body map[string]any
		_ = json.NewDecoder(r.Body).Decode(&body)
		if _, has := body["response_format"]; has {
			http.Error(w, "response_format unsupported", http.StatusBadRequest)
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"choices": []any{map[string]any{"message": map[string]any{
			"content": `{"risk":"high","summary":"kernel jump","concerns":["reboot"],"recommendations":["snapshot"]}`}}}})
	}))
	defer srv.Close()

	rv, err := New(Settings{Provider: "openai", BaseURL: srv.URL + "/v1/", Model: "llama", APIKey: "k"})
	if err != nil {
		t.Fatal(err)
	}
	r, err := ReviewHost(context.Background(), rv, "prompt")
	if err != nil {
		t.Fatal(err)
	}
	if calls != 2 || r.Risk != "high" || r.Model != "llama" || len(r.Concerns) != 1 {
		t.Fatalf("calls=%d review=%+v", calls, r)
	}
}

func TestNewValidation(t *testing.T) {
	if _, err := New(Settings{Provider: "none"}); err != ErrDisabled {
		t.Errorf("none: %v", err)
	}
	if _, err := New(Settings{Provider: "openai", Model: "m"}); err == nil {
		t.Error("openai without base URL accepted")
	}
}

func TestBuildPrompt(t *testing.T) {
	h := &store.Host{Name: "web01", Kind: "qemu"}
	sc := &store.Scan{OSName: "Debian 13", InUse: []string{"nginx"}}
	p := BuildPrompt(h, sc, []store.Update{{Name: "nginx", Installed: "1.0", Candidate: "2.0", Jump: "major", InUse: true}},
		[]*store.Vuln{{ID: "CVE-1", Severity: "high", CVSSScore: 8.1, Status: "fixed"}}, nil)
	for _, w := range []string{"web01", "Debian 13", "nginx", "2.0", "CVE-1"} {
		if !strings.Contains(p, w) {
			t.Errorf("prompt missing %q", w)
		}
	}
}
