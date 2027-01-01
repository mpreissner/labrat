package llm

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func sse(w http.ResponseWriter, chunks ...string) {
	w.Header().Set("Content-Type", "text/event-stream")
	for _, c := range chunks {
		fmt.Fprintf(w, "data: %s\n\n", c)
		w.(http.Flusher).Flush()
	}
}

func delta(content, reasoning string, finish any) string {
	b, _ := json.Marshal(map[string]any{"choices": []any{map[string]any{
		"delta": map[string]any{"content": content, "reasoning": reasoning}, "finish_reason": finish}}})
	return string(b)
}

func TestOpenAIStreamsAndTurnsThinkingOff(t *testing.T) {
	var got map[string]any
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewDecoder(r.Body).Decode(&got)
		sse(w, delta("", "hmm", nil), delta(`{"risk":"low",`, "", nil),
			delta(`"summary":"ok","concerns":[],"recommendations":[]}`, "", "stop"), "[DONE]")
	}))
	defer srv.Close()
	rv, _ := New(Settings{Provider: "openai", BaseURL: srv.URL, Model: "m"})
	r, err := ReviewHost(context.Background(), rv, "prompt")
	if err != nil {
		t.Fatal(err)
	}
	if r.Risk != "low" || got["reasoning_effort"] != "none" || got["stream"] != true || got["max_tokens"] == nil {
		t.Fatalf("review=%+v body=%v", r, got)
	}
}

func TestOpenAIServerDefaultSendsNoReasoning(t *testing.T) {
	var got map[string]any
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewDecoder(r.Body).Decode(&got)
		sse(w, delta("{}", "", "stop"), "[DONE]")
	}))
	defer srv.Close()
	rv, _ := New(Settings{Provider: "openai", BaseURL: srv.URL, Model: "m", Reasoning: "default"})
	if _, err := rv.Call(context.Background(), "s", "u", nil); err != nil {
		t.Fatal(err)
	}
	if _, has := got["reasoning_effort"]; has {
		t.Fatalf("body=%v", got)
	}
}

func TestOpenAIRetriesWithoutReasoning(t *testing.T) {
	calls := 0
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls++
		var body map[string]any
		_ = json.NewDecoder(r.Body).Decode(&body)
		if _, has := body["reasoning_effort"]; has {
			http.Error(w, "unknown field reasoning_effort", http.StatusBadRequest)
			return
		}
		if _, has := body["response_format"]; !has {
			t.Error("response_format dropped along with reasoning_effort")
		}
		sse(w, delta("{}", "", "stop"), "[DONE]")
	}))
	defer srv.Close()
	rv, _ := New(Settings{Provider: "openai", BaseURL: srv.URL, Model: "m"})
	if _, err := rv.Call(context.Background(), "s", "u", nil); err != nil || calls != 2 {
		t.Fatalf("calls=%d err=%v", calls, err)
	}
}

func TestOpenAILengthIsParseError(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		sse(w, delta("", "thinking forever", nil), delta("", "", "length"), "[DONE]")
	}))
	defer srv.Close()
	rv, _ := New(Settings{Provider: "openai", BaseURL: srv.URL, Model: "m"})
	_, err := rv.Call(context.Background(), "s", "u", nil)
	var pe *parseError
	if !errors.As(err, &pe) {
		t.Fatalf("want parseError, got %v", err)
	}
}

func TestOpenAIIdleTimeout(t *testing.T) {
	old := idleTimeout
	idleTimeout = 300 * time.Millisecond
	defer func() { idleTimeout = old }()
	done := make(chan struct{})
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// Thinking chunks keep the call alive past the idle limit, then it stalls.
		for range 4 {
			sse(w, delta("", "…", nil))
			time.Sleep(150 * time.Millisecond)
		}
		select {
		case <-r.Context().Done():
		case <-done:
		}
	}))
	defer srv.Close()
	defer close(done)
	rv, _ := New(Settings{Provider: "openai", BaseURL: srv.URL, Model: "m"})
	start := time.Now()
	_, err := rv.Call(context.Background(), "s", "u", nil)
	if err == nil || !strings.Contains(err.Error(), "no output for") {
		t.Fatalf("err=%v", err)
	}
	if d := time.Since(start); d < 600*time.Millisecond || d > 3*time.Second {
		t.Fatalf("took %s", d)
	}
}

func TestOpenAIOverallTimeout(t *testing.T) {
	done := make(chan struct{})
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		for {
			select {
			case <-r.Context().Done():
				return
			case <-done:
				return
			case <-time.After(50 * time.Millisecond):
				sse(w, delta("", "…", nil))
			}
		}
	}))
	defer srv.Close()
	defer close(done)
	rv, _ := New(Settings{Provider: "openai", BaseURL: srv.URL, Model: "m", Timeout: 400 * time.Millisecond})
	_, err := rv.Call(context.Background(), "s", "u", nil)
	if err == nil || !strings.Contains(err.Error(), "no complete reply within") {
		t.Fatalf("err=%v", err)
	}
}
