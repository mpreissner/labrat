// Package llm asks a language model for a second opinion on a host's pending
// updates. It is advisory only: nothing here triggers an action.
package llm

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"regexp"
	"strings"
	"time"

	"github.com/anthropics/anthropic-sdk-go/v2"
	"github.com/anthropics/anthropic-sdk-go/v2/option"

	"github.com/mpreissner/labrat/internal/store"
)

// Review is the structured verdict the model returns.
type Review struct {
	Risk            string   `json:"risk"` // low | medium | high
	Summary         string   `json:"summary"`
	Concerns        []string `json:"concerns"`
	Recommendations []string `json:"recommendations"`
	Model           string   `json:"model,omitempty"`
	CreatedAt       int64    `json:"created_at,omitempty"`

	// Hybrid-mode bookkeeping; empty for host-mode reviews.
	Mode          string `json:"mode,omitempty"`  // host | hybrid
	Synth         string `json:"synth,omitempty"` // llm | rules
	InheritedFrom *Ref   `json:"inherited_from,omitempty"`
	Evaluated     int    `json:"evaluated,omitempty"` // units sent to the model in this job
	Cached        int    `json:"cached,omitempty"`    // units answered from the cache
	Skipped       int    `json:"skipped,omitempty"`   // units the model failed to evaluate
}

// Ref points at the scan a review was copied from.
type Ref struct {
	HostID string `json:"host_id"`
	Host   string `json:"host"`
	Scan   int64  `json:"scan"`
}

// Reviewer makes one structured call to a model. Name is provider/model and
// doubles as the evaluation cache's model key.
type Reviewer interface {
	Name() string
	Call(ctx context.Context, system, user string, schema map[string]any) (string, error)
}

// ReviewHost asks for a whole-host verdict from one prompt (host mode).
func ReviewHost(ctx context.Context, r Reviewer, prompt string) (*Review, error) {
	return reviewCall(ctx, r, systemPrompt, prompt)
}

func reviewCall(ctx context.Context, r Reviewer, system, prompt string) (*Review, error) {
	text, err := r.Call(ctx, system, prompt, schema)
	if err != nil {
		return nil, err
	}
	out, err := parseReview(text)
	if err != nil {
		return nil, err
	}
	out.Model = modelName(r.Name())
	return out, nil
}

func modelName(key string) string {
	if _, m, ok := strings.Cut(key, "/"); ok {
		return m
	}
	return key
}

// ModelKey is the Name a Reviewer built from s would report, without
// building one.
func ModelKey(s Settings) string {
	switch s.Provider {
	case "anthropic":
		if s.Model == "" {
			return "anthropic/" + defaultAnthropicModel
		}
		return "anthropic/" + s.Model
	case "openai":
		return "openai/" + s.Model
	}
	return ""
}

const defaultAnthropicModel = "claude-opus-5-6"

// Settings selects and configures a provider.
type Settings struct {
	Provider string // none | anthropic | openai
	Model    string
	BaseURL  string
	APIKey   string
	Effort   string
	// Reasoning is the reasoning_effort sent to an OpenAI-compatible server:
	// "" or "none" turns thinking off, "default" sends nothing, otherwise
	// low | medium | high. Small local models can think for many minutes.
	Reasoning string
	// Timeout caps one model call; zero means DefaultTimeout.
	Timeout time.Duration
}

// DefaultTimeout caps one model call when Settings.Timeout is zero.
const DefaultTimeout = 15 * time.Minute

// idleTimeout fails a streamed call that sends nothing for this long, which
// covers prompt processing before the first token. A var for tests.
var idleTimeout = 3 * time.Minute

// maxTokens bounds every reply, thinking included, so a model that loops
// cannot run until its context is full.
const maxTokens = 16000

// ErrDisabled means no provider is configured.
var ErrDisabled = errors.New("llm review is not configured")

// New builds a Reviewer from settings.
func New(s Settings) (Reviewer, error) {
	switch s.Provider {
	case "anthropic":
		model := s.Model
		if model == "" {
			model = defaultAnthropicModel
		}
		effort := s.Effort
		if effort == "" {
			effort = "medium"
		}
		var opts []option.RequestOption
		if s.APIKey != "" {
			opts = append(opts, option.WithAPIKey(s.APIKey))
		}
		if s.BaseURL != "" {
			opts = append(opts, option.WithBaseURL(s.BaseURL))
		}
		c := anthropic.NewClient(opts...)
		return &anthropicReviewer{client: c, model: model, effort: effort, timeout: timeoutOr(s.Timeout)}, nil
	case "openai":
		if s.BaseURL == "" {
			return nil, errors.New("openai-compatible provider needs a base URL (e.g. http://localhost:11434/v1)")
		}
		if s.Model == "" {
			return nil, errors.New("openai-compatible provider needs a model name")
		}
		reasoning := s.Reasoning
		switch reasoning {
		case "":
			reasoning = "none"
		case "default":
			reasoning = ""
		}
		return &openAIReviewer{base: strings.TrimRight(s.BaseURL, "/"), model: s.Model, key: s.APIKey,
			reasoning: reasoning, timeout: timeoutOr(s.Timeout), http: &http.Client{}}, nil
	}
	return nil, ErrDisabled
}

func timeoutOr(d time.Duration) time.Duration {
	if d <= 0 {
		return DefaultTimeout
	}
	return d
}

const systemPrompt = `You are an experienced Linux and Windows systems administrator reviewing pending patches for a homelab host before they are applied.
Judge the realistic risk that applying ALL pending updates breaks the applications running on the host, and weigh it against the security value of the fixes.
Be calibrated, not alarmist. Updates from a distribution's own stable or security channel (Debian point and security releases such as ~deb13u1 or +deb12u6, Ubuntu SRUs, RHEL-family errata, Alpine stable-branch rebuilds, Windows cumulative updates) are backported and tested to avoid behaviour changes, and they rarely break anything, including for core packages such as the kernel, libc, systemd, dbus, OpenSSL or Python. Updates marked jump=stable are of this kind.
A required reboot or service restart is downtime to schedule, not a risk of breakage; mention it as a recommendation, not as a reason to rate the risk higher.
Rate "high" only for a specific, nameable reason: a major version upgrade of a database, web server, language runtime, container runtime or the hypervisor stack; a distribution release upgrade; a package that will be removed; an update likely to prompt about changed config files; or services that are already failing. Rate "medium" for real upstream minor upgrades of core or in-use packages. Otherwise rate "low".
The heuristic score is context from simple rules, not a verdict; disagree with it when the evidence warrants. Name the packages behind every concern.
The risk rating is about breakage from the updates. Separately, weigh the security exposure that remains after they are applied: container image findings, software outside the package manager and unfixed OS findings. Containers can be escaped, so call out escape-prone containers with findings, known-exploited findings, executables no package owns and a privileged container in the concerns, and recommend the next step (pull a newer image, rebuild a custom image, remove unowned software) when one is clear. Only recommend patching, pulling or rebuilding for findings marked fixable now; when a fix exists but is not applicable (awaiting a new image from the maintainer, not offered to this host, pinned), say so and recommend monitoring for it, and for known-exploited findings with no applicable fix recommend mitigation (isolate, stop or replace the service) instead.
Respond only with JSON: {"risk": "low"|"medium"|"high", "summary": string, "concerns": [string], "recommendations": [string]}. Keep the summary under 80 words and each list item to one sentence.`

var schema = map[string]any{
	"type": "object",
	"properties": map[string]any{
		"risk":            map[string]any{"type": "string", "enum": []string{"low", "medium", "high"}},
		"summary":         map[string]any{"type": "string"},
		"concerns":        map[string]any{"type": "array", "items": map[string]any{"type": "string"}},
		"recommendations": map[string]any{"type": "array", "items": map[string]any{"type": "string"}},
	},
	"required":             []string{"risk", "summary", "concerns", "recommendations"},
	"additionalProperties": false,
}

// ---- Anthropic ----

type anthropicReviewer struct {
	client  anthropic.Client
	model   string
	effort  string
	timeout time.Duration
}

func (a *anthropicReviewer) Name() string { return "anthropic/" + a.model }

func (a *anthropicReviewer) Call(ctx context.Context, system, user string, schema map[string]any) (string, error) {
	ctx, cancel := context.WithTimeout(ctx, a.timeout)
	defer cancel()
	msg, err := a.client.Beta.Messages.New(ctx, anthropic.BetaMessageNewParams{
		Model:     anthropic.Model(a.model),
		MaxTokens: maxTokens,
		System:    []anthropic.BetaTextBlockParam{{Text: system}},
		Messages:  []anthropic.BetaMessageParam{anthropic.NewBetaUserMessage(anthropic.NewBetaTextBlock(user))},
		Betas:     []anthropic.AnthropicBeta{anthropic.AnthropicBetaServerSideFallback2026_07_01},
		Fallbacks: anthropic.BetaFallbacksParamOfDefault(),
		OutputConfig: anthropic.BetaOutputConfigParam{
			Effort: anthropic.BetaOutputConfigEffort(a.effort),
			Format: anthropic.BetaJSONOutputFormatParam{Schema: schema},
		},
	})
	if err != nil {
		return "", fmt.Errorf("anthropic: %w", err)
	}
	switch msg.StopReason {
	case anthropic.BetaStopReasonRefusal:
		return "", errors.New("anthropic: model declined to review")
	case anthropic.BetaStopReasonSchemaEnforcementFailed:
		return "", &parseError{"anthropic: response did not match the schema"}
	}
	var text strings.Builder
	for _, block := range msg.Content {
		if t, ok := block.AsAny().(anthropic.BetaTextBlock); ok {
			text.WriteString(t.Text)
		}
	}
	return text.String(), nil
}

// ---- OpenAI-compatible (Ollama, llama.cpp, vLLM, LM Studio, OpenAI) ----

type openAIReviewer struct {
	base, model, key string
	reasoning        string // reasoning_effort to send; empty sends none
	timeout          time.Duration
	http             *http.Client
}

func (o *openAIReviewer) Name() string { return "openai/" + o.model }

// Call streams the reply, so a model that is still writing (or thinking) is
// not cut off by a fixed deadline, while one that stalls fails after
// idleTimeout. A server that rejects an optional parameter with 400 is
// retried without it.
func (o *openAIReviewer) Call(ctx context.Context, system, user string, _ map[string]any) (string, error) {
	body := map[string]any{
		"model": o.model,
		"messages": []map[string]string{
			{"role": "system", "content": system},
			{"role": "user", "content": user},
		},
		"temperature":     0.2,
		"max_tokens":      maxTokens,
		"stream":          true,
		"response_format": map[string]string{"type": "json_object"},
	}
	if o.reasoning != "" {
		body["reasoning_effort"] = o.reasoning
	}
	for {
		text, status, msg, err := o.post(ctx, body)
		if status != http.StatusBadRequest {
			return text, err
		}
		// Drop the optional parameter the server names, or all of them.
		_, hasR := body["reasoning_effort"]
		_, hasF := body["response_format"]
		switch {
		case hasR && strings.Contains(msg, "reasoning"):
			delete(body, "reasoning_effort")
		case hasF && strings.Contains(msg, "response_format"):
			delete(body, "response_format")
		case hasR || hasF:
			delete(body, "reasoning_effort")
			delete(body, "response_format")
		default:
			return text, err
		}
	}
}

// post sends one request. It returns the reply text, the HTTP status, and
// on a non-200 status the response body.
func (o *openAIReviewer) post(ctx context.Context, body map[string]any) (string, int, string, error) {
	ctx, cancel := context.WithTimeout(ctx, o.timeout)
	defer cancel()
	ctx, cancelIdle := context.WithCancelCause(ctx)
	defer cancelIdle(nil)
	idle := time.AfterFunc(idleTimeout, func() { cancelIdle(errIdle) })
	defer idle.Stop()

	b, _ := json.Marshal(body)
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, o.base+"/chat/completions", bytes.NewReader(b))
	if err != nil {
		return "", 0, "", err
	}
	req.Header.Set("Content-Type", "application/json")
	if o.key != "" {
		req.Header.Set("Authorization", "Bearer "+o.key)
	}
	resp, err := o.http.Do(req)
	if err != nil {
		return "", 0, "", o.callErr(ctx, err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		raw, _ := io.ReadAll(io.LimitReader(resp.Body, 64<<10))
		return "", resp.StatusCode, string(raw), fmt.Errorf("llm endpoint: %d %s", resp.StatusCode, truncate(string(raw), 300))
	}
	if !strings.HasPrefix(resp.Header.Get("Content-Type"), "text/event-stream") {
		// The server ignored stream; read the whole reply.
		raw, err := io.ReadAll(io.LimitReader(resp.Body, 4<<20))
		if err != nil {
			return "", resp.StatusCode, "", o.callErr(ctx, err)
		}
		text, err := parseCompletion(raw)
		return text, resp.StatusCode, "", err
	}

	var text strings.Builder
	finish := ""
	sc := bufio.NewScanner(resp.Body)
	sc.Buffer(make([]byte, 64<<10), 4<<20)
	for sc.Scan() {
		idle.Reset(idleTimeout)
		line, ok := strings.CutPrefix(sc.Text(), "data:")
		if !ok {
			continue
		}
		line = strings.TrimSpace(line)
		if line == "[DONE]" {
			break
		}
		var chunk struct {
			Choices []struct {
				Delta struct {
					Content string `json:"content"`
				} `json:"delta"`
				FinishReason *string `json:"finish_reason"`
			} `json:"choices"`
			Error *struct {
				Message string `json:"message"`
			} `json:"error"`
		}
		if err := json.Unmarshal([]byte(line), &chunk); err != nil {
			return "", resp.StatusCode, "", fmt.Errorf("llm endpoint: bad stream chunk: %w", err)
		}
		if chunk.Error != nil {
			return "", resp.StatusCode, "", fmt.Errorf("llm endpoint: %s", chunk.Error.Message)
		}
		for _, c := range chunk.Choices {
			text.WriteString(c.Delta.Content)
			if c.FinishReason != nil && *c.FinishReason != "" {
				finish = *c.FinishReason
			}
		}
		if text.Len() > 4<<20 {
			return "", resp.StatusCode, "", errors.New("llm endpoint: reply too long")
		}
	}
	if err := sc.Err(); err != nil {
		return "", resp.StatusCode, "", o.callErr(ctx, err)
	}
	if finish == "length" {
		// Out of tokens: batch evaluation retries in smaller pieces.
		return "", resp.StatusCode, "", &parseError{fmt.Sprintf("llm: reply hit the %d-token limit before finishing (thinking counts toward it)", maxTokens)}
	}
	return text.String(), resp.StatusCode, "", nil
}

var errIdle = errors.New("idle")

// callErr names the timeout that ended a call.
func (o *openAIReviewer) callErr(ctx context.Context, err error) error {
	switch {
	case errors.Is(context.Cause(ctx), errIdle):
		return fmt.Errorf("llm endpoint: no output for %s", idleTimeout)
	case errors.Is(ctx.Err(), context.DeadlineExceeded):
		return fmt.Errorf("llm endpoint: no complete reply within %s", o.timeout)
	}
	return fmt.Errorf("llm endpoint: %w", err)
}

func parseCompletion(raw []byte) (string, error) {
	var out struct {
		Choices []struct {
			Message struct {
				Content string `json:"content"`
			} `json:"message"`
			FinishReason string `json:"finish_reason"`
		} `json:"choices"`
	}
	if err := json.Unmarshal(raw, &out); err != nil {
		return "", fmt.Errorf("llm endpoint: bad response: %w", err)
	}
	if len(out.Choices) == 0 {
		return "", errors.New("llm endpoint: no choices returned")
	}
	if out.Choices[0].FinishReason == "length" {
		return "", &parseError{fmt.Sprintf("llm: reply hit the %d-token limit before finishing (thinking counts toward it)", maxTokens)}
	}
	return out.Choices[0].Message.Content, nil
}

var thinkRe = regexp.MustCompile(`(?s)<think>.*?</think>`)

// parseError means the model answered but not with usable JSON. Batch
// evaluation splits and retries on it; other errors end the job.
type parseError struct{ msg string }

func (e *parseError) Error() string { return e.msg }

// extractJSON unmarshals the JSON object in model text into v, tolerating
// code fences and reasoning tags emitted by local models.
func extractJSON(text string, v any) error {
	text = thinkRe.ReplaceAllString(text, "")
	start := strings.Index(text, "{")
	end := strings.LastIndex(text, "}")
	if start < 0 || end <= start {
		return &parseError{fmt.Sprintf("llm: no JSON object in response: %s", truncate(text, 200))}
	}
	if err := json.Unmarshal([]byte(text[start:end+1]), v); err != nil {
		return &parseError{fmt.Sprintf("llm: invalid JSON: %v", err)}
	}
	return nil
}

func normRisk(s string) string {
	s = strings.ToLower(strings.TrimSpace(s))
	switch s {
	case "low", "medium", "high":
		return s
	}
	return "unknown"
}

func parseReview(text string) (*Review, error) {
	var r Review
	if err := extractJSON(text, &r); err != nil {
		return nil, err
	}
	r.Risk = normRisk(r.Risk)
	r.CreatedAt = time.Now().Unix()
	return &r, nil
}

func truncate(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return s[:n] + "…"
}

// ---- prompt ----

// maxPromptUpdates caps how many updates are listed to keep prompts small.
const maxPromptUpdates = 150

// BuildPrompt describes a host, its last scan and the pending updates. hc,
// when set, describes the exposure the updates leave.
func BuildPrompt(h *store.Host, sc *store.Scan, updates []store.Update, vulns []*store.Vuln, hc *HostContext) string {
	var b strings.Builder
	fmt.Fprintf(&b, "Host: %s (%s on node %s)\n", h.Name, h.Kind, h.Node)
	writeHostFacts(&b, h, sc)
	fmt.Fprintf(&b, "Pending updates (%d), highest heuristic risk first:\n", len(updates))
	for i, u := range updates {
		if i == maxPromptUpdates {
			fmt.Fprintf(&b, "... and %d more lower-risk updates\n", len(updates)-i)
			break
		}
		name := u.Name
		if u.Title != "" {
			name = u.Title
		}
		line := fmt.Sprintf("- %s", name)
		if u.Installed != "" || u.Candidate != "" {
			line += fmt.Sprintf(" %s -> %s", orDash(u.Installed), orDash(u.Candidate))
		}
		if u.Action != "upgrade" {
			line += " [" + u.Action + "]"
		}
		var flags []string
		if u.Jump != "" {
			flags = append(flags, "jump="+u.Jump)
		}
		if u.Critical {
			flags = append(flags, "critical")
		}
		if u.InUse {
			flags = append(flags, "in-use")
		}
		if u.Reboot {
			flags = append(flags, "reboot")
		}
		if len(u.Fixed) > 0 {
			flags = append(flags, fmt.Sprintf("fixes %d vulns", len(u.Fixed)))
		}
		if u.Category != "" {
			flags = append(flags, u.Category)
		}
		fmt.Fprintf(&b, "%s (%s; risk %d)\n", line, strings.Join(flags, ", "), u.RiskScore)
	}
	writeNotableVulns(&b, vulns)
	writeExposure(&b, hc)
	return b.String()
}

// writeHostFacts writes what is specific to the host but not its identity,
// so identical hosts get identical prompts apart from the first line.
func writeHostFacts(b *strings.Builder, h *store.Host, sc *store.Scan) {
	fmt.Fprintf(b, "OS: %s\n", sc.OSName)
	if len(h.TagList()) > 0 {
		fmt.Fprintf(b, "Tags: %s\n", strings.Join(h.TagList(), ", "))
	}
	fmt.Fprintf(b, "Reboot already pending: %v\n", sc.RebootRequired)
	if len(sc.FailedServices) > 0 {
		fmt.Fprintf(b, "Services already failed: %s\n", strings.Join(sc.FailedServices, ", "))
	}
	if len(sc.InUse) > 0 {
		n := sc.InUse
		if len(n) > 60 {
			n = n[:60]
		}
		fmt.Fprintf(b, "Packages used by running processes: %s\n", strings.Join(n, ", "))
	}
	fmt.Fprintf(b, "Heuristic host risk score (rule-based, for context): %d/100 (%s)\n", sc.RiskScore, sc.RiskBand)
	fmt.Fprintf(b, "Vulnerabilities fixed by these updates: %d (KEV: %d, max CVSS %.1f); still open after: %d\n\n",
		sc.VulnFixable, sc.VulnKEV, sc.MaxCVSS, sc.VulnOpen)
}

func writeNotableVulns(b *strings.Builder, vulns []*store.Vuln) {
	var notable []string
	for _, v := range vulns {
		if v.Status == "fixed" && (v.KEV || v.CVSSScore >= 7 || v.EPSS >= 0.1) {
			notable = append(notable, fmt.Sprintf("- %s cvss=%.1f epss=%.2f kev=%v pkgs=%s: %s", v.ID, v.CVSSScore, v.EPSS, v.KEV, strings.Join(v.Packages, ","), truncate(v.Summary, 120)))
		}
		if len(notable) == 25 {
			break
		}
	}
	if len(notable) > 0 {
		b.WriteString("\nNotable vulnerabilities fixed:\n")
		b.WriteString(strings.Join(notable, "\n"))
		b.WriteString("\n")
	}
}

func orDash(s string) string {
	if s == "" {
		return "-"
	}
	return s
}
