// Package llm asks a language model for a second opinion on a host's pending
// updates. It is advisory only: nothing here triggers an action.
package llm

import (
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
}

// Reviewer produces a Review from a prompt.
type Reviewer interface {
	Review(ctx context.Context, prompt string) (*Review, error)
	Name() string
}

// Settings selects and configures a provider.
type Settings struct {
	Provider string // none | anthropic | openai
	Model    string
	BaseURL  string
	APIKey   string
	Effort   string
}

// ErrDisabled means no provider is configured.
var ErrDisabled = errors.New("llm review is not configured")

// New builds a Reviewer from settings.
func New(s Settings) (Reviewer, error) {
	switch s.Provider {
	case "anthropic":
		model := s.Model
		if model == "" {
			model = "claude-opus-5-6"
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
		return &anthropicReviewer{client: c, model: model, effort: effort}, nil
	case "openai":
		if s.BaseURL == "" {
			return nil, errors.New("openai-compatible provider needs a base URL (e.g. http://localhost:11434/v1)")
		}
		if s.Model == "" {
			return nil, errors.New("openai-compatible provider needs a model name")
		}
		return &openAIReviewer{base: strings.TrimRight(s.BaseURL, "/"), model: s.Model, key: s.APIKey, http: &http.Client{Timeout: 10 * time.Minute}}, nil
	}
	return nil, ErrDisabled
}

const systemPrompt = `You are an experienced Linux and Windows systems administrator reviewing pending patches for a homelab host before they are applied.
Judge the realistic risk that applying ALL pending updates breaks the applications running on the host, and weigh it against the security value of the fixes.
Be calibrated, not alarmist. Updates from a distribution's own stable or security channel (Debian point and security releases such as ~deb13u1 or +deb12u6, Ubuntu SRUs, RHEL-family errata, Alpine stable-branch rebuilds, Windows cumulative updates) are backported and tested to avoid behaviour changes, and they rarely break anything, including for core packages such as the kernel, libc, systemd, dbus, OpenSSL or Python. Updates marked jump=stable are of this kind.
A required reboot or service restart is downtime to schedule, not a risk of breakage; mention it as a recommendation, not as a reason to rate the risk higher.
Rate "high" only for a specific, nameable reason: a major version upgrade of a database, web server, language runtime, container runtime or the hypervisor stack; a distribution release upgrade; a package that will be removed; an update likely to prompt about changed config files; or services that are already failing. Rate "medium" for real upstream minor upgrades of core or in-use packages. Otherwise rate "low".
The heuristic score is context from simple rules, not a verdict; disagree with it when the evidence warrants. Name the packages behind every concern.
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
	client anthropic.Client
	model  string
	effort string
}

func (a *anthropicReviewer) Name() string { return "anthropic/" + a.model }

func (a *anthropicReviewer) Review(ctx context.Context, prompt string) (*Review, error) {
	ctx, cancel := context.WithTimeout(ctx, 5*time.Minute)
	defer cancel()
	msg, err := a.client.Beta.Messages.New(ctx, anthropic.BetaMessageNewParams{
		Model:     anthropic.Model(a.model),
		MaxTokens: 16000,
		System:    []anthropic.BetaTextBlockParam{{Text: systemPrompt}},
		Messages:  []anthropic.BetaMessageParam{anthropic.NewBetaUserMessage(anthropic.NewBetaTextBlock(prompt))},
		Betas:     []anthropic.AnthropicBeta{anthropic.AnthropicBetaServerSideFallback2026_07_01},
		Fallbacks: anthropic.BetaFallbacksParamOfDefault(),
		OutputConfig: anthropic.BetaOutputConfigParam{
			Effort: anthropic.BetaOutputConfigEffort(a.effort),
			Format: anthropic.BetaJSONOutputFormatParam{Schema: schema},
		},
	})
	if err != nil {
		return nil, fmt.Errorf("anthropic: %w", err)
	}
	switch msg.StopReason {
	case anthropic.BetaStopReasonRefusal:
		return nil, errors.New("anthropic: model declined to review")
	case anthropic.BetaStopReasonSchemaEnforcementFailed:
		return nil, errors.New("anthropic: response did not match the schema")
	}
	var text strings.Builder
	for _, block := range msg.Content {
		if t, ok := block.AsAny().(anthropic.BetaTextBlock); ok {
			text.WriteString(t.Text)
		}
	}
	r, err := parseReview(text.String())
	if err != nil {
		return nil, err
	}
	r.Model = string(msg.Model)
	return r, nil
}

// ---- OpenAI-compatible (Ollama, llama.cpp, vLLM, LM Studio, OpenAI) ----

type openAIReviewer struct {
	base, model, key string
	http             *http.Client
}

func (o *openAIReviewer) Name() string { return "openai/" + o.model }

func (o *openAIReviewer) Review(ctx context.Context, prompt string) (*Review, error) {
	body := map[string]any{
		"model": o.model,
		"messages": []map[string]string{
			{"role": "system", "content": systemPrompt},
			{"role": "user", "content": prompt},
		},
		"temperature":     0.2,
		"response_format": map[string]string{"type": "json_object"},
	}
	text, status, err := o.post(ctx, body)
	if status == http.StatusBadRequest {
		// Some local servers reject response_format; retry without it.
		delete(body, "response_format")
		text, _, err = o.post(ctx, body)
	}
	if err != nil {
		return nil, err
	}
	r, err := parseReview(text)
	if err != nil {
		return nil, err
	}
	r.Model = o.model
	return r, nil
}

func (o *openAIReviewer) post(ctx context.Context, body map[string]any) (string, int, error) {
	b, _ := json.Marshal(body)
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, o.base+"/chat/completions", bytes.NewReader(b))
	if err != nil {
		return "", 0, err
	}
	req.Header.Set("Content-Type", "application/json")
	if o.key != "" {
		req.Header.Set("Authorization", "Bearer "+o.key)
	}
	resp, err := o.http.Do(req)
	if err != nil {
		return "", 0, fmt.Errorf("llm endpoint: %w", err)
	}
	defer resp.Body.Close()
	raw, _ := io.ReadAll(io.LimitReader(resp.Body, 4<<20))
	if resp.StatusCode != http.StatusOK {
		return "", resp.StatusCode, fmt.Errorf("llm endpoint: %d %s", resp.StatusCode, truncate(string(raw), 300))
	}
	var out struct {
		Choices []struct {
			Message struct {
				Content string `json:"content"`
			} `json:"message"`
		} `json:"choices"`
	}
	if err := json.Unmarshal(raw, &out); err != nil {
		return "", resp.StatusCode, fmt.Errorf("llm endpoint: bad response: %w", err)
	}
	if len(out.Choices) == 0 {
		return "", resp.StatusCode, errors.New("llm endpoint: no choices returned")
	}
	return out.Choices[0].Message.Content, resp.StatusCode, nil
}

var thinkRe = regexp.MustCompile(`(?s)<think>.*?</think>`)

// parseReview extracts the JSON object from model text, tolerating code fences
// and reasoning tags emitted by local models.
func parseReview(text string) (*Review, error) {
	text = thinkRe.ReplaceAllString(text, "")
	start := strings.Index(text, "{")
	end := strings.LastIndex(text, "}")
	if start < 0 || end <= start {
		return nil, fmt.Errorf("llm: no JSON object in response: %s", truncate(text, 200))
	}
	var r Review
	if err := json.Unmarshal([]byte(text[start:end+1]), &r); err != nil {
		return nil, fmt.Errorf("llm: invalid JSON: %w", err)
	}
	r.Risk = strings.ToLower(strings.TrimSpace(r.Risk))
	switch r.Risk {
	case "low", "medium", "high":
	default:
		r.Risk = "unknown"
	}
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

// BuildPrompt describes a host, its last scan and the pending updates.
func BuildPrompt(h *store.Host, sc *store.Scan, updates []store.Update, vulns []*store.Vuln) string {
	var b strings.Builder
	fmt.Fprintf(&b, "Host: %s (%s on node %s)\n", h.Name, h.Kind, h.Node)
	fmt.Fprintf(&b, "OS: %s\n", sc.OSName)
	if len(h.TagList()) > 0 {
		fmt.Fprintf(&b, "Tags: %s\n", strings.Join(h.TagList(), ", "))
	}
	fmt.Fprintf(&b, "Reboot already pending: %v\n", sc.RebootRequired)
	if len(sc.FailedServices) > 0 {
		fmt.Fprintf(&b, "Services already failed: %s\n", strings.Join(sc.FailedServices, ", "))
	}
	if len(sc.InUse) > 0 {
		n := sc.InUse
		if len(n) > 60 {
			n = n[:60]
		}
		fmt.Fprintf(&b, "Packages used by running processes: %s\n", strings.Join(n, ", "))
	}
	fmt.Fprintf(&b, "Heuristic host risk score (rule-based, for context): %d/100 (%s)\n", sc.RiskScore, sc.RiskBand)
	fmt.Fprintf(&b, "Vulnerabilities fixed by these updates: %d (KEV: %d, max CVSS %.1f); still open after: %d\n\n",
		sc.VulnFixable, sc.VulnKEV, sc.MaxCVSS, sc.VulnOpen)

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
	return b.String()
}

func orDash(s string) string {
	if s == "" {
		return "-"
	}
	return s
}
