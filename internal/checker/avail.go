package checker

import (
	"context"
	"io"
	"net/http"
	"strings"
	"sync"
	"time"
)

// EndpointCheck captures reachability and latency for an AI service endpoint.
type EndpointCheck struct {
	Name        string `json:"name"`
	URL         string `json:"url"`
	OK          bool   `json:"ok"`
	StatusCode  int    `json:"status_code,omitempty"`
	LatencyMs   int64  `json:"latency_ms"`
	Blocked     bool   `json:"blocked,omitempty"`
	CountryCode string `json:"country_code,omitempty"`
	Error       string `json:"error,omitempty"`
}

// ServiceStatus captures live official status for an AI provider.
type ServiceStatus struct {
	Provider    string `json:"provider"`
	Indicator   string `json:"indicator"`
	Description string `json:"description"`
	Label       string `json:"label"`
	Error       string `json:"error,omitempty"`
}

// AvailabilityReport aggregates AI endpoint probes and official status checks.
type AvailabilityReport struct {
	Endpoints       []EndpointCheck `json:"endpoints"`
	ServiceStatuses []ServiceStatus `json:"service_statuses,omitempty"`
}

type netCoffeeStatusResp struct {
	Overall          string `json:"overall"`
	OverallIndicator string `json:"overall_indicator"`
}

type statusPageV2Resp struct {
	Status struct {
		Indicator   string `json:"indicator"`
		Description string `json:"description"`
	} `json:"status"`
}

// CheckAvailability probes AI endpoints and official statuses according to profile.
// Supported profiles: "", "all", "claude", "gemini", "agy", "codex".
func CheckAvailability(ctx context.Context, client *http.Client, profile string) *AvailabilityReport {
	type targetSpec struct {
		name    string
		url     string
		isTrace bool
	}

	var targets []targetSpec
	checkClaudeStatus := false
	checkOpenAIStatus := false

	switch strings.ToLower(strings.TrimSpace(profile)) {
	case "agy":
		targets = []targetSpec{
			{"gemini.google.com", "https://gemini.google.com/", false},
			{"antigravity.google", "https://antigravity.google/", false},
		}
	case "gemini":
		targets = []targetSpec{
			{"gemini.google.com", "https://gemini.google.com/", false},
			{"generativelanguage.googleapis.com", "https://generativelanguage.googleapis.com/", false},
		}
	case "codex":
		targets = []targetSpec{
			{"chatgpt.com", "https://chatgpt.com/cdn-cgi/trace", true},
			{"api.openai.com", "https://api.openai.com/v1/models", false},
		}
		checkOpenAIStatus = true
	case "claude":
		targets = []targetSpec{
			{"claude.ai", "https://claude.ai/cdn-cgi/trace", true},
			{"anthropic.com", "https://www.anthropic.com/cdn-cgi/trace", true},
		}
		checkClaudeStatus = true
	default:
		targets = []targetSpec{
			{"claude.ai", "https://claude.ai/cdn-cgi/trace", true},
			{"anthropic.com", "https://www.anthropic.com/cdn-cgi/trace", true},
			{"chatgpt.com", "https://chatgpt.com/cdn-cgi/trace", true},
			{"api.openai.com", "https://api.openai.com/v1/models", false},
			{"gemini.google.com", "https://gemini.google.com/", false},
			{"antigravity.google", "https://antigravity.google/", false},
		}
		checkClaudeStatus = true
		checkOpenAIStatus = true
	}

	rep := &AvailabilityReport{
		Endpoints: make([]EndpointCheck, len(targets)),
	}
	statusCount := 0
	claudeStatusIdx := -1
	openaiStatusIdx := -1
	if checkClaudeStatus {
		claudeStatusIdx = statusCount
		statusCount++
	}
	if checkOpenAIStatus {
		openaiStatusIdx = statusCount
		statusCount++
	}
	if statusCount > 0 {
		rep.ServiceStatuses = make([]ServiceStatus, statusCount)
	}

	var wg sync.WaitGroup
	for i, t := range targets {
		wg.Add(1)
		go func(idx int, name, rawURL string, isTrace bool) {
			defer wg.Done()
			start := time.Now()
			req, err := newRequest(ctx, http.MethodGet, rawURL)
			if err != nil {
				rep.Endpoints[idx] = EndpointCheck{Name: name, URL: rawURL, Error: err.Error(), LatencyMs: -1}
				return
			}
			resp, err := client.Do(req)
			ms := time.Since(start).Milliseconds()
			if err != nil {
				rep.Endpoints[idx] = EndpointCheck{Name: name, URL: rawURL, Error: err.Error(), LatencyMs: -1}
				return
			}
			body, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
			resp.Body.Close()

			cc := ""
			if isTrace {
				kv := parseCloudflareTrace(string(body))
				cc = strings.ToUpper(kv["loc"])
			}

			ok := resp.StatusCode < 500 && resp.StatusCode != 403 && resp.StatusCode != 451
			rep.Endpoints[idx] = EndpointCheck{
				Name:        name,
				URL:         rawURL,
				OK:          ok,
				StatusCode:  resp.StatusCode,
				LatencyMs:   ms,
				Blocked:     resp.StatusCode == 403 || resp.StatusCode == 451,
				CountryCode: cc,
			}
		}(i, t.name, t.url, t.isTrace)
	}

	if checkClaudeStatus {
		// Claude official status (via ip.net.coffee/claude/status.json)
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			var st netCoffeeStatusResp
			if err := fetchJSON(ctx, client, netCoffeeBase+"/claude/status.json", &st); err != nil {
				rep.ServiceStatuses[idx] = ServiceStatus{Provider: "Claude", Error: err.Error()}
				return
			}
			ind := firstNonEmpty(st.OverallIndicator, "none")
			rep.ServiceStatuses[idx] = ServiceStatus{
				Provider:    "Claude",
				Indicator:   ind,
				Description: st.Overall,
				Label:       statusIndicatorLabel(ind),
			}
		}(claudeStatusIdx)
	}

	if checkOpenAIStatus {
		// OpenAI / ChatGPT official status
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			var st statusPageV2Resp
			if err := fetchJSON(ctx, client, "https://status.openai.com/api/v2/status.json", &st); err != nil {
				rep.ServiceStatuses[idx] = ServiceStatus{Provider: "OpenAI", Error: err.Error()}
				return
			}
			ind := firstNonEmpty(st.Status.Indicator, "none")
			rep.ServiceStatuses[idx] = ServiceStatus{
				Provider:    "OpenAI",
				Indicator:   ind,
				Description: st.Status.Description,
				Label:       statusIndicatorLabel(ind),
			}
		}(openaiStatusIdx)
	}

	wg.Wait()
	return rep
}

func statusIndicatorLabel(ind string) string {
	labels := map[string]string{
		"none":        "全部服务正常",
		"minor":       "轻微故障",
		"major":       "重大故障",
		"critical":    "严重故障",
		"maintenance": "维护中",
	}
	if lbl, ok := labels[ind]; ok {
		return lbl
	}
	return "服务异常"
}
