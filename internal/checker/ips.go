package checker

import (
	"context"
	"io"
	"net"
	"net/http"
	"regexp"
	"strings"
	"time"
)

// ExitIP holds an exit IP probe result plus optional GeoIP info.
type ExitIP struct {
	IP          string `json:"ip"`
	Country     string `json:"country,omitempty"`
	CountryCode string `json:"country_code,omitempty"`
	Region      string `json:"region,omitempty"`
	City        string `json:"city,omitempty"`
	ISP         string `json:"isp,omitempty"`
	Source      string `json:"source,omitempty"`
	Colo        string `json:"colo,omitempty"`
	Error       string `json:"error,omitempty"`
}

var ipv4Re = regexp.MustCompile(`\b(?:(?:25[0-5]|2[0-4]\d|1?\d?\d)\.){3}(?:25[0-5]|2[0-4]\d|1?\d?\d)\b`)

func parseCloudflareTrace(body string) map[string]string {
	m := make(map[string]string)
	for _, line := range strings.Split(body, "\n") {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		if k, v, ok := strings.Cut(line, "="); ok {
			m[strings.TrimSpace(k)] = strings.TrimSpace(v)
		}
	}
	return m
}

func fetchTrace(ctx context.Context, client *http.Client, rawURL, source string) ExitIP {
	req, err := newRequest(ctx, http.MethodGet, rawURL)
	if err != nil {
		return ExitIP{Source: source, Error: err.Error()}
	}
	resp, err := client.Do(req)
	if err != nil {
		return ExitIP{Source: source, Error: err.Error()}
	}
	defer resp.Body.Close()

	body, err := io.ReadAll(io.LimitReader(resp.Body, 8192))
	if err != nil {
		return ExitIP{Source: source, Error: err.Error()}
	}
	kv := parseCloudflareTrace(string(body))
	ip := kv["ip"]
	if net.ParseIP(ip) == nil {
		return ExitIP{Source: source, Error: "invalid trace response"}
	}
	return ExitIP{
		IP:          ip,
		CountryCode: strings.ToUpper(kv["loc"]),
		Colo:        kv["colo"],
		Source:      source,
	}
}

// FetchClaudeIP queries claude.ai/cdn-cgi/trace to discover the exact exit IP routed to Claude.
func FetchClaudeIP(ctx context.Context, client *http.Client) ExitIP {
	return fetchTrace(ctx, client, "https://claude.ai/cdn-cgi/trace", "claude.ai")
}

// FetchOpenAIIP queries chatgpt.com/cdn-cgi/trace to discover the exact exit IP routed to OpenAI / Codex.
func FetchOpenAIIP(ctx context.Context, client *http.Client) ExitIP {
	return fetchTrace(ctx, client, "https://chatgpt.com/cdn-cgi/trace", "chatgpt.com")
}

// FetchCloudflareIP queries 1.1.1.1/cdn-cgi/trace for the Cloudflare exit IP.
func FetchCloudflareIP(ctx context.Context, client *http.Client) ExitIP {
	return fetchTrace(ctx, client, "https://1.1.1.1/cdn-cgi/trace", "1.1.1.1")
}

// FetchCNIP queries the exact domestic Chinese IP echo services used by ip.net.coffee/claude/ (ip138 -> ip.cn).
func FetchCNIP(ctx context.Context, client *http.Client) ExitIP {
	sources := []struct {
		name string
		url  string
	}{
		{"iP138.com", "https://2026.ip138.com/"},
		{"IP.cn", "https://my.ip.cn/"},
	}

	var lastErr string
	for _, s := range sources {
		sctx, cancel := context.WithTimeout(ctx, 3500*time.Millisecond)
		req, err := newRequest(sctx, http.MethodGet, s.url)
		if err != nil {
			cancel()
			lastErr = err.Error()
			continue
		}
		resp, err := client.Do(req)
		if err != nil {
			cancel()
			lastErr = err.Error()
			continue
		}
		body, err := io.ReadAll(io.LimitReader(resp.Body, 65536))
		resp.Body.Close()
		cancel()
		if err != nil {
			lastErr = err.Error()
			continue
		}
		matches := ipv4Re.FindAllString(string(body), -1)
		for _, m := range matches {
			if !IsPrivateIP(m) {
				return ExitIP{
					IP:          m,
					CountryCode: "CN",
					Source:      s.name,
				}
			}
		}
		lastErr = "no public IPv4 found"
	}
	return ExitIP{Source: "cn", Error: lastErr}
}
