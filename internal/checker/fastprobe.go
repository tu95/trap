package checker

import (
	"context"
	"strings"
	"time"
)

// QuickExitInfo contains the minimal exit info needed to launch a wrapped command with matching TZ/LANG.
type QuickExitInfo struct {
	IP             string
	Country        string
	CountryCode    string
	City           string
	Timezone       string
	Locale         string
	Restricted     bool
	RestrictedName string
	DurationMs     int64
}

// FastProbeClaudeExit quickly probes the current Claude exit IP, timezone, and country code.
func FastProbeClaudeExit(ctx context.Context, opts Options) (*QuickExitInfo, error) {
	return FastProbeExit(ctx, opts, "claude")
}

// FastProbeExit quickly probes the exit IP, timezone, and country code for a target AI profile
// ("claude", "codex", "gemini", "agy", or generic), falling back to Cloudflare trace if needed.
func FastProbeExit(ctx context.Context, opts Options, profile string) (*QuickExitInfo, error) {
	start := time.Now()
	timeout := opts.Timeout
	if timeout <= 0 || timeout > 6*time.Second {
		timeout = 5 * time.Second
	}
	client := NewHTTPClient(opts, timeout)

	var exit ExitIP
	switch strings.ToLower(strings.TrimSpace(profile)) {
	case "codex":
		exit = FetchOpenAIIP(ctx, client)
		if exit.IP == "" {
			exit = FetchCloudflareIP(ctx, client)
		}
	case "gemini", "agy":
		exit = FetchCloudflareIP(ctx, client)
		if exit.IP == "" {
			exit = FetchClaudeIP(ctx, client)
		}
	default:
		exit = FetchClaudeIP(ctx, client)
		if exit.IP == "" {
			exit = FetchCloudflareIP(ctx, client)
		}
	}

	info := &QuickExitInfo{
		IP:          exit.IP,
		CountryCode: strings.ToUpper(strings.TrimSpace(exit.CountryCode)),
	}

	if info.IP != "" {
		rctx, cancel := context.WithTimeout(ctx, 3500*time.Millisecond)
		if d, err := fetchNetCoffeeRisk(rctx, client, info.IP); err == nil && d != nil {
			info.Country = d.Country
			if d.CountryCode != "" {
				info.CountryCode = strings.ToUpper(d.CountryCode)
			}
			info.City = d.City
			info.Timezone = d.Timezone
		}
		cancel()
	}

	if name := RestrictedName(info.CountryCode); name != "" {
		info.Restricted = true
		info.RestrictedName = name
	}
	if info.Timezone == "" {
		info.Timezone = TimezoneForCountry(info.CountryCode)
	}
	if info.Timezone == "" {
		info.Timezone = "America/Los_Angeles"
	}
	info.Locale = LocaleForCountry(info.CountryCode)
	info.DurationMs = time.Since(start).Milliseconds()
	return info, nil
}
