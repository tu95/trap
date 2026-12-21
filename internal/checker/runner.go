package checker

import (
	"context"
	"sync"
	"time"
)

// Report is the full result of running trap.
type Report struct {
	Timestamp    time.Time           `json:"timestamp"`
	DurationMs   int64               `json:"duration_ms"`
	Profile      string              `json:"profile,omitempty"`
	TargetMode   bool                `json:"target_mode,omitempty"`
	IPv6Detected bool                `json:"ipv6_detected"`
	CNExit       *ExitIP             `json:"cn_exit,omitempty"`
	CFExit       *ExitIP             `json:"cloudflare_exit,omitempty"`
	ClaudeExit   *ExitIP             `json:"claude_exit,omitempty"`
	OpenAIExit   *ExitIP             `json:"openai_exit,omitempty"`
	Risk         *RiskReport         `json:"risk,omitempty"`
	Availability *AvailabilityReport `json:"availability,omitempty"`
	DNSLeak      *DNSLeakReport      `json:"dns_leak,omitempty"`
	UDPLeak      *UDPLeakReport      `json:"udp_leak,omitempty"`
	Environment  *EnvReport          `json:"environment,omitempty"`
	Safety       *SafetySummary      `json:"safety,omitempty"`
}

// Run executes the full suite of checks concurrently and returns a Report.
func Run(ctx context.Context, opts Options) *Report {
	start := time.Now()
	timeout := opts.Timeout
	if timeout <= 0 {
		timeout = 10 * time.Second
	}
	client := NewHTTPClient(opts, timeout)
	rep := &Report{Timestamp: start, Profile: opts.Profile}

	// Single-IP inspection mode (`trap --ip 1.2.3.4`)
	if opts.TargetIP != "" {
		rep.TargetMode = true
		rep.IPv6Detected = IsIPv6(opts.TargetIP)
		rep.Risk = FetchRiskReport(ctx, client, opts.TargetIP, false)
		rep.ClaudeExit = &ExitIP{
			IP:          opts.TargetIP,
			Country:     rep.Risk.Country,
			CountryCode: rep.Risk.CountryCode,
			Region:      rep.Risk.Region,
			City:        rep.Risk.City,
			ISP:         rep.Risk.ASOrg,
			Source:      "manual",
		}
		rep.DurationMs = time.Since(start).Milliseconds()
		return rep
	}

	// Step 1: Discover exit IPs in parallel
	var (
		wg1    sync.WaitGroup
		cn     ExitIP
		cf     ExitIP
		claude ExitIP
		openai ExitIP
	)
	switch opts.Profile {
	case "agy", "gemini":
		wg1.Add(2)
		go func() { defer wg1.Done(); cn = FetchCNIP(ctx, client) }()
		go func() { defer wg1.Done(); cf = FetchCloudflareIP(ctx, client) }()
		wg1.Wait()
		rep.CNExit = &cn
		rep.CFExit = &cf
		if IsIPv6(cn.IP) || IsIPv6(cf.IP) {
			rep.IPv6Detected = true
		}
	case "codex":
		wg1.Add(3)
		go func() { defer wg1.Done(); cn = FetchCNIP(ctx, client) }()
		go func() { defer wg1.Done(); cf = FetchCloudflareIP(ctx, client) }()
		go func() { defer wg1.Done(); openai = FetchOpenAIIP(ctx, client) }()
		wg1.Wait()
		rep.CNExit = &cn
		rep.CFExit = &cf
		rep.OpenAIExit = &openai
		if IsIPv6(cn.IP) || IsIPv6(cf.IP) || IsIPv6(openai.IP) {
			rep.IPv6Detected = true
		}
	case "claude":
		wg1.Add(3)
		go func() { defer wg1.Done(); cn = FetchCNIP(ctx, client) }()
		go func() { defer wg1.Done(); cf = FetchCloudflareIP(ctx, client) }()
		go func() { defer wg1.Done(); claude = FetchClaudeIP(ctx, client) }()
		wg1.Wait()
		rep.CNExit = &cn
		rep.CFExit = &cf
		rep.ClaudeExit = &claude
		if IsIPv6(cn.IP) || IsIPv6(cf.IP) || IsIPv6(claude.IP) {
			rep.IPv6Detected = true
		}
	default:
		wg1.Add(4)
		go func() { defer wg1.Done(); cn = FetchCNIP(ctx, client) }()
		go func() { defer wg1.Done(); cf = FetchCloudflareIP(ctx, client) }()
		go func() { defer wg1.Done(); claude = FetchClaudeIP(ctx, client) }()
		go func() { defer wg1.Done(); openai = FetchOpenAIIP(ctx, client) }()
		wg1.Wait()

		rep.CNExit = &cn
		rep.CFExit = &cf
		rep.ClaudeExit = &claude
		rep.OpenAIExit = &openai

		if IsIPv6(cn.IP) || IsIPv6(cf.IP) || IsIPv6(claude.IP) || IsIPv6(openai.IP) {
			rep.IPv6Detected = true
		}
	}

	// Step 2: Run risk analysis, GeoIP enrichments, availability, and STUN in parallel
	var wg2 sync.WaitGroup

	// Enrich CN GeoIP
	if cn.IP != "" {
		wg2.Add(1)
		go func() {
			defer wg2.Done()
			if g := FetchGeoInfo(ctx, client, cn.IP); g != nil {
				cn.Country = g.Country
				if g.CountryCode != "" {
					cn.CountryCode = g.CountryCode
				}
				cn.Region = g.Region
				cn.City = g.City
				cn.ISP = g.ISP
			}
		}()
	}

	// Enrich CF GeoIP
	if cf.IP != "" {
		wg2.Add(1)
		go func() {
			defer wg2.Done()
			if g := FetchGeoInfo(ctx, client, cf.IP); g != nil {
				cf.Country = g.Country
				if g.CountryCode != "" {
					cf.CountryCode = g.CountryCode
				}
				cf.Region = g.Region
				cf.City = g.City
				cf.ISP = g.ISP
			}
		}()
	}

	// Enrich OpenAI GeoIP when not primary risk target
	if openai.IP != "" && opts.Profile != "codex" {
		wg2.Add(1)
		go func() {
			defer wg2.Done()
			if g := FetchGeoInfo(ctx, client, openai.IP); g != nil {
				openai.Country = g.Country
				if g.CountryCode != "" {
					openai.CountryCode = g.CountryCode
				}
				openai.Region = g.Region
				openai.City = g.City
				openai.ISP = g.ISP
			}
		}()
	}

	// Primary risk report target based on profile
	var riskTargetIP, primaryCC string
	switch opts.Profile {
	case "codex":
		riskTargetIP = openai.IP
		primaryCC = openai.CountryCode
	case "agy", "gemini":
		riskTargetIP = cf.IP
		primaryCC = cf.CountryCode
	default:
		riskTargetIP = claude.IP
		primaryCC = claude.CountryCode
	}
	if riskTargetIP == "" {
		riskTargetIP = cf.IP
		primaryCC = cf.CountryCode
	}
	if riskTargetIP != "" {
		wg2.Add(1)
		go func() {
			defer wg2.Done()
			rep.Risk = FetchRiskReport(ctx, client, riskTargetIP, true)
			if rep.Risk != nil {
				if opts.Profile == "codex" && openai.IP != "" {
					openai.Country = rep.Risk.Country
					if rep.Risk.CountryCode != "" {
						openai.CountryCode = rep.Risk.CountryCode
					}
					openai.Region = rep.Risk.Region
					openai.City = rep.Risk.City
					openai.ISP = rep.Risk.ASOrg
				} else if claude.IP != "" {
					claude.Country = rep.Risk.Country
					if rep.Risk.CountryCode != "" {
						claude.CountryCode = rep.Risk.CountryCode
					}
					claude.Region = rep.Risk.Region
					claude.City = rep.Risk.City
					claude.ISP = rep.Risk.ASOrg
				}
			}
		}()
	}

	if !opts.SkipLeaks {
		wg2.Add(3)
		go func() {
			defer wg2.Done()
			rep.Availability = CheckAvailability(ctx, client, opts.Profile)
		}()
		go func() {
			defer wg2.Done()
			rep.UDPLeak = CheckSTUNLeak(ctx, client, riskTargetIP)
		}()
		go func() {
			defer wg2.Done()
			rep.DNSLeak = CheckDNSLeak(ctx, client, primaryCC)
		}()
	}

	wg2.Wait()

	// Step 3: Environment check & finalize DNS leak verdict with enriched country code
	claudeCC := ""
	claudeTZ := ""
	if rep.Risk != nil {
		claudeCC = rep.Risk.CountryCode
		claudeTZ = rep.Risk.Timezone
	} else if primaryCC != "" {
		claudeCC = primaryCC
	}

	if !opts.SkipLeaks {
		if rep.DNSLeak != nil && len(rep.DNSLeak.Servers) > 0 && claudeCC != "" {
			claudeInCN := claudeCC == "CN"
			leaked := false
			for _, s := range rep.DNSLeak.Servers {
				if s.IsChina && !claudeInCN {
					leaked = true
					break
				}
			}
			rep.DNSLeak.Leaked = leaked
			if leaked {
				rep.DNSLeak.Status = "可能泄露 (检测到中国DNS)"
			} else {
				rep.DNSLeak.Status = "未检测到泄露"
			}
		}
		rep.Environment = CheckEnvironment(claudeTZ, claudeCC, opts)
	}

	rep.Safety = EvaluateSafety(rep)
	rep.DurationMs = time.Since(start).Milliseconds()
	return rep
}
