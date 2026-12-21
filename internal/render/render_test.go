package render

import (
	"bytes"
	"strings"
	"testing"

	"github.com/tu95/trap/internal/checker"
)

func TestRenderLaunchPlan(t *testing.T) {
	var buf bytes.Buffer
	RenderLaunchPlan(&buf, LaunchPlan{
		Command:     "agy",
		FullCommand: "agy",
		ExitLabel:   "35.212.172.73 (US · The Dalles)",
		LocalTZ:     "Asia/Shanghai",
		LocalLang:   "zh_CN",
		TargetTZ:    "America/Los_Angeles",
		TargetLang:  "en_US.UTF-8",
		LanguageVar: "en_US:en",
	}, Options{NoColor: true})

	out := buf.String()
	for _, want := range []string{
		"启动环境伪装 · 即将为 agy 注入以下环境",
		"Asia/Shanghai  →  America/Los_Angeles",
		"zh_CN  →  en_US.UTF-8",
		"TZ=America/Los_Angeles",
		"LANG=en_US.UTF-8  LC_ALL=en_US.UTF-8",
		"LC_MESSAGES=en_US.UTF-8  LANGUAGE=en_US:en",
		"35.212.172.73 (US · The Dalles)",
	} {
		if !strings.Contains(out, want) {
			t.Fatalf("expected output to contain %q, got:\n%s", want, out)
		}
	}
	t.Logf("\n%s", out)
}

func TestRenderRecheckReportAllGreen(t *testing.T) {
	ipScore := 98
	before := &checker.Report{
		Profile:    "agy",
		DurationMs: 1420,
		Risk: &checker.RiskReport{
			IP:          "35.212.172.73",
			CountryCode: "US",
			City:        "The Dalles",
			Timezone:    "America/Los_Angeles",
			TrustScore:  &ipScore,
			Grade:       "极度纯净",
		},
		Availability: &checker.AvailabilityReport{
			Endpoints: []checker.EndpointCheck{
				{Name: "gemini.google.com", OK: true, StatusCode: 200, LatencyMs: 180},
				{Name: "antigravity.google", OK: true, StatusCode: 200, LatencyMs: 210},
			},
		},
		DNSLeak: &checker.DNSLeakReport{Leaked: false, Status: "未检测到泄露"},
		UDPLeak: &checker.UDPLeakReport{Leaked: false, Status: "未检测到泄露"},
		Environment: checker.CheckEnvironmentWithEnv("America/Los_Angeles", "US", checker.Options{}, map[string]string{
			"TZ":     "Asia/Shanghai",
			"LC_ALL": "zh_CN.UTF-8",
			"LANG":   "zh_CN.UTF-8",
		}),
	}
	before.Safety = checker.EvaluateSafety(before)

	after := *before
	after.DurationMs = 1580
	after.Environment = checker.CheckEnvironmentWithEnv("America/Los_Angeles", "US", checker.Options{}, map[string]string{
		"TZ":          "America/Los_Angeles",
		"LC_ALL":      "en_US.UTF-8",
		"LANG":        "en_US.UTF-8",
		"HTTPS_PROXY": "http://127.0.0.1:7890",
	})
	after.Safety = checker.EvaluateSafety(&after)

	var buf bytes.Buffer
	RenderRecheckReport(&buf, before, &after, Options{NoColor: true})
	out := buf.String()

	for _, want := range []string{
		"伪装后第二轮复检 · 全绿通过 (6/6 项全部通过",
		"原 Asia/Shanghai ⚠ → ✓",
		"原 zh_CN.UTF-8 ⚠ → ✓",
		"4/6 → 6/6 全绿通过",
		"73 → 98/100 (+25 ↑)",
		"综合安全评分提升 +25 分",
	} {
		if !strings.Contains(out, want) {
			t.Fatalf("expected recheck output to contain %q, got:\n%s", want, out)
		}
	}
	t.Logf("\n%s", out)
}

func TestRenderRecheckReportWithRemainingLeak(t *testing.T) {
	ipScore := 90
	before := &checker.Report{
		Profile:    "codex",
		DurationMs: 1500,
		Risk: &checker.RiskReport{
			IP:          "35.212.172.73",
			CountryCode: "US",
			City:        "The Dalles",
			Timezone:    "America/Los_Angeles",
			TrustScore:  &ipScore,
			Grade:       "纯净",
		},
		Availability: &checker.AvailabilityReport{
			Endpoints: []checker.EndpointCheck{
				{Name: "chatgpt.com", OK: true, StatusCode: 200, LatencyMs: 160},
			},
		},
		DNSLeak: &checker.DNSLeakReport{Leaked: true, Status: "可能泄露 (检测到中国DNS)"},
		UDPLeak: &checker.UDPLeakReport{Leaked: false, Status: "未检测到泄露"},
		Environment: checker.CheckEnvironmentWithEnv("America/Los_Angeles", "US", checker.Options{}, map[string]string{
			"TZ":     "Asia/Shanghai",
			"LC_ALL": "zh_CN.UTF-8",
		}),
	}
	before.Safety = checker.EvaluateSafety(before)

	after := *before
	after.DurationMs = 1350
	after.Environment = checker.CheckEnvironmentWithEnv("America/Los_Angeles", "US", checker.Options{}, map[string]string{
		"TZ":     "America/Los_Angeles",
		"LC_ALL": "en_US.UTF-8",
	})
	after.Safety = checker.EvaluateSafety(&after)

	var buf bytes.Buffer
	RenderRecheckReport(&buf, before, &after, Options{NoColor: true})
	out := buf.String()

	for _, want := range []string{
		"5/6 项通过（仍有 1 项需关注",
		"可能泄露 (检测到中国DNS)",
		"3/6 → 5/6 通过",
		"50 → 75/100 (+25 ↑)",
		"DNS 泄露",
	} {
		if !strings.Contains(out, want) {
			t.Fatalf("expected partial recheck output to contain %q, got:\n%s", want, out)
		}
	}
	t.Logf("\n%s", out)
}
