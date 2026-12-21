package checker

import (
	"fmt"
	"strings"
)

// CheckItem represents one evaluated dimension in the safety checklist.
type CheckItem struct {
	Key     string `json:"key"`
	Label   string `json:"label"`
	Status  string `json:"status"` // "pass", "warn", "fail"
	Detail  string `json:"detail"`
	Penalty int    `json:"penalty,omitempty"`
}

// SafetySummary aggregates check pass/fail status and computes the composite safety score
// starting from IP Trust Score and applying transparent deductions for env/leak/availability issues.
type SafetySummary struct {
	IPTrustScore   *int        `json:"ip_trust_score,omitempty"`
	CompositeScore *int        `json:"composite_score,omitempty"`
	CompositeGrade string      `json:"composite_grade,omitempty"`
	PassedChecks   int         `json:"passed_checks"`
	TotalChecks    int         `json:"total_checks"`
	AllGreen       bool        `json:"all_green"`
	TotalPenalty   int         `json:"total_penalty,omitempty"`
	Items          []CheckItem `json:"items,omitempty"`
}

// EvaluateSafety computes a transparent SafetySummary from a completed Report.
func EvaluateSafety(rep *Report) *SafetySummary {
	if rep == nil || rep.TargetMode {
		return nil
	}

	s := &SafetySummary{}
	if rep.Risk != nil && rep.Risk.TrustScore != nil {
		v := *rep.Risk.TrustScore
		s.IPTrustScore = &v
	}

	add := func(item CheckItem) {
		s.Items = append(s.Items, item)
		s.TotalChecks++
		if item.Status == "pass" {
			s.PassedChecks++
		}
		s.TotalPenalty += item.Penalty
	}

	// 1. Exit region check
	if r := rep.Risk; r != nil {
		if r.Restricted {
			add(CheckItem{
				Key:    "region",
				Label:  "出口地区",
				Status: "fail",
				Detail: fmt.Sprintf("受限地区 (%s)", r.RestrictedName),
			})
		} else if r.CountryCode != "" {
			loc := r.CountryCode
			if r.City != "" {
				loc += " · " + r.City
			}
			add(CheckItem{
				Key:    "region",
				Label:  "出口地区",
				Status: "pass",
				Detail: fmt.Sprintf("正常 (%s)", loc),
			})
		}
	}

	// 2. AI availability check
	if rep.Availability != nil && len(rep.Availability.Endpoints) > 0 {
		primaryRestricted := rep.Risk != nil && rep.Risk.Restricted
		okCount := 0
		var okParts []string
		for _, ep := range rep.Availability.Endpoints {
			epRestricted := false
			if ep.CountryCode != "" {
				epRestricted = RestrictedName(ep.CountryCode) != ""
			} else if primaryRestricted {
				epRestricted = endpointAffectedByPrimaryRestriction(rep.Profile, ep.Name)
			}
			if ep.OK && !ep.Blocked && !epRestricted {
				okCount++
				okParts = append(okParts, fmt.Sprintf("%s %dms", ep.Name, ep.LatencyMs))
			}
		}
		total := len(rep.Availability.Endpoints)
		switch {
		case okCount == total:
			detail := fmt.Sprintf("%d/%d 可达", okCount, total)
			if len(okParts) > 0 && len(okParts) <= 3 {
				detail += " (" + strings.Join(okParts, " · ") + ")"
			}
			add(CheckItem{
				Key:    "availability",
				Label:  "AI 可用性",
				Status: "pass",
				Detail: detail,
			})
		case okCount > 0:
			add(CheckItem{
				Key:     "availability",
				Label:   "AI 可用性",
				Status:  "warn",
				Detail:  fmt.Sprintf("%d/%d 可达（部分端点异常）", okCount, total),
				Penalty: 5,
			})
		default:
			add(CheckItem{
				Key:     "availability",
				Label:   "AI 可用性",
				Status:  "fail",
				Detail:  "目标服务不可访问",
				Penalty: 20,
			})
		}
	}

	// 3. DNS leak check
	if d := rep.DNSLeak; d != nil {
		if d.Leaked {
			add(CheckItem{
				Key:     "dns_leak",
				Label:   "DNS 泄露",
				Status:  "warn",
				Detail:  d.Status,
				Penalty: 15,
			})
		} else {
			add(CheckItem{
				Key:    "dns_leak",
				Label:  "DNS 泄露",
				Status: "pass",
				Detail: firstNonEmpty(d.Status, "未检测到泄露"),
			})
		}
	}

	// 4. UDP STUN leak check
	if u := rep.UDPLeak; u != nil {
		if u.Leaked {
			add(CheckItem{
				Key:     "udp_leak",
				Label:   "UDP STUN 泄露",
				Status:  "warn",
				Detail:  u.Status,
				Penalty: 10,
			})
		} else {
			add(CheckItem{
				Key:    "udp_leak",
				Label:  "UDP STUN 泄露",
				Status: "pass",
				Detail: firstNonEmpty(u.Status, "未检测到泄露"),
			})
		}
	}

	// 5. Local timezone consistency
	if env := rep.Environment; env != nil {
		switch env.TZStatus {
		case "match":
			add(CheckItem{
				Key:    "timezone",
				Label:  "系统时区",
				Status: "pass",
				Detail: "时区一致 " + env.TZDetail,
			})
		case "warn_cn":
			add(CheckItem{
				Key:     "timezone",
				Label:   "系统时区",
				Status:  "warn",
				Detail:  "不推荐中国大陆时区 (" + env.LocalTZ + ")",
				Penalty: 15,
			})
		case "mismatch":
			add(CheckItem{
				Key:     "timezone",
				Label:   "系统时区",
				Status:  "warn",
				Detail:  "时区不一致 (" + env.LocalTZ + ")",
				Penalty: 10,
			})
		default:
			add(CheckItem{
				Key:    "timezone",
				Label:  "系统时区",
				Status: "pass",
				Detail: env.TZDetail,
			})
		}

		// 6. Local language consistency
		switch env.LangStatus {
		case "match":
			add(CheckItem{
				Key:    "language",
				Label:  "系统语言",
				Status: "pass",
				Detail: "语言一致 " + env.LocalLang,
			})
		case "mismatch":
			add(CheckItem{
				Key:     "language",
				Label:   "系统语言",
				Status:  "warn",
				Detail:  fmt.Sprintf("语言不一致 (%s vs %s)", env.LocalLang, strings.Join(env.ExpectedLang, "/")),
				Penalty: 10,
			})
		default:
			add(CheckItem{
				Key:    "language",
				Label:  "系统语言",
				Status: "pass",
				Detail: env.LocalLang,
			})
		}
	}

	// 7. IPv6 exit warning (only adds an item when IPv6 is detected)
	if rep.IPv6Detected {
		add(CheckItem{
			Key:     "ipv6",
			Label:   "IPv6 风险",
			Status:  "warn",
			Detail:  "检测到 IPv6 出口（建议禁用 IPv6）",
			Penalty: 5,
		})
	}

	s.AllGreen = s.TotalChecks > 0 && s.PassedChecks == s.TotalChecks

	// Compute composite score
	if rep.Risk != nil && rep.Risk.Restricted {
		zero := 0
		s.CompositeScore = &zero
		s.CompositeGrade = "不可访问"
	} else if s.IPTrustScore != nil {
		score := *s.IPTrustScore - s.TotalPenalty
		if score < 0 {
			score = 0
		}
		if score > 100 {
			score = 100
		}
		s.CompositeScore = &score
		s.CompositeGrade = ScoreGrade(score)
	}

	return s
}

func endpointAffectedByPrimaryRestriction(profile, epName string) bool {
	switch profile {
	case "codex":
		return epName == "chatgpt.com" || epName == "api.openai.com"
	case "gemini":
		return epName == "gemini.google.com" || epName == "generativelanguage.googleapis.com"
	case "agy":
		return epName == "gemini.google.com" || epName == "antigravity.google"
	default:
		return epName == "claude.ai" || epName == "anthropic.com"
	}
}
