package render

import (
	"encoding/json"
	"fmt"
	"io"
	"os"
	"strings"
	"unicode/utf8"

	"github.com/tu95/trap/internal/checker"
	"github.com/tu95/trap/internal/history"
)

// Options controls terminal formatting.
type Options struct {
	MaskIP  bool
	NoColor bool
	JSON    bool
}

type palette struct {
	reset       string
	bold        string
	dim         string
	red         string
	brightGreen string
	green       string
	yellow      string
	amber       string
	cyan        string
	orange      string
	gray        string
}

func makePalette(noColor bool) palette {
	if noColor || os.Getenv("NO_COLOR") != "" || !isTerminal(os.Stdout) {
		return palette{}
	}
	return palette{
		reset:       "\033[0m",
		bold:        "\033[1m",
		dim:         "\033[2m",
		red:         "\033[91m",
		brightGreen: "\033[92m",
		green:       "\033[32m",
		yellow:      "\033[93m",
		amber:       "\033[38;5;208m", // vivid orange for poor score (25-49)
		cyan:        "\033[36m",
		orange:      "\033[38;5;173m", // Claude warm terracotta
		gray:        "\033[90m",
	}
}

func isTerminal(f *os.File) bool {
	fi, err := f.Stat()
	if err != nil {
		return false
	}
	return (fi.Mode() & os.ModeCharDevice) != 0
}

// RenderReport writes the full trap report to w (JSON or formatted ANSI terminal UI).
func RenderReport(w io.Writer, rep *checker.Report, hist []history.Entry, opts Options) error {
	if opts.JSON {
		enc := json.NewEncoder(w)
		enc.SetIndent("", "  ")
		return enc.Encode(rep)
	}

	c := makePalette(opts.NoColor)
	ipStr := func(ip string) string {
		if ip == "" {
			return c.gray + "获取失败" + c.reset
		}
		if opts.MaskIP {
			return checker.MaskIP(ip)
		}
		return ip
	}

	// Header
	headerTitle := "trap · AI 出口 IP 纯净度与风险检测"
	switch rep.Profile {
	case "agy":
		headerTitle = "trap · AGY (反重力 / Antigravity) IP 纯净度与可用性检测"
	case "gemini":
		headerTitle = "trap · Gemini IP 纯净度与可用性检测"
	case "codex":
		headerTitle = "trap · Codex (OpenAI) IP 纯净度与可用性检测"
	case "claude":
		headerTitle = "trap · Claude AI IP 纯净度与风险检测"
	}
	fmt.Fprintf(w, "\n%s%s╭─ %s%s\n", c.bold, c.orange, headerTitle, c.reset)
	fmt.Fprintf(w, "%s╰─ 本地直跑 · 0 上报 · 耗时 %.2fs%s\n", c.gray, float64(rep.DurationMs)/1000.0, c.reset)

	if rep.IPv6Detected {
		fmt.Fprintf(w, "\n%s⚠ 检测到 IPv6 出口：不建议采用 IPv6 访问 AI 服务，容易触发风控。%s\n", c.yellow, c.reset)
	}

	// 1. Exit IPs (skip CN/CF in --ip manual mode)
	if !rep.TargetMode {
		section(w, c, "出口 IP 分流探测")
		renderExitLine(w, c, "中国出口 IPv4", rep.CNExit, ipStr)
		switch rep.Profile {
		case "agy", "gemini":
			renderExitLine(w, c, "代理出口 IP", rep.CFExit, ipStr)
		case "codex":
			renderExitLine(w, c, "Cloudflare 出口", rep.CFExit, ipStr)
			renderExitLine(w, c, "OpenAI/Codex 出口", rep.OpenAIExit, ipStr)
		case "claude":
			renderExitLine(w, c, "Cloudflare 出口", rep.CFExit, ipStr)
			renderExitLine(w, c, "Claude AI 出口", rep.ClaudeExit, ipStr)
		default:
			renderExitLine(w, c, "Cloudflare 出口", rep.CFExit, ipStr)
			renderExitLine(w, c, "Claude AI 出口", rep.ClaudeExit, ipStr)
			if rep.OpenAIExit != nil {
				renderExitLine(w, c, "OpenAI/Codex 出口", rep.OpenAIExit, ipStr)
			}
		}
	} else if rep.ClaudeExit != nil {
		section(w, c, "目标 IP")
		renderExitLine(w, c, "查询目标 IP", rep.ClaudeExit, ipStr)
	}

	// 2. IP Properties & Security
	if rep.Risk != nil {
		r := rep.Risk
		section(w, c, "IP 属性与安全检测")
		locParts := compactStrings(r.Country, r.Region, r.City)
		loc := strings.Join(locParts, " · ")
		if loc == "" {
			loc = "未知"
		}
		kv(w, c, "归属地区", loc)
		kv(w, c, "IP 属性", formatIPType(c, r))
		asnLine := compactStrings(r.ASN, r.ASOrg)
		if len(asnLine) == 0 {
			kv(w, c, "ASN / 运营商", "未知")
		} else {
			kv(w, c, "ASN / 运营商", strings.Join(asnLine, " "))
		}

		secLine := fmt.Sprintf("VPN %s  ·  代理 %s  ·  Tor %s  ·  机器人 %s  ·  滥用 %s",
			boolBadge(c, r.IsVPN, "是", "未检测到"),
			boolBadge(c, r.IsProxy, "是", "未检测到"),
			boolBadge(c, r.IsTor, "是", "未检测到"),
			boolBadge(c, r.IsCrawler, "是", "否"),
			boolBadge(c, r.IsAbuser, "有记录", "无记录"),
		)
		if r.AbuserScore != "" {
			secLine += fmt.Sprintf(" %s(%s)%s", c.dim, r.AbuserScore, c.reset)
		}
		kv(w, c, "安全标签", secLine)
	}

	// 3. AI Availability & Official Status (Claude, ChatGPT/Codex, Google Gemini & Antigravity)
	if rep.Availability != nil {
		section(w, c, "AI 可用性与服务状态")
		primaryRestricted := rep.Risk != nil && rep.Risk.Restricted
		for _, ep := range rep.Availability.Endpoints {
			epRestricted := false
			if ep.CountryCode != "" {
				epRestricted = checker.RestrictedName(ep.CountryCode) != ""
			} else if primaryRestricted {
				switch rep.Profile {
				case "codex":
					epRestricted = ep.Name == "chatgpt.com" || ep.Name == "api.openai.com"
				case "gemini":
					epRestricted = ep.Name == "gemini.google.com" || ep.Name == "generativelanguage.googleapis.com"
				case "agy":
					epRestricted = ep.Name == "gemini.google.com" || ep.Name == "antigravity.google"
				default:
					epRestricted = ep.Name == "claude.ai" || ep.Name == "anthropic.com"
				}
			}

			var val string
			if epRestricted {
				val = fmt.Sprintf("%s✗ 不可访问 (受限地区)%s", c.red, c.reset)
			} else if ep.Blocked {
				val = fmt.Sprintf("%s✗ 被拦截 (HTTP %d, %dms)%s", c.red, ep.StatusCode, ep.LatencyMs, c.reset)
			} else if ep.OK {
				col, lbl := latencyBadge(c, ep.LatencyMs)
				val = fmt.Sprintf("%s✓ %s%s %s(%dms, HTTP %d)%s", col, lbl, c.reset, c.dim, ep.LatencyMs, ep.StatusCode, c.reset)
			} else {
				val = fmt.Sprintf("%s✗ 不可访问%s %s(%s)%s", c.red, c.reset, c.dim, truncate(ep.Error, 48), c.reset)
			}
			kv(w, c, ep.Name, val)
		}
		for _, st := range rep.Availability.ServiceStatuses {
			label := st.Provider + " 官方状态"
			if st.Error != "" {
				kv(w, c, label, c.gray+"查询失败"+c.reset)
				continue
			}
			col := c.green
			if st.Indicator == "minor" || st.Indicator == "maintenance" {
				col = c.yellow
			} else if st.Indicator == "major" || st.Indicator == "critical" {
				col = c.red
			}
			kv(w, c, label, fmt.Sprintf("%s● %s%s %s(%s)%s", col, st.Label, c.reset, c.dim, st.Description, c.reset))
		}
	}

	// 4. Leak Detection (DNS + UDP STUN)
	if rep.DNSLeak != nil || rep.UDPLeak != nil {
		section(w, c, "泄露检测 (DNS & UDP)")
		if d := rep.DNSLeak; d != nil {
			col := c.green
			icon := "✓"
			if d.Leaked {
				col = c.yellow
				icon = "⚠"
			}
			kv(w, c, "DNS 泄露", fmt.Sprintf("%s%s %s%s", col, icon, d.Status, c.reset))
			for i, s := range d.Servers {
				if i >= 3 {
					break
				}
				tag := ""
				if s.Note != "" {
					tag += fmt.Sprintf(" %s[%s]%s", c.dim, s.Note, c.reset)
				}
				if s.IsChina && d.Leaked {
					tag += fmt.Sprintf(" %s[中国DNS]%s", c.yellow, c.reset)
				}
				extra := strings.Join(compactStrings(s.CountryCode, s.ISP), " · ")
				if extra != "" {
					extra = " " + c.dim + "(" + extra + ")" + c.reset
				}
				label := "DNS 出口"
				if i > 0 {
					label = ""
				}
				kv(w, c, label, ipStr(s.IP)+extra+tag)
			}
			if len(d.Servers) == 0 && len(d.LocalDNS) > 0 {
				kv(w, c, "本机 DNS", c.dim+strings.Join(d.LocalDNS, ", ")+c.reset)
			}
		}

		if u := rep.UDPLeak; u != nil {
			col := c.green
			icon := "✓"
			if u.Leaked {
				col = c.yellow
				icon = "⚠"
			}
			kv(w, c, "UDP STUN 泄露", fmt.Sprintf("%s%s %s%s", col, icon, u.Status, c.reset))
			if u.PublicIP != "" {
				extra := strings.Join(compactStrings(u.CC, u.Country), " ")
				if extra != "" {
					extra = " " + c.dim + "(" + extra + ")" + c.reset
				}
				kv(w, c, "UDP 出口 IP", ipStr(u.PublicIP)+extra)
			}
		}
	}

	// 5. Local Environment Consistency
	if env := rep.Environment; env != nil {
		section(w, c, "本地环境一致性")
		var tzBadge string
		switch env.TZStatus {
		case "match":
			tzBadge = fmt.Sprintf("%s✓ 时区一致%s %s", c.green, c.reset, env.TZDetail)
		case "warn_cn":
			tzBadge = fmt.Sprintf("%s⚠ 不推荐中国大陆时区%s %s(%s)%s", c.yellow, c.reset, c.dim, env.TZDetail, c.reset)
		case "mismatch":
			tzBadge = fmt.Sprintf("%s⚠ 时区不一致%s %s(%s)%s", c.yellow, c.reset, c.dim, env.TZDetail, c.reset)
		default:
			tzBadge = env.TZDetail
		}
		kv(w, c, "系统时区", tzBadge)

		var langBadge string
		switch env.LangStatus {
		case "match":
			langBadge = fmt.Sprintf("%s✓ 语言一致%s %s", c.green, c.reset, env.LocalLang)
		case "mismatch":
			langBadge = fmt.Sprintf("%s⚠ 语言不一致%s %s(本地: %s, 出口常用: %s)%s",
				c.yellow, c.reset, c.dim, env.LocalLang, strings.Join(env.ExpectedLang, "/"), c.reset)
		default:
			langBadge = env.LocalLang
		}
		kv(w, c, "系统语言", langBadge)
		kv(w, c, "当前代理", c.dim+env.ProxySummary+c.reset)
	}

	// 6. Recent Local History (show compact summary if > 1 entries)
	if len(hist) > 1 {
		section(w, c, "近期 Claude 出口历史 (仅本地存储)")
		limit := len(hist)
		if limit > 5 {
			limit = 5
		}
		for i := 0; i < limit; i++ {
			h := hist[i]
			ts := h.Time.Local().Format("01-02 15:04")
			if i == 0 {
				ts += " (当前)"
			}
			scorePart := ""
			if h.TrustScore != nil {
				scorePart = fmt.Sprintf(" · %d分", *h.TrustScore)
			}
			locPart := strings.Join(compactStrings(h.CountryCode, h.Location), " ")
			if locPart != "" {
				locPart = " " + c.dim + locPart + scorePart + c.reset
			}
			kv(w, c, ts, ipStr(h.IP)+locPart)
		}
	}

	// Bottom section: Trust Score (with score gauge on the very last line, color-coded by score)
	if r := rep.Risk; r != nil {
		scoreTitle := "出口信任评分 (Trust Score)"
		restrictedWarn := "切勿登录受限 AI 服务，极易触发风控或封号！"
		switch rep.Profile {
		case "claude":
			scoreTitle = "Claude 信任评分 (Trust Score)"
			restrictedWarn = "切勿登录 Claude，极易封号！"
		case "codex":
			scoreTitle = "Codex / OpenAI 信任评分 (Trust Score)"
			restrictedWarn = "切勿登录 OpenAI / Codex，极易触发风控或封号！"
		case "gemini":
			scoreTitle = "Gemini 信任评分 (Trust Score)"
			restrictedWarn = "不建议访问 Gemini，容易触发地区限制或风控！"
		case "agy":
			scoreTitle = "AGY (反重力) 信任评分 (Trust Score)"
			restrictedWarn = "不建议访问 Gemini / Antigravity，容易触发风控！"
		}
		section(w, c, scoreTitle)

		if r.Restricted {
			kv(w, c, "支持地区", fmt.Sprintf("%s✗ 受限地区 (%s) — %s%s", c.red, r.RestrictedName, restrictedWarn, c.reset))
		} else if r.CountryCode != "" {
			kv(w, c, "支持地区", fmt.Sprintf("%s✓ 正常 (%s)%s", c.green, r.CountryCode, c.reset))
		} else {
			kv(w, c, "支持地区", c.gray+"未知"+c.reset)
		}

		if len(r.Sources) > 0 {
			kv(w, c, "情报数据源", c.dim+strings.Join(r.Sources, " + ")+c.reset)
		}

		if rep.Safety != nil && rep.Environment != nil {
			if r.TrustScore == nil {
				kv(w, c, "IP 信任评分", c.gray+"— 无数据"+c.reset)
			} else {
				score := *r.TrustScore
				scoreColor := scoreColorFor(c, score, r.Restricted)
				bar := gaugeBar(score, 28, scoreColor, c.gray, c.reset)
				kv(w, c, "IP 信任评分", fmt.Sprintf("%s %s%s%d/100 [%s]%s", bar, c.bold, scoreColor, score, r.Grade, c.reset))
			}

			s := rep.Safety
			if s.CompositeScore != nil {
				comp := *s.CompositeScore
				compColor := scoreColorFor(c, comp, r.Restricted)
				bar := gaugeBar(comp, 28, compColor, c.gray, c.reset)
				note := formatSafetyNote(c, s, r.Restricted)
				kv(w, c, "综合安全评分", fmt.Sprintf("%s %s%s%d/100 [%s]%s%s", bar, c.bold, compColor, comp, s.CompositeGrade, c.reset, note))
			} else if s.TotalChecks > 0 {
				if s.AllGreen {
					kv(w, c, "环境检测汇总", fmt.Sprintf("%s✓ %d/%d 项全部通过%s", c.brightGreen, s.PassedChecks, s.TotalChecks, c.reset))
				} else {
					kv(w, c, "环境检测汇总", fmt.Sprintf("%s⚠ %d/%d 项通过%s", c.yellow, s.PassedChecks, s.TotalChecks, c.reset))
				}
			}
		} else {
			if r.TrustScore == nil {
				kv(w, c, "信任评分", c.gray+"— 无数据"+c.reset)
			} else {
				score := *r.TrustScore
				scoreColor := scoreColorFor(c, score, r.Restricted)
				bar := gaugeBar(score, 28, scoreColor, c.gray, c.reset)
				kv(w, c, "信任评分", fmt.Sprintf("%s %s%s%d/100 [%s]%s", bar, c.bold, scoreColor, score, r.Grade, c.reset))
			}
		}
	}

	fmt.Fprintln(w)
	return nil
}

// LaunchPlan describes the spoofed environment that trap is about to inject into a launched command.
type LaunchPlan struct {
	Command     string
	FullCommand string
	ExitLabel   string
	LocalTZ     string
	LocalLang   string
	TargetTZ    string
	TargetLang  string
	LanguageVar string
	ProxyNote   string
	Risky       bool
	RiskReasons []string
}

// RenderLaunchPlan prints a prominent, structured summary of the spoofed environment before launching.
func RenderLaunchPlan(w io.Writer, plan LaunchPlan, opts Options) {
	if opts.JSON {
		return
	}
	c := makePalette(opts.NoColor)
	borderCol := c.brightGreen
	titleIcon := "🛡"
	titleText := fmt.Sprintf("启动环境伪装 · 即将为 %s 注入以下环境", plan.Command)
	footerText := "环境已自动对齐出口地区，屏蔽本机时区与语言特征泄露"
	if plan.Risky {
		borderCol = c.yellow
		titleIcon = "⚠"
		titleText = fmt.Sprintf("启动环境伪装 · 检测到风险 (%s)", strings.Join(plan.RiskReasons, " / "))
		footerText = "⚠ 当前出口存在风控风险，默认不建议直接启动"
	}

	bar := func() string { return borderCol + "│" + c.reset }
	row := func(label, val string) {
		fmt.Fprintf(w, "%s  %s%s%s  %s\n", bar(), c.gray, padDisplayRight(label, 18), c.reset, val)
	}

	fmt.Fprintf(w, "%s%s╭─ %s %s%s\n", c.bold, borderCol, titleIcon, titleText, c.reset)

	if plan.LocalTZ != "" && plan.LocalTZ != plan.TargetTZ {
		row("时区对齐 (TZ)", fmt.Sprintf("%s%s%s  %s→%s  %s%s%s%s",
			c.yellow, plan.LocalTZ, c.reset,
			c.dim, c.reset,
			c.bold, c.brightGreen, plan.TargetTZ, c.reset))
	} else {
		row("时区设置 (TZ)", fmt.Sprintf("%s%s%s%s", c.bold, c.brightGreen, plan.TargetTZ, c.reset))
	}

	if plan.LocalLang != "" && plan.LocalLang != plan.TargetLang {
		row("语言对齐 (LANG)", fmt.Sprintf("%s%s%s  %s→%s  %s%s%s%s",
			c.yellow, plan.LocalLang, c.reset,
			c.dim, c.reset,
			c.bold, c.brightGreen, plan.TargetLang, c.reset))
	} else {
		row("语言设置 (LANG)", fmt.Sprintf("%s%s%s%s", c.bold, c.brightGreen, plan.TargetLang, c.reset))
	}

	row("完整注入变量", fmt.Sprintf("%sTZ=%s%s", c.cyan, plan.TargetTZ, c.reset))
	row("", fmt.Sprintf("%sLANG=%s  LC_ALL=%s%s", c.cyan, plan.TargetLang, plan.TargetLang, c.reset))
	row("", fmt.Sprintf("%sLC_MESSAGES=%s  LANGUAGE=%s%s", c.cyan, plan.TargetLang, plan.LanguageVar, c.reset))

	if plan.ProxyNote != "" {
		row("代理环境变量", fmt.Sprintf("%s%s%s", c.yellow, plan.ProxyNote, c.reset))
	}
	if plan.ExitLabel != "" {
		row("当前出口节点", fmt.Sprintf("%s%s%s", c.bold, plan.ExitLabel, c.reset))
	}
	row("启动目标命令", fmt.Sprintf("%s%s%s", c.bold, plan.FullCommand, c.reset))

	fmt.Fprintf(w, "%s╰─ %s%s\n\n", borderCol, footerText, c.reset)
}

// RenderRecheckReport prints the Round 2 verification results collected inside the spoofed environment,
// highlighting newly green checks and any composite score improvement compared to Round 1.
func RenderRecheckReport(w io.Writer, before, after *checker.Report, opts Options) {
	if opts.JSON || after == nil {
		return
	}
	c := makePalette(opts.NoColor)

	afterSafety := after.Safety
	if afterSafety == nil {
		afterSafety = checker.EvaluateSafety(after)
	}
	if afterSafety == nil {
		return
	}
	var beforeSafety *checker.SafetySummary
	if before != nil {
		beforeSafety = before.Safety
		if beforeSafety == nil {
			beforeSafety = checker.EvaluateSafety(before)
		}
	}

	afterRestricted := after.Risk != nil && after.Risk.Restricted
	allGreen := afterSafety.AllGreen && !afterRestricted
	sec := float64(after.DurationMs) / 1000.0

	var delta int
	hasDelta := beforeSafety != nil && beforeSafety.CompositeScore != nil && afterSafety.CompositeScore != nil
	if hasDelta {
		delta = *afterSafety.CompositeScore - *beforeSafety.CompositeScore
	}

	var warnLabels []string
	for _, it := range afterSafety.Items {
		if it.Status != "pass" {
			warnLabels = append(warnLabels, it.Label)
		}
	}

	var borderCol, titleIcon, titleText, footerText string
	switch {
	case afterRestricted:
		borderCol = c.red
		titleIcon = "✗"
		titleText = fmt.Sprintf("伪装后第二轮复检 · 受限地区拦截 (%s · 耗时 %.2fs)", after.Risk.RestrictedName, sec)
		footerText = "✗ 出口仍为受限地区，环境伪装无法绕过 IP 地区封控，请切换代理节点"
	case allGreen:
		borderCol = c.brightGreen
		titleIcon = "✅"
		titleText = fmt.Sprintf("伪装后第二轮复检 · 全绿通过 (%d/%d 项全部通过 · 耗时 %.2fs)",
			afterSafety.PassedChecks, afterSafety.TotalChecks, sec)
		if hasDelta && delta > 0 {
			footerText = fmt.Sprintf("伪装环境实测生效：全部检测项已转绿，综合安全评分提升 +%d 分", delta)
		} else {
			footerText = "伪装环境实测生效：全部检测项均为绿色通过，可安全启动"
		}
	default:
		borderCol = c.yellow
		titleIcon = "⚠"
		warnCount := afterSafety.TotalChecks - afterSafety.PassedChecks
		titleText = fmt.Sprintf("伪装后第二轮复检 · %d/%d 项通过（仍有 %d 项需关注 · 耗时 %.2fs）",
			afterSafety.PassedChecks, afterSafety.TotalChecks, warnCount, sec)
		if hasDelta && delta > 0 {
			footerText = fmt.Sprintf("伪装已提升综合评分 +%d 分，但仍存在 %d 项提醒（%s）",
				delta, warnCount, strings.Join(warnLabels, " / "))
		} else {
			footerText = fmt.Sprintf("复检完成，仍存在 %d 项提醒（%s）",
				warnCount, strings.Join(warnLabels, " / "))
		}
	}

	barLine := func() string { return borderCol + "│" + c.reset }
	row := func(label, val string) {
		fmt.Fprintf(w, "%s  %s%s%s  %s\n", barLine(), c.gray, padDisplayRight(label, 18), c.reset, val)
	}

	fmt.Fprintf(w, "%s%s╭─ %s %s%s\n", c.bold, borderCol, titleIcon, titleText, c.reset)

	beforeItems := make(map[string]checker.CheckItem)
	if beforeSafety != nil {
		for _, it := range beforeSafety.Items {
			beforeItems[it.Key] = it
		}
	}

	for _, it := range afterSafety.Items {
		var icon, col string
		switch it.Status {
		case "pass":
			icon = "✓"
			col = c.brightGreen
		case "fail":
			icon = "✗"
			col = c.red
		default:
			icon = "⚠"
			col = c.yellow
		}

		val := fmt.Sprintf("%s%s %s%s", col, icon, it.Detail, c.reset)
		if prev, ok := beforeItems[it.Key]; ok && prev.Status != "pass" && it.Status == "pass" {
			switch it.Key {
			case "timezone":
				if before != nil && before.Environment != nil && before.Environment.LocalTZ != "" {
					val += fmt.Sprintf("  %s(原 %s ⚠ → ✓)%s", c.dim, before.Environment.LocalTZ, c.reset)
				} else {
					val += fmt.Sprintf("  %s(已修复 ⚠ → ✓)%s", c.dim, c.reset)
				}
			case "language":
				if before != nil && before.Environment != nil && before.Environment.LocalLang != "" {
					val += fmt.Sprintf("  %s(原 %s ⚠ → ✓)%s", c.dim, before.Environment.LocalLang, c.reset)
				} else {
					val += fmt.Sprintf("  %s(已修复 ⚠ → ✓)%s", c.dim, c.reset)
				}
			default:
				val += fmt.Sprintf("  %s(已转绿 ⚠ → ✓)%s", c.dim, c.reset)
			}
		}
		row(it.Label, val)
	}

	if after.Environment != nil && after.Environment.ProxySummary != "" {
		row("当前代理", c.dim+after.Environment.ProxySummary+c.reset)
	}

	// Pass-rate summary line
	if afterSafety.TotalChecks > 0 {
		passCol := c.yellow
		passIcon := "⚠"
		passSuffix := "通过"
		if allGreen {
			passCol = c.brightGreen
			passIcon = "✓"
			passSuffix = "全绿通过"
		} else if afterRestricted {
			passCol = c.red
			passIcon = "✗"
		}
		if beforeSafety != nil && beforeSafety.TotalChecks > 0 && afterSafety.PassedChecks != beforeSafety.PassedChecks {
			row("检测通过项", fmt.Sprintf("%s%s%s %d/%d → %d/%d %s%s",
				c.bold, passCol, passIcon,
				beforeSafety.PassedChecks, beforeSafety.TotalChecks,
				afterSafety.PassedChecks, afterSafety.TotalChecks,
				passSuffix, c.reset))
		} else {
			row("检测通过项", fmt.Sprintf("%s%s%s %d/%d %s%s",
				c.bold, passCol, passIcon,
				afterSafety.PassedChecks, afterSafety.TotalChecks,
				passSuffix, c.reset))
		}
	}

	// Raw IP trust score line (honest, unaltered from ip.net.coffee)
	if after.Risk != nil && after.Risk.TrustScore != nil {
		ipScore := *after.Risk.TrustScore
		ipCol := scoreColorFor(c, ipScore, afterRestricted)
		row("IP 信任评分", fmt.Sprintf("%s%s%d/100 [%s]%s", c.bold, ipCol, ipScore, after.Risk.Grade, c.reset))
	}

	// Composite safety score gauge + before→after delta
	if afterSafety.CompositeScore != nil {
		afterScore := *afterSafety.CompositeScore
		scoreCol := scoreColorFor(c, afterScore, afterRestricted)
		bar := gaugeBar(afterScore, 24, scoreCol, c.gray, c.reset)
		switch {
		case hasDelta && delta > 0:
			row("综合安全评分", fmt.Sprintf("%s %s%d%s → %s%s%d/100%s %s%s(+%d ↑)%s %s[%s]%s",
				bar,
				c.dim, *beforeSafety.CompositeScore, c.reset,
				c.bold, scoreCol, afterScore, c.reset,
				c.bold, c.brightGreen, delta, c.reset,
				scoreCol, afterSafety.CompositeGrade, c.reset))
		case hasDelta && delta < 0:
			row("综合安全评分", fmt.Sprintf("%s %s%d%s → %s%s%d/100%s %s(%d ↓)%s %s[%s]%s",
				bar,
				c.dim, *beforeSafety.CompositeScore, c.reset,
				c.bold, scoreCol, afterScore, c.reset,
				c.yellow, delta, c.reset,
				scoreCol, afterSafety.CompositeGrade, c.reset))
		default:
			row("综合安全评分", fmt.Sprintf("%s %s%s%d/100 [%s]%s",
				bar, c.bold, scoreCol, afterScore, afterSafety.CompositeGrade, c.reset))
		}
	}

	fmt.Fprintf(w, "%s╰─ %s%s\n\n", borderCol, footerText, c.reset)
}

func formatSafetyNote(c palette, s *checker.SafetySummary, restricted bool) string {
	if s == nil || s.TotalChecks == 0 {
		return ""
	}
	if restricted {
		return fmt.Sprintf("  %s(%d/%d 通过 · 受限地区)%s", c.dim, s.PassedChecks, s.TotalChecks, c.reset)
	}
	if s.AllGreen {
		return fmt.Sprintf("  %s(%d/%d 全部通过 ✓)%s", c.brightGreen, s.PassedChecks, s.TotalChecks, c.reset)
	}
	var penalties []string
	for _, it := range s.Items {
		if it.Penalty > 0 {
			penalties = append(penalties, fmt.Sprintf("%s -%d", it.Label, it.Penalty))
		}
	}
	if len(penalties) > 0 {
		return fmt.Sprintf("  %s(%d/%d 通过 · 扣分: %s)%s",
			c.dim, s.PassedChecks, s.TotalChecks, strings.Join(penalties, ", "), c.reset)
	}
	return fmt.Sprintf("  %s(%d/%d 通过)%s", c.dim, s.PassedChecks, s.TotalChecks, c.reset)
}

// RenderHistory prints saved local history entries.
func RenderHistory(w io.Writer, entries []history.Entry, opts Options) error {
	if opts.JSON {
		enc := json.NewEncoder(w)
		enc.SetIndent("", "  ")
		return enc.Encode(entries)
	}
	c := makePalette(opts.NoColor)
	fmt.Fprintf(w, "\n%s%s╭─ trap · 本地 Claude 出口 IP 历史记录%s\n", c.bold, c.orange, c.reset)
	if len(entries) == 0 {
		fmt.Fprintf(w, "%s╰─ 暂无历史记录%s\n\n", c.gray, c.reset)
		return nil
	}
	for i, h := range entries {
		ip := h.IP
		if opts.MaskIP {
			ip = checker.MaskIP(ip)
		}
		ts := h.Time.Local().Format("2006-01-02 15:04")
		cur := ""
		if i == 0 {
			cur = fmt.Sprintf(" %s(最近)%s", c.green, c.reset)
		}
		score := ""
		if h.TrustScore != nil {
			score = fmt.Sprintf(" [%d分]", *h.TrustScore)
		}
		loc := strings.Join(compactStrings(h.CountryCode, h.Location), " ")
		fmt.Fprintf(w, "  %s%s%s  %-18s  %s%s%s%s\n", c.dim, ts, c.reset, ip, loc, c.cyan, score, c.reset+cur)
	}
	fmt.Fprintln(w)
	return nil
}

func renderExitLine(w io.Writer, c palette, label string, ex *checker.ExitIP, ipStr func(string) string) {
	if ex == nil || ex.IP == "" {
		errMsg := "获取失败"
		if ex != nil && ex.Error != "" {
			errMsg = "获取失败 (" + truncate(ex.Error, 36) + ")"
		}
		kv(w, c, label, c.gray+errMsg+c.reset)
		return
	}
	meta := compactStrings(ex.CountryCode, ex.Country, ex.City, ex.ISP)
	suffix := ""
	if len(meta) > 0 {
		suffix = "  " + c.dim + strings.Join(meta, " · ") + c.reset
	}
	if ex.Colo != "" {
		suffix += fmt.Sprintf(" %s[%s]%s", c.gray, ex.Colo, c.reset)
	}
	kv(w, c, label, c.bold+ipStr(ex.IP)+c.reset+suffix)
}

func section(w io.Writer, c palette, title string) {
	fmt.Fprintf(w, "\n%s%s▸ %s%s\n", c.bold, c.cyan, title, c.reset)
}

func kv(w io.Writer, c palette, label, val string) {
	padded := padDisplayRight(label, 18)
	fmt.Fprintf(w, "  %s%s%s  %s\n", c.gray, padded, c.reset, val)
}

func formatIPType(c palette, r *checker.RiskReport) string {
	var base string
	if r.IsResidential != nil {
		if *r.IsResidential {
			base = fmt.Sprintf("%s家庭住宅 IP%s", c.green, c.reset)
		} else {
			base = fmt.Sprintf("%s机房 / 非住宅 IP%s", c.yellow, c.reset)
		}
	} else {
		base = c.gray + "未知" + c.reset
	}
	var tags []string
	if r.CompanyType != "" {
		tags = append(tags, r.CompanyType)
	}
	if r.IsMobile != nil && *r.IsMobile {
		tags = append(tags, "移动网络")
	}
	if r.IsBroadcast != nil {
		if *r.IsBroadcast {
			tags = append(tags, "广播IP")
		} else {
			tags = append(tags, "原生IP")
		}
	}
	if len(tags) > 0 {
		base += fmt.Sprintf(" %s(%s)%s", c.dim, strings.Join(tags, ", "), c.reset)
	}
	return base
}

func boolBadge(c palette, val *bool, yesText, noText string) string {
	if val == nil {
		return c.gray + "未知" + c.reset
	}
	if *val {
		return c.red + yesText + c.reset
	}
	return c.green + noText + c.reset
}

func scoreColorFor(c palette, score int, restricted bool) string {
	if restricted || score < 25 {
		return c.red // 红色: 可疑 / 受限
	}
	if score < 50 {
		return c.amber // 橙色: 中性
	}
	if score < 80 {
		return c.yellow // 黄色: 良好
	}
	if score < 95 {
		return c.cyan // 青色: 纯净
	}
	return c.brightGreen // 亮绿: 极度纯净
}

func latencyBadge(c palette, ms int64) (string, string) {
	switch {
	case ms < 250:
		return c.green, "正常"
	case ms < 500:
		return c.cyan, "良好"
	default:
		return c.yellow, "较慢"
	}
}

func gaugeBar(score, width int, fillColor, emptyColor, reset string) string {
	if score < 0 {
		score = 0
	}
	if score > 100 {
		score = 100
	}
	filled := (score*width + 50) / 100
	if filled > width {
		filled = width
	}
	return fmt.Sprintf("[%s%s%s%s%s]",
		fillColor, strings.Repeat("█", filled),
		emptyColor, strings.Repeat("░", width-filled),
		reset)
}

func compactStrings(vals ...string) []string {
	var out []string
	seen := make(map[string]bool)
	for _, v := range vals {
		v = strings.TrimSpace(v)
		if v == "" {
			continue
		}
		low := strings.ToLower(v)
		if seen[low] {
			continue
		}
		seen[low] = true
		out = append(out, v)
	}
	return out
}

func truncate(s string, maxRunes int) string {
	if utf8.RuneCountInString(s) <= maxRunes {
		return s
	}
	rs := []rune(s)
	return string(rs[:maxRunes-1]) + "…"
}

// padDisplayRight pads s with spaces so its terminal display width reaches targetWidth (CJK runes count as 2).
func padDisplayRight(s string, targetWidth int) string {
	w := 0
	for _, r := range s {
		if isWideRune(r) {
			w += 2
		} else {
			w++
		}
	}
	if w >= targetWidth {
		return s
	}
	return s + strings.Repeat(" ", targetWidth-w)
}

func isWideRune(r rune) bool {
	return (r >= 0x1100 && r <= 0x115F) ||
		(r >= 0x2E80 && r <= 0x9FFF) ||
		(r >= 0xAC00 && r <= 0xD7A3) ||
		(r >= 0xF900 && r <= 0xFAFF) ||
		(r >= 0xFE10 && r <= 0xFE6F) ||
		(r >= 0xFF00 && r <= 0xFF60) ||
		(r >= 0x20000 && r <= 0x2FFFD)
}
