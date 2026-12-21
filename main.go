package main

import (
	"bufio"
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/tu95/trap/internal/checker"
	"github.com/tu95/trap/internal/history"
	"github.com/tu95/trap/internal/render"
)

const (
	version            = "0.0.2"
	internalRecheckEnv = "TRAP_INTERNAL_RECHECK"
)

func main() {
	// Subcommand: `trap history [clear]`
	if len(os.Args) >= 2 && os.Args[1] == "history" {
		runHistoryCmd(os.Args[2:])
		return
	}

	var (
		targetIP    string
		proxyURL    string
		direct      bool
		maskIP      bool
		jsonOut     bool
		noHistory   bool
		noColor     bool
		timeoutSec  int
		profile     string
		showVer     bool
		forceExec   bool
		quietExec   bool
		autoYes     bool
		checkFirst  bool
		noCheck     bool
		autoRecheck bool
		overrideTZ  string
		overrideLg  string
	)

	flag.StringVar(&targetIP, "ip", "", "指定任意 IP 查询风险与纯净度（跳过出口探测与泄露检测）")
	flag.StringVar(&profile, "profile", "", "指定检测场景: all / claude / gemini / agy / codex")
	flag.StringVar(&proxyURL, "proxy", "", "指定代理地址，如 http://127.0.0.1:7890 或 socks5://127.0.0.1:7890")
	flag.BoolVar(&direct, "direct", false, "忽略系统代理环境变量，强制直连")
	flag.BoolVar(&maskIP, "mask", false, "脱敏隐藏 IP 后段（方便截图分享）")
	flag.BoolVar(&jsonOut, "json", false, "以 JSON 格式输出结果")
	flag.BoolVar(&noHistory, "no-history", false, "不记录到本地历史文件")
	flag.BoolVar(&noColor, "no-color", false, "禁用终端彩色输出")
	flag.IntVar(&timeoutSec, "timeout", 12, "单次网络请求超时时间（秒）")
	flag.BoolVar(&showVer, "version", false, "显示版本号")
	flag.BoolVar(&forceExec, "force", false, "启动命令时忽略受限地区/探测失败拦截，强行执行")
	flag.BoolVar(&quietExec, "quiet", false, "启动命令时不打印 [trap] 提示信息")
	flag.BoolVar(&autoYes, "y", false, "检测确认后自动启动，跳过交互询问")
	flag.BoolVar(&autoYes, "yes", false, "同 -y，检测确认后自动启动")
	flag.BoolVar(&checkFirst, "check", false, "启动命令前先运行检测、输出得分并询问是否启动（gemini/agy/codex 默认开启）")
	flag.BoolVar(&noCheck, "no-check", false, "跳过启动前完整检测与确认，直接快速探测并启动")
	flag.BoolVar(&autoRecheck, "recheck", false, "启动确认前自动套用伪装环境执行第二轮复检")
	flag.StringVar(&overrideTZ, "tz", "", "启动命令时手动指定覆盖的时区，如 America/Los_Angeles")
	flag.StringVar(&overrideLg, "lang", "", "启动命令时手动指定覆盖的语言，如 en_US.UTF-8")

	flag.Usage = func() {
		fmt.Fprintf(os.Stderr, `trap v%s — 本地 AI IP 纯净度检测 & 环境伪装启动器（支持 Claude / Gemini / Antigravity / Codex，0 上报）

用法:
  trap [选项]                    完整检测当前出口 IP、纯净度、AI 可用性、DNS/UDP 泄露与环境一致性
  trap claude [参数...]          匹配出口时区/语言并启动 Claude Code（受限地区自动拦截）
  trap gemini [参数...]          检测 Gemini 可用性与 IP 得分，确认后注入时区/语言启动 gemini
  trap agy [参数...]             检测 Antigravity (反重力) 可用性与 IP 得分，确认后启动 agy
  trap codex [参数...]           检测 OpenAI / Codex 可用性与 IP 得分，确认后启动 codex
  trap [选项] <命令> [参数...]   自动匹配代理出口时区/语言并启动任意命令
  trap --ip <IP>                 查询指定 IP 的风险与纯净度评分
  trap history [clear]           查看或清除本地历史出口 IP 记录

示例:
  trap                           完整环境与 IP 纯净度检测
  trap claude --resume           快速匹配出口时区/语言并启动 claude
  trap --check claude            启动 claude 前输出完整检测与得分并询问
  trap gemini                    检测 Gemini + 信任评分，确认后启动 gemini
  trap agy                       检测 Antigravity (反重力) + 信任评分，确认后启动 agy
  trap codex                     检测 OpenAI / Codex + 信任评分，确认后启动 codex
  trap -y codex                  检测完成后自动启动 codex（跳过交互确认）
  trap --no-check agy            跳过完整报告，快速匹配出口环境直接启动 agy

选项:
`, version)
		flag.PrintDefaults()
	}

	flag.Parse()

	if showVer {
		fmt.Printf("trap v%s\n", version)
		return
	}

	// Check positional arguments:
	// - Single valid IP -> IP lookup mode (`trap 1.1.1.1`)
	// - Any command -> Wrapper exec mode (`trap agy`, `trap claude [args...]`)
	args := flag.Args()
	if targetIP == "" && len(args) > 0 {
		if len(args) == 1 && net.ParseIP(strings.TrimSpace(args[0])) != nil {
			targetIP = strings.TrimSpace(args[0])
		} else {
			runWrappedCommand(args, wrapConfig{
				checkOpts: checker.Options{
					Profile:  normalizeProfile(profile),
					ProxyURL: proxyURL,
					Direct:   direct,
					Timeout:  time.Duration(timeoutSec) * time.Second,
				},
				renderOpts: render.Options{
					MaskIP:  maskIP,
					NoColor: noColor,
					JSON:    jsonOut,
				},
				force:        forceExec,
				quiet:        quietExec,
				autoYes:      autoYes,
				checkFirst:   checkFirst,
				noCheck:      noCheck,
				autoRecheck:  autoRecheck,
				overrideTZ:   overrideTZ,
				overrideLang: overrideLg,
			})
			return
		}
	}

	if targetIP != "" && net.ParseIP(targetIP) == nil {
		fmt.Fprintf(os.Stderr, "错误: 无效的 IP 地址 %q\n", targetIP)
		os.Exit(1)
	}

	opts := checker.Options{
		TargetIP: targetIP,
		ProxyURL: proxyURL,
		Direct:   direct,
		Timeout:  time.Duration(timeoutSec) * time.Second,
		Profile:  normalizeProfile(profile),
	}

	ctx, cancel := context.WithTimeout(context.Background(), time.Duration(timeoutSec+8)*time.Second)
	defer cancel()

	// Spinner on stderr when interactive and not JSON mode
	stopSpinner := startSpinner(!jsonOut, "正在检测出口 IP、纯净度、可用性与泄露情况...")
	report := checker.Run(ctx, opts)
	stopSpinner()

	// Save & load local-only history (skip in internal recheck child mode)
	var hist []history.Entry
	isInternalRecheck := os.Getenv(internalRecheckEnv) == "1"
	if !isInternalRecheck {
		if !report.TargetMode && !noHistory && report.ClaudeExit != nil && report.ClaudeExit.IP != "" {
			entry := history.Entry{
				IP:          report.ClaudeExit.IP,
				CountryCode: report.ClaudeExit.CountryCode,
				Location:    firstNonEmpty(report.ClaudeExit.City, report.ClaudeExit.Country),
				Time:        report.Timestamp,
			}
			if report.Risk != nil {
				entry.TrustScore = report.Risk.TrustScore
			}
			hist, _ = history.Record(entry)
		} else if !report.TargetMode {
			hist, _ = history.Load()
		}
	}

	renderOpts := render.Options{
		MaskIP:  maskIP,
		NoColor: noColor,
		JSON:    jsonOut,
	}
	if err := render.RenderReport(os.Stdout, report, hist, renderOpts); err != nil {
		fmt.Fprintf(os.Stderr, "输出错误: %v\n", err)
		os.Exit(1)
	}
}

type wrapConfig struct {
	checkOpts    checker.Options
	renderOpts   render.Options
	force        bool
	quiet        bool
	autoYes      bool
	checkFirst   bool
	noCheck      bool
	autoRecheck  bool
	overrideTZ   string
	overrideLang string
}

func normalizeProfile(p string) string {
	switch strings.ToLower(strings.TrimSpace(p)) {
	case "claude", "anthropic":
		return "claude"
	case "gemini":
		return "gemini"
	case "agy", "antigravity":
		return "agy"
	case "codex", "openai", "chatgpt":
		return "codex"
	default:
		return ""
	}
}

func detectCommandProfile(cmdName string) (profile string, defaultCheck bool, spinMsg string) {
	base := strings.ToLower(filepath.Base(cmdName))
	switch base {
	case "agy", "antigravity":
		return "agy", true, "正在检测 Antigravity (反重力) 可用性与出口纯净度..."
	case "gemini", "gemini-cli":
		return "gemini", true, "正在检测 Gemini 可用性与出口纯净度..."
	case "codex", "codex-cli":
		return "codex", true, "正在检测 OpenAI / Codex 可用性与出口纯净度..."
	case "claude", "claude-code":
		return "claude", false, "正在检测 Claude 可用性与出口纯净度..."
	default:
		return "", false, "正在检测出口 IP、纯净度与可用性..."
	}
}

// runWrappedCommand launches a target command with proxy-matched TZ/LANG injected via syscall.Exec.
// For `trap agy` / `trap gemini` / `trap codex` (or when --check is passed), it runs a full pre-launch check,
// prints results + score, and asks the user whether to proceed before launching.
func runWrappedCommand(cmdArgs []string, cfg wrapConfig) {
	cmdName := cmdArgs[0]
	binPath, err := exec.LookPath(cmdName)
	if err != nil {
		fmt.Fprintf(os.Stderr, "[trap] 找不到命令 %q: %v\n", cmdName, err)
		os.Exit(127)
	}

	useColor := !cfg.renderOpts.NoColor && os.Getenv("NO_COLOR") == "" && isStderrTTY()
	cRed, cGreen, cYellow, cCyan, cDim, cBold, cReset := "", "", "", "", "", "", ""
	if useColor {
		cRed = "\033[91m"
		cGreen = "\033[92m"
		cYellow = "\033[93m"
		cCyan = "\033[36m"
		cDim = "\033[2m"
		cBold = "\033[1m"
		cReset = "\033[0m"
	}

	cmdProfile, defaultCheck, spinMsg := detectCommandProfile(cmdName)
	doCheckAndConfirm := (defaultCheck && !cfg.noCheck) || cfg.checkFirst

	var tz, locale, exitLabel string
	var localTZ, localLang string
	var risky bool
	var riskReasons []string
	var env []string

	if doCheckAndConfirm {
		opts := cfg.checkOpts
		if cmdProfile != "" {
			opts.Profile = cmdProfile
		}

		ctx, cancel := context.WithTimeout(context.Background(), opts.Timeout+8*time.Second)
		stopSpinner := startSpinner(!cfg.renderOpts.JSON, spinMsg)
		rep := checker.Run(ctx, opts)
		stopSpinner()
		cancel()

		if err := render.RenderReport(os.Stdout, rep, nil, cfg.renderOpts); err != nil {
			fmt.Fprintf(os.Stderr, "输出错误: %v\n", err)
			os.Exit(1)
		}

		if rep.Environment != nil {
			localTZ = rep.Environment.LocalTZ
			localLang = rep.Environment.LocalLang
		}

		// Extract exit IP, country code, and timezone from report
		var exitIP, cc, repTZ, city string
		if rep.Risk != nil {
			exitIP = rep.Risk.IP
			cc = rep.Risk.CountryCode
			repTZ = rep.Risk.Timezone
			city = rep.Risk.City
		}
		if exitIP == "" && rep.OpenAIExit != nil {
			exitIP = rep.OpenAIExit.IP
			cc = firstNonEmpty(cc, rep.OpenAIExit.CountryCode)
			city = firstNonEmpty(city, rep.OpenAIExit.City)
		}
		if exitIP == "" && rep.CFExit != nil {
			exitIP = rep.CFExit.IP
			cc = firstNonEmpty(cc, rep.CFExit.CountryCode)
			city = firstNonEmpty(city, rep.CFExit.City)
		}
		if exitIP == "" && rep.ClaudeExit != nil {
			exitIP = rep.ClaudeExit.IP
			cc = firstNonEmpty(cc, rep.ClaudeExit.CountryCode)
			city = firstNonEmpty(city, rep.ClaudeExit.City)
		}

		if repTZ == "" {
			repTZ = checker.TimezoneForCountry(cc)
		}
		tz = firstNonEmpty(cfg.overrideTZ, repTZ, "America/Los_Angeles")
		locale = firstNonEmpty(cfg.overrideLang, checker.LocaleForCountry(cc), "en_US.UTF-8")

		displayIP := exitIP
		if cfg.renderOpts.MaskIP && displayIP != "" {
			displayIP = checker.MaskIP(displayIP)
		}
		locMeta := strings.Join(compactNonEmpty(cc, city), " · ")
		if displayIP != "" && locMeta != "" {
			exitLabel = fmt.Sprintf("%s (%s)", displayIP, locMeta)
		} else if displayIP != "" {
			exitLabel = displayIP
		} else {
			exitLabel = "出口未知"
		}

		// Assess initial risk from Round 1 report
		risky, riskReasons = assessReportRisk(rep)

		proxyNote := ""
		if cfg.checkOpts.Direct {
			proxyNote = "强制直连（已清除 HTTP_PROXY / HTTPS_PROXY / ALL_PROXY）"
		} else if cfg.checkOpts.ProxyURL != "" {
			proxyNote = "注入代理 " + cfg.checkOpts.ProxyURL
		}

		overrides, unsetKeys := buildSpoofOverrides(tz, locale, cfg.checkOpts)
		env = buildEnv(os.Environ(), overrides, unsetKeys)

		if !cfg.quiet {
			render.RenderLaunchPlan(os.Stdout, render.LaunchPlan{
				Command:     cmdName,
				FullCommand: strings.Join(cmdArgs, " "),
				ExitLabel:   exitLabel,
				LocalTZ:     localTZ,
				LocalLang:   localLang,
				TargetTZ:    tz,
				TargetLang:  locale,
				LanguageVar: localeToLanguage(locale),
				ProxyNote:   proxyNote,
				Risky:       risky,
				RiskReasons: riskReasons,
			}, cfg.renderOpts)
		}

		runRecheckOnce := func() *checker.Report {
			recheckCtx, recheckCancel := context.WithTimeout(context.Background(), opts.Timeout+8*time.Second)
			stopRecheckSpinner := startSpinner(!cfg.quiet, "正在注入伪装环境并执行第二轮复检...")
			r2 := runSpoofedRecheck(recheckCtx, opts.Profile, opts, env, rep, overrides, unsetKeys, repTZ, cc)
			stopRecheckSpinner()
			recheckCancel()
			if r2 != nil {
				risky, riskReasons = assessReportRisk(r2)
				if !cfg.quiet {
					render.RenderRecheckReport(os.Stdout, rep, r2, cfg.renderOpts)
				}
			}
			return r2
		}

		var rep2 *checker.Report
		if cfg.autoRecheck && !cfg.renderOpts.JSON {
			rep2 = runRecheckOnce()
		}

		if !cfg.autoYes {
			stdinReader := bufio.NewReader(os.Stdin)
			for {
				var header string
				var options []menuOption
				defaultIdx := 0

				recheckLabel := "套用伪装环境再复检一轮"
				recheckHint := "验证是否真正覆盖并查看新得分"
				if rep2 != nil {
					recheckLabel = "再次复检一轮"
					recheckHint = "重新在伪装环境中检测"
				}

				if risky {
					header = fmt.Sprintf("⚠ 检测到风险 (%s)，请选择下一步操作", strings.Join(riskReasons, " / "))
					options = []menuOption{
						{Action: actionLaunch, Label: "强制以伪装环境启动 " + cmdName, Hint: "存在风控风险"},
						{Action: actionRecheck, Label: recheckLabel, Hint: recheckHint},
						{Action: actionCancel, Label: "取消启动", Hint: "默认 · 安全退出"},
					}
					defaultIdx = 2
				} else {
					if rep2 != nil && rep2.Safety != nil && rep2.Safety.AllGreen {
						header = "▸ 伪装复检全绿通过！请选择下一步操作"
						options = []menuOption{
							{Action: actionLaunch, Label: "立即以伪装环境启动 " + cmdName, Hint: "默认 · 回车直接进入"},
							{Action: actionRecheck, Label: recheckLabel, Hint: recheckHint},
							{Action: actionCancel, Label: "取消启动"},
						}
					} else {
						header = "▸ 请选择下一步操作"
						options = []menuOption{
							{Action: actionLaunch, Label: "直接以伪装环境启动 " + cmdName, Hint: "默认 · 回车直接进入"},
							{Action: actionRecheck, Label: recheckLabel, Hint: recheckHint},
							{Action: actionCancel, Label: "取消启动"},
						}
					}
					defaultIdx = 0
				}

				choice := selectLaunchAction(stdinReader, header, options, defaultIdx, risky, useColor)
				switch choice {
				case actionLaunch:
					goto launchNow
				case actionRecheck:
					fmt.Fprintln(os.Stderr)
					rep2 = runRecheckOnce()
				default:
					fmt.Fprintf(os.Stderr, "%s[trap] 已取消启动 %s。%s\n", cDim, cmdName, cReset)
					return
				}
			}
		}
	launchNow:
	} else {
		// Fast wrapper path (e.g. `trap claude`, or `trap --no-check <cmd>`)
		if cfg.overrideTZ != "" && cfg.overrideLang != "" && cfg.force {
			tz = cfg.overrideTZ
			locale = cfg.overrideLang
			exitLabel = "手动指定"
		} else {
			ctx, cancel := context.WithTimeout(context.Background(), 6*time.Second)
			info, _ := checker.FastProbeExit(ctx, cfg.checkOpts, cmdProfile)
			cancel()

			if info == nil || info.IP == "" {
				if !cfg.force {
					fmt.Fprintf(os.Stderr, "%s[trap] ✗ 无法获取代理出口 IP，为避免环境泄露已取消启动 %s（如需强制启动请加 --force）%s\n", cRed, cmdName, cReset)
					os.Exit(2)
				}
				tz = firstNonEmpty(cfg.overrideTZ, "America/Los_Angeles")
				locale = firstNonEmpty(cfg.overrideLang, "en_US.UTF-8")
				exitLabel = "出口未知 (--force)"
			} else {
				if info.Restricted && !cfg.force {
					fmt.Fprintf(os.Stderr, "%s[trap] ✗ 拦截启动：当前出口 IP %s 位于受限地区 (%s)，极易触发风控或封号！%s\n", cRed, info.IP, info.RestrictedName, cReset)
					fmt.Fprintf(os.Stderr, "%s       请切换代理节点后重试，或使用 `trap --force %s` 强制启动。%s\n", cDim, strings.Join(cmdArgs, " "), cReset)
					os.Exit(2)
				}
				tz = firstNonEmpty(cfg.overrideTZ, info.Timezone)
				locale = firstNonEmpty(cfg.overrideLang, info.Locale)

				locMeta := strings.Join(compactNonEmpty(info.CountryCode, info.City), " · ")
				if locMeta != "" {
					exitLabel = fmt.Sprintf("%s (%s)", info.IP, locMeta)
				} else {
					exitLabel = info.IP
				}
				if info.Restricted && cfg.force {
					fmt.Fprintf(os.Stderr, "%s[trap] ⚠ 警告：当前出口位于受限地区 (%s)，已按 --force 放行%s\n", cYellow, info.RestrictedName, cReset)
				}
			}
		}

		overrides, unsetKeys := buildSpoofOverrides(tz, locale, cfg.checkOpts)
		env = buildEnv(os.Environ(), overrides, unsetKeys)
	}

	if !cfg.quiet {
		if doCheckAndConfirm {
			fmt.Fprintf(os.Stderr, "%s[trap]%s 正在启动 %s%s%s...\n", cGreen, cReset, cBold, strings.Join(cmdArgs, " "), cReset)
		} else {
			fmt.Fprintf(os.Stderr, "%s%s[trap 环境伪装]%s %s  %s→%s  %s%sTZ=%s  LANG=%s  LC_ALL=%s%s\n",
				cBold, cGreen, cReset,
				exitLabel,
				cDim, cReset,
				cBold, cCyan, tz, locale, locale, cReset,
			)
			fmt.Fprintf(os.Stderr, "%s[trap] exec %s%s\n", cDim, strings.Join(cmdArgs, " "), cReset)
		}
	}

	if err := syscall.Exec(binPath, cmdArgs, env); err != nil {
		fmt.Fprintf(os.Stderr, "%s[trap] 启动 %s 失败: %v%s\n", cRed, cmdName, err, cReset)
		os.Exit(1)
	}
}

func buildSpoofOverrides(tz, locale string, opts checker.Options) (map[string]string, []string) {
	langShort := localeToLanguage(locale)
	overrides := map[string]string{
		"TZ":          tz,
		"LANG":        locale,
		"LC_ALL":      locale,
		"LC_MESSAGES": locale,
		"LANGUAGE":    langShort,
	}

	var unsetKeys []string
	if opts.Direct {
		unsetKeys = []string{"HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY", "http_proxy", "https_proxy", "all_proxy"}
	} else if opts.ProxyURL != "" {
		overrides["HTTP_PROXY"] = opts.ProxyURL
		overrides["HTTPS_PROXY"] = opts.ProxyURL
		overrides["ALL_PROXY"] = opts.ProxyURL
		overrides["http_proxy"] = opts.ProxyURL
		overrides["https_proxy"] = opts.ProxyURL
		overrides["all_proxy"] = opts.ProxyURL
	}
	return overrides, unsetKeys
}

func assessReportRisk(rep *checker.Report) (bool, []string) {
	if rep == nil {
		return false, nil
	}
	var risky bool
	var reasons []string
	if rep.Risk != nil && rep.Risk.Restricted {
		risky = true
		reasons = append(reasons, "受限地区 "+rep.Risk.RestrictedName)
	}
	if rep.Risk != nil && rep.Risk.TrustScore != nil && *rep.Risk.TrustScore < 50 {
		risky = true
		reasons = append(reasons, fmt.Sprintf("信任评分较低 (%d)", *rep.Risk.TrustScore))
	}
	if rep.Availability != nil && len(rep.Availability.Endpoints) > 0 {
		anyOK := false
		for _, ep := range rep.Availability.Endpoints {
			if ep.OK && !ep.Blocked {
				anyOK = true
				break
			}
		}
		if !anyOK {
			risky = true
			reasons = append(reasons, "目标服务不可访问")
		}
	}
	return risky, reasons
}

func primaryReportIP(rep *checker.Report) string {
	if rep == nil {
		return ""
	}
	if rep.Risk != nil && rep.Risk.IP != "" {
		return rep.Risk.IP
	}
	if rep.OpenAIExit != nil && rep.OpenAIExit.IP != "" {
		return rep.OpenAIExit.IP
	}
	if rep.ClaudeExit != nil && rep.ClaudeExit.IP != "" {
		return rep.ClaudeExit.IP
	}
	if rep.CFExit != nil && rep.CFExit.IP != "" {
		return rep.CFExit.IP
	}
	return ""
}

// runSpoofedRecheck executes a real Round 2 check inside a child process using the exact spoofed env
// that will be passed to syscall.Exec. If child-process execution is unavailable, it falls back
// gracefully to evaluating the overridden environment against Round 1's network findings.
func runSpoofedRecheck(
	ctx context.Context,
	profile string,
	opts checker.Options,
	spoofedEnv []string,
	before *checker.Report,
	overrides map[string]string,
	unsetKeys []string,
	claudeTZ, claudeCC string,
) *checker.Report {
	start := time.Now()
	if exe, err := os.Executable(); err == nil && exe != "" {
		timeoutSec := int(opts.Timeout.Seconds())
		if timeoutSec <= 0 {
			timeoutSec = 12
		}
		args := []string{"--json", "--no-history", "--timeout", strconv.Itoa(timeoutSec)}
		if profile != "" {
			args = append(args, "--profile", profile)
		}
		cmd := exec.CommandContext(ctx, exe, args...)
		childEnv := make([]string, 0, len(spoofedEnv)+1)
		childEnv = append(childEnv, spoofedEnv...)
		childEnv = append(childEnv, internalRecheckEnv+"=1")
		cmd.Env = childEnv

		if out, runErr := cmd.Output(); runErr == nil && len(out) > 0 {
			var rep2 checker.Report
			if jsonErr := json.Unmarshal(out, &rep2); jsonErr == nil && rep2.Environment != nil {
				// Preserve IP risk data if ip.net.coffee had a transient lookup failure on the exact same IP
				if (rep2.Risk == nil || rep2.Risk.TrustScore == nil) &&
					before != nil && before.Risk != nil && before.Risk.TrustScore != nil &&
					primaryReportIP(&rep2) != "" && primaryReportIP(&rep2) == primaryReportIP(before) {
					riskCopy := *before.Risk
					rep2.Risk = &riskCopy
				}
				rep2.Safety = checker.EvaluateSafety(&rep2)
				return &rep2
			}
		}
	}

	// Fallback: clone Round 1 report and evaluate local environment with explicit overrides
	if before == nil {
		return nil
	}
	fallback := *before
	envMap := make(map[string]string, len(overrides)+len(unsetKeys))
	for _, k := range unsetKeys {
		envMap[k] = ""
	}
	for k, v := range overrides {
		envMap[k] = v
	}
	fallbackOpts := opts
	fallbackOpts.Direct = false
	fallbackOpts.ProxyURL = ""
	fallback.Environment = checker.CheckEnvironmentWithEnv(claudeTZ, claudeCC, fallbackOpts, envMap)
	fallback.Safety = checker.EvaluateSafety(&fallback)
	fallback.DurationMs = time.Since(start).Milliseconds()
	return &fallback
}

func buildEnv(base []string, overrides map[string]string, unset []string) []string {
	skip := make(map[string]bool, len(overrides)+len(unset))
	for k := range overrides {
		skip[k] = true
	}
	for _, k := range unset {
		skip[k] = true
	}

	out := make([]string, 0, len(base)+len(overrides))
	for _, kv := range base {
		k, _, ok := strings.Cut(kv, "=")
		if ok && skip[k] {
			continue
		}
		out = append(out, kv)
	}
	for k, v := range overrides {
		out = append(out, k+"="+v)
	}
	return out
}

func localeToLanguage(locale string) string {
	base := strings.Split(locale, ".")[0]
	if base == "" {
		return "en_US:en"
	}
	primary := strings.Split(strings.ReplaceAll(base, "-", "_"), "_")[0]
	if primary == "" || primary == base {
		return base
	}
	return base + ":" + primary
}

func compactNonEmpty(vals ...string) []string {
	var out []string
	for _, v := range vals {
		if s := strings.TrimSpace(v); s != "" {
			out = append(out, s)
		}
	}
	return out
}

func isStderrTTY() bool {
	fi, err := os.Stderr.Stat()
	return err == nil && (fi.Mode()&os.ModeCharDevice) != 0
}

func runHistoryCmd(args []string) {
	fs := flag.NewFlagSet("history", flag.ExitOnError)
	mask := fs.Bool("mask", false, "脱敏隐藏 IP 后段")
	jsonOut := fs.Bool("json", false, "JSON 格式输出")
	noColor := fs.Bool("no-color", false, "禁用彩色输出")
	_ = fs.Parse(args)

	if fs.NArg() > 0 && fs.Arg(0) == "clear" {
		if err := history.Clear(); err != nil {
			fmt.Fprintf(os.Stderr, "清除失败: %v\n", err)
			os.Exit(1)
		}
		fmt.Println("已清除本地历史记录。")
		return
	}
	entries, err := history.Load()
	if err != nil {
		fmt.Fprintf(os.Stderr, "读取历史失败: %v\n", err)
		os.Exit(1)
	}
	_ = render.RenderHistory(os.Stdout, entries, render.Options{
		MaskIP:  *mask,
		JSON:    *jsonOut,
		NoColor: *noColor,
	})
}

func startSpinner(enabled bool, msg string) func() {
	if !enabled || !isStderrTTY() {
		return func() {}
	}

	done := make(chan struct{})
	finished := make(chan struct{})
	go func() {
		defer close(finished)
		frames := []string{"⠋", "⠙", "⠹", "⠸", "⠼", "⠴", "⠦", "⠧", "⠇", "⠏"}
		ticker := time.NewTicker(80 * time.Millisecond)
		defer ticker.Stop()
		i := 0
		for {
			select {
			case <-done:
				fmt.Fprint(os.Stderr, "\r\033[K")
				return
			case <-ticker.C:
				fmt.Fprintf(os.Stderr, "\r%s %s", frames[i%len(frames)], msg)
				i++
			}
		}
	}()

	return func() {
		close(done)
		<-finished
	}
}

func firstNonEmpty(vals ...string) string {
	for _, v := range vals {
		if strings.TrimSpace(v) != "" {
			return strings.TrimSpace(v)
		}
	}
	return ""
}
