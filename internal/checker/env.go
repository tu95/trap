package checker

import (
	"context"
	"fmt"
	"math"
	"os"
	"os/exec"
	"runtime"
	"strings"
	"time"
)

// EnvReport captures local timezone, language, OS, and proxy configuration consistency checks.
type EnvReport struct {
	LocalTZ      string   `json:"local_tz"`
	LocalUTC     string   `json:"local_utc"`
	ClaudeTZ     string   `json:"claude_tz,omitempty"`
	ClaudeUTC    string   `json:"claude_utc,omitempty"`
	TZStatus     string   `json:"tz_status"` // match, mismatch, warn_cn, unknown
	TZDetail     string   `json:"tz_detail"`
	LocalLang    string   `json:"local_lang"`
	ExpectedLang []string `json:"expected_lang,omitempty"`
	LangStatus   string   `json:"lang_status"` // match, mismatch, unknown
	OS           string   `json:"os"`
	Arch         string   `json:"arch"`
	ProxySummary string   `json:"proxy_summary"`
}

var ccToTZ = map[string]string{
	"CN": "Asia/Shanghai", "TW": "Asia/Taipei", "HK": "Asia/Hong_Kong", "MO": "Asia/Macau",
	"JP": "Asia/Tokyo", "KR": "Asia/Seoul", "SG": "Asia/Singapore", "MY": "Asia/Kuala_Lumpur",
	"TH": "Asia/Bangkok", "VN": "Asia/Ho_Chi_Minh", "ID": "Asia/Jakarta", "PH": "Asia/Manila",
	"IN": "Asia/Kolkata", "PK": "Asia/Karachi", "BD": "Asia/Dhaka",
	"IR": "Asia/Tehran", "IL": "Asia/Jerusalem", "AE": "Asia/Dubai", "SA": "Asia/Riyadh",
	"TR": "Europe/Istanbul", "RU": "Europe/Moscow", "UA": "Europe/Kyiv",
	"GB": "Europe/London", "IE": "Europe/Dublin", "FR": "Europe/Paris", "DE": "Europe/Berlin",
	"IT": "Europe/Rome", "ES": "Europe/Madrid", "PT": "Europe/Lisbon", "NL": "Europe/Amsterdam",
	"BE": "Europe/Brussels", "CH": "Europe/Zurich", "AT": "Europe/Vienna",
	"SE": "Europe/Stockholm", "NO": "Europe/Oslo", "DK": "Europe/Copenhagen", "FI": "Europe/Helsinki",
	"PL": "Europe/Warsaw", "CZ": "Europe/Prague", "GR": "Europe/Athens", "RO": "Europe/Bucharest",
	"US": "America/Los_Angeles", "CA": "America/Toronto", "MX": "America/Mexico_City",
	"BR": "America/Sao_Paulo", "AR": "America/Argentina/Buenos_Aires", "CL": "America/Santiago",
	"AU": "Australia/Sydney", "NZ": "Pacific/Auckland",
	"ZA": "Africa/Johannesburg", "EG": "Africa/Cairo", "NG": "Africa/Lagos", "KE": "Africa/Nairobi",
}

var ccToLangs = map[string][]string{
	"CN": {"zh"}, "TW": {"zh"}, "HK": {"zh", "en"}, "MO": {"zh", "en"},
	"JP": {"ja"}, "KR": {"ko"}, "TH": {"th"}, "VN": {"vi"},
	"SG": {"en", "zh", "ms", "ta"}, "MY": {"ms", "en", "zh", "ta"},
	"ID": {"id", "en"}, "PH": {"en", "tl", "fil"},
	"IN": {"en", "hi"}, "PK": {"ur", "en"}, "BD": {"bn", "en"},
	"US": {"en"}, "GB": {"en"}, "IE": {"en", "ga"}, "AU": {"en"}, "NZ": {"en", "mi"},
	"CA": {"en", "fr"}, "DE": {"de"}, "AT": {"de"}, "CH": {"de", "fr", "it", "rm"},
	"BE": {"nl", "fr", "de"}, "FR": {"fr"}, "IT": {"it"}, "ES": {"es", "ca", "gl", "eu"},
	"PT": {"pt"}, "NL": {"nl", "fy"}, "SE": {"sv"}, "NO": {"no", "nb", "nn"},
	"DK": {"da"}, "FI": {"fi", "sv"}, "PL": {"pl"}, "CZ": {"cs"}, "HU": {"hu"},
	"RU": {"ru"}, "UA": {"uk", "ru"}, "TR": {"tr"}, "IL": {"he", "ar", "en"},
	"SA": {"ar"}, "AE": {"ar", "en"}, "BR": {"pt"}, "AR": {"es"}, "MX": {"es"},
}

var ccToLocale = map[string]string{
	"US": "en_US.UTF-8", "GB": "en_GB.UTF-8", "IE": "en_IE.UTF-8",
	"AU": "en_AU.UTF-8", "NZ": "en_NZ.UTF-8", "CA": "en_CA.UTF-8",
	"SG": "en_SG.UTF-8", "MY": "en_US.UTF-8", "PH": "en_US.UTF-8",
	"IN": "en_US.UTF-8", "ZA": "en_ZA.UTF-8",
	"JP": "ja_JP.UTF-8", "KR": "ko_KR.UTF-8",
	"TW": "zh_TW.UTF-8", "HK": "zh_HK.UTF-8", "CN": "zh_CN.UTF-8",
	"DE": "de_DE.UTF-8", "AT": "de_AT.UTF-8", "CH": "de_CH.UTF-8",
	"FR": "fr_FR.UTF-8", "BE": "nl_BE.UTF-8", "NL": "nl_NL.UTF-8",
	"IT": "it_IT.UTF-8", "ES": "es_ES.UTF-8", "PT": "pt_PT.UTF-8",
	"BR": "pt_BR.UTF-8", "MX": "es_MX.UTF-8", "AR": "es_ES.UTF-8",
	"SE": "sv_SE.UTF-8", "NO": "nb_NO.UTF-8", "DK": "da_DK.UTF-8",
	"FI": "fi_FI.UTF-8", "PL": "pl_PL.UTF-8", "CZ": "cs_CZ.UTF-8",
	"HU": "hu_HU.UTF-8", "RO": "ro_RO.UTF-8", "GR": "el_GR.UTF-8",
	"TR": "tr_TR.UTF-8", "IL": "he_IL.UTF-8", "UA": "uk_UA.UTF-8",
	"TH": "th_TH.UTF-8", "VN": "en_US.UTF-8", "ID": "en_US.UTF-8",
}

// TimezoneForCountry returns the representative IANA timezone for an ISO-2 country code.
func TimezoneForCountry(cc string) string {
	return ccToTZ[strings.ToUpper(strings.TrimSpace(cc))]
}

// LocaleForCountry returns a standard UTF-8 locale matching the exit country.
func LocaleForCountry(cc string) string {
	if loc := ccToLocale[strings.ToUpper(strings.TrimSpace(cc))]; loc != "" {
		return loc
	}
	return "en_US.UTF-8"
}

// CheckEnvironment inspects local timezone, language, OS, and proxy settings vs Claude exit IP.
func CheckEnvironment(claudeTZ, claudeCC string, opts Options) *EnvReport {
	return checkEnvironment(claudeTZ, claudeCC, opts, nil)
}

// CheckEnvironmentWithEnv inspects environment consistency using an explicit env override map
// (used as a fallback when child-process verification is unavailable and in unit tests).
func CheckEnvironmentWithEnv(claudeTZ, claudeCC string, opts Options, envOverrides map[string]string) *EnvReport {
	return checkEnvironment(claudeTZ, claudeCC, opts, envOverrides)
}

func checkEnvironment(claudeTZ, claudeCC string, opts Options, envOverrides map[string]string) *EnvReport {
	now := time.Now()
	localIANA := detectLocalIANAWithEnv(envOverrides)
	_, localOffSec := now.Zone()
	if envOverrides != nil {
		if loc, err := time.LoadLocation(localIANA); err == nil {
			_, localOffSec = now.In(loc).Zone()
		}
	}
	localOffMin := localOffSec / 60

	rep := &EnvReport{
		LocalTZ:      localIANA,
		LocalUTC:     formatUTCOffset(localOffMin),
		OS:           runtime.GOOS,
		Arch:         runtime.GOARCH,
		ProxySummary: detectProxySummaryWithEnv(opts, envOverrides),
	}

	// Timezone comparison
	cc := strings.ToUpper(strings.TrimSpace(claudeCC))
	targetTZ := strings.TrimSpace(claudeTZ)
	estimated := false
	if targetTZ == "" && cc != "" {
		targetTZ = ccToTZ[cc]
		estimated = true
	}

	var claudeOffMin *int
	if targetTZ != "" {
		rep.ClaudeTZ = targetTZ
		if loc, err := time.LoadLocation(targetTZ); err == nil {
			_, offSec := now.In(loc).Zone()
			m := offSec / 60
			claudeOffMin = &m
			rep.ClaudeUTC = formatUTCOffset(m)
		}
	}

	localIsCN := localIANA == "Asia/Shanghai" || localIANA == "Asia/Urumqi"
	if localIsCN {
		rep.TZStatus = "warn_cn"
		if claudeOffMin != nil {
			diffH := int(math.Round(float64(*claudeOffMin-localOffMin) / 60.0))
			tzLabel := targetTZ
			if estimated {
				tzLabel += " (估算)"
			}
			rep.TZDetail = fmt.Sprintf("本地 %s (%s) vs 代理出口 %s (%s), %s",
				localIANA, rep.LocalUTC, tzLabel, rep.ClaudeUTC, diffText(diffH, *claudeOffMin-localOffMin))
		} else {
			rep.TZDetail = fmt.Sprintf("本地 %s (%s)", localIANA, rep.LocalUTC)
		}
	} else if claudeOffMin != nil {
		diffMin := *claudeOffMin - localOffMin
		if math.Abs(float64(diffMin)) <= 60 {
			rep.TZStatus = "match"
			rep.TZDetail = fmt.Sprintf("%s (%s)", localIANA, rep.LocalUTC)
		} else {
			rep.TZStatus = "mismatch"
			diffH := int(math.Round(float64(diffMin) / 60.0))
			tzLabel := targetTZ
			if estimated {
				tzLabel += " (估算)"
			}
			rep.TZDetail = fmt.Sprintf("本地 %s (%s) vs 代理出口 %s (%s), %s",
				localIANA, rep.LocalUTC, tzLabel, rep.ClaudeUTC, diffText(diffH, diffMin))
		}
	} else {
		rep.TZStatus = "unknown"
		rep.TZDetail = fmt.Sprintf("%s (%s)", localIANA, rep.LocalUTC)
	}

	// Language comparison
	localLang := detectLocalLangWithEnv(envOverrides)
	rep.LocalLang = localLang
	primary := ""
	if localLang != "" {
		l := strings.ToLower(localLang)
		l = strings.Split(l, ".")[0]
		l = strings.ReplaceAll(l, "_", "-")
		primary = strings.Split(l, "-")[0]
	}

	expected := ccToLangs[cc]
	rep.ExpectedLang = expected
	if primary != "" && len(expected) > 0 {
		matched := false
		for _, e := range expected {
			if e == primary {
				matched = true
				break
			}
		}
		if matched {
			rep.LangStatus = "match"
		} else {
			rep.LangStatus = "mismatch"
		}
	} else {
		rep.LangStatus = "unknown"
	}

	return rep
}

func lookupEnv(key string, overrides map[string]string) string {
	if overrides != nil {
		if v, ok := overrides[key]; ok {
			return v
		}
	}
	return os.Getenv(key)
}

func detectLocalIANA() string {
	return detectLocalIANAWithEnv(nil)
}

func detectLocalIANAWithEnv(overrides map[string]string) string {
	if tz := strings.TrimSpace(lookupEnv("TZ", overrides)); tz != "" {
		return strings.TrimPrefix(tz, ":")
	}
	if target, err := os.Readlink("/etc/localtime"); err == nil {
		if idx := strings.Index(target, "zoneinfo/"); idx >= 0 {
			return target[idx+len("zoneinfo/"):]
		}
	}
	name, _ := time.Now().Zone()
	return name
}

func detectLocalLang() string {
	return detectLocalLangWithEnv(nil)
}

func detectLocalLangWithEnv(overrides map[string]string) string {
	for _, key := range []string{"LC_ALL", "LC_MESSAGES", "LANG"} {
		v := strings.TrimSpace(lookupEnv(key, overrides))
		low := strings.ToLower(v)
		if v != "" && low != "c" && low != "posix" && !strings.HasPrefix(low, "c.") && !strings.HasPrefix(low, "posix.") {
			return v
		}
	}
	if runtime.GOOS == "darwin" {
		ctx, cancel := context.WithTimeout(context.Background(), 1*time.Second)
		defer cancel()
		if out, err := exec.CommandContext(ctx, "defaults", "read", "-g", "AppleLocale").Output(); err == nil {
			if s := strings.TrimSpace(string(out)); s != "" {
				return s
			}
		}
	}
	return "未知"
}

func detectProxySummary(opts Options) string {
	return detectProxySummaryWithEnv(opts, nil)
}

func detectProxySummaryWithEnv(opts Options, overrides map[string]string) string {
	if opts.Direct {
		return "直连 (--direct)"
	}
	if opts.ProxyURL != "" {
		return opts.ProxyURL + " (--proxy)"
	}
	for _, k := range []string{"HTTPS_PROXY", "https_proxy", "ALL_PROXY", "all_proxy", "HTTP_PROXY", "http_proxy"} {
		if v := strings.TrimSpace(lookupEnv(k, overrides)); v != "" {
			return fmt.Sprintf("%s (%s)", v, k)
		}
	}
	return "未设置代理环境变量 (直连/TUN)"
}

func formatUTCOffset(mins int) string {
	sign := "+"
	if mins < 0 {
		sign = "-"
		mins = -mins
	}
	h := mins / 60
	m := mins % 60
	if m == 0 {
		return fmt.Sprintf("UTC%s%d", sign, h)
	}
	return fmt.Sprintf("UTC%s%d:%02d", sign, h, m)
}

func diffText(diffHours, diffMin int) string {
	if diffMin == 0 {
		return "偏移一致"
	}
	if diffHours == 0 {
		return "偏移略有差异"
	}
	if diffHours > 0 {
		return fmt.Sprintf("出口快 %d 小时", diffHours)
	}
	return fmt.Sprintf("出口慢 %d 小时", -diffHours)
}
