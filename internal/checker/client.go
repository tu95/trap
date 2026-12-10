package checker

import (
	"context"
	"crypto/tls"
	"net"
	"net/http"
	"net/url"
	"strings"
	"time"
)

const userAgent = "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36"

// RestrictedRegions matches regions where Claude blocks or strictly restricts access.
var RestrictedRegions = map[string]string{
	"CN": "中国大陆",
	"HK": "香港",
	"MO": "澳门",
	"RU": "俄罗斯",
	"KP": "朝鲜",
	"IR": "伊朗",
	"SY": "叙利亚",
	"CU": "古巴",
	"BY": "白俄罗斯",
	"VE": "委内瑞拉",
}

// Options configures a trap check run.
type Options struct {
	TargetIP  string // Optional: skip exit IP detection and inspect a specific IP
	Profile   string // Optional: "" (default full) or "agy" (Gemini & Antigravity focused)
	ProxyURL  string // Optional: override proxy URL (e.g. http://127.0.0.1:7890)
	Direct    bool   // If true, bypass environment proxy settings
	Timeout   time.Duration
	SkipLeaks bool // If true (e.g. --ip mode), skip DNS/UDP/avail/env checks
}

// NewHTTPClient creates an HTTP client configured according to Options.
func NewHTTPClient(opts Options, timeout time.Duration) *http.Client {
	if timeout <= 0 {
		timeout = 8 * time.Second
	}

	var proxyFn func(*http.Request) (*url.URL, error)
	switch {
	case opts.Direct:
		proxyFn = nil
	case opts.ProxyURL != "":
		if u, err := url.Parse(opts.ProxyURL); err == nil {
			proxyFn = http.ProxyURL(u)
		} else {
			proxyFn = http.ProxyFromEnvironment
		}
	default:
		proxyFn = http.ProxyFromEnvironment
	}

	transport := &http.Transport{
		Proxy: proxyFn,
		DialContext: (&net.Dialer{
			Timeout:   5 * time.Second,
			KeepAlive: 15 * time.Second,
		}).DialContext,
		ForceAttemptHTTP2:     true,
		MaxIdleConns:          32,
		IdleConnTimeout:       30 * time.Second,
		TLSHandshakeTimeout:   5 * time.Second,
		ExpectContinueTimeout: 1 * time.Second,
		TLSClientConfig:       &tls.Config{MinVersion: tls.VersionTLS12},
	}

	return &http.Client{
		Transport: transport,
		Timeout:   timeout,
	}
}

func newRequest(ctx context.Context, method, rawURL string) (*http.Request, error) {
	req, err := http.NewRequestWithContext(ctx, method, rawURL, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("User-Agent", userAgent)
	req.Header.Set("Accept", "*/*")
	return req, nil
}

// IsIPv6 returns true if ip is a valid IPv6 address.
func IsIPv6(ip string) bool {
	parsed := net.ParseIP(strings.TrimSpace(ip))
	return parsed != nil && parsed.To4() == nil
}

// IsPrivateIP returns true for loopback, private, link-local, CGNAT, and FakeIP ranges.
func IsPrivateIP(ipStr string) bool {
	ip := net.ParseIP(strings.TrimSpace(ipStr))
	if ip == nil {
		return true
	}
	if ip.IsLoopback() || ip.IsPrivate() || ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast() || ip.IsUnspecified() || ip.IsMulticast() {
		return true
	}
	if ip4 := ip.To4(); ip4 != nil {
		// 100.64.0.0/10 (CGNAT)
		if ip4[0] == 100 && ip4[1] >= 64 && ip4[1] <= 127 {
			return true
		}
		// 198.18.0.0/15 (Benchmark / Clash FakeIP)
		if ip4[0] == 198 && (ip4[1] == 18 || ip4[1] == 19) {
			return true
		}
		if ip4[0] == 0 {
			return true
		}
	}
	return false
}

// MaskIP masks the last two octets of IPv4 or trailing groups of IPv6.
func MaskIP(ip string) string {
	ip = strings.TrimSpace(ip)
	if ip == "" {
		return ""
	}
	if parsed := net.ParseIP(ip); parsed != nil {
		if ip4 := parsed.To4(); ip4 != nil {
			parts := strings.Split(ip4.String(), ".")
			if len(parts) == 4 {
				return parts[0] + "." + parts[1] + ".*.*"
			}
		}
		if strings.Contains(ip, ":") {
			parts := strings.Split(ip, ":")
			if len(parts) >= 2 {
				return parts[0] + ":" + parts[1] + ":*"
			}
		}
	}
	return ip
}

// RestrictedName returns the localized name if cc is a Claude-restricted ISO-2 country code.
func RestrictedName(cc string) string {
	return RestrictedRegions[strings.ToUpper(strings.TrimSpace(cc))]
}
