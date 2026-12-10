package checker

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"io"
	"net"
	"net/http"
	"os/exec"
	"runtime"
	"strings"
	"sync"
	"time"
)

// DNSServer represents an observed recursive DNS exit server.
type DNSServer struct {
	IP          string `json:"ip"`
	Country     string `json:"country,omitempty"`
	CountryCode string `json:"country_code,omitempty"`
	ISP         string `json:"isp,omitempty"`
	IsChina     bool   `json:"is_china"`
	Note        string `json:"note,omitempty"`
}

// DNSLeakReport holds DNS leak detection results.
type DNSLeakReport struct {
	Leaked      bool        `json:"leaked"`
	Status      string      `json:"status"`
	Servers     []DNSServer `json:"servers,omitempty"`
	LocalDNS    []string    `json:"local_dns,omitempty"`
	CheckMethod string      `json:"check_method"`
	Error       string      `json:"error,omitempty"`
}

type netCoffeeDNSResp struct {
	DNSServers []string `json:"dns_servers"`
}

// CheckDNSLeak triggers DNS resolution against d.ip.net.coffee and polls ip.net.coffee/api/dns/result/{token},
// matching ip.net.coffee/claude/ 1:1.
func CheckDNSLeak(ctx context.Context, client *http.Client, claudeCountryCode string) *DNSLeakReport {
	rep := &DNSLeakReport{
		CheckMethod: "d.ip.net.coffee",
		LocalDNS:    readLocalDNS(),
	}

	var rnd [8]byte
	_, _ = rand.Read(rnd[:])
	token := hex.EncodeToString(rnd[:])

	// Step 1: Trigger 2 rounds of DNS resolution via d.ip.net.coffee (same as claude-page.js)
	// Also trigger direct OS DNS lookup so TUN/non-proxy DNS stacks hit d.ip.net.coffee too.
	resolver := &net.Resolver{}
	for i := 1; i <= 2; i++ {
		host := fmt.Sprintf("%s-%d.d.ip.net.coffee", token, i)
		pixelURL := fmt.Sprintf("https://%s/pixel.gif?_=%d", host, time.Now().UnixMilli())

		var wg sync.WaitGroup
		wg.Add(2)
		go func(u string) {
			defer wg.Done()
			rctx, cancel := context.WithTimeout(ctx, 2*time.Second)
			defer cancel()
			req, err := newRequest(rctx, http.MethodGet, u)
			if err != nil {
				return
			}
			resp, err := client.Do(req)
			if err == nil {
				_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 2048))
				resp.Body.Close()
			}
		}(pixelURL)
		go func(h string) {
			defer wg.Done()
			lctx, cancel := context.WithTimeout(ctx, 2*time.Second)
			defer cancel()
			_, _ = resolver.LookupHost(lctx, h)
		}(host)
		wg.Wait()
	}

	// Step 2: Wait briefly, then poll /api/dns/result/{token} (same as claude-page.js)
	select {
	case <-time.After(1200 * time.Millisecond):
	case <-ctx.Done():
		rep.Status = "超时"
		return rep
	}

	var dnsIPs []string
	resultURL := fmt.Sprintf("%s/api/dns/result/%s", netCoffeeBase, token)
	for attempt := 0; attempt < 2; attempt++ {
		var r netCoffeeDNSResp
		pctx, cancel := context.WithTimeout(ctx, 3*time.Second)
		err := fetchJSON(pctx, client, resultURL, &r)
		cancel()
		if err == nil && len(r.DNSServers) > 0 {
			dnsIPs = r.DNSServers
			break
		}
		if attempt == 0 {
			select {
			case <-time.After(1200 * time.Millisecond):
			case <-ctx.Done():
				break
			}
		}
	}

	if len(dnsIPs) == 0 {
		rep.Status = "DNS 加密或未暴露出口"
		return rep
	}

	// Step 3: Deduplicate and enrich via ip.net.coffee/api/geoip/{ip}
	seen := make(map[string]bool)
	var uniqueIPs []string
	for _, ip := range dnsIPs {
		ip = strings.TrimSpace(ip)
		if ip != "" && !seen[ip] {
			seen[ip] = true
			uniqueIPs = append(uniqueIPs, ip)
		}
	}

	servers := make([]DNSServer, len(uniqueIPs))
	var gwg sync.WaitGroup
	for i, ip := range uniqueIPs {
		gwg.Add(1)
		go func(idx int, target string) {
			defer gwg.Done()
			srv := DNSServer{IP: target}
			if g := FetchGeoInfo(ctx, client, target); g != nil {
				srv.Country = g.Country
				srv.CountryCode = g.CountryCode
				srv.ISP = g.ISP
				srv.IsChina = strings.EqualFold(g.CountryCode, "CN")
			}
			servers[idx] = srv
		}(i, ip)
	}
	gwg.Wait()

	rep.Servers = servers
	claudeInCN := strings.EqualFold(claudeCountryCode, "CN")
	for _, s := range servers {
		if s.IsChina && !claudeInCN {
			rep.Leaked = true
			break
		}
	}

	if rep.Leaked {
		rep.Status = "可能泄露 (检测到中国DNS)"
	} else {
		rep.Status = "未检测到泄露"
	}
	return rep
}

func readLocalDNS() []string {
	var servers []string
	seen := make(map[string]bool)
	add := func(s string) {
		s = strings.TrimSpace(s)
		if net.ParseIP(s) != nil && !seen[s] {
			seen[s] = true
			servers = append(servers, s)
		}
	}

	if runtime.GOOS == "darwin" {
		ctx, cancel := context.WithTimeout(context.Background(), 1500*time.Millisecond)
		defer cancel()
		out, err := exec.CommandContext(ctx, "scutil", "--dns").Output()
		if err == nil {
			for _, line := range strings.Split(string(out), "\n") {
				line = strings.TrimSpace(line)
				if strings.HasPrefix(line, "nameserver[") {
					if _, v, ok := strings.Cut(line, ":"); ok {
						add(v)
					}
				}
				if len(servers) >= 4 {
					break
				}
			}
		}
	}
	return servers
}
