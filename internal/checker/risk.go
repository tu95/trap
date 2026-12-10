package checker

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"
)

const (
	netCoffeeBase    = "https://ip.net.coffee"
	netCoffeeReferer = "https://ip.net.coffee/claude/"
)

// RiskReport holds IP properties, security flags, and Trust Score matching ip.net.coffee/claude/.
type RiskReport struct {
	IP             string   `json:"ip"`
	TrustScore     *int     `json:"trust_score"`
	Grade          string   `json:"grade"`
	Restricted     bool     `json:"restricted"`
	RestrictedName string   `json:"restricted_name,omitempty"`
	Country        string   `json:"country,omitempty"`
	CountryCode    string   `json:"country_code,omitempty"`
	Region         string   `json:"region,omitempty"`
	City           string   `json:"city,omitempty"`
	Timezone       string   `json:"timezone,omitempty"`
	ASN            string   `json:"asn,omitempty"`
	ASOrg          string   `json:"as_org,omitempty"`
	CompanyType    string   `json:"company_type,omitempty"`
	DatacenterName string   `json:"datacenter_name,omitempty"`
	AbuserScore    string   `json:"abuser_score,omitempty"`
	IsResidential  *bool    `json:"is_residential"`
	IsDatacenter   *bool    `json:"is_datacenter"`
	IsBroadcast    *bool    `json:"is_broadcast"`
	IsMobile       *bool    `json:"is_mobile"`
	IsVPN          *bool    `json:"is_vpn"`
	IsProxy        *bool    `json:"is_proxy"`
	IsTor          *bool    `json:"is_tor"`
	IsCrawler      *bool    `json:"is_crawler"`
	IsAbuser       *bool    `json:"is_abuser"`
	Sources        []string `json:"sources,omitempty"`
}

// GeoInfo is geolocation + ISP info returned by /api/geoip/{ip}.
type GeoInfo struct {
	IP          string `json:"ip"`
	Country     string `json:"country,omitempty"`
	CountryCode string `json:"country_code,omitempty"`
	Region      string `json:"region,omitempty"`
	City        string `json:"city,omitempty"`
	ISP         string `json:"isp,omitempty"`
	Timezone    string `json:"timezone,omitempty"`
}

type netCoffeeGeoResp struct {
	Country     string `json:"country"`
	Region      string `json:"region"`
	City        string `json:"city"`
	ISP         string `json:"isp"`
	CountryCode string `json:"country_code"`
}

type netCoffeeRiskResp struct {
	IP             string `json:"ip"`
	ASN            int    `json:"asn"`
	ASOrganization string `json:"asOrganization"`
	Country        string `json:"country"`
	CountryCode    string `json:"countryCode"`
	Region         string `json:"region"`
	City           string `json:"city"`
	Timezone       string `json:"timezone"`
	IsResidential  *bool  `json:"isResidential"`
	IsBroadcast    *bool  `json:"isBroadcast"`
	IsDatacenter   *bool  `json:"is_datacenter"`
	IsVPN          *bool  `json:"is_vpn"`
	IsProxy        *bool  `json:"is_proxy"`
	IsTor          *bool  `json:"is_tor"`
	IsCrawler      *bool  `json:"is_crawler"`
	IsAbuser       *bool  `json:"is_abuser"`
	IsMobile       *bool  `json:"is_mobile"`
	CompanyType    string `json:"company_type"`
	CompanyName    string `json:"company_name"`
	AbuserScore    string `json:"abuser_score"`
	DatacenterName string `json:"datacenter_name"`
	TrustScore     *int   `json:"trust_score"`
}

func fetchJSON(ctx context.Context, client *http.Client, rawURL string, out any) error {
	req, err := newRequest(ctx, http.MethodGet, rawURL)
	if err != nil {
		return err
	}
	req.Header.Set("Accept", "application/json")
	if strings.HasPrefix(rawURL, netCoffeeBase) {
		req.Header.Set("Referer", netCoffeeReferer)
	}
	resp, err := client.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return fmt.Errorf("HTTP %d", resp.StatusCode)
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return err
	}
	return json.Unmarshal(body, out)
}

func fetchNetCoffeeGeo(ctx context.Context, client *http.Client, ip string) (*GeoInfo, error) {
	u := netCoffeeBase + "/api/geoip/" + url.PathEscape(ip)
	var r netCoffeeGeoResp
	if err := fetchJSON(ctx, client, u, &r); err != nil {
		return nil, err
	}
	if r.Country == "" && r.CountryCode == "" {
		return nil, fmt.Errorf("empty geoip")
	}
	return &GeoInfo{
		IP:          ip,
		Country:     r.Country,
		CountryCode: strings.ToUpper(r.CountryCode),
		Region:      r.Region,
		City:        r.City,
		ISP:         r.ISP,
	}, nil
}

func fetchNetCoffeeRisk(ctx context.Context, client *http.Client, ip string) (*netCoffeeRiskResp, error) {
	u := netCoffeeBase + "/api/iprisk/" + url.PathEscape(ip)
	var r netCoffeeRiskResp
	if err := fetchJSON(ctx, client, u, &r); err != nil {
		return nil, err
	}
	return &r, nil
}

// FetchGeoInfo retrieves geolocation + ISP info via ip.net.coffee/api/geoip/{ip}.
func FetchGeoInfo(ctx context.Context, client *http.Client, ip string) *GeoInfo {
	if ip == "" {
		return nil
	}
	if g, err := fetchNetCoffeeGeo(ctx, client, ip); err == nil {
		return g
	}
	return nil
}

// FetchRiskReport queries ip.net.coffee/api/iprisk/{ip} + /api/geoip/{ip} (identical to ip.net.coffee/claude/).
func FetchRiskReport(ctx context.Context, client *http.Client, ip string, _ bool) *RiskReport {
	rep := &RiskReport{IP: ip}
	if ip == "" {
		return rep
	}

	d, err := fetchNetCoffeeRisk(ctx, client, ip)
	if err != nil || d == nil {
		rep.Grade = "无数据"
		return rep
	}

	rep.Sources = []string{"ip.net.coffee/api/iprisk"}
	rep.Country = d.Country
	rep.CountryCode = strings.ToUpper(d.CountryCode)
	rep.Region = d.Region
	rep.City = d.City
	rep.Timezone = d.Timezone
	if d.ASN > 0 {
		rep.ASN = "AS" + strconv.Itoa(d.ASN)
	}
	rep.ASOrg = firstNonEmpty(d.ASOrganization, d.CompanyName)
	rep.CompanyType = formatCompanyType(d.CompanyType)
	rep.DatacenterName = d.DatacenterName
	rep.AbuserScore = d.AbuserScore
	rep.IsDatacenter = d.IsDatacenter
	rep.IsBroadcast = d.IsBroadcast
	rep.IsMobile = d.IsMobile
	rep.IsVPN = d.IsVPN
	rep.IsProxy = d.IsProxy
	rep.IsTor = d.IsTor
	rep.IsCrawler = d.IsCrawler
	rep.IsAbuser = d.IsAbuser

	// Same fallback rule as claude-page.js line 277: isResidential ?? !is_datacenter
	if d.IsResidential != nil {
		rep.IsResidential = d.IsResidential
	} else if d.IsDatacenter != nil {
		res := !*d.IsDatacenter
		rep.IsResidential = &res
	}

	// Restricted region override (identical to claude-page.js)
	if name := RestrictedName(rep.CountryCode); name != "" {
		rep.Restricted = true
		rep.RestrictedName = name
		zero := 0
		rep.TrustScore = &zero
		rep.Grade = "不可访问"
		return rep
	}

	if d.TrustScore != nil {
		score := *d.TrustScore
		rep.TrustScore = &score
		rep.Grade = ScoreGrade(score)
	} else {
		rep.Grade = "无数据"
	}

	return rep
}

func formatCompanyType(t string) string {
	switch strings.ToLower(strings.TrimSpace(t)) {
	case "hosting":
		return "Hosting"
	case "isp":
		return "ISP"
	case "business":
		return "Business"
	case "education":
		return "Education"
	default:
		return strings.TrimSpace(t)
	}
}

// ScoreGrade returns the purity grade matching ip.net.coffee/claude/.
func ScoreGrade(score int) string {
	switch {
	case score >= 95:
		return "极度纯净"
	case score >= 80:
		return "纯净"
	case score >= 50:
		return "良好"
	case score >= 25:
		return "中性"
	default:
		return "可疑"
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
