package checker

import "testing"

func TestMaskIP(t *testing.T) {
	cases := []struct {
		in   string
		want string
	}{
		{"35.212.172.73", "35.212.*.*"},
		{"1.1.1.1", "1.1.*.*"},
		{"2001:4860:4860::8888", "2001:4860:*"},
		{"", ""},
	}
	for _, tc := range cases {
		if got := MaskIP(tc.in); got != tc.want {
			t.Errorf("MaskIP(%q) = %q, want %q", tc.in, got, tc.want)
		}
	}
}

func TestIsPrivateIP(t *testing.T) {
	priv := []string{"127.0.0.1", "10.0.0.1", "172.16.0.5", "192.168.1.1", "100.64.0.1", "198.18.0.248", "0.0.0.0"}
	for _, ip := range priv {
		if !IsPrivateIP(ip) {
			t.Errorf("expected %s to be private", ip)
		}
	}
	pub := []string{"1.1.1.1", "8.8.8.8", "35.212.172.73", "123.156.198.68"}
	for _, ip := range pub {
		if IsPrivateIP(ip) {
			t.Errorf("expected %s to be public", ip)
		}
	}
}

func TestRestrictedRegions(t *testing.T) {
	if RestrictedName("cn") == "" {
		t.Fatal("expected CN to be restricted")
	}
	if RestrictedName("HK") == "" {
		t.Fatal("expected HK to be restricted")
	}
	if RestrictedName("US") != "" {
		t.Fatal("expected US not to be restricted")
	}
}

func TestScoreGrade(t *testing.T) {
	if ScoreGrade(98) != "极度纯净" {
		t.Fatal("expected 极度纯净")
	}
	if ScoreGrade(85) != "纯净" {
		t.Fatal("expected 纯净")
	}
	if ScoreGrade(53) != "良好" {
		t.Fatal("expected 良好")
	}
	if ScoreGrade(30) != "中性" {
		t.Fatal("expected 中性")
	}
	if ScoreGrade(10) != "可疑" {
		t.Fatal("expected 可疑")
	}
}

func TestEvaluateSafetyAndEnvSpoof(t *testing.T) {
	ipScore := 98
	before := &Report{
		Profile: "agy",
		Risk: &RiskReport{
			IP:          "35.212.172.73",
			CountryCode: "US",
			City:        "The Dalles",
			Timezone:    "America/Los_Angeles",
			TrustScore:  &ipScore,
			Grade:       "极度纯净",
		},
		Availability: &AvailabilityReport{
			Endpoints: []EndpointCheck{
				{Name: "gemini.google.com", OK: true, StatusCode: 200, LatencyMs: 120},
				{Name: "antigravity.google", OK: true, StatusCode: 200, LatencyMs: 150},
			},
		},
		DNSLeak: &DNSLeakReport{Leaked: false, Status: "未检测到泄露"},
		UDPLeak: &UDPLeakReport{Leaked: false, Status: "未检测到泄露"},
		Environment: CheckEnvironmentWithEnv("America/Los_Angeles", "US", Options{}, map[string]string{
			"TZ":     "Asia/Shanghai",
			"LC_ALL": "zh_CN.UTF-8",
			"LANG":   "zh_CN.UTF-8",
		}),
	}
	before.Safety = EvaluateSafety(before)
	if before.Safety == nil || before.Safety.CompositeScore == nil {
		t.Fatal("expected non-nil before safety summary and composite score")
	}
	if before.Safety.AllGreen {
		t.Fatalf("expected before report not to be all green, got %+v", before.Safety)
	}
	if *before.Safety.CompositeScore != 73 {
		t.Fatalf("expected before composite score 73 (98 - 15 - 10), got %d", *before.Safety.CompositeScore)
	}
	if before.Safety.PassedChecks != 4 || before.Safety.TotalChecks != 6 {
		t.Fatalf("expected 4/6 passed before spoof, got %d/%d", before.Safety.PassedChecks, before.Safety.TotalChecks)
	}

	// After spoofing TZ and LANG/LC_ALL to match US exit
	after := *before
	after.Environment = CheckEnvironmentWithEnv("America/Los_Angeles", "US", Options{}, map[string]string{
		"TZ":     "America/Los_Angeles",
		"LC_ALL": "en_US.UTF-8",
		"LANG":   "en_US.UTF-8",
	})
	after.Safety = EvaluateSafety(&after)
	if !after.Safety.AllGreen {
		t.Fatalf("expected after report to be all green, got %+v", after.Safety)
	}
	if *after.Safety.CompositeScore != 98 {
		t.Fatalf("expected after composite score 98, got %d", *after.Safety.CompositeScore)
	}
	if after.Safety.PassedChecks != 6 || after.Safety.TotalChecks != 6 {
		t.Fatalf("expected 6/6 passed after spoof, got %d/%d", after.Safety.PassedChecks, after.Safety.TotalChecks)
	}
}

func TestEvaluateSafetyRestrictedStaysZero(t *testing.T) {
	zero := 0
	rep := &Report{
		Profile: "claude",
		Risk: &RiskReport{
			IP:             "1.2.3.4",
			CountryCode:    "HK",
			Restricted:     true,
			RestrictedName: "香港",
			TrustScore:     &zero,
			Grade:          "不可访问",
		},
		Environment: CheckEnvironmentWithEnv("Asia/Hong_Kong", "HK", Options{}, map[string]string{
			"TZ":     "Asia/Hong_Kong",
			"LC_ALL": "zh_HK.UTF-8",
		}),
	}
	s := EvaluateSafety(rep)
	if s.AllGreen {
		t.Fatal("restricted region must never be all green")
	}
	if s.CompositeScore == nil || *s.CompositeScore != 0 {
		t.Fatalf("restricted region composite score must remain 0, got %v", s.CompositeScore)
	}
}
