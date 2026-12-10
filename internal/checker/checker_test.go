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
