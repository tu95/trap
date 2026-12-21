package main

import (
	"bufio"
	"strings"
	"testing"
)

func TestParseFallbackInput(t *testing.T) {
	opts := []menuOption{
		{Action: actionLaunch, Label: "直接以伪装环境启动 agy"},
		{Action: actionRecheck, Label: "套用伪装环境再复检一轮"},
		{Action: actionCancel, Label: "取消启动"},
	}

	cases := []struct {
		name       string
		in         string
		defaultIdx int
		want       menuAction
	}{
		{"empty_normal_default_launch", "\n", 0, actionLaunch},
		{"empty_risky_default_cancel", "\n", 2, actionCancel},
		{"number_1_launch", "1\n", 2, actionLaunch},
		{"number_2_recheck", "2\n", 0, actionRecheck},
		{"number_3_cancel", "3\n", 0, actionCancel},
		{"letter_r_recheck", "r\n", 0, actionRecheck},
		{"letter_y_launch", "y\n", 2, actionLaunch},
		{"letter_n_cancel", "n\n", 0, actionCancel},
		{"eof_cancel", "", 0, actionCancel},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := parseFallbackInput(bufio.NewReader(strings.NewReader(tc.in)), opts, tc.defaultIdx)
			if got != tc.want {
				t.Fatalf("parseFallbackInput(%q, default=%d) = %v, want %v", tc.in, tc.defaultIdx, got, tc.want)
			}
		})
	}
}
