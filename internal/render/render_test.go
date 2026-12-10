package render

import (
	"bytes"
	"strings"
	"testing"
)

func TestRenderLaunchPlan(t *testing.T) {
	var buf bytes.Buffer
	RenderLaunchPlan(&buf, LaunchPlan{
		Command:     "agy",
		FullCommand: "agy",
		ExitLabel:   "35.212.172.73 (US · The Dalles)",
		LocalTZ:     "Asia/Shanghai",
		LocalLang:   "zh_CN",
		TargetTZ:    "America/Los_Angeles",
		TargetLang:  "en_US.UTF-8",
		LanguageVar: "en_US:en",
	}, Options{NoColor: true})

	out := buf.String()
	for _, want := range []string{
		"启动环境伪装 · 即将为 agy 注入以下环境",
		"Asia/Shanghai  →  America/Los_Angeles",
		"zh_CN  →  en_US.UTF-8",
		"TZ=America/Los_Angeles",
		"LANG=en_US.UTF-8  LC_ALL=en_US.UTF-8",
		"LC_MESSAGES=en_US.UTF-8  LANGUAGE=en_US:en",
		"35.212.172.73 (US · The Dalles)",
	} {
		if !strings.Contains(out, want) {
			t.Fatalf("expected output to contain %q, got:\n%s", want, out)
		}
	}
	t.Logf("\n%s", out)
}
