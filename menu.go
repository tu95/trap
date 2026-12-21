package main

import (
	"bufio"
	"fmt"
	"io"
	"os"
	"strings"
)

type menuAction int

const (
	actionLaunch menuAction = iota
	actionRecheck
	actionCancel
)

type menuOption struct {
	Action menuAction
	Label  string
	Hint   string
}

func isStdinTTY() bool {
	fi, err := os.Stdin.Stat()
	return err == nil && (fi.Mode()&os.ModeCharDevice) != 0
}

// selectLaunchAction renders an interactive arrow-key selector on TTY terminals
// (↑/↓ to move, Enter to confirm, 1/2/3 shortcuts, Esc/q/Ctrl+C to cancel)
// and falls back to simple numbered/letter line input when stdin/stderr is not a TTY.
func selectLaunchAction(
	reader *bufio.Reader,
	header string,
	options []menuOption,
	defaultIdx int,
	risky bool,
	useColor bool,
) menuAction {
	if len(options) == 0 {
		return actionCancel
	}
	if defaultIdx < 0 || defaultIdx >= len(options) {
		defaultIdx = 0
	}

	if isStdinTTY() && isStderrTTY() {
		if restore, err := enableRawInput(int(os.Stdin.Fd())); err == nil {
			return runInteractiveMenu(restore, header, options, defaultIdx, risky, useColor)
		}
	}
	return runFallbackMenu(reader, header, options, defaultIdx, useColor)
}

func runInteractiveMenu(
	restore func(),
	header string,
	options []menuOption,
	selected int,
	risky bool,
	useColor bool,
) menuAction {
	defer restore()

	cBold, cGreen, cYellow, cCyan, cDim, cReset := "", "", "", "", "", ""
	if useColor {
		cBold = "\033[1m"
		cGreen = "\033[92m"
		cYellow = "\033[93m"
		cCyan = "\033[36m"
		cDim = "\033[2m"
		cReset = "\033[0m"
	}

	headerCol := cGreen
	if risky {
		headerCol = cYellow
	}

	// Hide cursor while selecting, always restore on exit
	fmt.Fprint(os.Stderr, "\033[?25l")
	defer fmt.Fprint(os.Stderr, "\033[?25h")

	totalLines := len(options) + 1
	renderMenu := func(first bool) {
		if !first {
			fmt.Fprintf(os.Stderr, "\033[%dA", totalLines)
		}
		fmt.Fprintf(os.Stderr, "\r\033[K%s%s%s%s %s(↑/↓ 切换，Enter 确认)%s\n",
			cBold, headerCol, header, cReset, cDim, cReset)
		for i, opt := range options {
			hint := ""
			if opt.Hint != "" {
				hint = fmt.Sprintf("  %s(%s)%s", cDim, opt.Hint, cReset)
			}
			if i == selected {
				selCol := cGreen
				if opt.Action == actionRecheck {
					selCol = cCyan
				} else if opt.Action == actionCancel {
					selCol = cYellow
				}
				fmt.Fprintf(os.Stderr, "\r\033[K  %s%s❯ %s%s%s\n", cBold, selCol, opt.Label, cReset, hint)
			} else {
				fmt.Fprintf(os.Stderr, "\r\033[K    %s%s\n", opt.Label, hint)
			}
		}
	}

	clearMenuAndPrintChoice := func(chosen menuOption) {
		fmt.Fprintf(os.Stderr, "\033[%dA", totalLines)
		for i := 0; i < totalLines; i++ {
			fmt.Fprint(os.Stderr, "\r\033[K\n")
		}
		fmt.Fprintf(os.Stderr, "\033[%dA", totalLines)
		icon := "✓"
		col := cGreen
		if chosen.Action == actionRecheck {
			icon = "↻"
			col = cCyan
		} else if chosen.Action == actionCancel {
			icon = "✕"
			col = cDim
		}
		fmt.Fprintf(os.Stderr, "\r\033[K%s%s%s %s%s\n", cBold, col, icon, chosen.Label, cReset)
	}

	renderMenu(true)

	buf := make([]byte, 16)
	for {
		n, err := os.Stdin.Read(buf)
		if err != nil || n == 0 {
			clearMenuAndPrintChoice(menuOption{Action: actionCancel, Label: "取消启动"})
			return actionCancel
		}

		for i := 0; i < n; {
			// Arrow keys: ESC [ A/B or ESC O A/B
			if i+2 < n && buf[i] == 0x1b && (buf[i+1] == '[' || buf[i+1] == 'O') {
				switch buf[i+2] {
				case 'A': // Up
					selected = (selected - 1 + len(options)) % len(options)
					renderMenu(false)
				case 'B': // Down
					selected = (selected + 1) % len(options)
					renderMenu(false)
				}
				i += 3
				continue
			}

			b := buf[i]
			i++
			switch b {
			case '\r', '\n':
				chosen := options[selected]
				clearMenuAndPrintChoice(chosen)
				return chosen.Action
			case 'k', 'K':
				selected = (selected - 1 + len(options)) % len(options)
				renderMenu(false)
			case 'j', 'J':
				selected = (selected + 1) % len(options)
				renderMenu(false)
			case '1', '2', '3':
				idx := int(b - '1')
				if idx >= 0 && idx < len(options) {
					chosen := options[idx]
					clearMenuAndPrintChoice(chosen)
					return chosen.Action
				}
			case 'r', 'R':
				for _, opt := range options {
					if opt.Action == actionRecheck {
						clearMenuAndPrintChoice(opt)
						return actionRecheck
					}
				}
			case 0x03, 0x04, 'q', 'Q': // Ctrl+C, Ctrl+D, q
				clearMenuAndPrintChoice(menuOption{Action: actionCancel, Label: "取消启动"})
				return actionCancel
			case 0x1b: // Standalone Esc
				if n == 1 {
					clearMenuAndPrintChoice(menuOption{Action: actionCancel, Label: "取消启动"})
					return actionCancel
				}
			}
		}
	}
}

func runFallbackMenu(
	reader *bufio.Reader,
	header string,
	options []menuOption,
	defaultIdx int,
	useColor bool,
) menuAction {
	cBold, cDim, cReset := "", "", ""
	if useColor {
		cBold = "\033[1m"
		cDim = "\033[2m"
		cReset = "\033[0m"
	}

	fmt.Fprintf(os.Stderr, "%s%s%s\n", cBold, header, cReset)
	for i, opt := range options {
		marker := " "
		if i == defaultIdx {
			marker = ">"
		}
		hint := ""
		if opt.Hint != "" {
			hint = fmt.Sprintf(" (%s)", opt.Hint)
		}
		fmt.Fprintf(os.Stderr, "  %s [%d] %s%s%s%s\n", marker, i+1, opt.Label, cDim, hint, cReset)
	}
	fmt.Fprintf(os.Stderr, "请输入选项 [默认 %d]: ", defaultIdx+1)

	return parseFallbackInput(reader, options, defaultIdx)
}

func parseFallbackInput(reader *bufio.Reader, options []menuOption, defaultIdx int) menuAction {
	line, err := reader.ReadString('\n')
	if err != nil && err != io.EOF && len(line) == 0 {
		fmt.Fprintln(os.Stderr)
		return actionCancel
	}
	if err == io.EOF && len(line) == 0 {
		fmt.Fprintln(os.Stderr)
		return actionCancel
	}
	ans := strings.ToLower(strings.TrimSpace(line))
	switch ans {
	case "":
		return options[defaultIdx].Action
	case "y", "yes":
		return actionLaunch
	case "r", "recheck":
		return actionRecheck
	case "n", "no", "q", "quit":
		return actionCancel
	default:
		if len(ans) == 1 && ans[0] >= '1' && ans[0] <= '9' {
			idx := int(ans[0] - '1')
			if idx >= 0 && idx < len(options) {
				return options[idx].Action
			}
		}
		return actionCancel
	}
}
