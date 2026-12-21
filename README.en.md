<p align="center">
  <img src="assets/icon.png" width="136" height="136" alt="trap icon" />
</p>

<h1 align="center">trap</h1>

<p align="center">
  <b>Local AI Exit IP Purity Checker & Timezone/Locale-Matched Launcher</b><br/>
  Supports Claude · Gemini · Antigravity (agy) · Codex<br/>
  Pure Go stdlib · Zero third-party dependencies · Zero telemetry
</p>

<p align="center">
  <a href="README.md">简体中文</a> · <b>English</b> · <a href="https://github.com/tu95/trap/releases">Releases</a>
</p>

---

## One-Line Install / Uninstall (macOS Apple Silicon & Intel)

### Install (Prebuilt binary + Enter confirmation for shell PATH/alias)

```bash
curl -fsSL https://raw.githubusercontent.com/tu95/trap/main/install.sh | bash
```

Downloads the prebuilt macOS binary (`arm64` / `amd64`) to `~/.local/bin/trap`, verifies SHA256, and prompts you to press **Enter** to add the environment configuration to your shell RC file (e.g. `~/.zshrc`). Whether you confirm or skip, the script always prints the exact shell commands:

```bash
export PATH="$HOME/.local/bin:$PATH"
alias trap="$HOME/.local/bin/trap"
```

> Run `source ~/.zshrc` (or reopen your terminal) to activate immediately. The interactive `alias` only affects interactive shells and does not interfere with the `trap` builtin inside shell scripts.

### Uninstall (Same `curl` script removes binary & cleans shell config)

```bash
curl -fsSL https://raw.githubusercontent.com/tu95/trap/main/install.sh | bash -s -- --uninstall
```

Pass `--purge` to also remove the local history directory:

```bash
curl -fsSL https://raw.githubusercontent.com/tu95/trap/main/install.sh | bash -s -- --uninstall --purge
```

### Build from Source (Go 1.24+)

```bash
# go install
go install github.com/tu95/trap@latest

# Build locally
git clone https://github.com/tu95/trap.git
cd trap
go build -o trap .
```

---

## Features

Runs completely locally in your terminal with zero telemetry:

- **Split-Route Exit IP Probing**: Concurrently probes China IPv4 exit (`2026.ip138.com` / `my.ip.cn`), Cloudflare exit (`1.1.1.1/cdn-cgi/trace`), Claude exit (`claude.ai/cdn-cgi/trace`), and OpenAI / Codex exit (`chatgpt.com/cdn-cgi/trace`), with IPv6 egress warnings.
- **Trust Score & Composite Safety Score**: Queries `ip.net.coffee/api/iprisk/{ip}` and `/api/geoip/{ip}` for IP Trust Score, residential vs. datacenter, native vs. broadcast, ASN/ISP, and VPN / Proxy / Tor / Crawler / Abuser flags, plus a transparent composite safety score factoring in timezone/locale alignment, DNS/UDP leaks, IPv6, and endpoint reachability. Restricted regions trigger a hard 0-score alert.
- **AI Endpoint Reachability & Official Status**: Live checks for `claude.ai`, `anthropic.com`, `chatgpt.com`, `api.openai.com`, `gemini.google.com`, `generativelanguage.googleapis.com`, and `antigravity.google`, plus live Claude and OpenAI official service statuses.
- **DNS & UDP STUN Leak Detection**: DNS leak probe via `*.d.ip.net.coffee` and pure-Go RFC 5389 STUN UDP leak probe against `stun.l.google.com:19302` and `stun.cloudflare.com:3478`.
- **Local Environment Consistency**: Compares OS timezone and locale against the exit IP region and summarizes active proxy settings.
- **Guardrail Launcher + Interactive Launch/Recheck Menu for All 4 AI CLIs** (injects exit-matched `TZ` / `LANG` / `LC_ALL` via `syscall.Exec`, lets you press Enter to launch immediately or press `↓` + Enter to run a live Round 2 recheck inside the spoofed environment, & blocks restricted regions):
  - `trap claude`: Fast exit probe & geo-block guard for Claude Code (`--check` for full report & prompt)
  - `trap gemini`: Pre-flight Gemini availability + Trust Score + confirmation prompt
  - `trap agy` / `trap antigravity`: Pre-flight Antigravity availability + Trust Score + confirmation prompt
  - `trap codex`: Pre-flight OpenAI/Codex exit IP + `chatgpt.com` & `api.openai.com` availability + OpenAI status + Trust Score + confirmation prompt
- **Local-Only History**: Stores up to 10 deduplicated (24h window) exit IP entries locally on disk.

## Usage

```bash
# Full diagnostic report
trap

# Claude Code
trap claude
trap claude --resume
trap --check claude                  # Full pre-launch report & confirmation prompt

# Gemini CLI
trap gemini
trap -y gemini                       # Auto-confirm launch after check

# Antigravity (agy)
trap agy
trap -y agy
trap --recheck agy                   # Automatically run Round 2 post-spoof recheck before launch
trap --no-check agy                  # Fast launch without full report

# OpenAI Codex CLI
trap codex
trap -y codex
trap --no-check codex

# Run a single-profile diagnostic without launching
trap --profile codex                 # all / claude / gemini / agy / codex

# Override locale or timezone manually
trap --lang en_US.UTF-8 claude
trap --tz America/Los_Angeles codex

# Mask IP octets for screenshots
trap --mask

# Inspect any specific IP address
trap --ip 1.1.1.1
trap 1.1.1.1

# Custom proxy or force direct connection
trap --proxy http://127.0.0.1:7890
trap --direct

# JSON output
trap --json

# View or clear local history
trap history
trap history clear
```

## License

[MIT](LICENSE)
