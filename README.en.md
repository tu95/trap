<p align="center">
  <img src="assets/icon.png" width="136" height="136" alt="trap icon" />
</p>

<h1 align="center">trap</h1>

<p align="center">
  <b>Local AI Exit IP Purity Checker & Locale/Timezone-Matched Launcher</b><br/>
  Pure Go stdlib · Zero third-party dependencies · Zero telemetry
</p>

<p align="center">
  <a href="README.md">简体中文</a> · <b>English</b>
</p>

---

## Features

Runs completely locally in your terminal with zero session reporting:

- **Split-Route Exit IP Probing**: Concurrently probes China IPv4 exit (`2026.ip138.com` / `my.ip.cn`), Cloudflare exit (`1.1.1.1/cdn-cgi/trace`), and Claude AI exit (`claude.ai/cdn-cgi/trace`), plus warns when IPv6 egress is detected.
- **Trust Score & Purity Analysis**: Queries `ip.net.coffee/api/iprisk/{ip}` and `/api/geoip/{ip}` for Trust Score, residential vs. datacenter, native vs. broadcast, ASN/ISP, and VPN / Proxy / Tor / Crawler / Abuser flags. Restricted regions (CN/HK/MO/RU, etc.) trigger a hard 0-score warning.
- **AI Endpoint Reachability & Official Status**: Live latency and block checks for `claude.ai`, `anthropic.com`, `chatgpt.com`, `gemini.google.com`, and `antigravity.google`, plus live Claude and OpenAI official service statuses.
- **DNS & UDP STUN Leak Detection**:
  - **DNS Leak**: Triggers `*.d.ip.net.coffee` resolution and inspects `/api/dns/result/{token}`.
  - **UDP STUN Leak**: Pure-Go RFC 5389 STUN probes against `stun.l.google.com:19302` and `stun.cloudflare.com:3478` to expose real public UDP egress.
- **Local Environment Consistency**: Compares local OS timezone and locale against the exit IP region and summarizes active proxy environment variables.
- **Guardrail Launcher (`trap claude` / `trap agy`)**:
  - Automatically injects exit-matched `TZ`, `LANG`, `LC_ALL`, `LC_MESSAGES`, and `LANGUAGE` via `syscall.Exec`.
  - Automatically blocks launches if the exit IP is in a restricted region (override with `--force`).
  - `trap agy` runs a focused Gemini & Antigravity pre-flight check and asks for confirmation before launching.
- **Local-Only History**: Keeps up to 10 deduplicated (24h window) exit IP entries locally on disk.

## Installation

Requires Go 1.24+ (zero external dependencies):

```bash
# Option 1: go install
go install github.com/tu95/trap@latest

# Option 2: Build from source
git clone https://github.com/tu95/trap.git
cd trap
go build -o trap .
```

> **Note**: `trap` is a shell builtin in `zsh` / `bash`. After placing the binary in your `PATH`, invoke it via `command trap` or add an interactive alias in `~/.zshrc`:
> ```bash
> alias trap="$HOME/.local/bin/trap"
> ```
> Interactive aliases do not interfere with `trap` inside non-interactive shell scripts.

## Usage

```bash
# Full diagnostic report
./trap

# AGY mode: check Gemini & Antigravity availability + IP trust score, then confirm & launch agy
./trap agy
./trap -y agy                        # Auto-confirm launch after check
./trap --no-check agy                # Skip full pre-launch check

# Launch claude with exit-matched TZ / LANG / LC_ALL (blocks restricted regions)
./trap claude
./trap claude --resume
./trap --check claude                # Show full report & prompt before launching claude

# Override locale or timezone manually
./trap --lang en_US.UTF-8 claude
./trap --tz America/Los_Angeles claude

# Mask IP octets for screenshots
./trap --mask

# Inspect any specific IP address
./trap --ip 1.1.1.1
./trap 1.1.1.1

# Custom proxy or force direct connection
./trap --proxy http://127.0.0.1:7890
./trap --direct

# JSON output
./trap --json

# View or clear local history
./trap history
./trap history clear
```

## License

[MIT](LICENSE)
