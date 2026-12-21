<p align="center">
  <img src="assets/icon.png" width="136" height="136" alt="trap icon" />
</p>

<h1 align="center">trap</h1>

<p align="center">
  <b>本地 AI 出口 IP 纯净度检测 & 环境伪装启动器</b><br/>
  支持 Claude · Gemini · Antigravity (反重力) · Codex<br/>
  纯 Go 标准库 · 零第三方依赖 · 0 远程上报
</p>

<p align="center">
  <b>简体中文</b> · <a href="README.en.md">English</a> · <a href="https://github.com/tu95/trap/releases">Releases</a>
</p>

---

## 一键安装 / 卸载（macOS Apple Silicon & Intel）

### 安装（预编译二进制 + 回车确认写入环境变量）

```bash
curl -fsSL https://raw.githubusercontent.com/tu95/trap/main/install.sh | bash
```

安装脚本会自动下载对应架构的 macOS 预编译二进制到 `~/.local/bin/trap` 并校验 SHA256，随后**提示按 Enter 回车确认**是否写入当前 shell 配置文件（默认 `~/.zshrc`）；无论是否确认自动写入，均会打印所需环境变量命令：

```bash
export PATH="$HOME/.local/bin:$PATH"
alias trap="$HOME/.local/bin/trap"
```

> 写入后执行 `source ~/.zshrc`（或重开终端）即可生效。`alias trap=...` 仅在交互终端覆盖 shell 内建 `trap`，不影响脚本中的信号捕获。

### 卸载（同一 `curl` 脚本一键卸载并清理环境变量）

```bash
curl -fsSL https://raw.githubusercontent.com/tu95/trap/main/install.sh | bash -s -- --uninstall
```

如需一并清除本地历史记录目录，可追加 `--purge`：

```bash
curl -fsSL https://raw.githubusercontent.com/tu95/trap/main/install.sh | bash -s -- --uninstall --purge
```

### 其他安装方式（Go 1.24+）

```bash
# go install
go install github.com/tu95/trap@latest

# 源码编译
git clone https://github.com/tu95/trap.git
cd trap
go build -o trap .
```

---

## 核心功能

与 `ip.net.coffee/claude/` 检测能力 1:1 对齐，去除 `/api/session` 等远程上报逻辑，完全在本地终端直跑：

- **出口 IP 分流探测**：并发探测中国出口 IPv4（`2026.ip138.com` / `my.ip.cn`）、Cloudflare 出口（`1.1.1.1/cdn-cgi/trace`）、Claude AI 出口（`claude.ai/cdn-cgi/trace`）、OpenAI / Codex 出口（`chatgpt.com/cdn-cgi/trace`），并对 IPv6 出口发出风险警告
- **信任评分 & 综合安全评分**：查询 `ip.net.coffee/api/iprisk/{ip}` 与 `/api/geoip/{ip}` 获取 IP 信任评分，并结合本地时区/语言一致性、DNS/UDP 泄露、IPv6 与 AI 可达性计算透明的综合安全评分；对受限地区（CN / HK / MO / RU 等）强制 0 分告警；评分置底并按分段彩色高亮（95+ 亮绿 / 80–94 青色 / 50–79 黄色 / 25–49 橙色 / 0–24 红色）
- **IP 属性与安全标签**：住宅 / 机房、原生 / 广播、ASN 与运营商，以及 VPN / Proxy / Tor / 爬虫 / 滥用记录检测
- **AI 可用性与官方状态**：实测 `claude.ai`、`anthropic.com`、`chatgpt.com`、`api.openai.com`、`gemini.google.com`、`generativelanguage.googleapis.com`、`antigravity.google` 连通性与延迟，并拉取 Claude 与 OpenAI 官方服务状态
- **DNS & UDP 泄露检测**：
  - **DNS 泄露**：触发 `*.d.ip.net.coffee` 解析并查询 `/api/dns/result/{token}`
  - **UDP STUN 泄露**：纯 Go 实现 RFC 5389 STUN，直连 `stun.l.google.com:19302` 与 `stun.cloudflare.com:3478` 探测公网 UDP 出口 IP
- **本地环境一致性校验**：自动对比系统时区 / 系统语言与出口地区，展示当前代理环境变量状态
- **四大 AI 工具安全启动器（自动注入出口 `TZ` / `LANG` / `LC_ALL` + 交互菜单一键启动 / 按需复检 + 受限地区防封拦截）**：
  - **`trap claude`**：探测 Claude 出口 IP，拦截受限地区并自动注入匹配时区/语言启动 Claude Code（加 `--check` 可在启动前输出完整检测，并通过方向键菜单选择直接进入或套用伪装后复检一轮）
  - **`trap gemini`**：检测 Gemini（`gemini.google.com` & `generativelanguage.googleapis.com`）可用性与评分，默认回车直接注入环境启动，按 `↓` + 回车可先在伪装环境中复检一轮再启动
  - **`trap agy` / `trap antigravity`**：检测反重力（`gemini.google.com` & `antigravity.google`）可用性与评分，默认回车立即进入，按 `↓` + 回车可复检一轮确认全绿与提分后再启动
  - **`trap codex`**：探测 OpenAI / Codex 专属出口（`chatgpt.com/cdn-cgi/trace`）与 `api.openai.com` 可用性 + OpenAI 官方状态 + 评分，支持回车直启或方向键切换复检一轮后启动
- **纯本地历史记录**：仅保存在本机用户配置目录（macOS 为 `~/Library/Application Support/trap/history.json`，Linux 为 `~/.config/trap/history.json`），24 小时同 IP 去重，最多保留 10 条

## 用法

```bash
# 完整检测（出口分流、纯净度评分、AI 可用性、DNS/UDP 泄露、本地环境一致性）
trap

# Claude Code：快速匹配出口时区/语言并启动（受限地区自动拦截）
trap claude
trap claude --resume
trap --check claude                  # 启动前输出完整检测与得分再询问

# Gemini CLI：检测 Gemini 可用性与信任评分，确认后注入时区/语言启动
trap gemini
trap -y gemini                       # 检测完成后自动确认启动

# Antigravity (反重力)：检测 Gemini & Antigravity 可用性与信任评分，确认后启动
trap agy
trap -y agy                          # 检测完成后自动确认启动
trap --recheck agy                   # 启动确认前自动执行伪装后第二轮复检
trap --no-check agy                  # 跳过启动前完整检测，直接快速启动

# OpenAI Codex CLI：检测 OpenAI/Codex 出口、可用性、官方状态与信任评分，确认后启动
trap codex
trap -y codex                        # 检测完成后自动确认启动
trap --no-check codex                # 跳过启动前完整检测，直接快速启动

# 仅按指定场景检测（不启动命令）
trap --profile codex                 # 可选: all / claude / gemini / agy / codex

# 手动覆盖语言或时区
trap --lang en_US.UTF-8 claude
trap --tz America/Los_Angeles codex

# 脱敏隐藏 IP 后段（适合截图分享）
trap --mask

# 指定任意 IP 查询风险与信任评分
trap --ip 1.1.1.1
trap 1.1.1.1

# 指定代理或强制直连
trap --proxy http://127.0.0.1:7890
trap --direct

# JSON 格式输出
trap --json

# 查看 / 清除本地历史记录
trap history
trap history clear
```

## License

[MIT](LICENSE)
