<p align="center">
  <img src="assets/icon.png" width="136" height="136" alt="trap icon" />
</p>

<h1 align="center">trap</h1>

<p align="center">
  <b>本地 AI 出口 IP 纯净度检测 & 环境伪装启动器</b><br/>
  纯 Go 标准库 · 零第三方依赖 · 0 远程上报
</p>

<p align="center">
  <b>简体中文</b> · <a href="README.en.md">English</a>
</p>

---

## 核心功能

与 `ip.net.coffee/claude/` 检测能力 1:1 对齐，去除 `/api/session` 等远程上报逻辑，完全在本地终端直跑：

- **出口 IP 分流探测**：并发探测中国出口 IPv4（`2026.ip138.com` / `my.ip.cn`）、Cloudflare 出口（`1.1.1.1/cdn-cgi/trace`）、Claude AI 出口（`claude.ai/cdn-cgi/trace`），并对 IPv6 出口发出风险警告
- **信任评分 (Trust Score)**：查询 `ip.net.coffee/api/iprisk/{ip}` 与 `/api/geoip/{ip}`，对受限地区（CN / HK / MO / RU 等）强制 0 分告警；评分置底并按分段彩色高亮（95+ 亮绿 / 80–94 青色 / 50–79 黄色 / 25–49 橙色 / 0–24 红色）
- **IP 属性与安全标签**：住宅 / 机房、原生 / 广播、ASN 与运营商，以及 VPN / Proxy / Tor / 爬虫 / 滥用记录检测
- **AI 可用性与官方状态**：实测 `claude.ai`、`anthropic.com`、`chatgpt.com`、`gemini.google.com`、`antigravity.google` 连通性与延迟，并拉取 Claude 与 OpenAI 官方服务状态
- **DNS & UDP 泄露检测**：
  - **DNS 泄露**：触发 `*.d.ip.net.coffee` 解析并查询 `/api/dns/result/{token}`
  - **UDP STUN 泄露**：纯 Go 实现 RFC 5389 STUN，直连 `stun.l.google.com:19302` 与 `stun.cloudflare.com:3478` 探测公网 UDP 出口 IP
- **本地环境一致性校验**：自动对比系统时区 / 系统语言与出口地区，展示当前代理环境变量状态
- **安全启动器（自动伪装 + 防封拦截）**：
  - `trap claude`：自动探测出口地区并注入匹配的 `TZ` / `LANG` / `LC_ALL` / `LC_MESSAGES` / `LANGUAGE` 后通过 `exec` 启动目标命令；命中受限地区自动拦截防封号
  - `trap agy`：专精 Gemini & Antigravity 检测，输出可用性与信任评分并交互确认后再注入环境启动
- **纯本地历史记录**：仅保存在本机用户配置目录（如 `~/.config/trap/history.json` 或 macOS `~/Library/Application Support/trap/history.json`），24 小时同 IP 去重，最多保留 10 条

## 安装

需要 Go 1.24+（零外部依赖，直接编译单二进制）：

```bash
# 方式一：go install
go install github.com/tu95/trap@latest

# 方式二：源码编译
git clone https://github.com/tu95/trap.git
cd trap
go build -o trap .
```

> **提示**：在 `zsh` / `bash` 中 `trap` 是 shell 内建命令（用于信号捕获）。将编译好的二进制放到 `PATH` 后，可通过 `command trap` 调用，或在 `~/.zshrc` 中加入：
> ```bash
> alias trap="$HOME/.local/bin/trap"
> ```
> 该 alias 仅影响交互式终端，不影响 shell 脚本中的内建 `trap`。

## 用法

```bash
# 完整检测（出口分流、纯净度评分、AI 可用性、DNS/UDP 泄露、本地环境一致性）
./trap

# AGY 模式：检测 Gemini & Antigravity 可用性与出口纯净度，确认后自动注入时区/语言启动 agy
./trap agy
./trap -y agy                        # 检测完成后自动确认启动
./trap --no-check agy                # 跳过启动前完整检测，直接快速启动

# 自动匹配当前代理出口的时区和语言，覆盖 TZ / LANG / LC_ALL 后启动 claude
# （出口位于受限地区时会自动拦截防封号，需放行可加 --force）
./trap claude
./trap claude --resume
./trap --check claude                # 启动 claude 前同样输出完整检测与得分再询问

# 手动覆盖语言或时区
./trap --lang en_US.UTF-8 claude
./trap --tz America/Los_Angeles claude

# 脱敏隐藏 IP 后段（适合截图分享）
./trap --mask

# 指定任意 IP 查询风险与信任评分
./trap --ip 1.1.1.1
./trap 1.1.1.1

# 指定代理或强制直连
./trap --proxy http://127.0.0.1:7890
./trap --direct

# JSON 格式输出
./trap --json

# 查看 / 清除本地历史记录
./trap history
./trap history clear
```

## License

[MIT](LICENSE)
