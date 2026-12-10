#!/usr/bin/env bash
set -euo pipefail

REPO="tu95/trap"
INSTALL_DIR="${TRAP_INSTALL_DIR:-$HOME/.local/bin}"
BIN_PATH="$INSTALL_DIR/trap"
MARKER_START="# >>> trap >>>"
MARKER_END="# <<< trap <<<"

ACTION="install"
VERSION="latest"
AUTO_YES=0
PURGE_DATA=0
TMP_DIR=""

cleanup() {
  if [ -n "${TMP_DIR:-}" ] && [ -d "$TMP_DIR" ]; then
    rm -rf "$TMP_DIR"
  fi
}
trap cleanup EXIT

# Colors when stderr/stdout is a terminal
if [ -t 1 ]; then
  C_BOLD=$'\033[1m'
  C_DIM=$'\033[2m'
  C_RED=$'\033[91m'
  C_GREEN=$'\033[92m'
  C_YELLOW=$'\033[93m'
  C_CYAN=$'\033[36m'
  C_ORANGE=$'\033[38;5;173m'
  C_RESET=$'\033[0m'
else
  C_BOLD="" C_DIM="" C_RED="" C_GREEN="" C_YELLOW="" C_CYAN="" C_ORANGE="" C_RESET=""
fi

usage() {
  cat <<'EOF'
trap 安装 / 卸载脚本 (macOS Apple Silicon & Intel)

用法:
  安装 (默认):
    curl -fsSL https://raw.githubusercontent.com/tu95/trap/main/install.sh | bash

  卸载:
    curl -fsSL https://raw.githubusercontent.com/tu95/trap/main/install.sh | bash -s -- --uninstall

选项:
  --uninstall, -u, uninstall   卸载 trap 并清理写入的环境变量配置
  --purge                      卸载时一并删除本地历史记录目录
  --version <tag>              安装指定版本 (如 v0.4.0，默认 latest)
  --dir <path>                 指定安装目录 (默认 ~/.local/bin)
  -y, --yes                    跳过 Enter 回车确认，自动执行
  -h, --help                   显示帮助信息
EOF
}

while [ $# -gt 0 ]; do
  case "$1" in
    --uninstall|-u|uninstall)
      ACTION="uninstall"
      ;;
    --purge)
      PURGE_DATA=1
      ;;
    --version)
      shift
      [ $# -gt 0 ] || { echo "${C_RED}错误: --version 需要指定版本号${C_RESET}" >&2; exit 1; }
      VERSION="$1"
      ;;
    --dir)
      shift
      [ $# -gt 0 ] || { echo "${C_RED}错误: --dir 需要指定路径${C_RESET}" >&2; exit 1; }
      INSTALL_DIR="$1"
      BIN_PATH="$INSTALL_DIR/trap"
      ;;
    -y|--yes)
      AUTO_YES=1
      ;;
    -h|--help)
      usage
      exit 0
      ;;
    *)
      echo "${C_RED}未知参数: $1${C_RESET}" >&2
      usage >&2
      exit 1
      ;;
  esac
  shift
done

detect_shell_kind() {
  local sh_name
  sh_name="$(basename "${SHELL:-zsh}")"
  case "$sh_name" in
    zsh)  echo "zsh" ;;
    bash) echo "bash" ;;
    fish) echo "fish" ;;
    *)    echo "zsh" ;;
  esac
}

detect_rc_file() {
  local sh_kind="$1"
  case "$sh_kind" in
    zsh)
      echo "$HOME/.zshrc"
      ;;
    bash)
      if [ "$(uname -s)" = "Darwin" ]; then
        if [ -f "$HOME/.bash_profile" ] || [ ! -f "$HOME/.bashrc" ]; then
          echo "$HOME/.bash_profile"
        else
          echo "$HOME/.bashrc"
        fi
      else
        echo "$HOME/.bashrc"
      fi
      ;;
    fish)
      echo "$HOME/.config/fish/config.fish"
      ;;
    *)
      echo "$HOME/.zshrc"
      ;;
  esac
}

# Format install dir for shell RC (prefer $HOME prefix when inside $HOME)
pretty_install_dir() {
  case "$INSTALL_DIR" in
    "$HOME")
      echo '$HOME'
      ;;
    "$HOME"/*)
      echo "\$HOME${INSTALL_DIR#"$HOME"}"
      ;;
    *)
      echo "$INSTALL_DIR"
      ;;
  esac
}

render_env_commands() {
  local sh_kind="$1"
  local dir_expr
  dir_expr="$(pretty_install_dir)"
  if [ "$sh_kind" = "fish" ]; then
    cat <<EOF
fish_add_path "$dir_expr"
alias trap "$dir_expr/trap"
EOF
  else
    cat <<EOF
export PATH="$dir_expr:\$PATH"
alias trap="$dir_expr/trap"
EOF
  fi
}

# Prompt user using /dev/tty so `curl ... | bash` still works interactively.
# Default is YES (pressing Enter directly confirms).
confirm_enter() {
  local prompt="$1"
  if [ "$AUTO_YES" -eq 1 ]; then
    return 0
  fi

  local ans=""
  if [ -r /dev/tty ]; then
    printf "%s" "$prompt" >/dev/tty
    IFS= read -r ans </dev/tty || ans=""
  elif [ -t 0 ]; then
    printf "%s" "$prompt"
    IFS= read -r ans || ans=""
  else
    return 2
  fi

  case "$ans" in
    ""|y|Y|yes|YES|Yes)
      return 0
      ;;
    *)
      return 1
      ;;
  esac
}

remove_marker_block() {
  local rc_file="$1"
  [ -f "$rc_file" ] || return 1
  grep -qF "$MARKER_START" "$rc_file" 2>/dev/null || return 1

  local tmp_file
  tmp_file="$(mktemp)"
  awk -v s="$MARKER_START" -v e="$MARKER_END" '
    $0 == s { skip = 1; next }
    $0 == e { skip = 0; next }
    !skip { print }
  ' "$rc_file" > "$tmp_file"
  mv "$tmp_file" "$rc_file"
  return 0
}

write_marker_block() {
  local rc_file="$1"
  local sh_kind="$2"
  mkdir -p "$(dirname "$rc_file")"
  touch "$rc_file"

  # Remove previous trap block first to stay idempotent
  remove_marker_block "$rc_file" || true

  {
    # Ensure trailing newline before appending if file is non-empty
    if [ -s "$rc_file" ]; then
      printf "\n"
    fi
    printf "%s\n" "$MARKER_START"
    render_env_commands "$sh_kind"
    printf "%s\n" "$MARKER_END"
  } >> "$rc_file"
}

do_install() {
  local os arch
  os="$(uname -s)"
  arch="$(uname -m)"

  if [ "$os" != "Darwin" ]; then
    echo "${C_RED}错误: 当前预编译 Release 面向 macOS (检测到 $os)。其他平台请使用: go install github.com/${REPO}@latest${C_RESET}" >&2
    exit 1
  fi

  case "$arch" in
    arm64|aarch64) arch="arm64" ;;
    x86_64|amd64)  arch="amd64" ;;
    *)
      echo "${C_RED}错误: 不支持的 CPU 架构: $arch${C_RESET}" >&2
      exit 1
      ;;
  esac

  local asset="trap-darwin-${arch}.tar.gz"
  local base_url
  if [ "$VERSION" = "latest" ]; then
    base_url="https://github.com/${REPO}/releases/latest/download"
  else
    base_url="https://github.com/${REPO}/releases/download/${VERSION}"
  fi
  local archive_url="${base_url}/${asset}"
  local checksums_url="${base_url}/checksums.txt"

  echo ""
  echo "${C_BOLD}${C_ORANGE}╭─ trap 安装程序 (macOS ${arch})${C_RESET}"
  echo "${C_DIM}╰─ 仓库: https://github.com/${REPO}${C_RESET}"
  echo ""

  TMP_DIR="$(mktemp -d)"

  echo "${C_CYAN}▸ 正在下载 ${asset}...${C_RESET}"
  if ! curl -fsSL "$archive_url" -o "$TMP_DIR/$asset"; then
    echo "${C_RED}✗ 下载失败: ${archive_url}${C_RESET}" >&2
    echo "${C_DIM}  请检查网络连接或代理设置 (HTTP_PROXY / HTTPS_PROXY)。${C_RESET}" >&2
    exit 1
  fi

  if curl -fsSL "$checksums_url" -o "$TMP_DIR/checksums.txt" 2>/dev/null; then
    local expected actual
    expected="$(awk -v f="$asset" '$2 == f || $2 == "*"f { print $1; exit }' "$TMP_DIR/checksums.txt")"
    if [ -n "$expected" ]; then
      actual="$(shasum -a 256 "$TMP_DIR/$asset" | awk '{print $1}')"
      if [ "$expected" != "$actual" ]; then
        echo "${C_RED}✗ SHA256 校验失败! 期望 ${expected}，实际 ${actual}${C_RESET}" >&2
        exit 1
      fi
      echo "${C_GREEN}✓ SHA256 校验通过${C_RESET}"
    fi
  fi

  tar -xzf "$TMP_DIR/$asset" -C "$TMP_DIR"
  mkdir -p "$INSTALL_DIR"
  install -m 755 "$TMP_DIR/trap" "$BIN_PATH"
  xattr -d com.apple.quarantine "$BIN_PATH" 2>/dev/null || true

  local installed_ver
  installed_ver="$("$BIN_PATH" --version 2>/dev/null || echo "trap")"
  echo "${C_GREEN}✓ 已安装 ${installed_ver} 到 ${BIN_PATH}${C_RESET}"
  echo ""

  local sh_kind rc_file env_cmds
  sh_kind="$(detect_shell_kind)"
  rc_file="$(detect_rc_file "$sh_kind")"
  env_cmds="$(render_env_commands "$sh_kind")"

  echo "${C_BOLD}${C_CYAN}▸ 环境变量配置（将写入 ${rc_file}）${C_RESET}"
  echo "${C_DIM}  注：trap 是 shell 内建命令，因此除 PATH 外还需添加 alias 以便交互终端直接执行 trap${C_RESET}"
  echo ""
  printf "  %s\n" "${env_cmds//$'\n'/$'\n  '}"
  echo ""

  local rc_written=0
  local confirm_rc=0
  set +e
  confirm_enter "${C_BOLD}? 按 Enter 回车确认写入 ${rc_file}（输入 n 跳过）[Y/n]: ${C_RESET}"
  confirm_rc=$?
  set -e

  if [ "$confirm_rc" -eq 0 ]; then
    write_marker_block "$rc_file" "$sh_kind"
    rc_written=1
    echo "${C_GREEN}✓ 已写入环境变量到 ${rc_file}${C_RESET}"
  elif [ "$confirm_rc" -eq 2 ]; then
    echo "${C_YELLOW}⚠ 非交互终端，已跳过自动写入 ${rc_file}（如需自动写入可加 -y）${C_RESET}"
  else
    echo "${C_YELLOW}• 已跳过自动写入 ${rc_file}${C_RESET}"
  fi

  echo ""
  echo "${C_BOLD}需要添加到环境变量中的命令如下：${C_RESET}"
  printf "  %s\n" "${env_cmds//$'\n'/$'\n  '}"
  echo ""

  if [ "$rc_written" -eq 1 ]; then
    echo "${C_CYAN}▸ 在当前终端立即生效：${C_RESET}"
    echo "  source ${rc_file}"
  else
    echo "${C_CYAN}▸ 临时在当前终端生效（或手动加入 ${rc_file}）：${C_RESET}"
    printf "  %s\n" "${env_cmds//$'\n'/$'\n  '}"
  fi
  echo ""
  echo "${C_DIM}快速体验: trap | trap claude | trap gemini | trap agy | trap codex${C_RESET}"
  echo "${C_DIM}卸载命令: curl -fsSL https://raw.githubusercontent.com/${REPO}/main/install.sh | bash -s -- --uninstall${C_RESET}"
  echo ""
}

do_uninstall() {
  echo ""
  echo "${C_BOLD}${C_ORANGE}╭─ trap 卸载程序${C_RESET}"
  echo "${C_DIM}╰─ 将清理二进制文件与写入 shell 配置文件的 trap 环境变量块${C_RESET}"
  echo ""

  local rc_candidates=(
    "$HOME/.zshrc"
    "$HOME/.bashrc"
    "$HOME/.bash_profile"
    "$HOME/.profile"
    "$HOME/.config/fish/config.fish"
  )

  local found_rcs=()
  local f
  for f in "${rc_candidates[@]}"; do
    if [ -f "$f" ] && grep -qF "$MARKER_START" "$f" 2>/dev/null; then
      found_rcs+=("$f")
    fi
  done

  echo "${C_CYAN}▸ 将清理以下内容：${C_RESET}"
  if [ -f "$BIN_PATH" ]; then
    echo "  - 二进制文件: ${BIN_PATH}"
  else
    echo "  - 二进制文件: ${BIN_PATH} ${C_DIM}(未找到)${C_RESET}"
  fi
  if [ "${#found_rcs[@]}" -gt 0 ]; then
    for f in "${found_rcs[@]}"; do
      echo "  - 环境变量块: ${f} (${MARKER_START} ... ${MARKER_END})"
    done
  else
    echo "  - 环境变量块: ${C_DIM}未在常见 shell 配置文件中发现 trap 标记块${C_RESET}"
  fi
  if [ "$PURGE_DATA" -eq 1 ]; then
    echo "  - 本地历史目录: $HOME/Library/Application Support/trap & $HOME/.config/trap"
  fi
  echo ""

  local confirm_rc=0
  set +e
  confirm_enter "${C_BOLD}? 按 Enter 回车确认卸载（输入 n 取消）[Y/n]: ${C_RESET}"
  confirm_rc=$?
  set -e

  if [ "$confirm_rc" -eq 1 ]; then
    echo "${C_DIM}已取消卸载。${C_RESET}"
    exit 0
  elif [ "$confirm_rc" -eq 2 ]; then
    echo "${C_YELLOW}⚠ 非交互终端，请附加 -y 确认卸载：curl -fsSL https://raw.githubusercontent.com/${REPO}/main/install.sh | bash -s -- --uninstall -y${C_RESET}"
    exit 1
  fi

  if [ -f "$BIN_PATH" ]; then
    rm -f "$BIN_PATH"
    echo "${C_GREEN}✓ 已删除 ${BIN_PATH}${C_RESET}"
  fi

  if [ "${#found_rcs[@]}" -gt 0 ]; then
    for f in "${found_rcs[@]}"; do
      if remove_marker_block "$f"; then
        echo "${C_GREEN}✓ 已从 ${f} 清理 trap 环境变量配置${C_RESET}"
      fi
    done
  fi

  if [ "$PURGE_DATA" -eq 1 ]; then
    rm -rf "$HOME/Library/Application Support/trap" "$HOME/.config/trap"
    echo "${C_GREEN}✓ 已清理本地历史记录目录${C_RESET}"
  fi

  local sh_kind rc_file
  sh_kind="$(detect_shell_kind)"
  rc_file="$(detect_rc_file "$sh_kind")"

  echo ""
  echo "${C_CYAN}▸ 在当前终端立即清除内存中的 alias：${C_RESET}"
  if [ "$sh_kind" = "fish" ]; then
    echo "  functions -e trap 2>/dev/null; source ${rc_file}"
  else
    echo "  unalias trap 2>/dev/null || true; hash -r 2>/dev/null || true; source ${rc_file}"
  fi
  echo ""
  echo "${C_GREEN}✓ trap 已卸载完成。${C_RESET}"
  echo ""
}

if [ "$ACTION" = "uninstall" ]; then
  do_uninstall
else
  do_install
fi
