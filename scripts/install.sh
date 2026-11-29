#!/bin/sh
# sun 一键静态安装脚本 — 兼容 Alpine ash / Debian dash / bash / zsh
# 用法: curl -fsSL https://vps-craft.com/sun | sh

set -eu

REPO="${SUN_REPO:-HJrookie/sun}"
VERSION="${SUN_VERSION:-latest}"

need_cmd() {
    command -v "$1" >/dev/null 2>&1 || {
        echo "错误: 缺少必需命令 '$1'" >&2
        exit 1
    }
}

need_cmd uname
need_cmd mktemp
need_cmd tar

OS="$(uname -s)"
if [ "$OS" != "Linux" ]; then
    echo "提示: sun 仅针对 Linux 内核设计（当前系统为 $OS）。" >&2
    exit 1
fi

ARCH_RAW="$(uname -m)"
case "$ARCH_RAW" in
    x86_64|amd64)
        TARGET="x86_64-unknown-linux-musl"
        ;;
    aarch64|arm64)
        TARGET="aarch64-unknown-linux-musl"
        ;;
    *)
        echo "错误: 暂不支持的 CPU 架构: $ARCH_RAW" >&2
        exit 1
        ;;
esac

if command -v curl >/dev/null 2>&1; then
    FETCH="curl -fsSL"
elif command -v wget >/dev/null 2>&1; then
    FETCH="wget -qO-"
else
    echo "错误: 需要 curl 或 wget 来下载二进制文件" >&2
    exit 1
fi

if [ "$VERSION" = "latest" ]; then
    BASE_URL="https://github.com/${REPO}/releases/latest/download"
else
    BASE_URL="https://github.com/${REPO}/releases/download/${VERSION}"
fi

ASSET="sun-${TARGET}.tar.gz"
TMP_DIR="$(mktemp -d)"
trap 'rm -rf "$TMP_DIR"' EXIT

echo "☀️  正在下载 sun (${TARGET})..."
$FETCH "${BASE_URL}/${ASSET}" > "${TMP_DIR}/${ASSET}"
$FETCH "${BASE_URL}/SHA256SUMS" > "${TMP_DIR}/SHA256SUMS"

echo "🔒 正在校验 SHA256 完整性..."
(
    cd "$TMP_DIR"
    EXPECTED="$(awk -v f="$ASSET" '$2 == f || $2 == "*"f {print $1; exit}' SHA256SUMS)"
    if [ -z "$EXPECTED" ]; then
        echo "错误: SHA256SUMS 中未找到 ${ASSET}" >&2
        exit 1
    fi
    if command -v sha256sum >/dev/null 2>&1; then
        ACTUAL="$(sha256sum "$ASSET" | awk '{print $1}')"
    elif command -v shasum >/dev/null 2>&1; then
        ACTUAL="$(shasum -a 256 "$ASSET" | awk '{print $1}')"
    else
        echo "警告: 系统无 sha256sum/shasum，跳过校验" >&2
        ACTUAL="$EXPECTED"
    fi
    if [ "$ACTUAL" != "$EXPECTED" ]; then
        echo "错误: SHA256 校验失败! expected=$EXPECTED actual=$ACTUAL" >&2
        exit 1
    fi
)

tar -xzf "${TMP_DIR}/${ASSET}" -C "$TMP_DIR"

# 选择安装目录（优先 /usr/local/bin，非 root 管道安装自动降级到 ~/.local/bin）
INSTALL_DIR="${SUN_INSTALL_DIR:-}"
if [ -z "$INSTALL_DIR" ]; then
    if [ "$(id -u)" -eq 0 ] || [ -w /usr/local/bin ]; then
        INSTALL_DIR="/usr/local/bin"
    elif command -v sudo >/dev/null 2>&1 && [ -t 0 ]; then
        INSTALL_DIR="/usr/local/bin"
    else
        INSTALL_DIR="${HOME}/.local/bin"
    fi
fi

mkdir -p "$INSTALL_DIR" 2>/dev/null || true

if [ -w "$INSTALL_DIR" ]; then
    install -m 0755 "${TMP_DIR}/sun" "${INSTALL_DIR}/sun"
else
    sudo install -m 0755 "${TMP_DIR}/sun" "${INSTALL_DIR}/sun"
fi

echo "✅ 安装成功: ${INSTALL_DIR}/sun"

hash -r 2>/dev/null || true
if ! command -v sun >/dev/null 2>&1; then
    echo "👉 请将 ${INSTALL_DIR} 加入 PATH:"
    echo "   export PATH=\"${INSTALL_DIR}:\$PATH\""
else
    FOUND="$(command -v sun)"
    if [ "$FOUND" != "${INSTALL_DIR}/sun" ]; then
        echo "⚠️  注意: PATH 中存在另一个同名命令 '${FOUND}' 优先级更高，请检查 PATH 顺序。"
    fi
fi

echo "尝试运行: sun 8080"
echo "☀️  Powered by VPS-Craft Workbench · https://vps-craft.com/sun"