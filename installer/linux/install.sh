#!/usr/bin/env bash
set -euo pipefail

# OpenKey per-user Linux installer (no sudo required).
# Installs the binary, app icon, and desktop launcher shortcut.

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
BIN_DIR="${HOME}/.local/bin"
APP_DIR="${HOME}/.local/share/applications"
ICON_DIR="${HOME}/.local/share/icons/hicolor/256x256/apps"

if [[ ! -f "${SCRIPT_DIR}/openkey" ]]; then
    echo "Error: openkey binary not found next to install.sh" >&2
    exit 1
fi

mkdir -p "${BIN_DIR}" "${APP_DIR}" "${ICON_DIR}"

install -m 755 "${SCRIPT_DIR}/openkey" "${BIN_DIR}/openkey"
install -m 644 "${SCRIPT_DIR}/icon.png" "${ICON_DIR}/openkey.png"

sed "s|__EXEC_PATH__|${BIN_DIR}/openkey|g" "${SCRIPT_DIR}/openkey.desktop" > "${APP_DIR}/openkey.desktop"
chmod 644 "${APP_DIR}/openkey.desktop"

# Also add a Desktop shortcut if ~/Desktop exists
if [[ -d "${HOME}/Desktop" ]]; then
    cp "${APP_DIR}/openkey.desktop" "${HOME}/Desktop/openkey.desktop"
    chmod +x "${HOME}/Desktop/openkey.desktop"
    if command -v gio >/dev/null 2>&1; then
        gio set "${HOME}/Desktop/openkey.desktop" metadata::trusted true 2>/dev/null || true
    fi
fi

if command -v update-desktop-database >/dev/null 2>&1; then
    update-desktop-database "${APP_DIR}" 2>/dev/null || true
fi
if command -v gtk-update-icon-cache >/dev/null 2>&1; then
    gtk-update-icon-cache -f -t "${HOME}/.local/share/icons/hicolor" 2>/dev/null || true
fi

echo "OpenKey installed successfully!"
echo "  Binary  : ${BIN_DIR}/openkey"
echo "  Launcher: ${APP_DIR}/openkey.desktop"
echo ""
echo "You can launch OpenKey from your application menu or Desktop shortcut."
echo "Note: Your encrypted vault is stored separately at ~/.local/share/OpenKey/vault.ivlt"
