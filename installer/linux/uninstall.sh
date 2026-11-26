#!/usr/bin/env bash
set -euo pipefail

# OpenKey per-user Linux uninstaller.
# Removes the binary, icon, and shortcuts while preserving ~/.local/share/OpenKey/vault.ivlt.

rm -f "${HOME}/.local/bin/openkey"
rm -f "${HOME}/.local/share/applications/openkey.desktop"
rm -f "${HOME}/Desktop/openkey.desktop"
rm -f "${HOME}/.local/share/icons/hicolor/256x256/apps/openkey.png"

if command -v update-desktop-database >/dev/null 2>&1; then
    update-desktop-database "${HOME}/.local/share/applications" 2>/dev/null || true
fi

echo "OpenKey uninstalled."
echo "Your vault was NOT deleted (~/.local/share/OpenKey/vault.ivlt)."
