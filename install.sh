#!/usr/bin/env bash
# install.sh — set up the WireGuardMenu menu-bar app.
#
#   1. Builds WireGuardMenu.app (as your normal user).
#   2. Writes a tightly-scoped, passwordless sudo rule to /etc/sudoers.d so the
#      app can toggle tunnels and read stats without a password prompt.
#   3. Optionally installs the app to /Applications and adds it as a login item.
#
# The sudo rule grants ONLY, for the tunnels that exist right now:
#     wg-quick up <name>              (exact)
#     wg-quick down <name>            (exact)
#     wg show all dump                (exact, read-only)
#     dscacheutil -flushcache         (exact, "Reset DNS" menu item)
#     killall -HUP mDNSResponder      (exact, "Reset DNS" menu item)
# No path wildcards — so it cannot be abused to `wg-quick up /tmp/evil.conf`
# (whose PostUp would run as root). Re-run this after adding a new tunnel.
#
# Usage:  sudo bash install.sh
set -euo pipefail

HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"

[[ $EUID -eq 0 ]] || { echo "Run with sudo:  sudo bash $0"; exit 1; }
REAL_USER="${SUDO_USER:-}"
[[ -n "$REAL_USER" && "$REAL_USER" != "root" ]] || { echo "Run via sudo from your normal user account, not as root directly."; exit 1; }

# --- locate Homebrew wg / wg-quick ------------------------------------------
if   [[ -x /opt/homebrew/bin/wg-quick ]]; then BREW=/opt/homebrew
elif [[ -x /usr/local/bin/wg-quick   ]]; then BREW=/usr/local
else echo "wg-quick not found. Install it as your user: brew install wireguard-tools wireguard-go"; exit 1; fi
WGQ="$BREW/bin/wg-quick"
WG="$BREW/bin/wg"
CONFDIR="$BREW/etc/wireguard"

# --- discover tunnel names ---------------------------------------------------
shopt -s nullglob
NAMES=()
for f in "$CONFDIR"/*.conf; do
  b="$(basename "$f" .conf)"
  [[ "$b" =~ ^[a-zA-Z0-9_=+.-]{1,15}$ ]] && NAMES+=("$b")
done
shopt -u nullglob
if [[ ${#NAMES[@]} -eq 0 ]]; then
  echo "[!] No *.conf tunnels found in $CONFDIR."
  echo "    The sudo rule will still allow 'wg show all dump'; re-run after adding a tunnel."
fi
echo "[+] Tunnels: ${NAMES[*]:-<none>}"

# --- build the app (as the real user; swiftc / bundle owned by them) --------
echo "[+] Building app..."
sudo -u "$REAL_USER" bash "$HERE/build.sh"

# --- write the sudoers rule --------------------------------------------------
SUDOERS=/etc/sudoers.d/wg-menubar
TMP="$(mktemp)"
{
  echo "# Managed by ~/wg-menubar/install.sh — passwordless, scoped WireGuard control."
  echo "# Re-run install.sh after adding/removing a tunnel. Do not edit by hand."
  cmds=("$WG show all dump" "/usr/bin/dscacheutil -flushcache" "/usr/bin/killall -HUP mDNSResponder")
  for n in "${NAMES[@]}"; do
    # Exact literals only (no wildcards). The cat entry lets the app read the
    # root-only /var/run/wireguard/<n>.name to map the config name -> utunN.
    cmds+=("$WGQ up $n" "$WGQ down $n" "/bin/cat /var/run/wireguard/$n.name")
  done
  # Join into a single NOPASSWD line, comma-separated.
  line="$REAL_USER ALL=(root) NOPASSWD: "
  first=1
  for c in "${cmds[@]}"; do
    if [[ $first -eq 1 ]]; then line+="$c"; first=0; else line+=", $c"; fi
  done
  echo "$line"
} > "$TMP"

echo "----- $SUDOERS -----"
cat "$TMP"
echo "--------------------"

# Validate before installing — a broken sudoers file can lock you out of sudo.
if visudo -cf "$TMP" >/dev/null; then
  install -m 0440 -o root -g wheel "$TMP" "$SUDOERS"
  rm -f "$TMP"
  echo "[+] Installed $SUDOERS"
else
  rm -f "$TMP"
  echo "[x] sudoers validation failed — NOT installed."; exit 1
fi

# --- optional: install to /Applications + login item ------------------------
APP_SRC="$HERE/WireGuardMenu.app"
read -r -p "Install to /Applications and launch at login? [y/N] " ans || ans=n
if [[ "$ans" =~ ^[Yy]$ ]]; then
  rm -rf /Applications/WireGuardMenu.app
  cp -R "$APP_SRC" /Applications/WireGuardMenu.app
  chown -R "$REAL_USER":staff /Applications/WireGuardMenu.app
  echo "[+] Copied to /Applications/WireGuardMenu.app"
  # Register a login item (runs as the user's GUI session).
  sudo -u "$REAL_USER" osascript -e \
    'tell application "System Events" to make login item at end with properties {path:"/Applications/WireGuardMenu.app", hidden:true, name:"WireGuardMenu"}' \
    >/dev/null 2>&1 && echo "[+] Added login item" || echo "[!] Could not add login item (add it manually in System Settings > General > Login Items)."
  sudo -u "$REAL_USER" open /Applications/WireGuardMenu.app
  echo "[+] Launched. Look for the lock icon in the menu bar."
else
  echo "[i] Skipped. Launch manually:  open \"$APP_SRC\""
fi

cat <<EOF

Done. Notes:
  * Status (connected/off) needs no privilege; toggling & stats use the scoped
    passwordless rule just installed.
  * The existing LaunchDaemon (com.user.wireguard.wg0) still auto-starts wg0 at
    boot. This app just lets you toggle/monitor it. To stop auto-start:
      sudo launchctl bootout system /Library/LaunchDaemons/com.user.wireguard.wg0.plist
  * Added a new tunnel? Re-run: sudo bash install.sh
EOF
