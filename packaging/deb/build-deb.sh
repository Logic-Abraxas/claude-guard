#!/usr/bin/env bash
set -euo pipefail

# Build a Debian/Ubuntu .deb package for Claude Guard (WSL2 / Linux).
# Output: dist/claude-guard_<version>_all.deb

REPO_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
VERSION_RAW="${1:-$(tr -d '[:space:]' < "$REPO_DIR/VERSION")}"
VERSION="${VERSION_RAW#v}"
OUT_DIR="${2:-$REPO_DIR/dist}"

if ! command -v dpkg-deb >/dev/null 2>&1; then
  echo "ERROR: dpkg-deb is required to build .deb packages." >&2
  exit 1
fi

STAGE="$(mktemp -d)"
chmod 0755 "$STAGE"
trap 'rm -rf "$STAGE"' EXIT

BASE="$STAGE/usr/local/lib/claude-dns-guard"
SHARE="$STAGE/usr/share/claude-guard"

install -d -m 0755 \
  "$STAGE/DEBIAN" \
  "$BASE/project" \
  "$STAGE/usr/local/bin" \
  "$STAGE/etc/claude-guard" \
  "$STAGE/etc/systemd/system" \
  "$STAGE/etc/systemd/user" \
  "$STAGE/etc/profile.d" \
  "$SHARE"

# Core guard files
install -m 0644 "$REPO_DIR/VERSION" "$BASE/VERSION"
install -m 0755 "$REPO_DIR/guard/claude-guard" "$BASE/claude-guard"
install -m 0755 "$REPO_DIR/guard/entry" "$BASE/entry"
install -m 0755 "$REPO_DIR/guard/launch" "$BASE/launch"
install -m 0755 "$REPO_DIR/guard/rules" "$BASE/rules"
install -m 0644 \
  "$REPO_DIR/guard/resolver.py" \
  "$REPO_DIR/guard/resolv.conf" \
  "$REPO_DIR/guard/nsswitch.conf" \
  "$REPO_DIR/guard/claude-dns-guard.service" \
  "$REPO_DIR/guard/claude-doh.service" \
  "$REPO_DIR/guard/claudedns.slice" \
  "$BASE/"

for f in \
  bridge.py browser.py chrome-policy.json config.py fonts.conf gate.py group \
  hostgate.py hosts inner.py managed.json measure.py outer.py panel.py \
  passwd peer.py routing.py; do
  install -m 0644 "$REPO_DIR/guard/project/$f" "$BASE/project/$f"
done

for f in claude-browser distro-region gate-client gui_browser.py network peer-cli; do
  install -m 0755 "$REPO_DIR/guard/project/$f" "$BASE/project/$f"
done

ln -s /usr/local/lib/claude-dns-guard/claude-guard "$STAGE/usr/local/bin/claude-guard"
ln -s /usr/local/lib/claude-dns-guard/project/gui_browser.py "$STAGE/usr/local/bin/claude-browser"

# System integration & config template (preserved as conffile on upgrades)
install -m 0644 "$REPO_DIR/system/config.example.toml" "$STAGE/etc/claude-guard/config.toml"
install -m 0644 "$REPO_DIR/guard/claude-doh.service" "$STAGE/etc/systemd/system/claude-doh.service"
install -m 0644 "$REPO_DIR/guard/claude-dns-guard.service" "$STAGE/etc/systemd/system/claude-dns-guard.service"
install -m 0644 "$REPO_DIR/guard/claudedns.slice" "$STAGE/etc/systemd/user/claudedns.slice"
install -m 0644 "$REPO_DIR/system/claude-distro-locale.sh" "$STAGE/etc/profile.d/claude-distro-locale.sh"
install -m 0644 "$REPO_DIR/system/claude-distro-region.sudoers" "$SHARE/claude-distro-region.sudoers"
install -m 0644 "$REPO_DIR/LICENSE" "$SHARE/LICENSE"

# User binding helper invoked by postinst (or manually via `sudo /usr/share/claude-guard/configure-user.sh --user <user>`)
cat > "$SHARE/configure-user.sh" <<'EOF'
#!/usr/bin/env bash
set -euo pipefail
INSTALL_BASE="/usr/local/lib/claude-dns-guard"
TARGET_USER="${SUDO_USER:-}"
CLAUDE_REAL_BIN=""

while [[ $# -gt 0 ]]; do
  case "$1" in
    --user) TARGET_USER="${2:?}"; shift 2 ;;
    --claude-bin) CLAUDE_REAL_BIN="${2:?}"; shift 2 ;;
    *) shift ;;
  esac
done

if [[ -z "$TARGET_USER" || "$TARGET_USER" == "root" ]] || ! id "$TARGET_USER" >/dev/null 2>&1; then
  echo "claude-guard: skipping per-user setup (run: sudo /usr/share/claude-guard/configure-user.sh --user <username>)" >&2
  exit 0
fi

TARGET_UID="$(id -u "$TARGET_USER")"
TARGET_GID="$(id -g "$TARGET_USER")"
TARGET_HOME="$(getent passwd "$TARGET_USER" | cut -d: -f6)"
TARGET_SHELL="$(getent passwd "$TARGET_USER" | cut -d: -f7)"
TARGET_SHELL="${TARGET_SHELL:-/bin/bash}"

if [[ -z "$CLAUDE_REAL_BIN" ]]; then
  pkg_dir="$TARGET_HOME/.npm-global/lib/node_modules/@anthropic-ai/claude-code"
  candidates=()
  if [[ -f "$pkg_dir/package.json" ]]; then
    pkg_bin="$(python3 -c 'import json,sys; d=json.load(open(sys.argv[1])); print((d.get("bin") or {}).get("claude",""))' "$pkg_dir/package.json" 2>/dev/null || true)"
    [[ -n "$pkg_bin" ]] && candidates+=("$pkg_dir/$pkg_bin")
  fi
  candidates+=("$pkg_dir/bin/claude.exe" "$TARGET_HOME/.npm-global/bin/claude" "/usr/local/bin/claude" "/usr/bin/claude")
  for cand in "${candidates[@]}"; do
    if [[ -e "$cand" ]]; then
      real="$(readlink -f "$cand" 2>/dev/null || true)"
      if [[ -n "$real" && "$real" != "$INSTALL_BASE/entry" && -x "$real" ]]; then
        CLAUDE_REAL_BIN="$real"
        break
      fi
    fi
  done
fi

if [[ -n "$CLAUDE_REAL_BIN" ]]; then
  python3 - "$INSTALL_BASE" "$TARGET_USER" "$TARGET_UID" "$TARGET_GID" "$TARGET_HOME" "$TARGET_SHELL" "$CLAUDE_REAL_BIN" <<'PY'
import sys
from pathlib import Path
base = Path(sys.argv[1])
user, uid, gid, home, shell, claude_bin = sys.argv[2:8]
def patch(rel, repls):
    p = base / rel
    text = p.read_text()
    for old, new in repls:
        text = text.replace(old, new)
    p.write_text(text)
if (user, uid, gid, home, claude_bin) != ("ubuntu", "1000", "1000", "/home/ubuntu", "/home/ubuntu/.npm-global/lib/node_modules/@anthropic-ai/claude-code/bin/claude.exe"):
    patch("entry", [("/home/ubuntu/.npm-global/lib/node_modules/@anthropic-ai/claude-code/bin/claude.exe", claude_bin)])
    patch("launch", [("user-1000.slice/user@1000.service", f"user-{uid}.slice/user@{uid}.service")])
    patch("rules", [
        ("user-1000.slice/user@1000.service", f"user-{uid}.slice/user@{uid}.service"),
        ("runuser -u ubuntu -- env XDG_RUNTIME_DIR=/run/user/1000", f"runuser -u {user} -- env XDG_RUNTIME_DIR=/run/user/{uid}"),
    ])
    patch("claude-dns-guard.service", [("user@1000.service", f"user@{uid}.service")])
    patch("project/outer.py", [
        ('_DEFAULT_CLI = "/home/ubuntu/.npm-global/lib/node_modules/@anthropic-ai/claude-code/bin/claude.exe"', f'_DEFAULT_CLI = {claude_bin!r}'),
        ('"--uid","1000","--gid","1000"', f'"--uid",{uid!r},"--gid",{gid!r}'),
        ('"--bind",str(private_home),"/home/ubuntu"', f'"--bind",str(private_home),{home!r}'),
        ('HOME="/home/ubuntu",USER="ubuntu",LOGNAME="ubuntu",PATH="/opt/claude:/usr/bin:/bin:/home/ubuntu/.local/bin"', f'HOME={home!r},USER={user!r},LOGNAME={user!r},PATH="/opt/claude:/usr/bin:/bin:{home}/.local/bin"'),
    ])
    patch("project/measure.py", [("/run/user/1000/bus", f"/run/user/{uid}/bus")])
    (base / "project/passwd").write_text(f"root:x:0:0:root:/root:/bin/sh\n{user}:x:{uid}:{gid}:{user}:{home}:{shell}\n")
    (base / "project/group").write_text(f"root:x:0:\n{user}:x:{gid}:\n")
PY
  install -m 0644 -o root -g root "$INSTALL_BASE/claude-dns-guard.service" /etc/systemd/system/claude-dns-guard.service
  install -d -m 0755 -o "$TARGET_USER" -g "$TARGET_USER" "$TARGET_HOME/.local/bin"
  ln -sfn "$INSTALL_BASE/entry" "$TARGET_HOME/.local/bin/claude"
  chown -h "$TARGET_USER:$TARGET_USER" "$TARGET_HOME/.local/bin/claude"
  ln -sfn "$INSTALL_BASE/project/gui_browser.py" "$TARGET_HOME/.local/bin/claude-browser"
  chown -h "$TARGET_USER:$TARGET_USER" "$TARGET_HOME/.local/bin/claude-browser"
  if [[ "$CLAUDE_REAL_BIN" == *"@anthropic-ai/claude-code"* && -d "$TARGET_HOME/.npm-global/bin" ]]; then
    ln -sfn "$INSTALL_BASE/entry" "$TARGET_HOME/.npm-global/bin/claude"
    chown -h "$TARGET_USER:$TARGET_USER" "$TARGET_HOME/.npm-global/bin/claude"
  fi
fi

tmp_sudoers="$(mktemp)"
sed "s/__USER__/${TARGET_USER}/g" /usr/share/claude-guard/claude-distro-region.sudoers > "$tmp_sudoers"
chmod 0440 "$tmp_sudoers"
if command -v visudo >/dev/null 2>&1 && visudo -cf "$tmp_sudoers" >/dev/null 2>&1; then
  install -m 0440 -o root -g root "$tmp_sudoers" /etc/sudoers.d/claude-distro-region
fi
rm -f "$tmp_sudoers"
EOF
chmod 0755 "$SHARE/configure-user.sh"

# DEBIAN/conffiles
cat > "$STAGE/DEBIAN/conffiles" <<'EOF'
/etc/claude-guard/config.toml
EOF

# DEBIAN/control
INSTALLED_KB="$(du -sk "$STAGE" | awk '{print $1}')"
cat > "$STAGE/DEBIAN/control" <<EOF
Package: claude-guard
Version: ${VERSION}
Section: net
Priority: optional
Architecture: all
Installed-Size: ${INSTALLED_KB}
Maintainer: Logic-Abraxas <https://github.com/Logic-Abraxas/claude-guard>
Homepage: https://github.com/Logic-Abraxas/claude-guard
Depends: python3 (>= 3.9), bubblewrap, iptables, curl, ca-certificates, locales, libseccomp2, iproute2, util-linux, whiptail
Recommends: fontconfig, fonts-liberation, fonts-dejavu-core
Description: Fail-closed network guard and 13-point compliance gate for Claude Code CLI
 Full-path cgroup, network namespace, bubblewrap, seccomp, encrypted DoH,
 region/timezone alignment, WebRTC/font/geolocation isolation, and real-time
 13-point fail-closed compliance guard for Claude Code CLI on WSL2 and Ubuntu Linux.
EOF

# DEBIAN/postinst
cat > "$STAGE/DEBIAN/postinst" <<'EOF'
#!/usr/bin/env bash
set -euo pipefail

INSTALL_BASE="/usr/local/lib/claude-dns-guard"

if command -v fc-cache >/dev/null 2>&1 && [[ -f "$INSTALL_BASE/project/fonts.conf" ]]; then
  install -d -m 0755 -o root -g root "$INSTALL_BASE/project/fontcache"
  rm -f "$INSTALL_BASE/project/fontcache/"*.cache-* "$INSTALL_BASE/project/fontcache/CACHEDIR.TAG"
  tmp_fc="$(mktemp)"
  sed "s|/opt/guard/fontcache|$INSTALL_BASE/project/fontcache|g" "$INSTALL_BASE/project/fonts.conf" > "$tmp_fc"
  FONTCONFIG_FILE="$tmp_fc" fc-cache -f >/dev/null 2>&1 || true
  rm -f "$tmp_fc"
fi

/usr/bin/python3 -I -m py_compile "$INSTALL_BASE/resolver.py" "$INSTALL_BASE/claude-guard" "$INSTALL_BASE/project/"*.py >/dev/null 2>&1 || true

/usr/share/claude-guard/configure-user.sh || true

if [[ -d /run/systemd/system ]]; then
  systemctl daemon-reload >/dev/null 2>&1 || true
  systemctl enable claude-doh.service claude-dns-guard.service >/dev/null 2>&1 || true
  systemctl restart claude-doh.service claude-dns-guard.service >/dev/null 2>&1 || true
fi
EOF
chmod 0755 "$STAGE/DEBIAN/postinst"

# DEBIAN/prerm
cat > "$STAGE/DEBIAN/prerm" <<'EOF'
#!/usr/bin/env bash
set -euo pipefail
if [[ "${1:-}" == "remove" || "${1:-}" == "purge" ]]; then
  if [[ -d /run/systemd/system ]]; then
    systemctl disable --now claude-dns-guard.service claude-doh.service >/dev/null 2>&1 || true
  fi
  for tool in iptables-legacy ip6tables-legacy; do
    if command -v "$tool" >/dev/null 2>&1; then
      while read -r rule_spec; do
        [[ -n "$rule_spec" ]] || continue
        "$tool" -w -D ${rule_spec#-A } >/dev/null 2>&1 || true
      done < <("$tool" -w -S OUTPUT 2>/dev/null | grep 'claude-dns-guard' || true)
    fi
  done
fi
EOF
chmod 0755 "$STAGE/DEBIAN/prerm"

# DEBIAN/postrm
cat > "$STAGE/DEBIAN/postrm" <<'EOF'
#!/usr/bin/env bash
set -euo pipefail
if [[ -d /run/systemd/system ]]; then
  systemctl daemon-reload >/dev/null 2>&1 || true
fi
if [[ "${1:-}" == "purge" ]]; then
  rm -rf /etc/claude-guard /etc/sudoers.d/claude-distro-region /run/claude-dns-guard
fi
EOF
chmod 0755 "$STAGE/DEBIAN/postrm"

mkdir -p "$OUT_DIR"
OUT_DEB="$OUT_DIR/claude-guard_${VERSION}_all.deb"
dpkg-deb --root-owner-group --build "$STAGE" "$OUT_DEB"
echo "==> Built: $OUT_DEB"
