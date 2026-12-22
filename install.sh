#!/usr/bin/env bash
#
# smartgre installer - one command, as root:
#
#   bash <(curl -fsSL https://raw.githubusercontent.com/amobigii/smartgre/main/install.sh)
#
# On the foreign server you can install AND connect in one go with the link the Iran server prints:
#
#   bash <(curl -fsSL https://raw.githubusercontent.com/amobigii/smartgre/main/install.sh) link 'sgre1:...'
#
# From a clone of the repository:   sudo bash install.sh [--upgrade] [--yes] [--build] [--no-menu]
#   --upgrade/--yes  keep the configuration, never restart the running tunnel, never open the menu
#   --build          build the daemon from source instead of using the bundled static binary
#
# Everything noisy (apt, cargo) goes to /var/log/smartgre-install.log and is shown only if something fails.
set -euo pipefail

REPO="${SGRE_REPO:-amobigii/smartgre}"
BRANCH="${SGRE_BRANCH:-main}"
RAW="${SGRE_RAW:-https://raw.githubusercontent.com/$REPO/$BRANCH}"
LOG=/var/log/smartgre-install.log
W=$'\033[1;37m'; G=$'\033[0;32m'; R=$'\033[0;31m'; N=$'\033[0m'
step() { printf '%s[*]%s %s\n' "$W" "$N" "$*"; }
good() { printf '%s[✔]%s %s\n' "$G" "$N" "$*"; }
fail() {
  printf '%s[x]%s %s\n' "$R" "$N" "$*" >&2
  if [ -s "$LOG" ]; then echo "    last lines of $LOG:" >&2; tail -n 12 "$LOG" | sed 's/^/    /' >&2; fi
  exit 1
}
q() { "$@" >>"$LOG" 2>&1; }

BUILD=0; NOMENU=0; LINK=""
while [ $# -gt 0 ]; do
  case $1 in
    --upgrade|--yes|-y) NOMENU=1;;
    --build) BUILD=1;;
    --no-menu) NOMENU=1;;
    link) shift; LINK="${1:-}"; [ -n "$LINK" ] || fail "usage: install.sh link 'sgre1:...'"; NOMENU=1;;
    *) fail "unknown option: $1";;
  esac; shift
done
[ "$(id -u)" = 0 ] || fail "please run as root (sudo)"
mkdir -p "$(dirname "$LOG")"; : >"$LOG"

# ---- where do the files come from: this clone, or the repository over HTTPS -----------------------------
HERE="$(cd "$(dirname "${BASH_SOURCE[0]:-/tmp}")" 2>/dev/null && pwd || echo /tmp)"
TMP=""; trap '[ -z "$TMP" ] || rm -rf "$TMP"' EXIT
if [ -f "$HERE/sgre" ] && [ -d "$HERE/systemd" ]; then
  SRC="$HERE"; MODE=local
else
  MODE=remote; SRC=""
  TMP=$(mktemp -d); SRCDL="$TMP/files"; mkdir -p "$SRCDL/dist" "$SRCDL/systemd"
fi

step "Checking the system"
need=()
for c in iptables:iptables ip:iproute2 ping:iputils-ping; do command -v "${c%%:*}" >/dev/null 2>&1 || need+=("${c##*:}"); done
if [ "$MODE" = remote ]; then command -v curl >/dev/null 2>&1 || command -v wget >/dev/null 2>&1 || need+=(curl); fi
if [ "${#need[@]}" -gt 0 ]; then
  command -v apt-get >/dev/null 2>&1 || fail "missing tools (${need[*]}); please install them and run this again"
  step "Installing required tools: ${need[*]}"
  q apt-get update -qq || true
  q env DEBIAN_FRONTEND=noninteractive apt-get install -y -qq "${need[@]}" || fail "could not install ${need[*]}"
fi
fetch() {                    # fetch <path-in-repo> <destination>
  if command -v curl >/dev/null 2>&1; then curl -fsSL --retry 3 --connect-timeout 15 "$RAW/$1" -o "$2" >>"$LOG" 2>&1
  else wget -q -O "$2" "$RAW/$1" >>"$LOG" 2>&1; fi
}

# ---- the daemon -----------------------------------------------------------------------------------------
BIN=""
if [ "$MODE" = remote ]; then
  step "Downloading smartgre from $REPO"
  for f in dist/SHA256SUMS dist/smartgre-linux-amd64 sgre systemd/smartgre@.service systemd/smartgre-fw.service systemd/smartgre-rate.service; do
    fetch "$f" "$SRCDL/$f" || fail "download failed: $f (is the repository public and reachable from this server?)"
  done
  (cd "$SRCDL" && sha256sum --quiet -c dist/SHA256SUMS >>"$LOG" 2>&1) || fail "checksum mismatch: the download is damaged or the repository was updated half-way; try again"
  [ "$(uname -m)" = x86_64 ] || fail "no prebuilt binary for $(uname -m): clone the repository and run: sudo bash install.sh --build"
  SRC="$SRCDL"; BIN="$SRCDL/dist/smartgre-linux-amd64"
elif [ "$BUILD" = 0 ] && [ "$(uname -m)" = x86_64 ] && [ -f "$SRC/dist/smartgre-linux-amd64" ]; then
  want=$(awk '$2=="dist/smartgre-linux-amd64"{print $1}' "$SRC/dist/SHA256SUMS" 2>/dev/null || true)
  have=$(sha256sum "$SRC/dist/smartgre-linux-amd64" | awk '{print $1}')
  [ -z "$want" ] || [ "$want" = "$have" ] || fail "the bundled binary does not match dist/SHA256SUMS (run tools/release.sh, or use --build)"
  step "Using the bundled static binary"; BIN="$SRC/dist/smartgre-linux-amd64"
else
  step "Building smartgre from source (about a minute)"
  if ! command -v cargo >/dev/null 2>&1; then
    command -v apt-get >/dev/null 2>&1 || fail "cargo is needed to build: install Rust (https://rustup.rs) and run this again"
    q apt-get update -qq || true
    q env DEBIAN_FRONTEND=noninteractive apt-get install -y -qq cargo || fail "could not install cargo"
  fi
  (cd "$SRC" && q cargo build --release) || fail "build failed"
  BIN="$SRC/target/release/smartgre"
fi
[ -x "$BIN" ] || chmod +x "$BIN"

# ---- take over an old hand-made installation before the unit file is replaced ---------------------------
has_config() { [ -f /etc/smartgre/smartgre.conf ] || ls /etc/smartgre/tunnels/*.conf >/dev/null 2>&1; }
if ! has_config && [ -f /etc/systemd/system/smartgre.service ] \
   && grep -q -- '--local4' /etc/systemd/system/smartgre.service; then
  step "Found an old smartgre.service: importing its settings"
  SGRE_QUIET_MIGRATE=1 bash "$SRC/sgre" migrate >>"$LOG" 2>&1 || true
fi

# ---- install --------------------------------------------------------------------------------------------
step "Installing"
install -d /etc/smartgre /var/lib/smartgre
install -m 755 "$BIN" /usr/local/bin/smartgre.new && mv -f /usr/local/bin/smartgre.new /usr/local/bin/smartgre
install -m 755 "$SRC/sgre" /usr/local/bin/sgre
install -m 644 "$SRC"/systemd/*.service /etc/systemd/system/
VER=$(/usr/local/bin/smartgre --version | awk '{print $2}')
printf 'SRC=%s\nREPO=%s\nVERSION=%s\n' "$([ "$MODE" = local ] && echo "$SRC")" "$REPO" "$VER" >/etc/smartgre/install.info
q systemctl daemon-reload || true
good "smartgre $VER installed"

# ---- what next ------------------------------------------------------------------------------------------
if has_config; then
  # existing tunnels: refresh their settings files (and move the pre-1.2 single-tunnel layout), restart nothing
  /usr/local/bin/sgre --quiet regen >>"$LOG" 2>&1 || true
  q /usr/local/bin/sgre --quiet enable-units || true
  grep -qs 'ROLE="gateway"' /etc/smartgre/tunnels/*.conf && q systemctl enable smartgre-fw || true
  q systemctl enable smartgre-rate || true
  q systemctl restart smartgre-rate || true
  if [ -z "$LINK" ]; then
    echo
    step "Upgrade finished. Running tunnels were NOT restarted (that would drop connections)."
    step "Restart them at a quiet moment with:  sgre restart all"
    if grep -qs 'ROLE="gateway"' /etc/smartgre/tunnels/*.conf && /usr/local/bin/sgre doctor 2>/dev/null | grep -q 'sgre fw import'; then
      step "Manual iptables rules towards a tunnel were found: adopt them with  sgre fw import"
    fi
  fi
fi
if [ -n "$LINK" ]; then
  echo
  /usr/local/bin/sgre import --auto "$LINK"
elif ! has_config && [ "$NOMENU" = 0 ] && [ -t 0 ] && [ -t 1 ]; then
  echo
  exec /usr/local/bin/sgre
elif ! has_config; then
  echo
  step "Open the manager with:  sudo sgre"
elif [ "$NOMENU" = 0 ] && [ -t 0 ] && [ -t 1 ]; then
  echo
  exec /usr/local/bin/sgre
fi
